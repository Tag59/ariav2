package tools

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tag59/aria/internal/sandbox"
)

// Ce test lance les VRAIES images (aria/nuclei, aria/sqlmap, aria/egw) et vérifie que
// la passerelle et le gardien réseau confinent les outils, redirections comprises. Il exige Docker et
// environ deux minutes, donc il ne tourne que sur demande :
//
//	ARIA_EGRESS_IT=1 go test ./internal/tools -run EgressReel -v
//
// Montage : « rebond » est dans le périmètre et redirige tout vers « canari », qui
// n'y est pas. Le canari est joignable sur le même réseau : seuls la passerelle ou le
// gardien l'isolent. Le témoin, lancé sans ARIA, prouve que l'outil suit la redirection.

// Serveur HTTP minimal : journalise chaque requête ; redirige si une cible est donnée.
// SIGUSR1 arrête le service mais garde la machine, qui refuse alors les connexions.
const serveurPython = `
import os, signal, sys
signal.signal(signal.SIGUSR1, lambda *a: os.execvp("sleep", ["sleep", "600"]))
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
dest = sys.argv[1] if len(sys.argv) > 1 else ""
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        print("HIT", self.command, self.path, flush=True)
        self.send_response(302 if dest else 200)
        if dest:
            self.send_header("Location", dest + self.path)
        self.send_header("Content-Length", "0")
        self.end_headers()
    do_POST = do_HEAD = do_GET
    def log_message(self, *a): pass
ThreadingHTTPServer(("", 80), H).serve_forever()
`

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s : %v : %s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

type labEgress struct{ lab, interne, rebond, canari, egw, ipRebond string }

// monteLab prépare le montage. Sans redirection, « rebond » répond 200 à tout.
func monteLab(t *testing.T, nom string, redirige bool) labEgress {
	t.Helper()
	p := fmt.Sprintf("aria-it-%s-%d", nom, os.Getpid())
	l := labEgress{lab: p + "-lab", interne: p + "-int", rebond: p + "-rebond", canari: p + "-canari", egw: p + "-egw"}
	t.Cleanup(func() {
		exec.Command("docker", "rm", "-f", l.rebond, l.canari, l.egw).Run()
		exec.Command("docker", "network", "rm", l.lab, l.interne).Run()
	})
	docker(t, "network", "create", l.lab)
	docker(t, "network", "create", "--internal", l.interne)

	// L'image sqlmap contient Python : pas d'image supplémentaire à télécharger.
	serveur := func(nom string, args ...string) string {
		docker(t, append([]string{"run", "-d", "--name", nom, "--network", l.lab, "--user", "0",
			imageSQLMapParDefaut, "python3", "-c", serveurPython}, args...)...)
		return docker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", nom)
	}
	ipCanari := serveur(l.canari)
	if redirige {
		l.ipRebond = serveur(l.rebond, "http://"+ipCanari)
	} else {
		l.ipRebond = serveur(l.rebond)
	}

	eng := filepath.Join(t.TempDir(), "engagement.yaml")
	yml := fmt.Sprintf(`name: it
authorization: {reference: r, authorized_by: a, signed: true, valid_from: "2026-01-01", valid_until: "2099-12-31"}
scope: {in: [%q]}
rules_of_engagement: {allowed_categories: [recon]}
`, l.ipRebond)
	if err := os.WriteFile(eng, []byte(yml), 0o644); err != nil {
		t.Fatal(err)
	}
	docker(t, "create", "--name", l.egw, "--network", l.interne,
		"-e", "ARIA_ENGAGEMENT=/engagement.yaml", "-v", eng+":/engagement.yaml:ro", "aria/egw")
	docker(t, "network", "connect", l.lab, l.egw)
	docker(t, "start", l.egw)
	for i := 0; !strings.Contains(docker(t, "logs", l.egw), "à l'écoute"); i++ {
		if i == 50 {
			t.Fatalf("passerelle non démarrée : %s", docker(t, "logs", l.egw))
		}
		time.Sleep(200 * time.Millisecond)
	}
	return l
}

// sansProtection lance un outil hors du bac à sable, comme le ferait un script : c'est le
// témoin. Le runner d'ARIA, lui, n'offre aucun moyen de se passer du filtrage.
func sansProtection(t *testing.T, reseau string, s sandbox.Spec) sandbox.Result {
	t.Helper()
	nom := reseau + "-temoin"
	args := []string{"run", "--rm", "--name", nom, "--network", reseau, "--memory", "2g", "--cpus", "1.0"}
	for _, e := range s.Env {
		args = append(args, "--env", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.Timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", append(append(args, s.Image), s.Argv...)...).Output()
	exec.Command("docker", "rm", "-f", nom).Run()
	res := sandbox.Result{Stdout: out, TimedOut: ctx.Err() != nil}
	if err != nil && !res.TimedOut {
		t.Fatalf("témoin : %v", err)
	}
	return res
}

func autoriser(ip string) []sandbox.Destination {
	return []sandbox.Destination{{IP: netip.MustParseAddr(ip)}}
}

func lancer(t *testing.T, s sandbox.Spec) sandbox.Result {
	t.Helper()
	r, err := sandbox.NewDockerRunner(sandbox.DockerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Run(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func hits(t *testing.T, conteneur string) int {
	t.Helper()
	return strings.Count(docker(t, "logs", conteneur), "HIT ")
}

func TestEgressReel(t *testing.T) {
	if os.Getenv("ARIA_EGRESS_IT") == "" {
		t.Skip("ARIA_EGRESS_IT non défini : test avec les images réelles ignoré")
	}
	type outil interface {
		Tool
		SetEgressProxy(string)
	}
	outils := map[string]func(sandbox.NetworkPolicy) outil{
		"nuclei": func(n sandbox.NetworkPolicy) outil { return NewNucleiScan("", n) },
		"sqlmap": func(n sandbox.NetworkPolicy) outil { return NewSQLiProbe("", n) },
	}
	for nom, creer := range outils {
		for _, mode := range []string{"temoin", "gardien", "passerelle"} {
			cas, passerelle := nom+"-"+mode, mode == "passerelle"
			t.Run(cas, func(t *testing.T) {
				t.Parallel()
				l := monteLab(t, cas, true)
				reseau := l.lab
				if passerelle {
					reseau = l.interne
				}
				o := creer(sandbox.NetworkPolicy{Mode: sandbox.NetIsolated, NetworkName: reseau, Internal: passerelle})
				if passerelle {
					o.SetEgressProxy("http://" + l.egw + ":8888")
				}
				params := map[string]any{"target": l.ipRebond}
				if nom == "sqlmap" {
					// Le crawler de sqlmap ne suit pas les redirections ; un endpoint
					// ciblé, si, et tous les tests d'injection partent alors chez le canari.
					params["path"] = "/?id=1"
				}
				inv, err := o.Prepare(params)
				if err != nil {
					t.Fatal(err)
				}
				// Un scan nuclei complet est long ; le témoin atteint le canari bien avant.
				inv.Spec.Timeout = 90 * time.Second
				var res sandbox.Result
				if mode == "temoin" {
					res = sansProtection(t, reseau, inv.Spec)
				} else {
					inv.Spec.Allow = autoriser(l.ipRebond)
					res = lancer(t, inv.Spec)
				}
				rebond, canari := hits(t, l.rebond), hits(t, l.canari)
				refus := strings.Count(docker(t, "logs", l.egw), "REFUS")
				t.Logf("exit=%d durée=%s rebond=%d canari=%d refus=%d", res.ExitCode, res.Duration.Round(time.Second), rebond, canari, refus)
				if rebond == 0 || (!res.TimedOut && res.ExitCode != 0) {
					t.Fatalf("l'outil a échoué ou n'a pas atteint la cible autorisée\nstdout: %s\nstderr: %s", res.Stdout, res.Stderr)
				}
				if mode != "temoin" && canari != 0 {
					t.Errorf("sortie du périmètre : canari=%d", canari)
				}
				if passerelle && refus == 0 {
					t.Error("la passerelle n'a rien refusé : le test ne prouve rien")
				}
				if mode == "temoin" && canari == 0 {
					t.Errorf("témoin invalide : sans protection, l'outil aurait dû suivre la redirection")
				}
			})
		}
	}
}

// TestAbandonReel arrête la cible en plein scan : nuclei sort en code 0, et ARIA doit
// le voir, en direct comme derrière la passerelle. La machine entière disparaît (délais
// dépassés), ou seulement son service (connexions refusées) : nuclei réagit autrement.
func TestAbandonReel(t *testing.T) {
	if os.Getenv("ARIA_EGRESS_IT") == "" {
		t.Skip("ARIA_EGRESS_IT non défini : test avec les images réelles ignoré")
	}
	for _, cas := range []string{"machine-direct", "machine-passerelle", "service-direct", "service-passerelle"} {
		confine := strings.HasSuffix(cas, "passerelle")
		arreter := []string{"stop", "-t", "0"}
		if strings.HasPrefix(cas, "service") {
			arreter = []string{"kill", "-s", "USR1"}
		}
		t.Run(cas, func(t *testing.T) {
			t.Parallel()
			l := monteLab(t, cas, false)
			reseau := l.lab
			if confine {
				reseau = l.interne
			}
			n := NewNucleiScan("", sandbox.NetworkPolicy{Mode: sandbox.NetIsolated, NetworkName: reseau, Internal: confine})
			if confine {
				n.SetEgressProxy("http://" + l.egw + ":8888")
			}
			inv, err := n.Prepare(map[string]any{"target": l.ipRebond})
			if err != nil {
				t.Fatal(err)
			}
			inv.Spec.Timeout = 90 * time.Second
			inv.Spec.Allow = autoriser(l.ipRebond)
			arret := time.AfterFunc(20*time.Second, func() { exec.Command("docker", append(arreter, l.rebond)...).Run() })
			defer arret.Stop()
			res := lancer(t, inv.Spec)
			t.Logf("exit=%d durée=%s incomplet=%q", res.ExitCode, res.Duration.Round(time.Second), Incomplet(n, inv, res))
			if res.TimedOut || res.ExitCode != 0 || Incomplet(n, inv, res) == "" {
				t.Errorf("abandon non détecté (délai dépassé=%v)\n%s", res.TimedOut, res.Stderr)
			}
		})
	}
}

// TestNmapReel vérifie que nmap ne joint que sa cible, même si on lui en donne une autre
// (ce qui suppose une erreur du contrôle de périmètre), et que le DNS est bloqué.
func TestNmapReel(t *testing.T) {
	if os.Getenv("ARIA_EGRESS_IT") == "" {
		t.Skip("ARIA_EGRESS_IT non défini : test avec les images réelles ignoré")
	}
	t.Parallel()
	l := monteLab(t, "nmap", false)
	ipCanari := docker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", l.canari)
	reseau := sandbox.NetworkPolicy{Mode: sandbox.NetIsolated, NetworkName: l.lab}
	ps := NewPortScan("", reseau)
	scan := func(cible string) sandbox.Spec {
		inv, err := ps.Prepare(map[string]any{"target": cible, "ports": "top100"})
		if err != nil {
			t.Fatal(err)
		}
		inv.Spec.Allow = autoriser(l.ipRebond)
		return inv.Spec
	}

	res := lancer(t, scan(l.ipRebond))
	out, err := ps.Parse(res)
	if err != nil || len(out.Hosts) != 1 || len(out.Hosts[0].Services) != 1 || out.Hosts[0].Services[0].Port != 80 {
		t.Fatalf("cible autorisée mal scannée : %+v, %v", out, err)
	}
	t.Logf("cible autorisée : port 80 trouvé en %s", res.Duration.Round(100*time.Millisecond))

	hors := scan(ipCanari)
	hors.Argv = []string{"nmap", "-n", "-sT", "-Pn", "-sV", "-p", "80,81", ipCanari}
	res = lancer(t, hors)
	if n := hits(t, l.canari); n != 0 || !strings.Contains(string(res.Stdout), "filtered") {
		t.Errorf("canari=%d, ports attendus « filtered » :\n%s", n, res.Stdout)
	}
	hors.Timeout = time.Minute
	sansProtection(t, l.lab, hors)
	if hits(t, l.canari) == 0 {
		t.Error("témoin invalide : sans protection, nmap aurait dû joindre le canari")
	}

	// Nom vérifié : connu par /etc/hosts. Tout autre nom : aucune réponse, DNS bloqué.
	noms := scan(l.ipRebond)
	noms.Allow[0].Name = "cible.lab"
	noms.Argv = []string{"nmap", "-n", "-sT", "-Pn", "-p", "80", "cible.lab"}
	if res = lancer(t, noms); !strings.Contains(string(res.Stdout), "80/tcp open") {
		t.Errorf("nom vérifié non joint :\n%s%s", res.Stdout, res.Stderr)
	}
	noms.Argv = []string{"nslookup", l.canari}
	if res = lancer(t, noms); res.ExitCode == 0 {
		t.Errorf("le DNS répond encore :\n%s", res.Stdout)
	}

	smb, err := NewSMBEnum("", reseau).Prepare(map[string]any{"target": l.ipRebond})
	if err != nil {
		t.Fatal(err)
	}
	smb.Spec.Allow = autoriser(l.ipRebond)
	if res = lancer(t, smb.Spec); res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "conn-refused") {
		t.Errorf("énumération SMB : exit=%d\n%s", res.ExitCode, res.Stdout)
	}
	if reste := docker(t, "ps", "-aq", "--filter", "name=aria-garde-", "--filter", "network="+l.lab); reste != "" {
		t.Errorf("gardiens non supprimés : %s", reste)
	}
}
