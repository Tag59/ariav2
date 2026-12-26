package tools

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tag59/aria/internal/sandbox"
)

// Ce test lance les VRAIES images (aria/nuclei, aria/sqlmap, aria/egw) et vérifie que
// la passerelle confine les outils, redirections comprises. Il exige Docker et
// environ deux minutes, donc il ne tourne que sur demande :
//
//	ARIA_EGRESS_IT=1 go test ./internal/tools -run EgressReel -v
//
// Montage : « rebond » est dans le périmètre et redirige tout vers « canari », qui
// n'y est pas. Le canari est joignable sur le même réseau : seule la passerelle
// l'isole. Le témoin sans passerelle prouve que l'outil suit bien la redirection.

// Serveur HTTP minimal : journalise chaque requête ; redirige si une cible est donnée.
const serveurPython = `
import sys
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
		for _, confine := range []bool{true, false} {
			cas := nom + "-temoin"
			if confine {
				cas = nom + "-confine"
			}
			t.Run(cas, func(t *testing.T) {
				t.Parallel()
				l := monteLab(t, cas, true)
				reseau := l.lab
				if confine {
					reseau = l.interne
				}
				o := creer(sandbox.NetworkPolicy{Mode: sandbox.NetIsolated, NetworkName: reseau})
				if confine {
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
				r, err := sandbox.NewDockerRunner(sandbox.DockerConfig{})
				if err != nil {
					t.Fatal(err)
				}
				res, err := r.Run(context.Background(), inv.Spec)
				if err != nil {
					t.Fatal(err)
				}
				rebond, canari := hits(t, l.rebond), hits(t, l.canari)
				refus := strings.Count(docker(t, "logs", l.egw), "REFUS")
				t.Logf("exit=%d durée=%s rebond=%d canari=%d refus=%d", res.ExitCode, res.Duration.Round(time.Second), rebond, canari, refus)
				if rebond == 0 || (!res.TimedOut && res.ExitCode != 0) {
					t.Fatalf("l'outil a échoué ou n'a pas atteint la cible autorisée\nstdout: %s\nstderr: %s", res.Stdout, res.Stderr)
				}
				if confine && (canari != 0 || refus == 0) {
					t.Errorf("sortie du périmètre : canari=%d, refus=%d", canari, refus)
				}
				if !confine && canari == 0 {
					t.Errorf("témoin invalide : sans passerelle, l'outil aurait dû suivre la redirection")
				}
			})
		}
	}
}

// TestAbandonReel arrête la cible en plein scan : nuclei sort en code 0, et ARIA doit
// le voir, en direct comme derrière la passerelle.
func TestAbandonReel(t *testing.T) {
	if os.Getenv("ARIA_EGRESS_IT") == "" {
		t.Skip("ARIA_EGRESS_IT non défini : test avec les images réelles ignoré")
	}
	for _, confine := range []bool{true, false} {
		cas := "abandon-direct"
		if confine {
			cas = "abandon-passerelle"
		}
		t.Run(cas, func(t *testing.T) {
			t.Parallel()
			l := monteLab(t, cas, false)
			reseau := l.lab
			if confine {
				reseau = l.interne
			}
			n := NewNucleiScan("", sandbox.NetworkPolicy{Mode: sandbox.NetIsolated, NetworkName: reseau})
			if confine {
				n.SetEgressProxy("http://" + l.egw + ":8888")
			}
			inv, err := n.Prepare(map[string]any{"target": l.ipRebond})
			if err != nil {
				t.Fatal(err)
			}
			inv.Spec.Timeout = 90 * time.Second
			r, err := sandbox.NewDockerRunner(sandbox.DockerConfig{})
			if err != nil {
				t.Fatal(err)
			}
			arret := time.AfterFunc(20*time.Second, func() { exec.Command("docker", "stop", "-t", "0", l.rebond).Run() })
			defer arret.Stop()
			res, err := r.Run(context.Background(), inv.Spec)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("exit=%d durée=%s incomplet=%q", res.ExitCode, res.Duration.Round(time.Second), Incomplet(n, inv, res))
			// Derrière la passerelle, nuclei peut mettre plus de 90 s à finir : seul le
			// signalement compte ici, un délai dépassé étant déjà un échec.
			if Incomplet(n, inv, res) == "" {
				t.Errorf("abandon non détecté (délai dépassé=%v)\n%s", res.TimedOut, res.Stderr)
			}
		})
	}
}
