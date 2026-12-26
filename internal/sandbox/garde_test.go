package sandbox

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func dest(ip string) []Destination { return []Destination{{IP: netip.MustParseAddr(ip)}} }

func TestReglesGarde(t *testing.T) {
	r, err := reglesGarde([]Destination{{IP: netip.MustParseAddr("::ffff:10.0.0.5")}, {IP: netip.MustParseAddr("fd00::5")}})
	if err != nil {
		t.Fatal(err)
	}
	// L'ordre compte : le DNS est refusé avant que la boucle locale soit acceptée.
	pos := -1
	for _, l := range []string{"policy drop;", "ip daddr 127.0.0.11 reject", "oif lo accept", "ip daddr 10.0.0.5 accept", "ip6 daddr fd00::5 accept", "admin-prohibited"} {
		i := strings.Index(r, l)
		if i <= pos {
			t.Fatalf("%q absent ou mal placé :\n%s", l, r)
		}
		pos = i
	}
	for _, d := range [][]Destination{nil, {{}}, dest("0.0.0.0"), dest("224.0.0.1"), dest("::"), dest("fe80::1%eth0")} {
		if r, err := reglesGarde(d); err == nil {
			t.Errorf("%v : refus attendu, règles :\n%s", d, r)
		}
	}
}

// journalDocker crée un docker factice qui note ses appels ; panne fait échouer ceux qui
// contiennent ce texte.
func journalDocker(t *testing.T, panne string) (*DockerRunner, func() []string) {
	t.Helper()
	j := filepath.Join(t.TempDir(), "appels")
	r := fauxDocker(t, `echo "$*" >> '`+j+`'
case "$*" in *"network inspect"*) echo "${INTERNE:-false}";; esac
case "$*" in *"`+panne+`"*) exit 1;; esac`)
	return r, func() []string {
		b, _ := os.ReadFile(j)
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}
}

func specReseau() Spec {
	return Spec{Image: "outil", Argv: []string{"scan"}, Network: NetworkPolicy{Mode: NetIsolated, NetworkName: "aria-lab"}, Allow: dest("10.0.0.5")}
}

func outilLance(appels []string) string {
	for _, a := range appels {
		if strings.HasSuffix(a, "outil scan") {
			return a
		}
	}
	return ""
}

func TestRun_OutilDerriereLeGardien(t *testing.T) {
	r, appels := journalDocker(t, "jamais")
	s := specReseau()
	s.Allow[0].Name = "web.lab"
	if _, err := r.Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	a := appels()
	if len(a) != 4 {
		t.Fatalf("attendu gardien, règles, outil, suppression : %q", a)
	}
	if !strings.Contains(a[0], "--network aria-lab") || !strings.Contains(a[0], "--add-host web.lab:10.0.0.5") || strings.Contains(a[0], "NET_ADMIN") {
		t.Errorf("gardien : %s", a[0])
	}
	if !strings.Contains(a[1], "--cap-add NET_ADMIN") || !strings.HasSuffix(a[1], "nft -f -") {
		t.Errorf("règles : %s", a[1])
	}
	if !strings.Contains(a[2], "--network container:aria-garde-") || strings.Contains(a[2], "aria-lab") || strings.Contains(a[2], "--cap-add") {
		t.Errorf("outil : %s", a[2])
	}
	if !strings.HasPrefix(a[3], "rm -f aria-garde-") {
		t.Errorf("gardien non supprimé : %s", a[3])
	}
}

// Sans filtrage appliqué, l'outil ne doit jamais démarrer.
func TestRun_RefuseSansFiltrage(t *testing.T) {
	sansDest := specReseau()
	sansDest.Allow = nil
	brut := specReseau()
	brut.ExtraCapAdd = []string{"cap_net_raw"}
	fauxInterne := specReseau()
	fauxInterne.Network.Internal = true
	for nom, c := range map[string]struct {
		panne string
		spec  Spec
	}{
		"gardien en échec":          {"run -d", specReseau()},
		"règles en échec":           {"nft -f", specReseau()},
		"aucune destination":        {"jamais", sansDest},
		"sockets bruts":             {"jamais", brut},
		"réseau faussement interne": {"jamais", fauxInterne},
	} {
		t.Run(nom, func(t *testing.T) {
			r, appels := journalDocker(t, c.panne)
			if _, err := r.Run(context.Background(), c.spec); err == nil {
				t.Error("erreur attendue")
			}
			if a := outilLance(appels()); a != "" {
				t.Errorf("outil lancé sans filtrage : %s", a)
			}
		})
	}
}

func TestRun_ReseauInterneSansGardien(t *testing.T) {
	t.Setenv("INTERNE", "true")
	r, appels := journalDocker(t, "jamais")
	s := specReseau()
	s.Network.Internal, s.Allow = true, nil
	if _, err := r.Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if a := outilLance(appels()); !strings.Contains(a, "--network aria-lab") {
		t.Errorf("outil : %q", a)
	}
}
