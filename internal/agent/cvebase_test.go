package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tag59/aria/internal/cvedb"
	"github.com/Tag59/aria/internal/graph"
)

func baseTest(t *testing.T) *cvedb.DB {
	t.Helper()
	chemin := filepath.Join(t.TempDir(), "cve.jsonl.gz")
	f, err := os.Create(chemin)
	if err != nil {
		t.Fatal(err)
	}
	err = cvedb.Ecrire(f, "2026-12-25", []cvedb.Entree{{ID: "CVE-2021-23017",
		Plages: []cvedb.Plage{{Editeur: "f5", Produit: "nginx", DebutInc: "0.6.18", FinExc: "1.20.1"}}}})
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	db, err := cvedb.Open(chemin)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestReconcileAvecBase(t *testing.T) {
	nginx := func(ver, extra string) graph.Service {
		return graph.Service{Port: 80, Protocol: "tcp", Product: "nginx", Version: ver, Extra: extra,
			CPEs: []string{"cpe:/a:igor_sysoev:nginx:" + ver}}
	}
	cas := []struct {
		nom  string
		svc  graph.Service
		port int
		cve  string
		prov string
	}{
		{"version touchée", nginx("1.18.0", ""), 80, "CVE-2021-23017", graph.ProvVerified},
		{"port non précisé", nginx("1.18.0", ""), 0, "CVE-2021-23017", graph.ProvVerified},
		{"version corrigée", nginx("1.20.1", ""), 80, "CVE-2021-23017", graph.ProvHypothesis},
		{"autre port", nginx("1.18.0", ""), 443, "CVE-2021-23017", graph.ProvHypothesis},
		{"CVE absente de la base", nginx("1.18.0", ""), 80, "CVE-2099-9999", graph.ProvHypothesis},
		{"paquet Ubuntu (rétroportage)", nginx("1.18.0", "Ubuntu"), 80, "CVE-2021-23017", graph.ProvHypothesis},
	}
	for _, c := range cas {
		t.Run(c.nom, func(t *testing.T) {
			st := graph.NewStore()
			st.Merge([]graph.Host{{Address: "10.0.0.1", Services: []graph.Service{c.svc}}})
			st.MergeFindings([]graph.Finding{{Host: "10.0.0.1", Port: c.port, Title: "RCE nginx",
				Severity: "high", Provenance: graph.ProvHypothesis, Refs: []string{c.cve}}})
			if err := ReconcileAvecBase(st, baseTest(t)); err != nil {
				t.Fatal(err)
			}
			f := st.Findings()[0]
			if f.Provenance != c.prov {
				t.Fatalf("provenance %q, attendu %q", f.Provenance, c.prov)
			}
			if c.prov == graph.ProvVerified && !strings.Contains(f.VerifiedBy, "2026-12-25") {
				t.Errorf("source non tracée : %q", f.VerifiedBy)
			}
		})
	}
}
