package agent

import (
	"testing"

	"github.com/Tag59/aria/internal/graph"
)

// Une hypothèse de l'Analyst partageant un CVE valide avec un finding outil (même
// hôte, port 0 toléré) doit être promue « vérifié ».
func TestReconcile_PromeutHypotheseCorrelee(t *testing.T) {
	st := graph.NewStore()
	st.MergeFindings([]graph.Finding{
		{Host: "10.0.0.1", Port: 80, Title: "nginx vuln", Severity: "high",
			Provenance: graph.ProvTool, Refs: []string{"CVE-2021-23017"}},
		{Host: "10.0.0.1", Port: 0, Title: "Possible RCE nginx", Severity: "high",
			Provenance: graph.ProvHypothesis, Refs: []string{"CVE-2021-23017"}},
	})
	Reconcile(st, NewNucleiCorrelation(st))

	var verifiee bool
	for _, f := range st.Findings() {
		if f.Title == "Possible RCE nginx" {
			if f.Provenance == graph.ProvVerified && f.VerifiedBy == "nuclei" {
				verifiee = true
			}
		}
	}
	if !verifiee {
		t.Fatalf("l'hypothèse corrélée n'a pas été promue : %+v", st.Findings())
	}
}

// Les CVE mal formés sont rejetés ; seuls les identifiants valides sont retenus.
func TestReconcile_RejetteCVEMalForme(t *testing.T) {
	got := extractCVEs("CVE-12-34", "pas un cve", "CVE-2020-0001", "cve-2019-1234")
	want := map[string]bool{"CVE-2020-0001": true, "CVE-2019-1234": true}
	if len(got) != len(want) {
		t.Fatalf("attendu %d CVE, obtenu %v", len(want), got)
	}
	for _, c := range got {
		if !want[c] {
			t.Fatalf("CVE inattendu retenu : %q (tous: %v)", c, got)
		}
	}
}

// Deux findings de sources différentes mais de même hôte et titre normalisé
// identique (nuclei vs Analyst) fusionnent en un seul, le plus fort (vérifié).
func TestReconcile_FusionneVraiDoublon(t *testing.T) {
	st := graph.NewStore()
	st.MergeFindings([]graph.Finding{
		{Host: "10.0.0.1", Port: 80, Title: "CVE-2021-41773 Path Traversal", Severity: "high",
			Provenance: graph.ProvTool, Refs: []string{"CVE-2021-41773"}},
		{Host: "10.0.0.1", Port: 0, Title: "cve-2021-41773 path traversal", Severity: "high",
			Provenance: graph.ProvHypothesis, Refs: []string{"CVE-2021-41773"}},
	})
	Reconcile(st, NewNucleiCorrelation(st))

	fs := st.Findings()
	if len(fs) != 1 {
		t.Fatalf("doublon non fusionné : %d findings (%+v)", len(fs), fs)
	}
	if fs[0].Provenance != graph.ProvVerified {
		t.Fatalf("le finding conservé devrait être vérifié : %+v", fs[0])
	}
}

// Une hypothèse qu'aucun outil ne corrobore reste une hypothèse.
func TestReconcile_HypotheseSansCorrelationReste(t *testing.T) {
	st := graph.NewStore()
	st.MergeFindings([]graph.Finding{
		{Host: "10.0.0.1", Port: 80, Title: "X", Severity: "low",
			Provenance: graph.ProvHypothesis, Refs: []string{"CVE-2099-9999"}},
	})
	Reconcile(st, NewNucleiCorrelation(st))
	if st.Findings()[0].Provenance != graph.ProvHypothesis {
		t.Fatalf("hypothèse promue à tort : %+v", st.Findings()[0])
	}
}

// Le même titre sur deux ports désigne deux services : aucun ne doit disparaître.
// Un port non renseigné (0) reste rattachable à un finding existant.
func TestReconcile_NeFusionnePasDeuxPorts(t *testing.T) {
	st := graph.NewStore()
	st.MergeFindings([]graph.Finding{
		{Host: "10.0.0.1", Port: 80, Title: "nginx", Severity: "high", Provenance: graph.ProvTool},
		{Host: "10.0.0.1", Port: 8443, Title: "nginx", Severity: "high", Provenance: graph.ProvHypothesis},
		{Host: "10.0.0.1", Port: 0, Title: "nginx", Severity: "high", Provenance: graph.ProvHypothesis},
	})
	Reconcile(st)
	fs := st.Findings()
	if len(fs) != 2 {
		t.Fatalf("attendu 2 findings (80 et 8443), obtenu %+v", fs)
	}
	for _, f := range fs {
		if f.Port == 0 {
			t.Errorf("port perdu : %+v", f)
		}
	}
}
