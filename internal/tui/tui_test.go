package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Tag59/aria/internal/agent"
	"github.com/Tag59/aria/internal/engagement"
	"github.com/Tag59/aria/internal/graph"
)

func engTest(t *testing.T) *engagement.Engagement {
	t.Helper()
	const yml = `
name: "Mission TUI"
authorization: {reference: r, authorized_by: a, signed: true, valid_from: "2026-01-01", valid_until: "2026-12-31"}
scope: {in: ["10.0.0.0/24"]}
rules_of_engagement: {allowed_categories: [recon, exploitation]}
`
	e, err := engagement.ParseAndValidate([]byte(yml))
	if err != nil {
		t.Fatalf("engagement : %v", err)
	}
	return e
}

func TestModelRenduEtRefresh(t *testing.T) {
	store := graph.NewStore()
	store.Merge([]graph.Host{{Address: "10.0.0.10", Services: []graph.Service{{Port: 3000, Protocol: "tcp", Name: "http"}}}})
	store.MergeFindings([]graph.Finding{{Host: "10.0.0.10", Port: 3000, Title: "Injection SQL", Severity: "high"}})

	m := model{cfg: Config{Eng: engTest(t)}, store: store, phase: "Reconnaissance", width: 100, height: 30}
	m2, _ := m.Update(refreshMsg{})
	m = m2.(model)

	v := m.View()
	for _, attendu := range []string{"Mission TUI", "10.0.0.10", "Injection SQL", "Reconnaissance"} {
		if !strings.Contains(v, attendu) {
			t.Errorf("vue : %q manquant", attendu)
		}
	}
}

func TestModelApprobation(t *testing.T) {
	m := model{cfg: Config{Eng: engTest(t)}, store: graph.NewStore(), width: 100, height: 30}

	// L'approbateur envoie une demande ; la modale doit s'afficher.
	reply := make(chan bool, 1)
	m2, _ := m.Update(approvalMsg{
		dr:    agent.DryRun{Action: "sqli_probe", Category: "exploitation", Targets: []string{"10.0.0.10"}, Command: []string{"sqlmap", "-u", "x"}},
		reply: reply,
	})
	m = m2.(model)
	if m.pending == nil {
		t.Fatal("la modale d'approbation devrait être active")
	}
	if !strings.Contains(m.View(), "VALIDATION REQUISE") {
		t.Error("la vue devrait afficher la modale d'approbation")
	}

	// Appui sur 'y' => la décision true revient par le canal, la modale se ferme.
	m3, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	m = m3.(model)
	select {
	case got := <-reply:
		if !got {
			t.Error("attendu une approbation (true)")
		}
	default:
		t.Error("aucune décision envoyée sur le canal")
	}
	if m.pending != nil {
		t.Error("la modale devrait être fermée après décision")
	}
}

func TestModelRefus(t *testing.T) {
	m := model{cfg: Config{Eng: engTest(t)}, store: graph.NewStore(), width: 100, height: 30}
	reply := make(chan bool, 1)
	m2, _ := m.Update(approvalMsg{dr: agent.DryRun{Action: "sqli_probe"}, reply: reply})
	m = m2.(model)

	m3, _ := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = m3.(model)
	select {
	case got := <-reply:
		if got {
			t.Error("Échap devait refuser (false)")
		}
	default:
		t.Error("aucune décision envoyée")
	}
}

// verifieLargeur échoue si une ligne de la vue dépasse le terminal, qui la couperait.
func verifieLargeur(t *testing.T, m model) {
	t.Helper()
	for _, l := range strings.Split(m.View(), "\n") {
		if n := lipgloss.Width(l); n > m.width {
			t.Errorf("largeur %d : ligne de %d colonnes : %q", m.width, n, l)
		}
	}
}

// L'opérateur doit pouvoir lire en entier ce qu'il approuve.
func TestModaleTientDansLeTerminal(t *testing.T) {
	dr := agent.DryRun{
		Action: "sqli_probe", Category: "exploitation", Targets: []string{"10.0.0.10"},
		Command:   []string{"outil", "--url", "http://10.0.0.10:3000/", strings.Repeat("a", 80), "--dernier"},
		Rationale: "Confirmer de façon non destructive une faille découverte automatiquement ; ne jamais extraire ni altérer de données.",
	}
	for _, w := range []int{60, 80, 112, 200} {
		m := model{cfg: Config{Eng: engTest(t)}, store: graph.NewStore(), width: w, height: 30, pending: &dr}
		verifieLargeur(t, m)
		v := m.View()
		for _, mot := range append(strings.Fields(dr.Rationale), "refuser") {
			if !strings.Contains(v, mot) {
				t.Errorf("largeur %d : %q manquant", w, mot)
			}
		}
		if !strings.Contains(strings.Join(strings.Fields(strings.ReplaceAll(v, "║", "")), ""), "--dernier") {
			t.Errorf("largeur %d : commande incomplète", w)
		}
	}
}

func TestHypotheseSignalee(t *testing.T) {
	store := graph.NewStore()
	store.MergeFindings([]graph.Finding{
		{Host: "10.0.0.10", Port: 3000, Title: "Supposition du modèle", Severity: "medium", Provenance: graph.ProvHypothesis},
		{Host: "10.0.0.10", Port: 3000, Title: "Relevé par un outil", Severity: "medium", Provenance: graph.ProvTool},
	})
	m := model{cfg: Config{Eng: engTest(t)}, store: store, width: 112, height: 30}
	m2, _ := m.Update(refreshMsg{})
	for _, l := range strings.Split(m2.(model).View(), "\n") {
		if strings.Contains(l, "Supposition") && !strings.Contains(l, "hypothèse") {
			t.Errorf("hypothèse non signalée : %q", l)
		}
		if strings.Contains(l, "Relevé") && strings.Contains(l, "hypothèse") {
			t.Errorf("résultat d'outil présenté comme hypothèse : %q", l)
		}
	}
}

func TestFinDeMissionTientDansLeTerminal(t *testing.T) {
	m := model{
		cfg: Config{Eng: engTest(t)}, store: graph.NewStore(), width: 112, height: 30, done: true,
		reports: []string{"reports/report.md", "reports/report.json", "reports/report.html"}, rootHash: strings.Repeat("a", 64),
	}
	verifieLargeur(t, m)
	for _, attendu := range []string{m.rootHash, "reports/report.html", "q : quitter"} {
		if !strings.Contains(m.View(), attendu) {
			t.Errorf("%q manquant", attendu)
		}
	}
}
