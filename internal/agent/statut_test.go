package agent

import (
	"context"
	"testing"

	"github.com/Tag59/aria/internal/engagement"
	"github.com/Tag59/aria/internal/graph"
	"github.com/Tag59/aria/internal/sandbox"
	"github.com/Tag59/aria/internal/tools"
)

type runnerResultat struct{ res sandbox.Result }

func (runnerResultat) Available(context.Context) error { return nil }
func (r runnerResultat) Run(context.Context, sandbox.Spec) (sandbox.Result, error) {
	return r.res, nil
}

// De bout en bout : l'abandon signalé par nuclei devient un échec malgré le code 0.
func TestExecutePlaybook_CibleAbandonnee(t *testing.T) {
	reg := tools.NewRegistry()
	_ = reg.Register(tools.NewNucleiScan("", sandbox.NetworkPolicy{}))
	res := sandbox.Result{Stderr: []byte("[INF] Skipped 10.0.0.5:3000 from target list as found unresponsive permanently")}
	exec := NewExecutor(reg, engagementScope(t, "10.0.0.0/24"), runnerResultat{res}, AutoDeny{})
	steps, err := exec.ExecutePlaybook(context.Background(), graph.NewStore(), hostHTTP(), playbookExec())
	if err != nil {
		t.Fatal(err)
	}
	if !steps[0].Echec() {
		t.Errorf("statut = %q, échec attendu", steps[0].Status)
	}
}

// Un outil tué ou en erreur ne doit jamais passer pour un scan réussi : sinon
// « aucun finding » se lit comme « aucune vulnérabilité ».
func TestExecutePlaybook_StatutEchec(t *testing.T) {
	cas := []struct {
		nom    string
		res    sandbox.Result
		statut string
	}{
		{"succès", sandbox.Result{}, "exécuté"},
		{"tué (mémoire)", sandbox.Result{ExitCode: 137}, "échec (code 137, tué : mémoire insuffisante ?)"},
		{"erreur", sandbox.Result{ExitCode: 2}, "échec (code 2)"},
		{"délai", sandbox.Result{ExitCode: -1, TimedOut: true}, "échec (délai dépassé, résultats partiels)"},
	}
	for _, c := range cas {
		t.Run(c.nom, func(t *testing.T) {
			reg := tools.NewRegistry()
			_ = reg.Register(fakeTool{nom: "nuclei_scan", cat: engagement.CatVulnScan,
				findings: []graph.Finding{{Host: "10.0.0.5", Title: "XSS"}}})
			store := graph.NewStore()
			exec := NewExecutor(reg, engagementScope(t, "10.0.0.0/24"), runnerResultat{c.res}, AutoDeny{})
			steps, err := exec.ExecutePlaybook(context.Background(), store, hostHTTP(), playbookExec())
			if err != nil {
				t.Fatal(err)
			}
			if steps[0].Status != c.statut {
				t.Errorf("statut = %q, attendu %q", steps[0].Status, c.statut)
			}
			// Les résultats partiels restent utiles : ils sont conservés.
			if store.Summary().Findings != 1 {
				t.Errorf("finding partiel perdu")
			}
		})
	}
}
