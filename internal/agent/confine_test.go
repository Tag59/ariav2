package agent

import (
	"context"
	"testing"

	"github.com/Tag59/aria/internal/graph"
	"github.com/Tag59/aria/internal/sandbox"
	"github.com/Tag59/aria/internal/tools"
)

type runnerCapture struct{ specs []sandbox.Spec }

func (r *runnerCapture) Available(context.Context) error { return nil }
func (r *runnerCapture) Run(_ context.Context, s sandbox.Spec) (sandbox.Result, error) {
	r.specs = append(r.specs, s)
	return sandbox.Result{Stdout: []byte("<nmaprun></nmaprun>")}, nil
}

// Les deux chemins d'exécution doivent limiter le réseau à la cible.
func TestExecution_LimiteeALaCible(t *testing.T) {
	reseau := sandbox.NetworkPolicy{Mode: sandbox.NetIsolated, NetworkName: "aria-lab"}
	eng := engagementScope(t, "10.0.0.0/24")
	verifie := func(chemin string, r *runnerCapture) {
		t.Helper()
		if len(r.specs) == 0 {
			t.Fatalf("%s : rien d'exécuté", chemin)
		}
		for _, s := range r.specs {
			if len(s.Allow) != 1 || s.Allow[0].IP.String() != "10.0.0.5" {
				t.Errorf("%s : destinations = %v", chemin, s.Allow)
			}
		}
	}

	reg := tools.NewRegistry()
	_ = reg.Register(tools.NewNucleiScan("", reseau))
	r := &runnerCapture{}
	if _, err := NewExecutor(reg, eng, r, AutoDeny{}).ExecutePlaybook(context.Background(), graph.NewStore(), hostHTTP(), playbookExec()); err != nil {
		t.Fatal(err)
	}
	verifie("Executor", r)

	reg = tools.NewRegistry()
	_ = reg.Register(tools.NewPortScan("", reseau))
	r = &runnerCapture{}
	llm := &fakeLLM{responses: [][]byte{
		[]byte(`{"action":"port_scan","rationale":"x"}`), []byte(`{"target":"10.0.0.5"}`), []byte(`{"action":"stop","rationale":"fini"}`),
	}}
	if _, err := NewPlanner(llm, reg, eng).RunRecon(context.Background(), graph.NewStore(), r, 2); err != nil {
		t.Fatal(err)
	}
	verifie("Planner", r)
}
