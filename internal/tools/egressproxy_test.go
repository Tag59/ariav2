package tools

import (
	"strings"
	"testing"

	"github.com/Tag59/aria/internal/sandbox"
)

func envContient(env []string, cle string) bool {
	for _, e := range env {
		if e == cle {
			return true
		}
	}
	return false
}

// Quand un proxy d'egress est configuré, nuclei doit sortir par lui (-proxy + env).
func TestNucleiPrepare_InjecteProxy(t *testing.T) {
	ns := NewNucleiScan("", sandbox.NetworkPolicy{Mode: sandbox.NetIsolated, NetworkName: "aria-internal"})
	ns.SetEgressProxy("http://egw:8888")
	inv, err := ns.Prepare(map[string]any{"target": "10.0.0.10"})
	if err != nil {
		t.Fatalf("Prepare : %v", err)
	}
	if !strings.Contains(strings.Join(inv.Spec.Argv, " "), "-proxy http://egw:8888") {
		t.Errorf("nuclei : -proxy absent de l'argv : %v", inv.Spec.Argv)
	}
	if !envContient(inv.Spec.Env, "HTTP_PROXY=http://egw:8888") || !envContient(inv.Spec.Env, "HTTPS_PROXY=http://egw:8888") {
		t.Errorf("nuclei : variables proxy absentes de l'env : %v", inv.Spec.Env)
	}
}

// Idem pour sqlmap (--proxy).
func TestSQLiPrepare_InjecteProxy(t *testing.T) {
	s := NewSQLiProbe("", sandbox.NetworkPolicy{Mode: sandbox.NetIsolated, NetworkName: "aria-internal"})
	s.SetEgressProxy("http://egw:8888")
	inv, err := s.Prepare(map[string]any{"target": "10.0.0.10"})
	if err != nil {
		t.Fatalf("Prepare : %v", err)
	}
	if !strings.Contains(strings.Join(inv.Spec.Argv, " "), "--proxy=http://egw:8888") {
		t.Errorf("sqlmap : --proxy absent de l'argv : %v", inv.Spec.Argv)
	}
}
