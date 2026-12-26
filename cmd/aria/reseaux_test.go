package main

import (
	"testing"

	"github.com/Tag59/aria/internal/sandbox"
)

// Avec une passerelle, nmap reste sur le réseau de la cible et les outils HTTP
// passent sur le réseau interne : un réseau unique rendait nmap aveugle.
func TestPolitiquesReseau_SepareScanEtHTTP(t *testing.T) {
	scan, web, err := politiquesReseau("aria-lab", "http://aria-egw:8888", "aria-internal")
	if err != nil {
		t.Fatalf("politiquesReseau : %v", err)
	}
	if scan.NetworkName != "aria-lab" || web.NetworkName != "aria-internal" {
		t.Fatalf("scan=%+v web=%+v", scan, web)
	}
	// Seul le réseau de la passerelle dispense du gardien.
	if scan.Internal || !web.Internal {
		t.Fatalf("scan=%+v web=%+v", scan, web)
	}
}

// Sans passerelle, tous les outils partagent -network (comportement historique).
func TestPolitiquesReseau_SansPasserelle(t *testing.T) {
	scan, web, err := politiquesReseau("aria-lab", "", "aria-internal")
	if err != nil {
		t.Fatalf("politiquesReseau : %v", err)
	}
	if scan != web || scan.NetworkName != "aria-lab" {
		t.Fatalf("scan=%+v web=%+v", scan, web)
	}
}

func TestPolitiquesReseau_SansReseau(t *testing.T) {
	scan, web, err := politiquesReseau("", "", "aria-internal")
	if err != nil {
		t.Fatalf("politiquesReseau : %v", err)
	}
	if scan.Mode != sandbox.NetNone || web.Mode != sandbox.NetNone {
		t.Fatalf("scan=%+v web=%+v", scan, web)
	}
}

// Une passerelle sans réseau dédié, ou sur le réseau de la cible, ne confine rien.
func TestPolitiquesReseau_RefuseConfigNonConfinee(t *testing.T) {
	for _, egressNet := range []string{"", " ", "aria-lab"} {
		if _, _, err := politiquesReseau("aria-lab", "http://aria-egw:8888", egressNet); err == nil {
			t.Errorf("egressNetwork=%q : erreur attendue", egressNet)
		}
	}
}
