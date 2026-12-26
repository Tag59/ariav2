package tools

import (
	"slices"
	"testing"

	"github.com/Tag59/aria/internal/sandbox"
)

// nuclei sort en code 0 quand il abandonne une cible injoignable. Les messages
// ci-dessous sont ceux du vrai nuclei.
func TestNucleiIncomplet(t *testing.T) {
	n := NewNucleiScan("", sandbox.NetworkPolicy{})
	inv, err := n.Prepare(map[string]any{"target": "172.19.0.4", "port": 8000})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(inv.Spec.Argv, "-silent") {
		t.Error("-silent masque le message d'abandon")
	}
	cas := []struct {
		nom, stderr string
		incomplet   bool
	}{
		{"cible abandonnée", `[INF] Skipped 172.19.0.4:8000 from target list as found unresponsive permanently: cause="i/o timeout" address=172.19.0.4:8000`, true},
		{"autre port de la cible", `[INF] Skipped 172.19.0.4:5814 from target list as found unresponsive permanently: cause="port closed or filtered"`, false},
		{"port préfixe", `[INF] Skipped 172.19.0.4:80001 from target list as found unresponsive permanently`, false},
		{"scan normal", "[INF] Scan completed in 1m. 9 matches found.", false},
	}
	for _, c := range cas {
		if got := Incomplet(n, inv, sandbox.Result{Stderr: []byte(c.stderr)}); (got != "") != c.incomplet {
			t.Errorf("%s : %q", c.nom, got)
		}
	}
	// Un outil sans contrôle d'achèvement est réputé complet.
	if got := Incomplet(NewPortScan("", sandbox.NetworkPolicy{}), inv, sandbox.Result{}); got != "" {
		t.Errorf("port_scan : %q", got)
	}
}
