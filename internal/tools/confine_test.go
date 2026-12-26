package tools

import (
	"errors"
	"net"
	"testing"

	"github.com/Tag59/aria/internal/engagement"
	"github.com/Tag59/aria/internal/sandbox"
)

func TestConfineTargets(t *testing.T) {
	eng, err := engagement.ParseAndValidate([]byte(`
name: t
authorization: {reference: r, authorized_by: a, signed: true, valid_from: "2026-01-01", valid_until: "2099-12-31"}
scope: {in: ["10.0.0.0/24", "*.lab"], out: ["10.0.0.9"]}
rules_of_engagement: {allowed_categories: [recon]}
`))
	if err != nil {
		t.Fatal(err)
	}
	dns := map[string][]net.IP{
		"ok.lab":     {net.ParseIP("10.0.0.5")},
		"mixte.lab":  {net.ParseIP("10.0.0.5"), net.ParseIP("203.0.113.1")},
		"exclu.lab":  {net.ParseIP("10.0.0.9")},
		"dehors.lab": {net.ParseIP("203.0.113.1")},
		"vide.lab":   {},
	}
	resolve := func(h string) ([]net.IP, error) {
		if ips, ok := dns[h]; ok {
			return ips, nil
		}
		return nil, errors.New("inconnu")
	}
	reseau := sandbox.NetworkPolicy{Mode: sandbox.NetIsolated, NetworkName: "aria-lab"}
	for cible, attendu := range map[string]string{
		"10.0.0.5": "10.0.0.5", "ok.lab": "10.0.0.5",
		"mixte.lab": "", "exclu.lab": "", "dehors.lab": "", "vide.lab": "", "absent.lab": "",
	} {
		inv := Invocation{Targets: []string{cible}, Spec: sandbox.Spec{Network: reseau}}
		err := ConfineTargets(eng, &inv, resolve)
		if (err == nil) != (attendu != "") {
			t.Errorf("%s : err=%v", cible, err)
			continue
		}
		if err == nil && (len(inv.Spec.Allow) != 1 || inv.Spec.Allow[0].IP.String() != attendu) {
			t.Errorf("%s : %v", cible, inv.Spec.Allow)
		}
	}

	// Derrière la passerelle, c'est elle qui résout et contrôle.
	reseau.Internal = true
	inv := Invocation{Targets: []string{"absent.lab"}, Spec: sandbox.Spec{Network: reseau}}
	if err := ConfineTargets(eng, &inv, resolve); err != nil || inv.Spec.Allow != nil {
		t.Errorf("réseau interne : %v, %v", err, inv.Spec.Allow)
	}
}
