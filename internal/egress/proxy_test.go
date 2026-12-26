package egress_test

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"

	"github.com/Tag59/aria/internal/egress"
	"github.com/Tag59/aria/internal/engagement"
)

func engTest(t *testing.T) *engagement.Engagement {
	t.Helper()
	const yml = `
name: t
authorization: {reference: r, authorized_by: a, signed: true, valid_from: "2026-01-01", valid_until: "2026-12-31"}
scope: {in: ["10.0.0.0/24", "web.lab"]}
rules_of_engagement: {allowed_categories: [recon]}
`
	eng, err := engagement.ParseAndValidate([]byte(yml))
	if err != nil {
		t.Fatalf("engagement : %v", err)
	}
	return eng
}

// Un hôte hors périmètre est refusé (403), sans aucune tentative de sortie.
func TestProxy_RefuseHorsScope(t *testing.T) {
	resolve := func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("1.2.3.4")}, nil }
	h := egress.NewProxy(engTest(t), resolve)

	req := httptest.NewRequest(http.MethodGet, "http://evil.example/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("attendu 403 pour un hôte hors scope, obtenu %d", rec.Code)
	}
}

// Un hôte in-scope par nom mais résolu vers une IP hors scope est refusé (403)
// — garde-fou DNS rebinding basique.
func TestProxy_RefuseIPResolueHorsScope(t *testing.T) {
	resolve := func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil }
	h := egress.NewProxy(engTest(t), resolve)

	req := httptest.NewRequest(http.MethodGet, "http://web.lab/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("attendu 403 pour une IP résolue hors scope, obtenu %d", rec.Code)
	}
}

// Un hôte in-scope passe le contrôle ; la cible étant injoignable, la connexion est
// réinitialisée : ni réponse que l'outil attribuerait à la cible, ni fermeture propre, que
// nuclei ne compte pas comme une panne. http et https (CONNECT) sont concernés.
func TestProxy_CoupeSiCibleInjoignable(t *testing.T) {
	proxyURL, _ := montePasserelle(t)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	// Port 1 de la machine locale : dans le périmètre, mais fermé.
	for _, u := range []string{"http://127.0.0.1:1/", "https://127.0.0.1:1/"} {
		resp, err := client.Get(u)
		if err == nil {
			resp.Body.Close()
			t.Errorf("%s : connexion coupée attendue, obtenu %d", u, resp.StatusCode)
		} else if !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("%s : réinitialisation attendue, obtenu %v", u, err)
		}
	}
}
