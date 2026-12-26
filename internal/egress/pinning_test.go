package egress_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Tag59/aria/internal/egress"
	"github.com/Tag59/aria/internal/engagement"
)

// montePasserelle démarre une cible locale et un proxy dont le résolveur associe
// « web.lab » à 127.0.0.1. Ce nom n'existe pas dans le DNS du système : la requête
// n'aboutit que si le proxy se connecte à l'IP qu'il a lui-même vérifiée.
func montePasserelle(t *testing.T) (proxyURL *url.URL, port string) {
	t.Helper()
	const yml = `
name: t
authorization: {reference: r, authorized_by: a, signed: true, valid_from: "2026-01-01", valid_until: "2026-12-31"}
scope: {in: ["127.0.0.1", "web.lab"]}
rules_of_engagement: {allowed_categories: [recon]}
`
	eng, err := engagement.ParseAndValidate([]byte(yml))
	if err != nil {
		t.Fatalf("engagement : %v", err)
	}
	cible := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "host=%s", r.Host)
	}))
	t.Cleanup(cible.Close)
	_, port, _ = net.SplitHostPort(cible.Listener.Addr().String())

	resolve := func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("127.0.0.1")}, nil }
	px := httptest.NewServer(egress.NewProxy(eng, resolve))
	t.Cleanup(px.Close)
	proxyURL, _ = url.Parse(px.URL)
	return proxyURL, port
}

// HTTP : la connexion vise l'IP vérifiée (pas de seconde résolution DNS), et
// l'en-tête Host d'origine est conservé.
func TestProxy_HTTPSeConnecteALIPVerifiee(t *testing.T) {
	proxyURL, port := montePasserelle(t)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	resp, err := client.Get("http://web.lab:" + port + "/")
	if err != nil {
		t.Fatalf("Get : %v", err)
	}
	defer resp.Body.Close()
	corps, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(corps) != "host=web.lab:"+port {
		t.Fatalf("obtenu %d %q", resp.StatusCode, corps)
	}
}

// CONNECT : même garantie pour les tunnels HTTPS.
func TestProxy_ConnectSeConnecteALIPVerifiee(t *testing.T) {
	proxyURL, port := montePasserelle(t)
	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatalf("Dial : %v", err)
	}
	defer conn.Close()

	fmt.Fprintf(conn, "CONNECT web.lab:%s HTTP/1.1\r\nHost: web.lab:%s\r\n\r\n", port, port)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("ReadResponse : %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("attendu 200, obtenu %d", resp.StatusCode)
	}
}

// Un corps de taille connue doit arriver avec son Content-Length : le relayer en
// « chunked » fausserait les tests d'injection sur les serveurs qui le refusent.
func TestProxy_ConserveContentLength(t *testing.T) {
	eng, err := engagement.ParseAndValidate([]byte(`
name: t
authorization: {reference: r, authorized_by: a, signed: true, valid_from: "2026-01-01", valid_until: "2026-12-31"}
scope: {in: ["127.0.0.1"]}
rules_of_engagement: {allowed_categories: [recon]}
`))
	if err != nil {
		t.Fatal(err)
	}
	cible := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%d %v", r.ContentLength, r.TransferEncoding)
	}))
	defer cible.Close()
	px := httptest.NewServer(egress.NewProxy(eng, nil))
	defer px.Close()
	proxyURL, _ := url.Parse(px.URL)

	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Post(cible.URL, "text/plain", strings.NewReader("abc"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if corps, _ := io.ReadAll(resp.Body); string(corps) != "3 []" {
		t.Fatalf("obtenu %q", corps)
	}
}

// La bibliothèque rawhttp de nuclei lit 5 octets de plus après la ligne d'état, sans
// limite de temps. Une réponse sans en-tête n'en offre que 2 (la ligne vide) : chaque
// requête brute bloquait alors un emplacement de nuclei pour toujours.
func TestProxy_ConnectNeBloquePasRawhttp(t *testing.T) {
	proxyURL, port := montePasserelle(t)
	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))

	// Comme rawhttp : pas d'en-tête Host.
	fmt.Fprintf(conn, "CONNECT 127.0.0.1:%s HTTP/1.1\r\n\r\n", port)
	r := bufio.NewReader(conn)
	if l, err := r.ReadString('\n'); err != nil || !strings.Contains(l, " 200 ") {
		t.Fatalf("ligne d'état : %q, %v", l, err)
	}
	if _, err := r.Peek(5); err != nil {
		t.Fatalf("rawhttp resterait bloqué ici : %v", err)
	}
	for l := ""; l != "\r\n"; {
		if l, err = r.ReadString('\n'); err != nil {
			t.Fatalf("fin des en-têtes : %v", err)
		}
	}

	// Le tunnel reste transparent : le premier octet reçu vient de la cible.
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: cible\r\n\r\n")
	resp, err := http.ReadResponse(r, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("réponse à travers le tunnel : %v, %v", resp, err)
	}
	resp.Body.Close()
}
