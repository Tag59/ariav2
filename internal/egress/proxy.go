// Package egress fournit un proxy de sortie dont la seule politique est le
// périmètre de l'engagement : une requête n'est relayée que si son hôte — ET
// chacune de ses IP résolues — passe engagement.InScope. C'est la mise en
// application réseau du scope pour les outils HTTP (nuclei, sqlmap) qui, eux,
// peuvent suivre des liens/redirections hors cible.
//
// Le proxy réutilise InScope : même source de vérité que le reste d'ARIA. En
// l'absence de proxy (réseau du conteneur « internal »), aucun trafic ne sort :
// fail-safe.
package egress

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"
)

// Resolver résout un nom d'hôte en adresses IP. Injectable pour les tests.
type Resolver func(host string) ([]net.IP, error)

// InScoper est la capacité minimale dont le proxy a besoin de l'engagement.
type InScoper interface {
	InScope(target string) (bool, error)
}

type proxy struct {
	scope   InScoper
	resolve Resolver
}

// NewProxy construit le handler proxy. Si resolve est nil, net.LookupIP est utilisé.
func NewProxy(scope InScoper, resolve Resolver) http.Handler {
	if resolve == nil {
		resolve = func(h string) ([]net.IP, error) { return net.LookupIP(h) }
	}
	return &proxy{scope: scope, resolve: resolve}
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r)
	if host == "" {
		http.Error(w, "egress : hôte indéterminé", http.StatusBadRequest)
		return
	}
	if !p.allowed(host) {
		log.Printf("egress : REFUS (hors scope) %s %s", r.Method, host)
		http.Error(w, "egress : cible hors périmètre autorisé", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

// allowed applique le périmètre : l'hôte doit être dans le scope, et toutes ses IP
// résolues aussi (anti-rebinding basique). Fail-closed à la moindre erreur.
func (p *proxy) allowed(host string) bool {
	if ok, err := p.scope.InScope(host); err != nil || !ok {
		return false
	}
	// Si l'hôte est déjà une IP littérale, InScope l'a tranché ; pas besoin de résoudre.
	if net.ParseIP(host) != nil {
		return true
	}
	ips, err := p.resolve(host)
	if err != nil || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if ok, err := p.scope.InScope(ip.String()); err != nil || !ok {
			return false
		}
	}
	return true
}

func (p *proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	outReq, err := http.NewRequest(r.Method, r.URL.String(), r.Body)
	if err != nil {
		http.Error(w, "egress : requête invalide", http.StatusBadRequest)
		return
	}
	copyHeaders(outReq.Header, r.Header)
	resp, err := http.DefaultTransport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("egress : upstream injoignable : %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func (p *proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	upstream, err := net.DialTimeout("tcp", r.Host, 10*time.Second)
	if err != nil {
		http.Error(w, fmt.Sprintf("egress : connexion impossible : %v", err), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "egress : tunneling non supporté", http.StatusInternalServerError)
		upstream.Close()
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		http.Error(w, "egress : hijack impossible", http.StatusInternalServerError)
		upstream.Close()
		return
	}
	client.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	go func() { transfer(upstream, client) }()
	transfer(client, upstream)
}

// transfer recopie src->dst puis ferme les deux extrémités.
func transfer(dst io.WriteCloser, src io.ReadCloser) {
	io.Copy(dst, src)
	dst.Close()
	src.Close()
}

// hostOnly extrait l'hôte (sans port) d'une requête proxy, en CONNECT comme en HTTP.
func hostOnly(r *http.Request) string {
	h := r.Host
	if h == "" {
		h = r.URL.Host
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

func copyHeaders(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}
