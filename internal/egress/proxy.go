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
	"context"
	"errors"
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

// dialTimeout borne l'établissement de chaque connexion sortante.
const dialTimeout = 10 * time.Second

// errHorsScope signale une destination refusée par le périmètre.
var errHorsScope = errors.New("cible hors périmètre autorisé")

type proxy struct {
	scope     InScoper
	resolve   Resolver
	transport *http.Transport
	pannes    pannes
}

// NewProxy construit le handler proxy. Si resolve est nil, net.LookupIP est utilisé.
func NewProxy(scope InScoper, resolve Resolver) http.Handler {
	if resolve == nil {
		resolve = func(h string) ([]net.IP, error) { return net.LookupIP(h) }
	}
	p := &proxy{scope: scope, resolve: resolve, pannes: pannes{pause: pausePanne}}
	p.transport = &http.Transport{
		// Pas de Proxy : la passerelle est le point de sortie, elle ne doit pas être
		// détournée par une variable d'environnement.
		DialContext:        p.dial,
		DisableCompression: true, // réponse relayée telle quelle
		IdleConnTimeout:    30 * time.Second,
	}
	return p
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r)
	if host == "" {
		http.Error(w, "egress : hôte indéterminé", http.StatusBadRequest)
		return
	}
	if _, err := p.vettedIPs(host); err != nil {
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

// vettedIPs applique le périmètre : l'hôte doit être dans le scope, et toutes ses IP
// résolues aussi. Fail-closed à la moindre erreur. Les IP renvoyées sont les seules
// auxquelles il est permis de se connecter.
func (p *proxy) vettedIPs(host string) ([]net.IP, error) {
	if ok, err := p.scope.InScope(host); err != nil || !ok {
		return nil, errHorsScope
	}
	// Si l'hôte est déjà une IP littérale, InScope l'a tranché ; pas besoin de résoudre.
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	ips, err := p.resolve(host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errHorsScope
	}
	for _, ip := range ips {
		if ok, err := p.scope.InScope(ip.String()); err != nil || !ok {
			return nil, errHorsScope
		}
	}
	return ips, nil
}

// dial vérifie addr puis se connecte directement aux IP vérifiées. Composer par nom
// provoquerait une seconde résolution, qu'un DNS hostile pourrait faire pointer hors
// périmètre après le contrôle (DNS rebinding).
func (p *proxy) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := p.vettedIPs(host)
	if err != nil {
		return nil, err
	}
	if p.pannes.enPanne(addr) {
		return nil, errEnPanne
	}
	d := net.Dialer{Timeout: dialTimeout}
	var derniere error
	for _, ip := range ips {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			p.pannes.succes(addr)
			return conn, nil
		}
		derniere = err
	}
	if ctx.Err() == nil { // un client parti ne dit rien de la cible
		p.pannes.echec(addr)
	}
	return nil, derniere
}

func (p *proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	outReq, err := http.NewRequest(r.Method, r.URL.String(), r.Body)
	if err != nil {
		http.Error(w, "egress : requête invalide", http.StatusBadRequest)
		return
	}
	copyHeaders(outReq.Header, r.Header)
	outReq.ContentLength = r.ContentLength // sinon le corps repart en « chunked »
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		log.Printf("egress : cible injoignable %s : %v", r.Host, err)
		reinitialiser(w)
		return
	}
	defer resp.Body.Close()
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func (p *proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	upstream, err := p.dial(r.Context(), "tcp", r.Host)
	if err != nil {
		log.Printf("egress : cible injoignable %s : %v", r.Host, err)
		reinitialiser(w)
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
	// L'en-tête n'est pas décoratif : sans lui, les requêtes brutes de nuclei attendent
	// indéfiniment la suite de la réponse et finissent par figer le scan.
	client.Write([]byte("HTTP/1.1 200 Connection established\r\nProxy-Agent: ariaegw\r\n\r\n"))
	go func() { transfer(upstream, client) }()
	transfer(client, upstream)
}

// reinitialiser coupe brutalement la connexion du client (RST), comme le ferait une
// cible tombée. Un 502 passerait pour une réponse de la cible, et nuclei ne compte pas
// une fermeture propre (EOF) comme une panne : dans les deux cas il continuerait à
// scanner un hôte disparu.
func reinitialiser(w http.ResponseWriter) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		panic(http.ErrAbortHandler)
	}
	client, _, err := hj.Hijack()
	if err != nil {
		panic(http.ErrAbortHandler)
	}
	if tcp, ok := client.(*net.TCPConn); ok {
		tcp.SetLinger(0)
	}
	client.Close()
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
