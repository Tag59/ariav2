package agent

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Tag59/aria/internal/cvedb"
	"github.com/Tag59/aria/internal/graph"
)

// paquetDistribRE repère un logiciel empaqueté par une distribution. Celle-ci
// rétroporte les correctifs sans changer la version amont : « OpenSSH 8.2p1 Ubuntu »
// peut être corrigé tout en restant dans la plage touchée.
var paquetDistribRE = regexp.MustCompile(`(?i)ubuntu|debian|raspbian|red ?hat|centos|fedora|suse|amazon|alma|rocky|alpine|gentoo|[+~-]deb\d|\.el\d`)

func paquetDistribution(s graph.Service) bool {
	return paquetDistribRE.MatchString(strings.Join(append([]string{s.Version, s.Extra}, s.CPEs...), " "))
}

// baseCVE corrobore une hypothèse quand la CVE citée touche, d'après le NVD, la
// version exacte du service observé par nmap. Elle établit la version, pas
// l'exploitabilité.
type baseCVE struct {
	date    string
	entrees map[string]cvedb.Entree
}

// NewCVEBase charge les entrées des CVE citées par les hypothèses du store.
func NewCVEBase(store *graph.Store, db *cvedb.DB) (Verifier, error) {
	var ids []string
	for _, f := range store.Findings() {
		if f.Provenance == graph.ProvHypothesis {
			ids = append(ids, cvesDe(f)...)
		}
	}
	entrees, err := db.Chercher(ids)
	if err != nil {
		return nil, err
	}
	return &baseCVE{date: db.Date(), entrees: entrees}, nil
}

func (b *baseCVE) Verify(h graph.Host, f graph.Finding) (bool, string) {
	for _, id := range cvesDe(f) {
		e, ok := b.entrees[id]
		if !ok {
			continue
		}
		for _, s := range h.Services {
			if (f.Port != 0 && f.Port != s.Port) || paquetDistribution(s) {
				continue
			}
			for _, cpe := range s.CPEs {
				if e.Touche(cpe) {
					return true, fmt.Sprintf("base CVE (%s : version touchée d'après le NVD du %s, exploitabilité non testée)", id, b.date)
				}
			}
		}
	}
	return false, ""
}

// ReconcileAvecBase réconcilie avec nuclei et, si db est fournie, avec la base CVE.
// Une base illisible n'empêche pas la réconciliation : l'erreur est renvoyée après.
func ReconcileAvecBase(store *graph.Store, db *cvedb.DB) error {
	verifiers := []Verifier{NewNucleiCorrelation(store)}
	var err error
	if db != nil {
		var v Verifier
		if v, err = NewCVEBase(store, db); err == nil {
			verifiers = append(verifiers, v)
		}
	}
	Reconcile(store, verifiers...)
	return err
}
