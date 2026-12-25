// Command ariaegw est la passerelle d'egress d'ARIA : un proxy HTTP(S) dont la
// seule politique est le périmètre de l'engagement. Les conteneurs d'outils (nuclei,
// sqlmap) sortent par lui ; toute cible — et toute IP résolue — hors périmètre est
// refusée. Il réutilise engagement.InScope : même source de vérité que le reste
// d'ARIA.
//
// Déployé dans le conteneur passerelle (voir docker/egw.Dockerfile), attaché à la
// fois au réseau isolé des outils et au réseau de sortie.
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/Tag59/aria/internal/egress"
	"github.com/Tag59/aria/internal/engagement"
)

func main() {
	engPath := os.Getenv("ARIA_ENGAGEMENT")
	addr := os.Getenv("ARIA_EGW_ADDR")
	if addr == "" {
		addr = ":8888"
	}
	for i := 1; i < len(os.Args)-1; i++ {
		switch os.Args[i] {
		case "-engagement":
			engPath = os.Args[i+1]
		case "-addr":
			addr = os.Args[i+1]
		}
	}
	if engPath == "" {
		fmt.Fprintln(os.Stderr, "ariaegw : -engagement <engagement.yaml> (ou ARIA_ENGAGEMENT) est obligatoire")
		os.Exit(2)
	}

	h, err := buildHandler(engPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ariaegw : %v\n", err)
		os.Exit(1)
	}
	log.Printf("ariaegw : proxy d'egress scopé à l'écoute sur %s", addr)
	if err := http.ListenAndServe(addr, h); err != nil {
		fmt.Fprintf(os.Stderr, "ariaegw : %v\n", err)
		os.Exit(1)
	}
}

// buildHandler charge l'engagement (validé) et construit le proxy d'egress.
func buildHandler(engPath string) (http.Handler, error) {
	eng, err := engagement.Load(engPath)
	if err != nil {
		return nil, err
	}
	return egress.NewProxy(eng, nil), nil
}
