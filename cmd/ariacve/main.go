// Command ariacve construit la base CVE hors ligne d'ARIA à partir de flux NVD 2.0
// déjà téléchargés. Il ne fait aucun appel réseau.
//
//	go run ./cmd/ariacve -out data/cve.jsonl.gz data/nvdcve-2.0-*.json.gz
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Tag59/aria/internal/cvedb"
)

func main() {
	out := flag.String("out", "", "fichier de base à écrire (obligatoire)")
	flag.Parse()
	if *out == "" || flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage : ariacve -out <base.jsonl.gz> <flux NVD 2.0>...")
		os.Exit(2)
	}
	n, date, err := construire(*out, flag.Args())
	if err != nil {
		fmt.Fprintf(os.Stderr, "ariacve : %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("%s : %d CVE, données NVD du %s\n", *out, n, date)
}

// construire importe les flux et remplace la base de façon atomique : un échec laisse
// la base précédente intacte.
func construire(out string, flux []string) (n int, date string, err error) {
	var entrees []cvedb.Entree
	for _, chemin := range flux {
		f, err := os.Open(chemin)
		if err != nil {
			return 0, "", err
		}
		es, d, err := cvedb.Importer(f)
		f.Close()
		if err != nil {
			return 0, "", fmt.Errorf("%s : %w", chemin, err)
		}
		entrees = append(entrees, es...)
		// La plus ancienne date : la base n'est pas plus fraîche que son pire flux.
		if date == "" || d < date {
			date = d
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(out), ".ariacve-*")
	if err != nil {
		return 0, "", err
	}
	defer os.Remove(tmp.Name())
	if err := cvedb.Ecrire(tmp, date, entrees); err != nil {
		tmp.Close()
		return 0, "", err
	}
	if err := tmp.Close(); err != nil {
		return 0, "", err
	}
	return len(entrees), date, os.Rename(tmp.Name(), out)
}
