// Package cvedb est une base CVE hors ligne : un fichier local, construit à partir
// des flux publics du NVD (voir cmd/ariacve), qui dit quelles versions de quels
// logiciels sont touchées par une CVE. Aucun appel réseau pendant une mission.
//
// Le parti pris est la prudence : toute situation ambiguë (version illisible,
// configuration conditionnelle, plage sans borne haute) donne « non établi ».
package cvedb

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const formatCourant = "aria-cvedb/1"

// Entete est la première ligne du fichier.
type Entete struct {
	Format string `json:"format"`
	Date   string `json:"date"` // date des données NVD (AAAA-MM-JJ)
}

// Entree associe une CVE aux plages de versions touchées.
type Entree struct {
	ID     string  `json:"id"`
	Plages []Plage `json:"plages"`
}

// Plage décrit soit une version exacte, soit un intervalle.
type Plage struct {
	Editeur string `json:"e"`
	Produit string `json:"p"`
	Exacte  string `json:"v,omitempty"`
	// ToutPatch : la version exacte est touchée quel que soit son « pN ».
	ToutPatch bool   `json:"tp,omitempty"`
	DebutInc  string `json:"di,omitempty"`
	DebutExc  string `json:"de,omitempty"`
	FinInc    string `json:"fi,omitempty"`
	FinExc    string `json:"fe,omitempty"`
}

// contient indique si ver est établie comme touchée par la plage.
func (p Plage) contient(ver string) bool {
	if p.Exacte != "" {
		if c, ok := comparer(ver, p.Exacte); ok {
			return c == 0
		}
		v, okv := analyser(ver)
		x, okx := analyser(p.Exacte)
		if !p.ToutPatch || !okv || !okx || v.genre != patch || x.genre != sansSuffixe {
			return false
		}
		v.genre = sansSuffixe
		return fmt.Sprint(v.nums) == fmt.Sprint(x.nums)
	}
	if p.FinInc == "" && p.FinExc == "" {
		return false
	}
	respecte := func(borne string, test func(int) bool) bool {
		if borne == "" {
			return true
		}
		c, ok := comparer(ver, borne)
		return ok && test(c)
	}
	return respecte(p.DebutInc, func(c int) bool { return c >= 0 }) &&
		respecte(p.DebutExc, func(c int) bool { return c > 0 }) &&
		respecte(p.FinInc, func(c int) bool { return c <= 0 }) &&
		respecte(p.FinExc, func(c int) bool { return c < 0 })
}

// Touche indique si le logiciel désigné par un CPE de nmap est touché par la CVE.
func (e Entree) Touche(cpe string) bool {
	prod, ver, ok := lireCPE22(cpe)
	if !ok {
		return false
	}
	for _, p := range e.Plages {
		if normaliser(p.Editeur, p.Produit) == prod && p.contient(ver) {
			return true
		}
	}
	return false
}

// DB désigne une base sur disque. Les entrées sont lues à la demande : une base
// complète est volumineuse et une mission ne cite que quelques CVE.
type DB struct {
	chemin string
	entete Entete
}

// Open vérifie que le fichier est une base lisible, pour échouer au démarrage plutôt
// qu'en fin de mission.
func Open(chemin string) (*DB, error) {
	db := &DB{chemin: chemin}
	err := db.lire(func(dec *json.Decoder) error { return nil })
	if err != nil {
		return nil, err
	}
	return db, nil
}

// Date renvoie la date des données.
func (db *DB) Date() string { return db.entete.Date }

// Chercher renvoie les entrées des CVE demandées ; une CVE inconnue est absente.
func (db *DB) Chercher(ids []string) (map[string]Entree, error) {
	voulus := make(map[string]bool, len(ids))
	for _, id := range ids {
		voulus[strings.ToUpper(id)] = true
	}
	trouves := map[string]Entree{}
	if len(voulus) == 0 {
		return trouves, nil
	}
	err := db.lire(func(dec *json.Decoder) error {
		// Lecture jusqu'au bout, même si tout est trouvé : c'est ce qui fait vérifier
		// la somme de contrôle gzip.
		for {
			var e Entree
			if err := dec.Decode(&e); errors.Is(err, io.EOF) {
				return nil
			} else if err != nil {
				return err
			}
			if voulus[e.ID] {
				trouves[e.ID] = e
			}
		}
	})
	return trouves, err
}

func (db *DB) lire(corps func(*json.Decoder) error) error {
	f, err := os.Open(db.chemin)
	if err != nil {
		return fmt.Errorf("base CVE : %w", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(bufio.NewReader(f))
	if err != nil {
		return fmt.Errorf("base CVE %s : %w", db.chemin, err)
	}
	defer gz.Close()
	dec := json.NewDecoder(gz)
	if err := dec.Decode(&db.entete); err != nil {
		return fmt.Errorf("base CVE %s : en-tête illisible : %w", db.chemin, err)
	}
	if db.entete.Format != formatCourant {
		return fmt.Errorf("base CVE %s : format %q inconnu (attendu %q)", db.chemin, db.entete.Format, formatCourant)
	}
	if err := corps(dec); err != nil {
		return fmt.Errorf("base CVE %s : %w", db.chemin, err)
	}
	return nil
}
