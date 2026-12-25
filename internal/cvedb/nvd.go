package cvedb

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"slices"
)

// Sous-ensemble utile du format NVD 2.0 (identique pour l'API et les flux annuels).
type fluxNVD struct {
	Timestamp       string `json:"timestamp"`
	Vulnerabilities []struct {
		CVE cveNVD `json:"cve"`
	} `json:"vulnerabilities"`
}

type cveNVD struct {
	ID             string `json:"id"`
	VulnStatus     string `json:"vulnStatus"`
	Configurations []struct {
		Operator string `json:"operator"`
		Negate   bool   `json:"negate"`
		Nodes    []struct {
			Operator string     `json:"operator"`
			Negate   bool       `json:"negate"`
			CPEMatch []matchNVD `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
}

type matchNVD struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

// plage convertit un critère NVD ; false s'il ne permet pas de conclure depuis la
// seule version d'un logiciel.
func (m matchNVD) plage() (Plage, bool) {
	c, ok := lireCPE23(m.Criteria)
	if !ok || !m.Vulnerable || c[0] != "a" {
		return Plage{}, false
	}
	// Édition, langue, système ou matériel cible imposés : nmap ne les établit pas.
	for _, champ := range c[5:] {
		if champ != "*" && champ != "-" {
			return Plage{}, false
		}
	}
	p := Plage{Editeur: c[1], Produit: c[2],
		DebutInc: m.VersionStartIncluding, DebutExc: m.VersionStartExcluding,
		FinInc: m.VersionEndIncluding, FinExc: m.VersionEndExcluding}
	ver, update := c[3], c[4]
	if ver == "*" || ver == "-" {
		// « Toutes les versions » sans borne haute est trop souvent une fiche
		// incomplète pour établir quoi que ce soit.
		return p, p.FinInc != "" || p.FinExc != ""
	}
	p.Exacte = ver
	switch update {
	case "*":
		p.ToutPatch = true
	case "-":
	default:
		p.Exacte += "-" + update
	}
	return p, true
}

// Importer lit un flux NVD 2.0 (JSON, compressé ou non) et renvoie ses entrées
// exploitables ainsi que la date des données.
func Importer(r io.Reader) ([]Entree, string, error) {
	br := bufio.NewReader(r)
	if magie, _ := br.Peek(2); bytes.Equal(magie, []byte{0x1f, 0x8b}) {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, "", err
		}
		defer gz.Close()
		br = bufio.NewReader(gz)
	}
	var flux fluxNVD
	if err := json.NewDecoder(br).Decode(&flux); err != nil {
		return nil, "", fmt.Errorf("flux NVD illisible : %w", err)
	}
	if len(flux.Timestamp) < 10 || flux.Vulnerabilities == nil {
		return nil, "", fmt.Errorf("flux NVD 2.0 attendu (champs timestamp et vulnerabilities)")
	}
	var out []Entree
	for _, v := range flux.Vulnerabilities {
		if v.CVE.VulnStatus == "Rejected" {
			continue
		}
		e := Entree{ID: v.CVE.ID}
		for _, cfg := range v.CVE.Configurations {
			// Un ET entre plusieurs nœuds (logiciel + plateforme) ou une négation
			// exprime une condition que la version seule ne vérifie pas.
			if cfg.Negate || len(cfg.Nodes) != 1 {
				continue
			}
			n := cfg.Nodes[0]
			if n.Negate || (n.Operator == "AND" && len(n.CPEMatch) > 1) {
				continue
			}
			for _, m := range n.CPEMatch {
				if p, ok := m.plage(); ok && !slices.Contains(e.Plages, p) {
					e.Plages = append(e.Plages, p)
				}
			}
		}
		if len(e.Plages) > 0 {
			out = append(out, e)
		}
	}
	return out, flux.Timestamp[:10], nil
}

// Ecrire produit le fichier de base compressé.
func Ecrire(w io.Writer, date string, entrees []Entree) error {
	gz := gzip.NewWriter(w)
	enc := json.NewEncoder(gz)
	if err := enc.Encode(Entete{Format: formatCourant, Date: date}); err != nil {
		return err
	}
	for _, e := range entrees {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	return gz.Close()
}
