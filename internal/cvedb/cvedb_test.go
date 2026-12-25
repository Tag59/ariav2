package cvedb

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComparer(t *testing.T) {
	cas := []struct {
		a, b  string
		ordre int
		ok    bool
	}{
		{"1.18.0", "1.20.1", -1, true},
		{"1.9.0", "1.10.0", -1, true}, // numérique, pas lexical
		{"2.4", "2.4.0", 0, true},
		{"1.0.1f", "1.0.1g", -1, true},
		{"1.0.1", "1.0.1g", -1, true},
		{"1.0.2z", "1.0.2za", -1, true},
		{"2.0-rc1", "2.0", -1, true},
		{"2.0-beta2", "2.0-rc1", -1, true},
		{"9.3p1", "9.3p2", -1, true},
		{"9.2p1", "9.8", -1, true},
		{"9.8p1", "9.8", 0, false}, // indécidable
		{"3.X - 4.X", "4.0", 0, false},
		{"", "1.0", 0, false},
	}
	for _, c := range cas {
		if o, ok := comparer(c.a, c.b); o != c.ordre || ok != c.ok {
			t.Errorf("comparer(%q, %q) = %d %v, attendu %d %v", c.a, c.b, o, ok, c.ordre, c.ok)
		}
		if o, ok := comparer(c.b, c.a); o != -c.ordre || ok != c.ok {
			t.Errorf("comparer(%q, %q) = %d %v : asymétrique", c.b, c.a, o, ok)
		}
	}
}

// ouvrirExtrait importe des fiches NVD réelles (testdata), les écrit et rouvre la base.
func ouvrirExtrait(t *testing.T) *DB {
	t.Helper()
	f, err := os.Open("testdata/nvd-extrait.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	es, date, err := Importer(f)
	if err != nil {
		t.Fatal(err)
	}
	chemin := filepath.Join(t.TempDir(), "cve.jsonl.gz")
	w, err := os.Create(chemin)
	if err != nil {
		t.Fatal(err)
	}
	if err := Ecrire(w, date, es); err != nil {
		t.Fatal(err)
	}
	w.Close()
	db, err := Open(chemin)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestTouche_FichesNVDReelles(t *testing.T) {
	db := ouvrirExtrait(t)
	cas := []struct {
		cve, cpe string
		touche   bool
	}{
		{"CVE-2021-41773", "cpe:/a:apache:http_server:2.4.49", true},
		{"CVE-2021-41773", "cpe:/a:apache:http_server:2.4.50", false},
		{"CVE-2021-41773", "cpe:/a:apache:http_server", false}, // version inconnue
		{"CVE-2021-41773", "cpe:/a:apache:tomcat:2.4.49", false},
		{"CVE-2021-23017", "cpe:/a:igor_sysoev:nginx:1.18.0", true}, // alias nmap -> NVD
		{"CVE-2021-23017", "cpe:/a:igor_sysoev:nginx:1.20.1", false},
		{"CVE-2021-23017", "cpe:/a:igor_sysoev:nginx:0.6.17", false},
		{"CVE-2011-2523", "cpe:/a:vsftpd:vsftpd:2.3.4", true},
		{"CVE-2014-0160", "cpe:/a:openssl:openssl:1.0.1f", true},
		{"CVE-2014-0160", "cpe:/a:openssl:openssl:1.0.1g", false},
		{"CVE-2024-6387", "cpe:/a:openbsd:openssh:9.2p1", true},
		{"CVE-2024-6387", "cpe:/a:openbsd:openssh:8.2p1", false},
		{"CVE-2024-6387", "cpe:/o:canonical:ubuntu_linux:24.04", false},
	}
	for _, c := range cas {
		es, err := db.Chercher([]string{strings.ToLower(c.cve)})
		if err != nil {
			t.Fatal(err)
		}
		e, ok := es[c.cve]
		if !ok {
			t.Fatalf("%s absente de la base", c.cve)
		}
		if got := e.Touche(c.cpe); got != c.touche {
			t.Errorf("%s / %s = %v, attendu %v", c.cve, c.cpe, got, c.touche)
		}
	}
	if db.Date() == "" {
		t.Error("date des données absente")
	}
}

// Les configurations dont la version seule ne décide pas sont écartées.
func TestImporter_EcarteLesCasAmbigus(t *testing.T) {
	fiche := func(statut, cfg string) string {
		return `{"timestamp":"2026-01-02T00:00:00","vulnerabilities":[{"cve":{"id":"CVE-2020-0001","vulnStatus":"` +
			statut + `","configurations":[` + cfg + `]}}]}`
	}
	const v = `{"vulnerable":true,"criteria":"cpe:2.3:a:x:y:1.0:*:*:*:*:*:*:*"}`
	const plateforme = `{"vulnerable":false,"criteria":"cpe:2.3:o:x:os:-:*:*:*:*:*:*:*"}`
	cas := []struct {
		nom, json string
		n         int
	}{
		{"simple", fiche("Analyzed", `{"nodes":[{"operator":"OR","cpeMatch":[`+v+`]}]}`), 1},
		{"rejetée", fiche("Rejected", `{"nodes":[{"operator":"OR","cpeMatch":[`+v+`]}]}`), 0},
		{"ET plateforme", fiche("Analyzed", `{"operator":"AND","nodes":[{"operator":"OR","cpeMatch":[`+v+`]},{"operator":"OR","cpeMatch":[`+plateforme+`]}]}`), 0},
		{"négation", fiche("Analyzed", `{"nodes":[{"operator":"OR","negate":true,"cpeMatch":[`+v+`]}]}`), 0},
		{"sans borne", fiche("Analyzed", `{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"}]}]}`), 0},
		{"système cible", fiche("Analyzed", `{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:x:y:1.0:*:*:*:*:windows:*:*"}]}]}`), 0},
	}
	for _, c := range cas {
		t.Run(c.nom, func(t *testing.T) {
			es, _, err := Importer(strings.NewReader(c.json))
			if err != nil || len(es) != c.n {
				t.Fatalf("%d entrée(s), err=%v, attendu %d", len(es), err, c.n)
			}
		})
	}
	if _, _, err := Importer(strings.NewReader(`{"autre":1}`)); err == nil {
		t.Error("un JSON qui n'est pas un flux NVD doit être refusé")
	}
}

func TestPlage_Patch(t *testing.T) {
	p := Plage{Exacte: "8.5", ToutPatch: true}
	if !p.contient("8.5p1") || p.contient("8.6p1") {
		t.Error("version exacte à update libre mal évaluée")
	}
	p.ToutPatch = false
	if p.contient("8.5p1") {
		t.Error("update « - » ne couvre pas p1")
	}
}

func TestOpen_RefuseUneBaseInvalide(t *testing.T) {
	chemin := filepath.Join(t.TempDir(), "x")
	if _, err := Open(chemin); err == nil {
		t.Error("fichier absent accepté")
	}
	os.WriteFile(chemin, []byte("pas du gzip"), 0o644)
	if _, err := Open(chemin); err == nil {
		t.Error("fichier corrompu accepté")
	}
}
