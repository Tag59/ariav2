package cvedb

import (
	"os"
	"testing"
	"time"
)

// Ce test interroge une vraie base contenant l'année 2021. Il ne tourne que sur
// demande, car les flux NVD ne sont pas versionnés :
//
//	ARIA_CVE_DB=$PWD/data/cve.jsonl.gz go test ./internal/cvedb -run BaseReelle -v
//
// Chaque CVE est essayée sur une version touchée et sur la première version corrigée.
func TestBaseReelle2021(t *testing.T) {
	chemin := os.Getenv("ARIA_CVE_DB")
	if chemin == "" {
		t.Skip("ARIA_CVE_DB non défini")
	}
	cas := []struct{ cve, cpe, touchee, corrigee string }{
		{"CVE-2021-41773", "apache:http_server", "2.4.49", "2.4.50"},
		{"CVE-2021-42013", "apache:http_server", "2.4.50", "2.4.51"},
		{"CVE-2021-40438", "apache:http_server", "2.4.48", "2.4.49"},
		{"CVE-2021-44790", "apache:http_server", "2.4.51", "2.4.52"},
		{"CVE-2021-23017", "igor_sysoev:nginx", "1.20.0", "1.20.1"},
		{"CVE-2021-28041", "openbsd:openssh", "8.4p1", "8.5p1"},
		{"CVE-2021-41617", "openbsd:openssh", "8.7p1", "8.8p1"},
		{"CVE-2021-3449", "openssl:openssl", "1.1.1j", "1.1.1k"},
		{"CVE-2021-44142", "samba:samba", "4.13.16", "4.13.17"},
		{"CVE-2021-41079", "apache:tomcat", "9.0.43", "9.0.44"},
		{"CVE-2021-41079", "apache:tomcat", "10.0.2", "10.0.4"},
		{"CVE-2021-25329", "apache:tomcat", "9.0.41", "9.0.43"},
		{"CVE-2021-3618", "vsftpd:vsftpd", "3.0.3", "3.0.4"},
		{"CVE-2021-32627", "redislabs:redis", "6.2.5", "6.2.6"},
		{"CVE-2021-43798", "grafana:grafana", "8.2.0", "8.3.1"},
		{"CVE-2021-27928", "mariadb:mariadb", "10.5.8", "10.5.9"},
		{"CVE-2021-40346", "haproxy:haproxy", "2.2.16", "2.2.17"},
		{"CVE-2021-25216", "isc:bind", "9.11.29", "9.11.31"},
	}
	db, err := Open(chemin)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, c := range cas {
		ids = append(ids, c.cve)
	}
	debut := time.Now()
	es, err := db.Chercher(ids)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("recherche de %d CVE en %s", len(ids), time.Since(debut).Round(time.Millisecond))
	for _, c := range cas {
		e, ok := es[c.cve]
		if !ok {
			t.Errorf("%s absente", c.cve)
			continue
		}
		if !e.Touche("cpe:/a:" + c.cpe + ":" + c.touchee) {
			t.Errorf("%s : %s %s devrait être touchée", c.cve, c.cpe, c.touchee)
		}
		if e.Touche("cpe:/a:" + c.cpe + ":" + c.corrigee) {
			t.Errorf("%s : FAUX POSITIF sur %s %s", c.cve, c.cpe, c.corrigee)
		}
	}
}
