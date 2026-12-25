package cvedb

import (
	"net/url"
	"strings"
)

// produit identifie un logiciel par son couple CPE éditeur:produit.
type produit struct{ editeur, nom string }

// alias ramène à un nom unique les produits que nmap et le NVD (ou le NVD selon les
// années) désignent différemment. Un alias manquant ou périmé fait seulement rater
// une corroboration, il n'en crée jamais de fausse entre deux logiciels distincts.
var alias = map[produit]produit{
	{"igor_sysoev", "nginx"}:                 {"f5", "nginx"},
	{"nginx", "nginx"}:                       {"f5", "nginx"},
	{"vsftpd", "vsftpd"}:                     {"vsftpd_project", "vsftpd"},
	{"beasts", "vsftpd"}:                     {"vsftpd_project", "vsftpd"},
	{"mysql", "mysql"}:                       {"oracle", "mysql"},
	{"mortbay", "jetty"}:                     {"eclipse", "jetty"},
	{"redislabs", "redis"}:                   {"redis", "redis"},
	{"elasticsearch", "elasticsearch"}:       {"elastic", "elasticsearch"},
	{"elasticsearch", "kibana"}:              {"elastic", "kibana"},
	{"cloudbees", "jenkins"}:                 {"jenkins", "jenkins"},
	{"openresty", "ngx_openresty"}:           {"openresty", "openresty"},
	{"matt_johnston", "dropbear_ssh_server"}: {"dropbear_ssh_project", "dropbear_ssh"},
}

func normaliser(editeur, nom string) produit {
	p := produit{strings.ToLower(editeur), strings.ToLower(nom)}
	if a, ok := alias[p]; ok {
		return a
	}
	return p
}

// lireCPE22 lit un CPE applicatif au format de nmap (cpe:/a:editeur:produit:version).
// La version est obligatoire : sans elle, aucune plage n'est vérifiable.
func lireCPE22(s string) (p produit, ver string, ok bool) {
	reste, ok := strings.CutPrefix(s, "cpe:/a:")
	if !ok {
		return produit{}, "", false
	}
	champs := strings.Split(reste, ":")
	for i := range champs {
		d, err := url.PathUnescape(champs[i])
		if err != nil {
			return produit{}, "", false
		}
		champs[i] = d
	}
	if len(champs) < 3 || champs[0] == "" || champs[1] == "" || champs[2] == "" {
		return produit{}, "", false
	}
	ver = champs[2]
	if len(champs) > 3 {
		ver += champs[3] // update : « 9.8 » + « p1 »
	}
	return normaliser(champs[0], champs[1]), ver, true
}

// lireCPE23 découpe un CPE 2.3 du NVD en ses 11 champs, en respectant les « \: ».
func lireCPE23(s string) ([]string, bool) {
	reste, ok := strings.CutPrefix(s, "cpe:2.3:")
	if !ok {
		return nil, false
	}
	var champs []string
	var b strings.Builder
	for i := 0; i < len(reste); i++ {
		switch c := reste[i]; {
		case c == '\\' && i+1 < len(reste):
			i++
			b.WriteByte(reste[i])
		case c == ':':
			champs = append(champs, b.String())
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	champs = append(champs, b.String())
	return champs, len(champs) == 11
}
