package agent

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/Tag59/aria/internal/graph"
)

// cveRE reconnaît un identifiant CVE bien formé (année sur 4 chiffres, séquence
// d'au moins 4 chiffres).
var cveRE = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)

// extractCVEs renvoie les CVE bien formés trouvés dans ss, normalisés en
// majuscules, sans doublon, dans l'ordre d'apparition.
func extractCVEs(ss ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range ss {
		for _, m := range cveRE.FindAllString(s, -1) {
			u := strings.ToUpper(m)
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}
	return out
}

// cvesDe renvoie les CVE cités par un finding (titre et références).
func cvesDe(f graph.Finding) []string {
	return extractCVEs(append([]string{f.Title}, f.Refs...)...)
}

// Verifier corrobore (ou non) un finding hypothèse à partir d'un signal
// déterministe. Deux implémentations : la corrélation avec les findings outils
// (nuclei) et la base CVE hors ligne (cvebase.go).
type Verifier interface {
	Verify(h graph.Host, f graph.Finding) (bool, string)
}

// nucleiCorrelation corrèle une hypothèse avec les CVE portés par les findings
// déterministes (outils) du même hôte.
type nucleiCorrelation struct {
	cvesParHote map[string]map[string]bool
}

// NewNucleiCorrelation indexe, par hôte, les CVE portés par les findings outils
// déjà présents dans le store.
func NewNucleiCorrelation(store *graph.Store) Verifier {
	idx := map[string]map[string]bool{}
	for _, f := range store.Findings() {
		if f.Provenance != graph.ProvTool {
			continue
		}
		for _, cve := range cvesDe(f) {
			if idx[f.Host] == nil {
				idx[f.Host] = map[string]bool{}
			}
			idx[f.Host][cve] = true
		}
	}
	return &nucleiCorrelation{cvesParHote: idx}
}

// Verify renvoie true si un CVE du finding est connu d'un outil sur le même hôte.
// Le port n'est pas exigé identique (tolérance port==0) : la correspondance se fait
// sur l'hôte et le CVE.
func (n *nucleiCorrelation) Verify(_ graph.Host, f graph.Finding) (bool, string) {
	known := n.cvesParHote[f.Host]
	if known == nil {
		return false, ""
	}
	for _, cve := range cvesDe(f) {
		if known[cve] {
			return true, "nuclei"
		}
	}
	return false, ""
}

// Reconcile étiquette la provenance des findings de façon déterministe (hors LLM) :
// il nettoie les références CVE mal formées, promeut en « vérifié » toute hypothèse
// corroborée par un Verifier, puis fusionne les vrais doublons entre sources.
func Reconcile(store *graph.Store, verifiers ...Verifier) {
	fs := store.Findings()

	// 1. Nettoyage des références : on retire les pseudo-CVE mal formés, on conserve
	//    tout le reste (CWE, WSTG, URLs, CVE valides normalisés).
	for i := range fs {
		fs[i].Refs = cleanRefs(fs[i].Refs)
	}

	// 2. Promotion des hypothèses corroborées par un signal déterministe.
	for i := range fs {
		if fs[i].Provenance != graph.ProvHypothesis {
			continue
		}
		h, _ := store.Host(fs[i].Host)
		for _, v := range verifiers {
			if ok, src := v.Verify(h, fs[i]); ok {
				fs[i].Provenance = graph.ProvVerified
				fs[i].VerifiedBy = src
				break
			}
		}
	}

	// 3. Fusion des vrais doublons (même hôte, titre normalisé identique, port
	//    toléré) : on garde le finding le plus fort et on unit les références.
	store.ReplaceAllFindings(fusionnerDoublons(fs))
}

// cleanRefs retire les références qui ressemblent à un CVE mais sont mal formées,
// normalise les CVE valides en majuscules, et conserve les autres références.
func cleanRefs(refs []string) []string {
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		up := strings.ToUpper(strings.TrimSpace(r))
		if strings.HasPrefix(up, "CVE-") {
			if cveRE.MatchString(up) {
				out = append(out, up)
			}
			continue // CVE mal formé : rejeté
		}
		out = append(out, r)
	}
	return out
}

// rangProvenance classe la force d'une provenance (plus grand = plus fort).
var rangProvenance = map[string]int{
	graph.ProvVerified:   3,
	graph.ProvTool:       2,
	graph.ProvHypothesis: 1,
}

// fusionnerDoublons regroupe les findings de même hôte, même titre normalisé et même
// port (un port 0, non renseigné, s'accorde avec tout port) ; pour chaque groupe, il
// garde le plus fort et unit les références.
func fusionnerDoublons(fs []graph.Finding) []graph.Finding {
	pos := map[string][]int{} // hôte + titre -> indices dans out
	var out []graph.Finding
suivant:
	for _, f := range fs {
		key := f.Host + "|" + normTitle(f.Title)
		for _, j := range pos[key] {
			garde := out[j]
			if garde.Port != f.Port && garde.Port != 0 && f.Port != 0 {
				continue
			}
			refs, port := unionRefs(garde.Refs, f.Refs), max(garde.Port, f.Port)
			if rangProvenance[f.Provenance] > rangProvenance[garde.Provenance] {
				garde = f
			}
			garde.Refs, garde.Port = refs, port
			out[j] = garde
			continue suivant
		}
		pos[key] = append(pos[key], len(out))
		out = append(out, f)
	}
	return out
}

// normTitle réduit un titre à ses lettres/chiffres en minuscules séparés par une
// espace unique, pour comparer deux intitulés quasi identiques (nuclei vs Analyst).
func normTitle(s string) string {
	var b strings.Builder
	space := false
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			space = false
		} else if !space {
			b.WriteRune(' ')
			space = true
		}
	}
	return strings.TrimSpace(b.String())
}

// unionRefs concatène deux listes de références sans doublon ni vide, en préservant
// l'ordre d'apparition.
func unionRefs(a, b []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(a)+len(b))
	for _, r := range append(append([]string{}, a...), b...) {
		if r != "" && !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}
