package cvedb

import (
	"cmp"
	"regexp"
	"strconv"
	"strings"
)

// version est une version découpée en partie numérique et suffixe (« 1.0.1g »,
// « 9.8p1 », « 2.0-rc1 »).
type version struct {
	nums    []int
	genre   int    // nature du suffixe
	lettres string // suffixe alphabétique ou nom de préversion
	n       int    // numéro du suffixe
}

const (
	sansSuffixe = iota
	lettre      // 1.0.1g : postérieure à 1.0.1
	patch       // 9.8p1 : non comparable à 9.8 sans indication d'update
	preversion  // 2.0-rc1 : antérieure à 2.0
)

var (
	versionRE    = regexp.MustCompile(`^(\d+(?:\.\d+)*)(.*)$`)
	patchRE      = regexp.MustCompile(`^p(\d+)$`)
	preversionRE = regexp.MustCompile(`^(alpha|beta|pre|rc)[.-]?(\d*)$`)
	lettreRE     = regexp.MustCompile(`^[a-z]{1,2}$`)
)

// analyser renvoie false pour toute forme non reconnue (ex. « 3.X - 4.X », que nmap
// donne pour Samba) : mieux vaut ne rien conclure que deviner.
func analyser(s string) (version, bool) {
	m := versionRE.FindStringSubmatch(strings.ToLower(strings.TrimSpace(s)))
	if m == nil {
		return version{}, false
	}
	var v version
	for _, p := range strings.Split(m[1], ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return version{}, false
		}
		v.nums = append(v.nums, n)
	}
	for len(v.nums) > 1 && v.nums[len(v.nums)-1] == 0 { // 2.4.0 == 2.4
		v.nums = v.nums[:len(v.nums)-1]
	}
	suffixe := strings.TrimLeft(m[2], "-_.")
	switch {
	case m[2] == "":
	case patchRE.MatchString(suffixe):
		v.genre = patch
		v.n, _ = strconv.Atoi(patchRE.FindStringSubmatch(suffixe)[1])
	case preversionRE.MatchString(suffixe):
		x := preversionRE.FindStringSubmatch(suffixe)
		v.genre, v.lettres = preversion, x[1]
		v.n, _ = strconv.Atoi(x[2])
	case lettreRE.MatchString(suffixe):
		v.genre, v.lettres = lettre, suffixe
	default:
		return version{}, false
	}
	return v, true
}

// comparer ordonne deux versions. ok vaut false si l'ordre est indécidable.
func comparer(a, b string) (ordre int, ok bool) {
	va, oka := analyser(a)
	vb, okb := analyser(b)
	if !oka || !okb {
		return 0, false
	}
	for i := 0; i < max(len(va.nums), len(vb.nums)); i++ {
		if c := cmp.Compare(numero(va.nums, i), numero(vb.nums, i)); c != 0 {
			return c, true
		}
	}
	if va.genre == vb.genre {
		return cmp.Or(
			cmp.Compare(len(va.lettres), len(vb.lettres))*boolInt(va.genre == lettre),
			strings.Compare(va.lettres, vb.lettres), // alpha < beta < pre < rc
			cmp.Compare(va.n, vb.n),
		), true
	}
	if va.genre == patch || vb.genre == patch {
		return 0, false
	}
	return cmp.Compare(rang(va.genre), rang(vb.genre)), true
}

func numero(n []int, i int) int {
	if i < len(n) {
		return n[i]
	}
	return 0
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// rang place une préversion avant la version nue, et une lettre après.
func rang(genre int) int { return map[int]int{preversion: -1, lettre: 1}[genre] }
