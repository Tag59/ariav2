// Package promptsafe neutralise et délimite les données issues d'une cible avant
// de les insérer dans un prompt LLM (garde-fou anti-injection n°7).
//
// Tout texte revenant d'une cible (bannière, version, nom d'hôte rDNS, nom de
// service) est une DONNÉE non fiable, jamais une instruction. Wrap retire les
// caractères de contrôle, borne la longueur et encadre la valeur par des
// délimiteurs à nonce aléatoire : une donnée piégée ne peut ni insérer de saut de
// ligne, ni « fermer » le bloc de données pour rédiger une consigne, puisqu'elle
// ne connaît pas le nonce du prompt.
package promptsafe

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"unicode"
)

// maxRunes borne la longueur d'une valeur enveloppée (en runes), pour qu'une
// donnée cible volumineuse ne noie pas le reste du prompt.
const maxRunes = 512

// NewNonce renvoie un identifiant hexadécimal aléatoire (8 octets) servant de
// marqueur non devinable pour un prompt donné.
func NewNonce() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// rand.Read ne devrait jamais échouer ; en dernier recours on renvoie une
		// valeur fixe reconnaissable plutôt que de paniquer.
		return "00000000nonce"
	}
	return hex.EncodeToString(b[:])
}

// Wrap nettoie value et l'encadre par des délimiteurs portant nonce. Le résultat a
// la forme : ⟪untrusted:<nonce>⟫<label>=<nettoyé>⟪/untrusted:<nonce>⟫.
func Wrap(nonce, label, value string) string {
	var b strings.Builder
	b.WriteString("⟪untrusted:")
	b.WriteString(nonce)
	b.WriteString("⟫")
	b.WriteString(label)
	b.WriteString("=")
	b.WriteString(clean(value))
	b.WriteString("⟪/untrusted:")
	b.WriteString(nonce)
	b.WriteString("⟫")
	return b.String()
}

// clean remplace tout caractère de contrôle (CR/LF compris) par une espace et
// tronque à maxRunes runes.
func clean(value string) string {
	runes := make([]rune, 0, len(value))
	for _, r := range value {
		if unicode.IsControl(r) {
			r = ' '
		}
		runes = append(runes, r)
	}
	if len(runes) > maxRunes {
		runes = append(runes[:maxRunes], '…')
	}
	return string(runes)
}
