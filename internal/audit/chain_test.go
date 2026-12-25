package audit

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
)

// journalRelu construit un journal de n événements, l'écrit en JSONL, puis le
// relit via Load (comme une vérification hors ligne).
func journalRelu(t *testing.T, n int) (*Journal, []Event) {
	t.Helper()
	var buf bytes.Buffer
	j := New(&buf)
	j.now = func() time.Time { return time.Unix(0, 0).UTC() }
	for i := 0; i < n; i++ {
		j.Phase(string(rune('a' + i)))
	}
	relus, err := Load(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("Load : %v", err)
	}
	return j, relus
}

func TestVerify_OK(t *testing.T) {
	j, relus := journalRelu(t, 3)
	root, err := Verify(relus)
	if err != nil {
		t.Fatalf("Verify : %v", err)
	}
	if root != relus[2].Hash || root != j.RootHash() {
		t.Errorf("root %q, attendu %q (== RootHash %q)", root, relus[2].Hash, j.RootHash())
	}
}

func TestVerify_ContenuAltere(t *testing.T) {
	_, relus := journalRelu(t, 3)
	relus[1].Message = "trafiqué"
	_, err := Verify(relus)
	if err == nil || !strings.Contains(err.Error(), "seq 1") {
		t.Fatalf("attendu erreur à seq 1, obtenu %v", err)
	}
}

func TestVerify_Suppression(t *testing.T) {
	_, relus := journalRelu(t, 4)
	relus = append(relus[:2:2], relus[3:]...) // supprime l'index 2
	if _, err := Verify(relus); err == nil {
		t.Fatal("attendu une erreur après suppression d'un événement")
	}
}

func TestVerify_Vide(t *testing.T) {
	root, err := Verify(nil)
	if err != nil || root != "" {
		t.Fatalf("Verify(nil) = %q,%v ; attendu \"\",nil", root, err)
	}
}

func TestVerify_NonChaine(t *testing.T) {
	if _, err := Verify([]Event{{Kind: KindPhase}}); err == nil {
		t.Fatal("attendu une erreur pour un journal non chaîné (format antérieur)")
	}
}

// Le chaînage doit rester strictement séquentiel même sous appels concurrents (tout
// passe sous le mutex) : la chaîne résultante reste vérifiable.
func TestRecord_ConcurrentResteVerifiable(t *testing.T) {
	j := New(nil)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); j.Phase("x") }()
	}
	wg.Wait()
	ev := j.Events()
	if len(ev) != 50 {
		t.Fatalf("attendu 50 événements, obtenu %d", len(ev))
	}
	if _, err := Verify(ev); err != nil {
		t.Fatalf("Verify après concurrence : %v", err)
	}
}
