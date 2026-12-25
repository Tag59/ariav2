package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/Tag59/aria/internal/audit"
)

func TestVerifierAudit(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")

	j := audit.New(nil)
	j.Phase("x")
	j.Phase("y")
	if err := j.WriteFile(p); err != nil {
		t.Fatalf("WriteFile : %v", err)
	}

	// Fichier intègre, sans ancre → code 0.
	if _, code := verifierAudit(p, ""); code != 0 {
		t.Errorf("fichier intègre : code %d, attendu 0", code)
	}
	// Fichier intègre mais ancre fausse → code 1.
	if _, code := verifierAudit(p, "deadbeef"); code != 1 {
		t.Errorf("ancre fausse : code %d, attendu 1", code)
	}
	// Fichier intègre, ancre correcte → code 0.
	if _, code := verifierAudit(p, j.RootHash()); code != 0 {
		t.Errorf("ancre correcte : code %d, attendu 0", code)
	}
	// Fichier trafiqué → code 1.
	raw, _ := os.ReadFile(p)
	if err := os.WriteFile(p, bytes.Replace(raw, []byte(`"x"`), []byte(`"z"`), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, code := verifierAudit(p, ""); code != 1 {
		t.Errorf("fichier trafiqué : code %d, attendu 1", code)
	}
}
