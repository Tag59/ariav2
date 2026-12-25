package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Tag59/aria/internal/cvedb"
)

func TestConstruire(t *testing.T) {
	out := filepath.Join(t.TempDir(), "cve.jsonl.gz")
	n, date, err := construire(out, []string{"../../internal/cvedb/testdata/nvd-extrait.json"})
	if err != nil || n != 5 || date == "" {
		t.Fatalf("n=%d date=%q err=%v", n, date, err)
	}
	avant, _ := os.ReadFile(out)

	// Un flux invalide échoue sans abîmer la base existante.
	mauvais := filepath.Join(t.TempDir(), "x.json")
	os.WriteFile(mauvais, []byte("{}"), 0o644)
	if _, _, err := construire(out, []string{mauvais}); err == nil {
		t.Fatal("flux invalide accepté")
	}
	if apres, _ := os.ReadFile(out); string(apres) != string(avant) {
		t.Fatal("base existante modifiée par un échec")
	}
	if _, err := cvedb.Open(out); err != nil {
		t.Fatal(err)
	}
}
