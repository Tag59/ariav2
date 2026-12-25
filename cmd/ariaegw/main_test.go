package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// buildHandler charge un engagement et construit le proxy ; une cible hors scope
// doit être refusée (403).
func TestBuildHandler_RefuseHorsScope(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "engagement.yaml")
	const yml = `
name: t
authorization: {reference: r, authorized_by: a, signed: true, valid_from: "2026-01-01", valid_until: "2026-12-31"}
scope: {in: ["10.0.0.0/24"]}
rules_of_engagement: {allowed_categories: [recon]}
`
	if err := os.WriteFile(p, []byte(yml), 0o644); err != nil {
		t.Fatalf("écriture engagement : %v", err)
	}

	h, err := buildHandler(p)
	if err != nil {
		t.Fatalf("buildHandler : %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://evil.example/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("attendu 403 pour cible hors scope, obtenu %d", rec.Code)
	}
}
