# Journal d'audit infalsifiable — Plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rendre le journal d'audit tamper-evident par chaînage de hachage SHA-256, avec hash racine ancré hors-bande et vérificateur CLI hors ligne.

**Architecture:** Chaque `audit.Event` porte `seq`/`prev_hash`/`hash` calculés dans `record()` ; `Verify` recalcule la chaîne et signale la première rupture ; un mode `aria -verify-audit` relit un fichier hors ligne.

**Tech Stack:** Go 1.25, `crypto/sha256`, `encoding/json` (stdlib uniquement).

**Spec:** `docs/specs/2026-12-25-p1-audit-infalsifiable.md`

## Global Constraints

- Go 1.25 ; stdlib uniquement (aucune dépendance ajoutée).
- Commits sous l'identité `Tag59` seule ; aucune attribution IA nulle part.
- Commentaires et messages utilisateur en français, style du dépôt.
- TDD strict : test en échec d'abord, observé, puis code minimal.
- `audit.Load` doit continuer à lire les journaux existants sans erreur.

## Review Focus

- **Stabilité de canonicalisation** : `Marshal → Unmarshal → Marshal` d'un `Event` doit être identique à l'octet (sinon `Verify` rejette un journal intègre). Risque principal : `time.Time`. Testé par le round-trip JSONL suivi de `Verify` OK.
- **Sérialisation du chaînage sous charge concurrente** : le calcul `prev_hash`→`hash` doit rester strictement séquentiel même si `record` est appelé de plusieurs goroutines (tout se passe sous le mutex). Testé par un test concurrent qui vérifie ensuite la chaîne.
- **Journal non chaîné (format antérieur)** : `Verify` sur des événements sans champs de chaîne doit rendre une erreur explicite, pas un panic. Testé explicitement.
- **Ancre `-root` non concordante** : chaîne cohérente mais racine ≠ ancre fournie → code de sortie 1, message distinct. Testé.
- **Journal vide** : `Verify(nil)` → `("", nil)`, pas d'erreur ni panic. Testé.

---

### Task 1 : chaînage dans le paquet `audit`

**Files:**
- Modify: `internal/audit/audit.go`
- Test: `internal/audit/audit_test.go` (étendre), `internal/audit/chain_test.go` (créer)

**Interfaces:**
- Consumes: rien (paquet autonome).
- Produces :
  - champs `Event.Seq uint64` (`json:"seq"`), `Event.PrevHash string` (`json:"prev_hash"`), `Event.Hash string` (`json:"hash"`) ;
  - `const chainSeed = "aria-audit/v1"` ;
  - `func Verify(events []Event) (root string, err error)` ;
  - `func (j *Journal) RootHash() string`.

- [ ] **Step 1 : test en échec — `record` chaîne les événements**

```go
func TestRecord_Chaine(t *testing.T) {
	j := New(nil)
	j.now = func() time.Time { return time.Unix(0, 0).UTC() }
	j.Phase("a")
	j.Phase("b")
	ev := j.Events()
	if ev[0].Seq != 0 || ev[1].Seq != 1 {
		t.Fatalf("seq: %d,%d", ev[0].Seq, ev[1].Seq)
	}
	if ev[0].PrevHash != chainSeed {
		t.Errorf("genesis prev_hash = %q, attendu chainSeed", ev[0].PrevHash)
	}
	if ev[0].Hash == "" || ev[1].PrevHash != ev[0].Hash {
		t.Errorf("chaînage rompu : %+v", ev)
	}
}
```

- [ ] **Step 2 : lancer — échoue** (`chainSeed`, `Seq`, `PrevHash`, `Hash` indéfinis)

Run: `go test ./internal/audit/ -run Chaine`
Expected: build failed / undefined.

- [ ] **Step 3 : implémenter le chaînage**

Ajouter les trois champs à `Event` (sans `omitempty`). Ajouter `const chainSeed`. Ajouter `seq uint64` et `prevHash string` au `Journal` ; `New` initialise `prevHash = chainSeed`. Dans `record`, sous le mutex : affecter `Time`, `Seq`, `PrevHash` ; mettre `Hash=""` ; `canon, _ := json.Marshal(e)` ; `e.Hash = hex.EncodeToString(sha256.Sum256(canon)[:])` ; puis `j.prevHash = e.Hash` ; `j.seq++` ; append + écriture inchangés. Ajouter `RootHash()` renvoyant `j.prevHash` sous le mutex.

- [ ] **Step 4 : lancer — passe**

Run: `go test ./internal/audit/ -run Chaine`
Expected: PASS.

- [ ] **Step 5 : test en échec — `Verify` et `RootHash`**

Créer `chain_test.go` : construit un journal (writer `bytes.Buffer`), le relit via `Load`, puis :
- `Verify(relus)` → `err==nil`, `root == dernier.Hash` et `root == j.RootHash()` ;
- altérer `relus[1].Message` → `Verify` renvoie une erreur mentionnant `seq 1` ;
- supprimer `relus[2]` (réindexer) → erreur (séquence/chaînage) ;
- `Verify(nil)` → `("", nil)` ;
- des événements bruts sans champs de chaîne (`[]Event{{Kind:KindPhase}}`) → erreur explicite (non chaîné).

- [ ] **Step 6 : lancer — échoue** (`Verify` indéfini)

Run: `go test ./internal/audit/ -run Verify`
Expected: build failed / undefined.

- [ ] **Step 7 : implémenter `Verify`**

`expected := chainSeed` ; boucle `i, e` : si `e.Seq != uint64(i)` → erreur « audit : séquence rompue à l'index %d » ; si `e.PrevHash != expected` → erreur « audit : chaînage rompu à seq %d (journal non chaîné ou format antérieur) » au besoin ; recalculer `tmp := e; tmp.Hash=""` et comparer → erreur « audit : contenu altéré à seq %d » ; `expected = e.Hash`. Fin : `root = expected` si non vide sinon `""`.

- [ ] **Step 8 : test concurrent + suite du paquet**

Ajouter `TestRecord_ConcurrentResteVerifiable` : 50 goroutines appellent `j.Phase`, `wg.Wait()`, puis `Verify(j.Events())` → OK et 50 événements. Puis :
Run: `go test ./internal/audit/`
Expected: PASS (dont le test de round-trip existant, adapté si besoin).

- [ ] **Step 9 : non-régression + commit**

Run: `go vet ./... && go test -short ./... && gofmt -l internal/audit`
Expected: vet OK, suite verte, gofmt sans sortie.

```bash
git add internal/audit/audit.go internal/audit/audit_test.go internal/audit/chain_test.go
git commit -m "feat(audit): chaînage par hachage SHA-256 + Verify + hash racine"
```

---

### Task 2 : ancrage à la fin de mission + vérificateur CLI

**Files:**
- Modify: `cmd/aria/main.go`, `internal/tui/tui.go`
- Test: `cmd/aria/verifyaudit_test.go` (créer)

**Interfaces:**
- Consumes: `audit.Load`, `audit.Verify` (Task 1).
- Produces: `func verifierAudit(path, ancre string) (msg string, code int)` dans `package main`.

- [ ] **Step 1 : test en échec — `verifierAudit`**

```go
func TestVerifierAudit(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")
	j := audit.New(nil) // écrire via WriteFile après coup
	j.Phase("x"); j.Phase("y")
	if err := j.WriteFile(p); err != nil { t.Fatal(err) }

	if _, code := verifierAudit(p, ""); code != 0 {
		t.Errorf("fichier intègre : code %d, attendu 0", code)
	}
	// Ancre fausse → code 1.
	if _, code := verifierAudit(p, "deadbeef"); code != 1 {
		t.Errorf("ancre fausse : code %d, attendu 1", code)
	}
	// Fichier trafiqué → code 1.
	raw, _ := os.ReadFile(p)
	os.WriteFile(p, bytes.Replace(raw, []byte(`"x"`), []byte(`"z"`), 1), 0o644)
	if _, code := verifierAudit(p, ""); code != 1 {
		t.Errorf("fichier trafiqué : code %d, attendu 1", code)
	}
}
```

- [ ] **Step 2 : lancer — échoue** (`verifierAudit` indéfini)

Run: `go test ./cmd/aria/ -run VerifierAudit`
Expected: build failed / undefined.

- [ ] **Step 3 : implémenter `verifierAudit` + câbler le flag**

`verifierAudit(path, ancre)` : ouvre le fichier, `audit.Load`, `audit.Verify` ; rupture → `(msg, 1)` ; OK sans ancre → `("journal intègre (%d événements), hash racine : %s", 0)` ; OK avec ancre égale → code 0 ; ancre différente → `("chaîne cohérente mais hash racine ≠ ancre fournie", 1)`. Dans `main`, ajouter `flag.String("verify-audit", …)` et `flag.String("root", …)` ; si `-verify-audit` non vide, appeler `verifierAudit`, afficher le message, `os.Exit(code)` avant toute logique de mission.

- [ ] **Step 4 : lancer — passe**

Run: `go test ./cmd/aria/ -run VerifierAudit`
Expected: PASS.

- [ ] **Step 5 : afficher le hash racine à la fin de mission**

Dans `lancerRecon` (après `MissionEnd`/écriture du journal) et dans la fin de mission du TUI, afficher :
`Hash racine du journal d'audit : <j.RootHash()>` + une ligne invitant à le noter hors-bande. Câblage d'affichage (pas de test unitaire dédié) ; vérifié par la compilation.

- [ ] **Step 6 : build + non-régression**

Run: `go vet ./... && go build ./... && go test -short ./... && gofmt -l cmd internal`
Expected: vet OK, build OK, suite verte, gofmt sans sortie.

- [ ] **Step 7 : commit**

```bash
git add cmd/aria/main.go cmd/aria/verifyaudit_test.go internal/tui/tui.go
git commit -m "feat(audit,cli): hash racine en fin de mission + mode -verify-audit"
```

---

## Clôture

- Mettre à jour `docs/FONCTIONNEMENT.md` (garde-fou n°6 : chaînage + ancre + `-verify-audit`) et `docs/SUIVI.md` (cocher « audit infalsifiable », déplacer en « Fait »). Commit `docs:`.
Run (après docs) : `go test -short ./...`
Expected : PASS.
