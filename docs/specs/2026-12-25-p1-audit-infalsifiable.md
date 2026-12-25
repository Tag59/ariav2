# Conception — P1 : journal d'audit infalsifiable (chaînage par hachage)

Date : 2026-12-25. Statut : proposé.

## Intention et pourquoi

Le journal d'audit (garde-fou n°6, `internal/audit`) est la trace rejouable de la
mission : qui a décidé quoi, quelle action, quelle approbation, quand. Aujourd'hui
c'est un JSONL append-only : relisible, mais **rien ne permet de détecter qu'une
ligne a été modifiée, insérée, supprimée ou réordonnée après coup**. Pour un outil
de pentest dont la valeur repose sur la traçabilité des validations humaines, c'est
une faiblesse de crédibilité.

On ajoute un **chaînage par hachage** : chaque événement référence le hash du
précédent. Toute altération casse la chaîne à partir du point touché et devient
détectable lors d'une relecture hors ligne.

## Garantie (énoncée honnêtement)

- **Tamper-evident, pas tamper-proof.** On *détecte* l'altération, on ne l'*empêche*
  pas.
- Une chaîne seule ne suffit pas contre un attaquant qui réécrit tout le fichier
  (il recalcule la chaîne). La détection ne tient que grâce à un **ancrage
  hors-bande** : le **hash racine** (hash du dernier événement) est affiché à la fin
  de mission pour que l'opérateur le consigne ailleurs. Forger le journal
  exigerait alors de recalculer la chaîne **et** de falsifier une valeur absente du
  fichier.
- Sans clé secrète (choix assumé : pas de gestion de clé pour un outil local). C'est
  le modèle Merkle/Git : intégrité vérifiable par recalcul + ancre externe.

## Objectifs

- Chaque `Event` porte `seq`, `prev_hash`, `hash`.
- Le hash couvre tout le contenu de l'événement (y compris `seq` et `prev_hash`).
- Une fonction `Verify` relit une suite d'événements et signale la **première**
  rupture (contenu modifié, `prev_hash` incohérent, `seq` non séquentiel), sinon
  renvoie le hash racine.
- Le hash racine est exposé par le `Journal` et affiché à la fin de mission (CLI et
  TUI).
- Un mode CLI `aria -verify-audit <fichier> [-root <hash>]` recalcule et rapporte
  l'intégrité hors ligne.

## Non-objectifs

- HMAC / clés / signature (approche ② écartée : pas de coffre à clés ici).
- Horodatage certifié par un tiers (TSA).
- Empêcher la suppression du fichier vivant ou protéger le support.
- Chiffrer le journal (il doit rester lisible).

## Contraintes globales

- Go 1.25 ; commits sous l'identité `Tag59` uniquement, aucune attribution IA.
- Commentaires et messages en français, style du dépôt.
- TDD (test en échec d'abord).
- Compatibilité : `Load` doit continuer à lire les journaux existants ; un journal
  non chaîné (format antérieur) est simplement rapporté comme tel par `Verify`.

## Approches envisagées

- **① Chaîne SHA-256 en ligne + ancrage racine + vérificateur hors ligne** —
  **retenue**. Deux/trois champs ajoutés à `Event`, calculés dans `record()`. Hash
  racine affiché à `MissionEnd`, vérificateur CLI. Garantie réelle maximale pour un
  journal local, sans clé à gérer. Pur Go, testable, zéro dépendance.
- **② Chaîne HMAC-SHA256 avec clé de mission** — écartée. N'ajoute de sécurité que
  si la clé est hors de portée de l'attaquant ; à côté du journal, gain nul. Gestion
  de clé injustifiée pour un outil local.
- **③ Format enveloppe** (`{seq, prev_hash, hash, event:{…}}`) — écartée. Sépare
  proprement la métadonnée de chaîne, mais change davantage le schéma JSONL et
  complique `Load`/round-trip, pour un gain surtout esthétique.

## Conception détaillée (approche ①)

### Modèle

`Event` gagne trois champs :

```go
Seq      uint64 `json:"seq"`                 // 0, 1, 2, … (séquence stricte)
PrevHash string `json:"prev_hash"`           // hash de l'événement précédent (graine au genesis)
Hash     string `json:"hash"`                // hex(sha256) de cet événement
```

(Pas d'`omitempty` : les trois sont toujours présents, ce qui rend la
canonicalisation uniforme du premier au dernier événement.)

### Graine de genesis

`const chainSeed = "aria-audit/v1"` — séparation de domaine. Le premier événement a
`PrevHash = chainSeed`.

### Calcul du hash (dans `record`, sous le mutex)

L'état du `Journal` gagne `seq uint64` et `prevHash string` (initialisé à
`chainSeed` dans `New`). Pour chaque événement :

1. `e.Time = now()` ; `e.Seq = j.seq` ; `e.PrevHash = j.prevHash` ; `e.Hash = ""`.
2. `canon, _ := json.Marshal(e)` (Hash vide) → `e.Hash = hex(sha256(canon))`.
3. `j.prevHash = e.Hash` ; `j.seq++`.
4. append mémoire + écriture JSONL au fil de l'eau (inchangé).

Le hash couvre `seq` et `prev_hash` puisqu'ils sont dans `e` au moment du marshal :
inutile de les concaténer séparément.

**Canonicalisation.** Le hash est calculé sur `json.Marshal(Event{…, Hash:""})`.
`Marshal` d'une *struct* Go est déterministe (ordre des champs fixe), et le
round-trip `Marshal → Unmarshal → Marshal` est stable pour les types en jeu
(`time.Time` en RFC3339Nano, `string`, `[]string`, `int`). `Verify` reproduit donc
exactement l'octet d'origine en remettant `Hash=""` avant de recalculer.

### Vérification

```go
// Verify recalcule la chaîne. Renvoie le hash racine (dernier hash) si tout est
// cohérent, sinon une erreur qui nomme l'index et la nature de la première rupture.
func Verify(events []Event) (root string, err error)
```

Algorithme : `expected := chainSeed` ; pour `i, e` :
- `e.Seq != uint64(i)` → erreur « séquence rompue à l'index i ».
- `e.PrevHash != expected` → erreur « chaînage rompu à seq i ».
- recalcul : `tmp := e; tmp.Hash = ""` ; `want := hex(sha256(json.Marshal(tmp)))` ;
  `want != e.Hash` → erreur « contenu altéré à seq i ».
- `expected = e.Hash`.

Fin : `root = dernier e.Hash`. Liste vide → `("", nil)`. Un journal non chaîné
(champs absents, `PrevHash` vide ≠ `chainSeed`) tombe sur « chaînage rompu à seq 0 »
avec un message explicite « journal non chaîné ou format antérieur ».

### Exposition du hash racine

`func (j *Journal) RootHash() string` renvoie `j.prevHash` (= hash du dernier
événement consigné ; `chainSeed` si vide). Affiché à la fin de mission par la CLI et
la TUI :

> `Hash racine du journal d'audit : <hash>`
> `Notez-le hors du fichier pour pouvoir vérifier l'intégrité plus tard.`

### Vérificateur CLI hors ligne

Nouveau flag dans `cmd/aria` : `-verify-audit <path>` (+ `-root <hash>` optionnel).
Quand présent : charge le fichier (`audit.Load`), appelle `Verify`, et :
- rupture → message nommant l'index/nature, sortie code 1 ;
- OK et `-root` absent → « journal intègre (N événements), hash racine : <root> » ;
- OK et `-root` fourni → compare ; égal → « intègre et conforme à l'ancre » ;
  différent → « chaîne cohérente mais hash racine ≠ ancre fournie » + code 1.

Ce mode s'exécute avant la logique de mission et retourne immédiatement.

## Ce qui est laissé au développeur

Écriture Go idiomatique : signatures et tests ci-dessus fixent l'interface ; le
corps des fonctions, le format exact des messages d'erreur (en français, nommant
seq et nature) et le câblage des flags sont à sa main, dans le style du dépôt.

## Plan de tests (TDD)

- `record` renseigne `seq`/`prev_hash`/`hash` ; genesis `prev_hash == chainSeed`.
- round-trip JSONL puis `Verify` → OK, root = dernier hash (étend le test existant).
- altération d'un `Message` d'un événement relu → `Verify` erreur « contenu altéré »
  au bon index.
- suppression d'un événement au milieu → erreur de séquence/chaînage.
- réordonnancement → erreur.
- journal vide → `("", nil)`.
- `RootHash()` cohérent avec le dernier hash.
- (intégration légère) `-verify-audit` sur un fichier intègre → code 0 ; sur un
  fichier trafiqué → code 1.
