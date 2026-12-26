# ARIA — Suivi du projet

> Fichier de suivi vivant : état d'avancement, décisions, et ce qui reste à
> faire. Mis à jour au fil de l'eau. Pour le détail de fonctionnement, voir
> [`FONCTIONNEMENT.md`](FONCTIONNEMENT.md) et [`architecture.md`](architecture.md).

Dernière mise à jour : 2026-12-26 (PR #1 à #10 mergées, v0.1.1 publiée).

## État courant

Les 7 garde-fous sont en place. Démo bout-en-bout fonctionnelle (recon → profil →
plan → nuclei → exploitation sous validation humaine → rapport + journal d'audit).
CI GitHub Actions active (gofmt, vet, build, test).

## Fait

### Lot P0 — Crédibilité (branche `p0-credibilite`, PR #1)

Objectif : rendre vrais trois garde-fous qu'ARIA documentait sans les appliquer.

- **P0-3 Anti-injection** — `internal/promptsafe` (neutralisation CR/LF + caractères
  de contrôle, longueur bornée, délimiteurs à nonce aléatoire par prompt) ; branché
  dans l'Analyst et le Planner. Doc `architecture.md §5.3` corrigée (plus de champ
  `Sanitized` inexistant).
- **P0-1 Provenance & vérification CVE** — `graph.Finding.Provenance`
  (`llm_hypothesis`/`tool`/`verified`) ; réconciliateur déterministe
  (`agent/reconcile.go`) qui valide le format des CVE et ne promeut une hypothèse
  en « vérifié » que si un outil la corrobore ; interface `Verifier` extensible ;
  rapport scindé vérifié/hypothèse (MD + HTML) ; branché CLI + TUI.
- **P0-2 Egress scopé** — `internal/egress` (proxy filtré par `engagement.InScope`,
  hôte + IP résolues) ; binaire `cmd/ariaegw` + `docker/egw.Dockerfile` ;
  nuclei/sqlmap forcés par le proxy (`-egress-proxy`) sur réseau Docker `internal` ;
  réseaux compose `aria-internal`/`aria-egress` ; doc `§5.4` honnête (nmap non
  proxifié, NAT L3 = extension documentée).

Vérifié : `go vet`, `gofmt -l`, `go test -short ./...` (14 paquets), `go test -race`
sur egress/agent/graph. Développé en TDD.

### Lot P1 — Journal d'audit infalsifiable (branche `p1-audit-infalsifiable`, PR #2)

Chaînage par hachage SHA-256 du journal d'audit (garde-fou n°6), *tamper-evident* :
chaque événement porte `seq`/`prev_hash`/`hash` ; `audit.Verify` recalcule la chaîne
et pointe la première rupture ; le **hash racine** est affiché en fin de mission
(CLI + TUI) pour ancrage hors-bande ; vérificateur hors ligne
`aria -verify-audit <fichier> [-root <hash>]`. Garantie assumée : *tamper-evident*,
pas *tamper-proof*. Développé en TDD, `-race` vert.

### Spike egress réel (branche `p1-egress-reel`, PR #3)

Le P0-2 n'avait été testé qu'en unitaire. Avec les images réelles, la configuration
documentée ne fonctionnait pas. Constats et corrections :

- **Passerelle sans route vers la cible** (502 sur une cible autorisée) : elle n'était
  pas sur `aria-lab`, et compose ne créait pas `aria-internal`. Service `egw` ajouté
  sous `--profile egress`, attaché aux deux réseaux.
- **nmap aveugle avec l'egress activé** : un seul `-network` pour tous les outils.
  Nouveau flag `-egress-network` pour les outils HTTP ; ARIA refuse de démarrer si ce
  réseau n'est pas `internal`.
- **DNS rebinding** : le proxy vérifiait une IP puis se connectait par nom. Il se
  connecte maintenant à l'IP vérifiée.
- **nuclei tué par manque de mémoire** (512 Mo, avec ou sans proxy) et affiché
  « exécuté » : limite de 2 Go pour nuclei, et statut « échec (…) » dans la CLI, la
  TUI, le rapport et l'audit dès qu'un outil ne va pas au bout.
- **Conteneur survivant au délai** : seul le client Docker était tué. Le runner
  supprime maintenant le conteneur.

Mesure (serveur autorisé redirigeant vers un canari hors périmètre, 90 s max) :

| Outil  | Requêtes au canari sans passerelle | avec passerelle |
|--------|-----------------------------------:|----------------:|
| sqlmap | 23 963 | 0 (12 303 refus) |
| nuclei | 143    | 0 (82 refus)     |

Rejouer : `ARIA_EGRESS_IT=1 go test ./internal/tools -run EgressReel -v`.

### Base CVE hors ligne (branche `p1-base-cve`, PR #4)

- `internal/cvedb` : base locale (JSONL compressé), comparaison de versions,
  import des flux NVD 2.0 ; `cmd/ariacve` la construit ; option `-cve-db`.
- Correspondance par CPE : nmap les fournissait, ARIA les conserve désormais. Alias
  pour les noms qui diffèrent (`igor_sysoev:nginx` chez nmap, `f5:nginx` au NVD).
- Prudence : version illisible, paquet de distribution ou fiche conditionnelle ⇒
  l'hypothèse n'est pas promue.
- Flux NVD 2021 complet : 11 573 CVE exploitables sur 22 626 non rejetées (le reste :
  surtout matériel, systèmes ou conditions que la version ne tranche pas). Base de
  280 Ko construite en 0,5 s. 18 cas connus sur 18 corrects, version touchée et version
  corrigée. Rejouer : `ARIA_CVE_DB=$PWD/data/cve.jsonl.gz go test ./internal/cvedb -run
  BaseReelle -v`.
- Fusion des doublons corrigée : le même titre sur deux ports restait un seul finding.

### Abandon silencieux de nuclei (branche `fix-nuclei-abandon`, PR #5)

Quand la cible tombe en plein scan, nuclei l'abandonne et sort en code 0 : ARIA
affichait « exécuté » sans résultat. L'abandon est maintenant un « échec (cible devenue
injoignable, résultats partiels) ». Derrière la passerelle, nuclei prenait les 502 pour
des réponses de la cible : elle coupe désormais la connexion. Rejouer :
`ARIA_EGRESS_IT=1 go test ./internal/tools -run AbandonReel -v`.

### nuclei figé derrière la passerelle (branche `fix-passerelle-nuclei`, PR #10)

Le scan s'arrêtait à 32 % et finissait coupé à 10 min. Cause, lue dans la pile de nuclei :
ses requêtes brutes (bibliothèque rawhttp 0.1.91) lisent 5 octets après la ligne d'état du
`CONNECT`, sans limite de temps, et notre réponse n'en offrait que 2. Chacune bloquait un
des 25 emplacements. La passerelle envoie maintenant un en-tête `Proxy-Agent`.

- Scan complet de Juice Shop : 102 s avec la passerelle, 102 s sans, 9 détections chacun.
- nuclei 3.11.1 et templates v10.5.4 figés dans l'image, avec contrôle d'empreinte.
- `EgressReel` : 7 154 requêtes de nuclei à travers la passerelle, 0 hors périmètre (2 121
  auparavant, le scan se figeant en route).

### Confinement réseau obligatoire (branche `confinement-reseau`)

nmap n'était limité que par le contrôle de périmètre, et nuclei et sqlmap aussi sans
passerelle. Désormais, tout outil placé sur un réseau ordinaire tourne derrière un gardien
nftables qui ne lui laisse joindre que sa cible vérifiée. Le DNS est bloqué, et sans
filtrage chargé l'outil ne démarre pas.

| Outil  | Requêtes au canari sans ARIA | gardien | passerelle |
|--------|-----------------------------:|--------:|-----------:|
| sqlmap | 13 941 | 0 | 0 |
| nuclei | 138    | 0 | 0 |

- nmap dirigé exprès vers le canari : 0 requête, ports annoncés « filtrés ».
- L'énumération SMB et les noms vérifiés passent ; les autres noms ne se résolvent pas.
- Changement de comportement : un périmètre fait seulement de noms doit aussi lister leurs
  adresses. nmap ne relève plus le nom DNS inverse (`-n`).

Rejouer : `ARIA_EGRESS_IT=1 go test ./internal/tools -run 'EgressReel|NmapReel' -v`.

### nuclei ne s'arrêtait plus quand la cible tombait (branche `fix-abandon-passerelle`)

Derrière la passerelle, nuclei continuait jusqu'au délai de 10 min. Deux causes :

- La passerelle fermait proprement la connexion (ou répondait 502 en `CONNECT`), ce que
  nuclei ne compte pas comme une panne. Elle la réinitialise maintenant (RST).
- Une machine disparue fait attendre 3 à 10 s chaque connexion. nuclei annonçait l'abandon,
  puis son compteur repartait de zéro. Après 30 échecs sans succès (le seuil de nuclei), la
  passerelle refuse immédiatement l'adresse pendant 10 s, puis réessaie.

| Panne en plein scan | Avant | Après |
|---|---|---|
| Service arrêté | tourne encore après 60 s (2 essais sur 2) | arrêt en 4 à 5 s |
| Machine disparue, RST seul | 4 essais sur 6 encore actifs après 60 s | arrêt en 7 à 14 s (6 sur 6) |

`AbandonReel` couvre les deux pannes, en direct et par la passerelle.

## En cours

- PR #11 `confinement-reseau` ouverte, à relire.
- PR `fix-abandon-passerelle` ouverte, basée sur la #11 : merger la #11 d'abord.

## À faire (feuille de route)

### Court terme
- [x] nuclei derrière la passerelle : pauses supprimées, version de nuclei figée.
- [x] Spike runtime egress : nuclei (`-proxy`) et sqlmap (`--proxy`) honorent le
      proxy, redirections comprises, avec les images réelles.
- [x] Engagements d'exemple prolongés jusqu'au 2027-12-31.

### P1 — Intégrité / robustesse
- [x] Chaînage par hachage du journal d'audit pour détecter toute altération a
      posteriori. *(fait, PR #2)*
- [x] Base CVE offline branchée sur l'interface `Verifier` (promotion « verified »
      sur correspondance réelle, pas seulement corrélation nuclei).
- [x] Base essayée sur le flux NVD 2021 complet.

### P2 — Capacités
- [x] `sqli_probe` générique (découverte par crawl ; déjà en place dans le playbook).
- [x] Confinement réseau de tous les outils, nmap compris (gardien nftables).
- [x] Passerelle : nuclei s'arrête quand la cible disparaît.

### P3 — Présentation / outillage
- [x] CI GitHub Actions (gofmt, vet, build, test).
- [x] Job `govulncheck` en CI (PR #6), avec le passage à Go 1.27.5 (5 vulnérabilités de la
      bibliothèque standard touchaient le code compilé en 1.27.3).
- [x] Versions v0.1.0 et v0.1.1 publiées sur GitHub.
- [x] Licence MIT (PR #7, incluse depuis la v0.1.1).
- [x] README réécrit et guide de test ([`GUIDE-DE-TEST.md`](GUIDE-DE-TEST.md), PR #8).
- [x] GIF de démonstration dans le README, et affichage de la TUI corrigé (fenêtre de
      validation coupée, hypothèses non signalées, fin de mission tronquée, PR #9).
- [ ] Génération PDF dédiée (le HTML s'imprime en PDF pour l'instant).

## Décisions notables

- Base CVE : un logiciel empaqueté par une distribution n'est jamais « vérifié » par sa
  version, car les correctifs y sont rétroportés. On préfère rater une corroboration
  qu'en affirmer une fausse.
- Test d'egress réel hors CI, sur variable d'environnement : il demande les images
  nuclei/sqlmap et environ deux minutes.
- Vérification CVE : approche **hybride** (réconciliateur léger + interface
  `Verifier` extensible) plutôt qu'une base CVE lourde d'emblée.
- Egress : **passerelle proxy scopée** réutilisant `InScope` + doc honnête, plutôt
  qu'un filtrage L3 par IP côté hôte.
- CLI : flag `-egress-proxy <url>` (passerelle montée par compose/déploiement)
  plutôt qu'un `-egress-gateway` auto-lançant un conteneur.
- Confinement réseau : obligatoire, sans option, et limité à la cible du scan plutôt qu'à
  tout le périmètre. Les règles vivent dans un conteneur, rien ne change sur l'hôte.
