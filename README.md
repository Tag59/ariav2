# ARIA

[![CI](https://github.com/Tag59/ariav2/actions/workflows/ci.yml/badge.svg)](https://github.com/Tag59/ariav2/actions/workflows/ci.yml)
[![Version](https://img.shields.io/github/v/release/Tag59/ariav2)](https://github.com/Tag59/ariav2/releases)
[![Licence MIT](https://img.shields.io/badge/licence-MIT-blue)](LICENSE)

**Un copilote de pentest dont le LLM est encadré par du code, pas par des consignes.**

ARIA aide un opérateur à mener un test d'intrusion, de la reconnaissance au rapport. Un
modèle de langage local propose les actions et interprète les résultats. Un programme en
Go décide de ce qui a le droit de s'exécuter.

![ARIA dans le terminal : reconnaissance, demande de validation refusée par l'opérateur, puis résultats](docs/aria-tui.gif)

*Mission réelle de 3 min 32 sur le lab d'entraînement, attentes accélérées. L'opérateur
refuse ici l'action intrusive : elle n'est pas exécutée.*

> [!WARNING]
> **À n'utiliser que sur des systèmes qui t'appartiennent, ou pour lesquels tu as une
> autorisation écrite.** ARIA est un projet de formation. Tester un système sans
> autorisation est illégal.

## Le problème

Confier des outils de sécurité à un LLM pose trois risques concrets : il peut se tromper
de cible, obéir à un texte piégé renvoyé par la cible, ou présenter une supposition
comme un fait.

ARIA part du principe que cela arrivera, et place les contrôles hors du modèle :

| Risque | Réponse d'ARIA |
|---|---|
| Le LLM invente une commande | Il choisit une action dans un catalogue, avec des paramètres vérifiés. Il n'écrit jamais de shell. |
| Une action vise la mauvaise cible | Chaque cible est comparée au périmètre signé. En cas de doute, c'est refusé. |
| Une action va trop loin | L'engagement limite les catégories permises, et toute action intrusive attend l'accord de l'opérateur. |
| Un outil suit un lien hors périmètre | Un filtrage réseau obligatoire ne lui laisse joindre que sa cible. |
| La cible tente de manipuler le LLM | Ses réponses sont nettoyées, délimitées et traitées comme des données. |
| Le rapport affirme trop | Les résultats d'outils et les hypothèses du LLM sont dans des sections séparées. |
| Quelqu'un retouche le journal | Les événements sont chaînés par hachage : une modification se détecte. |

Le LLM tourne en local avec Ollama : ARIA n'envoie aucune donnée de mission à un service
tiers.

## Comment ça marche

```mermaid
flowchart LR
    E[Engagement signé] --> G
    L[LLM local] -- action proposée --> G{Contrôles en Go}
    O[Opérateur] -- accord si intrusif --> G
    G -- refusé --> J[Journal d'audit]
    G -- autorisé --> S[Outil dans un conteneur jetable]
    S -- résultats --> K[Graphe de connaissances]
    K --> L
    K --> R[Rapport]
    S --> J
```

1. **Reconnaissance** : le LLM choisit les scans nmap à lancer.
2. **Profilage** : ARIA reconnaît le type de cible et choisit un playbook.
3. **Exécution** : nuclei pour le web, énumération SMB pour un hôte réseau.
4. **Validation** : sqlmap, en détection seule, si l'engagement le permet et que
   l'opérateur accepte.
5. **Rapport** : Markdown, JSON et HTML, avec le journal d'audit.

## Confinement mesuré

La cible de test redirige les outils vers un serveur témoin hors périmètre. Voici les
requêtes qu'il a reçues, avec 90 secondes au maximum par outil :

| Outil | Lancé sans ARIA | Avec ARIA | Avec ARIA et la passerelle |
|---|---|---|---|
| sqlmap | 13 941 | **0** | **0** |
| nuclei | 138 | **0** | **0** |

Mesure du 26 décembre 2026, à refaire avec le
[guide de test](docs/GUIDE-DE-TEST.md#4-contrôler-les-garde-fous). Sans ARIA, les
chiffres varient d'un essai à l'autre.

## Essayer

Sans Docker ni LLM, avec Go seulement :

```bash
git clone https://github.com/Tag59/ariav2
cd ariav2
go run ./cmd/aria -engagement examples/engagement.lab.yaml -check 8.8.8.8
```

Réponse attendue : `HORS SCOPE (refusé) : 8.8.8.8`.

**Pour une mission complète sur une cible d'entraînement, suis le
[guide de test](docs/GUIDE-DE-TEST.md).** Il couvre l'installation, l'interface terminal,
la lecture du rapport et la vérification de chaque garde-fou.

## À savoir avant de l'utiliser

- **Chaque outil ne joint que sa cible.** Le filtrage est automatique, DNS compris, et
  sans lui l'outil ne démarre pas. Il demande l'image `aria/garde`.
- **Un nom d'hôte ne suffit pas.** Son adresse IP doit aussi figurer dans le périmètre.
- **La passerelle est facultative.** Elle ouvre à nuclei et sqlmap tout le périmètre, au
  lieu de la seule cible, et note les sorties refusées.
- **« Vérifié » ne veut pas dire « exploitable ».** Un outil l'a relevé, ou la version
  est touchée : l'opérateur doit confirmer.
- **Les hypothèses du LLM peuvent être fausses**, surtout avec un petit modèle.
- **Le catalogue est court** : scan de ports, nuclei, SMB et injection SQL. Les
  playbooks décrivent d'autres étapes, ignorées tant qu'aucun outil ne les réalise.
- **`go install` ne fonctionne pas** : le nom du module diffère de celui du dépôt.

## Le code

| Dossier | Rôle |
|---|---|
| `cmd/` | `aria` (CLI et interface terminal), `ariaegw` (passerelle), `ariacve` (base CVE), `ariabench` (comparaison de modèles) |
| `internal/engagement` | périmètre et règles d'engagement |
| `internal/agent`, `llm`, `promptsafe` | échanges avec le LLM, exécution du plan, validation |
| `internal/tools`, `sandbox`, `egress` | outils, conteneurs et passerelle |
| `internal/audit`, `report`, `cvedb` | journal, rapport et base CVE hors ligne |
| `playbooks/`, `examples/`, `labs/` | méthodes, engagements d'exemple et cible d'entraînement |

## Documentation

- [Guide de test](docs/GUIDE-DE-TEST.md) : essayer ARIA de A à Z.
- [Fonctionnement détaillé](docs/FONCTIONNEMENT.md) : chaque paquet et chaque option.
- [Architecture et modèle de menace](docs/architecture.md) (en anglais).
- [Suivi](docs/SUIVI.md) : ce qui est fait, décidé et prévu.

## Licence

[MIT](LICENSE), sans garantie. L'auteur décline toute responsabilité pour un usage hors
du cadre d'autorisation décrit en haut de cette page.
