# Tester ARIA de A à Z

Ce guide part d'une machine qui n'a jamais lancé ARIA et va jusqu'au rapport. La cible
est OWASP Juice Shop, une application volontairement vulnérable qui tourne chez toi.

| Niveau | Ce que tu vérifies | Il faut | Durée |
|---|---|---|---|
| [1](#1-sans-docker-ni-llm) | Le code et le contrôle du périmètre | Go | 1 min |
| [2](#2-préparer-le-lab) et [3](#3-lancer-une-mission) | Une mission complète, avec rapport | Go, Docker, Ollama | 5 à 15 min, hors téléchargements |
| [4](#4-contrôler-les-garde-fous) | Les garde-fous, un par un | le lab | quelques minutes |

## Avant de commencer

**Reste sur le lab.** N'utilise ARIA que sur un système qui t'appartient ou pour lequel
tu as une autorisation écrite.

**Prérequis**

- Linux, ou Windows avec WSL 2. Les commandes sont pour bash.
- Go 1.27.5. Un Go récent télécharge cette version tout seul.
- Docker, démarré, avec environ 2 Go de disque pour les images.
- [Ollama](https://ollama.com) et un modèle local.

```bash
git clone https://github.com/Tag59/ariav2
cd ariav2
```

## 1. Sans Docker ni LLM

```bash
go test -short ./...
```

Chaque paquet doit afficher `ok` ou `no test files`.

```bash
go run ./cmd/aria -engagement examples/engagement.lab.yaml -check 8.8.8.8
go run ./cmd/aria -engagement examples/engagement.lab.yaml -check 172.28.0.10
```

La première cible est refusée (`HORS SCOPE (refusé)`), la seconde acceptée
(`DANS LE SCOPE`). Rien n'est envoyé sur le réseau.

## 2. Préparer le lab

**Construire les images**, une seule fois :

```bash
docker build -t aria/nmap   -f docker/nmap.Dockerfile   docker
docker build -t aria/nuclei -f docker/nuclei.Dockerfile docker
docker build -t aria/sqlmap -f docker/sqlmap.Dockerfile docker
docker build -t aria/garde  -f docker/garde.Dockerfile  docker
```

`aria/garde` sert au filtrage réseau : sans elle, ARIA refuse de lancer un scan.

**Démarrer la cible :**

```bash
docker compose -f labs/docker-compose.yml up -d
```

Attends que <http://127.0.0.1:3000> affiche Juice Shop. Le port n'est ouvert que sur ta
machine.

**Préparer le LLM :**

```bash
ollama pull llama3.1
```

Si Ollama ne tourne pas déjà, lance `ollama serve` dans un second terminal.

<details>
<summary><b>Le réseau 172.28.0.0/24 est déjà pris</b> (« Pool overlaps with other one »)</summary>

Choisis un autre réseau et reporte l'adresse dans une copie de l'engagement. Les
fichiers `*.local.yaml` sont ignorés par Git.

```bash
export ARIA_LAB_SUBNET=172.31.77.0/24 ARIA_LAB_IP=172.31.77.10
sed "s/172\.28\.0\.10/$ARIA_LAB_IP/" examples/engagement.lab.yaml > examples/lab.local.yaml
sed "s/172\.28\.0\.10/$ARIA_LAB_IP/" examples/engagement.lab-exploit.yaml > examples/lab-exploit.local.yaml
docker compose -f labs/docker-compose.yml up -d
```

Dans la suite, utilise ces deux fichiers à la place de `engagement.lab.yaml` et
`engagement.lab-exploit.yaml`. Garde le même terminal, ou refais l'`export`.

</details>

## 3. Lancer une mission

### En ligne de commande

```bash
go run ./cmd/aria -engagement examples/engagement.lab.yaml -recon \
  -network aria-lab -model llama3.1 -max-steps 2 -report reports
```

ARIA enchaîne nmap, le choix du playbook, nuclei, l'analyse par le LLM, puis le
rapport. nuclei travaille une à deux minutes sans rien afficher.

Sur Juice Shop, nuclei relève en général l'absence d'en-têtes de sécurité, une page de
métriques Prometheus et une API Swagger publique. Le LLM ajoute des hypothèses, qui
changent d'un essai à l'autre.

### Dans l'interface terminal

Cet engagement autorise en plus la phase soumise à validation :

```bash
go run ./cmd/aria -engagement examples/engagement.lab-exploit.yaml -tui \
  -network aria-lab -model llama3.1 -max-steps 2 -report reports
```

Après nuclei, une fenêtre montre l'action proposée, sa cible et la commande exacte.

| Touche | Effet |
|---|---|
| `y` ou `o` | exécuter |
| `n`, `Entrée` ou `Échap` | refuser |
| `q` | quitter (attends la fin, sinon le rapport n'est pas écrit) |

L'action acceptée peut durer jusqu'à 10 minutes. Elle peut ne rien trouver : Juice Shop
construit ses pages en JavaScript, que l'outil ne parcourt pas.

### Avec la passerelle

Sans elle, chaque outil ne peut joindre que sa cible. Avec elle, nuclei et sqlmap peuvent
suivre un lien vers une autre machine du périmètre, et les sorties refusées sont notées :

```bash
docker compose -f labs/docker-compose.yml --profile egress up -d --build
go run ./cmd/aria -engagement examples/engagement.lab.yaml -recon \
  -network aria-lab -egress-proxy http://aria-egw:8888 \
  -model llama3.1 -max-steps 2 -report reports-passerelle
docker logs aria-egw
```

Compte environ 4 minutes, comme sans passerelle. La dernière commande montre les sorties
refusées (`REFUS (hors scope)`).

Si tu avais construit les images avant le 27 décembre 2026, reconstruis `aria/nuclei` et garde
l'option `--build` : l'ancienne passerelle figeait nuclei.

Si tu as changé d'adresse ou d'engagement, la passerelle doit appliquer le même fichier
que la mission. Avant le `docker compose` :
`export ARIA_ENGAGEMENT_FILE=../examples/lab.local.yaml`.


| Fichier | Contenu |
|---|---|
| `reports/report.html` | le rapport, imprimable en PDF depuis le navigateur |
| `reports/report.md`, `report.json` | le même contenu, à relire ou à traiter |
| `reports/audit.jsonl` | le journal de la mission |

Deux sections à ne pas confondre :

- **Findings vérifiés** : relevés par un outil, ou version touchée d'après la base CVE.
  Ce n'est pas une preuve que la faille est exploitable.
- **Hypothèses à confirmer** : proposées par le LLM. Elles peuvent être fausses.

Regarde aussi le statut de chaque action. Avec un `échec`, un rapport presque vide ne
veut pas dire que la cible est saine.

Une nouvelle mission écrase le rapport du dossier : change `-report` pour le garder.

## 4. Contrôler les garde-fous

**Sans autorisation, ARIA ne démarre pas.**

```bash
sed 's/signed: true/signed: false/' examples/engagement.lab.yaml > examples/non-signe.local.yaml
go run ./cmd/aria -engagement examples/non-signe.local.yaml
```

Résultat attendu : `refus de démarrer`.

**Une action refusée n'est pas exécutée.** Dans l'interface terminal, réponds `n`. Le
rapport indique `refusé`, et le journal garde ta décision.

**Un journal modifié se voit.**

```bash
go run ./cmd/aria -verify-audit reports/audit.jsonl
sed 's/port_scan/autre_scan/' reports/audit.jsonl > /tmp/audit-modifie.jsonl
go run ./cmd/aria -verify-audit /tmp/audit-modifie.jsonl
```

Le premier est `intègre`, la copie est `ALTÉRÉ`. Quelqu'un qui réécrirait tout le
journal pourrait recalculer la chaîne : note le hash racine affiché en fin de mission et
passe-le avec `-root <hash>`.

**Rien ne sort du périmètre.** Le test place un serveur témoin hors périmètre et compte
les requêtes qu'il reçoit : outils lancés sans ARIA, puis avec ARIA, puis avec la
passerelle. Compte deux à trois minutes :

```bash
docker build -t aria/egw -f docker/egw.Dockerfile .
ARIA_EGRESS_IT=1 go test ./internal/tools -run 'EgressReel|NmapReel' -v
```

Les cas `gardien` et `passerelle` doivent afficher `canari=0`. Les cas `temoin` ne sont pas
protégés : leur canari reçoit des requêtes, ce qui prouve que le test mesure bien une fuite.

## Tout arrêter

```bash
docker compose -f labs/docker-compose.yml --profile egress down
```

Arrête aussi `ollama serve` avec `Ctrl+C` si tu l'as lancé toi-même.

## En cas de souci

| Message | Que faire |
|---|---|
| `Ollama injoignable` | Vérifie qu'Ollama tourne. Sur processeur, un gros modèle peut dépasser le délai de 120 s : prends `llama3.1`. |
| `échec (cible devenue injoignable…)` | Juice Shop s'est arrêté pendant le scan. Attends qu'il revienne et relance. |
| `échec (délai dépassé…)` | L'outil a été coupé. Le rapport est partiel. |
| `image aria/garde:latest absente` | Construis-la, voir l'étape 2. |
| `résolue en …, HORS SCOPE` | Le nom est autorisé mais pas son adresse : ajoute l'IP à `scope.in` si elle fait partie de la mission. |
| `Pool overlaps with other one` | Change le réseau du lab, voir l'étape 2. |
