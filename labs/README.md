# Labs — cibles vulnérables isolées

Stack Docker de démonstration pour ARIA : une cible volontairement vulnérable
(OWASP Juice Shop) sur un **réseau Docker isolé** dédié (`aria-lab`, 172.28.0.0/24),
avec une IP fixe (172.28.0.10) pour que le périmètre de l'engagement soit prévisible.

**À n'utiliser que sur ce réseau isolé**, jamais exposé à Internet ni à un LAN de
production.

## Démarrer / arrêter le lab

```bash
docker compose -f labs/docker-compose.yml up -d      # démarre Juice Shop
docker compose -f labs/docker-compose.yml --profile egress down   # arrête et nettoie
```

Si 172.28.0.0/24 est déjà utilisé sur ta machine, définis `ARIA_LAB_SUBNET` et
`ARIA_LAB_IP`, puis reporte l'IP dans l'engagement. L'option `--profile egress`
démarre aussi la passerelle d'egress (voir l'en-tête du fichier compose).

La cible est visible sur http://127.0.0.1:3000 pendant la démo.

## Lancer une reconnaissance ARIA contre le lab

Prérequis : Docker lancé, images ARIA construites ([guide de test](../docs/GUIDE-DE-TEST.md), étape 2),
Ollama lancé avec le modèle voulu (`ollama pull qwen3:8b`).

```bash
go run ./cmd/aria -engagement examples/engagement.lab.yaml -recon -network aria-lab
```

Le conteneur nmap joint la cible par le réseau `aria-lab`, et un filtrage lui interdit tout le reste. ARIA refuse
toute cible hors du périmètre défini dans l'engagement.

Parcours complet, avec l'interface terminal et les garde-fous :
[guide de test](../docs/GUIDE-DE-TEST.md).
