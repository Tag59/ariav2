# Image du gardien réseau : nftables, rien d'autre. ARIA l'utilise pour que chaque outil
# ne puisse joindre que sa cible (voir internal/sandbox/garde.go).
#
# Construction :  docker build -t aria/garde -f docker/garde.Dockerfile docker
FROM alpine:3.20

RUN apk add --no-cache nftables
