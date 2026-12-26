# Image de la passerelle d'egress ARIA (ariaegw) : un proxy HTTP(S) dont la seule
# politique est le périmètre de l'engagement (engagement.InScope).
#
# Construction (contexte = racine du dépôt, pour disposer des sources Go) :
#   docker build -t aria/egw -f docker/egw.Dockerfile .
#
# Exécution : l'engagement validé est monté en lecture seule et désigné par
# ARIA_ENGAGEMENT ; la passerelle écoute sur :8888.
#   docker run --rm -v "$PWD/engagement.yaml:/engagement.yaml:ro" \
#     -e ARIA_ENGAGEMENT=/engagement.yaml aria/egw
FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /ariaegw ./cmd/ariaegw

FROM alpine:3.20
RUN adduser -D -u 10001 aria
USER aria
COPY --from=build /ariaegw /usr/local/bin/ariaegw
EXPOSE 8888
ENTRYPOINT ["/usr/local/bin/ariaegw"]
