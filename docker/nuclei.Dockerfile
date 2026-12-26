# Image contenant nuclei + ses templates, utilisée par l'adapter nuclei_scan.
#
# Construction :  docker build -t aria/nuclei -f docker/nuclei.Dockerfile docker
#
# Le binaire et les templates sont récupérés AU BUILD (Internet disponible) et
# embarqués dans l'image. Au runtime, le conteneur tourne sur un réseau isolé sans
# accès Internet : nuclei charge les templates embarqués via -t /nuclei-templates,
# et on désactive la vérification de mise à jour et l'interaction OOB (interactsh).
FROM alpine:3.20

RUN apk add --no-cache ca-certificates wget unzip git

# Versions figées : deux constructions donnent le même scanner et les mêmes règles.
# Pour les monter, changer les valeurs ci-dessous (l'empreinte du zip est affichée sur
# la page de la version), puis rejouer les tests ARIA_EGRESS_IT de internal/tools.
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG TEMPLATES_VERSION=v10.5.4
ARG TEMPLATES_COMMIT=e7a2f7f0267cc447568b0463bf398a85685e6793

RUN set -eux; \
    wget -qO /tmp/nuclei.zip "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip"; \
    echo "${NUCLEI_SHA256}  /tmp/nuclei.zip" | sha256sum -c -; \
    unzip -o /tmp/nuclei.zip nuclei -d /usr/local/bin; \
    chmod +x /usr/local/bin/nuclei; \
    rm /tmp/nuclei.zip

# Embarque les templates (clonés au build) dans un dossier fixe, lisible par tous.
RUN set -eux; \
    git clone --depth 1 --branch "${TEMPLATES_VERSION}" https://github.com/projectdiscovery/nuclei-templates /nuclei-templates; \
    test "$(git -C /nuclei-templates rev-parse HEAD)" = "${TEMPLATES_COMMIT}"

# Utilisateur non privilégié.
RUN adduser -D -u 1000 scanner
USER scanner
WORKDIR /work
