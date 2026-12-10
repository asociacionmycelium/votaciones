#!/bin/sh
# Construye la imagen del servidor de una plataforma en el CI (imagen.yml, D35).
#
#   imagen/construir-ci.sh <amd64|arm64> [etiqueta-local]
#
# Con una etiqueta local, la carga además en docker con esa etiqueta, para
# probarla con imagen/probar.sh. Con PUBLICA=true, la sube a GHCR ($IMAGEN) por
# su digest, sin etiqueta, y deja el digest en GITHUB_OUTPUT: el job que publica
# junta después los de cada plataforma bajo sha-<7>, sin volver a compilar.
#
# Las dos salidas son de la misma construcción: lo que se sube es lo que se
# prueba, byte a byte (el Id de la imagen cargada es el digest subido). Sin
# ninguna de las dos, solo compila (los PR, en arm64).
#
# Sin atestaciones de buildx: su procedencia copia el evento de GitHub entero
# (mensajes de commit, autores, quién hizo el push) dentro de la imagen. Ya es
# público en el repositorio, pero si un día hubiera que borrar algo del
# historial, la imagen lo seguiría llevando.
set -eu

plataforma=$1
carga=${2:-}
case "$plataforma" in
  amd64 | arm64) ;;
  *) echo "plataforma no prevista: $plataforma" >&2; exit 1 ;;
esac

set -- --platform "linux/$plataforma" --provenance=false --sbom=false \
  --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
  --label "org.opencontainers.image.revision=$GITHUB_SHA" \
  --label "org.opencontainers.image.licenses=AGPL-3.0-or-later" \
  --metadata-file meta.json \
  -f imagen/Dockerfile
if [ -n "$carga" ]; then
  set -- "$@" --output "type=docker,name=$carga"
fi
if [ "${PUBLICA:-false}" = true ]; then
  set -- "$@" --output "type=image,name=$IMAGEN,push-by-digest=true,name-canonical=true,push=true"
fi
docker buildx build "$@" .

if [ "${PUBLICA:-false}" = true ]; then
  digest=$(jq -r '."containerimage.digest"' meta.json)
  case "$digest" in
    sha256:*) ;;
    *) echo "::error::la construcción de $plataforma no dio un digest"; exit 1 ;;
  esac
  echo "digest=$digest" >> "$GITHUB_OUTPUT"
  echo "$plataforma: $IMAGEN@$digest"
fi
