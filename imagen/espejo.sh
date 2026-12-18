#!/bin/sh
# Copia a GHCR las imágenes de imagen/espejo.txt, con el mismo digest (#52).
#
#   imagen/espejo.sh
#
# Lo lanza el workflow `espejo`, con la sesión de GHCR abierta. Una copia que
# ya está con su digest no se vuelve a bajar de Docker Hub. Si el digest de la
# copia no es el del original, falla: el CI no puede usar una imagen distinta de
# la que dice su referencia (D30, D35).
set -eu

lista=$(dirname "$0")/espejo.txt

grep -v -e '^#' -e '^[[:space:]]*$' "$lista" | while read -r origen copia; do
  digest=${origen##*@}
  case "$digest" in
    sha256:*) ;;
    *) echo "sin digest: $origen" >&2; exit 1 ;;
  esac

  if docker buildx imagetools inspect "${copia%:*}@$digest" >/dev/null 2>&1; then
    echo "ya está: $copia ($digest)"
  else
    echo "copia: $origen -> $copia"
    docker buildx imagetools create --tag "$copia" "$origen"
  fi

  obtenido=$(docker buildx imagetools inspect "$copia" --format '{{json .Manifest.Digest}}' | tr -d '"')
  if [ "$obtenido" != "$digest" ]; then
    echo "la copia $copia da $obtenido, y el original $digest" >&2
    exit 1
  fi
  echo "bien: $copia@$digest"
done
