#!/usr/bin/env bash
# Prueba de humo de la imagen del servidor (D35), la misma en el CI y en local:
#
#   imagen/probar.sh [imagen]     (por defecto, votaciones-servidor:prueba)
#
# Arranca la imagen como en un clúster (sistema de ficheros de solo lectura, sin
# capacidades, sin escalar privilegios), con el ejemplo
# crates/servidor/ejemplos/instancia-en-contenedor.yaml sin sellado, para no
# salir a la red. Comprueba que:
#   - la imagen corre con el usuario nonroot;
#   - /firmar da el hash de interfaz/SHA256SUMS, con Repr-Digest y no-transform,
#     y comprimida en gzip (y en brotli, si este curl lo sabe decodificar) da la
#     misma página, con el Repr-Digest de lo comprimido (D56);
#   - la API pide sesión (401);
#   - con una clave que pueden leer otros, el servidor no arranca.
# Al terminar, borra sus contenedores y sus ficheros, también si falla.
set -euo pipefail

raiz=$(cd "$(dirname "$0")/.." && pwd)
imagen=${1:-votaciones-servidor:prueba}
nombre=votaciones-prueba-$$
dir=$(mktemp -d)
usuario="$(id -u):$(id -g)"

limpiar() {
  docker rm -f "$nombre" "$nombre-clave-abierta" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap limpiar EXIT

falla() {
  echo "imagen/probar.sh: $*" >&2
  docker logs "$nombre" >&2 2>&1 || true
  exit 1
}

# La imagen trae su usuario sin privilegios.
[[ $(docker image inspect --format '{{.Config.User}}' "$imagen") == nonroot ]] ||
  falla "la imagen no corre como nonroot"

# La configuración del ejemplo, con sus reglas, y sin sellado.
mkdir -p "$dir/config/reglas" "$dir/secretos" "$dir/datos"
cp "$raiz"/docs/modelo-de-reglas/ejemplos/{junta-de-prueba-a,asamblea-de-prueba}.yaml "$dir/config/reglas/"
python3 -I - "$raiz/crates/servidor/ejemplos/instancia-en-contenedor.yaml" "$dir/config/instancia.yaml" <<'EOF'
import re, sys
texto = open(sys.argv[1], encoding="utf-8").read()
nuevo, n = re.subn(r"^sellado:\n(?:  .*\n)+", "sellado: ninguno\n", texto, flags=re.MULTILINE)
assert n == 1, "el ejemplo no tiene un bloque sellado"
open(sys.argv[2], "w", encoding="utf-8").write(nuevo)
EOF

# La clave, creada por la propia imagen. Corre con el usuario de este sistema,
# que es el dueño de los ficheros montados (en un clúster, el de la imagen).
docker run --rm --user "$usuario" -v "$dir/secretos:/secretos" "$imagen" \
  --clave-nueva /secretos/clave-instancia.key
[[ $(stat -c %a "$dir/secretos/clave-instancia.key") == 600 ]] || falla "la clave nueva no tiene permisos 600"

arrancar() {
  docker run -d --name "$1" --user "$usuario" \
    --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
    -p 127.0.0.1::8080 \
    -v "$dir/config:/config:ro" -v "$2:/secretos:ro" -v "$dir/datos:/datos" \
    "$imagen" >/dev/null
}

arrancar "$nombre" "$dir/secretos"
puerto=$(docker port "$nombre" 8080/tcp | head -1 | sed 's/.*://')
url="http://127.0.0.1:$puerto"
for _ in $(seq 60); do
  curl -fsS -o /dev/null "$url/firmar" 2>/dev/null && break
  [[ $(docker inspect --format '{{.State.Running}}' "$nombre") == true ]] || falla "el servidor se ha parado"
  sleep 0.5
done

# La página que sirve es la publicada.
esperado=$(awk '$2 == "firmar.html" { print $1 }' "$raiz/interfaz/SHA256SUMS")
servido=$(curl -fsS "$url/firmar" | sha256sum | cut -d' ' -f1)
[[ -n $esperado && $servido == "$esperado" ]] || falla "/firmar da $servido; SHA256SUMS dice $esperado"
cabeceras=$(curl -fsS -D - -o /dev/null "$url/firmar" | tr -d '\r')
digest=$(python3 -I -c 'import base64, sys; print(base64.b64encode(bytes.fromhex(sys.argv[1])).decode())' "$esperado")
grep -qix "repr-digest: sha-256=:$digest:" <<<"$cabeceras" || falla "Repr-Digest no es el de la página"
grep -qi '^cache-control:.*no-transform' <<<"$cabeceras" || falla "falta Cache-Control: no-transform"
grep -qix 'vary: accept-encoding' <<<"$cabeceras" || falla "falta Vary: Accept-Encoding"

# Comprimida (D56): en gzip, lo decodificado es la página publicada y
# Repr-Digest es el de los bytes comprimidos.
curl -fsS -H 'Accept-Encoding: gzip' -D "$dir/cabeceras-gzip" -o "$dir/pagina.gz" "$url/firmar"
cabeceras=$(tr -d '\r' <"$dir/cabeceras-gzip")
grep -qix 'content-encoding: gzip' <<<"$cabeceras" || falla "/firmar no sale en gzip si se pide"
[[ $(gzip -dc <"$dir/pagina.gz" | sha256sum | cut -d' ' -f1) == "$esperado" ]] ||
  falla "/firmar en gzip no da la página publicada"
digest_gz=$(python3 -I -c 'import base64, hashlib, sys; print(base64.b64encode(hashlib.sha256(open(sys.argv[1], "rb").read()).digest()).decode())' "$dir/pagina.gz")
grep -qix "repr-digest: sha-256=:$digest_gz:" <<<"$cabeceras" || falla "Repr-Digest de /firmar en gzip no es el de lo comprimido"
# En brotli, si este curl lo sabe decodificar.
if curl -V | grep -qi brotli; then
  cabeceras=$(curl -fsS --compressed -H 'Accept-Encoding: br' -D - -o "$dir/pagina.br-decodificada" "$url/firmar" | tr -d '\r')
  grep -qix 'content-encoding: br' <<<"$cabeceras" || falla "/firmar no sale en brotli si se pide"
  [[ $(sha256sum <"$dir/pagina.br-decodificada" | cut -d' ' -f1) == "$esperado" ]] ||
    falla "/firmar en brotli no da la página publicada"
fi

# Sin sesión, la API no da nada.
codigo=$(curl -s -o /dev/null -w '%{http_code}' "$url/v1/organos/junta_de_prueba")
[[ $codigo == 401 ]] || falla "GET /v1/organos/junta_de_prueba sin sesión da $codigo, no 401"

# Con una clave que pueden leer otros, no arranca.
mkdir "$dir/secretos-abiertos"
cp "$dir/secretos/clave-instancia.key" "$dir/secretos-abiertos/"
chmod 644 "$dir/secretos-abiertos/clave-instancia.key"
docker rm -f "$nombre" >/dev/null
rm -f "$dir"/datos/*
arrancar "$nombre-clave-abierta" "$dir/secretos-abiertos"
estado=$(docker wait "$nombre-clave-abierta")
[[ $estado != 0 ]] || falla "arranca con una clave con permisos 644"
docker logs "$nombre-clave-abierta" 2>&1 | grep -q "la pueden leer otros usuarios" ||
  falla "el error de la clave abierta no lo explica"

echo "imagen/probar.sh: $imagen pasa (página $servido)"
