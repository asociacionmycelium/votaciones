#!/usr/bin/env bash
# Construye la página de verificación sin conexión (D30) en target/interfaz:
# el núcleo en WebAssembly (crates/wasm/construir.sh) y la página de un solo
# fichero (interfaz/ensamblar.py).
#
#   interfaz/construir.sh              construye y actualiza interfaz/SHA256SUMS
#   interfaz/construir.sh --comprobar  construye y falla si no da los hashes de
#                                      interfaz/SHA256SUMS (el CI y el pre-push)
#
# No necesita la red más que para lo que ya pide cargo, ni GitHub: cualquiera
# con un clon comprueba que lo publicado sale de este código.
set -euo pipefail

raiz=$(cd "$(dirname "$0")/.." && pwd)
cd "$raiz"

comprobar=0
case "${1:-}" in
  "") ;;
  --comprobar) comprobar=1 ;;
  *) echo "uso: interfaz/construir.sh [--comprobar]" >&2; exit 2 ;;
esac

# El hash publicado es el de una construcción en x86_64-unknown-linux-gnu: cargo
# mete el host de rustc en el hash de metadatos de los proc-macros y, a través
# de ellos, en el de cada crate, y eso cambia el .wasm. En otro sistema, se
# construye en el contenedor de interfaz/README.md («En otro sistema»).
host=$(rustc -vV | sed -n 's/^host: //p')
if [[ "$host" != x86_64-unknown-linux-gnu ]]; then
  echo "error: el host de rustc es $host; el hash publicado es el de x86_64-unknown-linux-gnu" >&2
  echo "  construye en el contenedor de interfaz/README.md («En otro sistema»)" >&2
  exit 2
fi

crates/wasm/construir.sh >/dev/null
python3 -I interfaz/ensamblar.py "$raiz" >/dev/null

if [[ $comprobar == 1 ]]; then
  if ! diff -u interfaz/SHA256SUMS target/interfaz/SHA256SUMS; then
    echo "error: lo construido no da los hashes de interfaz/SHA256SUMS (arriba, la diferencia)." >&2
    echo "  Si el cambio del núcleo o de la interfaz es a propósito: interfaz/construir.sh y commit de interfaz/SHA256SUMS." >&2
    exit 1
  fi
  echo "interfaz/SHA256SUMS: lo construido coincide"
else
  cp target/interfaz/SHA256SUMS interfaz/SHA256SUMS
fi
cat interfaz/SHA256SUMS
