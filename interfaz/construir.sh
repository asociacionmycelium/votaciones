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
