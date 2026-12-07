#!/usr/bin/env bash
# Construye el núcleo en WebAssembly con su pegamento de JavaScript para el
# navegador (D20) y escribe el SHA-256 del .wasm (A7). El resultado queda en
# target/wasm/web y no se publica en git.
#
# Necesita la CLI wasm-bindgen de la misma versión que la dependencia:
#   cargo install --locked wasm-bindgen-cli@<versión de Cargo.toml>
set -euo pipefail

raiz=$(cd "$(dirname "$0")/../.." && pwd)
cd "$raiz"
salida=target/wasm/web

version=$(sed -n 's/^wasm-bindgen = "=\(.*\)"$/\1/p' Cargo.toml)
instalada=$(wasm-bindgen --version | awk '{print $2}')
if [[ -z "$version" || "$instalada" != "$version" ]]; then
  echo "error: wasm-bindgen $instalada instalada; Cargo.toml pide =$version" >&2
  echo "  cargo install --locked wasm-bindgen-cli@$version" >&2
  exit 2
fi

# Sin las rutas de esta máquina en el .wasm (las ubicaciones de los pánicos):
# no dicen quién lo construyó, y el hash no depende de dónde se construye.
# (`trim-paths` de cargo todavía no es estable.)
registro="${CARGO_HOME:-$HOME/.cargo}/registry/src"
printf -v sep '\x1f'
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$registro=/cargo/registry/src$sep--remap-path-prefix=$raiz=/votaciones"

# La ruta del .wasm la dice cargo: no se supone el diseño de target/.
wasm=$(cargo build -p votaciones-wasm --target wasm32-unknown-unknown --profile wasm --locked \
  --message-format=json-render-diagnostics |
  python3 -c '
import json, sys
for linea in sys.stdin:
    m = json.loads(linea)
    if m.get("reason") == "compiler-artifact" and m["target"]["name"] == "votaciones_wasm":
        print(*[f for f in m["filenames"] if f.endswith(".wasm")])
')
[[ -f "$wasm" ]] || { echo "error: no se encuentra el .wasm de votaciones-wasm" >&2; exit 1; }

rm -rf "$salida"
# Sin los nombres de las funciones: no hacen falta para usarlo y son la mitad del tamaño.
wasm-bindgen --target web --remove-name-section --out-dir "$salida" "$wasm"
# sha256sum o, en macOS, shasum: los dos escriben «hash  fichero».
if command -v sha256sum >/dev/null; then suma=(sha256sum); else suma=(shasum -a 256); fi
(cd "$salida" && "${suma[@]}" votaciones_wasm_bg.wasm | tee votaciones_wasm_bg.wasm.sha256)
