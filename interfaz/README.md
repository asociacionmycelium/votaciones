# La interfaz

La parte de la plataforma que corre en el navegador del miembro (D20, D30). Hoy tiene la **página de verificación sin conexión**. La interfaz que enseña la huella del acto antes de firmarlo con passkey (A7) viene después (#12).

## Cómo se hace (D30)

- **JavaScript con los tipos en JSDoc**, sin compilar ni empaquetar. El código de `verificar/` es, byte a byte, el que va en la página.
- **Un solo fichero**, `verificar.html`, que lleva dentro el verificador en WebAssembly (`crates/wasm`). Su política de seguridad (CSP) no lo deja conectarse a nada y solo admite el script y el estilo que lleva.
- **Ninguna dependencia** para construir: Rust y wasm-bindgen, con las versiones fijadas del repositorio, y Python 3 sin bibliotecas.
- `typescript` solo **comprueba los tipos**, en un job del CI con `npm ci --ignore-scripts`. Su salida no entra en la página.

| Fichero | Qué es |
|---|---|
| `verificar/verificacion.js` | La lógica, sin DOM: el informe, qué es cada fichero, el SHA-256 |
| `verificar/pagina.js` | La página: elegir o soltar los ficheros y enseñar el informe |
| `verificar/pagina.html` | La plantilla, con el estilo |
| `ensamblar.py` | Junta todo en un fichero, de forma determinista, y escribe los hashes |
| `construir.sh` | Construye el `.wasm` y la página |
| `SHA256SUMS` | Los hashes de lo publicado: el `.wasm` y la página |
| `tests/` | Las pruebas, con `node --test` |
| `jsconfig.json`, `package.json`, `package-lock.json` | Solo para comprobar los tipos |

## Construir y comprobar

```bash
cargo install --locked wasm-bindgen-cli@<versión de wasm-bindgen en Cargo.toml>
interfaz/construir.sh               # target/interfaz: verificar.html, el .wasm y SHA256SUMS; actualiza interfaz/SHA256SUMS
interfaz/construir.sh --comprobar   # falla si lo construido no da los hashes de interfaz/SHA256SUMS
node --test interfaz/tests/*.test.mjs
```

Si cambia el núcleo o la interfaz, cambia el hash: se construye y se hace commit de `interfaz/SHA256SUMS` con el cambio. Lo comprueban el hook `pre-push` (si lo que se sube toca `crates/`, `interfaz/`, `Cargo.toml`, `Cargo.lock` o `rust-toolchain.toml`) y el CI, en dos entornos x86_64 distintos: el runner de Ubuntu y el contenedor de abajo. Cada uno compara con el fichero de git por su cuenta: la comprobación no depende de GitHub.

### En otro sistema

El hash publicado es el de una construcción en **`x86_64-unknown-linux-gnu`**. cargo mete el host de rustc en el hash de metadatos de los proc-macros y, a través de ellos, en el de cada crate; por eso Linux arm64 y macOS arm64 dan otro `.wasm`, aunque lleve las mismas rutas dentro. `construir.sh` se niega a construir con otro host.

En cualquier sistema con Docker (en un Mac con Apple Silicon, por emulación), desde un clon limpio:

```bash
git archive HEAD | docker run --rm -i --platform linux/amd64 \
  rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 bash -c '
    set -e; apt-get update -qq && apt-get install -y -qq python3
    mkdir /repo && cd /repo && tar -x && rustup toolchain install
    cargo install --locked wasm-bindgen-cli@$(sed -n "s/^wasm-bindgen = \"=\(.*\)\"$/\1/p" Cargo.toml)
    interfaz/construir.sh --comprobar'
```

Para comprobar los tipos en local, sin instalar npm, en un contenedor desechable:

```bash
crates/wasm/construir.sh   # los tipos del pegamento
docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/r" -w /r/interfaz node:26-alpine \
  sh -c 'npm ci --ignore-scripts && ./node_modules/.bin/tsc -p jsconfig.json; rm -rf node_modules'
```

## Usar la página

1. Comprueba que el fichero es el publicado: `sha256sum verificar.html`, y compáralo con `interfaz/SHA256SUMS` de la versión que quieres.
2. Ábrelo en el navegador, sin servidor (`file://`). No necesita conexión.
3. Elige, o suelta en la página, la exportación del asunto. Si quieres, también el acta y el fichero de las autoridades de confianza.

La página da el mismo informe que el programa `votaciones-verificar`. Lo que necesita la red (comparar la raíz de Merkle de un sello con su bloque) queda como aviso.
