# CLAUDE.md — votaciones

Plataforma libre de deliberación, votación y acuerdos verificables para cualquier organización. Repositorio **público** (AGPL-3.0-or-later; titular, la Asociación Mycelium). Lee `README.md`, `docs/requisitos.md`, `docs/decisiones.md` y `docs/marco-legal/README.md`.

## Reglas
1. **El producto es genérico.** Nada de las reglas concretas de una organización entra en el código ni en `docs/`: sus estatutos son configuración de su instancia. Si una regla sale de un caso concreto, se escribe como opción configurable (`docs/requisitos.md`).
2. **El marco legal va por capas** (`docs/marco-legal/`): lo de la Unión Europea en `ue.md`; lo de una jurisdicción y tipo de entidad en `<país>/<tipo>.md`, con su ámbito escrito arriba. Ninguna afirmación legal entra sin cotejarla en fuente primaria vigente (cita literal, identificador y fecha). Si no se puede verificar, se escribe **NO VERIFICADO**.
3. **Ningún dato personal en git**: ni en código, ejemplos, tests, issues ni commits. Datos inventados siempre.
4. **Nunca un dato personal ni su hash en bruto en una cadena de bloques pública** (D6, R12): solo compromisos con un valor secreto guardado fuera de la cadena.
5. **No se aceptan pull requests externos** hasta que exista la política de contribuciones con cesión de derechos (D3).
6. **Las decisiones se escriben aquí** (`docs/decisiones.md`), con el porqué en términos genéricos. Las fuentes externas que se citen tienen que ser públicas: este repositorio no depende de repositorios privados.
7. **Contexto de la primera organización usuaria:** usa la skill `instancia-mycelium`. Lee esas fuentes; no las copies aquí.
8. **Backlog (D8):** issues con una sola `prioridad-1..4` y épicas con sub-issues. Al empezar sin tarea, skill `revisar-backlog`; al terminar, skill `cerrar-sesion`.

## Estado a 06/12/2026
Primer código. Decisiones D1–D23 y requisitos R1–R20. Backlog: épica #1 «Primera prueba de un acuerdo de extremo a extremo». Están hechas #2–#6. #6 (stack) se cerró con el stack decidido:
- el modelo de amenazas y D14–D19;
- D20: el núcleo en Rust (formato, motor de reglas y verificador), que compila a programa y a WebAssembly, con la interfaz en TypeScript;
- D21: la agilidad criptográfica. El 02/12/2026, ONCD, NSA y CISA avisaron de descubrimientos de IA que afectan a «some cryptography»; P-256 y Ed25519 quedan en cuestión (amenaza K5). El verificador avisa de ellos y los recibos pasan a ML-DSA-87;
- el código en `crates/`. El motor de reglas carga el YAML, hace el esquema y la comprobación semántica, calcula el resultado y comprueba los plazos. El verificador (`votaciones-verificar`) hace los niveles 1 y 2. Pasa `v1-a1.json` (por escrito) y `v2-a1.json` (oposición y sesión), y rechaza las 13 manipulaciones de `docs/registro/ejemplos/manipulaciones/`. Las 10 de nivel 1 dan el mismo primer fallo que el script de Python; las 3 de nivel 2 pasan la integridad y las detecta el motor. CI `nucleo` y `cargo-deny`;
- D22: el cálculo del resultado usa datos abstractos (censo, exclusiones, asistencia y votos), sin suponer un tamaño de órgano ni el origen del voto. Sus casos están en `docs/modelo-de-reglas/casos/resultado.json`;
- D23: la sesión va en la cadena de cada asunto (convocatoria, asistencia, retirada y delegación firmadas, y el fin del procedimiento escrito por la oposición). El motor comprueba los plazos con datos abstractos; sus casos están en `docs/modelo-de-reglas/casos/plazos.json`. Amenazas nuevas: A12, A13 y M8;
- el núcleo en WebAssembly (`crates/wasm`): `verificar` y `huellaActo` (A7). `crates/wasm/construir.sh` lo construye para el navegador, sin rutas de la máquina y con su SHA-256. La prueba de Node da el mismo informe que el programa nativo en los 15 vectores. `getrandom` ya trae su backend del navegador (`wasm_js`, activado por `jsonschema` y `ahash`).

Sueltas: #7 (contrato con transparencia, espera al primer acuerdo real), #8 (lo NO VERIFICADO), #9 (R19, votos fuera de la plataforma) y #10 (R20, votantes que no son del órgano).

**Siguiente paso:** las hijas de #1 que salen de #6, todas `prioridad-2`. Para cerrar la épica hacen falta sobre todo #11 y #12:
- #11: el servidor, el almacenamiento y la configuración de la instancia, con K1, los nonces, la clave y los avisos. Empieza por una decisión nueva sobre el lenguaje y el almacenamiento;
- #12: la interfaz verificable (A7) y la página de verificación. El CI y una máquina local dieron el mismo hash del `.wasm`, pero el CI todavía no lo comprueba;
- #13: el registro del órgano y los recibos ML-DSA-87;
- #14: CAdES-B, EdDSA y ML-DSA en el verificador.

## Código
El núcleo está en `crates/` (D20), con la versión de Rust fijada en `rust-toolchain.toml`. Antes de cada commit de código: `cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`. Los vectores del registro los genera `docs/registro/ejemplos/registro_ejemplo.py` (`generar` y `manipular --salida`). No se editan a mano.

## Antes de cada push (obligatorio)
1. Invoca el subagente `revisor-publicacion` con el rango que se va a subir (`git log origin/main..HEAD`; en el primer push, todo el árbol). Si devuelve BLOQUEAR, corrige antes de seguir.
2. El hook `pre-push` (`scripts/guardia.sh`) se ejecuta solo. Actívalo una vez por clon con `git config core.hooksPath .githooks`. No lo saltes con `--no-verify`.
