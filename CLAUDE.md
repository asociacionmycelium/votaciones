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

## Estado a 08/12/2026
Decisiones D1–D32 y requisitos R1–R20. Backlog: épica #1 «Primera prueba de un acuerdo de extremo a extremo»; hechas #2–#6, #11, #12, #15 y #19. Lo hecho en código:
- el núcleo en Rust (D20), en `crates/`:
  - el motor de reglas: el esquema, la semántica, el resultado con datos abstractos (D22) y los plazos;
  - el verificador `votaciones-verificar`, con los niveles 1 y 2. Pasa `v1-a1.json` y `v2-a1.json` y detecta las 17 manipulaciones con el mismo primer fallo que el script de Python;
  - **el registro del órgano (D15, D16; primer trozo de #13)**, en el ejemplo (`v1-organo.json`, `v2-organo.json`: la constitución firmada por todos y el asunto abierto y cerrado; la apertura cita `registro_organo`) y en los dos verificadores (`crates/registro/src/organo.rs`), con los pasos 9 y 10 y cuatro manipulaciones nuevas. `--organo` en el programa, cuarto argumento de `verificar` en el wasm. Sin él, avisa (normal en la página). Una entrada de alta, baja, composición o clave todavía es un fallo. El servidor aún no lleva registro del órgano;
  - el WebAssembly (`crates/wasm`): `verificar`, `huellaActo` (A7) y `hashEntrada` (D31);
- D21, la agilidad criptográfica: P-256 y Ed25519 están en cuestión (K5), y los recibos pasan a ML-DSA-87. **D32** fija las bibliotecas: `ml-dsa` (RustCrypto) en el verificador y el wasm, `aws-lc-rs` para firmar en el servidor, y en el script `cryptography` más `dilithium-py` para la firma determinista del ejemplo. `cargo-deny` no ve dos de los avisos de `ml-dsa` (solo en GitHub): hay que seguir también esos;
- D23: la sesión va en la cadena de cada asunto;
- **el servidor (D24, #11, cerrada)**, en `crates/servidor`:
  - la configuración de la instancia, con un ejemplo en `crates/servidor/ejemplos/`. La conservación no tiene valor por defecto (D19);
  - el almacenamiento detrás de la interfaz `Almacen`, con SQLite (por defecto) y PostgreSQL. Las cabeceras van aparte de los contenidos y sus nonces, y no se pueden cambiar. El borrado es real en SQLite (`secure_delete`); en PostgreSQL, la fila sigue en el disco hasta el VACUUM;
  - SQLite 3.54.1, sin FTS, R-Tree ni carga de extensiones (`.cargo/config.toml`);
  - la misma batería de tests para los dos. PostgreSQL se prueba con `VOTACIONES_PG_URL_PRUEBAS`; el CI levanta un servicio `postgres:18.7` para eso;
  - **la API HTTP (D26)**, con axum 0.8 y solo HTTP/1.1. `POST /v1/organos/{organo}/asuntos/{asunto}/actos` comprueba cada acto firmado con el verificador entero (`aceptar_acto`) antes de guardarlo. Un voto entra solo con su ronda abierta. `GET …/exportacion` sirve la exportación. `GET /v1/organos/{organo}` da la instancia, sus algoritmos y las reglas del órgano con su YAML, para abrir un asunto desde la página (#20). El binario es `votaciones-servidor <config.yaml>`. Sin autenticación (R10), solo escucha en local. Todos los actos de v1 y v2 entran por ella;
  - **la capa (D27)**: por escrito, `avanzar` abre la votación, la cierra con `cierre_propuesto` (el núcleo, con el código del verificador), repite la ronda si hay empate, escribe el acta y sella cada fase, sin bajar de los plazos mínimos. Lo llama una tarea cada 30 s y la API tras cada escritura. Cada entrada de la capa pasa por el verificador antes de guardarse. El acta sale del registro y de `acta.contenido_minimo`. `POST …/propuesta` (origen `manual`) y `GET …/acta`. El sellador es una interfaz; hoy solo `SinPrueba`;
  - **la oposición y la sesión (D23, D27)**: si las oposiciones llegan al mínimo, `avanzar` escribe y sella `fin_procedimiento_escrito`. Quien preside abre y cierra la votación en sesión con `POST …/sesion/votacion` (`{"convocatoria": "primera"|"segunda"}`) y `POST …/sesion/cierre`; la capa escribe el acta igual que por escrito;
  - **D28**: las rondas van seguidas en todo el asunto. Una ronda por escrito que el fin deja abierta (`hasta_cerrar_votacion`) no tiene cierre, y la sesión vota la siguiente. Lo comprueba el nivel 2 (paso 14);
  - con passkeys de prueba (`tests/comun/passkey.rs`), por la API y con SQLite y PostgreSQL, pasan el verificador: el procedimiento escrito entero, el caso de v2 (oposición → sesión) y la oposición con la votación abierta;
  - **la instancia local con el reloj real** (`tests/instancia_local.rs`, `#[ignore]`, de 2 a 3 min): arranca el programa con reglas de plazos de un minuto (`ejemplos/junta-de-prueba-rapida.yaml`) y lleva un asunto por escrito de principio a fin por HTTP, sin mover el reloj. El CI la lanza con `--ignored` y pasa su exportación por `votaciones-verificar`. El cliente de prueba (`tests/comun/cliente.rs`) llega a la API en memoria o por HTTP;
- D25: el alta y la baja de una credencial se copian, firmadas, a cada asunto abierto (K1, K2). Está decidido, pero falta el código, que va con #13;
- **el sellado con OpenTimestamps (D29, #15, cerrada)**:
  - el formato `.ots` con código propio en `crates/registro/src/ots.rs`, con los límites de python-opentimestamps 0.5.0 y solo sha256, append, prepend, reverse y hexlify. La biblioteca de referencia lee lo que escribe y lo vuelve a escribir igual;
  - el paso 8 del verificador, sin conexión: la prueba sale de `c`, avisa de lo pendiente y da el bloque y la raíz de Merkle de lo confirmado. La cabecera del bloque se compara fuera, con `ots verify`;
  - en el servidor, `sellado` es obligatorio (`ninguno` u `opentimestamps`). La capa guarda el sello sin salir a la red; `completar_sellos`, fuera del cerrojo de escritura, envía `c` y pregunta por la confirmación, y cada prueba pasa por el verificador antes de guardarse;
  - el cliente es reqwest sin HTTP/2, con rustls y **aws-lc-rs** (≥1.19.0, por GHSA-xv35-xp83-5wrf, que RustSec no recoge todavía). ring no: rustls 0.23.48 lo marca obsoleto y su rama principal lo quita. `deny.toml` admite ISC y, solo para `webpki-root-certs` (wasm32), CDLA-Permissive-2.0;
  - los tests usan un calendario falso en memoria (`tests/comun/calendario.rs`) y no salen a la red;
  - **#19, cerrada:** una prueba real (un `c` aleatorio enviado el 07/12/2026) confirmada en los bloques 979161 y 979162, completada por el servidor y por `ots upgrade`, con las raíces comparadas con la cabecera en dos exploradores, es un vector de `crates/registro/tests/sellos_ots.rs` (`tests/datos/`). El servidor guarda el camino de cada calendario; `ots upgrade` descarta el que llega a un bloque que ya tiene: valen las dos. `ots verify` necesita un nodo de Bitcoin;
- serde_json 1.0.157, por RUSTSEC-2026-0649 y -0650 (06/12/2026);
- **la página de verificación sin conexión (D30, #12)**, en `interfaz/`:
  - es un solo `verificar.html` con el verificador en WebAssembly dentro. Su CSP no la deja conectarse a nada, y da el mismo informe que `votaciones-verificar`;
  - **(#20)** explica el resultado en palabras sencillas, con «Qué hacer ahora», y separa los avisos que piden atención (a la vista) de los normales (plegados), cada tipo con su explicación (`CLASES_DE_AVISO` en `verificar/verificacion.js`). Un aviso que no conoce pide atención. «Sin prueba de sello» pide atención: con `sellado: ninguno` sale siempre;
  - es JavaScript con tipos en JSDoc, sin compilar ni empaquetar: lo que está en git es lo que se publica. La arma `interfaz/ensamblar.py`, de forma determinista y sin dependencias. `typescript` 7.0.2 solo comprueba tipos, en un job del CI con `npm ci --ignore-scripts`;
  - los hashes del `.wasm` (`8ef0d8f0…48bdb49d`) y de las dos páginas están en `interfaz/SHA256SUMS`. `interfaz/construir.sh --comprobar` reconstruye y compara: lo hacen el hook `pre-push` y el CI, en el runner y en un contenedor Debian con la imagen oficial de Rust fijada por digest. **Cada cambio del núcleo o de la interfaz cambia el hash**: hay que ejecutar `interfaz/construir.sh` y hacer commit de `SHA256SUMS`;
  - el host de construcción es `x86_64-unknown-linux-gnu`, porque cargo mete el host de rustc en el hash de metadatos de los crates (Linux arm64 y macOS arm64 dan otro `.wasm`). En otro sistema se construye con Docker (`interfaz/README.md`).
- **la página que firma con passkey (D31, #12)**, en `interfaz/firmar/`:
  - la sirve la instancia en `/firmar?organo=…&asunto=…`, porque WebAuthn ata la firma al origen. La protección es de detección: hash publicado, y lo registrado se verifica después;
  - arma el acto desde la exportación, enseña el acto en una frase y su huella antes de firmar, y después vuelve a leer el registro, lo verifica y busca el acto por su huella;
  - **(#20)** si el asunto no está abierto, un formulario arma la apertura por procedimiento escrito: tipo de asunto y cargos de las reglas, fechas con sus plazos mínimos y el censo, con lo que manda cada miembro (`{miembro, credencial}`, de «Crear mi passkey»). Otras aperturas y los actos que no arma se pegan en JSON. Los rechazos de la API y los errores de la passkey se explican en palabras sencillas. Descarga la exportación y el acta, y trae la guía para comprobar su hash;
  - `firmar.html` va en `SHA256SUMS`, con `connect-src 'self'`. El servidor lleva `SHA256SUMS` dentro (`include_str!`) y no arranca con `interfaz.firmar` si la página no da su hash: **tras cambiar la página, hay que recompilar el servidor**. Sirve la CSP en la cabecera y el hash en `Repr-Digest`;
  - **la prueba en navegador** (`interfaz/tests/navegador.mjs`, job `navegador` del CI, unos 3 min): el programa del servidor y un Chrome sin ventana con un autenticador virtual de WebAuthn, por CDP con el WebSocket de Node y sin dependencias. Crea las passkeys, abre el asunto con el formulario, vota, firma el acta, intenta un voto con la votación cerrada, descarga la exportación y el acta, y la página de verificación da el registro por bueno; el CI pasa la exportación por `votaciones-verificar`. En local, `CHROME=` apunta a un Chrome o Chromium (`interfaz/README.md`). Los tests de Node usan una passkey falsa de `node:crypto`.

Hijas abiertas de #1: #13 (hecho el registro del órgano con los pasos 9 y 10; quedan los recibos ML-DSA-87 y el paso 11, las altas y bajas con la entrada `credencial` de D25, y el registro del órgano en el servidor), #14 y #20 (la experiencia de uso de las páginas: hechos los dos trozos; queda probarlas con alguien que no las conozca).

Sueltas: #7 (contrato con transparencia, espera al primer acuerdo real), #8 (lo NO VERIFICADO), #9 (R19, votos fuera de la plataforma), #10 (R20, votantes que no son del órgano), #16 (autenticación R10 y avisos A8), #17 (adaptador de deliberación, D10), #18 (el acta en el libro de actas, R15) y #21 (reducir el `.wasm`, que hace pesar cada página unos 5,4 MB).

**Siguiente paso:** probar las dos páginas con alguien que no las conozca (#20), con datos inventados, y apuntar en #20 lo que salga. Después, la prueba de P-014 con los cargos de la primera organización: con `sellado: opentimestamps`, para que el aviso de «sin prueba de sello» no salga.

En paralelo, el siguiente trozo de #13: la clave de la instancia en la constitución y los recibos ML-DSA-87 con el paso 11, con las bibliotecas de D32 (antes, volver a mirar sus avisos). Después, las altas y bajas (D25). Y #14 (CAdES-B, EdDSA y ML-DSA en el verificador), que reutiliza `ml-dsa`.

## Código
El núcleo está en `crates/` (D20), con la versión de Rust fijada en `rust-toolchain.toml`; el servidor, en `crates/servidor` (D24). Antes de cada commit de código: `cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`. Los vectores del registro los genera `docs/registro/ejemplos/registro_ejemplo.py` (`generar` y `manipular --salida`). No se editan a mano. La interfaz está en `interfaz/` (D30): si un commit cambia `crates/` o `interfaz/`, ejecuta antes `interfaz/construir.sh` y `node --test interfaz/tests/*.test.mjs`, y haz commit de `interfaz/SHA256SUMS`.

## Antes de cada push (obligatorio)
1. Invoca el subagente `revisor-publicacion` con el rango que se va a subir (`git log origin/main..HEAD`; en el primer push, todo el árbol). Si devuelve BLOQUEAR, corrige antes de seguir.
2. El hook `pre-push` (`scripts/guardia.sh`) se ejecuta solo. Actívalo una vez por clon con `git config core.hooksPath .githooks`. No lo saltes con `--no-verify`.
