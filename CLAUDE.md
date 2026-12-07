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

## Estado a 07/12/2026
Decisiones D1–D28 y requisitos R1–R20. Backlog: épica #1 «Primera prueba de un acuerdo de extremo a extremo»; hechas #2–#6 y #11. Lo hecho en código:
- el núcleo en Rust (D20), en `crates/`:
  - el motor de reglas: el esquema, la semántica, el resultado con datos abstractos (D22) y los plazos;
  - el verificador `votaciones-verificar`, con los niveles 1 y 2. Pasa `v1-a1.json` y `v2-a1.json` y detecta las 13 manipulaciones con el mismo primer fallo que el script de Python;
  - el WebAssembly (`crates/wasm`): `verificar` y `huellaActo` (A7);
- D21, la agilidad criptográfica: P-256 y Ed25519 están en cuestión (K5), y los recibos pasan a ML-DSA-87;
- D23: la sesión va en la cadena de cada asunto;
- **el servidor (D24, #11, cerrada)**, en `crates/servidor`:
  - la configuración de la instancia, con un ejemplo en `crates/servidor/ejemplos/`. La conservación no tiene valor por defecto (D19);
  - el almacenamiento detrás de la interfaz `Almacen`, con SQLite (por defecto) y PostgreSQL. Las cabeceras van aparte de los contenidos y sus nonces, y no se pueden cambiar. El borrado es real en SQLite (`secure_delete`); en PostgreSQL, la fila sigue en el disco hasta el VACUUM;
  - SQLite 3.54.1, sin FTS, R-Tree ni carga de extensiones (`.cargo/config.toml`);
  - la misma batería de tests para los dos. PostgreSQL se prueba con `VOTACIONES_PG_URL_PRUEBAS`; el CI levanta un servicio `postgres:18.7` para eso;
  - **la API HTTP (D26)**, con axum 0.8 y solo HTTP/1.1. `POST /v1/organos/{organo}/asuntos/{asunto}/actos` comprueba cada acto firmado con el verificador entero (`aceptar_acto`) antes de guardarlo. Un voto entra solo con su ronda abierta. `GET …/exportacion` sirve la exportación. El binario es `votaciones-servidor <config.yaml>`. Sin autenticación (R10), solo escucha en local. Todos los actos de v1 y v2 entran por ella;
  - **la capa (D27)**: por escrito, `avanzar` abre la votación, la cierra con `cierre_propuesto` (el núcleo, con el código del verificador), repite la ronda si hay empate, escribe el acta y sella cada fase, sin bajar de los plazos mínimos. Lo llama una tarea cada 30 s y la API tras cada escritura. Cada entrada de la capa pasa por el verificador antes de guardarse. El acta sale del registro y de `acta.contenido_minimo`. `POST …/propuesta` (origen `manual`) y `GET …/acta`. El sellador es una interfaz; hoy solo `SinPrueba`;
  - **la oposición y la sesión (D23, D27)**: si las oposiciones llegan al mínimo, `avanzar` escribe y sella `fin_procedimiento_escrito`. Quien preside abre y cierra la votación en sesión con `POST …/sesion/votacion` (`{"convocatoria": "primera"|"segunda"}`) y `POST …/sesion/cierre`; la capa escribe el acta igual que por escrito;
  - **D28**: las rondas van seguidas en todo el asunto. Una ronda por escrito que el fin deja abierta (`hasta_cerrar_votacion`) no tiene cierre, y la sesión vota la siguiente. Lo comprueba el nivel 2 (paso 14);
  - con passkeys de prueba (`tests/comun/passkey.rs`), por la API y con SQLite y PostgreSQL, pasan el verificador: el procedimiento escrito entero, el caso de v2 (oposición → sesión) y la oposición con la votación abierta;
  - **la instancia local con el reloj real** (`tests/instancia_local.rs`, `#[ignore]`, de 2 a 3 min): arranca el programa con reglas de plazos de un minuto (`ejemplos/junta-de-prueba-rapida.yaml`) y lleva un asunto por escrito de principio a fin por HTTP, sin mover el reloj. El CI la lanza con `--ignored` y pasa su exportación por `votaciones-verificar`. El cliente de prueba (`tests/comun/cliente.rs`) llega a la API en memoria o por HTTP;
- D25: el alta y la baja de una credencial se copian, firmadas, a cada asunto abierto (K1, K2). Está decidido, pero falta el código, que va con #13;
- serde_json 1.0.157, por RUSTSEC-2026-0649 y -0650 (06/12/2026). Con eso, el SHA-256 del `.wasm` es `9667d39a…41aed1e` (07/12/2026, en local). El CI todavía no lo compara (#12).

Hijas abiertas de #1: #12, #13, #14 y #15 (OpenTimestamps en el sellador, D29 pendiente).

Sueltas: #7 (contrato con transparencia, espera al primer acuerdo real), #8 (lo NO VERIFICADO), #9 (R19, votos fuera de la plataforma), #10 (R20, votantes que no son del órgano), #16 (autenticación R10 y avisos A8), #17 (adaptador de deliberación, D10) y #18 (el acta en el libro de actas, R15).

**Siguiente paso:** #15, OpenTimestamps en el sellador:
- buscar en fuente primaria los avisos de seguridad del cliente de OpenTimestamps y del cliente HTTP saliente, y escribir D29 con la persona;
- un `Sellador` que envía `c` a los calendarios, con un calendario falso en los tests (D27: los tests y la instancia local no envían nada).

En paralelo, #12 (la interfaz verificable), #13 (el registro del órgano, los recibos y la entrada `credencial` de D25) y #14 (CAdES-B, EdDSA y ML-DSA en el verificador).

## Código
El núcleo está en `crates/` (D20), con la versión de Rust fijada en `rust-toolchain.toml`; el servidor, en `crates/servidor` (D24). Antes de cada commit de código: `cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`. Los vectores del registro los genera `docs/registro/ejemplos/registro_ejemplo.py` (`generar` y `manipular --salida`). No se editan a mano.

## Antes de cada push (obligatorio)
1. Invoca el subagente `revisor-publicacion` con el rango que se va a subir (`git log origin/main..HEAD`; en el primer push, todo el árbol). Si devuelve BLOQUEAR, corrige antes de seguir.
2. El hook `pre-push` (`scripts/guardia.sh`) se ejecuta solo. Actívalo una vez por clon con `git config core.hooksPath .githooks`. No lo saltes con `--no-verify`.
