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
Decisiones D1–D26 y requisitos R1–R20. Backlog: épica #1 «Primera prueba de un acuerdo de extremo a extremo»; hechas #2–#6. Lo hecho en código:
- el núcleo en Rust (D20), en `crates/`:
  - el motor de reglas: el esquema, la semántica, el resultado con datos abstractos (D22) y los plazos;
  - el verificador `votaciones-verificar`, con los niveles 1 y 2. Pasa `v1-a1.json` y `v2-a1.json` y detecta las 13 manipulaciones con el mismo primer fallo que el script de Python;
  - el WebAssembly (`crates/wasm`): `verificar` y `huellaActo` (A7);
- D21, la agilidad criptográfica: P-256 y Ed25519 están en cuestión (K5), y los recibos pasan a ML-DSA-87;
- D23: la sesión va en la cadena de cada asunto;
- **el servidor (D24, #11)**, en `crates/servidor`:
  - la configuración de la instancia, con un ejemplo en `crates/servidor/ejemplos/`. La conservación no tiene valor por defecto (D19);
  - el almacenamiento detrás de la interfaz `Almacen`, con SQLite (por defecto) y PostgreSQL. Las cabeceras van aparte de los contenidos y sus nonces, y no se pueden cambiar. El borrado es real en SQLite (`secure_delete`); en PostgreSQL, la fila sigue en el disco hasta el VACUUM;
  - SQLite 3.54.1, sin FTS, R-Tree ni carga de extensiones (`.cargo/config.toml`);
  - la misma batería de tests para los dos. PostgreSQL se prueba con `VOTACIONES_PG_URL_PRUEBAS`; el CI levanta un servicio `postgres:18.7` para eso;
  - **la API HTTP (D26)**, con axum 0.8 y solo HTTP/1.1. `POST /v1/organos/{organo}/asuntos/{asunto}/actos` comprueba cada acto firmado con el verificador entero (`aceptar_acto`) antes de guardarlo. Un voto entra solo con su ronda abierta. `GET …/exportacion` sirve la exportación. El binario es `votaciones-servidor <config.yaml>`. Sin autenticación (R10), solo escucha en local. Todos los actos de v1 y v2 entran por ella;
- D25: el alta y la baja de una credencial se copian, firmadas, a cada asunto abierto (K1, K2). Está decidido, pero falta el código, que va con #13;
- el SHA-256 del `.wasm` cambió el 06/12/2026 por `fecha_rfc3339` en `reglas`. El CI y una máquina local dan el mismo, pero el CI todavía no lo compara.

Sueltas: #7 (contrato con transparencia, espera al primer acuerdo real), #8 (lo NO VERIFICADO), #9 (R19, votos fuera de la plataforma) y #10 (R20, votantes que no son del órgano).

**Siguiente paso:** seguir con #11, hacia el asunto de prueba de extremo a extremo:
- las entradas de la capa por el servidor: la versión de la propuesta, la apertura de votación, el cierre (recuento y resultado con el motor) y el acta;
- el sellador de cada fase (D13);
- después, el adaptador de deliberación, los avisos y la autenticación (R10).

En paralelo, #12 (la interfaz verificable), #13 (el registro del órgano, los recibos y la entrada `credencial` de D25) y #14 (CAdES-B, EdDSA y ML-DSA en el verificador).

## Código
El núcleo está en `crates/` (D20), con la versión de Rust fijada en `rust-toolchain.toml`; el servidor, en `crates/servidor` (D24). Antes de cada commit de código: `cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`. Los vectores del registro los genera `docs/registro/ejemplos/registro_ejemplo.py` (`generar` y `manipular --salida`). No se editan a mano.

## Antes de cada push (obligatorio)
1. Invoca el subagente `revisor-publicacion` con el rango que se va a subir (`git log origin/main..HEAD`; en el primer push, todo el árbol). Si devuelve BLOQUEAR, corrige antes de seguir.
2. El hook `pre-push` (`scripts/guardia.sh`) se ejecuta solo. Actívalo una vez por clon con `git config core.hooksPath .githooks`. No lo saltes con `--no-verify`.
