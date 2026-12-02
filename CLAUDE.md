# CLAUDE.md — votaciones

Plataforma libre de deliberación, votación y acuerdos verificables para cualquier organización. Repositorio **público** (AGPL-3.0-or-later; titular, la Asociación Mycelium). Fase de diseño: lee `README.md`, `docs/requisitos.md`, `docs/decisiones.md` y `docs/marco-legal/README.md`.

## Reglas
1. **El producto es genérico.** Nada de las reglas concretas de una organización entra en el código ni en `docs/`: sus estatutos son configuración de su instancia. Si una regla sale de un caso concreto, se escribe como opción configurable (`docs/requisitos.md`).
2. **El marco legal va por capas** (`docs/marco-legal/`): lo de la Unión Europea en `ue.md`; lo de una jurisdicción y tipo de entidad en `<país>/<tipo>.md`, con su ámbito escrito arriba. Ninguna afirmación legal entra sin cotejarla en fuente primaria vigente (cita literal, identificador y fecha). Si no se puede verificar, se escribe **NO VERIFICADO**.
3. **Ningún dato personal en git**: ni en código, ejemplos, tests, issues ni commits. Datos inventados siempre.
4. **Nunca un dato personal ni su hash en bruto en una cadena de bloques pública** (D6, R12): solo compromisos con un valor secreto guardado fuera de la cadena.
5. **No se aceptan pull requests externos** hasta que exista la política de contribuciones con cesión de derechos (D3).
6. **Las decisiones se escriben aquí** (`docs/decisiones.md`), con el porqué en términos genéricos. Las fuentes externas que se citen tienen que ser públicas: este repositorio no depende de repositorios privados.
7. **Contexto de la primera organización usuaria:** usa la skill `instancia-mycelium`. Lee esas fuentes; no las copies aquí.
8. **Backlog (D8):** issues con una sola `prioridad-1..4` y épicas con sub-issues. Al empezar sin tarea, skill `revisar-backlog`; al terminar, skill `cerrar-sesion`.

## Estado a 02/12/2026
Fase de diseño, sin código. Decisiones D1–D10 y requisitos R1–R18. Backlog: épica #1 «Primera prueba de un acuerdo de extremo a extremo», con #2 (escenario de referencia), #3 (modelo de reglas, D9) y #4 (prueba de Loomio, `docs/investigacion/loomio.md`, D10: la herramienta de deliberación es solo de lectura y el voto, la oposición, el conflicto y el cierre van por una interfaz propia mínima) hechas, y #5–#6 abiertas; sueltas #7 (contrato con transparencia, espera al primer acuerdo real) y #8 (lo NO VERIFICADO). **Siguiente paso:** #5, el registro encadenado, el voto firmado en la interfaz propia, los compromisos y el verificador. Después, #6 (stack, arquitectura y modelo de amenazas).

## Antes de cada push (obligatorio)
1. Invoca el subagente `revisor-publicacion` con el rango que se va a subir (`git log origin/main..HEAD`; en el primer push, todo el árbol). Si devuelve BLOQUEAR, corrige antes de seguir.
2. El hook `pre-push` (`scripts/guardia.sh`) se ejecuta solo. Actívalo una vez por clon con `git config core.hooksPath .githooks`. No lo saltes con `--no-verify`.
