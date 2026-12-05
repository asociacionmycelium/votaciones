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

## Estado a 05/12/2026
Fase de diseño, sin código del producto. Decisiones D1–D19 y requisitos R1–R18. Backlog: épica #1 «Primera prueba de un acuerdo de extremo a extremo», con #2 (escenario de referencia), #3 (modelo de reglas, D9), #4 (prueba de Loomio, D10) y #5 (registro de un asunto, D11–D13) hechas. #6 va por la mitad: ya están el modelo de amenazas (`docs/modelo-de-amenazas.md`) y las decisiones D14–D19. Son las piezas de la capa (el servidor no es de confianza para la integridad; el motor de reglas es una biblioteca pura que comparten la capa y el verificador), el registro del órgano, las altas de credenciales con doble firma (`credenciales.da_fe` en el modelo de reglas), los recibos firmados por la instancia, la cabeza vista en cada acto (el ejemplo se regeneró, con 9 manipulaciones) y la conservación. Sueltas: #7 (contrato con transparencia, espera al primer acuerdo real) y #8 (lo NO VERIFICADO). **Siguiente paso:** el resto de #6, que es el lenguaje y el stack, el almacenamiento y el primer código: el motor de reglas y un verificador que pase `v1-a1.json` y sus manipulaciones. Lo que pide está en «Para la sesión del stack» de `docs/registro/README.md` y en el §5 del modelo de amenazas. El riesgo principal abierto es A7 (la interfaz que engaña con una passkey).

## Antes de cada push (obligatorio)
1. Invoca el subagente `revisor-publicacion` con el rango que se va a subir (`git log origin/main..HEAD`; en el primer push, todo el árbol). Si devuelve BLOQUEAR, corrige antes de seguir.
2. El hook `pre-push` (`scripts/guardia.sh`) se ejecuta solo. Actívalo una vez por clon con `git config core.hooksPath .githooks`. No lo saltes con `--no-verify`.
