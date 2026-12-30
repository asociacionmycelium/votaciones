---
name: cerrar-sesion
description: Cierre de una sesión de trabajo en `votaciones`, la plataforma libre de votaciones y acuerdos. Consolida el repositorio público en `main` y en `origin`, con commits firmados, la guardia y el revisor de publicación en verde y el CI pasando. Deja por escrito las decisiones (`docs/decisiones.md`), los requisitos, el backlog en issues con prioridad y épicas, lo que vaya para la Junta de la primera organización usuaria y el estado en CLAUDE.md. Comprueba que todo lo legal escrito hoy está cotejado en fuente primaria y que ninguna regla de una organización ha entrado en el producto. Revisa la salud de la organización en GitHub y termina con `/wiki close`. Úsala siempre que se dé por terminada la sesión, aunque no se pida: "cerramos", "lo dejamos por hoy", "cerrar sesión", "terminamos", "ya está por hoy".
---

# Cerrar sesión (votaciones)

> Adaptada de `cerrar-sesion` de `transparencia`.

**La conversación no es un sitio donde guardar cosas.** Al cerrar el terminal desaparece, y lo que solo se dijo aquí se pierde: un pendiente, un porqué, un asunto para la Junta. Cada cosa viva acaba escrita donde se volverá a encontrar:
- un commit;
- `docs/decisiones.md` o `docs/requisitos.md`;
- una issue;
- el `junta/pendientes.md` de la organización;
- la wiki.

Pregunta de control: *si mañana no me acuerdo de nada de hoy, ¿esto sigue estando en algún sitio?*

Lo particular de este proyecto:
- **El repositorio es público** y **el producto es genérico**. Una regla concreta de una organización entra como opción configurable, nunca como su regla (regla 1 de `CLAUDE.md`).
- **Todo lo que se sube se publica.** Ningún dato personal en git, ni en ejemplos, tests o fixtures: datos inventados siempre. Nunca un dato personal ni su hash en bruto en una cadena pública (D6). Un commit subido con datos personales no se arregla con otro commit: queda en el historial.
- **Otros repositorios.** Si se tocó `documentos` (asuntos de la Junta) o `transparencia`, se consolidan también, cada uno con su propia guardia y su propio revisor. Si los lleva otra sesión, es esa sesión la que los consolida.

Habla con la persona en español.

```bash
REPO="$(git rev-parse --show-toplevel)"
DOCS="$(dirname "$REPO")/documentos"
export SSH_AUTH_SOCK="${SSH_AUTH_SOCK:-$XDG_RUNTIME_DIR/ssh-agent.socket}"   # firma sin TTY
```

## 1. Lo de hoy queda por escrito donde toca

Haz esto antes de consolidar, porque estos ficheros también son trabajo de la sesión:

- **Decisiones** → `docs/decisiones.md`. Cada decisión de hoy, con su número correlativo (D9, D10…), la fecha y el porqué en términos genéricos. Las fuentes que cite tienen que ser públicas. Las anteriores no se reescriben: si una queda superada, la nueva lo dice.
- **Requisitos** → `docs/requisitos.md`. Si una necesidad nueva sale de un caso concreto, se escribe como requisito genérico o como opción de uno que ya existe.
- **Marco legal** → `docs/marco-legal/`. Lo de la UE va en `ue.md`. Lo de una jurisdicción y un tipo de entidad va en `<país>/<tipo>.md`, con su ámbito arriba. Solo entra lo cotejado (paso 2).
- **Estado** → la sección «Estado a DD/MM/AAAA» de `CLAUDE.md`, con la fecha de hoy, las épicas abiertas y el siguiente paso. Lo hecho en el código va en `.claude/estado.md`, con su D-N. Si deja una regla para lo que venga, la regla va a «Código» de `CLAUDE.md`, sin contar cómo se descubrió. **`CLAUDE.md` tiene un tope de 15 KB** (`wc -c < CLAUDE.md`, como mucho 15000), porque se carga entero en cada sesión: si lo pasa, lleva a `.claude/estado.md` lo que ya sea historia, nunca una regla ni una prohibición, y di el tamaño en el resumen del cierre.
- **La guía para todos** → si hoy cambia lo que funciona o lo que falta, actualiza «Qué funciona hoy y qué falta» de `docs/como-funciona.md`, con la fecha. En palabras sencillas y genéricas: nada de la instancia de una organización (versiones desplegadas, sus órganos). Si cambia el recorrido de un acuerdo o una pieza, actualiza también esa sección.
- **Asuntos para la Junta de la primera organización usuaria** → `$DOCS/junta/pendientes.md`. Lo que tenga que conocer o acordar, con id `P-NNN`, tipo, origen y artículo de sus Estatutos (ver `$DOCS/junta/README.md` y la skill `instancia-mycelium`). Allí solo se escriben cargos, nunca nombres. Ese repositorio es público y tiene su propia guardia y su propio revisor.
- **Lo que la primera organización usuaria tiene que saber de una versión en prod.** Si hoy llegó una versión a prod (`release-prod`), mira si cambia lo que puede hacer o tiene que saber un órgano de la organización: sus reglas y su README en `$DOCS/votaciones/` y las notas «Para conocer» del P-NNN que espera una prueba. Si cambia, ajústalo desde aquí. Lee antes el `CLAUDE.md` de `documentos`: solo cargos, nunca nombres, y artículos de los Estatutos solo tras leerlos. Haz un commit firmado allí, con su guardia, el `revisor-publicacion` con su rango y su CI. Si la sesión de `documentos` está abierta (`ListAgents`), pídeselo a ella con `SendMessage`. Lo que tenga que acordar un órgano (un P-NNN nuevo) se pregunta antes. Si no cambia nada, dilo en el resumen del cierre y no toques `documentos`.
- **Trabajo pendiente de desarrollo y diseño** → una issue en `asociacionmycelium/votaciones` con `enhancement`, `bug` o `documentation` y **una sola** prioridad (D8). Es lo que lee `revisar-backlog`:
  - `prioridad-1`: expone o bloquea ahora (algo publicado que no debía, un control de publicación que falla).
  - `prioridad-2`: hay que hacerlo y algo lo empuja (el siguiente paso de la épica en curso, algo que espera la organización).
  - `prioridad-3`: mejora de verdad; puede esperar semanas.
  - `prioridad-4`: apuntado para que no se pierda.

  El cuerpo se escribe para quien no estuvo hoy: qué se vio, dónde, la propuesta y el criterio de aceptación, con las D-N, R-N, P-NNN y docs que la explican. **Es público**: ningún dato personal.

  Lo que tenga que decidir un órgano de la organización no es una issue: va a su `pendientes.md`, y la issue lo enlaza.

  Las issues terminadas se cierran con un comentario de qué se hizo. Si una issue se queda sin trabajo hasta que pase algo de fuera, su **último** comentario acaba con una frase fija: «Espera a la Junta: P-NNN», «Espera a la Asamblea: …» o «Sigue abierta hasta el …».

  **Épicas** (D8): una issue con la etiqueta `épica`, una sola prioridad (la de su hija más alta) y sus hijas como sub-issues. Cada épica dice su objetivo, sus hijas y cuándo se cierra.
  - *Al abrir una issue*, mira las épicas abiertas (`gh issue list -R asociacionmycelium/votaciones --label épica`). Si la issue va en una, enlázala como sub-issue:

    ```bash
    gh api -X POST repos/asociacionmycelium/votaciones/issues/<épica>/sub_issues -F sub_issue_id=<id de la hija>
    ```

    El `id` de la hija sale de `gh api repos/asociacionmycelium/votaciones/issues/<n> --jq .id`. Si la hija tiene más prioridad que la épica, sube la de la épica.
  - *Al abrir una épica* que se entienda desde fuera, propón a la persona su hito en el seguimiento de la organización (`instancia-mycelium`, «Los hitos del proyecto»).
  - *Al cerrar una hija*, si era la última abierta, lee el «Se cierra cuando» de su épica. Si se cumple, ciérrala con un comentario de qué se consiguió, y mira en `instancia-mycelium` («Qué espera de este repositorio») si una organización usuaria espera esa épica: si la espera, díselo a la persona para que lo mueva en el seguimiento de esa organización. Dile también que mire si su proyecto tiene un hito con `(votaciones#N)`: si lo tiene, la persona lo marca como alcanzado. Si no, el último comentario de la épica acaba con la frase fija de lo que espera. Una épica **no** se cierra solo porque no le queden hijas. Si la hija cerrada era la de más prioridad, ajusta la de la épica a la de la hija más alta que quede.
- **Lo privado** (preferencias personales, datos que no se publican) → `CLAUDE.local.md`, que git ignora. Nunca a un fichero versionado.

## 2. Lo legal está cotejado y el producto sigue siendo genérico

- Cada **norma** citada hoy (ley, reglamento, directrices del EDPB, consulta DGT, sentencia) se ha cotejado en fuente primaria vigente con el subagente `verificador-legal` (BOE consolidado, Cellar/EUR-Lex): cita literal, identificador y fecha. Lo que no se pudo verificar dice **NO VERIFICADO**.
- Cada artículo de los **Estatutos** de una organización que se haya citado (en una issue o en `documentos`) se ha leído en la fuente. Los números se confunden con facilidad.
- **Regla 1:** `git diff origin/main..HEAD -- docs/ crates/ interfaz/` no tiene ninguna regla concreta de una organización (sus mayorías, su número de miembros, sus plazos) escrita como regla del producto. Si la hay, pásala a configuración o a un ejemplo con datos inventados.
- Si algo no cumple, corrígelo antes del paso 3.

## 3. Publicación segura (antes de cada push)

```bash
git -C "$REPO" log --format='%h %G? %ae %s' origin/main..HEAD   # %G? = G (firma válida), correo noreply
(cd "$REPO" && scripts/guardia.sh commits origin/main..HEAD)     # sin problemas
git -C "$REPO" config core.hooksPath                             # .githooks; si sale vacío, actívalo
```

- Lanza el subagente **`revisor-publicacion`** con el rango. Si devuelve BLOQUEAR, corrige (con `--amend` si el commit no se ha subido) y vuelve a pedir la revisión. Las DUDAS se le plantean a la persona.
- Haz lo mismo con `documentos` si se tocó.
- El hook `pre-push` ejecuta la guardia otra vez. **Nunca** `--no-verify`.
- Si falta `~/.config/mycelium/guardia-denylist` en esta máquina, la guardia falla a propósito: no se sube nada hasta que exista.
- Si algo con datos personales ya llegó a un commit **subido**, no reescribas el historial: el ruleset lo impide y además GitHub conserva copias. Díselo a la persona y decidid juntos.

## 4. Consolidar

```bash
git -C "$REPO" status -sb; git -C "$REPO" push -u origin "$(git -C "$REPO" branch --show-current)"
gh pr create -R asociacionmycelium/votaciones --base main --fill   # y, con el CI en verde:
gh pr merge <N> -R asociacionmycelium/votaciones --squash --admin
git -C "$REPO" switch main && git -C "$REPO" pull --ff-only
gh run list -R asociacionmycelium/votaciones --commit "$(git -C "$REPO" rev-parse HEAD)" --json name,conclusion,status \
  --jq '.[] | "\(.name) \(.status) \(.conclusion)"'   # el SHA, completo: con uno corto la lista sale vacía
```

- `main` solo admite PR (ruleset `main-por-pr`): se trabaja en una rama, con commits pequeños y firmados, mensajes en español y la atribución de la sesión, y se fusiona con squash (lo firma GitHub; el merge commit y el rebase no pasan las reglas). Ver «Antes de cada push» en `CLAUDE.md`.
- El repositorio termina **limpio, en `main`, igual que `origin/main` y sin ramas de la sesión por fusionar**.
- Todos los workflows que lanzó el último commit de `main` están en `success`. `guardia` corre siempre; `nucleo`, `interfaz`, `imagen`, `registro` y `modelo-de-reglas`, según las rutas que cambian. Si alguno está en marcha, espera con `gh run watch <id> --exit-status`.
- Si hay PRs de Dependabot abiertas (`gh pr list -R asociacionmycelium/votaciones`), díselo a la persona. Actualizan acciones fijadas por SHA y se pueden mezclar desde la web, porque GitHub firma esos commits. Cualquier otro PR externo no se acepta (D3).

## 5. Salud de la organización en GitHub

```bash
gh api orgs/asociacionmycelium --jq '{is_verified, two_factor_requirement_enabled,
  members_can_create_repositories, members_can_delete_repositories, members_can_change_repo_visibility}'
gh api repos/asociacionmycelium/votaciones/rules/branches/main --jq '"votaciones: " + ([.[].type]|join(", "))'
```

Lo esperado:
- la 2FA es obligatoria;
- los miembros no pueden crear repositorios, ni borrarlos, ni cambiar su visibilidad;
- en `main` están las reglas `deletion, non_fast_forward, required_linear_history, required_signatures, pull_request`.

Si algo ha cambiado sin que se haya decidido, avisa. Lo que este token no puede leer (Actions, tokens personales, apps OAuth) solo se comprueba en la web.

## 6. Grafo de código

Si la sesión tocó código, reindexa con `index_repository` de codebase-memory sobre `$REPO` y mira que `nodes` y `edges` no salgan a cero.

## 7. Memoria y wiki

- Actualiza la memoria del repositorio si algo de hoy no está ya en el código, en los docs o en el historial.
- Después, `/wiki close`: decide si algo va más allá de este proyecto (una lección sobre una herramienta, un patrón reutilizable, la relación con `transparencia`). Si nada lo hace, no toca la wiki.

## 8. Limpieza

Solo lo que creó esta sesión: ficheros temporales del scratchpad, clones de prueba, despliegues de prueba (por ejemplo, un Loomio de pruebas) que ya no se usen. Nunca la lista local de términos de la guardia, ni `CLAUDE.local.md`, ni la clave de firma.

## Resumen del cierre

- Los commits en `main` y en `origin`, con su firma y el CI (y los de `documentos`, si se tocó).
- El resultado de la guardia y del revisor: limpio, o qué se corrigió.
- Las decisiones nuevas (D-N), los requisitos nuevos o cambiados, las issues abiertas o cerradas y los asuntos nuevos para la Junta (P-NNN).
- Lo legal verificado hoy y lo que quedó «NO VERIFICADO».
- El estado de la organización en GitHub y lo que solo puede hacer la persona en la web.
- Lo que se llevó a la wiki.
- El siguiente paso natural.

## Qué NO hacer

- No des el cierre por hecho con trabajo sin subir.
- No subas nada sin la guardia y el revisor, ni con `--no-verify`.
- No escribas datos personales en ningún fichero versionado, ni siquiera en un ejemplo, un test o un comentario.
- No metas una regla concreta de una organización en el código ni en `docs/`.
- No cites un artículo ni una norma de memoria.
