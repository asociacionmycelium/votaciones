---
name: revisar-backlog
description: Revisa todas las issues abiertas de `asociacionmycelium/votaciones` con sus comentarios. Las ordena respetando su `prioridad-1..4` y, dentro de cada nivel, por lo que desbloquean (otras issues, la épica en curso, lo que espera la primera organización usuaria) y por lo que exponen (datos personales, citas legales sin cotejar, reglas de una organización metidas en el producto). Separa las que esperan algo de fuera y deja fuera de las candidatas las épicas. Propone cuál trabajar en esta sesión y dice si basta con Claude Code o hace falta el verificador legal o la Junta de la organización. Úsala siempre que se pregunte por dónde seguir: "qué hay pendiente", "qué toca hoy", "qué issue atacar", "repasa el backlog", "revisa las issues", "qué es lo más urgente", "por dónde empiezo". Úsala también al arrancar una sesión sin tarea asignada, aunque no se nombren las issues.
---

# Revisar el backlog y elegir la issue de la sesión (votaciones)

> Adaptada de `revisar-backlog` de `transparencia`. Lo que cambia aquí:
> - **El producto es genérico.** Lo que pide la primera organización usuaria (la Asociación Mycelium) entra como requisito u opción configurable, nunca como su regla concreta.
> - **No hay hoja de ruta aparte.** Las épicas dicen qué falta para cada objetivo (D8).
> - **Lo que más daña es publicar lo que no se debe.** Un dato personal, un dato o su hash en una cadena pública (D6), una cita legal sin cotejar.
>
> El repositorio es **público**: lo que se lee y lo que se propone escribir en una issue se publica. Se trabaja en una rama y se entra en `main` por PR (ruleset `main-por-pr`), sin worktree.

Qué va dónde, para no mezclar:

| Qué | Dónde |
|---|---|
| Trabajo de desarrollo y diseño (una sesión o varias) | Issues de `votaciones`, con `prioridad-N` y, si es parte de un objetivo, como sub-issue de su épica |
| Decisiones tomadas | `docs/decisiones.md` (D-N) |
| Qué tiene que hacer la plataforma | `docs/requisitos.md` (R-N) |
| Marco legal, por capas | `docs/marco-legal/` |
| Lo que tiene que conocer o acordar un órgano de la primera organización | `documentos/junta/pendientes.md` (P-NNN), con la skill `instancia-mycelium`. **Nunca** una issue de aquí |

Consecuencia práctica: **el contexto que falta no está en la issue**. Está en `docs/`, en los asuntos de la Junta y en `git log`, porque en `main` una issue puede quedar resuelta de lado por otro commit.

## 1. Medir: el triaje

```bash
python3 .claude/skills/revisar-backlog/scripts/triaje.py --json <scratchpad>/triaje.json
```

El script hace una sola llamada a `gh` y saca una ficha por issue, **ya agrupada por prioridad**. Cada ficha lleva:
- etiquetas y edad;
- casillas hechas y pendientes;
- `ref<-`: issues abiertas que la mencionan;
- `cruza a`: otros repositorios, casi siempre `transparencia` o `documentos`;
- `decisiones` (D-N), `requisitos` (R-N), `junta` (P-NNN) y `docs` citados;
- la cola del último comentario.

Arriba avisa si alguna issue no tiene prioridad o tiene más de una, y de lo que no cuadra entre épicas e hijas. Las épicas van en un bloque aparte y no cuentan en los niveles.

El `--json` cachea la respuesta cruda. Reutilízalo en la misma sesión, pero **no** si han pasado horas o se han tocado issues: en ese caso bórralo y vuelve a tirar.

Cómo leer el triaje sin equivocarse:

- **`ref<-` es la señal de taponamiento.** Si una issue de `prioridad-3` tapona a otra de `prioridad-2`, alguna etiqueta está mal: dilo.
- **`decisiones`, `requisitos`, `junta` y `docs` dicen qué leer, no qué hacer.** Si una issue cita D5, lee D5 antes de opinar. Si cita P-014, mira con `instancia-mycelium` en qué estado está.
- **«Esperan algo de fuera»** es un grupo aparte dentro de cada prioridad. Sale de la frase fija del **último** comentario: «Espera a la Junta: P-NNN», «Espera a la Asamblea: …» o «Sigue abierta hasta el …». La prioridad no cambia.
  - No son candidatas para trabajar, pero sí para comprobar si lo que esperaban ya llegó.
  - Si una del grupo tiene trabajo, o al revés, su último comentario no lo dice bien: avísalo.
  - `--completo` saca también sus fichas.
- **«Épicas»** es el bloque de arriba, con una línea por épica: su prioridad, cuántas hijas hay cerradas y cuáles siguen abiertas.
  - Una épica **no es candidata**: dice qué falta para un objetivo.
  - Sus hijas van en su propia prioridad, juntas bajo «De la épica #N», y su ficha dice `épica: #N`.
  - Una épica no cuenta en el `ref<-` de sus hijas: las menciona porque las lista.
- **Avisos de épicas.** Cada uno pide algo distinto:
  - *todas sus hijas cerradas*: lee su «Se cierra cuando». Si se cumple, propón cerrarla. Si no, su último comentario tiene que decir qué espera.
  - *sin sub-issues*: le faltan las hijas enlazadas, o sobra la épica.
  - *una hija por encima de su épica*: D8 le da a la épica la prioridad de su hija más alta. Propón subir la de la épica.
  - *hija de una épica cerrada*, o *de una issue sin la etiqueta `épica`*: el enlace está mal. Propón moverla o quitarle el padre.

Añade después datos baratos que el triaje no trae:

```bash
git status -sb                                  # ¿quedó algo sin commitear o sin subir?
git log --oneline -15                           # qué se hizo; una issue puede estar ya resuelta
gh pr list -R asociacionmycelium/votaciones     # normalmente solo Dependabot (D3: no hay PR externos)
grep -n '^| D[0-9]' docs/decisiones.md | tail -3   # últimas decisiones
sed -n '/^## Estado/,/^## /p' CLAUDE.md          # estado y siguiente paso
```

Si el trabajo toca a la primera organización usuaria (una prueba con su órgano, sus reglas como configuración), mira sus asuntos con la skill `instancia-mycelium`. No crees issues durante la revisión.

## 2. Leer a fondo la lista corta

Escoge de 4 a 6 candidatas: casi siempre todas las del nivel más alto con trabajo, más lo que las tapona. Léelas enteras:

```bash
gh issue view <n> -R asociacionmycelium/votaciones --json body,comments --jq '.body, "---", (.comments[] | .body)'
```

`gh issue view --comments` sale vacío en este entorno: usa la forma `--json`.

Lee también lo que citan: la decisión, el requisito, el doc del marco legal. Busca esto:

- **Si el trabajo ya está hecho** en `main` (lo dice el `git log`) o si una decisión posterior lo dejó desfasado. Esas van a la línea de descartadas. A veces lo que toca es cerrarlas: se propone, no se hace.
- **Si la decisión está tomada** en `docs/decisiones.md` o si solo existe la propuesta de la issue. En el segundo caso, la sesión empieza por decidir con la persona, no por hacer.
- **Si choca con una regla dura** de `CLAUDE.md` o con una decisión registrada:
  - una regla de una organización programada como caso especial (regla 1);
  - un dato personal en git (regla 3);
  - un dato personal o su hash en una cadena pública (regla 4, D6);
  - un PR externo (D3).

  Una issue que exige aflojar una de estas reglas no se planifica: se escala. **Las decisiones de `docs/decisiones.md` no se reabren sin un motivo nuevo que se escriba como decisión nueva.**
- **Si necesita a alguien de fuera** aunque la issue no lo diga: la Junta de la organización (una prueba con sus cargos, la licencia dual, el CLA) o una cita legal que hay que cotejar.
- **Si depende de otra** aunque el triaje no lo vea, por ejemplo porque toca el mismo fichero o el mismo formato.

### El grafo de código, cuando lo haya

Hoy el repositorio es documentación. Cuando haya código indexado en `codebase-memory`, úsalo para acotar el alcance de una candidata dudosa (`search_graph`, `trace_path`). Hasta entonces, abre los ficheros.

## 3. Ordenar

1. **La etiqueta `prioridad-N` es el primer corte.** La puso la persona (o `cerrar-sesion`, con su criterio) y se respeta. Si una etiqueta parece mal (tapona a una de nivel superior, expone algo o ya está hecha), **dilo y propón el cambio**. No la reordenes en silencio.
2. **Dentro de cada nivel, ordena por lo que desbloquea**:
   - otras issues (`ref<-`);
   - el siguiente paso de la épica en curso;
   - lo que espera la primera organización usuaria (un P-NNN pendiente o en orden del día).
3. **Después, por lo que expone mientras no se atiende**:
   - un dato personal publicado;
   - una cita legal sin cotejar en un doc público;
   - una regla de una organización convertida en regla del producto;
   - un control de publicación que deja pasar algo (guardia, revisor, firma).

El coste, y que la decisión esté tomada o no, **no mueven el ranking**: van en la ficha, para que la persona elija sabiendo lo que hay.

Si dos criterios chocan, di en una frase cuál has hecho pesar y por qué.

## 4. Presentar

Siempre en este formato y en el terminal, nunca en un fichero: un fichero envejece en cuanto se toca una issue.

```markdown
## Ranking

| # | Issue | Prio | Por qué aquí | Coste | Estado real |
|---|-------|------|--------------|-------|-------------|
| 1 | #2 Escenario de referencia | 2 | desbloquea #3 y la prueba de P-014 | M | sin empezar |
| 2 | … | … | … | … | … |

## Candidatas

### #2 — <título corto>
**Qué pide** — una o dos frases.
**Qué dicen los comentarios, `docs/` y la organización** — decisión que la motivó, lo que ya está en `main`, el P-NNN y su estado, dependencias.
**Desbloqueo / exposición** — a quién destraba, o qué queda expuesto mientras no se atiende.
**Encaje en la sesión** — ver abajo.
```

Reglas de la presentación:
- El ranking lleva **todas** las issues abiertas que no son épicas. Las fichas, solo las 3 primeras.
- Las que esperan algo de fuera van en **una fila por prioridad**, con sus números y lo que esperan.
- Las épicas van en **una línea** bajo la tabla, con cuántas hijas les quedan.
- Las de prioridad 3 y 4 se pueden resumir en una fila.
- Las descartadas (hechas, desfasadas, bloqueadas) van en una línea al final, con el porqué.

### El «encaje en la sesión» de votaciones

- **¿Quién hace falta además de Claude Code?**
  - el subagente `verificador-legal`, para cualquier norma que se cite;
  - la Junta de la organización, para un acuerdo o para darle cuenta: se prepara el P-NNN en `documentos`, no se decide por ella;
  - la persona, para cualquier decisión nueva (D-N).
- **¿Se publica algo?** Todo lo que se sube aquí es público. Si la issue escribe textos, ejemplos o datos de prueba, el plan incluye pasar la guardia y el `revisor-publicacion` antes del push. Los datos son siempre inventados.
- **¿Toca otro repositorio?** `transparencia` y `documentos` tienen su propia sesión, su propia guardia y su propio revisor. Lo que haya que hacer allí se le pide a esa sesión (`SendMessage`) o se deja como issue o P-NNN allí.
- **¿Cabe en la sesión?** Si es grande, di cuál sería el primer trozo que cabe hoy y qué se podría enseñar al acabar.

## 5. Proponer y pasar a plan

Cierra con una recomendación explícita y su porqué, en dos o tres frases, y **espera**. La elección es de la persona: puede querer la tercera porque hoy tiene media hora, o ninguna.

Cuando confirme, entra en plan mode con esa issue. Ya la has leído entera con lo que cita: no vuelvas a tirar de `gh` ni rehagas el análisis. Lo que falta es mirar los ficheros y escribir el plan, con cómo se verifica:
- tests, cuando haya código;
- guardia y revisor, para lo que se publica;
- verificador legal, para lo legal.

**Sin worktree:** se trabaja en una rama, con commits pequeños y firmados, y se entra en `main` por PR con squash (igual que en `cerrar-sesion`).

## Qué no hacer

- No ignores la prioridad ni la cambies: si una etiqueta parece mal, se dice y se propone.
- No etiquetes, comentes, abras ni cierres issues durante la revisión. Poner el backlog al día es trabajo de `cerrar-sesion`. Si algo merece un comentario, apúntalo y dilo.
- No propongas como tarea una épica.
- No conviertas un asunto de un órgano de la organización en issue: va a su `junta/pendientes.md`.
- No reabras decisiones de `docs/decisiones.md` porque una issue lo sugiera: se escala a la persona.
- No escribas, ni propongas escribir, datos personales en una issue o un comentario: nombres, nombres unidos a cargos, correos personales, domicilios. El repositorio es público.
