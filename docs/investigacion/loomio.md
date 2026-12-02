# Prueba técnica de Loomio como herramienta de deliberación

> Prueba del 02/12/2026 para la issue #4 (D5, R18). Versión probada: Loomio **v3.18.0** (etiqueta git `v3.18.0`, commit `15e0562`, imagen `loomio/loomio:3.18.0`).
>
> **Método:**
> - Se leyó el código de esa etiqueta.
> - Se montó un despliegue local desechable: Postgres, Redis, un capturador de correo, la aplicación y su worker, todo con puertos solo en `127.0.0.1`.
> - Se usó un grupo y tres cuentas inventadas (M1, M2, M3), y se reprodujeron V1 y V3 del [escenario de referencia](../escenarios/acuerdo-de-referencia.md).
> - El despliegue se retiró al terminar y no quedó ningún dato.
>
> Cada hallazgo lleva su origen: **(probado)** si se observó en el despliegue y **(código)** si solo se leyó en el código. Las rutas de fichero son del repositorio de Loomio en esa etiqueta.

## Conclusión

**Loomio sirve para deliberar, pero no puede ser la fuente de verdad del procedimiento ni del voto.**

**Lo que sirve:**
- hilos, comentarios y propuestas con plazo, cierre automático y opciones «de acuerdo / abstención / en desacuerdo»;
- votantes elegidos para cada propuesta;
- un programa separado puede leer casi todo por la API de usuario, sin tocar Loomio.

**Lo que impide confiar en él para el acuerdo:**
- El texto de una propuesta **se puede editar con votos ya emitidos**. La edición no deja ningún elemento en el hilo, y su historial no guarda quién la hizo.
- **Un cambio de voto en los primeros 15 minutos sobrescribe el voto anterior.** La API solo da el último.
- **La API de usuario no permite votar** y no expone el historial de versiones.
- **Quien está excluido de la votación puede seguir comentando**, e incluso abrir otra propuesta en el mismo hilo.
- **Los webhooks solo van a direcciones públicas** y llevan texto para un chat, no datos.
- No hay oposición al procedimiento escrito, regla de empate, acta, firma ni sellado. Esto ya lo decía el [estudio de plataformas](plataformas-existentes.md).

**Recomendación para D10:**
- Un adaptador que **solo lee** Loomio para la deliberación (hilo, comentarios y versiones de la propuesta).
- Una **interfaz propia mínima** para los actos que tienen efecto: el voto firmado, la oposición, la declaración de conflicto y el cierre.

Detalle en «[Recomendación para D10](#recomendación-para-d10)».

## Qué expone y por dónde

### API de usuario (`/api/b2`, alias de `/api/user0`)

- **Autenticación:** la clave de API personal de un usuario activo, en la cabecera `Authorization: Bearer`. Ve lo mismo que ese usuario (`app/controllers/api/user0/authenticates_api_key.rb`). **(probado)**
- **Recursos** (`config/routes.rb`):
  - grupos (leer);
  - hilos de discusión y propuestas (crear, leer, editar y descartar);
  - comentarios (crear, editar y descartar);
  - miembros (leer y añadir);
  - búsqueda, informes de participación y webhooks.
- **No hay recurso de votos.** No se puede votar con esta API. La API interna del navegador (`/api/v1/stances`) rechaza la clave de API. **(probado)**
- **`threads/<id>/items`:** los elementos del hilo en orden (`sequence_id`), cada uno con su tipo, autor, fecha y el objeto completo. **(probado)** Los tipos están en `app/models/topic_items/`:
  - `new_discussion`, `discussion_edited`, `new_comment`;
  - `poll_created`, `poll_edited`, `poll_closed_by_user`, `poll_reopened`;
  - `stance_created`, `stance_updated`, `outcome_created`…
- **`polls/<id>`:**
  - estado, plazo, opciones y número de versiones (`versions_count`);
  - `results`, con la lista de votantes de cada opción (`voter_ids`) cuando el voto es nominal y los resultados son visibles. **(probado)**
  - De los votos individuales, cada usuario recibe solo el suyo. **(probado)**
- **`threads/<id>/markdown`:** el hilo entero en Markdown, con la tabla de resultados y los nombres de quien votó cada opción. **(probado)**
- **Versionado:** el código dice que se sube el número de la ruta cuando una versión rompe esta API (`config/routes.rb`, comentario junto a `user_api_routes`). **(código)**

Ejemplo de lo que da `threads/<id>/items` en V1, recortado y con datos inventados:

```json
{"items": [
  {"sequence_id": 0, "kind": "new_discussion",      "actor_id": 1, "itemable_type": "Discussion"},
  {"sequence_id": 1, "kind": "poll_created",        "actor_id": 1, "itemable_type": "Poll"},
  {"sequence_id": 2, "kind": "new_comment",         "actor_id": 2, "itemable_type": "Comment"},
  {"sequence_id": 3, "kind": "poll_closed_by_user", "actor_id": 1, "itemable_type": "Poll"}
]}
```

En ese hilo hubo **dos ediciones del texto y tres votos, y ninguno aparece** (ver «Comportamientos que importan a la capa»).

### Historial de versiones

- Loomio guarda versiones (PaperTrail) de las propuestas, los votos, los comentarios y los hilos:
  - de una propuesta, el título, el texto, el plazo, el cierre y el quórum, entre otros (`app/models/poll.rb`);
  - de un voto, las opciones elegidas, el motivo y la revocación (`app/models/stance.rb`). **(código)**
- El historial solo se lee por `/api/v1/versions`, que pide la sesión del navegador. La API de usuario solo da el número de versiones. **(código)**
- **No guarda quién hizo cada cambio:** las cuatro versiones de la propuesta de V1 tienen el autor (`whodunnit`) vacío. **(probado)** En el código, solo algunos servicios lo rellenan, y la edición de una propuesta no es uno de ellos. **(código)**

### Exportación del grupo

- **Formatos:** JSON por líneas (un registro de tabla por línea), CSV y HTML (`app/services/group_export_service.rb`). **(código)**
- **Cómo se obtiene:** la pide desde la sesión del navegador quien tiene permiso para exportar el grupo. Llega un enlace por correo, y el fichero se borra a la semana (`app/workers/group_export_worker.rb`). **(código)**
- **Qué lleva:** usuarios (sin credenciales), hilos y sus elementos, propuestas, opciones, votos y comentarios.
- **Qué no lleva:** el historial de versiones. **(código)**
- No se probó en el despliegue. Sirve como copia de seguridad o migración, no como fuente para la capa.

### Webhooks

- Se configuran por grupo (en Loomio se llaman *chatbots*), con los tipos de evento de `config/webhook_event_kinds.yml`. **(código)**
- **El cuerpo es texto para un chat** (formatos Slack, Microsoft, Discord, Markdown o Webex): `text`, `icon_url` y `username`, sin datos estructurados (`app/serializers/webhook/`). **(código)**
- **Solo admite direcciones públicas:** rechaza `127.0.0.1` y los nombres internos de la red de contenedores. **(probado)**
- **Uso posible:** un aviso de que algo ha cambiado, y después la capa lee la API. Si la capa no tiene una dirección pública, consulta la API cada cierto tiempo.

## Comportamientos que importan a la capa

1. **Edición de la propuesta con votos emitidos.**
   - Mientras está abierta, se puede editar: en V1 el texto pasó de v2 a v3 después de dos votos. **(probado)**
   - Solo se crea un elemento `poll_edited` en el hilo si quien edita escribe un mensaje de aviso (`app/services/poll_service.rb`). **(código)**
   - Cerrada, no se puede editar. **(probado)**
2. **Reapertura.**
   - Quien gestiona la propuesta puede reabrir una cerrada, salvo si es anónima o tiene los resultados ocultos hasta el cierre (`app/models/ability/poll.rb`).
   - Deja un elemento `poll_reopened`. **(código)**
3. **Cambio de voto.**
   - En los primeros 15 minutos se sobrescribe el mismo voto. Después se crea un voto nuevo y el anterior queda marcado como no vigente (`app/services/stance_service.rb`). **(código)**
   - En la prueba, M2 cambió de «de acuerdo» a «abstención». La API solo da la abstención, y el primer voto queda solo en el historial. **(probado)**
4. **Votos en el hilo.**
   - Un voto solo aparece como elemento del hilo si lleva motivo y los resultados son visibles (`app/models/stance.rb`, `add_to_thread?`). **(código)**
   - En V1, tres votos sin motivo no dejaron ningún elemento. **(probado)**
5. **Votantes elegidos.**
   - Con `specified_voters_only`, solo votan las personas invitadas.
   - En V3, M3 no pudo votar, pero sí comentar y abrir otra propuesta en el mismo hilo. **(probado)**
6. **Apertura programada.**
   - Una propuesta puede tener fecha de apertura (`opening_at`), y antes de esa fecha no se vota (`app/models/poll.rb`, `active?`). **(código)**
   - Encaja con el calendario del escenario: primero la deliberación, después la votación.
7. **Cuenta de la capa.**
   - Para leer un grupo privado, la cuenta de la capa tiene que ser miembro del grupo. Sin votantes elegidos, contaría como votante posible y cambiaría el porcentaje de participación.
   - Las propuestas que gestione la capa tienen que usar siempre votantes elegidos. Esto se deduce del punto 5 y no se ha probado.
8. **Administración del servidor.** Quien administra la base de datos puede cambiar cualquier dato sin dejar rastro. Ya lo dice el [estudio de plataformas](plataformas-existentes.md).

## Cobertura del escenario de referencia

| Paso del escenario | Qué da Loomio tal cual | Qué tiene que hacer la capa |
|---|---|---|
| V1, día 0: abrir A-1 con v1 | Hilo y propuesta, por la API **(probado)** | Registrar la apertura, el texto de v1 y su hash, y la versión de las reglas que se aplica (D9) |
| V1, día 1: enmienda | Comentario, visible en `items` **(probado)** | Copiar el comentario en su registro |
| V1, día 2: v2 | Edición del texto. El historial no tiene autor y la API de usuario no lo expone **(probado)** | Leer el texto en cada consulta, guardar cada versión nueva con su hash y fijar el texto que se vota al abrir la votación |
| V1, día 3: fin de la deliberación | Apertura programada (`opening_at`) **(código)** | Decidir si se abre la votación, según el plazo de oposición (R1) |
| V1, días 3–5: votos | Opciones a favor, abstención y en contra, y votantes por opción **(probado)**. No hay firma, no se puede votar por la API y un voto se puede sobrescribir | Recoger el voto en su interfaz, firmado por quien vota (R11) |
| V1, día 5: cierre | Cierre automático y quórum en porcentaje entero (`quorum_pct`) **(probado)** | Calcular el quórum con la fracción exacta y la base de la configuración (R3), y la mayoría (R4) |
| V1: acta | No hay | Generar el acta (R13) |
| V2: oposición | No existe. El «bloqueo» es una opción de voto: no termina el procedimiento | Recoger la oposición como acto propio y terminar el procedimiento escrito. Para cerrar o descartar la propuesta en Loomio, la API permite editarla y descartarla **(código)** |
| V2b: oposición fuera de plazo | — | Rechazarla según `oposicion.plazo` |
| V3: conflicto de intereses | Los votantes elegidos excluyen del voto **(probado)**. No excluyen de la deliberación **(probado)** | Registrar la declaración, crear la propuesta sin quien está excluido y no admitir sus comentarios ni su oposición en el registro. En Loomio quedan visibles, y la capa los marca |
| V4: empate | No hay regla de empate | Aplicar `empate`. Para repetir la votación, crear otra propuesta por la API |
| V4b: abstención en el quórum | — | Calcular según `quorum.asistentes_en_procedimiento_escrito` |
| V5: todos afectados | — | Elevar el asunto según `si_todos_afectados` |

## Recomendación para D10

Se adoptó como [D10](../decisiones.md).

**Lo que se propone:**
- La capa trata a Loomio como **una fuente de la deliberación, de solo lectura**.
- Los actos que deciden el resultado pasan por **una interfaz propia mínima**:
  - el voto firmado;
  - la oposición al procedimiento escrito;
  - la declaración de conflicto;
  - el cierre.

**Por qué:**
- Ni el voto ni la edición de la propuesta dejan en Loomio un rastro fiable: se sobrescriben, no tienen autor y no salen por la API. Con R11 y R14, la prueba de esos actos tiene que nacer en la capa.
- Loomio no permite votar por la API. Votar desde Loomio obligaría a reconstruir los votos desde sus resultados, sin firma.
- La deliberación (comentarios y versiones de la propuesta) sí se puede leer. La capa guarda una copia con hash de lo que lee, así que lo que Loomio cambie después se nota.

**Alternativas:**
- **Solo la interfaz propia, sin Loomio.** Más trabajo de interfaz, pero un solo sistema. R18 lo permite.
- **Un adaptador completo, que también vote en Loomio.** No es viable con la API actual, y el voto no quedaría firmado.

## Riesgos

- La rama principal de Loomio ya está en la versión 4.0.x. Hay que repetir esta prueba antes de adoptar una versión mayor nueva.
- La API de usuario es pequeña y se versiona por la ruta. Un cambio de versión puede obligar a cambiar el adaptador.
- La consulta periódica de la API pierde los cambios intermedios entre dos lecturas, por ejemplo dos ediciones seguidas del texto. Lo que la capa no ve no está en su registro. Por eso el texto que se vota se fija en la capa al abrir la votación.
