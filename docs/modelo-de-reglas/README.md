# Modelo de reglas de un órgano

Las reglas de procedimiento de un órgano (requisitos R1–R9), y el cargo que da fe de sus credenciales (R10), se escriben como **configuración** de la instancia, en un fichero YAML por órgano. La capa de procedimiento (D4) las lee y las aplica; el código no contiene las reglas de ninguna organización (D9).

| Fichero | Qué es |
|---|---|
| [`reglas-organo.schema.json`](reglas-organo.schema.json) | Esquema (JSON Schema, draft 2020-12). Cada campo lleva su descripción |
| [`ejemplos/junta-de-prueba-a.yaml`](ejemplos/junta-de-prueba-a.yaml) | La Junta del [escenario de referencia](../escenarios/acuerdo-de-referencia.md), con el empate en su configuración A |
| [`ejemplos/junta-de-prueba-b.yaml`](ejemplos/junta-de-prueba-b.yaml) | La misma Junta, con el empate en su configuración B |
| [`ejemplos/asamblea-de-prueba.yaml`](ejemplos/asamblea-de-prueba.yaml) | Una asamblea inventada que usa las opciones que la Junta no usa |
| [`ejemplos/asamblea-de-prueba-en-papel.yaml`](ejemplos/asamblea-de-prueba-en-papel.yaml) | La misma asamblea, con votos en papel y a mano alzada |
| [`ejemplos/junta-de-prueba-con-invitados.yaml`](ejemplos/junta-de-prueba-con-invitados.yaml) | La Junta de la configuración A, con votantes invitados |
| [`casos/resultado.json`](casos/resultado.json) | Casos del cálculo del resultado: entrada, resultado esperado o error. Sirven para cualquier implementación del motor |
| [`casos/plazos.json`](casos/plazos.json) | Casos de la comprobación de plazos: entrada y errores o avisos esperados |

Todos los ejemplos son inventados.

## Principios

- **Las reglas no llevan personas.** Se refieren a cargos (`presidencia`) y a conjuntos de miembros (`miembros_con_voto`). Quién es miembro, quién tiene voto y quién ocupa cada cargo son datos de la instancia: no van en este fichero ni en git.
- **No hay valores por defecto para lo que dicen unos estatutos.** El quórum, la mayoría, el empate, el conflicto de intereses y los demás campos de ese tipo son obligatorios. Un valor por defecto sería la regla de alguna organización metida en el producto.
- **Las fracciones son exactas**: texto como `"1/2"` o `"2/3"`, nunca un número decimal. Van con un comparador: `mas_de` (estrictamente más) o `al_menos` (igual o más). A eso se le llama **umbral**.
- **Los plazos son duraciones ISO 8601** en semanas, días, horas, minutos o segundos: `PT72H`, `P3D`, `P2W`. No se admiten meses ni años, porque no tienen una duración fija.
- **Las claves y los valores están en español**, en minúsculas, sin tildes y con guiones bajos.
- **Cada fichero lleva la `version` del esquema** con la que se escribió. Un asunto se rige por la configuración vigente cuando se abre. El registro (#5) tiene que guardar qué configuración se aplicó.

## Secciones

| Sección | Req. | Qué decide |
|---|---|---|
| `organo` | — | Identificador, nombre y órgano superior, al que se elevan los asuntos |
| `cargos` | — | Cargos a los que se refieren las reglas |
| `tipos_de_asunto` | R4 | Si un tipo de asunto se vota. Puede llevar su propia mayoría y su propio empate, exigir una convocatoria específica o excluir el procedimiento escrito. Uno que no se vota puede pedir el acuse de lectura de cada miembro (`acuse`, D59) |
| `modalidades` | R1, R3 | Formas de sesión y procedimiento escrito: oposición, plazos mínimos y, opcional, si se repite la ronda sin quórum (`si_no_hay_quorum`, D61) |
| `convocatoria` | R2 | Quién convoca, antelación, canales, reunión sin convocatoria, segunda convocatoria, petición de puntos |
| `quorum` | R3 | Base, umbral, mínimo de personas, quórum en segunda convocatoria y quién asiste en el procedimiento escrito |
| `mayoria` | R4 | Umbral de votos a favor y sobre qué base se calcula |
| `conflicto_de_intereses` | R5 | De qué queda fuera quien lo declara, si cuenta para el quórum y la mayoría, y qué pasa si todos están afectados |
| `empate` | R6 | Cadena de reglas para resolver un empate |
| `voto` | R7 | Nominal o secreto, opciones, bloqueo, cambio de voto y votos fuera de la plataforma (R19, D68; ver [abajo](#votos-fuera-de-la-plataforma)) |
| `delegacion` | R8 | Si se permite, en quién, cuántas por persona, con qué constancia y para qué |
| `acta` | R9, R15 | Quién la levanta, quién la visa, con qué firma y qué contiene como mínimo. Opcional, `lectores`: otros órganos de la instancia cuyos miembros leen el libro de actas del órgano (D47) |
| `credenciales` | R10 | Qué cargo da fe del alta y la baja de las credenciales de los miembros, de los cambios de composición y de la rotación de la clave de la instancia ([registro del órgano](../registro/README.md#el-registro-del-órgano)) |
| `invitados` | R20 | Opcional. Si un asunto puede llevar votantes que no son miembros del órgano: en qué tipos de asunto, qué cargo los añade y cuántos como máximo (D72; ver [abajo](#votantes-invitados)) |

## Cómo se aplican

El motor de reglas ([`crates/reglas`](../../crates/reglas)) calcula el resultado de cada ronda de votación con estos datos: el censo del asunto (quién es miembro, su cargo y si vota), los votantes invitados, quién declaró un conflicto, la modalidad (en sesión, quién asiste y las delegaciones) y el voto de cada miembro. No sabe de dónde viene cada dato ni supone un tamaño de órgano (D22). Lo hace en este orden:

1. **Comprueba la entrada.** Si las reglas no la admiten, no hay resultado, sino un error. Por ejemplo: un voto de quien no tiene voto, está excluido o no asiste; una delegación no permitida; una modalidad que el órgano no tiene; un invitado que las reglas no admiten; o más repeticiones por empate de las que permite la cadena, o por falta de quórum de las que permite `si_no_hay_quorum`. Las dos se cuentan aparte (D61).
2. **Todos afectados.** Si todos los miembros del órgano con voto declararon un conflicto, se aplica `si_todos_afectados` sin votación. Los invitados no cuentan aquí (D73).
3. **Convierte el bloqueo** en lo que dice `voto.bloqueo_cuenta_como`, antes de contar nada.
4. **Quórum.** Si no se cumple, el resultado es `sin_quorum`: no hay acuerdo. Por escrito, si las reglas tienen `si_no_hay_quorum` y quedan repeticiones, el resultado es `repetir` (D61). Qué más se hace después (otra convocatoria, otro asunto) no lo decide el cálculo.
5. **Mayoría.** Si se cumple, el acuerdo se adopta.
6. **Empate.** Si hay empate, se aplica la cadena. Si no, la propuesta se rechaza.

El resultado es `adoptado`, `rechazado`, `sin_quorum`, `repetir` o `elevado`, con su motivo: la mayoría, el voto de calidad, el empate, la falta de quórum (solo en `repetir`) o que todos están afectados. Los casos de [`casos/resultado.json`](casos/resultado.json) dan la entrada y el resultado esperado de cada situación, con los ejemplos de esta carpeta.

### Quórum

- **Base.** `miembros` cuenta a todos los miembros del órgano. `miembros_con_voto` cuenta solo a los que tienen voto. Si `conflicto_de_intereses.cuenta_para_quorum` es `false`, quien declara el conflicto sale de la base en ese asunto.
- **Asistentes.** En sesión, son los presentes y, si la delegación está permitida, los representados. En el procedimiento escrito, lo dice `asistentes_en_procedimiento_escrito`. Solo se cuentan los asistentes que están en la base: con la base `miembros_con_voto`, un miembro sin voto que asiste no cuenta.
- **Cómo se cumple.** Los asistentes tienen que superar el umbral sobre la base y, si existe, llegar a `minimo_de_personas`. Con `en_segunda_convocatoria` se aplica otro umbral en la segunda convocatoria. `sin_minimo` quiere decir que no se exige quórum, tampoco `minimo_de_personas`.

### Delegación

Si la delegación está permitida (R8), cada delegación cumple todo esto:
- quien delega tiene voto, no asiste y delega una sola vez;
- quien la recibe asiste y es de quien dice `delegacion.en`;
- nadie recibe más de `maximo_por_persona`.

El motor rechaza una entrada con una delegación que no lo cumple. Quien lee el registro aparta antes las que no valen: no cuentan, y se avisa (D70, [registro](../registro/README.md#el-acto)).

El voto de quien delega cuenta a su nombre. Lo firma su representante, con un acto `voto_delegado` por cada representado, o él mismo: si firma los dos, cuenta el del titular (D71, [registro](../registro/README.md#votar-en-nombre-de-quien-delega-d71)). Al representante no lo puede excluir de la votación un conflicto de intereses: si lo excluye, no vota por nadie.

- **`alcance`:** cada delegación vale para un asunto y una convocatoria, con `por_reunion` y con `por_asunto`. Si una reunión trata varios asuntos, se firma una en cada uno, como la asistencia, porque cada asunto se verifica solo (D11).
- **`constancia`:** la delegación es un acto firmado del registro, que cumple `por_escrito` y `firma_electronica`.

### Mayoría

Se adopta el acuerdo si los votos a favor superan el umbral sobre la base. El bloqueo cuenta como dice `voto.bloqueo_cuenta_como`. Si la base es cero, no hay acuerdo.

| Base | Qué cuenta |
|---|---|
| `votos_a_favor_y_en_contra` | Votos a favor y votos en contra. Las abstenciones no cuentan |
| `votos_emitidos` | Votos a favor, en contra y abstenciones |
| `asistentes` | Asistentes, voten o no (ver Quórum) |
| `miembros_con_voto` | Todos los miembros con voto |

Si `conflicto_de_intereses.cuenta_para_mayoria` es `false`, quien declara el conflicto sale de las bases `asistentes` y `miembros_con_voto`, y su voto, si las reglas le dejan votar, no cuenta para la mayoría. En la base `asistentes` solo cuentan los asistentes con voto. Así se expresan las mayorías habituales:

| Mayoría | `minimo` | `base` |
|---|---|---|
| Simple: más votos a favor que en contra | `mas_de: "1/2"` | `votos_a_favor_y_en_contra` |
| Absoluta | `mas_de: "1/2"` | `miembros_con_voto` |
| Cualificada de dos tercios de los asistentes | `al_menos: "2/3"` | `asistentes` |

Un tipo de asunto con su propia `mayoria` la usa en lugar de la del órgano.

### Empate

Hay empate cuando no se adopta el acuerdo y los votos a favor y en contra son iguales y no son cero. Entonces se aplica la cadena de `empate`: la del tipo de asunto, si tiene una, y si no la del órgano. Las reglas van en orden, y si una no se puede aplicar o no resuelve el empate, se pasa a la siguiente:

- `repetir`: se vota otra vez la misma versión de la propuesta, hasta `veces` veces. Lo hace en el mismo procedimiento (la misma sesión o el mismo procedimiento escrito), en el siguiente o en cualquiera de los dos, según `cuando`. Si el empate sigue, se pasa a la siguiente regla.
- `voto_de_calidad`: decide el voto del cargo. No se puede aplicar si el cargo no votó a favor ni en contra en ese asunto, por ejemplo porque se abstuvo o porque está excluido.
- `elevar`: el asunto pasa al `organo_superior`. Termina la cadena.
- `rechazar`: la propuesta se rechaza. Termina la cadena.

### Procedimiento escrito

1. Se abre el asunto con una propuesta.
2. **Deliberación**, que dura al menos `plazos_minimos.deliberacion`. Durante ese tiempo, quien dice `oposicion.quien` puede oponerse al procedimiento.
3. Si llegan `oposicion.minimo` oposiciones dentro del plazo (`oposicion.plazo`), el procedimiento termina sin votación y se aplica `oposicion.efecto`: el asunto pasa a sesión o decae.
4. Si no, se abre la **votación** sobre la versión vigente, que dura al menos `plazos_minimos.votacion`.
5. Si la votación no llega al quórum, el asunto termina sin acuerdo. Con `si_no_hay_quorum: { repetir: { veces: N } }`, opcional, se vota otra vez, en el mismo procedimiento, hasta N veces, como una repetición por empate: sobre la última versión y durante, al menos, `plazos_minimos.votacion`. Agotadas las repeticiones, termina sin acuerdo (D61). Sin el campo no se repite: no es un valor por defecto, porque no supone ninguna regla de unos estatutos.

Un tipo de asunto con `admite_procedimiento_escrito: false` solo se decide en sesión.

**Un tipo de asunto que no se vota** (`se_vota: false`, por ejemplo para dar cuenta) sigue los pasos 1 a 3, pero no tiene votación (D46). Cuando acaba la deliberación, y nunca antes de `plazos_minimos.deliberacion`, el procedimiento termina sin votación, con la última versión del texto. Si las oposiciones llegan al mínimo antes, se aplica `oposicion.efecto`, como en un asunto que se vota. En sesión, el punto se trata sin votación y lo termina quien convocó.

**El acuse de lectura** (`acuse: true`, D59, solo en un tipo que no se vota): cada miembro del censo, vote o no, firma que conoce el texto (el acto `enterado`). Lo puede firmar desde que se lee una versión hasta que el asunto termina sin votación, por escrito o en sesión, y cita la versión que ha leído. Un acuse que falta no impide el fin, y no hay plazo aparte. El acta dice quién firmó el acuse de la última versión, quién solo el de una anterior y quién no lo firmó. Sin `acuse`, el tipo no admite acuses.

### Plazos

El motor comprueba también los plazos de un asunto, con datos abstractos como en el cálculo del resultado: quién hace cada cosa y cuándo (D22). Las fechas son RFC 3339 en UTC. Da la lista de lo que las reglas no admiten y avisa de lo que no puede comprobar. Los casos están en [`casos/plazos.json`](casos/plazos.json).

**En el procedimiento escrito:**
- La primera votación se abre cuando ha pasado, como poco, `plazos_minimos.deliberacion` desde la apertura del asunto.
- Cada votación dura, como poco, `plazos_minimos.votacion`, desde que se abre hasta su plazo (`hasta`). No se cierra antes de ese plazo, y un voto de después no se cuenta.
- Una ronda nueva, por empate o por falta de quórum (D61), se abre después de cerrar la anterior.
- Cada oposición es de quien dice `oposicion.quien` y llega dentro de `oposicion.plazo`: desde la apertura hasta que se abre la primera votación, o hasta que se cierra la última. Con `miembros_con_voto_en_el_asunto`, no puede oponerse quien declaró antes un conflicto.
- Si las oposiciones en plazo llegan a `oposicion.minimo`, el procedimiento termina sin resultado y se aplica `oposicion.efecto`. Con `hasta_abrir_votacion` no se abre la votación; con `hasta_cerrar_votacion` no se cierra con un resultado. Sin ese mínimo, el procedimiento no puede terminar por oposición.
- **Sin votación** (`se_vota: false`, D46): no se abre ninguna votación, y el procedimiento termina sin votación cuando ha pasado, como poco, `plazos_minimos.deliberacion` desde la apertura. Las oposiciones valen hasta ese fin, con los dos plazos de `oposicion.plazo`. Si llegan al mínimo, no puede terminar sin votación por escrito. Un tipo que se vota no puede terminar sin votación.

**En una sesión:**
- La forma de la sesión está en `modalidades.sesion`.
- Convoca un cargo de `quien_convoca`. Si las reglas admiten otro convocante (un órgano, una petición de miembros), el motor avisa: el registro todavía no lo recoge.
- Entre la convocatoria y la primera convocatoria pasa, como poco, `antelacion_minima`. La segunda convocatoria, si el órgano la tiene, está como poco a `separacion_minima` de la primera.
- Nadie firma su asistencia antes de la hora de la sesión, y ninguna votación se abre antes de la hora de su convocatoria.
- Un tipo de asunto que no se vota no abre votaciones, y termina sin votación, no antes de la hora de su convocatoria (D46). Un tipo que se vota no termina sin votación.
- Si el tipo de asunto pide una convocatoria específica, el motor avisa: todavía no se comprueba.

**Los acuses de lectura** (D59), por escrito o en sesión: el tipo de asunto tiene `acuse: true`, y ningún acuse es posterior al fin sin votación. Un acuse en el mismo momento del fin vale.

### Conflicto de intereses

Quien declara un conflicto en un asunto queda fuera de lo que dice `excluye_de`, en ese asunto. Si lleva `votacion`, no cuenta ningún voto suyo en una ronda que se cierra después de la declaración, tampoco el que ya había emitido (D69). Si todos los miembros del órgano con voto lo declaran, el procedimiento termina sin votación y se aplica `si_todos_afectados`, también si hay un [invitado](#votantes-invitados) sin conflicto (D73).

### Votos fuera de la plataforma

**Implementado (D68):** el esquema tiene este campo, el motor lo comprueba, los verificadores y la instancia lo aplican, y la página que firma deja registrar y confirmar, poner en el órgano a un miembro sin credencial y abrir un asunto en sesión. Lo de la página está desde la versión 0.16.6: con una anterior, no pongas este campo en las reglas.

```yaml
voto:
  fuera_de_la_plataforma:          # opcional; sin él, no se admiten
    medios: [papel, mano_alzada]   # al menos uno
    registra: { cargo: secretaria }
    confirma: { cargo: presidencia }
```

- **Para qué vale.** Con este campo, en una sesión presencial o mixta, quien tiene el cargo de `registra` y quien tiene el de `confirma` firman juntos la asistencia, la retirada, el conflicto de intereses y el voto de quien no los firma. El acto está en el [registro](../registro/README.md#lo-registrado-en-la-sesión-d68).
- **El cálculo no cambia** (D22). El motor recibe los presentes, las exclusiones y los votos que valen, sin saber cuáles se registraron. Un voto registrado cumple lo mismo que uno firmado: quien vota tiene voto, asiste, no está excluido, y la opción está en `voto.opciones`.
- **Los plazos** son los de la sesión: ninguna asistencia se registra antes de la hora convocada, y ningún voto antes de abrir la ronda ni después de cerrarla.
- **Miembros sin credencial.** Con este campo, el censo puede tener miembros sin credencial, y cuentan en las bases del quórum y de la mayoría como los demás. Un asunto con alguno de ellos en el censo de su apertura solo se trata en sesión: por escrito no podría oponerse ni votar. Vale igual para quien se quedó sin credencial por una baja y no ha dado de alta otra.
- **Una baja con el asunto ya abierto por escrito** no lo para: sigue por escrito. Quien se quedó sin credencial vota si da de alta otra antes del cierre; si no, no vota, y nadie registra el voto por él. Para llevar el asunto a sesión, otro miembro puede oponerse al procedimiento escrito, con el plazo, el mínimo y el efecto de `oposicion`.
- **Cuándo se comprueba.** Al cargar las reglas, la comprobación semántica exige que los dos cargos estén en `cargos` y sean distintos, que el voto sea `nominal`, que el asunto no lo pueda cambiar (`el_asunto_puede_cambiarlo: false`) y que `modalidades.sesion` tenga `presencial` o `mixta`.

Conviene que el cargo de `confirma` no sea el de `credenciales.da_fe`: así, dar de alta a un miembro sin credencial y registrar su voto pide a dos personas ([modelo de amenazas](../modelo-de-amenazas.md), M10).

### Votantes invitados

**Implementado en parte (D72, D73, R20):** el esquema tiene esta sección, el motor la comprueba y calcula con invitados, los verificadores los leen del registro, y la instancia y el acta los admiten. La página todavía no los conoce.

**No pongas todavía esta sección en unas reglas reales:** espera a la versión que lleve también la página. Con una anterior, nadie puede invitar ni votar como invitado desde ella.

```yaml
invitados:                        # opcional; sin ella, no se admiten
  tipos_de_asunto: [acuerdo]      # en cuáles puede haber invitados
  anade: { cargo: presidencia }   # quién los añade, al abrir el asunto
  maximo: 2                       # cuántos como máximo en un asunto
```

- **Para qué vale.** Quien tiene el cargo de `anade` puede abrir un asunto de esos tipos con votantes que no son miembros del órgano. De su credencial dio fe antes quien tiene el cargo de `credenciales.da_fe`. El acto está en el [registro](../registro/README.md#votantes-invitados-d72).
- **El cálculo no cambia** (D22). Cada invitado entra en el motor como un miembro con voto y sin cargo, también en las bases del quórum y de la mayoría. Si no participa, dificulta llegar al quórum.
- **Un invitado decide con el órgano, no en su lugar** (D73). Si todos los miembros con voto declaran un conflicto, se aplica `si_todos_afectados`, aunque un invitado no lo tenga o ya haya votado. Si queda un miembro con voto sin conflicto, la votación sigue.
- **El procedimiento es del órgano.** Un invitado no cuenta para `oposicion`, tampoco con `miembros_con_voto_en_el_asunto`, ni delega ni recibe delegaciones.
- **Qué se comprueba al cargar las reglas:** que el cargo de `anade` está en `cargos` y no es el de `credenciales.da_fe`, y que cada tipo de `tipos_de_asunto` existe y se vota.
- **Qué se comprueba al calcular:** que las reglas admiten invitados en ese tipo de asunto, que no pasan de `maximo` y que ninguno está también en el censo.

## Validación

Hay dos niveles.

**1. El esquema.** Comprueba la forma: los campos obligatorios, los valores permitidos, las fracciones, las duraciones, que no haya claves desconocidas y algunas relaciones entre secciones. Por ejemplo, si alguna regla del órgano usa `elevar`, el órgano tiene que tener `organo_superior`. Para validar en local:

```bash
pip install check-jsonschema==0.40.0
check-jsonschema --schemafile docs/modelo-de-reglas/reglas-organo.schema.json docs/modelo-de-reglas/ejemplos/*.yaml
```

El CI valida los ejemplos en cada cambio (workflow `modelo-de-reglas`).

**2. La comprobación semántica.** El esquema no puede expresar estas reglas. Las comprueba el motor de reglas ([`crates/reglas`](../../crates/reglas)) al cargar la configuración, después del esquema. La última depende de la instancia y se comprueba aparte:

- Cada cargo que se cita (en `quien_convoca`, `acta`, `voto_de_calidad`, `voto.fuera_de_la_plataforma`, `credenciales` e `invitados`) está en `cargos`.
- Ninguna fracción pasa de 1.
- Cada duración se puede leer en segundos: el esquema da la forma, pero no el tamaño.
- Si un tipo de asunto usa `elevar` en su empate, el órgano tiene `organo_superior`.
- La última regla de cada cadena de empate es `elevar` o `rechazar`, para que la cadena siempre termine con una decisión.
- Con voto secreto, el acta no lleva `voto_de_cada_miembro` y el empate no usa `voto_de_calidad`, que revelaría el voto del cargo.
- Con `voto.fuera_de_la_plataforma`, los cargos de `registra` y `confirma` son distintos, el voto es `nominal`, el asunto no lo puede cambiar y hay una sesión `presencial` o `mixta`.
- Con `invitados`, el cargo de `anade` no es el de `credenciales.da_fe`, y cada tipo de `tipos_de_asunto` existe y se vota.
- `quorum.en_segunda_convocatoria` y `convocatoria.segunda_convocatoria` van juntos.
- El órgano puede decidir de algún modo: hay al menos una forma de sesión o el procedimiento escrito está permitido. Si la oposición hace que el asunto pase a sesión, hay alguna forma de sesión.
- Los órganos que se citan (`organo_superior`, `quien_convoca.organo`, `acta.lectores`) existen en la instancia, y `acta.lectores` no cita el propio órgano.

## Lo que el modelo deja fuera a propósito

- **Quién es miembro, quién tiene voto y quién ocupa cada cargo.** Son datos de la instancia, con datos personales, y cambian sin que cambien las reglas: van en el registro del órgano (D15, D42).
- **Sustituciones y vacantes** de cargos: cuándo y cómo se cubre un puesto. El registro del órgano solo recoge el cambio (D42). Ese cambio vale también para firmar el acta de un asunto abierto, si quien sustituye está en su censo (D50).
- **Obligaciones de calendario**, como reunirse un número de veces al año. La plataforma convoca, pero no vigila el calendario del órgano.
- **Competencias**: qué asuntos corresponden a cada órgano y qué asuntos necesitan la aprobación previa de otro.
- **El contenido detallado de la convocatoria** más allá del orden del día: lugar, enlace de conexión y documentación a disposición.
- **Plazos en meses, en años o en días hábiles.** Los días hábiles dependen de un calendario de festivos.
- **Un recuento a mano alzada sin nombres y una delegación en papel.** Lo que se registra en una sesión dice siempre de quién es cada voto, y la delegación la firma quien delega (D68).
- **Voto secreto verificable de extremo a extremo** con muchos votantes. Está fuera del alcance inicial (ver [requisitos](../requisitos.md)).
- **Cómo se aprueba un cambio de estas reglas.** Es un acuerdo del órgano que la organización tenga para ello. El modelo solo versiona el esquema, y el registro guarda qué configuración se aplicó a cada asunto.

Si una organización necesita algo de esta lista, o algo que el modelo no puede expresar, se añade como opción genérica en una versión nueva del esquema, con su requisito y su decisión.
