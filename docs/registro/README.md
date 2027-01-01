# Registro de un asunto: cadena, actos firmados, sellado y verificación

Cómo guarda la capa de procedimiento (D4) lo que pasa en un asunto, de modo que se pueda comprobar sin la plataforma. Cubre:
- el registro encadenado y el voto firmado (R11);
- el sellado sin datos personales (R12, D6);
- la verificación independiente (R14);
- la exportación (R16);
- el registro del órgano, las credenciales y los recibos.

Las decisiones son D11 (registro), D12 (actos firmados), D13 (sellado), D15 (registro del órgano), D16 (credenciales), D17 (recibos), D18 (cabeza vista), D19 (conservación), D21 (algoritmos), D23 (sesión y plazos), D24 (almacenamiento), D25 (credenciales en un asunto abierto), D26 (la API) y D27 (las entradas de la capa), en [`decisiones.md`](../decisiones.md). Lo que puede salir mal y qué lo detecta está en el [modelo de amenazas](../modelo-de-amenazas.md).

| Fichero | Qué es |
|---|---|
| [`ejemplos/v1-a1.json`](ejemplos/v1-a1.json) | Exportación del asunto A-1 en la variante V1 del [escenario de referencia](../escenarios/acuerdo-de-referencia.md): por escrito, sin oposición |
| [`ejemplos/v1-a1-acta.txt`](ejemplos/v1-a1-acta.txt) | Su acta |
| [`ejemplos/v2-a1.json`](ejemplos/v2-a1.json) | El mismo asunto en la variante V2: un miembro se opone y el asunto se decide en sesión |
| [`ejemplos/v2-a1-acta.txt`](ejemplos/v2-a1-acta.txt) | Su acta |
| [`ejemplos/v5-a1.json`](ejemplos/v5-a1.json) y [`ejemplos/v5-a1-acta.txt`](ejemplos/v5-a1-acta.txt) | Un asunto que no se vota (`dar_cuenta`), por escrito y sin oposición: termina sin votación (D46) |
| [`ejemplos/v6-a1.json`](ejemplos/v6-a1.json) y [`ejemplos/v6-a1-acta.txt`](ejemplos/v6-a1-acta.txt) | Como V1, y el visto bueno del acta lo da quien sustituye a la Presidencia según el registro del órgano (D50) |
| [`ejemplos/v1-organo.json`](ejemplos/v1-organo.json) y [`ejemplos/v2-organo.json`](ejemplos/v2-organo.json) | El [registro del órgano](#el-registro-del-órgano) de cada variante: la constitución y el asunto A-1 abierto y cerrado |
| [`ejemplos/registro_ejemplo.py`](ejemplos/registro_ejemplo.py) | Genera el ejemplo y lo comprueba: es un verificador de nivel 1 de referencia |

Todo el ejemplo es inventado.

## Principios

- **Una cadena por asunto.** Cada asunto tiene su propio registro y se verifica solo. Quien tiene el acta de un asunto no necesita ver los demás.
- **La cadena no lleva datos personales.** Cada entrada tiene una cabecera, que se encadena, y un contenido aparte. La cabecera solo lleva un compromiso del contenido. Así un contenido se puede borrar de verdad (R17) sin romper la cadena.
- **Los actos que deciden el resultado los firma quien los hace** (D10): la apertura, la oposición, la declaración de conflicto, el voto y la firma del acta. Quien administra el servidor no puede fabricarlos ni cambiarlos sin que se note.
- **Fuera de la plataforma solo sale un compromiso con un valor secreto** (D6). Nunca un dato personal ni su hash en bruto.
- **Todo se comprueba con herramientas estándar**: SHA-256, JSON, WebAuthn, CMS, OpenTimestamps y RFC 3161. El formato no ata el stack que se elija en #6.

## Formato común

- **JSON canónico.** Antes de calcular un hash o de firmar, un objeto se serializa con JCS (RFC 8785), con estas restricciones:
  - claves ASCII;
  - ningún número decimal (las fracciones ya van como texto, D9);
  - fechas en UTC con el formato RFC 3339 (`2026-03-02T09:00:00Z`).

  Con esas restricciones, JCS es ordenar las claves, quitar los espacios y escribir en UTF-8, y lo hace cualquier lenguaje.
- **Hash:** SHA-256, escrito en hexadecimal.
- **Separación de dominio.** Los hashes de la estructura llevan delante una etiqueta ASCII y un byte 0: `H(etiqueta, datos) = SHA-256(etiqueta ‖ 0x00 ‖ datos)`. Así el hash de un tipo de objeto nunca se confunde con el de otro.

  | Etiqueta | Para qué |
  |---|---|
  | `votaciones/v1/entrada` | Hash de una cabecera: encadena las entradas |
  | `votaciones/v1/contenido` | Compromiso del contenido de una entrada |
  | `votaciones/v1/acto` | Huella de un acto firmado |
  | `votaciones/v1/sello` | Compromiso que se sella |

- **Los ficheros** (el YAML de reglas, el texto de una propuesta, el acta) se identifican con su SHA-256 normal, para que cualquiera lo compruebe con `sha256sum`.
- **Binarios** (claves, firmas, certificados): base64url sin relleno.
- Cada objeto de primer nivel dice su `formato`, con la versión: `votaciones/v1/exportacion`, `votaciones/v1/acto`.

## El registro

### Entradas

Cada entrada tiene una **cabecera** y un **contenido**:

```json
{
  "cabecera": {
    "organo": "junta_de_prueba", "asunto": "A-1", "n": 5, "tipo": "voto",
    "fecha": "2026-03-05T11:00:00Z",
    "anterior": "<hash de la cabecera n-1, o null en la primera>",
    "contenido": "<compromiso del contenido>"
  },
  "contenido": { "acto": { … }, "firma": { … } },
  "nonce": "<256 bits aleatorios, en hexadecimal>"
}
```

- `anterior = H("votaciones/v1/entrada", JCS(cabecera n-1))`. La **cabeza** del registro es ese mismo hash calculado sobre la última entrada.
- `contenido = H("votaciones/v1/contenido", nonce ‖ JCS(contenido))`, con un nonce aleatorio de 256 bits distinto en cada entrada.
- La cabecera no lleva personas ni textos: solo el órgano, el asunto, el número, el tipo, la fecha y dos hashes.

### Tipos de entrada

| Tipo | Cuándo | Quién la firma | Qué lleva el contenido |
|---|---|---|---|
| `apertura` | Se abre el asunto | Quien lo abre | Tipo de asunto, título, modalidad y calendario. Las **reglas aplicadas**: fichero, SHA-256 y versión del esquema (D9). La instancia (origen web e identificador WebAuthn). El hilo de la herramienta de deliberación. La posición del [registro del órgano](#el-registro-del-órgano) en la que se abre (`registro_organo`: número y cabeza). El **censo** del asunto (ver abajo) |
| `version_propuesta` | La capa lee una versión nueva del texto | — (la capa) | Versión, texto, su SHA-256 y de dónde y cuándo se leyó (D10). Sin adaptador de deliberación, el origen es `manual` (D27) |
| `lectura_deliberacion` | La capa lee comentarios nuevos | — (la capa) | Los elementos leídos: id de origen, autor (con su seudónimo de la instancia), fecha, texto y su SHA-256 (D10) |
| `conflicto` | Un miembro declara un conflicto de intereses | Quien lo declara | El acto firmado |
| `oposicion` | Un miembro se opone al procedimiento escrito | Quien se opone | El acto firmado |
| `enterado` | Un miembro firma el acuse de lectura de una versión del texto de un asunto que no se vota, si las reglas lo piden (D59) | Quien acusa | El acto firmado |
| `fin_procedimiento_escrito` | La oposición termina el procedimiento escrito | — (la capa) | `efecto` (`pasa_a_sesion` o `decae`) y `oposiciones`: los hashes de las entradas `oposicion` que lo causan |
| `convocatoria` | Se convoca la sesión en la que se trata el asunto | Quien convoca | El acto firmado |
| `asistencia` | Un miembro asiste a la sesión | Quien asiste | El acto firmado |
| `retirada` | Un miembro se va de la sesión | Quien se va | El acto firmado |
| `delegacion` | Un miembro que no asiste delega su voto | Quien delega | El acto firmado |
| `apertura_votacion` | Se abre una ronda de votación | — (la capa) | Ronda, versión y **SHA-256 del texto fijado** y entrada de la versión. Por escrito, el plazo (`hasta`) y las oposiciones recibidas en plazo. En sesión, la convocatoria en la que se vota (`convocatoria`: `primera` o `segunda`) |
| `voto` | Un miembro vota | Quien vota | El acto firmado |
| `voto_delegado` | Un representante vota en nombre de quien delegó en él (D71) | El representante | El acto firmado |
| `cierre` | Termina la ronda o el procedimiento | — (la capa) | Ronda, votos que se cuentan (hashes de sus entradas), recuento de los votos tal como se firmaron (`a_favor`, `en_contra`, `abstencion` y, solo si hay alguno, `bloqueo`; D57), quórum (`base`, `asistentes`, `cumple`), mayoría (`cumple`) y resultado: `adoptado`, `rechazado`, `sin_quorum`, `repetir` o `elevado` ([modelo de reglas](../modelo-de-reglas/README.md#cómo-se-aplican)) |
| `fin_sin_votacion` | Termina un asunto de un tipo que no se vota (D46) | — (la capa) | Versión, **SHA-256 del texto** del que se da cuenta y entrada de la versión, como en `apertura_votacion`. En sesión, la convocatoria (`convocatoria`: `primera` o `segunda`) |
| `acta` | Se genera el acta | — (la capa) | SHA-256 del acta y cabeza del registro en el cierre o en el fin sin votación (`cierre_cabeza`) |
| `firma_acta` | Se levanta o se visa el acta | El cargo que la levanta o la visa (R9), en el censo de la apertura o en la posición del registro del órgano que cita (D50) | El acto firmado |
| `credencial` | El registro del órgano recibe un alta o una baja de credencial con el asunto abierto (D25) | — (la capa copia un acto ya firmado) | La copia del acto `alta_credencial` o `baja_credencial` con sus firmas, y la posición del registro del órgano en la que está: `{"registro_organo": {"n", "cabeza"}, "acto", "firmas"}` (D37) |

- **El censo** es la lista de miembros del órgano en ese asunto. Las credenciales pueden cambiar con el asunto abierto, con entradas `credencial` (D25); los miembros, su cargo y su voto, no:
  - el seudónimo de cada uno en la instancia (`M1`), su cargo y si vota;
  - sus credenciales públicas: una o varias, cada una con su método (ver «Actos firmados»).

  Va en la apertura, firmado por quien abre. Es la base para verificar todas las firmas del asunto. Tiene que ser el estado del registro del órgano en la posición que cita la apertura: quien abre no puede poner otro (D16). Desde cada entrada `credencial`, el asunto acepta la credencial que da de alta y deja de aceptar la que da de baja (D37). El nombre que corresponde a cada seudónimo es un dato de la instancia, fuera del registro.
- **Las entradas sin firma** (las de la capa) se pueden comprobar de otra forma:
  - las lecturas de la deliberación se contrastan con la herramienta;
  - el recuento del cierre se recalcula con los votos firmados, y su resultado con las reglas (nivel 2).
- **El texto que se vota** queda fijado por su SHA-256 en `apertura_votacion`. Cada voto firma ese mismo SHA-256, así que un voto no vale para otro texto.
- **Un asunto que no se vota** (`se_vota: false` en las reglas, D46) no tiene votación: termina con `fin_sin_votacion`, que fija la última versión del texto. Por escrito, la capa lo escribe en `deliberacion_hasta`, que es el único plazo de su calendario, y nunca antes de la deliberación mínima. Las oposiciones valen hasta ese fin; si llegan al mínimo, se aplica su efecto, como en un asunto que se vota. En sesión, quien firmó la convocatoria termina el punto, no antes de la hora convocada: en la instancia, con `POST …/sesion/cierre` y `{"convocatoria": "primera" | "segunda"}`. Después vienen el acta y sus firmas, como siempre. Un asunto con `fin_sin_votacion` no tiene `apertura_votacion`, `voto` ni `cierre`.
- **El acuse de lectura** (D59): si el tipo de asunto lleva `acuse: true`, cada miembro del censo, vote o no, puede firmar un `enterado` de una versión del texto, desde que la capa la lee hasta el fin sin votación. El fin no lo espera ni lo lista: un acuse que falta no impide el fin. Cuenta el de la versión del fin; el acta dice quién lo firmó, quién solo firmó el de una versión anterior y quién no lo firmó. Un asunto con acuses no tiene votación.
- **El empate con `repetir`** (R6) abre otra ronda: otra entrada `apertura_votacion` con `ronda` 2, sus votos y su cierre. Solo hay ronda 2 si el cierre de la ronda 1 dice `repetir`. Por escrito, un cierre sin quórum también puede decir `repetir`, si las reglas lo piden (`si_no_hay_quorum`, D61): lleva `quorum.cumple: false` y no lleva `mayoria`. Las repeticiones se cuentan por los cierres anteriores que dicen `repetir`, las del empate (con el quórum cumplido) aparte de las del quórum.
- **La sesión** (D23) va en la misma cadena del asunto. El asunto se abre con la modalidad `sesion`, o pasa a sesión con `fin_procedimiento_escrito` cuando la oposición lo pide. Después vienen la `convocatoria`, las asistencias y las delegaciones, y cada ronda de votación:
  - **asisten a una ronda** quienes firmaron su `asistencia` antes de su `apertura_votacion`, menos quienes firmaron después su `retirada`, también antes de esa apertura;
  - **las delegaciones de una ronda** son los actos `delegacion` anteriores a su apertura que valen en ese momento (D70, abajo);
  - **las rondas van seguidas** en todo el asunto (D28). Con la oposición `hasta_cerrar_votacion`, el fin del procedimiento escrito puede dejar abierta una ronda por escrito: esa ronda no tiene cierre y sus votos no cuentan. La primera ronda de la sesión es la siguiente a ella.

  Si una sesión trata varios asuntos, cada asistente firma su asistencia en cada uno: el quórum se cuenta en cada votación.

### Lo registrado en la sesión (D68)

Lo comprueban los dos verificadores, y la instancia lo admite por su API. En la página que firma, quien tiene el cargo que registra prepara la lista en «La sesión», la firma y manda un enlace a quien confirma, que la lee entera, la firma y la envía. La página distingue lo registrado de lo firmado y se lo dice a cada miembro.

En una sesión presencial o mixta puede haber miembros que no firman: votan en papel o a mano alzada. Si las reglas lo admiten (`voto.fuera_de_la_plataforma`, [modelo de reglas](../modelo-de-reglas/README.md#votos-fuera-de-la-plataforma)), dos cargos firman por ellos una entrada `registrado_en_sesion`:

```json
{
  "acto": {
    "formato": "votaciones/v1/acto", "organo": "asamblea_de_prueba", "asunto": "A-1",
    "tipo": "registrado_en_sesion",
    "apertura": "<hash de la entrada de apertura>", "cabeza": "<cabeza que vio quien registra>",
    "convocatoria": "<hash de la entrada convocatoria>",
    "que": "voto", "medio": "papel", "ronda": 1, "sha256_texto": "<SHA-256 del texto fijado en la ronda>",
    "votos": [ { "miembro": "M4", "opcion": "a_favor" }, { "miembro": "M5", "opcion": "abstencion" } ],
    "fecha": "2026-03-06T18:20:00Z"
  },
  "firmas": [ { "miembro": "M2", "firma": { … } }, { "miembro": "M1", "firma": { … } } ]
}
```

- **`que`** es `asistencia`, `retirada`, `conflicto` o `voto`, uno por acto. Con `voto` van `medio`, `ronda`, `sha256_texto` y `votos`. Con los demás va solo `miembros`, la lista de seudónimos.
- **Las firmas, en este orden:** la de quien registra y la de quien confirma, sobre el mismo acto. Son dos miembros distintos, con el cargo de `registra` y el de `confirma` en el censo de la apertura o, si el acto cita `registro_organo`, en esa posición, como en la firma del acta (D50). Los dos han firmado antes su propia asistencia a esa convocatoria, y no su retirada.
- **La lista** no lleva a nadie dos veces, ni a quien no está en el censo, ni a ninguno de los dos que firman.
- **La `cabeza`** es, como pronto, la de la convocatoria; con `voto`, la de la apertura de su ronda. Con `voto`, la convocatoria es la de la sesión en la que se abrió la ronda: la última anterior a su apertura.
- **Lo que firma el titular prevalece.** Si en la ronda hay un voto firmado por el miembro, cuenta ese, esté antes o después del registrado. Entre varios de la misma clase se aplica la regla de siempre (D67): el primero, o el último si las reglas permiten cambiarlo.
- **Un voto firmado deja sin efecto** para ese miembro, en esa ronda, la retirada y el conflicto que registraron otros. Si no, bastaría con registrarlos en falso para quitarle el voto. La retirada y el conflicto que firmó él mismo valen siempre: una asistencia registrada después no lo devuelve a la sesión, que solo cambia si firma otra. Si el conflicto excluye de la votación y lo firma después de que se registrara su voto, el voto registrado no cuenta.
- **El cierre** cita en `votos` también las entradas con votos registrados, y lleva `registrados`: cuántos de los votos que cuentan son registrados. Solo va si hay alguno; un `registrados: 0` es un fallo, como con el bloqueo (D57).
- **El acta** marca cada voto registrado, si lleva el voto de cada miembro, y dice siempre cuántos de los que cuentan son registrados, por qué medio, y quién los registró y quién los confirmó. Si no hay ninguno, también lo dice. Entre los asistentes y las exclusiones por conflicto van los registrados, salvo los que deja sin efecto lo que firmó el titular.
- **La papeleta no entra** en el registro, ni su copia ni su hash. La custodia la organización.
- **En la instancia**, el acto llega con sus dos firmas en un solo envío, como un alta de credencial (D38). Lo puede enviar cualquier miembro del asunto. Responde un recibo, que guardan los dos. Rechaza la lista entera, sin escribir nada, si uno de sus votos no vale: el de quien ya firmó el suyo en la ronda, el de quien tiene un conflicto que lo excluye, firmado o registrado, el que ya está registrado, si las reglas no permiten cambiarlo, o el de quien no asiste. El firmado entra aunque haya uno registrado. Si el acto cita el registro del órgano, cita su última posición, como la firma del acta (D50).

Una lista equivocada no se rehace si las reglas no permiten cambiar el voto. Antes del cierre, lo arregla el titular firmando su voto, si tiene credencial. Por eso confirma otra persona.

### Votar en nombre de quien delega (D71)

Lo comprueban los dos verificadores, la instancia lo admite y la página lo ofrece, desde la versión 0.17.0.

En una sesión, quien recibió una delegación firma un `voto_delegado` por cada miembro al que representa, además de su propio voto:

```json
{
  "formato": "votaciones/v1/acto", "organo": "junta_de_prueba", "asunto": "A-1", "tipo": "voto_delegado",
  "apertura": "<hash de la entrada de apertura>", "cabeza": "<cabeza que vio quien firma>",
  "ronda": 1, "sha256_texto": "<SHA-256 del texto fijado en la ronda>",
  "delegacion": "<hash de la entrada delegacion>", "en_nombre_de": "M3",
  "miembro": "M1", "opcion": "a_favor",
  "fecha": "2026-03-06T18:20:00Z"
}
```

- **`miembro`** es quien firma, y **`en_nombre_de`**, de quién es el voto. La delegación que cita es anterior, de `en_nombre_de` y en `miembro`. Si no, el voto no es válido, y es un fallo.
- **Cuenta en la ronda** si esa delegación cuenta en ella (D70): es la última del miembro, él no asiste, el representante sí, y las reglas la admiten. Tampoco cuenta si es posterior a la apertura de la votación, si es para otra convocatoria, si la ronda es por escrito, o si a quien representa lo excluye de la votación un conflicto de intereses (D69). El verificador avisa con el motivo, y no es un fallo.
- **Qué voto vale:** el que firma el titular; si no hay, el que firma su representante; y si tampoco, el que registraron otros en la sesión (D68). Entre varios de la misma clase, la regla de siempre (D67). Si uno que no vale tiene otra opción que el que vale, se avisa.
- **El conflicto de intereses de quien delegó** deja sin contar cualquier voto suyo, lo firme quien lo firme (D69).
- **El cierre** cita en `votos` también las entradas `voto_delegado`, cuenten o no. No lleva ningún campo nuevo.
- **La instancia** no escribe el que ya se sabe que no vale. Responde 422 si la delegación que cita no existe o no es de `en_nombre_de` en `miembro`. Responde 409 si la delegación no cuenta en la ronda, si un conflicto excluye al representante o a quien delegó, si el titular ya firmó su voto, o si el representante ya votó por él y las reglas no permiten cambiar el voto. Tampoco deja registrar (D68) el voto de alguien por quien ya votó su representante, salvo que a este lo excluya un conflicto.
- **El acta** de una sesión, si las reglas admiten delegar, dice siempre quién representó a quién, con la entrada de su delegación, y qué votos de los que cuentan firmó un representante. Si no hay ninguno, también lo dice. Si lleva el voto de cada miembro, marca los que firmó un representante. Un acta escrita antes de D71 no lo decía: la instancia la sigue generando como se escribió, y la compara con su SHA-256.

### Votantes invitados (D72)

**Implementado en parte:** lo comprueban los dos verificadores (#158), y lo admiten la instancia y el acta (#159). Falta la página, que todavía no lo conoce (#160). **No pongas todavía `invitados` en unas reglas reales.**

Si las reglas lo admiten (`invitados`, [modelo de reglas](../modelo-de-reglas/README.md#votantes-invitados)), un asunto puede llevar votantes que no son miembros del órgano. Son dos pasos, con la firma de dos cargos distintos.

**1. La invitación**, en el [registro del órgano](#el-registro-del-órgano). Es un acto `invitados`, con la forma de un cambio de composición (D42):

```json
{
  "acto": {
    "formato": "votaciones/v1/acto", "organo": "junta_de_prueba", "asunto": null,
    "tipo": "invitados", "cabeza": "<cabeza del registro del órgano>",
    "cambios": [
      { "invita": "I1", "credencial": { "metodo": "webauthn", … } },
      { "retira": "I2" }
    ],
    "fecha": "2026-03-03T09:00:00Z"
  },
  "firmas": [ { "miembro": "I1", "firma": { … } }, { "miembro": "M2", "firma": { … } } ]
}
```

- **Las firmas, en este orden:** la de cada invitado, con su credencial nueva, en el orden de los cambios; y al final la de un miembro con el cargo que da fe en esa posición, con una credencial activa.
- **El estado del registro** tiene dos listas: la composición, como hasta ahora, y los invitados, cada uno con su seudónimo y sus credenciales. Un invitado no tiene cargo, y estar en la lista no le da voto en ningún asunto.
- **Es un fallo:** un seudónimo que está o que estuvo en cualquiera de las dos listas, una credencial que ya está activa en una de ellas, retirar a quien no está, o la misma persona dos veces en un acto. Quien pasa a ser miembro entra con otro seudónimo, después de retirar su invitación.
- **Las altas y las bajas de credencial** (D37) valen también para los invitados, con las mismas firmas. Un invitado no da fe de nada, y no comparte credencial con nadie.

**2. La apertura del asunto** lleva los invitados en un campo propio, solo si hay alguno:

```json
"invitados": [ { "miembro": "I1", "credenciales": [ … ] } ]
```

- Cada uno va tal como está en el registro del órgano en la posición que cita `registro_organo`. No tienen que estar todos: quien abre elige. El `censo` sigue siendo la composición exacta, sin ellos.
- La firma un miembro con el cargo de `invitados.anade`, que no dio fe de ninguna de esas credenciales.
- Quedan fijados, como los miembros (D25). Retirar una invitación vale desde la apertura siguiente. Las altas y las bajas de sus credenciales sí se copian al asunto abierto.
- Con el asunto abierto, quien lo abrió tampoco da fe del alta de otra credencial de uno de sus invitados (D74).

**Qué puede firmar un invitado:** `voto`, `asistencia`, `retirada` y `conflicto`. Cualquier otro acto suyo es un fallo, igual que una delegación en él o que aparezca en la lista de un `registrado_en_sesion` (D68).

**En la verificación** (los pasos son los de [abajo](#verificación-r14)):
- **el registro del órgano:** el acto `invitados`, con sus firmas y sus dos listas;
- **4 y 5:** la firma de un invitado vale con sus credenciales del asunto, y solo en los actos que puede firmar. Tiene voto;
- **9:** cada invitado de la apertura está en el estado que cita, con las mismas credenciales, y quien abre no dio fe de ninguna de ellas. Las copias `credencial` incluyen las de los invitados del asunto, y en ninguna da fe de un alta quien abrió (D74; esto último se ve también sin el registro del órgano);
- **nivel 2:** las reglas admiten invitados en ese tipo de asunto, no pasan de `maximo`, y quien abre tiene el cargo de `anade`. El cierre se recalcula con el censo más los invitados, que no cuentan para saber si todos los miembros tienen un conflicto (D73);
- **siempre** se avisa de cuántos votantes invitados tiene el asunto.

**El acta** dice siempre si hubo votantes invitados y cuáles, aparte de los miembros, y los marca donde los nombra («I1, votante invitado»). Un acta de un asunto sin la opción en sus reglas no cambia.

**En la instancia**, un invitado entra y lee solo los asuntos abiertos que lo llevan, como quien salió del órgano (D42), y recibe sus avisos y los de sus passkeys. Al cerrarse el asunto ya no lo lee, tampoco su acta. Si se retira su invitación con el asunto abierto, sigue en él hasta el cierre, y se le puede dar de baja una passkey robada (D75). Del órgano ve las reglas: no lee su registro, su composición, su libro de actas ni los demás asuntos. Por eso no puede comprobar por sí mismo los pasos 9 y 10: el verificador lo avisa, y puede pedir esa exportación a un miembro.

### Borrado (R17)

Para borrar el contenido de una entrada cuando vence su plazo de conservación, se destruyen el contenido y su nonce:
- la exportación lleva `"contenido": null, "nonce": null`;
- la cabecera se queda, así que la cadena sigue verificando;
- el verificador avisa de que la entrada está borrada y no comprueba lo que dependía de ella.

Qué se conserva (D19):
- el nonce de cada entrada se guarda junto a su contenido y se destruye con él;
- las cabeceras no se borran nunca: no llevan datos personales;
- el nonce de cada sello va en la exportación y se guarda mientras se guarde el registro.

Cuándo se borra (D39): una tarea del servidor, al arrancar y cada hora, borra lo vencido, pero solo en los asuntos que el registro del órgano da por cerrados. No borra nunca la apertura de un asunto, sin la que no se puede verificar, ni nada del registro del órgano, que da la composición vigente. Si se borra el contenido de la entrada del acta, el acta ya no se puede cotejar con el registro del asunto, y el verificador lo avisa.

El libro de actas (D47) guarda aparte una copia de cada acta visada: su texto, la entrada `acta` y las firmas del acta, con su contenido y su nonce. Tiene su propio plazo, que cuenta desde el sello `acta_visada`, y el borrado del asunto no lo toca. Como las cabeceras se quedan, la copia se sigue cotejando con la cadena del asunto.

Los plazos de cada tipo de contenido (lecturas de la deliberación, actos, entradas de la capa y el libro de actas) son configuración de la instancia, sin valor por defecto: cada organización los fija según su base jurídica ([marco legal UE](../marco-legal/ue.md), §4).

## Actos firmados

### El acto

Lo que firma quien actúa es un **acto**: un objeto JSON con todo lo que hace falta para que la firma no sirva para otra cosa.

```json
{
  "formato": "votaciones/v1/acto",
  "organo": "junta_de_prueba", "asunto": "A-1", "tipo": "voto",
  "apertura": "<hash de la entrada de apertura>",
  "cabeza": "<cabeza del registro que vio quien firma>",
  "ronda": 1,
  "sha256_texto": "<SHA-256 del texto fijado en la ronda>",
  "miembro": "M1", "opcion": "a_favor",
  "fecha": "2026-03-05T11:00:00Z"
}
```

| Tipo | Campos propios |
|---|---|
| `apertura` | Todo el contenido de la apertura, censo incluido. Es el único acto sin `apertura` |
| `conflicto` | — |
| `oposicion` | — |
| `enterado` | `entrada_version`, `version` y `sha256_texto`: el hash de la entrada `version_propuesta` que acusa, su versión y el SHA-256 de su texto, como en `fin_sin_votacion` (D59) |
| `convocatoria` | `forma` (`presencial`, `telematica` o `mixta`), `primera` y, si la hay, `segunda` (fechas de cada convocatoria) y `canales` |
| `asistencia` | `convocatoria`: hash de la entrada `convocatoria` |
| `retirada` | `convocatoria` |
| `delegacion` | `convocatoria` y `en`: el miembro que asiste y representa a quien delega |
| `voto` | `ronda`, `sha256_texto`, `opcion` (`a_favor`, `en_contra`, `abstencion` o `bloqueo`, según R7). El bloqueo solo vale si está en `voto.opciones` de las reglas; el recuento del cierre lo lleva aparte, y el nivel 2 lo cuenta como dice `voto.bloqueo_cuenta_como` (D57) |
| `voto_delegado` | `ronda`, `sha256_texto` y `opcion`, como en `voto`; `delegacion`: hash de la entrada `delegacion` que lo autoriza; y `en_nombre_de`: el miembro que delegó (D71) |
| `firma_acta` | `sha256_acta` y `papel` (`levanta` o `visa`). Si quien firma tiene el cargo de su papel en el registro del órgano y no en el censo de la apertura, por ejemplo porque sustituye a quien lo tenía, también `registro_organo`: la posición del registro del órgano en la que lo tiene, `{"n", "cabeza"}`, como en la apertura (D50) |

- `apertura` ata el acto a un asunto concreto: una firma de un asunto no vale en otro.
- `cabeza` es la cabeza del registro que la interfaz enseñaba a quien firma: el hash de la última entrada antes de la suya (D18). Todos los actos la llevan, menos la apertura. La de una asistencia, una retirada o una delegación es, como pronto, la de su convocatoria. Así cada firma compromete también la historia anterior:
  - si alguien rehace después una entrada sin firma de antes (una lectura de la deliberación, un cierre, un acta), esa cabeza deja de estar en la cadena y se nota, aunque no haya llegado el sello siguiente;
  - si el servidor enseña historias distintas a miembros distintos, sus actos no caben en una sola cadena.

  Si dos miembros firman a la vez y ven la misma cabeza, no pasa nada: basta con que sea la de una entrada anterior.
- La **huella** del acto es `H("votaciones/v1/acto", JCS(acto))`.
- **Cambio de voto** (R7, D67): si las reglas lo permiten (`voto.se_puede_cambiar_hasta_el_cierre`), cada cambio es una entrada `voto` nueva. Se guardan todas y cuenta la última de cada miembro en la ronda. Si no lo permiten, la instancia rechaza el segundo voto; si en el registro hay más de uno, cuenta el primero y el verificador avisa de los demás. El orden es el de la cadena, no el de la lista `votos` del cierre.
- **Un voto con el que la ronda no se podría cerrar** no entra: la instancia calcula antes el cierre con él. Es el caso, en una sesión, del voto de quien no firmó su asistencia antes de abrir la votación, ni la tiene registrada, ni está representado. El motor de reglas lo rechaza en el cierre, y la cadena no se puede deshacer.
- **Conflicto de intereses** (R5, D69): si las reglas excluyen de la votación a quien lo declara (`conflicto_de_intereses.excluye_de` con `votacion`), no cuenta ningún voto suyo en una ronda que se cierra después de su acto `conflicto`, aunque votara antes. El cierre lo cita y no lo cuenta, y el verificador avisa. La instancia rechaza el voto de quien ya lo ha declarado. Un conflicto posterior al cierre de la ronda no la cambia.
- **Una delegación que no vale** (R8, D70) no cuenta en la ronda, y el verificador avisa con el motivo. De cada miembro manda la última. No vale si las reglas no la admiten, si quien delega asiste, si quien la recibe no asiste o no puede recibirla, o si ya recibe el máximo: cuentan las primeras en el orden de la cadena. La instancia rechaza la que ya se sabe que no vale; la que recibe quien todavía no ha firmado su asistencia, no. El representante vota por quien delega con un `voto_delegado` ([arriba](#votar-en-nombre-de-quien-delega-d71)), no con un `voto`, que solo vale para quien lo firma.

### Métodos de firma

Cada miembro tiene en el censo una o varias credenciales y **elige con cuál firma**. La firma dice su `metodo`. Hay dos:

**`webauthn`: passkey**
- La interfaz pide al navegador una aserción WebAuthn ([W3C Web Authentication](https://www.w3.org/TR/webauthn-3/)) cuyo `challenge` es la huella del acto.
- Se guardan `authenticatorData`, `clientDataJSON` y la firma, tal como los da el navegador.
- El verificador comprueba:
  - que `clientDataJSON` es de tipo `webauthn.get`, que su `challenge` es la huella del acto y que su `origin` es el de la apertura;
  - que el `rpIdHash` de `authenticatorData` es el SHA-256 del identificador de la apertura;
  - que están las banderas UP (presencia) y UV (verificación de la persona);
  - que la firma sobre `authenticatorData ‖ SHA-256(clientDataJSON)` es válida con la clave pública del censo. Con ES256 es una firma ECDSA en DER; con EdDSA, los 64 bytes de una firma Ed25519, que se comprueba de forma estricta (D53).
- El censo guarda, de cada credencial, su identificador, el algoritmo (ver «Algoritmos») y la clave pública en formato SPKI, la que da `getPublicKey()`. El algoritmo y el tipo de la clave tienen que cuadrar: ES256 con una clave P-256, EdDSA con una Ed25519.

**`certificado`: certificado electrónico**
- Una firma CMS separada ([RFC 5652](https://www.rfc-editor.org/rfc/rfc5652)) sobre los bytes de `JCS(acto)`, con o sin atributos firmados. En producción es CAdES-B (ETSI EN 319 122-1), la que hacen las aplicaciones de firma con un certificado cualificado, y lleva atributos firmados (D55).
- La persona firma un JSON legible: su aplicación de firma le enseña lo que firma.
- El verificador comprueba:
  - que la firma es válida;
  - que el certificado firmante es el del censo;
  - que el certificado encadena con un prestador de confianza. En producción es la Lista de confianza de la UE, así que hace falta conexión o una copia de la lista. En el ejemplo son dos AC de prueba, una RSA y otra ECDSA.
- Las claves que se aceptan, del certificado y de la autoridad que lo emite, son RSA y ECDSA con P-256 o P-384 (D54). El resumen es SHA-256 o SHA-384, y el algoritmo de la firma tiene que cuadrar con la clave y con el resumen: con RSA, PKCS#1 v1.5; con ECDSA, `ecdsa-with-SHA256` o `ecdsa-with-SHA384`, la firma en DER. Otra clave u otro resumen son un fallo. Un certificado P-256 firma como ES256, y se avisa igual que con una passkey (D21).
- Con atributos firmados (CAdES-B, D55), el verificador comprueba también:
  - que `content-type` y `message-digest` están, una vez cada uno y con un solo valor;
  - que `content-type` es `id-data` y que `message-digest` es el resumen de `JCS(acto)`;
  - que no hay `signing-certificate` con SHA-1, y que `signing-certificate-v2`, si está, tiene el resumen (SHA-256, SHA-384 o SHA-512) del certificado del censo. `issuerSerial` no se coteja;
  - que la firma es válida sobre el DER de los atributos firmados.
  Los demás atributos (`signing-time`, la política de firma, el lugar…) y los atributos sin firmar no se comprueban. El perfil B-B pide además `signing-time` y `signing-certificate-v2`, pero el verificador no los exige: el censo ya fija el certificado.

Qué valor tiene cada tipo de firma y qué firma pide cada documento está en el [marco legal](../marco-legal/ue.md), §2. Este documento no lo repite.

### Algoritmos (D21)

Cada credencial y cada firma dicen su algoritmo, así que se puede cambiar de algoritmo sin cambiar el formato. Cada instancia configura qué algoritmos acepta. El verificador avisa de cada firma hecha con un algoritmo en cuestión ([modelo de amenazas](../modelo-de-amenazas.md), K5).

| Algoritmo | Dónde | Estado |
|---|---|---|
| ES256 (ECDSA con P-256) | Passkeys; algunos certificados | Se acepta, con aviso: en cuestión desde el 02/12/2026 |
| EdDSA (Ed25519) | Passkeys | Se acepta, con aviso, por el mismo motivo. En WebAuthn es COSE -8, siempre con Ed25519; Ed448 no se acepta (D53) |
| ML-DSA (FIPS 204) | Passkeys, cuando los autenticadores lo ofrezcan; recibos (ML-DSA-87) | Con las bibliotecas de D32. El verificador comprueba los recibos ML-DSA-87; las passkeys ML-DSA van con #14 |
| RSA, ECDSA con P-384 | Certificados | Se acepta, con SHA-256 o SHA-384 (D54) |

Lo que protege lo ya firmado si un algoritmo cae es el sello de cada fase, que solo depende de SHA-256: prueba que la firma existía antes.

### El voto secreto

Un voto firmado identifica a quien vota. Con voto secreto (R7) no se puede usar este acto tal cual. El voto secreto verificable está fuera del alcance inicial ([requisitos](../requisitos.md)). La comprobación semántica del [modelo de reglas](../modelo-de-reglas/README.md) ya impide combinarlo con lo que lo revelaría: el voto de calidad y el voto de cada miembro en el acta.

## Compromisos y sellado (R12, D6)

- **Qué se sella.** En cada cambio de fase, la capa calcula un compromiso de la cabeza del registro:

  `c = H("votaciones/v1/sello", nonce_sello ‖ cabeza)`

  `nonce_sello` es un valor aleatorio de 256 bits, nuevo en cada sello, que se guarda fuera de la cadena, en la exportación.
- **Cuándo.** En la apertura, en el fin del procedimiento escrito, en la apertura de cada votación, en cada cierre, en el fin sin votación (D46) y cuando el acta está visada. La `fase` del sello es `apertura`, `fin_procedimiento_escrito`, `apertura_votacion`, `cierre`, `fin_sin_votacion` o `acta_visada`.
- **Dónde.**
  - Por defecto, en **OpenTimestamps**: la capa envía `c` a sus servidores de calendario, que lo agregan con otros y anclan la raíz en Bitcoin.
  - Opcionalmente, en cada instancia, también un **sello de tiempo RFC 3161** de un prestador cualificado.

  Es el mismo `c` para los dos. A ningún servicio de fuera le llega un dato personal ni la cabeza en bruto.
- **Las pruebas no son entradas de la cadena.** La de OpenTimestamps tarda horas en confirmarse. Van en la sección `sellos` de la exportación, con la fase, la entrada hasta la que llega, la cabeza, el nonce, `c` y las pruebas de cada servicio.
- **La prueba de OpenTimestamps** (D29) es un fichero `.ots` en base64, en `{"servicio": "opentimestamps", "prueba": "<base64>"}`. Su operación de fichero es sha256 y su resumen es `c`. Se comprueba también con la herramienta de referencia: `ots verify -d <c> prueba.ots`. Mientras no se ha enviado, `prueba` es `null` y una `nota` dice por qué.
- **El acta** lleva en su línea «Integridad» la cabeza del registro en el cierre, o en el fin sin votación, y el `c` de ese sello.
- **Desvincular.** Si se destruye `nonce_sello`, lo anclado queda sin vínculo con el registro. El registro pierde también esa prueba de fecha: es lo que cuesta.

**Interpretación** (ver [marco legal](../marco-legal/ue.md), §1): `c` es un compromiso con hash y un valor aleatorio largo. Las Directrices 02/2025 del EDPB tratan las funciones con clave y los compromisos en sus apdos. 33, 34 y 52 a 54. Es computacionalmente ocultante: no es el compromiso «perfectly hiding» del apdo. 53. Por eso el valor está en que `nonce_sello` no se filtre y en que SHA-256 siga siendo seguro, que son las condiciones del apdo. 52.

## El registro del órgano

Cada asunto se verifica solo, así que el servidor podría ocultar uno entero. Tampoco basta con que quien abre un asunto firme su censo: alguien tiene que dar fe de que cada credencial es de su miembro. Para las dos cosas, cada órgano tiene **su propio registro** (D15), con el mismo formato común y las mismas cabeceras que el de un asunto, con `"asunto": null`.

| Tipo | Cuándo | Quién la firma | Qué lleva el contenido |
|---|---|---|---|
| `constitucion` | El órgano empieza a usar la plataforma | Todos los miembros iniciales, cada uno con su credencial | La composición inicial: seudónimo, cargo, si vota y credenciales de cada miembro. La clave pública de la instancia (ver «Recibos») |
| `alta_credencial` | Un miembro añade una credencial | La credencial nueva y el cargo de `credenciales.da_fe` (D16) | El miembro y la credencial pública |
| `baja_credencial` | Una credencial se pierde, la roban o se sustituye | El cargo de `credenciales.da_fe`, o el propio miembro con otra credencial suya | El miembro, la credencial y el motivo |
| `composicion` | Entra o sale un miembro, o cambia su cargo o su voto (D42), o cambia qué cargo da fe (D51) | Cada miembro que entra, con su primera credencial, y el cargo de `credenciales.da_fe` | La lista de cambios. Un miembro nuevo trae su primera credencial |
| `invitados` | Se invita a votar a quien no es miembro, o se retira la invitación (D72) | Cada invitado, con su credencial, y el cargo de `credenciales.da_fe` | La lista de cambios: a quién se invita, con su credencial, y de quién se retira la invitación |
| `clave_instancia` | Se rota la clave de la instancia (D43) | El cargo de `credenciales.da_fe` | La clave pública nueva y el motivo. Vale desde la fecha de su entrada |
| `asunto_abierto` | Se abre un asunto | — (la capa) | Identificador del asunto, número correlativo y hash de su entrada de apertura |
| `asunto_cerrado` | Termina un asunto | — (la capa) | Identificador del asunto y cabeza de su registro en el último sello |

- **Quién da fe.** El cargo de `credenciales.da_fe` lo fija la configuración del órgano ([modelo de reglas](../modelo-de-reglas/README.md)). Cómo comprueba que una credencial es de esa persona (en una reunión, por videollamada) lo decide cada organización.
- **El arranque.** En la `constitucion` firman todos: cada miembro ve las credenciales de los demás.
- **Los actos de este registro** (las altas, las bajas, la composición y la clave) son actos firmados como los de un asunto, con `"asunto": null` y su `cabeza` (D18).
- **Los asuntos llevan número correlativo.** Un hueco en la numeración, o un asunto que alguien tiene y no está en este registro, se nota.
- **El sello.** Se sella un compromiso de la cabeza en cada entrada, igual que en un asunto (D13).
- **Los avisos.** Cada entrada se avisa a todos los miembros por un canal externo, como el correo. La interfaz enseña al entrar las entradas desde la última visita y, antes de firmar, las credenciales que el censo tiene de quien firma. Así un miembro nota un alta que no hizo.
- **Con los asuntos.** La apertura de un asunto cita la posición de este registro (`registro_organo`) y su censo tiene que ser el estado del registro en esa posición. La entrada `asunto_abierto` lleva después el hash de esa apertura.

### En el servidor (D33)

- **La constitución, con firmas asíncronas.** Quien la prepara sube el acto como borrador (`POST /v1/organos/{organo}/constitucion`). Cada miembro lo firma cuando quiere y desde donde quiere (`POST …/constitucion/firmas`). El borrador y sus firmas se guardan fuera del registro. Si el acto cambia, las firmas que había se descartan. Con la última, el servidor verifica la constitución, la escribe como la entrada 0 y la sella. `GET …/constitucion` dice cómo va.
- **La clave de la instancia** sale del fichero de `clave_instancia`, que crea `votaciones-servidor --clave-nueva`. Su clave pública va en el acto de la constitución.
- **Los asuntos.** Solo se abre un asunto en un órgano constituido: si no lo está, la apertura se rechaza (409). La apertura cita la posición del registro (`GET /v1/organos/{organo}` la da, con la composición). El servidor comprueba los pasos 9 y 10 antes de guardarla. La capa escribe y sella `asunto_abierto` y, cuando el asunto termina, `asunto_cerrado`.
- **Las altas y bajas de credenciales** (D37, D38), **los cambios de composición** (D42) y **la rotación de la clave de la instancia** (D43) llegan con todas sus firmas en un solo envío (`POST /v1/organos/{organo}/registro`, `{"acto", "firmas"}`), sin borrador. `POST …/credenciales` admite solo las altas y bajas. Los envía un miembro con una credencial activa. Antes de escribirlos, la capa pone al día los asuntos del órgano: si uno ha terminado y no tiene `asunto_cerrado`, la respuesta es 409. El servidor verifica la entrada con el registro del órgano, la escribe y la sella. La capa copia un alta o una baja en una entrada `credencial` a cada asunto abierto en cuyo censo está el miembro, o que lo lleva como votante invitado (D72); un cambio de composición no se copia. Para entrar, para los permisos y para la posición que cita una apertura, el servidor usa la composición vigente: la de la constitución con las altas, las bajas y los cambios. Quien sale del órgano sigue entrando, y lee y actúa solo en los asuntos abiertos en cuyo censo está; al cerrarse, ya no entra.
- **Las invitaciones** (D72) llegan igual, por `POST …/registro`. Se invita solo si las reglas de la configuración llevan `invitados`; una invitación se retira siempre, también si las reglas han dejado de admitirlos. Un invitado no comparte con nadie el `id` ni la clave de su passkey. Si hay alguno, `GET /v1/organos/{organo}` los da en `registro_organo.invitados`, aparte de la composición y con la forma que tienen en una apertura. Estar en la lista no deja entrar en la instancia: hace falta un asunto abierto que lleve a esa persona. Entonces `GET /v1/sesion` la da con `"invitado": true` y sus asuntos, y `GET /v1/organos/{organo}` le da `registro_organo` a `null`. El alta de una credencial suya de la que da fe quien abrió ese asunto se rechaza con 422 mientras no se cierra (D74), igual que la de una credencial que en ese asunto es todavía de otra persona. Una apertura con invitados que cita una posición anterior a un cambio de personas o de credenciales se rechaza con 409: se vuelve a leer el registro y se firma otra vez. Una persona puede estar en dos asuntos con dos seudónimos, si se la ha invitado dos veces: la sesión da los dos, y su dirección de correo vale para ambos.
- **La rotación de la clave.** La nueva tiene que ser la actual de la instancia (`clave_instancia` de la configuración). Las anteriores que algún órgano no ha rotado van en `claves_anteriores`. Los recibos de cada órgano se firman con la clave vigente en su registro (`clave_vigente` en `GET /v1/organos/{organo}`); si la instancia no la tiene, un acto se rechaza con 409 sin escribirse ([despliegue](../despliegue.md)).
- **El cargo que da fe** (D51). La instancia comprueba el registro del órgano con el cargo vigente en él: el del último cambio de ese cargo o, sin ninguno, el de las reglas del primer asunto que cita el registro (`da_fe_vigente` en `GET /v1/organos/{organo}`). Si las reglas de la configuración dicen otro, avisa al arrancar y rechaza las aperturas con 409 hasta que quien tiene el cargo vigente registra el cambio, que tiene que ir al cargo de la configuración ([despliegue](../despliegue.md)).
- `GET /v1/organos/{organo}/registro` da la exportación del registro del órgano.
- **La página que firma** (D31) prepara el borrador, recoge la firma de cada miembro y abre los asuntos citando el registro, con la composición como censo. También prepara el alta y la baja de una passkey, el cambio de composición (también el del cargo que da fe, D51) y la rotación de la clave, que viajan como `{"acto", "firmas"}` de quien firma a quien firma después, en un enlace a la página con el paquete en el fragmento (D40), y los envía con todas las firmas. Quien entra en un cambio de composición lo firma sin entrar, con su passkey nueva, como el titular de un alta. `GET /v1/organos/{organo}` da el cargo que da fe (`da_fe_vigente`, el del registro del órgano; `reglas.credenciales.da_fe`, el de las reglas) y los que levantan y visan el acta (`reglas.acta`), para que la página enseñe a cada uno lo que le toca. Ver `interfaz/README.md`.

### Los contenidos

**La constitución** la firman todos los miembros sobre el mismo acto, así que el contenido lleva una lista de firmas:

```json
{
  "acto": {
    "formato": "votaciones/v1/acto", "organo": "junta_de_prueba", "asunto": null,
    "tipo": "constitucion", "fecha": "2026-03-01T09:00:00Z",
    "instancia": { "origen": "https://votaciones.example", "rp_id": "votaciones.example" },
    "composicion": [ { "miembro": "M1", "cargo": "presidencia", "voto": true, "credenciales": [ … ] }, … ],
    "clave_instancia": { "id": "<SHA-256 de la clave pública>", "alg": "ML-DSA-87", "clave_publica": "<base64url>" }
  },
  "firmas": [ { "miembro": "M1", "firma": { "metodo": "webauthn", … } }, … ]
}
```

- El acto no lleva `miembro`, ni `cabeza` ni `apertura`: es la primera entrada.
- `instancia` es el origen y el identificador WebAuthn con los que se comprueban las passkeys de la constitución, como los de la apertura en un asunto.
- `composicion` tiene la misma forma que el censo de un asunto.
- Cada firma es la de su miembro con una credencial suya de la composición, sobre la huella del acto.
- `clave_instancia` es la clave pública con la que la instancia firma los recibos (ver «Recibos»). Va en el acto, así que la firman todos los miembros. `clave_publica` es la clave codificada según FIPS 204 (2592 bytes en ML-DSA-87), e `id` es el SHA-256 de esos bytes, en hexadecimal. La clave vale desde la fecha de la constitución.

**El alta y la baja de una credencial** (D16, D37) son actos firmados de este registro, con `"asunto": null` y la `cabeza` que vio quien firma. Como en la constitución, el contenido lleva una lista de firmas:

```json
{
  "acto": {
    "formato": "votaciones/v1/acto", "organo": "junta_de_prueba", "asunto": null,
    "tipo": "alta_credencial", "cabeza": "<cabeza del registro del órgano>",
    "miembro": "M1", "credencial": { "metodo": "webauthn", "id": "…", "alg": "ES256", "clave_publica": "…" },
    "fecha": "2026-03-02T09:00:00Z"
  },
  "firmas": [ { "miembro": "M1", "firma": { … } }, { "miembro": "M2", "firma": { … } } ]
}
```

- `credencial` tiene la misma forma que en la composición. La baja (`baja_credencial`) lleva la credencial que se quita, tal como está, y `motivo`: `perdida`, `robo` o `sustitucion`. Es una lista cerrada: no admite texto libre.
- **El alta lleva dos firmas, en este orden:** la del miembro con la credencial nueva, y la de un miembro con el cargo de `credenciales.da_fe` con una credencial suya activa.
- **La baja lleva una firma:** la de un miembro con el cargo de `credenciales.da_fe`, o la del propio miembro con otra credencial suya activa. Nunca con la credencial que se quita.
- **Las credenciales activas** en una posición son las de la composición de la constitución con las altas y bajas aplicadas en orden: el alta añade la credencial al final de las del miembro y la baja la quita. Es un fallo dar de alta una credencial que ya está activa, dar de baja una que no lo está, o un miembro que no está en la composición, salvo la baja de quien ya se fue (abajo). **El estado del registro en una posición** es la composición con esas credenciales, y es lo que tiene que ser el censo de un asunto que la cita.
- **La baja de quien ya no está** (D75). Quien sale del órgano, o deja de estar invitado, sigue en los asuntos que ya estaban abiertos, con sus credenciales. Por eso se le puede dar de baja cualquiera de las que tenía activas al irse, en cualquier momento y con las mismas firmas: la de quien da fe, o la suya con otra de ellas. Se copia, como las demás, a los asuntos abiertos en los que está. No cambia el estado del registro: esa persona no está en él. Un alta suya es un fallo. Un verificador anterior a la D75 da un fallo con una baja así.
- **El cargo que da fe** sale de las reglas, la única fuente: al verificar un asunto, de las reglas fijadas en su apertura. Si cambia, el registro del órgano lo guarda con un cambio de composición (D51, abajo), y cada entrada se comprueba con el cargo de su posición. Sin reglas, el verificador comprueba las firmas y avisa de que no comprueba el cargo.

**Un miembro sin credencial** (D68) está en la composición con `"credenciales": []`, si las reglas del órgano admiten votos fuera de la plataforma:
- en la constitución no firma, y lo respaldan las firmas de todos los que tienen credencial. Tiene que haber al menos uno con el cargo que da fe;
- después entra con un cambio de composición cuyo `entra` no lleva `credencial`: lo firma solo quien da fe. Quien entra así no puede ser el único con el cargo que da fe;
- cuando tiene una, la da de alta como cualquiera, con sus dos firmas (D37), y desde entonces firma sus actos;
- quien se queda sin ninguna por una baja está en el mismo caso hasta que da de alta otra. Con unas reglas sin esta opción, todo sigue como ahora.

Lo comprueban los dos verificadores. La instancia lo admite en la constitución y en los cambios de composición, solo si las reglas del órgano llevan la opción, y rechaza además:
- un borrador de la constitución en el que nadie con credencial tiene el cargo que da fe, antes de pedir ninguna firma;
- un cambio de composición después del cual nadie con credencial tenga ese cargo, aunque lo tenga alguien que entró antes sin ella. El verificador no lo da por fallo. Sin esto, nadie podría dar fe de nada más en el órgano;
- la apertura por escrito de un asunto con alguno de estos miembros en su censo. El verificador lo dice cuando el asunto tiene algo más que su apertura.

**La copia en un asunto** (D25). Si hay asuntos abiertos, la capa añade a cada uno una entrada `credencial` con el acto, sus firmas y la posición del registro del órgano en la que está:

```json
{ "registro_organo": { "n": 3, "cabeza": "<hash de la cabecera n>" }, "acto": { … }, "firmas": [ … ] }
```

Sus `n` van después de la posición que cita la apertura, y crecen de una copia a la siguiente. Desde esa entrada, el asunto acepta la credencial nueva o deja de aceptar la que se quitó. Los miembros, su cargo y su voto no cambian. Si el cargo que da fe cambió en el registro del órgano después de la apertura (D51), quien da fe en la copia tiene en el censo otro cargo que el de las reglas del asunto: su firma se comprueba, y su cargo, con el registro del órgano (paso 9).

**Un cambio de composición** (D42) es un acto firmado de este registro, con `"asunto": null` y su `cabeza`. Lleva una lista de cambios que se aplican en orden:

```json
{
  "acto": {
    "formato": "votaciones/v1/acto", "organo": "junta_de_prueba", "asunto": null,
    "tipo": "composicion", "cabeza": "<cabeza del registro del órgano>",
    "cambios": [
      { "sale": "M2" },
      { "entra": "M5", "cargo": "secretaria", "voto": true, "credencial": { "metodo": "webauthn", … } },
      { "cambia": "M4", "cargo": "tesoreria", "voto": false }
    ],
    "fecha": "2026-03-03T09:00:00Z"
  },
  "firmas": [ { "miembro": "M5", "firma": { … } }, { "miembro": "M2", "firma": { … } } ]
}
```

- `entra` lleva el cargo, el voto y una sola credencial, con la forma de la composición. Las demás se añaden con altas. `sale` quita al miembro y sus credenciales. `cambia` lleva el cargo y el voto nuevos, y al menos uno cambia.
- **Las firmas, en este orden:** la de cada miembro que entra, con su credencial nueva, en el orden de los cambios; y al final la de un miembro que tiene el cargo de `credenciales.da_fe` en el estado anterior, con una credencial activa. Puede ser quien sale o cambia de cargo en ese acto: así entrega el puesto.
- **Es un fallo:** un miembro dos veces en el mismo acto, que entre un seudónimo que está o que estuvo, que salga o cambie quien no está, una credencial que ya está activa, y que después del cambio no quede nadie con el cargo que da fe. Una vacante se cubre con la salida y la entrada en el mismo acto.
- **El estado** en una posición es la composición con los cambios y las altas y bajas aplicados en orden. Los miembros que entran van al final.
- **El cambio del cargo que da fe** (D51) es otro elemento de `cambios`, como mucho uno por acto: `{ "da_fe": "presidencia", "antes": "secretaria" }`. No toca a ningún miembro. `antes` es el cargo que da fe en el estado anterior, y el nuevo es otro: firma al final, como en cualquier cambio, quien tiene el cargo de `antes`, y después del cambio tiene que quedar un miembro con el cargo nuevo. Vale desde su entrada. Va en el mismo acto que los cambios de cargo, para que una reforma pueda renombrar el cargo de quien da fe sin dejar el órgano sin él.
- **El cargo que da fe en cada posición** sale de esos cambios: al principio, el `antes` del primero, o el de las reglas si no hay ninguno. Las reglas que se dan al verificador son el **ancla**: dicen el cargo en la posición que cita la apertura del asunto, o en la última si se verifica el registro del órgano solo. Si en esa posición los cambios dan otro cargo, es un fallo.
- **Los asuntos abiertos siguen con su censo.** El cambio no se copia: vale desde la apertura siguiente, y quien sale sigue actuando en los asuntos que ya estaban abiertos. Solo se copian las altas y bajas de los miembros del censo de cada asunto. Si quien da fe en esa copia entró después de la apertura, no está en el censo del asunto, y su firma se comprueba con el registro del órgano.

**La rotación de la clave de la instancia** (D43) es otro acto de este registro. Lleva la clave nueva, con la forma de la constitución, y el motivo, `rotacion` o `compromiso`:

```json
{
  "acto": {
    "formato": "votaciones/v1/acto", "organo": "junta_de_prueba", "asunto": null,
    "tipo": "clave_instancia", "cabeza": "<cabeza del registro del órgano>",
    "clave_instancia": { "id": "<SHA-256 de la clave pública>", "alg": "ML-DSA-87", "clave_publica": "<base64url>" },
    "motivo": "rotacion", "fecha": "2026-03-03T10:00:00Z"
  },
  "firmas": [ { "miembro": "M5", "firma": { … } } ]
}
```

- La firma un miembro que tiene el cargo de `credenciales.da_fe`, con una credencial activa. Una clave que ya estuvo en el registro no puede volver.
- La clave nueva vale desde la fecha de la cabecera de su entrada, y la anterior hasta esa fecha. Es la misma fecha que llevan los recibos.
- La clave es de la instancia, pero cada órgano la autoriza en su registro. Hasta que lo hace, la instancia sigue firmando los recibos de ese órgano con la anterior.

**Los asuntos:**
- `asunto_abierto`: `{"asunto": "A-1", "numero": 1, "apertura": "<hash de la entrada de apertura>"}`. Los números van seguidos desde 1.
- `asunto_cerrado`: `{"asunto": "A-1", "cabeza": "<cabeza del último sello del asunto>"}`.

**La apertura de un asunto** cita la posición del registro del órgano con su número y su cabeza: `"registro_organo": {"n": 0, "cabeza": "<hash de la cabecera n>"}`.

**Los sellos** son uno por entrada, y su `fase` es el tipo de la entrada.

## Recibos

Cuando la capa acepta un acto firmado, devuelve un **recibo** firmado con la clave de la instancia (D17):

```json
{
  "formato": "votaciones/v1/recibo",
  "organo": "junta_de_prueba", "asunto": "A-1", "n": 5,
  "cabeza": "<cabeza del registro con la entrada del acto>",
  "huella_acto": "<huella del acto>",
  "fecha": "2026-03-05T11:00:01Z",
  "clave": "<identificador de la clave de la instancia>"
}
```

- La firma es ML-DSA-87 (FIPS 204) sobre `JCS(recibo)` (D21; D17 decía Ed25519), en la variante pura y con el contexto vacío. La clave pública está en el registro del órgano (`constitucion` o `clave_instancia`), y `clave` es su `id`. Vale el recibo cuya fecha cae en la vigencia de su clave (D43).
- `n` es el número de la entrada del acto, y `cabeza` es el hash de su cabecera.
- La API da el recibo en la respuesta del acto (`POST …/actos`), junto a la cabecera de su entrada: `{"cabecera": …, "recibo": …}`. Su `fecha` es la de esa entrada. La instancia firma con aleatoriedad (D32): dos recibos del mismo acto tienen firmas distintas, y valen los dos.
- El recibo firmado va así, con la firma en base64url:

  ```json
  { "recibo": { "formato": "votaciones/v1/recibo", … }, "firma": "<base64url>" }
  ```

  Quien verifica junta los recibos que tiene de un asunto en un fichero: `{"formato": "votaciones/v1/recibos", "organo": "…", "asunto": "…", "recibos": [ … ]}`.
- Quien firma el acto guarda el recibo fuera del servidor: la interfaz lo guarda en su navegador y lo ofrece para descargar.
- **Para qué sirve.** El servidor ya no puede negar que aceptó un acto, en qué entrada ni a qué hora:
  - si una oposición con recibo no está en el registro, el servidor la quitó;
  - dos recibos con el mismo `n` y cabezas distintas prueban que el servidor enseñó historias distintas.
- **Para qué no sirve.** La clave la guarda quien administra, así que puede firmar lo que quiera. El recibo no impide que mienta: hace que no pueda negar lo que firmó. Por eso la capa no firma sus propias entradas: añadiría poco.

## Exportación (R16)

La exportación de un asunto es un fichero JSON con:
- `formato`, `organo` y `asunto`;
- `reglas`: el nombre del fichero y el YAML entero que se aplicó;
- `entradas`: cada una con su cabecera, su contenido y su nonce, o `null` si se borraron;
- `sellos`.

El acta va aparte: es el documento que se guarda en el libro de actas (R13, R15). El libro de un órgano se exporta entero (D47) en JSON, con el formato `votaciones/v1/libro`: `organo` y `actas`, cada una con `asunto`, `titulo`, `tipo_de_asunto`, `fecha` (la del sello `acta_visada`), `sha256_acta`, `acta` (el texto), `entradas` (la entrada `acta` y sus firmas, como en la exportación) y `sellos` (el del cierre o del fin sin votación y el de `acta_visada`). También en una página HTML sin scripts ni conexiones.

El registro del órgano se exporta igual, con su formato `votaciones/v1/exportacion_organo`, sus entradas y sus sellos.

**El acta con el libro de actas** (D52). Quien tiene la exportación de un asunto borrado y el libro de su órgano coteja el acta igual que antes del borrado. El verificador toma del libro el acta del asunto y, antes del paso 1, comprueba:
- que cada entrada de la copia tiene la misma cabecera que la entrada de ese número en la exportación, y que su contenido y su nonce dan el compromiso de esa cabecera;
- que la copia trae la última entrada `acta` y todas las `firma_acta` que van después, hasta la que cubre el sello `acta_visada`;
- que el texto del acta tiene el SHA-256 de su entrada `acta` y, si se da el acta aparte, que es la misma.

Si cuadra, devuelve a la exportación el contenido borrado de esas entradas, y los pasos de siempre comprueban el acta y sus firmas, también su cargo (nivel 2) y sus recibos. Sin el acta aparte, el paso 7 usa el texto del libro. Cada fallo empieza por «libro de actas». No se comprueban el título, el tipo de asunto, la fecha ni los sellos de la copia: los sellos ya están en la exportación.

## Verificación (R14)

Quien tiene la exportación, y opcionalmente el acta, comprueba sin la plataforma.

**Nivel 1: integridad.** Solo necesita las herramientas del formato común.

1. Cada contenido coincide con su compromiso.
2. La cadena: números seguidos, cada `anterior` es el hash de la cabecera previa y la primera entrada es una apertura.
3. Las reglas de la exportación son las de la apertura (SHA-256) y validan contra el esquema de su versión (D9).
4. Cada acto firmado:
   - es del tipo de su entrada, de este asunto y apunta a esta apertura;
   - su `cabeza` es la de una entrada anterior de la cadena. La de un voto, también si es delegado, es, como pronto, la de la apertura de su ronda; la de una firma del acta, como pronto, la de la entrada `acta`; la de una asistencia, una retirada o una delegación, como pronto, la de su convocatoria; la de un acuse de lectura, como pronto, la de la versión que cita, que es una `version_propuesta` anterior (D59);
   - quien firma está en el censo, o es un votante invitado de la apertura y firma un acto de los que puede (D72), y su firma es válida con una credencial suya del censo o de un alta en una entrada `credencial` anterior, y no dada de baja en otra anterior (D25, D37);
   - cada entrada `credencial` copia un alta o una baja de este órgano, de una posición del registro del órgano posterior a la que cita la apertura y a la copia anterior, con sus firmas válidas con las credenciales activas del asunto y el cargo que da fe de las reglas de la apertura. Si quien da fe es del censo y tiene otro cargo, su firma vale, y su cargo se comprueba en el paso 9 con el original (D51): sin el registro del órgano, se avisa;
   - si el algoritmo de la firma está en cuestión, se avisa (D21).
5. Cada voto lo emite alguien con voto y es sobre el texto fijado en su ronda. Un `voto_delegado` cita una delegación anterior de quien dice y en quien firma (D71). Cada acuse de lectura es sobre el texto de la versión que cita (D59). Cada delegación la hace alguien con voto. La asistencia, la retirada y la delegación apuntan a una convocatoria del registro.
6. El recuento de cada cierre sale de los votos firmados de la ronda (uno de cada miembro, D67), sin votos de más ni de menos. Un voto delegado cuenta si vale su delegación y el titular no firmó el suyo (D71). Cuenta cada opción tal como se firmó: `bloqueo` va aparte y solo si hay alguno (D57). Si el asunto termina sin votación (D46), tiene un solo `fin_sin_votacion`, sin `apertura_votacion`, `voto` ni `cierre`, y su texto es el de la última `version_propuesta` anterior. Un asunto con acuses de lectura (`enterado`) no tiene `apertura_votacion`, `voto` ni `cierre`, y ningún acuse va después del fin sin votación (D59).
7. El acta tiene el SHA-256 de su entrada `acta`, su línea «Integridad» corresponde a un sello del registro y está firmada por quien levanta y quien visa. Si el contenido de la última entrada `acta` está borrado por su plazo de conservación (D19, D39), el acta no se puede cotejar: se avisa («el acta no se puede cotejar: el contenido de su entrada está borrado») y no se comprueba (#28). Con el libro de actas del órgano sí se coteja (D52, ver abajo).
8. Cada sello:
   - su cabeza es la de la entrada que dice;
   - `c` es el compromiso de esa cabeza con su nonce;
   - sus pruebas verifican `c`: `ots verify` contra Bitcoin y `openssl ts -verify` contra el certificado del prestador.

   El verificador en Rust hace la parte de OpenTimestamps que no necesita conexión (D29). Comprueba que la prueba sale de `c` y la recorre. Avisa de cada atestación pendiente y da el bloque y la raíz de Merkle de cada atestación de Bitcoin. La comparación de esa raíz con la cabecera del bloque se hace con `ots verify`. Lo prueba también una prueba real, con un `c` aleatorio enviado a los calendarios públicos el 07/12/2026 y confirmado en los bloques 979161 y 979162 (`crates/registro/tests/datos/`): la completó el servidor y la completó `ots upgrade`, y las raíces coinciden con las cabeceras. Las dos pruebas son distintas y valen las dos: el servidor guarda el camino de cada calendario que responde, y `ots upgrade` descarta el que llega a un bloque que la prueba ya tiene.

**Con el registro del órgano**, cuando se tiene su exportación. Antes de los pasos 9 a 11 se comprueba el propio registro del órgano, como un asunto:
- cada contenido coincide con su compromiso, y la cadena va seguida, con `"asunto": null`;
- la primera entrada es la `constitucion`, firmada una vez por cada miembro de su composición, y por nadie más;
- la constitución lleva una clave de la instancia ML-DSA-87 que se puede leer, y su `id` es el SHA-256 de la clave;
- cada alta y cada baja de credencial vale con las credenciales activas en su posición, y quien da fe tiene el cargo que da fe en esa posición (D37, D51);
- cada cambio de composición vale con el estado en su posición: sus cambios, la firma de quien entra y la de quien da fe, y que quede alguien con el cargo que da fe (D42). Si cambia el cargo que da fe, `antes` es el que da fe en esa posición, y queda alguien con el nuevo (D51);
- en la posición que cita la apertura, el cargo que da fe es el de las reglas del asunto (el ancla, D51);
- cada rotación de la clave de la instancia trae una clave ML-DSA-87 nueva que se puede leer y la firma de quien da fe (D43);
- cada acto `invitados` vale con el estado en su posición: sus cambios, la firma de cada invitado y la de quien da fe (D72);
- un tipo de entrada desconocido es un fallo;
- los `asunto_abierto` van numerados desde 1, sin huecos;
- cada sello corresponde a la cabeza de su entrada, como en el paso 8.

Los pasos:

9. La apertura cita una posición que existe en el registro del órgano, con su cabeza, y su censo es, en JCS, el estado del registro en esa posición. Cada entrada `credencial` copia el acto y las firmas que están en el registro del órgano, en la posición que dice (D25). Y no falta ninguna copia (D37): cada alta o baja de un miembro del censo o de un votante invitado del asunto, en el registro del órgano, posterior a la posición que cita la apertura y anterior al cierre del asunto en el registro del órgano, tiene su entrada `credencial` (D42). Si el registro del órgano no cierra el asunto, la que falta se avisa, porque la exportación del asunto puede ser anterior. Cada `firma_acta` que cita `registro_organo` (D50) cita una posición que existe, con su cabeza, que no es anterior a la que cita la apertura ni posterior al cierre del asunto en el registro del órgano, y en el estado de esa posición quien firma tiene el cargo de su papel. Sin unas reglas que se puedan leer, eso último se avisa.
10. El asunto está en el registro del órgano una sola vez, después de la posición que cita su apertura, y su entrada `asunto_abierto` lleva el hash de su apertura. Si el registro del órgano lo da por cerrado, la cabeza de `asunto_cerrado` es la del último sello de la exportación del asunto: si no lo es, la exportación no llega hasta el cierre.
11. Cada recibo que se aporte está firmado con una clave de la instancia válida en su fecha, y su `n`, su `cabeza` y su `huella_acto` coinciden con el registro. En este orden, y el primero que falla es el fallo del recibo:
    - es un recibo de este órgano y de este asunto;
    - su `clave` es una clave de la instancia en el registro del órgano, y su `fecha` cae en su vigencia: no es anterior a la clave ni posterior a su rotación (D43);
    - la firma vale;
    - el registro llega a la entrada `n`, y su cabeza es la del recibo. Si no, el servidor quitó la entrada o enseñó otra historia a quien firmó;
    - la huella del acto de esa entrada es `huella_acto`. Si su contenido está borrado (R17), se avisa y solo se comprueban `n` y `cabeza`.

Los dos verificadores hacen el registro del órgano entero: la constitución con su clave de la instancia, las altas y bajas de credenciales, los cambios de composición, la rotación de la clave y los asuntos, la entrada `credencial` y los pasos 9 a 11. Una entrada de un tipo desconocido es un fallo, no se ignora. Un recibo firmado con una clave que se rotó por `compromiso` se avisa aunque valga. En la copia de un asunto, si quien da fe no está en el censo (D42), su firma solo se comprueba con el registro del órgano: sin él, se avisa. Si está en el censo con otro cargo que el de las reglas del asunto (D51), su cargo solo se comprueba con el registro del órgano: sin él, también se avisa. Sin la exportación del registro del órgano, el verificador avisa de que no comprueba los pasos 9 y 10 y, si se le dan recibos, de que no los comprueba. Sin recibos no avisa: el paso 11 es para los que se aporten.

**Nivel 2: resultado y plazos.** Con el motor de reglas y el YAML de la apertura se recalcula cada cierre. Los datos son el censo de la apertura, las exclusiones de los actos `conflicto` firmados antes del cierre y el voto que vale de cada miembro (paso 6). En sesión, también quién asiste a la ronda y las delegaciones (ver «La sesión»).

12. El quórum (`base`, `asistentes`, `cumple`), la mayoría (`cumple`) y el `resultado` del cierre son los que dan las reglas.
13. Las reglas admiten la entrada: nadie vota estando excluido por un conflicto que le quita el voto, y no hay más rondas de las que permite la cadena de empate. En sesión, nadie vota sin asistir ni estar representado, y las delegaciones que se cuentan son las que permiten las reglas (D70).
14. La primera ronda es la 1, y cada ronda siguiente sigue a un cierre que dice `repetir`. Después del fin del procedimiento escrito, la primera ronda que se cierra es la siguiente a la última que se abrió por escrito, aunque esa no tenga cierre (D28). Un tipo de asunto que no se vota no abre ninguna votación, y uno que se vota no termina sin votación (D46).
15. Los plazos ([modelo de reglas](../modelo-de-reglas/README.md#plazos)):
    - por escrito, la deliberación y la votación mínimas, los votos dentro del plazo, las oposiciones en plazo y el efecto de la oposición: si llegan al mínimo, no hay votación con resultado y el procedimiento termina como dicen las reglas. Sin votación, el fin no llega antes de la deliberación mínima, las oposiciones valen hasta él, y con el mínimo de oposiciones no hay fin sin votación por escrito (D46);
    - en sesión, sin votación, el fin no llega antes de la hora de su convocatoria;
    - por escrito o en sesión, el tipo de asunto de un acuse de lectura lo pide (`acuse: true`), y ningún acuse es posterior al fin sin votación (D59);
    - en sesión, la forma, quien convoca, la antelación, la segunda convocatoria, y que nadie firma su asistencia ni se abre una votación antes de la hora convocada.

    Las fechas son las de las cabeceras. Las pone el servidor, y las acotan los sellos y los recibos ([modelo de amenazas](../modelo-de-amenazas.md), A13).
16. Quien firma el acta tiene el cargo que piden las reglas para su papel (R9): con `levanta`, el de `acta.levanta`; con `visa`, el de `acta.visa`. El cargo es el que tiene en el censo de la apertura, aunque haya salido del órgano después (D42), o, si la firma cita `registro_organo`, el que tiene en esa posición del registro del órgano, que comprueba el paso 9 (D50). Sin el registro del órgano, eso se avisa. Quien firma está siempre en el censo de la apertura: su firma se comprueba con sus credenciales en el asunto. Si las reglas no piden visto bueno, una firma con `visa` es un fallo.

**Con votos fuera de la plataforma** (D68), los pasos comprueban además lo que sigue. Lo hacen los dos verificadores, y el nivel 2, el de Rust:
- **4 y 5:** la forma del acto `registrado_en_sesion`, sus dos firmas, de dos miembros distintos que firmaron su asistencia, su `cabeza`, su lista y, con `voto`, que cada uno tiene voto y que el texto es el de la ronda;
- **6:** qué voto vale de cada miembro, con lo firmado por delante, y `registrados`. Cuántos votos son registrados se avisa, y es un aviso normal. Un voto registrado que contradice al firmado, o un conflicto registrado de quien firmó su voto, se avisa aparte y pide atención;
- **el registro del órgano:** la constitución no pide la firma de quien no tiene credencial, y un `entra` sin `credencial` lleva solo la de quien da fe. Los dos se avisan, con el número de miembros sin credencial. No son un fallo, porque el registro del órgano no lleva las reglas de cada momento;
- **9:** el censo tiene los mismos miembros sin credencial que el estado del registro del órgano, y si el acto cita `registro_organo`, los dos que firman tienen su cargo en esa posición;
- **12 y 13:** los presentes y las exclusiones salen de lo firmado y de lo registrado, en el orden de la cadena;
- **el nivel 2, además:** las reglas admiten los votos fuera de la plataforma y su medio, la forma convocada es `presencial` o `mixta`, y quienes firman tienen los cargos de `registra` y `confirma`. Con esas reglas, un asunto por escrito con un miembro sin credencial en su censo es un fallo.

**Con votantes invitados** (D72), lo que se comprueba de más está en [su sección](#votantes-invitados-d72): lo hacen los dos verificadores, y el nivel 2, el de Rust.

**Lo que la verificación no prueba** está en el [modelo de amenazas](../modelo-de-amenazas.md), con lo que lo mitiga. Lo principal: con una passkey, el navegador no enseña el acto que se firma, lo enseña la interfaz de la capa (A7); y lo que la capa no leyó de la deliberación no queda probado (H2).

## El ejemplo

Hay diecinueve exportaciones del asunto A-1, una por variante, cada una con su registro del órgano. En todas, M1 y M2 firman con passkey (ES256, salvo M2 en V8), M3 firma con certificado (RSA, salvo en V9; en CAdES-B en V10), y M2 levanta el acta y M1 la visa, salvo en V6. Todas usan las reglas de `junta-de-prueba-a.yaml`, salvo V11, V12 y V15 a V19.
- `ejemplos/v1-a1.json`, la variante V1: por escrito y sin oposición. Tiene 12 entradas y 4 sellos.
- `ejemplos/v2-a1.json`, la variante V2 (D23): M2 se opone, el procedimiento escrito termina y el asunto pasa a sesión. M1, que tiene el cargo que convoca, convoca una sesión telemática. Asisten M1 y M2, y M3 no: el quórum es de 2 de 3. Tiene 14 entradas y 5 sellos; el fin del procedimiento escrito también se sella.
- `ejemplos/v3-a1.json`, la variante V3 (D25, D37): por escrito, como V1, con altas y bajas de credenciales. Antes de abrir el asunto, M3 da de alta una passkey, con la firma de M2, que tiene el cargo que da fe (`secretaria`): el censo de la apertura ya la lleva, y M3 vota con ella. Con el asunto abierto, M1 da de alta una passkey nueva, con la firma de M2, y da de baja la suya, por `sustitucion`, firmando con la nueva. Las dos van copiadas al asunto en entradas `credencial`, y M1 vota y visa el acta con la nueva. Tiene 14 entradas y 4 sellos.
- `ejemplos/v4-a1.json`, la variante V4 (D42, D43): como V3, con cambios de composición y la rotación de la clave de la instancia. Antes de abrir el asunto, M3 deja la Tesorería y entra M4, con la firma de M4 y la de M2, que da fe: el censo de la apertura es M1, M2 y M4. Con el asunto abierto, M2 deja la Secretaría y entra M5, que firma al entrar, y M2 entrega el puesto con su firma. El cambio no se copia al asunto: M2 sigue en su censo, vota y levanta el acta. M1 sustituye su passkey con la firma de M5, que no está en el censo del asunto: sin el registro del órgano, la copia avisa de que la firma de M5 no se comprueba. Después, M5 firma la rotación de la clave de la instancia, y los recibos de después van con la clave nueva. Tiene 14 entradas y 4 sellos.
- `ejemplos/v5-a1.json`, la variante V5 (D46): un asunto de tipo `dar_cuenta`, que no se vota, por escrito y sin oposición. La capa lee dos versiones del texto y, en `deliberacion_hasta`, escribe el fin sin votación con la segunda y lo sella. El acta dice que se da cuenta, y en los puntos de la votación, que no aplican. Tiene 8 entradas y 3 sellos.
- `ejemplos/v6-a1.json`, la variante V6 (D50): como V1. Con la votación cerrada, M1 no puede dar el visto bueno: M2, que da fe, registra en el registro del órgano que M3 pasa a la Presidencia y M1 a la Tesorería. El cambio no se copia al asunto, y su censo sigue igual (D42). M3 visa el acta y cita la posición del registro del órgano de ese cambio. Tiene 12 entradas y 4 sellos.
- `ejemplos/v7-a1.json`, la variante V7 (D51): como V1. Con el asunto abierto, M2, de la Secretaría, que da fe, registra en un cambio de composición que el cargo que da fe pasa a la Presidencia, como tras una reforma de los estatutos. El cambio no se copia al asunto, cuyas reglas siguen diciendo la Secretaría. Después, M3 da de alta una passkey con la firma de M1, de la Presidencia: el alta se copia al asunto, y M3 vota con ella. Con el registro del órgano verifica sin avisos nuevos; sin él, la copia avisa de que el cargo de M1 no se comprueba. Tiene 13 entradas y 4 sellos.
- `ejemplos/v8-a1.json`, la variante V8 (D53): como V1, con la passkey de M2 en EdDSA (Ed25519) desde la constitución. M2 firma con ella la constitución, su voto y el acta, que levanta. El verificador avisa de sus firmas como de las ES256: las dos están en cuestión (D21). Tiene 12 entradas y 4 sellos.
- `ejemplos/v9-a1.json`, la variante V9 (D54): como V1, con M3 firmando con un certificado ECDSA P-384 desde la constitución. Lo emite la segunda AC de prueba, con una clave P-256. M3 firma con él la constitución y su voto, con SHA-384, y las firmas ECDSA son deterministas (RFC 6979) para que el ejemplo salga igual byte a byte. P-384 no está en cuestión: el verificador no avisa de M3. Tiene 12 entradas y 4 sellos.
- `ejemplos/v10-a1.json`, la variante V10 (D55): como V1, con M3 firmando en CAdES-B, con atributos firmados, la constitución y su voto. Usa su certificado RSA de siempre, y los atributos son `content-type`, `message-digest`, `signing-time` (la fecha del acto) y `signing-certificate-v2`. El CMS se arma en DER, y RSA PKCS#1 v1.5 es determinista: el ejemplo sale igual byte a byte. Tiene 12 entradas y 4 sellos.
- `ejemplos/v11-a1.json`, la variante V11 (D57): como V1, con unas reglas que admiten el voto de bloqueo y lo cuentan como en contra. El script las saca de `junta-de-prueba-a.yaml`, con `bloqueo` en `voto.opciones` y `bloqueo_cuenta_como: en_contra`, y la apertura las cita como `junta-de-prueba-a-con-bloqueo.yaml`. M1 vota a favor, M2 bloquea y M3 vota en contra. El recuento del cierre lleva el bloqueo aparte (`"bloqueo": 1`), y el nivel 2 lo cuenta como en contra: la propuesta se rechaza (contado como abstención, habría empate). Tiene 12 entradas y 4 sellos.
- `ejemplos/v12-a1.json`, la variante V12 (D59): como V5, con unas reglas que piden el acuse de lectura. El script las saca de `junta-de-prueba-a.yaml`, con `acuse: true` en `dar_cuenta`, y la apertura las cita como `junta-de-prueba-a-con-acuse.yaml`. M1 firma el acuse de la versión v1 y, cuando llega la v2, el de la v2; M3 firma el de la v2, y M2 ninguno. El fin llega igual, en `deliberacion_hasta`, y el acta dice que M1 y M3 firmaron el acuse de la v2 y M2 no. Tiene 11 entradas y 3 sellos.
- `ejemplos/v13-a1.json`, la variante V13 (D67): como V1, con un segundo voto de M2, en contra, después de los tres votos. Las reglas no permiten cambiar el voto: vale el primero, a favor, y el acuerdo se adopta (con el segundo, se rechazaría). El cierre cita los cuatro votos, y el verificador avisa del repetido. Tiene 13 entradas y 4 sellos.
- `ejemplos/v14-a1.json`, la variante V14 (D69): como V1, y M3, que votó en contra, declara un conflicto de intereses con la votación abierta. Las reglas lo excluyen de la votación: su voto no cuenta, y sale también de la base del quórum. El cierre cita los tres votos y cuenta dos, el acuerdo se adopta por 2 a 0, y el verificador avisa del voto que no cuenta. Tiene 13 entradas y 4 sellos.
- `ejemplos/v15-a1.json`, la variante V15 (D68): un órgano con miembros sin credencial y una sesión presencial. El script saca las reglas de `junta-de-prueba-a.yaml`, con el cargo `vocalia`, las sesiones presencial y mixta y `voto.fuera_de_la_plataforma`, y la apertura las cita como `junta-de-prueba-a-con-votos-fuera.yaml`. M4 está en la constitución sin credencial y no la firma. Después entra M5, también sin credencial, con la firma de M2, que da fe. Con el asunto abierto, M4 da de alta su primera passkey, que se copia al asunto, y con ella firma su asistencia y su voto. M5 no asiste, y cuenta en la base: el quórum es de 4 de 5. Nadie registra nada por otros. Tiene 17 entradas y 4 sellos.
- `ejemplos/v16-a1.json`, la variante V16 (D68): una sesión presencial con votos en papel, con las reglas de V15. M4 no tiene credencial, y M3 no trae la suya. M1 y M2 firman su asistencia. M2, de la Secretaría, registra la asistencia y el voto de M3 y M4, y M1, de la Presidencia, los confirma. El voto de M3 está mal anotado, a favor: antes del cierre, M3 firma el suyo, en contra, y vale el que firma. El cierre cita los cuatro actos con votos, cuenta 3 a favor y 1 en contra y lleva `"registrados": 1`, el de M4. El verificador avisa del voto registrado que cuenta y, aparte, del que contradice al firmado. Tiene 15 entradas y 4 sellos.
- `ejemplos/v17-a1.json`, la variante V17 (D71): una sesión telemática en la que M1 vota en nombre de M3. El script saca las reglas de `junta-de-prueba-a.yaml`, con la delegación permitida y una por persona como máximo, y la apertura las cita como `junta-de-prueba-a-con-delegacion.yaml`. M3 no asiste, y antes de la sesión firma su delegación en M1. M1 vota a favor y M2 en contra. M1 firma además el voto de M3, a favor, que decide: sin él habría empate. El quórum es de 3 de 3. Tiene 14 entradas y 4 sellos.
- `ejemplos/v18-a1.json`, la variante V18 (D72): una sesión telemática con un votante invitado, I1, que no es miembro del órgano. Usa las reglas de [`junta-de-prueba-con-invitados.yaml`](../modelo-de-reglas/ejemplos/junta-de-prueba-con-invitados.yaml) tal como están. Antes de abrir el asunto, M2, de la Secretaría, da fe de las credenciales de I1 y de I2. M1, de la Presidencia, lo abre solo con I1. Con el asunto abierto, I1 sustituye su passkey, y el alta y la baja van copiadas al asunto; se retira también la invitación de I2, que no se copia. M3 no asiste. M1 vota a favor y M2 en contra, y el voto de I1, a favor, decide: sin él habría empate. El quórum es de 3 de 4. El verificador avisa de que hay un votante invitado. Tiene 16 entradas y 4 sellos.
- `ejemplos/v19-a1.json`, la variante V19 (D75): como V18, pero con el asunto abierto se retira la invitación de I1 y M3 sale del órgano. Antes, cada uno había dado de alta otra passkey. Después se da de baja una de cada uno: la primera de I1, por robo, firmada por I1 con la otra; y la nueva de M3, perdida, firmada por M2, que da fe. Las dos altas y las dos bajas van copiadas al asunto. I1 asiste y vota con la passkey que le queda. Tiene 18 entradas y 4 sellos.
- `ejemplos/v1-organo.json` a `ejemplos/v19-organo.json`, el registro del órgano de cada variante: la constitución el día antes, firmada por los tres y con la clave de la instancia, y el asunto A-1 abierto después de su apertura y cerrado después de su último sello. En V1 y V2 tiene 3 entradas y 3 sellos. En V3 tiene además las dos altas y la baja: 6 entradas y 6 sellos. En V4, los dos cambios de composición, el alta, la baja y la rotación de la clave: 8 entradas y 8 sellos. En V5, como en V1. En V6, además el cambio de composición: 4 entradas y 4 sellos. En V7, el cambio del cargo que da fe y el alta: 5 entradas y 5 sellos. En V8 a V14, como en V1. En V15, la entrada de M5 y el alta de M4: 5 entradas y 5 sellos, y la constitución no lleva la firma de M4. En V16, como en V1, también sin la firma de M4. En V17, como en V1. En V18, los dos actos `invitados`, el alta y la baja: 7 entradas y 7 sellos. En V19, los tres actos `invitados`, el cambio de composición, dos altas y dos bajas: 11 entradas y 11 sellos. Cada variante tiene el suyo porque todas son el mismo asunto A-1 con aperturas distintas.
- `ejemplos/v1-a1-borrado.json`, V1 después de borrar lo vencido (D39): todo el contenido menos el de la apertura. Las cabeceras y los sellos se quedan. Y `ejemplos/v1-libro.json`, el libro de actas del órgano con el acta de A-1, como lo da la instancia (D47). Con el libro, el acta se coteja sin avisar (D52).
- `ejemplos/v1-a1-recibos.json` a `ejemplos/v19-a1-recibos.json`, los recibos ML-DSA-87 de cada variante: uno por cada acto firmado del asunto (6 en V1, 9 en V2, 6 en V3, 6 en V4, 3 en V5, 6 en V6, 6 en V7, 6 en V8, 6 en V9, 6 en V10, 6 en V11, 6 en V12, 7 en V13, 7 en V14, 12 en V15, 11 en V16, 10 en V17, 10 en V18 y 10 en V19), con la fecha de su entrada más un segundo. En V4, el de la apertura va con la clave de la constitución, y los demás, con la de la rotación. Las entradas `credencial` las escribe la capa y no tienen recibo. Van juntos en un fichero; en uso real, cada miembro guarda los suyos.

```bash
pip install cryptography==50.0.2 dilithium-py==1.5.1   # y el programa openssl
python3 docs/registro/ejemplos/registro_ejemplo.py comprobar   # verificador de nivel 1, de los diecinueve ejemplos con su registro del órgano y sus recibos, V1 con el acta borrada (avisa, #28), V1 borrada con el libro de actas (coteja, D52), una passkey EdDSA de orden pequeño (D53) y un certificado P-521 (D54)
python3 docs/registro/ejemplos/registro_ejemplo.py manipular   # 180 manipulaciones; todas se detectan
python3 docs/registro/ejemplos/registro_ejemplo.py generar     # los regenera, igual byte a byte
```

`comprobar` solo necesita `cryptography`, que verifica las firmas ML-DSA-87. `generar` y `manipular` firman los recibos con `dilithium-py`, de forma determinista (D32), y comprueban que `cryptography` saca la misma clave de la semilla y verifica cada firma.

`manipular --salida ejemplos/manipulaciones` escribe cada manipulación como vector de test, con un `indice.json` que dice de qué exportación sale, con qué acta, con qué registro del órgano, con qué recibos y con qué libro de actas va, y cuál es el primer fallo que se espera. Cuatro casos son del registro del órgano y van con el suyo, en el mismo directorio:
- un asunto oculto: quien administra lo quita del registro del órgano y rehace la cadena y los sellos;
- un censo con una passkey de M2 que el registro del órgano no tiene;
- una apertura que cita una cabeza que no es la de su posición del registro del órgano;
- una constitución a la que le falta la firma de M3.

Dos casos son de los recibos y van con su registro del órgano y sus recibos:
- un recibo de otra historia: el servidor da a M3 un recibo de su voto, bien firmado, con una cabeza que no es la del registro que exporta;
- un recibo alterado: M2 cambia el número de entrada del recibo de su oposición para acusar al servidor, y la firma deja de valer.

Cuatro casos salen de V3, las altas y bajas de credenciales (D37):
- una credencial colada sin alta: el servidor quita del registro del órgano el alta y la baja de M1 para que nadie las vea, y rehace su cadena y sus sellos. El asunto tiene una passkey de M1 que el registro del órgano no da de alta (paso 9);
- un voto con una credencial dada de baja: el servidor acepta un voto de M1 firmado con la passkey que M1 ya dio de baja (paso 4);
- un alta sin quien da fe: la firma M3, que no tiene el cargo de `credenciales.da_fe`. Lo detecta el registro del órgano; en la copia del asunto, M3 está en el censo con otro cargo, y sin el registro del órgano solo se avisaría (D51);
- una baja ocultada al asunto: el servidor guarda la baja en el registro del órgano pero no la copia al asunto, y la passkey dada de baja sigue votando en él (paso 9). Va con el registro del órgano, que cierra el asunto: sin el cierre, sería un aviso.

Cinco casos salen de V4, los cambios de composición y la rotación de la clave (D42, D43). Van con su registro del órgano:
- una composición sin quien da fe: la entrada de M4 la firma M1, que no tiene el cargo de `credenciales.da_fe`;
- un miembro que entra sin firmar: solo firma quien da fe, y falta la firma de M4 con su passkey;
- un órgano sin quien da fe: M2 deja la Secretaría y nadie entra a cubrirla;
- un recibo con la clave rotada: quien tiene la clave anterior firma con ella un recibo del voto de M4, posterior a la rotación (paso 11). Va también con los recibos;
- una rotación sin quien da fe: la firma M1.

Cuatro casos son de un asunto que no se vota (D46):
- una votación colada: quien administra añade una apertura de votación después del fin sin votación de V5;
- el texto de otra versión: el fin sin votación fija la primera versión, y no la última;
- una votación en un asunto que no se vota: V1 abierto como `dar_cuenta`, con su votación, su cierre y su acta. La integridad está bien, y lo detectan las reglas (nivel 2);
- un fin antes de tiempo: V5 termina antes de la deliberación mínima de las reglas (nivel 2).

Un caso es de quien firma el acta (R9): M3, de la Tesorería, levanta el acta de V1 (nivel 2).

Tres casos salen de V6, quien sustituye a un cargo en el acta (D50). Van con su registro del órgano (paso 9):
- M3 visa citando la posición de antes del cambio, en la que todavía no tiene la Presidencia;
- M3 visa citando la posición del cambio con la cabeza de otra entrada;
- M3 visa citando una posición que no está en el registro del órgano.

Cinco casos salen de V7, el cambio del cargo que da fe (D51). Van con su registro del órgano:
- el cambio lo firma M1, de la Presidencia, y no la Secretaría, que es la que da fe;
- el cambio dice que antes daba fe la Tesorería, y lo firma M2, de la Secretaría;
- después del cambio, el alta de M3 la firma M2, de la Secretaría, que ya no da fe;
- el cargo que da fe pasa a uno que no tiene nadie;
- el cambio va antes de la apertura, y las reglas del asunto siguen diciendo la Secretaría: no cuadran con el registro del órgano en la posición que cita (el ancla).

Cinco casos son del libro de actas (D52). Salen de V1 con el contenido borrado, van con una copia del libro manipulada y sin el acta aparte:
- el texto del acta tiene una línea cambiada;
- otra acta, con su entrada rehecha y su compromiso también, como haría quien administra: la cabecera ya no es la del asunto;
- una firma del acta dice otro papel, sin rehacer su compromiso;
- falta una firma del acta;
- el acta es de otro asunto.

Tres casos salen de V8, la passkey EdDSA (D53). En los tres, quien administra cambia la firma Ed25519 del voto de M2 y rehace la cadena:
- un byte de la firma cambiado;
- el voto firmado con otra clave Ed25519, que no es la del censo;
- la misma firma con S + L: otra codificación de la misma firma (maleable), que RFC 8032 obliga a rechazar.

Tres casos salen de V9, el certificado ECDSA P-384 (D54). En los tres, quien administra cambia la firma CMS del voto de M3 y rehace la cadena:
- un byte de la firma ECDSA cambiado;
- el voto firmado con otra clave P-384, que no es la del certificado;
- la firma dice que su resumen es SHA-1.

Cuatro casos salen de V10, la firma CAdES-B (D55):
- quien administra cambia el voto de M3, deja la firma de antes y rehace la cadena: el `message-digest` ya no es el resumen del acto;
- M3 firma con un `signing-certificate-v2` de otro certificado;
- M3 firma con un `content-type` que no es `id-data`;
- M3 firma con `signing-certificate`, el de SHA-1, en lugar de `signing-certificate-v2`.

Tres casos son del voto de bloqueo (D57). En los dos primeros, quien administra cambia el recuento del cierre y rehace la cadena, y el asunto se corta en el cierre:
- el cierre de V11 suma el bloqueo a los votos en contra, sin llevarlo aparte;
- el cierre de V1 lleva un `bloqueo` con 0 votos;
- M3 vota bloqueo en V1, cuyas reglas no lo tienen, con un recuento que cuadra con los votos firmados (nivel 2).

Cinco casos salen de V12, el acuse de lectura (D59):
- con el asunto terminado sin votación, quien administra añade después del fin una copia del acuse de M3, con su firma, y rehace la cadena;
- M1 firma el acuse de la versión v1 con el SHA-256 del texto de la v2;
- M3 firma el acuse de la versión v2 con la cabeza que había antes de esa versión;
- con el asunto en curso, quien administra abre una votación en un asunto que ya tiene acuses;
- los acuses de V12 en un asunto cuyas reglas no piden el acuse (nivel 2).

Dos casos son del voto repetido (D67):
- el cierre de V13 cuenta el segundo voto de M2, que las reglas no permiten, en lugar del primero;
- con unas reglas que permiten cambiar el voto, M2 lo cambia, y el cierre cita sus dos votos al revés y cuenta el primero.

Dos casos son del conflicto declarado después de votar (D69):
- el cierre de V14 cuenta el voto de M3, que las reglas excluyen;
- con unas reglas en las que un conflicto no excluye de la votación, el cierre deja sin contar el voto de M3.

Cinco casos son de los miembros sin credencial (D68). Los cuatro primeros van con su registro del órgano:
- M2, que tiene el cargo que da fe, está en la constitución de V1 sin credencial: nadie que la firme puede dar fe;
- M4 firma la constitución de V15 con una passkey que la composición no lleva;
- M5 entra en V15 sin dar su credencial, y el cambio lleva una firma suya;
- M2 deja la Secretaría en V15, y quien entra a cubrirla no tiene credencial;
- un asunto por escrito con M4, sin credencial, en su censo, y unas reglas que admiten votos fuera de la plataforma (nivel 2).

Treinta y seis casos son de lo registrado en la sesión (D68). Todos salen de V16, menos el `registrados` con 0, que sale de V1:
- **las firmas:** solo registra M2 y nadie confirma; M2 registra y confirma; confirma M3, que no firmó su asistencia; confirma M1, que firmó su retirada; confirma M5, que no está en el censo; M1 confirma con una passkey que dio de baja; y el voto de M4 cambia después de las firmas;
- **la lista:** está vacía; un voto de quien no está en el censo; dos votos de M4; el voto de M1, que confirma; y un voto de quien no tiene voto;
- **el acto:** es de otro tipo; es de otro asunto; apunta a otra apertura; lleva una cabeza que no es de este registro; registra una oposición, que no se puede; registra una asistencia con la cabeza de antes de la convocatoria; los votos con el SHA-256 de otro texto; con la cabeza de antes de abrir la votación; con una convocatoria que no existe; con la convocatoria de otra sesión; y sin el medio;
- **el cierre:** cuenta el voto registrado de M3 y no el que firmó; deja fuera los votos registrados; no lleva `registrados`; y lleva `registrados` con 0;
- **el conflicto de intereses:** registran uno de M3, que firmó su voto, y el cierre deja de contarlo; M3 lo firma después de que registren su voto, y el cierre lo cuenta; y registran uno de M4, y el cierre cuenta su voto registrado;
- **el cargo en el registro del órgano** (paso 9): M3 pasa a la Presidencia y confirma, y el acto cita la posición de antes del cambio. Va con su registro del órgano;
- **las reglas** (nivel 2): no admiten los votos fuera de la plataforma; no admiten la mano alzada; la sesión es telemática; confirma M3, que no tiene el cargo; y registran la retirada de M3, que firma después su voto, y el cierre no lo cuenta entre los asistentes.

Dieciséis casos son del voto en nombre de quien delega (D71), y salen de V17:
- **la delegación que cita:** no existe; es en M1 y vota M2; y es de M3 y vota en nombre de M2;
- **el acto:** con el SHA-256 de otro texto, y con la cabeza de antes de abrir la votación;
- **el cierre deja fuera** el voto delegado;
- **el cierre cuenta un voto que no vale:** M3 firmó después el suyo; M1 declaró un conflicto; M3 asistió; M1 se retiró antes de abrirse la votación; la sesión se volvió a convocar después de la delegación; la delegación llegó con la votación abierta; M1 recibió más del máximo; es el segundo de M1 por M3; las reglas no admiten delegar; y es el que registraron otros, con uno firmado por M1.

Cuarenta y siete casos son de los votantes invitados (D72), y salen de V18:
- **el acto `invitados`:** no lo firma el invitado, o firma otra persona en su lugar; firma con otra credencial; da fe quien no tiene el cargo, o el propio invitado; no lleva cambios, o lleva uno que no se conoce; la credencial no se puede leer; es de otro órgano; su cabeza no es de este registro; da un cargo al invitado; nombra dos veces a la misma persona; invita a un miembro; invita otra vez a quien ya se le retiró la invitación; usa la credencial de un miembro; retira a quien no está; y la retirada lleva algo más;
- **el resto del registro del órgano:** I2 entra como miembro con el seudónimo de su invitación; un cambio de composición da de baja a I2; I1 da fe de un alta de M3, y de una suya; y se da de alta la credencial de M1 como de I1;
- **la apertura:** la lista va vacía; da un cargo a I1; lleva a I1 sin credencial, dos veces o con la credencial de M2; y lleva a M3, que es miembro;
- **los actos del asunto:** I1 convoca, y delega; M3 delega en I1; registran la asistencia de I1; vota I2, que no está en el asunto; I1 firma con la credencial que dio de baja; y quien abrió da fe de otra credencial de I1 (D74);
- **el paso 9:** I1 no está todavía en la posición que cita la apertura; está con otra credencial; abre quien dio fe de su invitación, o de un alta suya; y falta la copia de un alta de I1. Van con su registro del órgano, como los del acto;
- **el cierre:** cuenta el voto de I1, que declaró un conflicto;
- **las reglas** (nivel 2): no admiten invitados; no los admiten en ese tipo de asunto; admiten uno y hay dos; abre quien no tiene el cargo; el cierre cuenta entre los asistentes a I1, que se retiró; y los tres miembros declaran un conflicto y el acuerdo se adopta con el voto de I1 (D73).

Ocho casos son de la baja de quien ya no está (D75), y salen de V19, todos con su registro del órgano:
- **la baja:** es de una credencial que no tenía; es la segunda de la misma; la firma quien no da fe, o el propio I1 con la que se quita, o M3, que también salió; y es de alguien que no estuvo nunca;
- **un alta** de M3, que ya salió;
- **el paso 9:** falta la copia de la baja de M3.

Los demás van sin registro del órgano. Cada vector dice también su nivel:
- **nivel 1**: lo detecta la integridad. El script y el verificador en Rust dan el mismo primer fallo;
- **nivel 2**: la integridad está bien y lo detecta el motor de reglas, por el resultado o por los plazos. Por ejemplo, un quórum que cuenta a quien no firmó su asistencia, o una votación abierta pese a la oposición. El script, que solo hace el nivel 1, comprueba que pasan la integridad, y el primer fallo lo da el verificador en Rust. `generar` escribe también `confianza-de-prueba.json`, las dos AC inventadas que hacen de lista de confianza. Quien verifica la da desde fuera, nunca la toma de la exportación. El CI hace todo eso en cada cambio y comprueba que los ficheros son los que genera el script (workflow `registro`).

**El verificador en Rust** (D20), en `crates/`, es la segunda implementación, independiente del script. Pasa los mismos ejemplos y detecta las mismas manipulaciones, con el mismo primer fallo (workflow `nucleo`):

```bash
cargo run -p votaciones-verificador -- docs/registro/ejemplos/v1-a1.json \
  --acta docs/registro/ejemplos/v1-a1-acta.txt --confianza docs/registro/ejemplos/confianza-de-prueba.json \
  --organo docs/registro/ejemplos/v1-organo.json --recibos docs/registro/ejemplos/v1-a1-recibos.json
```

Con `--libro` y el libro de actas del órgano, coteja el acta de un asunto borrado (D52): `docs/registro/ejemplos/v1-a1-borrado.json --libro docs/registro/ejemplos/v1-libro.json`.

Además de lo que hace el script, valida las reglas de la apertura contra el esquema y con la comprobación semántica del motor de reglas (paso 3), y avisa de las firmas con un algoritmo en cuestión (D21). También hace el nivel 2 (pasos 12 a 16), después del nivel 1, para que el primer fallo de cada manipulación sea el mismo en las dos implementaciones.

**El mismo verificador en WebAssembly** (`crates/wasm`), para el navegador: una página de verificación sin conexión y la interfaz (A7). Exporta dos funciones:
- `verificar(exportacion, acta?, confianza?, organo?, recibos?, libro?)`, que da el mismo informe que el programa. La página de verificación sin conexión los pide todos; la página que firma verifica cada acto con el registro del órgano y su recibo;
- `huellaActo(acto)`, que da la huella del acto en hexadecimal y como `challenge` de WebAuthn. La interfaz la calcula y la enseña antes de pedir la firma a la passkey.

```bash
cargo install --locked wasm-bindgen-cli@0.2.130   # la versión de wasm-bindgen en Cargo.toml
crates/wasm/construir.sh                          # target/wasm/web: el .wasm, su pegamento JS, los tipos y el SHA-256
node --test crates/wasm/tests/node.mjs
```

La prueba de Node carga el mismo pegamento que el navegador (`wasm-bindgen --target web`). Comprueba tres cosas:
- los diecinueve ejemplos, sin y con su registro del órgano y sus recibos, V1 borrada con el libro de actas y las 180 manipulaciones dan el mismo informe, línea a línea, que el programa nativo;
- la huella de cada acto firmado con passkey es el `challenge` que escribió el script de Python;
- una entrada que no vale da un error de JavaScript, no un pánico.

La aleatoriedad que piden las dependencias del esquema la da `crypto.getRandomValues`. El `.wasm` no lleva las rutas de la máquina que lo construye, y `construir.sh` escribe su SHA-256.

**La página de verificación sin conexión** ([`interfaz/`](../../interfaz/README.md), D30) lleva este mismo `.wasm` dentro de un solo fichero HTML, que no se puede conectar a nada. Su SHA-256 y el del `.wasm` están en `interfaz/SHA256SUMS`. `interfaz/construir.sh --comprobar` reconstruye y compara: lo hacen el hook `pre-push` y el CI, en dos entornos x86_64 distintos. El hash publicado es el de una construcción en `x86_64-unknown-linux-gnu`: cargo mete el host de rustc en el hash de metadatos de los crates, y en otro host sale otro `.wasm`.

**Qué tiene de ejemplo:**
- Las claves, el certificado, la AC y los nonces salen de una semilla publicada en el script, para que se pueda reproducir. **No son secretos**, y en producción todo eso es aleatorio.
- Los sellos no tienen prueba: el ejemplo no envía nada a servicios públicos. El verificador lo avisa.
- La firma con certificado es CMS sin atributos firmados en V1 a V9 y en V11, y CAdES-B en V10. Las firmas son deterministas (RSA PKCS#1 v1.5 y ECDSA con RFC 6979), y `signing-time` es la fecha del acto, para que sea reproducible. Las dos AC de prueba hacen de lista de confianza.
- Las aserciones WebAuthn están construidas por el script, no por un navegador. Siguen el formato de la especificación.
- El registro del órgano tiene la constitución, con la clave de la instancia, las altas y bajas de credenciales de V3, V4 y V7, los cambios de composición y la rotación de la clave de V4, el cambio del cargo que da fe de V7, y el asunto. No tiene una rotación por `compromiso`: su aviso lo prueba un test del verificador en Rust.
- El script no tiene un lector de YAML. El cargo que da fe lo saca de las reglas con una expresión que solo entiende la forma `da_fe: { cargo: … }`; el verificador en Rust las lee con el motor de reglas.
- La clave de la instancia sale de una semilla publicada, y los recibos se firman sin aleatoriedad (rnd = 0 en FIPS 204) para que salgan igual byte a byte. En producción, la instancia firma con aleatoriedad (D32).
- Ninguno de los ejemplos usa la retirada, que está en las manipulaciones y en los tests del verificador. La delegación solo está en V17: la Junta del escenario no la admite.
- El script no valida el YAML contra el esquema (paso 3); el verificador en Rust sí. Que quien levanta y quien visa el acta tengan el cargo que piden las reglas (R9) es del nivel 2, así que solo lo comprueba el verificador en Rust; el cargo de una firma que cita el registro del órgano (D50) es del paso 9, y lo comprueban los dos. Para él, el script saca los cargos del acta de las reglas con otra expresión, que solo entiende `levanta: { cargo: … }` y `visa: { cargo: … }`. El script no lee las pruebas de sello (paso 8); el verificador en Rust las comprueba sin conexión, sin la cabecera del bloque. El script no tiene nivel 2; para él están los casos de [`casos/resultado.json`](../modelo-de-reglas/casos/resultado.json) y [`casos/plazos.json`](../modelo-de-reglas/casos/plazos.json).

Son los **vectores de test** de cualquier implementación: tiene que verificar los diecinueve ejemplos y detectar las mismas manipulaciones.

## Lo que queda del stack (#6)

Hecho: el lenguaje (D20), los algoritmos (D21), el motor de reglas que carga y valida la configuración, calcula el resultado (D22) y comprueba los plazos, la sesión en el registro (D23), el verificador de niveles 1 y 2 en Rust, y el verificador y la huella del acto en WebAssembly. Queda:
- el servidor (D24): el adaptador de deliberación, los avisos y la autenticación. Empezado en `crates/servidor`:
  - el almacenamiento con SQLite y con PostgreSQL, que carga los ejemplos V1 y V2 y los exporta iguales, y borra un contenido sin romper la cadena;
  - la configuración de la instancia, con los plazos de conservación (D19) y los algoritmos que acepta (D21);
  - la API (D26): recibe un acto firmado, lo comprueba con el verificador antes de guardarlo, devuelve su recibo firmado con la clave de la instancia (D17) y sirve la exportación. Los actos firmados de los ejemplos V1 y V2 entran todos por ella;
  - la capa (D27): por escrito, abre la votación, la cierra con el resultado del motor, escribe el acta y sella cada fase según el calendario, y cada entrada pasa antes por el verificador. La versión de la propuesta llega por una ruta local. Un asunto de prueba con passkeys recorre todo el procedimiento escrito en los tests, y su exportación y su acta pasan el verificador;
  - el sellado (D29): con `sellado: opentimestamps`, una tarea fuera del cerrojo de escritura envía `c` a los calendarios, guarda la prueba pendiente y pregunta por su confirmación. Cada prueba pasa por el verificador antes de guardarse. Los tests usan un calendario falso y no salen a la red. Una prueba real, confirmada en Bitcoin, está entre los vectores del paso 8;
  - la sesión (D23, D28): el fin del procedimiento escrito por oposición, y la votación en sesión que abre y cierra quien preside;
  - una instancia local con el reloj real (`crates/servidor/tests/instancia_local.rs`): el programa `votaciones-servidor`, con reglas de plazos de un minuto, lleva un asunto por escrito de principio a fin por HTTP sin que nadie mueva el reloj, y su exportación pasa `votaciones-verificar`. El CI la ejecuta;
- lo que pide el [modelo de amenazas](../modelo-de-amenazas.md), §5: una interfaz que se pueda verificar y los avisos. La credencial nueva en un asunto ya abierto está decidida (D25), y se implementa con el registro del órgano; dónde se guardan los nonces y la clave, también (D24);
- del registro del órgano, nada de #26: los cambios de composición (D42) y la rotación de la clave de la instancia (D43) están en el ejemplo, los dos verificadores, el servidor (D44) y la página que firma. La constitución con la clave de la instancia, las altas y bajas de credenciales con su entrada `credencial` (D25, D37), los asuntos, los recibos ML-DSA-87 y los pasos 9 a 11 ya están. El servidor escribe las altas y bajas y las copia a cada asunto abierto (D38). El servidor lleva el registro del órgano (D33) y firma los recibos con `aws-lc-rs` (D32); la página que firma constituye el órgano, abre desde su registro y guarda los recibos, y la de verificación los comprueba;
- en el verificador:
  - ML-DSA en las passkeys, cuando los autenticadores lo ofrezcan (D32). EdDSA ya está (D53), los certificados ECDSA con P-256 y P-384 también (D54), y la firma CAdES-B, con atributos firmados (D55);
- en el WebAssembly:
  - comprobar que la construcción es reproducible, para que cualquiera compare el hash del `.wasm` que sirve la instancia (A7);
  - reducir su tamaño: hoy son 4 MB, 1,2 MB comprimido.

## Lo que el diseño deja fuera a propósito

- **El voto secreto verificable** (ver arriba).
- **Un recuento sin nombres y una delegación en papel** (D68).
- **La firma del acta en PDF** (PAdES) para presentarla ante una administración. Lo que se presenta fuera se firma fuera, como en el [marco legal de las asociaciones españolas](../marco-legal/es/asociaciones.md), §3.
- **Cadenas de bloques que no sean la que usa OpenTimestamps.** Otro servicio de sellado se añade como otra prueba del mismo `c`.
