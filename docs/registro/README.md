# Registro de un asunto: cadena, actos firmados, sellado y verificación

Cómo guarda la capa de procedimiento (D4) lo que pasa en un asunto, de modo que se pueda comprobar sin la plataforma. Cubre:
- el registro encadenado y el voto firmado (R11);
- el sellado sin datos personales (R12, D6);
- la verificación independiente (R14);
- la exportación (R16).

Las decisiones son D11 (registro), D12 (actos firmados) y D13 (sellado), en [`decisiones.md`](../decisiones.md).

| Fichero | Qué es |
|---|---|
| [`ejemplos/v1-a1.json`](ejemplos/v1-a1.json) | Exportación del asunto A-1 en la variante V1 del [escenario de referencia](../escenarios/acuerdo-de-referencia.md) |
| [`ejemplos/v1-a1-acta.txt`](ejemplos/v1-a1-acta.txt) | Su acta |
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
| `apertura` | Se abre el asunto | Quien lo abre | Tipo de asunto, título, modalidad y calendario. Las **reglas aplicadas**: fichero, SHA-256 y versión del esquema (D9). La instancia (origen web e identificador WebAuthn). El hilo de la herramienta de deliberación. El **censo** del asunto (ver abajo) |
| `version_propuesta` | La capa lee una versión nueva del texto | — (la capa) | Versión, texto, su SHA-256 y de dónde y cuándo se leyó (D10) |
| `lectura_deliberacion` | La capa lee comentarios nuevos | — (la capa) | Los elementos leídos: id de origen, autor (con su seudónimo de la instancia), fecha, texto y su SHA-256 (D10) |
| `conflicto` | Un miembro declara un conflicto de intereses | Quien lo declara | El acto firmado |
| `oposicion` | Un miembro se opone al procedimiento escrito | Quien se opone | El acto firmado |
| `apertura_votacion` | Se abre una ronda de votación | — (la capa) | Ronda, versión y **SHA-256 del texto fijado**, entrada de la versión, plazo y oposiciones recibidas en plazo |
| `voto` | Un miembro vota | Quien vota | El acto firmado |
| `cierre` | Termina la ronda o el procedimiento | — (la capa) | Ronda, votos que se cuentan (hashes de sus entradas), recuento, quórum, mayoría y resultado |
| `acta` | Se genera el acta | — (la capa) | SHA-256 del acta y cabeza del registro en el cierre |
| `firma_acta` | Se levanta o se visa el acta | El cargo que la levanta o la visa (R9) | El acto firmado |

- **El censo** es la lista de miembros del órgano en ese asunto:
  - el seudónimo de cada uno en la instancia (`M1`), su cargo y si vota;
  - sus credenciales públicas: una o varias, cada una con su método (ver «Actos firmados»).

  Va en la apertura, firmado por quien abre. Es la base para verificar todas las firmas del asunto. El nombre que corresponde a cada seudónimo es un dato de la instancia, fuera del registro.
- **Las entradas sin firma** (las de la capa) se pueden comprobar de otra forma:
  - las lecturas de la deliberación se contrastan con la herramienta;
  - el recuento del cierre se recalcula con los votos firmados.
- **El texto que se vota** queda fijado por su SHA-256 en `apertura_votacion`. Cada voto firma ese mismo SHA-256, así que un voto no vale para otro texto.
- **El empate con `repetir`** (R6) abre otra ronda: otra entrada `apertura_votacion` con `ronda` 2, sus votos y su cierre.

### Borrado (R17)

Para borrar el contenido de una entrada cuando vence su plazo de conservación, se destruyen el contenido y su nonce:
- la exportación lleva `"contenido": null, "nonce": null`;
- la cabecera se queda, así que la cadena sigue verificando;
- el verificador avisa de que la entrada está borrada y no comprueba lo que dependía de ella.

Qué se borra y cuándo lo decide la configuración de la instancia (#6).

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
| `voto` | `ronda`, `sha256_texto`, `opcion` (`a_favor`, `en_contra`, `abstencion` o `bloqueo`, según R7) |
| `firma_acta` | `sha256_acta` y `papel` (`levanta` o `visa`) |

- `apertura` ata el acto a un asunto concreto: una firma de un asunto no vale en otro.
- `cabeza` es la cabeza del registro que la interfaz enseñaba a quien firma: el hash de la última entrada antes de la suya (D18). Todos los actos la llevan, menos la apertura. Así cada firma compromete también la historia anterior:
  - si alguien rehace después una entrada sin firma de antes (una lectura de la deliberación, un cierre, un acta), esa cabeza deja de estar en la cadena y se nota, aunque no haya llegado el sello siguiente;
  - si el servidor enseña historias distintas a miembros distintos, sus actos no caben en una sola cadena.

  Si dos miembros firman a la vez y ven la misma cabeza, no pasa nada: basta con que sea la de una entrada anterior.
- La **huella** del acto es `H("votaciones/v1/acto", JCS(acto))`.
- **Cambio de voto** (R7): si la configuración lo permite, cada cambio es una entrada `voto` nueva. Se guardan todas y cuenta la última de cada miembro en la ronda.

### Métodos de firma

Cada miembro tiene en el censo una o varias credenciales y **elige con cuál firma**. La firma dice su `metodo`. Hay dos:

**`webauthn`: passkey**
- La interfaz pide al navegador una aserción WebAuthn ([W3C Web Authentication](https://www.w3.org/TR/webauthn-3/)) cuyo `challenge` es la huella del acto.
- Se guardan `authenticatorData`, `clientDataJSON` y la firma, tal como los da el navegador.
- El verificador comprueba:
  - que `clientDataJSON` es de tipo `webauthn.get`, que su `challenge` es la huella del acto y que su `origin` es el de la apertura;
  - que el `rpIdHash` de `authenticatorData` es el SHA-256 del identificador de la apertura;
  - que están las banderas UP (presencia) y UV (verificación de la persona);
  - que la firma sobre `authenticatorData ‖ SHA-256(clientDataJSON)` es válida con la clave pública del censo.
- El censo guarda, de cada credencial, su identificador, el algoritmo (ES256 o EdDSA) y la clave pública en formato SPKI.

**`certificado`: certificado electrónico**
- Una firma CMS separada ([RFC 5652](https://www.rfc-editor.org/rfc/rfc5652)) sobre los bytes de `JCS(acto)`. En producción es CAdES-B (ETSI EN 319 122-1), la que hacen las aplicaciones de firma con un certificado cualificado.
- La persona firma un JSON legible: su aplicación de firma le enseña lo que firma.
- El verificador comprueba:
  - que la firma es válida;
  - que el certificado firmante es el del censo;
  - que el certificado encadena con un prestador de confianza. En producción es la Lista de confianza de la UE, así que hace falta conexión o una copia de la lista. En el ejemplo es una AC de prueba.

Qué valor tiene cada tipo de firma y qué firma pide cada documento está en el [marco legal](../marco-legal/ue.md), §2. Este documento no lo repite.

### El voto secreto

Un voto firmado identifica a quien vota. Con voto secreto (R7) no se puede usar este acto tal cual. El voto secreto verificable está fuera del alcance inicial ([requisitos](../requisitos.md)). La comprobación semántica del [modelo de reglas](../modelo-de-reglas/README.md) ya impide combinarlo con lo que lo revelaría: el voto de calidad y el voto de cada miembro en el acta.

## Compromisos y sellado (R12, D6)

- **Qué se sella.** En cada cambio de fase, la capa calcula un compromiso de la cabeza del registro:

  `c = H("votaciones/v1/sello", nonce_sello ‖ cabeza)`

  `nonce_sello` es un valor aleatorio de 256 bits, nuevo en cada sello, que se guarda fuera de la cadena, en la exportación.
- **Cuándo.** En la apertura, en la apertura de cada votación, en cada cierre y cuando el acta está visada.
- **Dónde.**
  - Por defecto, en **OpenTimestamps**: la capa envía `c` a sus servidores de calendario, que lo agregan con otros y anclan la raíz en Bitcoin.
  - Opcionalmente, en cada instancia, también un **sello de tiempo RFC 3161** de un prestador cualificado.

  Es el mismo `c` para los dos. A ningún servicio de fuera le llega un dato personal ni la cabeza en bruto.
- **Las pruebas no son entradas de la cadena.** La de OpenTimestamps tarda horas en confirmarse. Van en la sección `sellos` de la exportación, con la fase, la entrada hasta la que llega, la cabeza, el nonce, `c` y las pruebas de cada servicio.
- **El acta** lleva en su línea «Integridad» la cabeza del registro en el cierre y el `c` de ese sello.
- **Desvincular.** Si se destruye `nonce_sello`, lo anclado queda sin vínculo con el registro. El registro pierde también esa prueba de fecha: es lo que cuesta.

**Interpretación** (ver [marco legal](../marco-legal/ue.md), §1): `c` es un compromiso con hash y un valor aleatorio largo. Las Directrices 02/2025 del EDPB tratan las funciones con clave y los compromisos en sus apdos. 33, 34 y 52 a 54. Es computacionalmente ocultante: no es el compromiso «perfectly hiding» del apdo. 53. Por eso el valor está en que `nonce_sello` no se filtre y en que SHA-256 siga siendo seguro, que son las condiciones del apdo. 52.

## Exportación (R16)

La exportación de un asunto es un fichero JSON con:
- `formato`, `organo` y `asunto`;
- `reglas`: el nombre del fichero y el YAML entero que se aplicó;
- `entradas`: cada una con su cabecera, su contenido y su nonce, o `null` si se borraron;
- `sellos`.

El acta va aparte: es el documento que se guarda en el libro de actas (R13, R15).

## Verificación (R14)

Quien tiene la exportación, y opcionalmente el acta, comprueba sin la plataforma.

**Nivel 1: integridad.** Solo necesita las herramientas del formato común.

1. Cada contenido coincide con su compromiso.
2. La cadena: números seguidos, cada `anterior` es el hash de la cabecera previa y la primera entrada es una apertura.
3. Las reglas de la exportación son las de la apertura (SHA-256) y validan contra el esquema de su versión (D9).
4. Cada acto firmado:
   - es del tipo de su entrada, de este asunto y apunta a esta apertura;
   - su `cabeza` es la de una entrada anterior de la cadena. La de un voto es, como pronto, la de la apertura de su ronda; la de una firma del acta, como pronto, la de la entrada `acta`;
   - quien firma está en el censo, y su firma es válida con una credencial suya del censo.
5. Cada voto lo emite alguien con voto y es sobre el texto fijado en su ronda.
6. El recuento de cada cierre sale de los votos firmados de la ronda (el último de cada miembro), sin votos de más ni de menos.
7. El acta tiene el SHA-256 de su entrada `acta`, su línea «Integridad» corresponde a un sello del registro y está firmada por quien levanta y quien visa.
8. Cada sello:
   - su cabeza es la de la entrada que dice;
   - `c` es el compromiso de esa cabeza con su nonce;
   - sus pruebas verifican `c`: `ots verify` contra Bitcoin y `openssl ts -verify` contra el certificado del prestador.

**Nivel 2: resultado.** Con el motor de reglas (#6) y el YAML de la apertura, se recalculan el quórum, la mayoría y el empate a partir de los votos y las exclusiones, y se compara con el cierre.

**Lo que la verificación no prueba.** Lo trata el modelo de amenazas (#6):
- **Un asunto que no existe para el verificador.** El servidor podría ocultar un asunto entero. Cada asunto se verifica solo.
- **Que la credencial del censo sea de esa persona.** El censo lo firma quien abre el asunto, pero quién da fe del alta de cada credencial es parte de #6.
- **Que la interfaz enseñe lo que se firma.** Con una passkey, el navegador no enseña el acto: lo enseña la interfaz de la capa. Con un certificado, la aplicación de firma enseña el JSON.
- **Lo que la capa no leyó de la deliberación**, o lo que leyó mal antes del primer sello. Las lecturas no van firmadas. Se pueden contrastar con la herramienta de deliberación mientras exista.
- **Lo que se reescribe antes de un sello.** Entre dos sellos, quien administra puede rehacer las entradas sin firma. Las firmadas, no. Por eso se sella en cada cambio de fase.

## El ejemplo

`ejemplos/v1-a1.json` es la exportación de la variante V1 del escenario. Tiene 12 entradas y 4 sellos:
- M1 y M2 firman con passkey (ES256);
- M3 firma con certificado;
- M2 levanta el acta y M1 la visa.

```bash
pip install cryptography==50.0.2   # y el programa openssl
python3 docs/registro/ejemplos/registro_ejemplo.py comprobar   # verificador de nivel 1
python3 docs/registro/ejemplos/registro_ejemplo.py manipular   # 9 manipulaciones; todas se detectan
python3 docs/registro/ejemplos/registro_ejemplo.py generar     # lo regenera, igual byte a byte
```

El CI hace las tres cosas en cada cambio (workflow `registro`).

**Qué tiene de ejemplo:**
- Las claves, el certificado, la AC y los nonces salen de una semilla publicada en el script, para que se pueda reproducir. **No son secretos**, y en producción todo eso es aleatorio.
- Los sellos no tienen prueba: el ejemplo no envía nada a servicios públicos. El verificador lo avisa.
- La firma con certificado es CMS sin atributos firmados (para que sea reproducible), no CAdES-B. La AC de prueba hace de lista de confianza.
- Las aserciones WebAuthn están construidas por el script, no por un navegador. Siguen el formato de la especificación.
- El script no valida el YAML contra el esquema (paso 3, que ya hace el workflow `modelo-de-reglas`). Tampoco comprueba que quien levanta y quien visa el acta tengan el cargo que piden las reglas (R9), ni verifica pruebas de sello (paso 8). No tiene nivel 2.

Sirve como **vector de test** para la implementación que se elija en #6: tiene que verificar este fichero y detectar las mismas manipulaciones.

## Para #6

- El alta y la revocación de credenciales, y quién da fe de que una credencial es de un miembro.
- Si la capa firma también sus propias entradas con una clave de la instancia. Daría trazabilidad, pero no protege frente a quien la administra.
- Cómo se detecta un asunto oculto, por ejemplo con un índice de asuntos del órgano que también se sella.
- Dónde se guardan los nonces y los plazos de conservación (R17).
- El motor de reglas para el nivel 2.
- El modelo de amenazas, con lo que la verificación no prueba (arriba).

## Lo que el diseño deja fuera a propósito

- **El voto secreto verificable** (ver arriba).
- **La firma del acta en PDF** (PAdES) para presentarla ante una administración. Lo que se presenta fuera se firma fuera, como en el [marco legal de las asociaciones españolas](../marco-legal/es/asociaciones.md), §3.
- **Cadenas de bloques que no sean la que usa OpenTimestamps.** Otro servicio de sellado se añade como otra prueba del mismo `c`.
