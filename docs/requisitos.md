# Requisitos

Lo que la plataforma tiene que hacer, escrito para cualquier organización. Las reglas concretas de cada una (sus estatutos o su reglamento) son **configuración**: no se escriben en el código.

El [escenario de referencia](escenarios/acuerdo-de-referencia.md) recorre estos requisitos con un acuerdo de prueba y su resultado esperado. El [modelo de reglas](modelo-de-reglas/README.md) dice cómo se escriben R1–R9 como configuración. El [registro](registro/README.md) dice cómo se cumplen R11, R12 y R14.

## Conceptos

| Concepto | Qué es |
|---|---|
| Organización | Quien usa la plataforma: una asociación, una empresa, una cooperativa, un proyecto |
| Órgano | Grupo que decide: junta directiva, asamblea, consejo, comité |
| Miembro | Persona con voz o voto en un órgano. Puede tener un cargo |
| Asunto | Punto del orden del día. Tiene una propuesta y un tipo: «dar cuenta» o «acuerdo» |
| Propuesta | Texto que se vota. Cada cambio crea una versión nueva y se conservan todas |
| Deliberación | Comentarios y propuestas de enmienda sobre un asunto, en un plazo |
| Votación | Emisión de votos sobre una versión concreta de la propuesta |
| Acuerdo | Resultado de una votación válida según las reglas del órgano |
| Acta | Documento que deja constancia de los acuerdos; alguien la levanta y alguien la visa |
| Sello | Prueba de que un documento existía en un momento y no ha cambiado después |

## Reglas configurables por órgano

| Id | Requisito | Qué se configura |
|---|---|---|
| R1 | **Modalidades de decisión:** sesión presencial, telemática o mixta, o procedimiento escrito y sin sesión | Si el procedimiento escrito está permitido. Quién puede oponerse a él (cualquier miembro, un número mínimo) y si puede oponerse quien está excluido por conflicto de intereses. Hasta cuándo se puede oponer (hasta abrir la votación, hasta cerrarla). Qué pasa entonces (el asunto va a sesión) |
| R2 | **Convocatoria:** orden del día y antelación mínima | Quién puede convocar (un cargo, otro órgano, una parte de los miembros). Plazo de antelación y canales. Si el órgano puede reunirse sin convocatoria cuando están todos y lo aceptan. Si hay segunda convocatoria y con qué separación. Si una parte de los miembros puede pedir que se añadan puntos al orden del día, y hasta cuándo |
| R3 | **Quórum** | Fracción mínima y sobre qué base: miembros, miembros con derecho a voto en ese asunto. Un número mínimo de personas, además de la fracción. Otro quórum en segunda convocatoria. En el procedimiento escrito, quién cuenta como asistente (por ejemplo, quien emite un voto, también la abstención) |
| R4 | **Mayorías** | Simple, absoluta o cualificada; sobre emitidos, presentes o miembros; cómo cuentan las abstenciones. Puede depender del tipo de asunto, y un tipo de asunto puede exigir una sesión convocada con ese objeto o no admitir el procedimiento escrito |
| R5 | **Conflicto de intereses** | Si quien declara el conflicto queda fuera de la deliberación, de la votación o de ambas, y si cuenta para el quórum y la mayoría. Qué pasa si todos los miembros están afectados (elevar el asunto a otro órgano, rechazarlo) |
| R6 | **Empate** | Voto de calidad de un cargo, repetir la votación un número de veces, elevar el asunto a otro órgano o rechazar la propuesta. Las reglas se pueden encadenar: por ejemplo, repetir una vez y, si el empate persiste, elevar el asunto. La repetición puede hacerse en el mismo procedimiento o en el siguiente. Un tipo de asunto puede tener sus propias reglas de empate |
| R7 | **Tipo de voto** | Nominal o secreto, por órgano o por asunto. Opciones: a favor, en contra, abstención y, si se quiere, bloqueo como posición informativa, que en el recuento cuenta como voto en contra o como abstención. Si se puede cambiar el voto mientras la votación está abierta |
| R8 | **Delegación de voto** | Si se permite, en quién, con qué límite por persona, con qué constancia escrita y para qué vale (una reunión, un asunto). Quien representa vota en nombre de quien delega con un acto propio, y si este firma su voto, cuenta el suyo. Decidido en D70 y D71: lo aplican los verificadores, la instancia, con su acta, y la página |
| R9 | **Acta** | Contenido mínimo, quién la levanta, quién la visa y con qué firma |
| R19 | **Votos emitidos fuera de la plataforma:** en papel o a mano alzada, en una sesión presencial o mixta | Si se admiten y por qué medios (papel, mano alzada). Qué cargo los registra y qué otro cargo los confirma: firman los dos. Son siempre nominales. El registro, el acta y el verificador distinguen esos votos de los que firma quien vota: un voto que registra otra persona no tiene la garantía de R11, y si su titular firma el suyo, cuenta el firmado. El cálculo del resultado no cambia (D22). Decidido en D68: lo aplican los verificadores, la instancia y la página que firma |
| R20 | **Votantes que no son miembros del órgano** en un asunto: por ejemplo, personas invitadas con voto | Si se admiten, en qué tipos de asunto, qué cargo los añade al asunto, distinto del que da fe de sus credenciales (R10), y cuántos como máximo. Cuentan en el quórum y la mayoría como un miembro con voto (D22). No cuentan para saber si todos los miembros tienen un conflicto (D73). Diseñado en D72; lo conocen las reglas, el motor, los verificadores (D74), la instancia y el acta; falta la página. Una consulta a todos los miembros de la organización se configura como un órgano propio, con su censo y sus reglas |

## Requisitos comunes

| Id | Requisito |
|---|---|
| R10 | **Identidad.** Cada miembro se autentica de forma fuerte (por ejemplo, passkeys o el proveedor de identidad de la organización). No hay cuentas compartidas. El alta y la baja de cada credencial quedan registradas, con la fe del cargo que diga la configuración del órgano, y se avisan a todos los miembros. Si las reglas admiten votos fuera de la plataforma (R19), un miembro puede estar en el censo sin credencial: no entra ni firma nada (D68) |
| R11 | **Integridad.** Cada paso queda en un registro al que solo se añaden entradas: convocatoria o apertura, versión de la propuesta, comentario, declaración de conflicto de intereses, oposición al procedimiento, apertura de la votación, voto, cierre, acta y su firma. Cada entrada se encadena con la anterior. El voto, la oposición, la declaración de conflicto y la firma del acta los firma quien los hace, de modo que ni quien administra el servidor pueda fabricarlos ni cambiarlos sin que se note. La única excepción es lo que dos cargos registran en una sesión, si las reglas lo admiten (R19), y se distingue siempre. Quien firma recibe un recibo de la plataforma con el que puede probar que su acto se aceptó y cuándo |
| R12 | **Sellado sin datos personales.** El registro y las actas se sellan en el tiempo. En una cadena de bloques pública nunca se ancla un dato personal, ni su hash en bruto. Se anclan compromisos con un valor secreto que se guarda fuera de la cadena; si se borra ese valor, lo anclado queda sin vínculo con nadie. Opcionalmente, además, un sello de tiempo cualificado |
| R13 | **Acta automática.** Al cerrar un asunto se genera el borrador del acta con su contenido mínimo (R9). Para un acuerdo sin sesión, como buena práctica, ese contenido es: el sistema seguido, el voto de cada miembro si es nominal, las exclusiones por conflicto, la fecha del último voto y que nadie se opuso al procedimiento |
| R14 | **Verificación independiente.** Cualquiera con acceso a un acta o a una exportación puede comprobar, sin la plataforma, que coincide con lo sellado |
| R15 | **Acceso al libro de actas.** Los miembros de la organización con derecho a consultarlo pueden leer las actas de los órganos |
| R16 | **Datos abiertos.** Exportación completa en formatos abiertos (JSON y HTML como mínimo) |
| R17 | **Minimización.** Solo se guardan los datos personales necesarios, con un plazo de conservación configurable y borrado real |
| R18 | **Independencia de la herramienta de deliberación.** El procedimiento (R1–R9) y el sellado (R11–R14) funcionan como una capa propia, capaz de trabajar sobre una herramienta existente mediante un adaptador o con una interfaz propia |

## Fuera del alcance inicial
- Voto secreto verificable de extremo a extremo con muchos votantes (asambleas grandes): se integraría una herramienta especializada (ver la investigación).
- Votaciones abiertas a la ciudadanía.
