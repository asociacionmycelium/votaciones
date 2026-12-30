# Guía de quien levanta el acta y de quien la visa

Esta guía es para los cargos que firman el acta de cada asunto: quien la levanta y, si las reglas lo piden, quien la visa (da el visto bueno). Dice cuándo te toca, qué firmas y qué conviene comprobar antes. El botón, paso a paso, está en la [guía de los miembros](../guia-de-miembros.md#levantar-o-visar-el-acta). Es genérica: las reglas de tu órgano dicen qué cargo levanta el acta, cuál la visa y qué tiene que decir como mínimo.

La instancia escribe el acta sola, a partir del registro del asunto. Tú no la redactas: la lees y, si dice lo que pasó, la firmas. Si tu cargo levanta o visa, «Lo que te toca» te lo recuerda.

## Cuándo te toca

| Momento del asunto | Qué haces | Qué firmas |
|---|---|---|
| Se cierra la votación, o acaba la deliberación de un asunto que no se vota | La instancia escribe el acta. En «Qué quieres firmar» aparece «Firmar el acta» | Nada todavía |
| Cuando la has comprobado | Eliges «Firmar el acta» y lees el texto. La página marca tu papel, «quien la levanta» o «quien la visa», según tu cargo | Tu firma del acta, que cita el SHA-256 del texto |
| Cuando han firmado los dos | La instancia sella el acta como visada y la guarda en el libro de actas del órgano | Nada |

Cada cargo firma una vez. Cuando tu firma está registrada, la página te lo dice y deja de ofrecerte «Firmar el acta»; la instancia rechaza una segunda firma con el mismo papel, y cualquiera después de visada el acta.

Da igual quién firme primero. Si las reglas no piden visto bueno, basta con la firma de quien la levanta.

## Antes de firmar, comprueba

**Que el texto dice lo que pasó.** Según las reglas, el acta lleva líneas como estas:
- el asunto y el sistema seguido: por escrito, en sesión o por escrito y después en sesión;
- la propuesta votada, citada por su versión y su SHA-256, no copiada;
- en una reunión, quién asistió a la convocatoria en la que se votó;
- el voto de cada miembro, si el voto es nominal, y la fecha del último;
- si hubo votos en papel o a mano alzada, cuáles son y quién los registró y los confirmó;
- las exclusiones por conflicto de intereses y las oposiciones al procedimiento escrito;
- el quórum, el recuento y el resultado. En un asunto que no se vota, «se da cuenta» y «no aplica» en lo que no se vota;
- si las reglas piden el acuse de lectura, quién lo firmó de la última versión, quién solo de una anterior y quién no lo firmó (D59);
- quién levanta el acta y quién la visa;
- la línea «Integridad», con la cabeza del registro y un sello.

**Que las cuentas salen.** Lo más seguro es comprobarlo antes de firmar: en «Guardar una copia», descarga el asunto, el acta y quién forma el órgano, y ábrelos en la página de verificación (`verificar.html`, [de dónde sacarla](../guia-de-miembros.md#de-dónde-sacar-la-página-de-verificación)), sin conexión. Comprueba el recuento con las reglas y que el acta es la del registro. Si dice que algo no cuadra, no firmes.

**Los votos en papel, con las papeletas.** Si los hay, compáralas con lo que dice el acta antes de firmar. Después las guarda la organización, fuera de la plataforma: no se suben, ni una copia ni su huella. La plataforma no dice quién las guarda ni cuánto tiempo: lo decide la organización.

**Tu papel.** La página solo ofrece el papel que las reglas dan a tu cargo. Si ofrece otro, o si no ofrece ninguno y tu cargo es el que levanta o visa el acta, no firmes y avisa a quien opera la instancia. La instancia rechaza una firma con un papel que no es el de tu cargo, y la verificación da esa firma como fallo.

## Si tu cargo registra o confirma los votos en papel

Las reglas pueden dar esos dos papeles a cualquier cargo, también al que levanta o visa el acta. En la reunión, uno prepara la lista de quien no firma con un dispositivo y otro la confirma ([paso a paso](../guia-de-miembros.md#si-en-la-reunión-hay-quien-no-firma-con-un-dispositivo)). Los dos respondéis de lo que dice: si registras, copia lo que dice cada papeleta; si confirmas, léelas tú también, no te fíes de la lista. No firmes una lista de algo que no has visto.

## Si sustituyes a quien levanta o visa

Tu cargo es el que tenías cuando se abrió el asunto. Si quien levanta o visa el acta no puede hacerlo (por ausencia, enfermedad o vacante), su sustituto según las reglas de la organización puede firmar el acta de un asunto que ya estaba abierto (D50):
1. Quien da fe registra la sustitución en el órgano: un cambio de composición que te da ese cargo. Lo ven todos los miembros en «Desde tu última visita».
2. Vuelve a cargar la página del asunto. Si estabas en el asunto cuando se abrió, la página te ofrece el papel de ese cargo, y tu firma cita el registro del órgano en el que lo tienes.
3. Si la instancia contesta que el registro del órgano ha cambiado, vuelve a cargar la página y firma otra vez.

Quien entró en el órgano después de abrirse el asunto no puede firmar su acta. Quien tenía el cargo al abrirse el asunto puede firmarla igualmente. La página de verificación solo comprueba el cargo de un sustituto con el registro del órgano: sin él, lo avisa.

## Después

1. Cuando el acta está visada, aparece en «El libro de actas», con su SHA-256. Compáralo con el del acta que descargaste del asunto: tiene que ser el mismo.
2. Guarda el acta y los ficheros del asunto. El libro tiene su propio plazo de conservación, que fija la configuración de la instancia; tu copia no depende de él.

## Si algo no cuadra

- Si el texto no dice lo que pasó, **no firmes** y avisa a los demás miembros. El acta sale del registro: si el registro está mal, la verificación lo dice.
- Si no te sale «Firmar el acta» cuando lo esperabas, mira el último paso en «El asunto»: la votación puede seguir abierta, o el asunto puede haber pasado a una reunión o haber decaído por una oposición, si las reglas lo dicen así. Si no lo entiendes, pregunta a quien opera la instancia.
