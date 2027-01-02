# Cómo funciona votaciones

Esta guía es para cualquiera que llegue al proyecto: un miembro de un órgano, quien tiene un cargo, quien opera una instancia o quien tiene curiosidad. Explica para qué sirve la plataforma, cómo es un acuerdo de principio a fin y qué funciona hoy. No hace falta saber nada técnico. Al final, una tabla dice dónde seguir leyendo según lo que busques.

## Para qué sirve

Un órgano es un grupo que decide: una junta directiva, una asamblea, un consejo o un equipo. Con esta plataforma, el órgano decide por escrito, sin reunirse, o en una reunión. Lo que sale es un **acuerdo válido según las reglas de ese órgano** (quórum, mayorías, empate, acta), y **cualquiera puede comprobarlo sin fiarse de quien administra el servidor**.

Votar en línea ya es fácil. Lo que añade esta plataforma es:
- que se cumplan las reglas de cada organización, que cada una escribe en un fichero de configuración, sin tocar el código;
- que nadie pueda cambiar después lo que pasó sin que se note, tampoco quien administra la instancia.

## Las ideas básicas

| Palabra | Qué es |
|---|---|
| **Órgano** | El grupo que decide. Cada uno tiene sus reglas. |
| **Miembro** y **cargo** | Quien forma parte del órgano. Puede tener un cargo, y las reglas dicen qué hace cada cargo. |
| **Asunto** | Un punto que se decide. Tiene una propuesta. |
| **Propuesta** | El texto que se vota. |
| **Votación** | El momento en que los miembros votan esa propuesta. |
| **Acuerdo** | El resultado de una votación válida según las reglas. |
| **Acta** | El documento que deja constancia del acuerdo. Alguien la levanta y alguien la visa. |
| **Passkey** | La llave con la que entras y firmas. Vive en tu móvil o tu ordenador y la desbloqueas con la huella, la cara o el PIN. No hay contraseñas. |
| **Seudónimo** | El nombre con el que apareces en el órgano. No lleva tu nombre real. |
| **Acto** | Cada cosa que firma alguien: un voto, una oposición, la firma del acta. |

## Las piezas

| Pieza | Qué es | Quién la usa |
|---|---|---|
| **La instancia** | El servidor de una organización. Guarda el registro de cada órgano y de cada asunto, aplica las reglas, cuenta los votos y escribe el acta. | Todos, a través de la página que firma. |
| **La página que firma** | La página web de la instancia (`/firmar`). Con ella entras con tu passkey, ves lo que te toca y lo firmas. | Los miembros y quien opera la instancia. |
| **Las reglas del órgano** | Un fichero con el quórum, las mayorías, los plazos, qué cargo levanta el acta, etc. Cada organización escribe las suyas. | Quien opera la instancia lo instala; los miembros lo pueden leer. |
| **La página de verificación** | Una página (`verificar.html`) que se abre en tu navegador **sin conexión**. Comprueba un asunto con los ficheros que descargaste. Se descarga de la release de cada versión en GitHub, no de la instancia. Hay también un programa que hace lo mismo, `votaciones-verificar`. | Cualquiera que tenga los ficheros. |
| **El sello en el tiempo** | Una prueba de que el registro existía en un momento y no ha cambiado después. Se ancla en Bitcoin con OpenTimestamps, sin ningún dato personal. | Lo hace la instancia sola; lo comprueba la verificación. |

## El recorrido de un acuerdo

Las reglas de cada órgano dicen qué cargo hace cada papel. Aquí se nombran los papeles: «quien opera la instancia», «quien da fe de las passkeys», «quien preside», «quien levanta el acta», «quien la visa».

1. **Crear la passkey.** Cada miembro abre la página, elige su seudónimo y crea su passkey. Manda el enlace que le da a quien prepara el órgano.
2. **Constituir el órgano.** Quien opera la instancia prepara un borrador con los miembros, el cargo de cada uno y si vota. Cada miembro lo firma con su passkey cuando quiere. Con la última firma, el órgano queda constituido.
3. **Abrir el asunto.** Un miembro abre el asunto con su título y su tipo, y elige si se decide por escrito o en una reunión. Por escrito lleva fechas, y la página propone los plazos mínimos de las reglas; en una reunión, las pone la convocatoria. La lista de quien vota es la del órgano en ese momento.
4. **Enviar la propuesta.** Quien opera la instancia sube el texto, y cada miembro lo lee en la página, en «La propuesta». Si cambia durante la deliberación, se sube la versión nueva. Lo que se vota es exactamente la última versión que haya cuando se abre la votación, y la página la enseña con su huella (SHA-256).
5. **Votar u oponerse.** Cuando pasa el plazo de deliberación de las reglas, la instancia abre la votación sola. Cada miembro firma su voto con su passkey. Antes de firmar, la página le enseña en una frase lo que va a firmar. Si las reglas lo permiten, un miembro se puede **oponer** a decidir por escrito. Si se oponen bastantes, el asunto pasa a una reunión, con convocatoria, asistencia y votación. En una reunión presencial o mixta, si las reglas lo admiten, puede votar en papel o a mano alzada quien no firma con un dispositivo: un miembro registra su voto y otro lo confirma, cada uno con su firma. Las papeletas las guarda la organización, fuera de la plataforma.
6. **Cerrar y contar.** La instancia cierra la votación sola, en la fecha prevista, y cuenta con las reglas: quórum, mayoría y qué pasa si hay empate o, por escrito, si no hay quórum. Si las reglas lo dicen, repite la votación.
7. **El acta.** La instancia escribe el acta con lo que dicen las reglas. Quien la levanta y quien la visa la firman con su passkey.
8. **Guardar una copia y comprobarla.** Cada miembro descarga el asunto, el acta, el registro del órgano y sus justificantes. Con ellos, la página de verificación comprueba todo sin la instancia.
9. **Los cambios en el órgano.** Un miembro puede añadir otra passkey o sustituir una perdida o robada. Quien da fe de las passkeys lo firma también. Cada cambio queda en el registro del órgano, y la página te enseña «Desde tu última visita» lo que ha cambiado.

## Por qué te puedes fiar sin fiarte del servidor

La plataforma no te pide que confíes en quien administra el servidor. No le impide tocar los datos: **hace que se note si los toca**. Lo consigue con cuatro cosas:

- **Una cadena.** Cada paso de un asunto queda en un registro al que solo se añade. Cada entrada va enganchada a la anterior: si alguien cambia una, la cadena se rompe.
- **Firmas.** Cada voto, oposición o firma del acta la firma quien la hace, con su passkey. Nadie puede votar en tu nombre, tampoco el servidor.
- **Justificantes.** Cuando la instancia acepta lo que firmas, te da un justificante (un recibo) firmado. Tu navegador lo guarda. Si después el servidor quita tu voto, tu justificante lo prueba.
- **Sellos en el tiempo.** En cada cambio de fase, la instancia sella el estado del registro. Si alguien reescribe el pasado, no coincide con el sello.

Hay límites, y conviene conocerlos:
- **Alguien tiene que comprobar.** Si nadie descarga los ficheros y los pasa por la verificación, nadie nota una manipulación.
- La página que firma la sirve la instancia. Se puede comprobar que es la publicada (en la página, «Cómo comprobar que esta página es la publicada»).
- El servidor podría ocultar un asunto entero. Los avisos de «Desde tu última visita» lo dificultan, pero no son una garantía independiente.

El detalle está en el [modelo de amenazas](modelo-de-amenazas.md).

## Los datos personales

- En el órgano apareces con tu **seudónimo**, no con tu nombre.
- Ningún dato personal sale a una cadena pública, ni su hash: lo que se sella es un valor que no identifica a nadie.
- Cada organización configura cuánto tiempo se guarda cada dato. Pasado ese plazo, se borra de verdad, y la cadena sigue comprobándose.
- Si tu instancia deja entrar con la cuenta de la organización y enlazas la tuya, guarda un resumen de su identificador, sin tu nombre ni tu correo. No entra en el registro ni en ningún fichero que se descargue, y se borra cuando quitas el enlace o cuando la instancia ya no conoce tu passkey.
- Si tu instancia envía avisos por correo, puedes poner tu dirección, y quitarla cuando quieras. No entra en el registro ni en ningún fichero que se descargue, y se borra cuando dejas de estar en el órgano y en sus asuntos abiertos.

## Qué funciona hoy y qué falta

*Estado a 02/01/2027.* El trabajo pendiente está en las [issues del repositorio](https://github.com/asociacionmycelium/votaciones/issues): las épicas [#10](https://github.com/asociacionmycelium/votaciones/issues/10), votantes que no son miembros del órgano, [#29](https://github.com/asociacionmycelium/votaciones/issues/29), acuerdos reales con valor de libro de actas, y la [#62](https://github.com/asociacionmycelium/votaciones/issues/62), la interfaz para el uso diario. La primera, la prueba de un acuerdo de extremo a extremo ([#1](https://github.com/asociacionmycelium/votaciones/issues/1)), está cerrada: un órgano real ya ha adoptado un acuerdo con la plataforma, y se ha verificado sin ella.

**Funciona:**
- crear passkeys y constituir el órgano desde la página;
- decidir por escrito de principio a fin: abrir el asunto, la propuesta, votar, el cierre, el recuento con las reglas y el acta firmada por los cargos que piden las reglas: la instancia no acepta la firma de otro cargo, y la verificación la da como fallo. Cada uno la firma una vez con cada papel que tenga: desde la versión 0.16.3, la instancia rechaza una firma repetida ([#116](https://github.com/asociacionmycelium/votaciones/issues/116)). Si quien tiene el cargo no puede firmar, su sustituto firma el acta de los asuntos abiertos cuando quien da fe registra la sustitución en el órgano (D50);
- volver a votar por escrito cuando no ha votado bastante gente, si las reglas lo piden: la ronda sin quórum se repite las veces que digan, y la página dice que se repite por falta de quórum y no por empate (D61);
- cambiar el voto hasta el cierre, si las reglas lo permiten; si no, cada miembro vota una vez en cada ronda y la instancia rechaza el segundo voto. Hasta la versión 0.16.0 lo aceptaba y contaba el último; desde la 0.16.1 cuenta el primero (D67);
- declarar un conflicto de intereses, también después de votar: si las reglas excluyen de la votación a quien lo declara, su voto no cuenta. Hasta la versión 0.16.1, un asunto con un voto así no se podía cerrar (D69);
- votar con bloqueo, si las reglas lo tienen: queda como bloqueo en el recuento y en el acta, y para el resultado cuenta como dicen las reglas, en contra o abstención (D57);
- dar cuenta por escrito de un asunto que no se vota, como un informe: se abre desde la página, sin votación, y al acabar la deliberación la instancia da cuenta del texto y escribe el acta (D46). Si las reglas lo piden, cada miembro firma que ha leído el texto, y el acta dice quién lo firmó y quién no (D59);
- la oposición al procedimiento escrito, que lleva el asunto a una reunión, y la reunión desde la página: quien la convoca según las reglas firma la convocatoria (y la vuelve a convocar si hace falta) y, llegada la hora, abre y cierra la votación o termina el punto si no se vota. Solo vota quien firmó su asistencia antes de abrirse la votación: desde la versión 0.16.4, la instancia rechaza el voto de quien no la firmó, y hasta entonces un voto así no dejaba cerrar la votación ([#109](https://github.com/asociacionmycelium/votaciones/issues/109));
- abrir un asunto directamente en una reunión, sin pasar por el procedimiento escrito, desde la versión 0.16.6 ([#110](https://github.com/asociacionmycelium/votaciones/issues/110));
- los votos en papel o a mano alzada en una reunión presencial o mixta, si las reglas los admiten: dos miembros registran y confirman la asistencia y el voto de quien no firma con un dispositivo, y un órgano puede tener miembros sin passkey. Lo que firma cada uno prevalece, el acta dice qué se registró y quién, y la verificación lo avisa. Las papeletas las guarda la organización. En la página, desde la versión 0.16.6 ([#110](https://github.com/asociacionmycelium/votaciones/issues/110), D68);
- añadir, sustituir y dar de baja passkeys. Desde la versión siguiente a la 0.17.0, también se da de baja la de quien ya salió del órgano, que sigue valiendo en los asuntos que estaban abiertos cuando se fue. Hasta entonces, si se la roban, primero se da de baja y después se registra su salida ([#167](https://github.com/asociacionmycelium/votaciones/issues/167), D75);
- comprobar las firmas de los dos tipos de passkey que dan hoy los dispositivos, ES256 y EdDSA, con un aviso, porque los dos algoritmos están en cuestión. La página crea passkeys ES256, y una EdDSA hecha fuera de la página también vale (D21, D53);
- comprobar las firmas con un certificado electrónico de clave RSA o ECDSA (P-256 y P-384), con un aviso si es P-256, como en las passkeys (D54), también en el formato CAdES-B que dan las aplicaciones de firma (D55);
- que alguien entre o salga del órgano, o cambie de cargo, cambiar la clave con la que firma la instancia y cambiar qué cargo da fe de las passkeys, también desde la página (D42, D43, D51);
- los justificantes, los sellos en el tiempo y la verificación sin conexión, en la página y en el programa;
- descargar la página de verificación de un sitio que no controla quien opera la instancia: la release de cada versión en GitHub la lleva, construida desde el código de esa versión y comprobada con su SHA-256 publicado. Las releases la llevan desde la siguiente a la v0.12.0 (D60);
- el libro de actas de cada órgano: cada acta visada queda guardada con sus pruebas, con su propio plazo de conservación, y se lee y se descarga entero desde la página, en JSON y en HTML. Lo leen los miembros del órgano y los de los órganos que digan sus reglas, por ejemplo la asamblea (D47). Cuando el contenido de un asunto ya se ha borrado por su plazo, su acta y sus firmas se comprueban sin la instancia con la copia del libro (D52);
- cambiar las reglas de un órgano sin esperar a que se cierren sus asuntos: cada asunto sigue hasta el final con las reglas que citó al abrirse, también en la página, y las nuevas valen para los que se abran después (D48, D49);
- una instancia que se despliega con una imagen de contenedor;
- que nadie deje a los demás sin entrar pidiendo retos de inicio de sesión sin parar: pedir un reto no guarda nada en la instancia (D62);
- que la página que firma cargue rápido en el móvil: la instancia la envía comprimida, con unos 1,5 MB en lugar de 5, y lo que recibe el navegador es la misma página publicada (D56);
- ver un asunto de un vistazo: arriba, en qué momento está (deliberación, votación o reunión, y acta) y cuánto queda; al lado, cómo va y lo que ha pasado; y destacado, lo que le queda por firmar a quien ha entrado. Desde la versión 0.15.0 ([#63](https://github.com/asociacionmycelium/votaciones/issues/63), D64);
- un inicio, en la dirección de la instancia: cada miembro ve lo que le toca en los asuntos abiertos de todos sus órganos, con su plazo y un botón que lleva al asunto, los asuntos en marcha, sus órganos con su cargo, sus libros de actas y lo nuevo desde su última visita, sin tener que conocer la dirección de cada asunto. Desde la versión 0.16.0 ([#64](https://github.com/asociacionmycelium/votaciones/issues/64), D64);
- la página de cada órgano: sus asuntos abiertos, con lo que le toca a quien ha entrado, los terminados con su acta, quién está, abrir un asunto y lo que hace su cargo. Desde la versión 0.16.0 ([#65](https://github.com/asociacionmycelium/votaciones/issues/65), [#81](https://github.com/asociacionmycelium/votaciones/issues/81), D64);
- el mismo aspecto, legible también en el móvil, en las tres páginas: la que firma, la de verificación y el libro de actas. Desde la versión 0.16.0 ([#66](https://github.com/asociacionmycelium/votaciones/issues/66), D64);
- los avisos por correo, si la instancia los configura: cada miembro que pone su dirección en la página recibe un correo cuando cambia algo en el órgano (un asunto abierto, una passkey, la composición) y cuando un asunto llega a un momento en que alguien tiene que actuar. El correo no lleva el título, el texto ni los votos. Desde la versión 0.16.0 ([#24](https://github.com/asociacionmycelium/votaciones/issues/24), D65);
- entrar también con la cuenta de la organización, si la instancia lo configura y el miembro la enlaza con su passkey: sirve para leer desde otro dispositivo, y cada acto lo sigue firmando la passkey. Desde la versión 0.16.0 ([#23](https://github.com/asociacionmycelium/votaciones/issues/23), D66);
- delegar el voto en una reunión, si las reglas del órgano lo admiten: quien no va a estar elige desde la página a quien lo representa, que firma un voto por cada miembro que delegó en él. Quien delegó ve qué se votó en su nombre y, si firma su voto, cuenta el suyo. El acta dice quién representó a quién. Desde la versión 0.17.0 ([#135](https://github.com/asociacionmycelium/votaciones/issues/135), D71);
- que voten en un asunto personas invitadas que no son miembros del órgano, si sus reglas lo admiten: un cargo da fe de su passkey y otro las añade al abrir el asunto. Votan solo en él, cuentan para el quórum y la mayoría como un miembro con voto, y el acta y la verificación las distinguen. Las votaciones abiertas a cualquiera son otra cosa, y están fuera del [alcance inicial](requisitos.md). Desde la versión siguiente a la 0.17.0 ([#10](https://github.com/asociacionmycelium/votaciones/issues/10), D72).

**Falta:**
- comprobar un asunto desde la propia instancia, sin descargar la página de verificación ([#119](https://github.com/asociacionmycelium/votaciones/issues/119));
- leer la deliberación de una herramienta de debate existente ([#17](https://github.com/asociacionmycelium/votaciones/issues/17));
- las passkeys poscuánticas (ML-DSA), cuando los dispositivos las den ([#14](https://github.com/asociacionmycelium/votaciones/issues/14)).

## Dónde seguir leyendo

| Si eres… | Lee |
|---|---|
| Miembro de un órgano | [La guía de los miembros](guia-de-miembros.md): qué hace cada papel, paso a paso, con los nombres de los botones. |
| Quien vota | [La guía de quien vota](papeles/vota.md): qué te toca en cada momento de un asunto, qué firmas y qué comprobar. |
| Quien convoca y preside las reuniones | [La guía de quien convoca](papeles/convoca.md). |
| Quien levanta o visa el acta | [La guía del acta](papeles/acta.md). |
| Quien da fe de las passkeys | [La guía de quien da fe](papeles/da-fe.md). |
| Quien opera una instancia | [La guía de quien opera](papeles/opera.md) y [Desplegar una instancia](despliegue.md). |
| Quien quiere saber por qué es así | [Los requisitos](requisitos.md) y [las decisiones](decisiones.md). |
| Quien quiere el detalle técnico | [El registro](registro/README.md) y [el modelo de amenazas](modelo-de-amenazas.md). |
| Quien pregunta por la legalidad | [El marco legal](marco-legal/README.md). No es asesoramiento jurídico. |

**Las guías por papel** están en [`papeles/`](papeles/) y son genéricas: hablan de papeles, no de cargos. Las reglas de cada órgano dicen qué cargo hace cada papel. Las guías que usan el nombre de los cargos de una organización concreta van con la configuración de su instancia, porque cada organización llama a sus cargos a su manera.
