# Guía de quien opera la instancia

Esta guía es para quien pone en marcha y mantiene la instancia de una organización: el servidor, su configuración y las reglas de cada órgano. Dice qué te toca en la vida de un órgano y de cada asunto, y qué no te toca. Cómo se despliega está en [Desplegar una instancia](../despliegue.md). Los botones de la página están en la [guía de los miembros](../guia-de-miembros.md#quien-opera-la-instancia).

Tu passkey de quien opera está en `operadores`, en la configuración. Con ella preparas y lees, pero no firmas en el órgano: votan y firman sus miembros. Si además eres miembro, firmas con tu passkey de miembro.

## Cuándo te toca

| Cuándo | Qué haces |
|---|---|
| Antes de nada | Despliegas la instancia con la configuración, las reglas de cada órgano y la clave de la instancia. `votaciones-servidor --comprobar` comprueba la configuración sin arrancar y da el SHA-256 de cada fichero de reglas. Da ese SHA-256 a los miembros: es el que cita cada asunto |
| La constitución del órgano | Cada miembro te manda el enlace de su passkey. Lo pones en «Preparar el borrador» con su cargo y si vota, y pulsas «Preparar la constitución». Si las reglas admiten votos fuera de la plataforma, un miembro puede no tener passkey: marcas «No tiene passkey» y escribes su seudónimo. No la firmas: la firma cada miembro |
| Cada asunto, en la deliberación | En «Enviar la propuesta», envías el texto. Si cambia, envía la versión nueva antes de que se abra la votación: se abre sobre la última |
| Siempre | Lees los asuntos y el libro de actas de cada órgano. Si la instancia sella, vigilas que los sellos lleguen a sus calendarios. Haces las copias de seguridad |
| Si la instancia envía avisos por correo | Pones el servidor de correo en la configuración, con su clave en un secreto ([la guía de despliegue](../despliegue.md#los-avisos-por-correo)), y vigilas en el registro del proceso los envíos que fallan. La dirección la pone cada miembro en la página: no se la pidas |
| Si los miembros entran también con la cuenta de la organización | Das de alta la instancia en el proveedor de identidad y pones sus datos en la configuración, con el secreto aparte ([la guía de despliegue](../despliegue.md#entrar-con-la-cuenta-de-la-organización)). Cada miembro enlaza su cuenta desde la página, con su passkey: tú no puedes enlazarla por él. Tú también puedes enlazar la tuya, pero para enviar la propuesta o el borrador tienes que entrar con tu passkey |
| Cuando cambias la clave de la instancia | Sigues los pasos de [la guía de despliegue](../despliegue.md#la-clave-de-la-instancia). Después, quien da fe de cada órgano firma la clave nueva: le das su id por otra vía |
| Una versión nueva | Despliegas por digest y compruebas la instancia ([la guía de despliegue](../despliegue.md#comprobar-la-instancia)) |

## Antes de enviar, comprueba

- **El texto de la propuesta.** Queda fijado en el registro tal cual: lo que se vota es exactamente eso. Tiene que ser el texto acordado para ese asunto, sin datos personales que no deban quedar en el registro.
- **El borrador de la constitución.** Cada seudónimo, con su cargo y si vota, tiene que ser el que te dijo esa persona. Compruébalo por otra vía: después, la constitución solo cambia con un cambio de composición.
- **Los votantes invitados**, si las reglas los admiten (`invitados`). La sección pide una versión posterior a la 0.17.0. El cargo que los añade no puede ser el que da fe de las passkeys: la instancia no arranca con unas reglas así.
- **Las reglas.** Un cambio en un fichero de reglas cambia su SHA-256; lo decide la organización, no tú. Las nuevas valen para los asuntos que se abran después: cada asunto abierto sigue con las que citó al abrirse, hasta el acta (D48). Al arrancar, la instancia escribe en su registro un aviso por cada asunto que sigue con otras reglas. La página que firma también usa en cada asunto las suyas (D49). Una excepción: el cargo que da fe (`credenciales.da_fe`). Su cambio se registra en el órgano, firmado por quien lo tiene hasta entonces (D51). Cuando lo cambias en la configuración, la instancia avisa al arrancar y no abre asuntos en ese órgano hasta que quien da fe lo registra desde la página, en «Cambiar la composición del órgano» ([despliegue](../despliegue.md#cambiar-el-cargo-que-da-fe-d51)). Avísale antes: mientras tanto, nadie abre asuntos en ese órgano.

## Lo que no te toca, y lo que ves

- **No puedes votar ni firmar por nadie.** Cada acto lo firma la passkey de quien lo hace. Si cambias o quitas algo del registro, la verificación lo detecta, y los justificantes y los sellos lo prueban.
- **Las papeletas**, si el órgano vota también en papel, no se suben a la instancia. Las guarda la organización, fuera de la plataforma: acuerda con ella quién y cuánto tiempo antes de poner `voto.fuera_de_la_plataforma` en las reglas.
- **Ves lo que guarda la instancia:** la base de datos, con lo que firma cada seudónimo. Quien termina el cifrado (TLS) delante de la instancia ve también el tráfico. La comprobación de los acuerdos no depende de ti, pero la confidencialidad del voto frente a ti sí. Trata lo que ves como confidencial, y que los miembros sepan quién lo ve.
- **Las direcciones de los avisos** están en la base de los contenidos, y las ve también tu servidor de correo. Úsalas solo para eso. Se borran cuando el miembro quiere, o cuando sale del órgano y no le queda ningún asunto abierto.
- **La cuenta de la organización**, si la usáis, no te dice quién es cada seudónimo: la instancia guarda solo un resumen del identificador de la cuenta. Pero quien administra el proveedor de identidad puede entrar como un miembro que la ha enlazado y leer lo que lee. Que los miembros lo sepan antes de enlazarla.
- **El plazo de conservación** de cada dato lo fija la configuración (`conservacion`), sin valor por defecto: lo decide la organización, no tú. Lo que se borra por su plazo no se recupera.

## Si algo no cuadra

- Si la instancia rechaza algo, la página da el motivo en palabras sencillas. Si un miembro te manda una captura, el motivo está ahí.
- Si un miembro dice que la página no es la publicada, no le pidas que firme: compara el hash que sirve la instancia con `interfaz/SHA256SUMS` de la versión desplegada.
- Si un miembro te pide la página de verificación, envíale el enlace de la release de la versión desplegada, que la lleva desde la siguiente a la v0.12.0 ([de dónde sacarla](../guia-de-miembros.md#de-dónde-sacar-la-página-de-verificación)). Que no dependa de ti es lo que le deja comprobar tu trabajo.
- Si la verificación de un asunto dice que algo no cuadra, no lo arregles a mano en la base de datos: cualquier cambio rompe la cadena. Guarda las copias de seguridad y avisa al órgano.
