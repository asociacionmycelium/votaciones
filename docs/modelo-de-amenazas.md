# Modelo de amenazas de la capa de procedimiento y sellado

Qué puede salir mal, quién podría provocarlo y qué lo impide o lo detecta. Se aplica a la capa de procedimiento y sellado (D4): las piezas, el [registro](registro/README.md) y la verificación. Las decisiones que salen de aquí son D14 a D19 y D21, en [`decisiones.md`](decisiones.md). Lo que dice de los votos fuera de la plataforma (A12, M9 y M10) es de D68, y lo de los votantes invitados (M12), de D72 y D74: lo aplican los verificadores, la instancia y la página que firma.

La idea de partida: **el servidor no es de confianza para la integridad.** Quien lo administra puede leer y cambiar todo lo que guarda. Puede ser también un miembro del órgano. El diseño no intenta impedirle que toque los datos: hace que lo que toque se note.

## 1. Qué se protege

| Qué | Por qué importa | Requisitos |
|---|---|---|
| **La validez del acuerdo** según las reglas del órgano | Un acuerdo que no cumple sus reglas no vale, aunque el registro esté intacto | R1–R9 |
| **La autoría de cada acto**: apertura, oposición, conflicto, voto y firma del acta | Nadie puede votar ni oponerse en nombre de otra persona | R10, R11 |
| **La integridad y el orden del registro** | Lo que pasó no se puede reescribir sin que se note | R11, R12, R14 |
| **Que no salgan datos personales** de la plataforma, y que se puedan borrar | Un dato personal, o su hash, en una cadena pública no se puede borrar | R12, R17, D6 |
| **La disponibilidad del libro de actas** | El acta y su prueba tienen que existir cuando se necesiten | R13, R15, R16 |

**Supuestos.** El modelo da por buenos:
- SHA-256, RSA, ECDSA con P-384 y ML-DSA. ECDSA con P-256 y EdDSA están en cuestión desde el 02/12/2026 (K5, D21);
- Bitcoin, como base de OpenTimestamps;
- el dispositivo y el navegador de cada miembro, y su aplicación de firma.

Si uno de ellos falla, fallan las garantías que dependen de él. También supone que **algún miembro verifica**: una prueba que nadie comprueba no protege.

## 2. Piezas y fronteras de confianza

```mermaid
flowchart LR
  subgraph Miembro["Dispositivo del miembro"]
    UI["Interfaz propia"]
    APP["Aplicación de firma<br/>(certificado)"]
  end
  subgraph Servidor["Servidor de la instancia (no es de confianza para la integridad)"]
    API["API de la capa"]
    MOTOR["Motor de reglas"]
    REG[("Registro del órgano<br/>y de cada asunto")]
    ADA["Adaptador de deliberación"]
    SEL["Sellador"]
    EXP["Exportación"]
  end
  DEL["Herramienta de deliberación"]
  OTS["OpenTimestamps<br/>y prestador RFC 3161"]
  AV["Canal de avisos (correo)"]
  VER["Verificador independiente<br/>(mismo motor de reglas)"]

  UI -- "acto firmado" --> API
  APP -. "firma CMS" .-> UI
  API -- "recibo firmado" --> UI
  API --> MOTOR
  API --> REG
  ADA -- "solo lectura" --> DEL
  ADA --> REG
  SEL -- "solo el compromiso c" --> OTS
  REG --> SEL
  REG --> EXP
  API -- "aviso de cada entrada<br/>del registro del órgano" --> AV
  EXP --> VER
```

| Pieza | Dónde corre | Qué hace | Confianza |
|---|---|---|---|
| **Interfaz propia** | Navegador del miembro | Enseña el acto antes de firmarlo y pide la firma: con passkey, al navegador; con certificado, a la aplicación de firma. Enseña al miembro sus credenciales del censo y las entradas nuevas del registro del órgano. Guarda los recibos | La sirve el servidor: ver A7 |
| **API de la capa** | Servidor | Recibe los actos firmados, los comprueba con el motor de reglas, los añade al registro y devuelve un recibo firmado con la clave de la instancia (D17) | No es de confianza |
| **Motor de reglas** | Una biblioteca pura, sin entrada ni salida | Valida la configuración (también la comprobación semántica), dice qué se puede hacer en cada fase y calcula el quórum, la mayoría y el empate | Es la misma biblioteca en la capa y en el verificador (D14) |
| **Registros** | Servidor | El registro del órgano (D15) y el de cada asunto (D11). Los contenidos y sus nonces se guardan aparte de las cabeceras (D19) | No son de confianza: se verifican |
| **Adaptador de deliberación** | Servidor | Lee la herramienta de deliberación cada cierto tiempo, sin escribir en ella (D10) | La herramienta es una fuente no fiable |
| **Sellador** | Servidor y servicios de fuera | Envía el compromiso `c` a OpenTimestamps y, si la instancia lo configura, a un prestador RFC 3161. Guarda las pruebas y las completa cuando se confirman (D13) | Los servicios de fuera solo reciben `c` |
| **Exportación** | Servidor | Un JSON por asunto y otro del registro del órgano (R16) | Se verifica |
| **Verificador** | El ordenador de quien verifica, sin la plataforma | Nivel 1 (integridad) y nivel 2 (resultado, con el motor de reglas) | Código abierto, con versión publicada |
| **Avisos** | El correo, si la instancia lo configura (D65) | Avisa a cada miembro que ha puesto su dirección de cada entrada del registro del órgano (un asunto abierto, el alta o la baja de una credencial, un cambio de composición) y de los momentos de un asunto en que alguien tiene que actuar | Los envía el servidor: los puede suprimir (A8) |

## 3. Actores y amenazas

Cada tabla dice la amenaza, lo que la impide o la detecta y lo que queda.

### Quien administra el servidor

Puede ser también miembro del órgano. Un atacante que se haga con el servidor está en el mismo caso.

| Id | Amenaza | Qué la impide o la detecta | Qué queda |
|---|---|---|---|
| A1 | Fabricar un acto o cambiarlo | La firma de quien actúa sobre el acto (D12); paso 4 de la [verificación](registro/README.md#verificación-r14) | Nada, salvo que robe una credencial (K2) o que el algoritmo de la firma deje de ser seguro (K5) |
| A2 | Omitir un acto que recibió, como una oposición en plazo, un voto o una asistencia | El recibo firmado por la instancia (D17): quien actuó prueba que el servidor aceptó el acto, en qué entrada y a qué hora. Un cierre que deja fuera votos del registro se detecta (paso 6 de la verificación) | Quien no guarda el recibo solo tiene su firma, que no prueba la recepción ni la hora. Si el servidor no acepta el acto, no hay recibo, y el miembro lo sabe en el momento |
| A3 | Rehacer las entradas sin firma: las lecturas de la deliberación, la apertura de la votación, el cierre y el acta | La cabeza que vio quien firma en cada acto (D18); el sello en cada fase (D13); la firma del acta sobre su SHA-256, con la línea «Integridad» | Lo que se añade después de la última firma y antes del sello siguiente. Una lectura mal hecha desde el principio: se contrasta con la herramienta mientras exista |
| A4 | Enseñar historias distintas a miembros distintos (bifurcación) | Dos recibos con el mismo número y cabezas distintas son una prueba firmada por la instancia. Los actos cuyas cabezas no caben en una sola cadena. Los sellos | Hay que juntar los recibos o las exportaciones de varios miembros para verlo |
| A5 | Ocultar un asunto entero | El registro del órgano, con los asuntos numerados uno tras otro y sellado en cada entrada (D15). El aviso de cada apertura, por correo a quien ha puesto su dirección (D65) y a todos al entrar (D34) | Que además suprima los avisos (A8) y nadie consulte el registro del órgano |
| A6 | Colar una credencial en el censo para firmar en nombre de un miembro, o un miembro entero | El alta con doble firma: la credencial nueva y el cargo de `credenciales.da_fe` (D16). Un miembro nuevo entra con la misma doble firma: la suya con su primera credencial y la de quien da fe (D42). El aviso, por correo (D65) y al entrar (D34). La interfaz enseña a cada miembro sus credenciales. El verificador cuadra el censo de cada asunto con el registro del órgano | Que el cargo que da fe colabore (M5) |
| A7 | Enseñar un acto en la interfaz y hacer firmar otro con passkey | Con certificado, la aplicación de firma enseña el JSON que se firma. Después: el recibo, el acta y el verificador enseñan el acto que se registró | **Es el riesgo principal que queda.** La interfaz la sirve el mismo servidor, y el navegador no enseña lo que firma una passkey. Para la sesión del stack: una interfaz que se pueda verificar (§5) |
| A8 | Suprimir o falsear los avisos | La interfaz enseña al entrar las entradas del registro del órgano desde la última visita, que guarda el navegador y no el servidor (D34). El correo recuerda que se puede entrar por la dirección de siempre, y la passkey no firma en otro origen (E2, D65) | El aviso lo envía el servidor: no es una garantía independiente, solo dificulta. Un miembro sin dirección puesta no recibe correos; los demás miembros ven quién no la tiene |
| A9 | No sellar, o sellar tarde | El verificador avisa de un sello que falta. Las cabezas vistas siguen atando la historia a las firmas | Sin sello, la fecha solo la dicen las firmas y los recibos |
| A10 | Leer los datos personales: los votos nominales, los comentarios, el censo | No es integridad, es confidencialidad frente a quien aloja la plataforma. La minimización y el borrado (R17, D19). La organización documenta el tratamiento ([marco legal UE](marco-legal/ue.md), §4) | Quien administra ve lo que la plataforma guarda |
| A11 | Borrar todo o no dar la exportación | Los miembros guardan las exportaciones y las actas (R16). El acta va al libro de actas | La disponibilidad depende de las copias que haya fuera del servidor |
| A12 | Inflar o rebajar el quórum de una sesión | Cada asistente firma su asistencia, y su retirada si se va (D23). El nivel 2 cuenta los presentes de cada ronda con esas firmas. Quitar una asistencia es omitir un acto (A2) | Quien se va sin firmar su retirada sigue contando como presente. El acta lo puede recoger. Si las reglas admiten registrar asistencias (D68), las de quien no firma dependen de dos cargos (M9) |
| A13 | Cambiar las fechas de las entradas para cumplir un plazo, como la deliberación mínima o la antelación de la convocatoria | Los sellos (D13) y los recibos (D17) acotan cada fecha. Los actos firmados llevan la suya | Entre dos sellos, la fecha de una entrada la dice el servidor |
| A14 | Usar el inicio de sesión para conseguir la firma de un acto: mandar como reto la huella de un voto que el miembro no ha visto | El reto de inicio de sesión lleva su propia etiqueta (`votaciones/v1/sesion`) y lo calcula la página con el núcleo: nunca es la huella de un acto (D34) | Una página que no sea la publicada, como en A7 |

### Un miembro deshonesto

| Id | Amenaza | Qué la impide o la detecta | Qué queda |
|---|---|---|---|
| M1 | Votar dos veces, o fuera de plazo | Cuenta un solo voto de cada miembro en la ronda (R7, D67): si las reglas no permiten cambiarlo, la instancia rechaza el segundo y cuenta el primero; si lo permiten, el último. El orden es el de la cadena. El motor de reglas rechaza los actos fuera de plazo. El nivel 2 recalcula el cierre | — |
| M2 | Votar sin derecho, o estando excluido por conflicto | El censo dice quién tiene voto. Las exclusiones salen de los actos `conflicto` firmados. La instancia rechaza el voto de quien ya lo ha declarado, y no cuenta el que emitió antes (D69). El nivel 1 comprueba el recuento, y el nivel 2, el resultado | — |
| M3 | Reutilizar una firma en otro asunto, en otra ronda o para otro texto | El acto lleva el asunto, la apertura, la ronda, el texto y la cabeza (D12, D18) | — |
| M4 | Negar su propio voto | Lo firmó con su credencial | Que alegue el robo de la credencial (K2) |
| M5 | Que el cargo que da fe dé de alta una credencial falsa para otro miembro | La credencial nueva también firma el alta, pero quien la crea la tiene. Por eso el aviso a todos y el censo que ve cada miembro antes de firmar | Que además se supriman los avisos y el miembro afectado no mire. La organización puede elegir para `da_fe` un cargo que no sea quien administra |
| M6 | Que quien abre un asunto ponga un censo que no es el del órgano | El verificador cuadra el censo con el registro del órgano en el punto que cita la apertura (D15, D16) | — |
| M7 | Abusar del procedimiento, con oposiciones o conflictos para bloquear | No es técnico: lo deciden las reglas del órgano (R1, R5) | — |
| M8 | Firmar la asistencia sin estar en la sesión, o desde fuera en una sesión presencial | No es técnico: la plataforma prueba quién firma, no dónde está. Lo ven los demás asistentes, y el acta lo recoge | Lo que no se ve en la sesión |
| M9 | Registrar un voto, una asistencia, una retirada o un conflicto que no fueron así, en una sesión que admite votos fuera de la plataforma (D68) | Firman dos miembros distintos, con dos cargos distintos, y los dos responden. Si el titular firma su voto, cuenta el suyo, y la retirada y el conflicto registrados por otros no se lo quitan. El acta dice qué votos se registraron y quién lo hizo. El verificador avisa, y pide atención si uno contradice a un voto firmado | Que los dos cargos se pongan de acuerdo. Quien no tiene credencial no puede entrar a ver qué se registró a su nombre: depende del acta, de quienes estaban en la sala y de las papeletas, que guarda la organización |
| M10 | Meter en el censo a un miembro inventado, sin credencial, para registrar después su voto o cambiar el quórum (D68) | En la constitución lo firman todos los que tienen credencial; después, quien da fe, y se avisa a todos (D65). El verificador dice cuántos miembros no tienen credencial. Su voto pide además las dos firmas de M9 | Que quien da fe colabore con los dos cargos, o que sea uno de ellos: las reglas pueden darle el alta y el voto a personas distintas. Solo por estar en el censo ya cambia la base del quórum |
| M11 | Votar en nombre de otro sin su permiso (D71) | El voto cita la delegación, que firmó quien delega, y el verificador comprueba que es suya, en quien vota y que vale en esa ronda (D70). Si el titular firma su voto, cuenta el suyo | Que el representante no vote lo que acordaron: la delegación no lleva instrucciones. Quien delegó ve en el registro qué se votó en su nombre, y puede firmar su voto antes del cierre |
| M12 | Inventar invitados, o traerlos a propósito, para ganar una votación o llegar al quórum (D72) | Hacen falta dos miembros con dos cargos distintos: uno da fe de la credencial y el otro los añade al abrir el asunto, y tampoco da fe después de otra credencial suya (D74). Las reglas dicen en qué tipos de asunto y cuántos como máximo. La invitación queda en el registro del órgano antes de que se pueda abrir un asunto con ella, y se avisa a todos (D65). El acta los nombra aparte, y el verificador dice cuántos hay | Que los dos cargos se pongan de acuerdo. A quién es justo invitar no es técnico: lo decide la organización |

### La herramienta de deliberación

| Id | Amenaza | Qué la impide o la detecta | Qué queda |
|---|---|---|---|
| H1 | Cambiar un texto o un comentario ya leído | La capa guarda una copia con hash de lo que lee. El texto que se vota se fija en la capa (D10) | — |
| H2 | Cambiar algo entre dos consultas | — | Lo que la capa no ve no está en el registro ([prueba de Loomio](investigacion/loomio.md), «Riesgos») |
| H3 | Dejar de estar disponible | Lo ya leído está en el registro | Lo que no se leyó se pierde |

### Los servicios de sellado

| Id | Amenaza | Qué la impide o la detecta | Qué queda |
|---|---|---|---|
| S1 | Un servicio caído | El sellador reintenta. El verificador avisa de la fase sin sello. Las cabezas vistas siguen atando la historia | Hasta que se sella, la fecha depende de las firmas y los recibos |
| S2 | Un servicio que guarda o publica lo que recibe | Solo recibe `c`, un compromiso con un nonce que no sale de la plataforma (D6, D13) | — |
| S3 | Una prueba falsa | `ots verify` contra Bitcoin y `openssl ts -verify` contra el certificado del prestador | — |

### Claves y valores secretos

| Id | Amenaza | Qué la impide o la detecta | Qué queda |
|---|---|---|---|
| K1 | Un miembro pierde su passkey | Firma con otra credencial suya, o pide un alta nueva (D16). Conviene que cada miembro tenga dos | Nada: en un asunto ya abierto, la credencial nueva vale desde la entrada `credencial` que copia su alta (D25) |
| K2 | Roban una passkey o un certificado | La baja en el registro del órgano (D16), copiada a cada asunto abierto (D25). Los actos firmados con esa credencial después de la baja no valen. El verificador comprueba que el asunto tiene la copia de cada alta y cada baja posterior a su apertura, así que el servidor no puede guardar la baja y dejar que la credencial siga firmando en un asunto (D37). Vale también para quien ya salió del órgano o dejó de estar invitado y sigue en un asunto abierto (D75) | Los actos firmados antes de la baja. La fecha de la baja la fija el registro del órgano |
| K3 | Se filtra la clave de la instancia | Una entrada `clave_instancia` la rota, con la firma de quien da fe (D43). Los recibos con la clave anterior y fecha posterior no valen. Si se rota por `compromiso`, el verificador avisa de cada recibo firmado con ella | Recibos falsos con fecha anterior a la rotación |
| K4 | Se pierden los nonces de los contenidos | Copias de seguridad. Perderlos equivale a borrar el contenido: el verificador lo avisa | — |
| K5 | Un algoritmo de firma deja de ser seguro. Hoy están en cuestión las curvas de 256 bits, con las que firman casi todas las passkeys (ES256) | El sello de cada fase (D13) solo depende de SHA-256: lo firmado y sellado antes conserva su prueba de fecha. Los recibos con ML-DSA (D21). La firma con certificado como alternativa. La instancia elige qué algoritmos acepta, y el verificador avisa de cada firma hecha con un algoritmo en cuestión | Hasta que haya passkeys con ML-DSA, quien tenga la clave pública de un miembro podría falsificar sus firmas si el algoritmo cae. La clave pública está en el censo, así que la tiene también quien administra. Lo más expuesto es lo firmado después del último sello |

### Un atacante de fuera

| Id | Amenaza | Qué la impide o la detecta | Qué queda |
|---|---|---|---|
| E1 | Hacerse con el servidor | Es el caso de quien lo administra (A1–A11) | — |
| E2 | Suplantar la web para conseguir una firma | La passkey está atada al origen (WebAuthn), y el verificador comprueba el origen de la apertura | Una firma con certificado no está atada a un origen. Firma un JSON que dice su asunto, y la persona tiene que leerlo |
| E3 | Interceptar las comunicaciones | TLS. Las firmas no dependen del transporte | — |
| E4 | Leer los votos o pedir las rutas de la capa sin ser miembro | El inicio de sesión con passkey, o con la cuenta que el miembro enlazó a su passkey (D66), y los permisos de cada ruta, calculados con el registro (D34) por el `id` y la clave de la passkey: una con el `id` de otra persona no da sus permisos. La cookie con `SameSite=Strict` y la comprobación de `Origin` | Quien robe una sesión la usa hasta que caduca, a las 8 horas, o hasta que su dueño sale |
| E5 | Dejar a los miembros sin entrar pidiendo retos de inicio de sesión sin parar | Pedir un reto no guarda nada: lleva su caducidad y un HMAC con una clave que solo tiene el proceso, y solo se apunta como gastado cuando entra una passkey que la instancia conoce (D62). No hay un tope que llenar | Una avalancha de peticiones gasta CPU y red. La frena el proxy de delante, con un límite por IP ([guía de despliegue](despliegue.md#el-proxy-de-delante)) |
| E6 | Entrar como un miembro desde el proveedor de identidad de la organización (D66): quien lo administra, o quien se hace con la cuenta de un miembro | Es opcional en la instancia y para cada miembro: solo vale si enlaza su cuenta, usando su passkey en ese momento: con una sesión abierta que encuentra otra persona no se puede. Con la cuenta no se firma nada, y lo que la instancia hace sin una firma pide la passkey. Ningún rol del proveedor da permisos. La baja de la passkey corta también esta entrada | Leer lo que lee ese miembro, también los votos nominales y la dirección de sus avisos. Con la cuenta se pueden enviar actos ya firmados, que valen por su firma |

## 4. Riesgos que se aceptan

- **La interfaz que engaña con una passkey (A7).** Quien firma con passkey confía en lo que le enseña la página que sirve la instancia. Puede comprobar su hash contra el publicado (D31), y lo que se registra se puede verificar después, pero nada impide que una página cambiada pida una firma. La firma con certificado no tiene este riesgo.
- **Las passkeys con curvas de 256 bits (K5).** Mientras los autenticadores no ofrezcan ML-DSA, se aceptan con aviso. Quien quiera otra garantía firma con un certificado cuyo algoritmo no esté en cuestión.
- **Los avisos los envía el servidor (A8).** Dificultan ocultar algo, pero no son una garantía independiente.
- **Lo que no se lee de la deliberación (H2, A3).** La deliberación es una fuente de solo lectura. Lo que la capa no lee no queda probado.
- **La confidencialidad frente a quien aloja (A10).** La plataforma minimiza y borra, pero no cifra frente a su propio administrador.
- **El proveedor de identidad (E6).** Quien lo administra puede leer como cualquier miembro que haya enlazado su cuenta. La organización lo configura sabiéndolo, y cada miembro decide si enlaza la suya.
- **La sesión (A12, A13, M8).** La plataforma prueba quién firmó su asistencia, no que estuviera en la sala ni que se quedara: quien se va sin firmar su retirada sigue contando. Tampoco prueba que la convocatoria llegó por los canales que piden las reglas. Las fechas de los plazos son las del servidor, acotadas por los sellos.
- **Los votos fuera de la plataforma (M9, M10; D68).** Los comprueban los verificadores y la instancia. Si las reglas los admiten, el voto de quien no firma vale lo que valgan los dos cargos que lo registran y lo confirman. La plataforma dice cuáles son, cuántos y quién responde de ellos, pero no prueba que esa persona votara así. Cada órgano lo admite sabiéndolo.
- **Hace falta que alguien verifique.** Las garantías son de detección: si nadie junta recibos ni pasa el verificador, nadie nota la manipulación.

## 5. Para la sesión del stack

Lo que este modelo pide a la implementación:
- **Una interfaz que se pueda verificar (A7).** Por ejemplo, un paquete publicado con su hash, que se pueda construir de forma reproducible. La interfaz recalcula la huella del acto que se va a firmar y la enseña. Empezado: el WebAssembly del núcleo calcula esa huella (`huellaActo`). La página de verificación sin conexión lleva ese WebAssembly en un solo fichero, con una CSP que no la deja conectarse a nada, y su hash está en git (`interfaz/SHA256SUMS`). Cualquiera la reconstruye y compara en `x86_64-unknown-linux-gnu`, o en un contenedor si su sistema es otro, y el CI lo hace en dos entornos (D30). La interfaz que firma la sirve la propia instancia, porque WebAuthn ata la firma al origen (D31): es una página reproducible con su hash en git, que el servidor solo sirve si coincide con el de su versión, que enseña el acto y su huella antes de firmar y verifica en local lo que queda registrado. Es detección, no prevención: quien administra puede servir otra página, pero se comprueba con el hash publicado y deja rastro en el registro. Una extensión que compare cada carga con el hash queda para más adelante.
- **Una credencial nueva en un asunto ya abierto (K1).** Decidido en D25: la capa copia el alta y la baja al asunto, en una entrada `credencial`. Se implementa con el registro del órgano.
- **Dónde se guardan los nonces y la clave de la instancia** (K3, K4, D19). Decidido en D24: los contenidos y sus nonces, aparte de las cabeceras; la clave, en un fichero aparte de las dos bases de datos. Las copias de seguridad de los contenidos tienen que caducar con su plazo, o el borrado no es real.
- **Los avisos**: el canal, y lo que la interfaz enseña al entrar (A8). Decidido en D34 (la página enseña al entrar las entradas nuevas del registro del órgano) y en D65 (el correo).
- **El motor de reglas como biblioteca pura**, la misma en la capa y en el verificador (D14), y un verificador que funcione sin la plataforma. Empezado en Rust (D20): el motor valida la configuración y calcula el resultado (D22), y el verificador hace los niveles 1 y 2, con los plazos (D23).
- **Los algoritmos (K5, D21)**: la configuración de los algoritmos que acepta la instancia, y la biblioteca de ML-DSA para los recibos y para las passkeys que lo ofrezcan.
