# La interfaz

La parte de la plataforma que corre en el navegador del miembro (D20, D30, D31). Tiene dos páginas:
- la **página de verificación sin conexión** (`verificar.html`), que se abre como fichero local;
- la **página que firma con passkey** (`firmar.html`), que sirve la instancia: enseña el acto y su huella antes de pedir la firma (A7) y, después, verifica lo que queda registrado.

## Cómo se hace (D30)

- **JavaScript con los tipos en JSDoc**, sin compilar ni empaquetar. El código de `verificar/` es, byte a byte, el que va en la página.
- **Un solo fichero por página**, con el núcleo en WebAssembly dentro (`crates/wasm`). Su política de seguridad (CSP) solo admite el script y el estilo que lleva. `verificar.html` no se conecta a nada; `firmar.html`, solo a la instancia que la sirve (`connect-src 'self'`).
- **Ninguna dependencia** para construir: Rust y wasm-bindgen, con las versiones fijadas del repositorio, y Python 3 sin bibliotecas.
- `typescript` solo **comprueba los tipos**, en un job del CI con `npm ci --ignore-scripts`. Su salida no entra en la página.

| Fichero | Qué es |
|---|---|
| `verificar/verificacion.js` | La lógica, sin DOM: el informe, qué es cada fichero, el SHA-256 |
| `verificar/pagina.js` | La página: elegir o soltar los ficheros y enseñar el informe |
| `verificar/pagina.html` | La plantilla, con su estilo propio |
| `firmar/firma.js` | La lógica de la página que firma, sin DOM ni red: arma el acto, prepara la petición a la passkey y convierte su respuesta en la firma |
| `firmar/pagina.js` | La página que firma: lee el asunto, enseña el acto y su huella, firma, envía y verifica lo registrado. También crea una passkey y prepara, firma y envía el alta y la baja de una passkey en el órgano |
| `firmar/pagina.html` | Su plantilla, con su estilo propio |
| `estilo.css` | El estilo común de las páginas (D64): colores, tipografía del sistema, paneles, botones y el recorrido de un asunto. `ensamblar.py` lo mete en el estilo de la página que lo pide, en el sitio de `/* ESTILO_COMUN */`. Lo usan las dos páginas y, en el servidor, el libro de actas en HTML (`crates/servidor/src/libro.rs`): si cambia, hay que recompilar el servidor |
| `ensamblar.py` | Junta cada página en un fichero, de forma determinista, y escribe los hashes |
| `construir.sh` | Construye el `.wasm` y las páginas |
| `SHA256SUMS` | Los hashes de lo publicado: el `.wasm` y las dos páginas |
| `tests/` | Las pruebas, con `node --test` |
| `tests/navegador.mjs` | La prueba en navegador: un asunto de principio a fin con Chrome, el servidor y un autenticador virtual de WebAuthn, y la página de verificación al final |
| `jsconfig.json`, `package.json`, `package-lock.json` | Solo para comprobar los tipos |

## Construir y comprobar

```bash
cargo install --locked wasm-bindgen-cli@<versión de wasm-bindgen en Cargo.toml>
interfaz/construir.sh               # target/interfaz: verificar.html, firmar.html, el .wasm y SHA256SUMS; actualiza interfaz/SHA256SUMS
interfaz/construir.sh --comprobar   # falla si lo construido no da los hashes de interfaz/SHA256SUMS
node --test interfaz/tests/*.test.mjs
```

La prueba en navegador va aparte, porque necesita el servidor y Chrome o Chromium (3-4 minutos, por los plazos de un minuto de las reglas). No usa dependencias: habla con Chrome por el protocolo de DevTools con el WebSocket de Node. Cada miembro entra con la passkey que crea en la página. Con el acta escrita, M1 sustituye su passkey, M3 da de alta otra sin entrar, y M1 visa el acta con la nueva; esto, solo en local. A la vez lleva un asunto que no se vota (D46), en el que, solo en local, M3 firma el acuse de lectura (D59), y, solo en local, otro que pasa a sesión: M3 se opone, M1 convoca la sesión desde la página, y a la hora abre y cierra su votación (#31). Para eso, la instancia local usa una copia de las reglas rápidas con un minuto de antelación para convocar, en lugar de 72 horas, con la oposición hasta el cierre de la votación y con el acuse de lectura en `dar_cuenta`. La passkey de quien opera la crea Node: va en `operadores` y se añade al autenticador virtual (`WebAuthn.addCredential`). El CI la lanza en cada cambio del núcleo o de la interfaz.

```bash
cargo build --release -p votaciones-servidor -p votaciones-verificador
D=$(mktemp -d)
SERVIDOR=target/release/votaciones-servidor CHROME=<chrome o chromium> VOTACIONES_NAVEGADOR_SALIDA=$D \
  node interfaz/tests/navegador.mjs
target/release/votaciones-verificar $D/exportacion.json --acta $D/acta.txt --confianza docs/registro/ejemplos/confianza-de-prueba.json \
  --organo $D/organo.json --recibos $D/recibos.json
```

Si cambia la página que firma, hay que recompilar el servidor: lleva `SHA256SUMS` dentro y no sirve una página con otro hash.

Si cambia el núcleo o la interfaz, cambia el hash: se construye y se hace commit de `interfaz/SHA256SUMS` con el cambio. Lo comprueban el hook `pre-push` (si lo que se sube toca `crates/`, `interfaz/`, `Cargo.toml`, `Cargo.lock` o `rust-toolchain.toml`) y el CI, en dos entornos x86_64 distintos: el runner de Ubuntu y el contenedor de abajo. Cada uno compara con el fichero de git por su cuenta: la comprobación no depende de GitHub.

### En otro sistema

El hash publicado es el de una construcción en **`x86_64-unknown-linux-gnu`**. cargo mete el host de rustc en el hash de metadatos de los proc-macros y, a través de ellos, en el de cada crate; por eso Linux arm64 y macOS arm64 dan otro `.wasm`, aunque lleve las mismas rutas dentro. `construir.sh` se niega a construir con otro host.

En cualquier sistema con Docker (en un Mac con Apple Silicon, por emulación), desde un clon limpio:

```bash
git archive HEAD | docker run --rm -i --platform linux/amd64 \
  rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 bash -c '
    set -e; apt-get update -qq && apt-get install -y -qq python3
    mkdir /repo && cd /repo && tar -x && rustup toolchain install
    cargo install --locked wasm-bindgen-cli@$(sed -n "s/^wasm-bindgen = \"=\(.*\)\"$/\1/p" Cargo.toml)
    interfaz/construir.sh --comprobar'
```

El CI usa la misma imagen desde su copia en GHCR (`ghcr.io/asociacionmycelium/espejo/rust`, con el mismo digest), porque Docker Hub limita las descargas sin cuenta (`imagen/espejo.txt`). Con el digest, las dos son la misma imagen.

Para comprobar los tipos en local, sin instalar npm, en un contenedor desechable:

```bash
crates/wasm/construir.sh   # los tipos del pegamento
docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/r" -w /r/interfaz node:26-alpine \
  sh -c 'npm ci --ignore-scripts && ./node_modules/.bin/tsc -p jsconfig.json; rm -rf node_modules'
```

## Usar la página de verificación

1. Descárgala de la release de la versión que quieres (D60), o constrúyela (`interfaz/construir.sh`). Comprueba que el fichero es el publicado: `sha256sum verificar.html`, y compáralo con `interfaz/SHA256SUMS` de esa versión. El workflow `release-paginas` la construye desde la etiqueta y solo la adjunta si da ese hash; `release-prod` no pasa a prod una release sin ella.
2. Ábrelo en el navegador, sin servidor (`file://`). No necesita conexión.
3. Elige, o suelta en la página, la exportación del asunto. Si quieres, también el acta, el fichero de las autoridades de confianza, el registro del órgano, tus recibos y el libro de actas del órgano. Cada fichero va a su sitio por su `formato`. Con el libro, el acta de un asunto cuyo contenido se ha borrado se coteja igual (D52, `--libro`).

La página da el mismo informe que el programa `votaciones-verificar`. Lo que necesita la red (comparar la raíz de Merkle de un sello con su bloque) queda como aviso.

Arriba dice, en palabras sencillas, qué significa el resultado y qué hacer después. Los avisos van en dos grupos, cada tipo con su explicación:
- **piden atención**: una fase sin sello, unas reglas que no se pueden leer, lo que las reglas piden y el registro no recoge, y cualquier aviso que la página no conozca;
- **normales**, plegados: el algoritmo en cuestión (D21), un sello pendiente de su bloque, un contenido borrado por su plazo de conservación y lo que las reglas no cuentan (el voto de un excluido, D69, o una delegación que no vale, D70).

Qué aviso va en cada grupo está en `verificar/verificacion.js` (`CLASES_DE_AVISO`). Si el núcleo da un aviso nuevo, sale en «piden atención» hasta que se le dé su clase.

## La página que firma (D31)

Para quien la usa, sin detalles técnicos: [la guía de los miembros](../docs/guia-de-miembros.md).

WebAuthn ata la firma al origen de la apertura, así que esta página la sirve la instancia, en `/firmar?organo=<órgano>&asunto=<asunto>`. Se configura en la instancia con la página que da `construir.sh`:

```yaml
interfaz:
  firmar: target/interfaz/firmar.html
```

El servidor no arranca si el SHA-256 de ese fichero no es el de `firmar.html` en el `interfaz/SHA256SUMS` de su versión.

### Comprobar que es la publicada

Lo que sirve la instancia lo controla quien la administra. Antes de firmar, compara el hash de lo que te sirve con el publicado:

```bash
curl -s https://<instancia>/firmar | sha256sum      # el SHA-256 de la página que sirve
curl -sI https://<instancia>/firmar | grep -i repr-digest   # el mismo hash, en base64, que dice el servidor (puede faltar: abajo)
grep firmar.html interfaz/SHA256SUMS                # el publicado, en la versión de la instancia
```

Sin línea de órdenes: guarda la página desde el navegador («Guardar como», solo el HTML) y calcula su SHA-256 con cualquier herramienta. La cabecera `Repr-Digest` la pone el servidor: no sustituye a calcular el hash.

Al navegador, la instancia le sirve la página comprimida en brotli o gzip (D56): pesa unos 1,5 MB en lugar de 5,2. Lo que decodifica el navegador es la misma página. Las órdenes de arriba no piden compresión y dan el hash publicado; con `curl --compressed`, el cuerpo decodificado da también el hash publicado. La respuesta comprimida va sin `Repr-Digest`. Detrás de una CDN que pide siempre la página comprimida a la instancia, como alguna lo hace, `Repr-Digest` no llega nunca: lo que cuenta es el hash del cuerpo, la primera orden.

### Qué hace y qué no

- La dirección es `/firmar?organo=…&asunto=…`. Sin asunto, la página constituye el órgano o, si ya está constituido, lleva a un asunto.
- Antes de nada, se entra con la passkey (D34). La instancia da un nonce, y la passkey firma el reto `H("votaciones/v1/sesion", nonce)`, que calcula el núcleo: no es nunca la huella de un acto (A14). Entra quien está en la composición del órgano, en el borrador de su constitución o en `operadores` de la configuración. La sesión dura 8 horas. El navegador recuerda el id de cada passkey creada o usada aquí, con su seudónimo, para elegir con cuál se entra; sin ninguna, vale cualquier passkey de este sitio.
- Si la instancia lo configura, se entra también con la cuenta de la organización, por OpenID Connect (D66). La página pide la dirección del proveedor y navega a ella; la instancia hace lo demás y vuelve con `?oidc=…`, que la página explica y quita de la dirección. Con esa sesión se lee y se envían actos firmados; lo demás pide la passkey. Para enlazar la cuenta se usa la passkey otra vez. Si se había abierto un enlace con fragmento (D40), espera en `sessionStorage` hasta la vuelta: no sale hacia la instancia ni hacia el proveedor.
- **Por papeles** (#25). Sin sesión, la página enseña arriba «¿Es tu primera vez? Crea tu passkey», con la ayuda del seudónimo (dónde aparece, que no se cambia después de la constitución y que no lleve el nombre real ni el cargo). Al entrar, «Lo que te toca» dice lo de quien ha entrado, según su cargo en la composición y las reglas: firmar la constitución, votar u oponerse, levantar o visar el acta (`reglas.acta` de `GET /v1/organos/{organo}`), dar fe de las passkeys, o, a quien opera, el borrador y la propuesta. Quien firma es quien ha entrado. Los actos que le tocan van a la vista (el voto; la oposición mientras el asunto va por escrito; la asistencia y la retirada con una convocatoria; el acta para quien la levanta o la visa) y los demás, plegados en «Otros actos»: ninguno desaparece. Quien opera sin ser miembro no ve los formularios de firmar ni de abrir. Las passkeys del órgano, lo que te han mandado y la guía del hash van al final, en «Otras cosas». Esto ordena la página; no da ni quita permisos, que siguen en la instancia y en el verificador. La firma del acta solo ofrece el papel que las reglas dan al cargo de quien firma (`papelesDelActa`, R9, #39): la instancia rechaza el otro, porque el nivel 2 del verificador lo da como fallo. Dentro de un asunto, la página usa las reglas que citó al abrirse, que son con las que la instancia lo juzga (D48, D49, #41): las lee de `GET /v1/organos/{organo}/asuntos/{asunto}/reglas`, con la misma forma que las de `GET /v1/organos/{organo}`. Fuera de un asunto (constituir, abrir uno nuevo), y para quién da fe de las passkeys, siguen las de la configuración.
- **El asunto de un vistazo** (D64, #63). Dentro de un asunto, arriba van su título y su recorrido: deliberación, votación y acta; sin votación si no se vota (D46), y con la reunión si va en sesión. Cada tramo está hecho, es el de ahora (con su plazo y cuánto queda) o falta (`recorridoDelAsunto`). Debajo, en dos columnas (una en el móvil): a un lado, el bloque de firmar, destacado y con lo más urgente en el título si a quien ha entrado le queda algo por firmar (`actosPendientes`), la sesión y la propuesta; al otro, «Lo que te toca», «Cómo va» (`comoVaElAsunto`: cuenta quién ha votado, asistido, acusado o firmado el acta, sin decir cómo vota nadie con la votación abierta), «Lo que ha pasado» (`historiaDelAsunto`), las novedades, las descargas y el libro de actas. Todo sale del registro del asunto y de sus reglas: la instancia no dice en qué momento está.
- Al entrar, si el órgano está constituido, la página enseña lo nuevo en el registro del órgano desde la última visita (A8). La última visita la guarda el navegador, no la instancia.
- Quien opera la instancia sube el borrador de la constitución y envía la propuesta, mientras no haya herramienta de deliberación. Sin su sesión, la página no enseña esos formularios, y la instancia los rechaza.
- Si el órgano no está constituido (D33), quien opera prepara el borrador de la constitución con un formulario: la composición (lo que ha mandado cada miembro desde «Crea tu passkey», con su cargo y si vota) y la clave de la instancia, que da `GET /v1/organos/{organo}`. Lo sube sin firmarlo. Cada miembro entra después, cuando quiere, elige su seudónimo y firma el borrador con su passkey. Con la última firma, el órgano queda constituido.
- Lee la exportación del asunto y arma el acto con el núcleo: la apertura y la cabeza del registro, el miembro y la fecha, y los campos de cada acto. Para un voto enseña el texto que se vota y comprueba su SHA-256; para el acta, el texto del acta y su SHA-256 calculado en la página.
- Enseña el acto entero y su huella. La huella es el `challenge` de la passkey: si el navegador firmara otra cosa, la página no la envía.
- Después de enviarlo, vuelve a leer la exportación y el registro del órgano, los verifica con el núcleo, con el recibo que ha dado la instancia (paso 11), y busca el acto por su huella.
- Guarda el recibo de cada acto en el navegador (`localStorage`), por órgano y asunto. Si el navegador no deja, lo dice, y el recibo queda en la página hasta que se cierra.
- Si el asunto no está abierto, quien lo abre lo hace con un formulario: título, tipo de asunto y las fechas de la deliberación y de la votación (con los plazos mínimos de las reglas). La apertura cita la última posición del registro del órgano, y el censo es su composición, tal cual. Las reglas y la instancia las da `GET /v1/organos/{organo}`; la página calcula el SHA-256 de las reglas. El formulario arma aperturas por procedimiento escrito. Otra apertura, y cualquier acto que la página no arma, se pega en JSON: la página lo enseña igual antes de firmarlo.
- **Las passkeys del órgano** (D37, D38). Con el órgano constituido, la página prepara el alta y la baja de una passkey. Viajan como un paquete `{"acto", "firmas"}`, el mismo cuerpo que recibe `POST /v1/organos/{organo}/credenciales`. Quien prepara el paquete, quien firma y quien lo envía pueden ser personas distintas: el paquete viaja en un enlace a la página (D40), por el canal que usen, y quien lo abre lo ve en su página. También se puede pegar el enlace o el JSON. Las firmas van siempre en el orden de D37, se firme en el orden que se firme. La página enseña quién ha firmado y qué firma falta, y solo ofrece los papeles en los que puede firmar quien ha entrado. Hay tres casos:
  - **Añadir o sustituir una passkey**, con una passkey activa para entrar. El miembro crea la nueva en «Añadir una passkey mía» y firma el alta con ella. Quien da fe (`credenciales.da_fe` de las reglas, que da `GET /v1/organos/{organo}`) abre el enlace, la firma y la envía. Para sustituir, el miembro entra después con la nueva y da de baja la vieja, firmada con la nueva.
  - **Ha perdido su única passkey.** Crea otra en «Crea tu passkey», sin entrar, y la manda a quien da fe. Quien da fe prepara el alta en «Alta de la passkey de otro miembro» y se la manda. El miembro la firma sin entrar, con la passkey nueva, en «Firmar o enviar un alta o una baja que te han mandado», y se la devuelve. Quien da fe la firma y la envía. Sin sesión, la página solo firma: no envía nada a la instancia.
  - **Dar de baja una passkey** (perdida, robada o sustituida). La firma quien da fe, o el propio miembro con otra passkey suya, nunca con la que se quita. Quien da fe puede dar de baja la de cualquiera.

  Después de enviar, la página vuelve a leer el registro del órgano, lo verifica con el núcleo (`verificarOrgano`, con el cargo que da fe) y busca el acto por su huella. En un asunto abierto, la página firma con las passkeys del censo más las altas y menos las bajas que la instancia ha copiado al asunto. «Desde tu última visita» dice cada alta y cada baja, para que un miembro note un alta que no hizo.
- **La composición del órgano y la clave de la instancia** (D42, D43, D44). Quien da fe prepara en «Cambiar la composición del órgano» una lista de cambios (entra, sale, cambia de cargo o de voto, y, si las reglas de la instancia dicen otro cargo que da fe que el registro del órgano, `{da_fe, antes}`, D51: `cargoQueDaFePorRegistrar`, con `da_fe_vigente` de `GET /v1/organos/{organo}`) y, si la instancia tiene una clave que el órgano no ha firmado (`clave_vigente` distinta de `clave_instancia` en `GET /v1/organos/{organo}`), la rotación en «Firmar la clave nueva de la instancia». Viajan en el mismo paquete y van a `POST /v1/organos/{organo}/registro`; las altas y bajas siguen en `…/credenciales`. Quien entra firma el cambio sin entrar, con su passkey nueva (papel `entra:<seudónimo>`), y las firmas van en el orden de D42: los que entran y al final quien da fe. Quien sale del órgano sigue entrando para los asuntos abiertos en cuyo censo está: la sesión (`GET /v1/sesion`) los da en `asuntos`, con `salio`, y la página los enlaza. Dentro de un asunto, el cargo y el voto de quien ha entrado salen del censo de su apertura, no de la composición de hoy.
- «Crea tu passkey» da el seudónimo con su credencial pública (ES256), `{"miembro": …, "credencial": …}`, en un enlace para mandarlo a quien prepara la constitución, o a quien da fe para un alta o para entrar en el órgano. Si lo abre quien prepara la constitución, la página lo pone en una fila libre; si lo abre quien da fe, en «Alta de la passkey de otro miembro» o, si el seudónimo no está en el órgano, en «Cambiar la composición del órgano». También se puede pegar el enlace o el JSON en la fila de ese miembro.
- **Los enlaces** (D40) son `/firmar?organo=…#envio=…` o `#paquete=…`, con el JSON en base64url en el fragmento. El navegador no manda el fragmento a la instancia. Al abrir el enlace, la página lo lee, lo quita de la dirección (`history.replaceState`) y lo trata igual que lo pegado: lo comprueba y enseña qué es antes de firmar nada. Un enlace de otra instancia o de otro órgano se rechaza. Donde el navegador sabe compartir (`navigator.share`, sobre todo en el móvil), hay un botón «Compartir». La passkey es descubrible (`residentKey: "required"`), para entrar desde otro navegador. La de quien opera sale igual, y su `credencial` va en `operadores`.
- Antes de firmar, la página dice en una frase qué se firma, con las fechas en la hora local y en UTC. El acto entero y su huella van debajo, plegados.
- Si la instancia rechaza el acto, o la passkey no firma, la página dice por qué en palabras sencillas. Lo que respondió la instancia queda plegado debajo.
- Los botones de descarga (el asunto, que es la exportación; el acta; quién forma el órgano, que es el registro del órgano; y los justificantes, que son los recibos) bajan los ficheros para verificar sin la instancia. La página de verificación sin conexión los lee todos, igual que `votaciones-verificar` (`--organo`, `--recibos`).
- No protege de una página cambiada: eso se comprueba con el hash, y se detecta después en el registro y con la página de verificación sin conexión, que no sirve la instancia.
