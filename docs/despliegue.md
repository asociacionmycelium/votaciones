# Desplegar una instancia

Cómo se pone en marcha una instancia con la imagen del servidor (D35). Esta guía es genérica: el sitio, el dominio y la configuración de cada organización son de su instancia, no de este repositorio.

## La imagen

`ghcr.io/asociacionmycelium/votaciones-servidor:sha-<7>`, con una etiqueta por cada commit de `main` que cambia el servidor o la interfaz, para `linux/amd64` y `linux/arm64`. Se despliega **por digest**, no por etiqueta. El mismo digest pasa de un entorno al siguiente.

Lleva solo dos cosas, sobre una imagen base distroless, sin shell ni gestor de paquetes, y con el usuario `nonroot` (uid 65532):

- `/usr/local/bin/votaciones-servidor`, el programa;
- `/usr/share/votaciones/firmar.html`, la página que firma (D31).

La construcción falla si la página no da el hash de `interfaz/SHA256SUMS`, y el servidor tampoco la sirve si no lo da. La sirve en `/firmar`, y la raíz de la instancia (`/`) lleva a ella con un 303 (D64).

Se construye desde la raíz del repositorio:

```bash
docker buildx build --platform linux/amd64 --load -t votaciones-servidor:prueba -f imagen/Dockerfile .
imagen/probar.sh votaciones-servidor:prueba   # la prueba de humo, la misma que en el CI
```

## Lo que se monta

| Ruta | Qué | Cómo |
|---|---|---|
| `/config/instancia.yaml` | La configuración (D24). Un ejemplo: `crates/servidor/ejemplos/instancia-en-contenedor.yaml` | Solo lectura |
| `/config/reglas/` | Las reglas de cada órgano (D9), que cita la configuración | Solo lectura |
| `/secretos/clave-instancia.key` | La clave de la instancia (D33) | Solo lectura; ver abajo |
| `/datos/` | Las dos bases de SQLite | Lectura y escritura, persistente |
| `/tmp` | Los temporales de SQLite | Un `tmpfs`, si el sistema de ficheros es de solo lectura |

Todo lo demás puede ser de solo lectura, sin capacidades (`--cap-drop ALL`) y sin escalar privilegios.

Antes de desplegar, `votaciones-servidor --comprobar /config/instancia.yaml` comprueba la configuración sin arrancar el servidor. Lee las reglas de cada órgano y que cada órgano superior esté en la instancia, la clave y, si se sirve, el hash de la página que firma. No abre las bases de datos ni sale a la red. Escribe el SHA-256 de cada fichero de reglas, que es el que cita la apertura de cada asunto. Sirve para comprobar que el fichero montado es el que se acordó. Sale con 1 si algo falla. Un fichero de reglas nuevo vale para los asuntos que se abran después; los abiertos siguen con las reglas que citaron al abrirse, y la instancia avisa de ellos al arrancar (D48).

## La clave de la instancia

La clave firma los recibos (D17). Cada entorno tiene la suya: una clave nunca se comparte entre dev y prod. Se crea con la propia imagen:

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/secretos:/secretos" \
  ghcr.io/asociacionmycelium/votaciones-servidor@sha256:<digest> \
  --clave-nueva /secretos/clave-instancia.key
```

La clave va aparte de las bases de datos y de sus copias (K3). El servidor no arranca si la pueden leer el grupo o los demás: el fichero tiene que ser del usuario que ejecuta el servidor, con permisos 600 o 400.

**En Kubernetes**, `securityContext.fsGroup` añade a los ficheros de un volumen `secret` el permiso de lectura del grupo: con `defaultMode: 0400` quedan en 0440, y el servidor no arranca. Lo dicen el comentario de `FSGroup` en la API («The permission bits are OR'd with rw-rw----») y `pkg/volume/volume_linux.go` (consultado el 08/12/2026). Hay dos salidas:

- un initContainer que copia la clave del secreto a un `emptyDir` en memoria, con dueño 65532 y permisos 600, y el servidor monta solo el `emptyDir`;
- sin `fsGroup` en el pod, el campo `defaultUser: 65532` del volumen `secret`, con `defaultMode: 0400`. Es beta desde Kubernetes 1.38; en 1.37 es alfa y va apagado.

### Rotar la clave (D43, D44)

La clave se rota cuando toca cambiarla o cuando se teme que se haya filtrado (K3). La clave es de la instancia, pero cada órgano autoriza la nueva en su propio registro, con la firma de quien tiene el cargo que da fe. Mientras un órgano no la autoriza, la instancia sigue firmando sus recibos con la anterior.

1. Se crea la clave nueva con `--clave-nueva`, en otro fichero.
2. En la configuración, `clave_instancia` pasa a ser la nueva, y la anterior va a `claves_anteriores`:

   ```yaml
   clave_instancia: /secretos/clave-instancia-2.key
   claves_anteriores: [/secretos/clave-instancia.key]
   ```

   `--comprobar` dice el `id` de cada una. No puede haber dos iguales. Se reinicia el servidor.
3. En cada órgano, quien da fe firma la rotación: un acto `clave_instancia` con la clave nueva (`GET /v1/organos/{organo}` la da en `clave_instancia`) y el motivo, `rotacion` o `compromiso`. La página que firma se lo enseña en «Lo que te toca» y lo prepara en «Firmar la clave nueva de la instancia», y lo envía por `POST /v1/organos/{organo}/registro`. Hasta entonces, `clave_vigente` es la anterior. Quien opera le dice a quien da fe, por otra vía, el `id` de la clave nueva, para que lo compare con el de la página.
4. Cuando todos los órganos han rotado, la anterior sale de `claves_anteriores`, y su fichero se borra. Un órgano que todavía la tenga vigente no acepta actos: la respuesta es 409.

Si la clave se ha filtrado, el motivo es `compromiso`, y conviene que cada órgano rote cuanto antes: los recibos que alguien firme con ella después de la rotación no valen, y el verificador avisa de los que tienen fecha anterior.

### Cambiar el cargo que da fe (D51)

Si la organización cambia en sus reglas qué cargo da fe de las passkeys (`credenciales.da_fe`), el cambio se registra en cada órgano, firmado por quien tiene el cargo de antes. El orden es el de la rotación:

1. Las reglas nuevas van en la configuración, y se reinicia el servidor. Al arrancar, avisa de cada órgano cuyo registro sigue con el cargo anterior (`da_fe_vigente` en `GET /v1/organos/{organo}`). Hasta que se registra el cambio, ese órgano no abre asuntos (409). Los asuntos abiertos siguen con sus reglas (D48).
2. Quien tiene el cargo de antes prepara el cambio en la página que firma, en «Cambiar la composición del órgano», donde «Lo que te toca» se lo indica. Es un cambio de composición con `{"da_fe": "<nuevo>", "antes": "<anterior>"}`: lo firma y lo envía (`POST /v1/organos/{organo}/registro`). El nuevo tiene que ser el de la configuración, y después del cambio alguien tiene que tener ese cargo: si nadie lo tiene, en el mismo cambio alguien entra en él o pasa a él. Si no, se rechaza (422).

## Una sola réplica

Escribe un solo proceso por instancia (D26), y las sesiones están en memoria (D34). En Kubernetes, `replicas: 1` y la estrategia `Recreate`, para que dos pods no abran a la vez las mismas bases. Al reiniciar, los miembros vuelven a entrar.

## El proxy de delante

El servidor habla HTTP/1.1 sin TLS (D24). Escucha en `0.0.0.0:8080`, y el TLS lo pone un proxy, que tiene que:

- servir el origen `https` de la configuración (`instancia.origen`), que es el que ata las passkeys (`rp_id`). Si cambia el dominio, cada miembro tiene que crear una passkey nueva;
- pasar sin cambios las cabeceras `Origin` y `Cookie`: una escritura con otro `Origin` da 403 (D34);
- **no cambiar el HTML de `/firmar`**. Si lo cambia (un script inyectado, correos ofuscados, enlaces reescritos), la página deja de dar su hash y la CSP la rompe. El servidor envía `Cache-Control: no-transform`, pero no todas las funciones de una CDN lo respetan: hay que apagar las que reescriben el HTML para ese origen;
- **no estropear la compresión de `/firmar`** (D56). El servidor la comprime en brotli o gzip según el `Accept-Encoding` que recibe, con `Vary: Accept-Encoding` y sin `Repr-Digest`, y sin `Accept-Encoding` la da sin codificar, con el hash publicado en `Repr-Digest`. Hay proxies que piden siempre compresión al origen y la descomprimen para el cliente que no la pide, aunque esté `no-transform`: entonces `Repr-Digest` no llega, y está bien. Lo que tiene que llegar, con compresión o sin ella, es la página publicada: compruébalo con las órdenes de «Comprobar la instancia», abajo.

**Un límite por IP para entrar**, como defensa en profundidad: en `POST /v1/sesion/reto` y `POST /v1/sesion`, por ejemplo unas decenas de peticiones por minuto y dirección. La instancia no lo necesita para que nadie bloquee la entrada: pedir un reto no guarda nada, y solo se apunta como gastado cuando entra una passkey que la instancia conoce (D62). Lo que frena el límite es una avalancha de peticiones que gaste CPU y red. Si varios miembros entran desde la misma red, ponlo alto: cada entrada son dos peticiones.

Quien termina el TLS ve todo el tráfico, también qué acto firma cada seudónimo. La verificación no depende de él (D14), pero la confidencialidad del voto ante quien opera la instancia sí: cada organización elige el proxy sabiéndolo.

## Los avisos por correo

Son opcionales (D65). Con `avisos.correo` en la configuración, la instancia manda un correo a cada miembro que ha puesto su dirección en la página que firma. El ejemplo de la configuración en contenedor lo trae comentado. Hace falta:

- **un servidor de correo que admita al remitente**, por su puerto con TLS (normalmente 465, `cifrado: tls`) o con `STARTTLS` (587, `cifrado: starttls`). El certificado tiene que ser del nombre de `servidor`. `cifrado: ninguno` solo vale hacia la misma máquina;
- **la clave en una variable de entorno**, la que nombra `clave_en`, desde un secreto. Nunca en el fichero. Sin la variable, el servidor no arranca;
- **la salida de red** hacia ese servidor y puerto, si la red del contenedor está cerrada;
- **que el dominio del remitente autorice a ese servidor** (SPF, DKIM), o los avisos acaban en la carpeta de correo no deseado.

Los fallos salen en el registro del proceso con el órgano, el motivo y el código del servidor, sin la dirección ni el seudónimo. Un aviso se reintenta durante 3 días. El servidor de correo ve las direcciones y qué órgano avisa: cada organización lo elige sabiéndolo.

## Entrar con la cuenta de la organización

Es opcional (D66). Con `oidc` en la configuración, un miembro que ha enlazado su cuenta entra con ella, además de con su passkey. Vale cualquier proveedor de identidad con OpenID Connect y descubrimiento. El ejemplo de la configuración en contenedor lo trae comentado. Hace falta:

- **dar de alta la instancia en el proveedor** como cliente confidencial (con secreto), con el flujo del código y PKCE (S256). La única dirección de vuelta es `<instancia.origen>/v1/sesion/oidc/vuelta`, entera y sin comodines. No necesita otro ámbito que `openid`, ni roles, ni grupos;
- **que el token de identidad vaya firmado** con RS256, PS256, ES256 o EdDSA;
- **que admita `prompt=login` y `max_age`**, y diga en el token cuándo se identificó la persona (`auth_time`). Lo pide la instancia al enlazar una cuenta;
- **el emisor tal como lo escribe el proveedor**, con o sin barra final: es el `issuer` de su `/.well-known/openid-configuration`. Si no es igual, nadie entra;
- **el secreto en una variable de entorno**, la que nombra `secreto_en`. Nunca en el fichero. Sin la variable, el servidor no arranca;
- **la salida de red** hacia el proveedor por https, si la red del contenedor está cerrada. La instancia no sale a él al arrancar: solo cuando alguien entra. Si está caído, se sigue entrando con la passkey.

La cuenta da lectura y deja enviar actos firmados; lo demás pide la passkey, también a quien opera. **Quien administra el proveedor puede entrar como un miembro que haya enlazado su cuenta** y leer lo que él lee, también los votos ([modelo de amenazas](modelo-de-amenazas.md), E6). El proveedor sabe cuándo entra cada persona. Cada organización lo configura sabiéndolo.

Los fallos salen en el registro del proceso, en una línea con `oidc:`, sin la cuenta ni el token. El límite por IP del proxy conviene también en `POST /v1/sesion/oidc` y en la vuelta: cada una puede hacer peticiones al proveedor.

## Las copias de seguridad

- Los plazos de `conservacion` se aplican una vez por hora, solo en los asuntos cerrados (D39). El libro de actas tiene su propio plazo, `libro_de_actas`, que cuenta desde que se visa cada acta (D47): borrar los asuntos no lo toca. Desde v0.6.0 es obligatorio: una configuración sin él no arranca.
- El libro de actas de cada órgano se lee en `/v1/organos/<órgano>/libro` (JSON) y `/v1/organos/<órgano>/libro.html`. Lo leen quien opera, los miembros del órgano y los de los órganos de `acta.lectores` en sus reglas, si están constituidos en la instancia.
- Los dos ficheros de SQLite se copian juntos: las cabeceras y los contenidos van en un solo commit (D24). Las copias de los contenidos tienen que caducar con su plazo de conservación (D19), o el borrado no es real.
- Las direcciones de los avisos (D65) van en la base de los contenidos. Una dirección borrada sigue en las copias hasta que caducan. Igual los enlaces de las cuentas (D66), que no llevan nombre ni correo.
- La clave se guarda aparte, como secreto, nunca con las bases de datos (K3).

## Las versiones y los entornos

Así lleva este repositorio sus versiones a dos entornos, dev y prod (D36). Otra instancia puede seguir el mismo esquema:
- antes, un commit sube la versión de `Cargo.toml` a `X.Y.Z`: es la que dicen las páginas y los programas;
- `release-dev` pone la etiqueta `vX.Y.Z` al digest ya publicado, sin reconstruir, y escribe la versión y el digest en los manifiestos de dev. Si la versión de `Cargo.toml` en ese commit no es `X.Y.Z`, no sigue;
- la skill `validar-qa` valida lo desplegado y escribe `.claude/qa-reports/vX.Y.Z.md`;
- `release-prod` solo copia a prod el mismo digest si ese informe dice `APTO`.

Los manifiestos van en un repositorio aparte, y su nombre y la llave de despliegue van en secretos de Actions.

## Comprobar la instancia

- La página que sirve es la publicada: con `curl -s https://<instancia>/firmar | sha256sum`, desde fuera y por el proxy. Ver «Comprobar que es la publicada» en `interfaz/README.md`.
- Llega comprimida (D56): `curl -sI -H 'Accept-Encoding: br, gzip' https://<instancia>/firmar` da `Content-Encoding: br` o `gzip`, y `curl -s --compressed https://<instancia>/firmar | sha256sum` da el mismo hash que sin `--compressed`.
- Un asunto con datos inventados, de la constitución al acta, y su exportación, su registro del órgano y los recibos pasan `votaciones-verificar --organo --recibos`.
