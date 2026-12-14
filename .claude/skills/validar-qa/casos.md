# Casos de /validar-qa

Un id por fila, sin repetir. Los casos «Auto» los ejerce `scripts/dev.py`. Los de «Recorrido» los ejerce `interfaz/tests/navegador.mjs` en modo remoto, y después `votaciones-verificar`. Un caso ✖ es **P0**, salvo que la columna diga otra cosa.

## Fase 0 · contra qué se valida (cualquier ✖ corta)

| Id | Quién | Qué se comprueba |
|---|---|---|
| F0a | Auto | En `votaciones-dev` hay un solo Deployment con la imagen, y corre `…:vX.Y.Z@sha256:…`: la versión pedida, fijada por digest |
| F0b | Auto | La etiqueta `vX.Y.Z` de GHCR apunta a ese mismo digest |
| F0c | Auto | Hay un pod con esa imagen y está listo. Se anotan los reinicios y la arquitectura del nodo |
| F0d | Auto | La Application de ArgoCD que despliega en `votaciones-dev` está `Synced/Healthy` |
| F0e | Auto | La etiqueta git `vX.Y.Z` lleva a un commit cuya imagen `sha-<7>` tiene ese mismo digest. Es el último commit que tocó las rutas de `imagen.yml` |

## El despliegue (por el origen de dev, a través del proxy)

| Id | Quién | Qué se comprueba |
|---|---|---|
| S1 | Auto | `/firmar` responde 200, y su SHA-256 es el de `firmar.html` en el `interfaz/SHA256SUMS` **de la etiqueta** (D31) |
| S2 | Auto | `Repr-Digest`, si llega, es el SHA-256 del cuerpo que llega. Puede faltar: solo va en la página sin comprimir (D56), y un proxy que la pide comprimida al origen y la descomprime la entrega sin él |
| S3 | Auto | `Cache-Control` lleva `no-cache` y `no-transform` (D35) |
| S4 | Auto | La página y sus cabeceras (CSP, `Cache-Control`, `Content-Type` y, si llega, `Repr-Digest`) son las mismas por el proxy que por un port-forward al pod: el proxy no cambia nada |
| S5 | Auto | La API sin sesión da 401 (D34) |
| S6 | Auto | El reto de sesión, con el `Origin` de la instancia, da 200 y un nonce: el proxy deja pasar las escrituras |
| S7 | Auto | Una escritura con otro `Origin` da 403. Un 401 diría que el proxy quita el `Origin` |
| S8 | Auto | El pod corre como 65532 sin root, con la raíz de solo lectura, sin escalada de privilegios y sin capacidades, con una réplica y `Recreate` (D35) |
| S9 | Auto | `/datos` es un PVC, y la clave va aparte: un secreto o un `emptyDir` en memoria (K3) |
| S10 | Auto | `/firmar` pedida con `Accept-Encoding: br, gzip` llega comprimida por el proxy (D56): `Content-Encoding` `br` o `gzip`, `Vary: Accept-Encoding`, sin `Repr-Digest`, los mismos bytes que da el pod con esa codificación y, en gzip, la página publicada al decodificarla. Sin comprimir, cuenta como fallo: es lo que pesa en el móvil |
| L1 | Auto | El log del pod no guarda la IP, el User-Agent, el Referer ni la query de una petición. **P1**, no P0 |

## Recorrido (passkeys virtuales, de la apertura al acta)

| Id | Quién | Qué se comprueba |
|---|---|---|
| R1 | Recorrido | `navegador.mjs` en modo remoto termina en «bien». Por el camino comprueba esto: sin sesión, 401; la página que sirve dev tiene el hash de la etiqueta; la cookie de sesión lleva `Secure`, `HttpOnly`, `SameSite=Strict` y `Path=/`; en la primera validación, la constitución del órgano con la firma de cada miembro por su lado; la apertura, que cita la última entrada del registro del órgano, con las reglas que sirve dev; la propuesta; los tres votos; el acta firmada; un voto tardío rechazado con su explicación; las cuatro descargas iguales a lo que sirve la API; y la página de verificación da «Verifica» |
| R2 | Recorrido | `votaciones-verificar` con `--acta`, `--organo` y `--recibos` da `RESULTADO: OK` con lo descargado |
| R3 | Recorrido | Ninguna fase se queda sin sello: en `exportacion-final.json` y `organo-final.json`, cada sello sale «OpenTimestamps pendiente» (o confirmado), nunca «sin prueba de». Prueba que dev llega a los calendarios |
| R4 | Recorrido | Los avisos de R2 son solo de los tipos normales: algoritmo en cuestión (D21) y sello pendiente. Un aviso de otro tipo es **P1** |
