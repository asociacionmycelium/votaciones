---
name: validar-qa
description: Valida a fondo la instancia de dev de votaciones antes de que una versión pase a prod (D36). Comprueba contra qué se valida (versión, digest, ArgoCD), lo que solo puede romper el despliegue (la página que firma a través del proxy, sus cabeceras, la sesión, el Origin, el pod, los logs) y lleva un asunto inventado de la apertura al acta con passkeys virtuales. Pasa lo descargado por votaciones-verificar con el registro del órgano y los recibos, y comprueba que los sellos llegan a los calendarios. Da un veredicto APTO / NO APTO / NO CONCLUYENTE con evidencia y escribe el informe que lee release-prod. Úsala siempre antes de lanzar release-prod, después de cada release-dev, y cuando se pregunte "valida dev", "valida QA", "¿está lista para prod?", "damos el visto bueno a la versión", "¿funciona la instancia de dev?", aunque no se nombre la skill.
---

# Validar dev antes de prod

Esto es la puerta de prod (D36). `release-prod` solo promociona una versión si existe `.claude/qa-reports/vX.Y.Z.md` y su línea de veredicto es exactamente `**Veredicto: APTO**`. **El silencio no promueve**: una versión sin informe no pasa.

Lo que hay antes de esta skill no mira lo desplegado. El CI prueba la imagen en un runner, y `navegador.mjs` prueba el programa en local. Ninguno de los dos ve el proxy que pone el TLS, los manifiestos, la clave montada ni la salida del clúster a los calendarios. Y lo que se rompe ahí rompe lo que el producto promete:
- un proxy que cambia la página hace que no dé el hash publicado (D31);
- un proxy que quita el `Origin` deja escribir desde otro sitio (D34);
- un clúster que no llega a los calendarios deja los acuerdos sin sello (D29).

La validación usa un autenticador virtual, no la passkey de nadie. Por eso se puede repetir en cada versión. **No sustituye** a la prueba con personas y passkeys reales (#20), que se hace aparte y se enlaza en el informe si la hubo.

## Antes de empezar

- **Desde dónde.** Desde un equipo con:
  - `kubectl` sobre el namespace `votaciones-dev` y las Applications de `argocd`;
  - `docker buildx` (para leer GHCR);
  - `gh` autenticado;
  - un Chrome o Chromium (`CHROME=`; ver la memoria «Navegador de pruebas»);
  - este repositorio con la etiqueta `vX.Y.Z` (`git fetch --tags`).

  Si falta algo, el frente que lo necesita queda sin ejercer: NO CONCLUYENTE.
- **Lo que no prueba.** Puede que el proxy trate las peticiones de forma distinta según el país o la IP (reglas de acceso, protección contra bots). Entonces lo que se mide desde el equipo de quien valida no prueba lo que recibe un miembro desde otra red. Anótalo en «Qué no se validó» del informe.
- **Construido en este checkout:**
  ```bash
  interfaz/construir.sh                                     # el wasm y verificar.html del recorrido
  cargo build --release -p votaciones-verificador           # votaciones-verificar
  ```
  El verificador es el del checkout, no el de la etiqueta. Anota su commit en el informe.
- **El fichero de claves** (`~/.config/votaciones/validacion-dev.json`, 600, fuera de git). Lo crea `scripts/claves.mjs` y lleva:
  - el origen y el `rp_id` de dev;
  - el órgano de la validación, `junta_de_prueba`, con las reglas de ejemplo de plazos de un minuto (`junta-de-prueba-rapida.yaml`);
  - la passkey de quien opera en la validación;
  - las passkeys de los miembros, desde la primera validación.

  **Si se pierde**, nadie puede firmar en ese órgano, y hace falta otro órgano de validación en la configuración de dev. No se sobrescribe nunca.

### La primera vez

```bash
node .claude/skills/validar-qa/scripts/claves.mjs nueva ~/.config/votaciones/validacion-dev.json
node .claude/skills/validar-qa/scripts/claves.mjs origen ~/.config/votaciones/validacion-dev.json https://<dev> <rp_id>
node .claude/skills/validar-qa/scripts/claves.mjs operador ~/.config/votaciones/validacion-dev.json
```

La última orden da la entrada de `operadores` para la configuración de dev. La configuración de dev necesita:
- esa entrada en `operadores`;
- los órganos `junta_de_prueba` (con `junta-de-prueba-rapida.yaml`) y `asamblea_de_prueba`, que es su órgano superior.

La configuración vive en el repositorio de despliegue: el cambio lo hace la sesión que lleva la infraestructura, con el texto aprobado por la persona. La primera validación constituye el órgano y guarda las passkeys de los miembros en el fichero.

## Invocación

| Forma | Qué hace |
|---|---|
| `/validar-qa vX.Y.Z` | La validación completa contra esa versión. Es la única que puede dar APTO |
| `/validar-qa` | Lo mismo, con la versión que corre dev (la de F0a) |
| `/validar-qa rapida` | Solo `dev.py`, sin recorrido. **Siempre NO CONCLUYENTE**: sirve para diagnosticar |

## 1. Fase 0 y despliegue

```bash
python3 -B .claude/skills/validar-qa/scripts/dev.py vX.Y.Z --claves ~/.config/votaciones/validacion-dev.json
```

Los casos están en [`casos.md`](casos.md). El script escribe una línea por caso en stdout, sin la dirección de dev.
- **Si corta en la Fase 0** (sale con 2), no se sigue: no se sabe contra qué se valida. NO CONCLUYENTE, con lo que dijo.
- **Si un caso S sale ✖, es un P0, y la validación se para ahí.** Escribe el NO APTO con lo ejercido, y lo demás como «no ejercido (cerrada por P0)». La versión siguiente lo vuelve a ejercer entero.
- **L1** es P1: se anota y se sigue.

## 2. Recorrido

Un asunto nuevo por validación, con un id que no se repite, y la lista de hashes **de la etiqueta**:

```bash
V=vX.Y.Z; SALIDA=<scratchpad>/validar-$V; mkdir -p "$SALIDA"
git show "$V:interfaz/SHA256SUMS" > "$SALIDA/SHA256SUMS"
VOTACIONES_VALIDACION_CLAVES=~/.config/votaciones/validacion-dev.json \
ASUNTO="V-$V-$(date -u +%Y%m%d%H%M)" CHROME=<chrome> \
VOTACIONES_SUMAS="$SALIDA/SHA256SUMS" VOTACIONES_NAVEGADOR_SALIDA="$SALIDA" \
VERIFICAR=target/release/votaciones-verificar \
node interfaz/tests/navegador.mjs
```

- Tarda de 3 a 5 minutos, más lo que tarde la instancia en enviar los sellos (hasta 10). Lánzalo en segundo plano y espera a que termine.
- Termina en «bien» (R1, R3) o con el primer fallo. Un fallo es un P0 y la validación se para ahí, salvo que sea de red de este equipo: entonces se repite una vez con un asunto nuevo.
- Si dice que el órgano ya está constituido y el fichero no tiene las passkeys de los miembros, el fichero no es el de la validación que lo constituyó: NO CONCLUYENTE.
- Lo descargado se queda en el scratchpad y **no se sube**.

Después, R2 y R4:

```bash
target/release/votaciones-verificar "$SALIDA/exportacion-final.json" --acta "$SALIDA/acta.txt" \
  --organo "$SALIDA/organo-final.json" --recibos "$SALIDA/recibos.json"
```

Agrupa los avisos por tipo. Los normales son el algoritmo en cuestión (D21) y el sello pendiente. Cualquier otro tipo es un P1, con su texto.

## 3. Consolidar y decidir

1. **Cuenta los casos ejercidos**, no las etiquetas, y comprueba que no haya ids repetidos. La segunda orden tiene que salir vacía:
   ```bash
   grep -cE '^\| [FSLR][0-9]+[a-z]? ' .claude/skills/validar-qa/casos.md
   grep -oE '^\| [FSLR][0-9]+[a-z]? ' .claude/skills/validar-qa/casos.md | sort | uniq -d
   ```
2. **Escribe el informe** en `.claude/qa-reports/vX.Y.Z.md` con [`informe-plantilla.md`](informe-plantilla.md). El repositorio es público, y el informe **no lleva**:
   - la dirección ni el dominio de dev;
   - nombres de nodo;
   - el repositorio de despliegue;
   - claves, ids de credencial ni cookies;
   - datos personales.

   Lo de stdout de `dev.py` se copia tal cual. Lo de stderr no se copia: puede llevar la dirección o rutas locales. De `navegador.mjs`, solo las líneas de paso.
3. **Publícalo** como cualquier otro cambio:
   - un commit firmado en una rama;
   - el subagente `revisor-publicacion` sobre el rango;
   - el push de la rama, con el hook `pre-push`, y un PR que se fusiona como dice «Antes de cada push» de `CLAUDE.md`. `release-prod` lo lee cuando está en `main`.

   El informe es la autoridad: es lo que lee `release-prod`.
4. **Si es APTO**, quita la marca de prerelease: `gh release edit vX.Y.Z -R asociacionmycelium/votaciones --prerelease=false --latest=false`. Es una señal, no la autoridad. «Latest» puede no moverse al quitar la marca (pasó con la v0.15.0): se pone aparte, con `--latest`.
5. **Si es NO APTO**, propón una issue por cada P0, con una sola `prioridad-N` (D8) y, si toca, como hija de su épica. **La persona decide** si se abre: el repositorio es público, y el texto pasa antes por `revisor-publicacion`.
6. **Di el veredicto** en el terminal, en tres líneas: el veredicto, cuántos P0, P1 y P2, y la frase que lo justifica.

## El veredicto

- **APTO**: ningún P0, y la Fase 0, el despliegue y el recorrido ejercidos enteros.
- **NO APTO**: al menos un P0.
- **NO CONCLUYENTE**: ningún P0, pero algo quedó sin ejercer o la Fase 0 cortó. `rapida` siempre lo es.

No hay cuarta opción. **Un frente que no se pudo ejercer no cuenta como aprobado.**

## Qué no hacer

- **No validar contra prod.** `dev.py` solo conoce `votaciones-dev`, y el fichero de claves es el de dev. En prod no se constituyen órganos de prueba.
- **No escribir en dev fuera del órgano de validación.** Solo se escriben los asuntos `V-…` de `junta_de_prueba` y la petición de L1. No se reinician pods ni se toca ArgoCD ni la configuración: si algo hay que arreglar, es un hallazgo.
- **No escribir en ningún sitio público** la dirección de dev, los nodos ni el repositorio de despliegue.
- **No editar un informe viejo** para cambiar su veredicto. Se valida otra vez y se escribe el informe de la versión nueva.
- **No leer el veredicto con `grep APTO`**, que también casa con `NO APTO`.
- **No subir** lo descargado ni el fichero de claves.
