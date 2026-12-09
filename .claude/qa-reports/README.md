# Informes de validación de dev

Un fichero por versión validada, `vX.Y.Z.md`, escrito por la skill `/validar-qa`
(`.claude/skills/validar-qa/`). Van en git a propósito: son el registro de por qué una versión
llegó a prod, o de por qué no llegó (D36).

**La autoridad es el fichero, no la marca de GitHub.** `release-prod` solo promociona una versión
si existe su informe aquí, en `main`, y su línea de veredicto es exactamente
`**Veredicto: APTO**`. La marca `prerelease` de la release es solo una señal: cualquiera la cambia,
y el cambio no queda en ningún diff. Una versión que nunca se validó no tiene informe, y la puerta la
rechaza.

Hay tres veredictos: `APTO`, `NO APTO` y `NO CONCLUYENTE`. Los dos últimos bloquean igual. Por eso
la línea se compara entera, y nunca con un `grep APTO`, que también casa con `NO APTO`.

Un informe viejo no se edita para cambiar su veredicto. Si algo se corrigió, se valida otra vez y
se escribe el informe de la versión nueva.

Este repositorio es público. Un informe no lleva:
- la dirección ni el dominio de dev;
- nombres de nodo;
- el repositorio de despliegue;
- datos personales;
- claves, ids de credencial ni cookies.

Lo que descarga la validación (la exportación, el acta, el registro del órgano y los recibos) se
queda fuera de git.
