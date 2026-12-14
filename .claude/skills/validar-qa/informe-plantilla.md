# Validación de dev — <vX.Y.Z>

**Veredicto: <APTO | NO APTO | NO CONCLUYENTE>**

<!--
release-prod.yml lee la línea de arriba y la compara ENTERA. Hay tres valores, no dos.
Formato exacto, sin adornos: **Veredicto: APTO**
Este repositorio es público: ni la dirección ni el dominio de dev, ni nodos, ni el repositorio de
despliegue, ni datos personales, ni claves, ni ids de credencial, ni cookies.
-->

| | |
|---|---|
| Validado el | <AAAA-MM-DD> |
| Imagen | `ghcr.io/asociacionmycelium/votaciones-servidor:<vX.Y.Z>` · digest `<sha256:…>` · imagen de `<7>` |
| ArgoCD | `<sync>/<health>` |
| Órgano de validación | `<organo>` · <constituido en esta validación \| constituido en la de vX.Y.Z> |
| Asunto | `<V-vX.Y.Z-AAAAMMDDHHMM>` |
| Verificador | `votaciones-verificar` del commit `<7>` |
| Versión anterior validada | <vX.Y.Z (veredicto, fecha) o «ninguna»> |

## Casos

| Frente | Casos | ✔ | ✖ | No ejercidos |
|--------|------:|--:|--:|-------------:|
| Fase 0 (F0a–F0e) | 5 | | | |
| Despliegue (S1–S10, L1) | 11 | | | |
| Recorrido (R1–R4) | 4 | | | |

<!-- La salida de dev.py, tal cual, en un bloque de código. Después, de navegador.mjs, solo las
     líneas de paso (sin el origen) y la línea RESULTADO de votaciones-verificar, con sus avisos
     agrupados por tipo. -->

## Bloqueantes (P0)

<!-- Uno por subsección: Qué falla · Evidencia · Issue. Si no hay, «Ninguno». -->

## Hallazgos (P1) y observaciones (P2)

## Qué no se validó

<!-- Y por qué. Un frente sin ejercer y una versión que no está lista no se leen igual. La prueba
     con passkeys reales de personas (#20) no es parte de esta validación: si se hizo, se enlaza. -->
