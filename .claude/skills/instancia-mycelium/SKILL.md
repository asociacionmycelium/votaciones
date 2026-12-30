---
name: instancia-mycelium
description: Dónde están las reglas y el contexto de la Asociación Mycelium, la primera organización que usará la plataforma de votaciones (sus Estatutos, los asuntos de su Junta Directiva, el análisis legal aplicado a ella, su plataforma de transparencia). Úsala cuando haga falta configurar, probar o razonar un caso con las reglas reales de Mycelium, o cuando se pregunte "qué dicen los Estatutos de Mycelium", "cómo vota su Junta", "qué necesita Mycelium de la plataforma". No la uses para documentar el producto: lo de Mycelium no se copia en este repositorio.
---

# Instancia de la Asociación Mycelium

La Asociación Mycelium promueve la plataforma y es su primera organización usuaria. Sus reglas son **configuración de su instancia**, no parte del producto. Lee de estas fuentes públicas; no copies su contenido en este repositorio (regla 1 de `CLAUDE.md`).

## Dónde mirar
| Qué | Dónde |
|---|---|
| Estatutos (órganos, quórum, mayorías, empate, conflicto de intereses, funcionamiento telemático, actas) | https://github.com/asociacionmycelium/documentos/blob/main/estatutos.md (arts. 21, 23, 25, 27 y 28 para la Junta; 10 a 14 para la Asamblea) |
| Análisis legal aplicado a sus Estatutos | https://github.com/asociacionmycelium/documentos/blob/main/analisis/votacion-electronica-y-actas.md |
| Asuntos de la Junta (P-014: herramienta de votación y libro de actas; P-015: este proyecto y su licencia; P-007: contribuciones y CLA) | https://github.com/asociacionmycelium/documentos/blob/main/junta/pendientes.md |
| Plataforma de transparencia, que publicará la parte pública de los acuerdos | https://github.com/asociacionmycelium/transparencia |

Si trabajas en un clon local con los repositorios hermanos, son `../documentos` y `../transparencia`.

## Qué espera de este repositorio
| Épica | Para qué la espera | Al cerrarla |
|---|---|---|
| #1 (primer acuerdo de extremo a extremo), **cerrada el 30/12/2026** | La prueba antes de llevar P-014 a la Junta. Se hizo con un asunto real, P-003, en lugar de un acuerdo ficticio | Avisa a la persona, para que la organización pase su seguimiento de la prueba de P-014 de «Esperando a otro» a «Por hacer» |

**Los hitos del proyecto.** La organización sigue este proyecto en su herramienta de gestión (Odoo), en el proyecto «votaciones», con un hito por épica. El nombre de cada hito acaba en su épica, `(votaciones#N)`, para poder comprobar que un hito alcanzado tiene la épica cerrada, y al revés. Su página pública de proyectos sale de ahí. Es un paso de la persona, no del producto:
- **al cerrar una épica**, dile a la persona que mire si el proyecto tiene un hito con `(votaciones#N)`. Si lo tiene, la persona lo marca como alcanzado;
- **al abrir una épica** que se entienda desde fuera, propón a la persona un hito para ella, con el objetivo de la épica y `(votaciones#N)` al final.

## Cómo usarlo
1. Lee los artículos en la fuente; cita el artículo y la fuente si lo usas en una issue o en una conversación.
2. Si una regla de Mycelium no cabe en la configuración prevista (`docs/requisitos.md`), no la programes como caso especial: propón una opción genérica nueva (un requisito R nuevo o una opción de uno existente) y anótala en `docs/decisiones.md`.
3. Para pruebas, usa datos inventados; nunca nombres ni datos de las personas de la Junta.
