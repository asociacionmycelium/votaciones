# Seguridad

## Cómo avisar de un fallo
No abras una issue: es pública. Avisa en privado desde [«Report a vulnerability»](https://github.com/asociacionmycelium/votaciones/security/advisories/new), en la pestaña de seguridad del repositorio. Solo lo leen quienes mantienen el proyecto y quien avisa.

Hace falta una cuenta de GitHub. Si no la tienes, escribe a administracion@asociacionmycelium.org y pide un canal privado, sin contar todavía el fallo.

## Qué es un fallo de seguridad
Lo que permite a alguien:
- entrar, votar, firmar o leer sin tener derecho a ello;
- impedir que otros entren o voten;
- cambiar un registro sin que los verificadores lo noten.

Si dudas, avisa en privado. Los demás errores van en una [issue](https://github.com/asociacionmycelium/votaciones/issues).

Lo que el diseño no impide, y se acepta sabiéndolo, está en el [modelo de amenazas](docs/modelo-de-amenazas.md#4-riesgos-que-se-aceptan). Si crees que algo de ahí es más grave de lo que dice, avisa también.

Si el problema es de la instancia de una organización y no del programa, por ejemplo de su configuración, avisa a quien la opera.

## Qué contar
- La versión: la dicen las páginas y los programas.
- Los pasos para repetirlo.
- Qué permite hacer, y a quién.

Usa datos inventados, nunca los de personas reales. Pruébalo en una instancia tuya, no en la de una organización: la [guía de despliegue](docs/despliegue.md) explica cómo montar una.

## Qué versiones se arreglan
Solo la última [versión publicada](https://github.com/asociacionmycelium/votaciones/releases), aunque esté marcada como «Pre-release». El arreglo sale en una versión nueva, y las anteriores no se corrigen: quien opera una instancia tiene que actualizarla.

## Qué esperar
El proyecto es pequeño y no promete plazos. En el mismo aviso se te dirá si el fallo se confirma y cuándo sale el arreglo.

## Qué se publica y cuándo
- El detalle del fallo se publica con la versión que lo arregla, no antes. Hasta entonces se trata en un aviso de seguridad en borrador, que es privado.
- El aviso publicado dice qué versiones tienen el fallo, qué permite hacer y qué tiene que hacer quien opera una instancia.
- Tu nombre o tu usuario salen en él solo si tú quieres.

Te pedimos que tampoco lo cuentes en público hasta que salga esa versión.
