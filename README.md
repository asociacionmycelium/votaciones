# votaciones

Plataforma libre para que un órgano colegiado delibere, vote y adopte acuerdos **válidos, trazables y verificables**: una junta directiva, una asamblea, un consejo o un equipo, de una asociación, una empresa o cualquier otro proyecto.

> **Empieza aquí: [cómo funciona votaciones](docs/como-funciona.md)**, una guía corta para cualquier perfil: para qué sirve, el recorrido de un acuerdo, por qué fiarse y qué funciona hoy.
>
> **Estado:** en pruebas. Un órgano ya puede decidir por escrito de principio a fin, firmar el acta y comprobarlo todo sin la plataforma. Lo que falta está en las [issues](https://github.com/asociacionmycelium/votaciones/issues). El nombre es provisional.

## Qué problema resuelve
Votar en línea ya es fácil. Lo difícil es que el resultado sea un **acuerdo válido** según las reglas de quien vota, y que nadie pueda cambiarlo después sin que se note. Las herramientas libres que existen no cubren eso: lo explica la [investigación de plataformas existentes](docs/investigacion/plataformas-existentes.md). Les faltan, sobre todo, dos cosas:

- **Las reglas de procedimiento de cada organización.** Por ejemplo:
  - quórum y mayorías;
  - acuerdos por escrito y sin sesión, con derecho a oponerse a ese procedimiento;
  - exclusión de quien tiene un conflicto de intereses;
  - regla de empate;
  - acta que se levanta y se visa.
- **Una prueba de integridad que no dependa de confiar en quien administra el servidor.** En esta plataforma se consigue así:
  - un registro encadenado de cada paso;
  - un voto firmado por quien vota;
  - un sellado en el tiempo sin datos personales en ninguna cadena pública.

Los requisitos están en [`docs/requisitos.md`](docs/requisitos.md) y las decisiones, en [`docs/decisiones.md`](docs/decisiones.md).

El código empieza por el núcleo, en Rust (D20), en [`crates/`](crates/): el motor de reglas y un verificador independiente que comprueba una exportación sin la plataforma (`cargo run -p votaciones-verificador -- --help`). El servidor (D24) tiene la configuración de la instancia, el almacenamiento de los registros, con SQLite o con PostgreSQL, y una primera API que recibe los actos firmados y sirve la exportación (D26; `cargo run -p votaciones-servidor -- <config.yaml>`, [ejemplo de configuración](crates/servidor/ejemplos/instancia-de-prueba.yaml)). Para desplegar una instancia, la imagen del servidor (D35) y su guía están en [`docs/despliegue.md`](docs/despliegue.md). Para quien firma en una instancia, los pasos de cada papel están en [la guía de los miembros](docs/guia-de-miembros.md). Para probar las páginas con alguien que no las conoce: [el guion de la prueba de uso](docs/prueba-de-uso.md).

## Marco legal
El producto no depende de un país. El marco legal se documenta por capas: lo que se aplica en toda la Unión Europea y lo que solo se aplica en una jurisdicción y a un tipo de entidad. Está en [`docs/marco-legal/`](docs/marco-legal/). **No es asesoramiento jurídico.**

## Primera organización usuaria
La [Asociación Mycelium](https://asociacionmycelium.org) promueve el proyecto y será la primera en usarlo para su Junta Directiva. Sus reglas concretas (sus Estatutos) son la configuración de su instancia: no forman parte del producto y no se documentan aquí.

## Licencia
[GNU Affero General Public License v3.0 o posterior](LICENSE). Puedes usar, estudiar, modificar y compartir esta plataforma. Si la modificas y la ofreces como servicio en red, tienes que ofrecer el código de tu versión a sus usuarios.

La Asociación Mycelium publica el proyecto con esa licencia. Más adelante podría ofrecer también **licencias comerciales**, para quien quiera usar la plataforma sin cumplir las condiciones de la AGPL. Antes hacen falta tres cosas, y ninguna está hecha:
- que quienes han escrito el código le cedan los derechos por escrito;
- una política de contribuciones con cesión de derechos;
- que lo apruebe su Asamblea General.

Hasta entonces solo rige la AGPL.

## Contribuir
Todavía no se aceptan contribuciones externas de código. Antes tiene que haber una política de contribuciones, que está pendiente. Mientras tanto, se agradecen las issues con ideas, dudas o errores. Detalle en [`CONTRIBUTING.md`](CONTRIBUTING.md).

**Un fallo de seguridad no va en una issue:** avisa en privado, como dice [`SECURITY.md`](SECURITY.md).

## Contacto
administracion@asociacionmycelium.org
