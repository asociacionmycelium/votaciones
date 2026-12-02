# Plataformas libres de deliberación y votación existentes

> Investigación del 02/12/2026. Las licencias, versiones y fechas se comprobaron directamente en cada repositorio. Las funciones se comprobaron en el código o en la documentación oficial. Loomio se probó después en la práctica ([prueba técnica](loomio.md)); las demás no. Los requisitos R1–R18 están en [`../requisitos.md`](../requisitos.md).

## Conclusión

**Ninguna plataforma libre cubre a la vez las reglas de procedimiento de un órgano y una prueba de integridad independiente de quien la administra.** Las buenas votan bien. Pero en ninguna se modelan:
- la oposición al procedimiento escrito (R1);
- la exclusión por conflicto de intereses también del debate (R5);
- una regla de empate configurable (R6);
- un acta que se levanta y se visa (R9, R13).

Y en todas, quien administra la base de datos puede cambiar el resultado sin dejar rastro (R11).

De ahí sale la decisión D4: construir una **capa de procedimiento y sellado** propia, independiente de la herramienta, que trabaje sobre una herramienta existente mediante un adaptador o con una interfaz propia. Es la pieza que falta en todas.

## Candidatas

| Herramienta | Para qué sirve | Licencia | Última versión comprobada | Papel posible |
|---|---|---|---|---|
| [Loomio](https://github.com/loomio/loomio) | Deliberación asíncrona y decisiones de grupos pequeños | AGPL-3.0 | v3.18.0 (30/11/2026) | Herramienta de deliberación del primer adaptador (D5) |
| [OpenSlides](https://github.com/OpenSlides/OpenSlides) | Reuniones formales: orden del día, mociones, enmiendas, votación | MIT | 4.3.8 (24/11/2026) | Asambleas con delegación de voto |
| [Antragsgrün](https://antragsgruen.de) | Mociones y enmiendas de asambleas y congresos | AGPL-3.0 | v4.18.1 (02/11/2026) | Alternativa ligera a OpenSlides |
| [Decidim](https://github.com/decidim/decidim) | Participación ciudadana a gran escala | AGPL-3.0 | v0.32.3 (24/11/2026) | Demasiado grande para un órgano pequeño |
| [CONSUL Democracy](https://github.com/consuldemocracy/consuldemocracy) | Participación ciudadana municipal | AGPL-3.0 | 2.6.1 (08/10/2026) | Demasiado grande para un órgano pequeño |
| [Belenios](https://gitlab.inria.fr/belenios/belenios) | Voto secreto verificable de extremo a extremo | AGPL-3.0-or-later | 3.4.0 (24/11/2026) | Voto secreto de asambleas |
| [Helios](https://heliosvoting.org) | Voto secreto verificable de extremo a extremo | Apache-2.0 | Sin versiones publicadas desde 2011; commits en 11/2026 | Voto secreto con baja coerción |
| [OpenTimestamps](https://opentimestamps.org) | Sellos de tiempo anclados en Bitcoin | LGPL-3.0-or-later | Cliente v0.8.0 (27/10/2026) | Pieza de sellado (R12) |
| [Trillian Tessera](https://github.com/transparency-dev/trillian-tessera) | Registro de transparencia con puntos de control firmados | Apache-2.0 | v1.0.4 | Pieza de registro (R11) |

## Lo más relevante de cada una

**Loomio.** La [prueba técnica](loomio.md) detalla qué expone a un programa separado.
- **Qué tiene:**
  - hilos y propuestas con plazo y cierre automático;
  - posiciones «de acuerdo / abstención / en desacuerdo / bloqueo», con motivo obligatorio para el bloqueo;
  - plantilla de consentimiento (pasa con 0 % de objeciones);
  - quórum sobre quien puede votar y votantes elegidos para cada votación;
  - voto anónimo con la identidad en otra tabla;
  - historial de versiones;
  - exportación JSON, CSV y HTML;
  - SAML, OAuth genérico y passkeys;
  - interfaz en español.
- **Qué no tiene:**
  - orden del día ni actas;
  - delegación de voto (sus «delegados» son votantes);
  - regla de empate;
  - exclusión del hilo por conflicto;
  - firma ni sellado.
- **Riesgos:**
  - casi todos los commits recientes son de una sola persona;
  - el fichero `VERSION` de la rama principal dice 4.0.10, pero la última versión publicada es la v3.18.0;
  - no hay chart oficial de Helm.

**OpenSlides.**
- **Qué tiene:**
  - orden del día;
  - mociones y enmiendas con cambios línea a línea;
  - voto nominal o seudoanónimo;
  - delegación de voto nativa;
  - grupos con derecho a voto en cada votación;
  - exportación a PDF.
- **Qué no tiene o no se ha visto:**
  - cierre de la votación por fecha;
  - quórum;
  - acta;
  - límite de delegaciones por persona;
  - el voto «cryptographic» está en el esquema, pero no está implementado.
- **Despliegue e identidad:** unos diez servicios. Solo SAML.

**Decidim y CONSUL.**
- **Decidim:**
  - enmiendas con historial y encuentros con orden del día y campo de acta;
  - su módulo de elecciones se declara no criptográfico;
  - las propuestas solo admiten apoyos.
- **CONSUL:** trae SAML, OpenID Connect y auditoría.
- **Los dos:** les faltan quórum, delegación y conflicto de intereses.

**Belenios y Helios.**
- **Belenios:**
  - cifra los votos y cualquiera puede comprobar el recuento;
  - reparte la clave entre varias personas (k de n);
  - es difícil de alojar.
- **Helios:**
  - es fácil de alojar;
  - necesita a todas las personas que guardan la clave para descifrar;
  - por defecto el propio servidor guarda la clave.
- Solo sirven para el voto secreto, no para deliberar.

## Descartadas

| Herramienta | Motivo |
|---|---|
| Vocdoni | La aplicación web tiene una licencia que no permite el uso en producción hasta el 25/09/2029; en la práctica es un servicio de pago |
| Snapshot, Aragon, MACI | Identifican a quien vota con carteras de criptomonedas y dejan identificadores en infraestructura pública. MACI además está archivado desde julio de 2026 |
| Go Vocal | Ya no es libre: su licencia comercial prohíbe el autoalojamiento |
| Polis, adhocracy+, Your Priorities, Consider.it | Sirven para recoger opiniones o ideas, no para adoptar acuerdos |
| Cobudget, DemocracyOS, Argüman, VoteIT, LiquidFeedback | Sin mantenimiento o fuera de alcance |

## Licencias y estrategia

- **AGPL-3.0** (Loomio, Decidim, CONSUL, Antragsgrün, Belenios): quien ofrece por red una versión modificada tiene que ofrecer su código.
- **Programas separados.** Según las preguntas frecuentes de la FSF, un programa separado que se comunica con otro no hereda sus condiciones. Por eso la capa propia habla con la herramienta como un programa aparte (D5).
- **Por qué no un fork:** mantenerlo cuesta mucho cuando la herramienta publica versiones con frecuencia. Lo que sirva a todos se propone a cada proyecto.
- **Marcas.** «Loomio» es una marca registrada, y Decidim tiene una política de marca que impide llamar así a otro producto. Esta plataforma necesita un nombre propio.
