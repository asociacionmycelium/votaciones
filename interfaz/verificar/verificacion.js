// @ts-check
// La lógica de la página de verificación (D30), sin DOM: se prueba en Node con
// el mismo WebAssembly que usa la página. No importa el pegamento del
// WebAssembly: recibe la función `verificar` como parámetro.
//
// Los nombres de este fichero no pueden coincidir con los del pegamento de
// wasm-bindgen ni con los de pagina.js: los tres van en el mismo módulo de la
// página (interfaz/ensamblar.py lo comprueba).

/**
 * El informe del verificador, ya copiado a JavaScript.
 * @typedef {object} ResultadoVerificacion
 * @property {boolean} verifica Si no hay ningún fallo.
 * @property {string[]} fallos Lo que está mal, en el orden en que se encontró.
 * @property {string[]} avisos Lo que no se pudo comprobar o conviene saber.
 * @property {string[]} ok Lo que se comprobó y está bien.
 */

/**
 * Lo que devuelve la función `verificar` del WebAssembly.
 * @typedef {object} InformeNucleo
 * @property {boolean} verifica
 * @property {string[]} fallos
 * @property {string[]} avisos
 * @property {string[]} ok
 * @property {() => void} free
 */

/**
 * La función `verificar` del WebAssembly.
 * @callback FuncionVerificar
 * @param {Uint8Array} exportacion
 * @param {Uint8Array | null} [acta]
 * @param {string | null} [confianza]
 * @param {Uint8Array | null} [organo] la exportación del registro del órgano
 * @param {Uint8Array | null} [recibos] los recibos de la instancia (`votaciones/v1/recibos`)
 * @param {Uint8Array | null} [libro] el libro de actas del órgano (`votaciones/v1/libro`, D52)
 * @returns {InformeNucleo}
 */

/** Qué es cada fichero que se da a la página. */
export const TIPOS_DE_FICHERO = /** @type {const} */ (["exportacion", "acta", "confianza", "organo", "recibos", "libro"]);

/** @typedef {typeof TIPOS_DE_FICHERO[number]} TipoDeFichero */

/**
 * Verifica una exportación con su acta, su fichero de confianza, el registro
 * del órgano, los recibos y el libro de actas, si se dan. El informe del núcleo se copia y se
 * libera. Si el fichero de confianza no vale, el núcleo lanza un error, que
 * sale tal cual.
 *
 * @param {FuncionVerificar} verificarFn
 * @param {Uint8Array} exportacion
 * @param {Uint8Array | null} acta
 * @param {Uint8Array | null} confianza
 * @param {Uint8Array | null} [organo] la exportación del registro del órgano
 * @param {Uint8Array | null} [recibos] los recibos (necesitan el registro del órgano)
 * @param {Uint8Array | null} [libro] el libro de actas del órgano (D52)
 * @returns {ResultadoVerificacion}
 */
export function informeDe(verificarFn, exportacion, acta, confianza, organo = null, recibos = null, libro = null) {
  const textoConfianza = confianza === null ? null : new TextDecoder("utf-8", { fatal: true }).decode(confianza);
  const informe = verificarFn(exportacion, acta, textoConfianza, organo, recibos, libro);
  try {
    return {
      verifica: informe.verifica,
      fallos: [...informe.fallos],
      avisos: [...informe.avisos],
      ok: [...informe.ok],
    };
  } finally {
    informe.free();
  }
}

/**
 * Un tipo de aviso del núcleo, con lo que significa en palabras sencillas.
 * «normal» es lo que se espera en un registro bueno; «atencion», lo que pide
 * que alguien lo mire.
 * @typedef {object} ClaseDeAviso
 * @property {string} clave
 * @property {"normal" | "atencion"} grupo
 * @property {RegExp} patron
 * @property {string} explicacion
 */

/**
 * Los avisos que da el núcleo (crates/registro/src/verificar.rs, organo.rs,
 * nivel2.rs y crates/reglas/src/plazos.rs). Un aviso que no está aquí pide atención: es lo
 * seguro si el núcleo añade uno nuevo.
 * @type {readonly ClaseDeAviso[]}
 */
export const CLASES_DE_AVISO = [
  {
    clave: "algoritmo_en_cuestion",
    grupo: "normal",
    patron: /: algoritmo en cuestión \(D21\); su prueba de fecha es el sello$/,
    explicacion:
      "Estas firmas valen. Su algoritmo está en cuestión por avisos de seguridad recientes: si un día dejara de ser seguro, el sello del registro prueba que se firmaron antes.",
  },
  {
    clave: "sello_pendiente",
    grupo: "normal",
    patron: /^(registro del órgano, )?sello \S+: OpenTimestamps pendiente en /,
    explicacion:
      "El sello de fecha está enviado y espera a entrar en un bloque de Bitcoin, lo que tarda unas horas. Vuelve a descargar la exportación más tarde y verifícala otra vez.",
  },
  {
    clave: "contenido_borrado",
    grupo: "normal",
    patron: /: contenido borrado; solo se comprueba la cadena$/,
    explicacion:
      "El contenido de estas entradas se borró al acabar su plazo de conservación. La cadena que las une se sigue comprobando entera.",
  },
  {
    clave: "acta_borrada",
    grupo: "atencion",
    patron: /^el acta no se puede cotejar: el contenido de su entrada está borrado$/,
    explicacion:
      "El contenido de la entrada del acta se borró al acabar su plazo de conservación, así que el acta que has dado no se ha comparado con el registro: no se confirma ni se descarta. El resto del registro se ha comprobado. Para comprobar el acta, da también el libro de actas del órgano, que guarda una copia del acta con sus firmas, o una copia del registro descargada antes del borrado.",
  },
  {
    clave: "sin_registro_del_organo",
    grupo: "normal",
    patron: /^sin el registro del órgano no se comprueban los pasos 9 y 10$/,
    explicacion:
      "Sin el registro del órgano no se comprueba que el censo del asunto sea el del órgano ni que el asunto esté en su lista de asuntos. Todo lo demás se ha comprobado.",
  },
  {
    clave: "recibo_de_contenido_borrado",
    grupo: "normal",
    patron: /^paso 11, recibo \d+: la entrada \d+ \([^)]*\) tiene el contenido borrado; solo se comprueban su número y su cabeza$/,
    explicacion:
      "El acto de este recibo se borró al acabar su plazo de conservación. Se comprueba que el registro tiene la entrada del recibo con la misma cabeza, pero no qué decía el acto.",
  },
  {
    clave: "recibos_sin_registro_del_organo",
    grupo: "atencion",
    patron: /^sin el registro del órgano no se comprueban los recibos \(paso 11\)$/,
    explicacion:
      "Has dado recibos, pero no se han comprobado: la clave con la que la instancia los firma está en el registro del órgano. Da también el registro del órgano.",
  },
  {
    clave: "sin_sello",
    grupo: "atencion",
    patron: /^(registro del órgano, )?sello \S+: sin prueba de /,
    explicacion:
      "Estas fases no tienen una prueba de fecha independiente: la instancia no las selló, y nada de fuera prueba cuándo se escribió el registro. En una prueba con datos inventados es lo esperado; en un acuerdo real, pregunta a quien administra la instancia.",
  },
  {
    clave: "voto_de_un_excluido",
    grupo: "normal",
    patron: /^entrada \d+ \((voto|voto_delegado|registrado_en_sesion)\): \S+ (declaró un conflicto de intereses|tiene un conflicto de intereses registrado) en la entrada \d+ y las reglas lo excluyen de la votación: su voto no cuenta en la ronda \d+$/,
    explicacion:
      "Alguien votó y, antes de que se cerrara la votación, declaró un conflicto de intereses o quedó registrado en la sesión. Las reglas del órgano lo excluyen de votar, así que su voto no cuenta: el recuento que ves ya lo tiene en cuenta.",
  },
  {
    clave: "delegacion_que_no_cuenta",
    grupo: "normal",
    patron: /^entrada \d+ \(delegacion\): la delegación de \S+ en \S+ no cuenta en la ronda \d+: .+$/,
    explicacion:
      "Alguien delegó su voto y esa delegación no cuenta en la votación, por ejemplo porque asistió, porque su representante no estaba, porque delegó otra vez o porque las reglas del órgano no lo admiten. El quórum que ves ya lo tiene en cuenta.",
  },
  {
    clave: "voto_delegado_que_no_cuenta",
    grupo: "normal",
    patron: /^entrada \d+ \(voto_delegado\): el voto de \S+ en nombre de \S+ no cuenta en la ronda \d+: .+$/,
    explicacion:
      "Alguien votó en nombre de otra persona, y ese voto no cuenta: la delegación no valía en esa votación, o a quien votó por ella lo excluye un conflicto de intereses. El recuento que ves ya lo tiene en cuenta.",
  },
  {
    clave: "voto_delegado_que_contradice",
    grupo: "normal",
    patron: /^entrada \d+ \(voto_delegado\): el voto de \S+ en nombre de \S+ en la ronda \d+ no es el que firmó en la entrada \d+: vale el que firmó$/,
    explicacion:
      "Alguien delegó su voto, y después votó también en persona, con otra opción que la de su representante. Cuenta lo que firmó quien delegó: el recuento que ves ya lo tiene en cuenta.",
  },
  {
    clave: "miembros_sin_credencial",
    grupo: "normal",
    patron: /^registro del órgano, entrada \d+ \((constitucion|composicion)\): \d+ miembro\(s\) sin credencial \([^)]*\): los (respaldan las firmas de los demás|respalda solo la firma de quien da fe)$/,
    explicacion:
      "Estos miembros entraron en el órgano sin una passkey ni un certificado, así que no firmaron su entrada: responden de ella quienes sí firmaron. Cuentan como los demás para saber si hay quórum. Si no sabes quiénes son, pregunta a quien da fe en el órgano.",
  },
  {
    clave: "votantes_invitados",
    grupo: "normal",
    patron: /^el asunto tiene \d+ votante\(s\) invitado\(s\), que no son miembros del órgano \([^)]*\)$/,
    explicacion:
      "En este asunto votan también personas que no son miembros del órgano. Las reglas del órgano dicen si se admiten, cuántas como máximo y quién las añade, y eso se ha comprobado. Su voto cuenta como el de un miembro, también para saber si hay quórum. Si no sabes quiénes son, pregunta a quien abrió el asunto.",
  },
  {
    clave: "votos_registrados",
    grupo: "normal",
    patron: /^cierre \d+: \d+ de los votos que cuentan no los firmó su titular: los registraron y confirmaron otros dos miembros$/,
    explicacion:
      "En esta sesión hubo votos en papel o a mano alzada, y las reglas del órgano los admiten. Quien vota así no firma: responden de su voto los dos miembros que lo registraron y lo confirmaron. El acta dice cuáles son.",
  },
  {
    clave: "registrado_que_contradice",
    grupo: "atencion",
    patron: /^entrada \d+ \(registrado_en_sesion\): (el voto registrado de \S+ en la ronda \d+ no es el que firmó (\S+ en su nombre )?en la entrada \d+: vale el que firmó( \S+)?|el conflicto de intereses registrado de \S+ no lo excluye de la ronda \d+: firmó su voto en la entrada \d+)$/,
    explicacion:
      "Dos miembros registraron en la sesión algo de otra persona que no cuadra con el voto que firmó ella, o quien la representa. Cuenta lo firmado, y el recuento que ves ya lo tiene en cuenta. Puede ser un error al anotar; pregunta a quienes lo registraron.",
  },
  {
    clave: "cargo_de_lo_registrado_sin_comprobar",
    grupo: "atencion",
    patron: /^entrada \d+ \(registrado_en_sesion\): \S+ (registra|confirma) con el cargo «[^»]+» del registro del órgano; sin el registro del órgano no se comprueba \(D50\)$/,
    explicacion:
      "Quien registró o confirmó algo en la sesión no tenía ese cargo al abrirse el asunto: dice que lo tiene en el registro del órgano, por ejemplo porque sustituye a quien lo tenía. Eso solo se comprueba con el registro del órgano. Da también el registro del órgano.",
  },
  {
    clave: "da_fe_sin_comprobar",
    grupo: "atencion",
    patron: /: sin las reglas no se comprueba que \S+ tenga el cargo que da fe(, ni que quede alguien con él)?$/,
    explicacion:
      "Las firmas de esta alta o baja de credencial, de este cambio de miembros o de esta clave nueva de la instancia valen, pero sin unas reglas que se puedan leer no se ha comprobado que quien da fe tenga el cargo que piden. Compruébalo con las reglas del órgano.",
  },
  {
    clave: "voto_repetido",
    grupo: "atencion",
    patron: /^entrada \d+ \((voto\): \S+ ya había votado|voto_delegado\): \S+ ya había votado en nombre de \S+|registrado_en_sesion\): el voto de \S+ ya estaba registrado) en la ronda \d+ y las reglas no permiten cambiar el voto: vale el de la entrada \d+$/,
    explicacion:
      "Hay más de un voto de la misma persona, o en su nombre, en una ronda, y las reglas del órgano no permiten cambiar el voto. Cuenta solo el primero: el recuento que ves ya lo tiene en cuenta. Una instancia al día rechaza el segundo.",
  },
  {
    clave: "da_fe_fuera_del_censo",
    grupo: "atencion",
    patron: /^entrada \d+ \(credencial\): firma de \S+: no está en el censo del asunto; sin el registro del órgano no se comprueba$/,
    explicacion:
      "Quien da fe de esta alta o baja de credencial entró en el órgano después de que se abriera el asunto, así que no está en su lista de miembros y su firma solo se comprueba con el registro del órgano. Da también el registro del órgano.",
  },
  {
    clave: "da_fe_con_otro_cargo",
    grupo: "atencion",
    patron: /^entrada \d+ \(credencial\): firma de \S+: no tiene en el censo el cargo que da fe en las reglas del asunto \([^)]*\); sin el registro del órgano no se comprueba$/,
    explicacion:
      "Quien da fe de esta alta o baja de credencial no tiene el cargo que da fe en las reglas del asunto: el órgano pudo cambiar ese cargo en su registro después de que se abriera el asunto. Su firma vale, pero su cargo solo se comprueba con el registro del órgano. Da también el registro del órgano.",
  },
  {
    clave: "cargo_del_acta_sin_comprobar",
    grupo: "atencion",
    patron: /^entrada \d+ \(firma_acta\): \S+ firma el acta como quien la (levanta|visa) con el cargo «[^»]+» del registro del órgano; sin el registro del órgano no se comprueba \(D50\)$/,
    explicacion:
      "Quien firma el acta no tenía ese cargo al abrirse el asunto: dice que lo tiene en el registro del órgano, por ejemplo porque sustituye a quien lo tenía. Eso solo se comprueba con el registro del órgano. Da también el registro del órgano.",
  },
  {
    clave: "cargo_del_acta_sin_reglas",
    grupo: "atencion",
    patron: /^paso 9: sin las reglas no se comprueba el cargo con el que firma la entrada \d+ \((firma_acta|registrado_en_sesion)\) en la posición \d+ del registro del órgano$/,
    explicacion:
      "Quien firma el acta, o lo registrado en la sesión, cita el registro del órgano para su cargo, pero sin unas reglas que se puedan leer no se sabe qué cargo piden. Compruébalo con las reglas del órgano.",
  },
  {
    clave: "clave_rotada_por_compromiso",
    grupo: "atencion",
    patron: /^paso 11, recibo \d+: su clave se rotó por compromiso; quien la tenía pudo firmarlo$/,
    explicacion:
      "Este recibo está firmado con una clave de la instancia que se cambió porque pudo caer en otras manos. La firma vale, pero no prueba que lo firmara la instancia: otra persona con la clave pudo hacerlo. Cuenta con lo que dicen el registro y el acta.",
  },
  {
    clave: "copia_de_credencial_que_falta",
    grupo: "atencion",
    patron: /^paso 9: el asunto no tiene la copia de la entrada \d+ \([^)]*\) del registro del órgano; su exportación puede ser anterior$/,
    explicacion:
      "El registro del órgano tiene un alta o una baja de credencial que este asunto, todavía abierto, no tiene. Si descargaste el asunto antes que el registro del órgano, es lo esperado: descarga los dos otra vez y verifícalos juntos. Si sigue saliendo, la instancia no ha llevado el cambio al asunto, y una credencial dada de baja podría seguir firmando en él.",
  },
  {
    clave: "sello_desconocido",
    grupo: "atencion",
    patron: /^(registro del órgano, )?sello \S+: atestación de OpenTimestamps desconocida/,
    explicacion: "Un sello trae una prueba de un tipo que este verificador no conoce, y no la ha comprobado.",
  },
  {
    clave: "reglas_no_valen",
    grupo: "atencion",
    patron: /^nivel 2: (las reglas de la apertura no valen|la modalidad «[^»]*» no se conoce)/,
    explicacion:
      "El verificador no ha podido leer las reglas o la modalidad del asunto: no ha comprobado los plazos ni ha recalculado el resultado.",
  },
  {
    clave: "plazos",
    grupo: "atencion",
    patron: /^nivel 2: plazos: /,
    explicacion: "Las reglas del órgano piden algo que el registro todavía no recoge. Compruébalo a mano.",
  },
];

/**
 * Los avisos de un mismo tipo, juntos.
 * @typedef {object} GrupoDeAvisos
 * @property {string} clave
 * @property {"normal" | "atencion"} grupo
 * @property {string} explicacion
 * @property {string[]} avisos los mensajes del núcleo, tal cual
 */

/**
 * Junta los avisos por su tipo, con su explicación. Primero van los que piden
 * atención; dentro de cada grupo, en el orden en que aparecen.
 *
 * @param {string[]} avisos
 * @returns {GrupoDeAvisos[]}
 */
export function gruposDeAvisos(avisos) {
  /** @type {Map<string, GrupoDeAvisos>} */
  const grupos = new Map();
  for (const aviso of avisos) {
    const clase = CLASES_DE_AVISO.find((c) => c.patron.test(aviso));
    const clave = clase?.clave ?? `otro:${aviso}`;
    let g = grupos.get(clave);
    if (!g) {
      g = clase
        ? { clave, grupo: clase.grupo, explicacion: clase.explicacion, avisos: [] }
        : { clave, grupo: "atencion", explicacion: "El verificador avisa de esto. Léelo con atención.", avisos: [] };
      grupos.set(clave, g);
    }
    g.avisos.push(aviso);
  }
  const todos = [...grupos.values()];
  return [...todos.filter((g) => g.grupo === "atencion"), ...todos.filter((g) => g.grupo === "normal")];
}

/**
 * Lo que significa el informe, en palabras sencillas, y qué hacer después.
 * @typedef {object} ResumenDeInforme
 * @property {string} titular
 * @property {string} detalle
 * @property {string[]} pasos
 */

/**
 * Qué ficheros se dieron además de la exportación.
 * @typedef {{ conActa: boolean, conConfianza: boolean, conOrgano?: boolean, conRecibos?: boolean, conLibro?: boolean }} FicherosDados
 */

/**
 * @param {ResultadoVerificacion} informe
 * @param {FicherosDados} dados
 * @returns {ResumenDeInforme}
 */
export function resumenDeInforme(informe, dados) {
  /** @type {string[]} */
  const pasos = [];
  if (!informe.verifica) {
    const primero = informe.fallos[0] ?? "";
    if (!dados.conConfianza && primero.includes("no encadena con ninguna autoridad de confianza")) {
      pasos.push(
        "Alguien firmó con un certificado electrónico. Da también el fichero de las autoridades de confianza y vuelve a mirar el resultado.",
      );
    }
    if (/^paso 11, recibo \d+:/.test(primero)) {
      pasos.push(
        "Un recibo no coincide con el registro. El recibo lo firmó la instancia: prueba que aceptó un acto que este registro no tiene, o que tiene distinto. Guárdalo.",
      );
    } else if (/^libro de actas/.test(primero)) {
      pasos.push(
        "La copia del libro de actas no cuadra con este asunto: no es la suya, le falta algo o alguien la ha cambiado. Comprueba que el libro es el de este órgano y que lo has descargado entero.",
      );
    } else if (/^(paso 9|paso 10|registro del órgano)/.test(primero)) {
      pasos.push(
        "El asunto no cuadra con el registro del órgano. Comprueba que el registro del órgano es el de este órgano y que lo has descargado entero.",
      );
    }
    pasos.push("Guarda los ficheros tal como están, sin abrirlos con otro programa.");
    pasos.push("Avisa a quien preside el órgano y a quien administra la instancia, con el primer fallo de la lista.");
    return {
      titular: "No te fíes de este registro: algo no cuadra.",
      detalle: "El primer fallo es el que importa: los siguientes pueden venir de él.",
      pasos,
    };
  }
  const atencion = gruposDeAvisos(informe.avisos).filter((g) => g.grupo === "atencion");
  if (atencion.length) pasos.push("Lee los avisos que piden atención, abajo.");
  const conElLibro = informe.ok.some((o) => /^libro de actas: /.test(o));
  if (!dados.conActa && !conElLibro) pasos.push("Si tienes el acta, dala también: así se comprueba que es la del registro y quién la firmó.");
  if (!dados.conOrgano) {
    pasos.push(
      "Si tienes el registro del órgano, dalo también: así se comprueba que el censo es el del órgano y que el asunto está en su lista.",
    );
  }
  const recibos = informe.ok.filter((o) => /^paso 11, recibo \d+:/.test(o)).length;
  return {
    titular: "El acuerdo verifica.",
    detalle:
      "Nadie ha cambiado, quitado ni añadido nada desde que se registró. Cada firma es de quien dice el censo, y el resultado es el que dan las reglas del órgano." +
      (recibos ? ` Los ${recibos} recibos coinciden con el registro: la instancia no ha quitado ni cambiado ninguno de esos actos.` : "") +
      (conElLibro ? " El acta y sus firmas se han comprobado con la copia del libro de actas." : ""),
    pasos,
  };
}

/** El tipo de fichero de cada `formato` que no es una exportación de un asunto. */
const FORMATOS = /** @type {Record<string, TipoDeFichero>} */ ({
  "votaciones/v1/confianza": "confianza",
  "votaciones/v1/exportacion_organo": "organo",
  "votaciones/v1/recibos": "recibos",
  "votaciones/v1/libro": "libro",
});

/**
 * Dice qué es un fichero por su contenido: el registro del órgano, los
 * recibos, el libro de actas o un fichero de confianza por su `formato`; cualquier otro JSON, una
 * exportación; cualquier otro texto, un acta.
 *
 * @param {Uint8Array} datos
 * @returns {TipoDeFichero}
 */
export function clasificarFichero(datos) {
  let texto;
  try {
    texto = new TextDecoder("utf-8", { fatal: true }).decode(datos);
  } catch {
    return "exportacion";
  }
  try {
    const valor = JSON.parse(texto);
    const formato = valor && typeof valor === "object" ? valor.formato : undefined;
    return (typeof formato === "string" && FORMATOS[formato]) || "exportacion";
  } catch {
    return "acta";
  }
}

/**
 * El SHA-256 de unos datos, en hexadecimal: el mismo que da `sha256sum`.
 *
 * @param {Uint8Array} datos
 * @returns {Promise<string>}
 */
export async function sha256Hex(datos) {
  const resumen = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", /** @type {BufferSource} */ (datos)));
  return Array.from(resumen, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Decodifica base64 sin depender de `Uint8Array.fromBase64`, que no tienen
 * todos los navegadores.
 *
 * @param {string} base64
 * @returns {Uint8Array}
 */
export function bytesDeBase64(base64) {
  const binario = atob(base64.replace(/\s+/g, ""));
  const bytes = new Uint8Array(binario.length);
  for (let i = 0; i < binario.length; i++) bytes[i] = binario.charCodeAt(i);
  return bytes;
}
