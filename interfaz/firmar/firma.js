// @ts-check
// La lógica de la página que firma con passkey (D31, A7), sin DOM ni red: se
// prueba en Node con el mismo WebAssembly que usa la página. No importa el
// pegamento del WebAssembly: recibe sus funciones como parámetros.
//
// Lo que hace: arma el acto desde la exportación del asunto, prepara la
// petición a la passkey con la huella del acto como `challenge`, convierte la
// respuesta en la firma del registro y, después, busca en la exportación nueva
// el acto que se firmó.
//
// Los nombres de este fichero no pueden coincidir con los del pegamento de
// wasm-bindgen, verificar/verificacion.js ni pagina.js: van en el mismo módulo
// de la página (interfaz/ensamblar.py lo comprueba).

/**
 * Un valor JSON cualquiera de la exportación.
 * @typedef {any} Json
 */

/**
 * Lo que devuelve `huellaActo` del WebAssembly.
 * @typedef {object} HuellaNucleo
 * @property {string} hex
 * @property {string} challenge
 * @property {() => void} free
 */

/**
 * Las funciones del núcleo que usa este fichero.
 * @typedef {object} Nucleo
 * @property {(acto: string) => HuellaNucleo} huellaActo
 * @property {(cabecera: string) => string} hashEntrada
 */

/**
 * La huella de un acto, ya copiada a JavaScript.
 * @typedef {{ hex: string, challenge: string }} HuellaDeActo
 */

/** Los actos que la página arma a partir de la exportación. */
export const ACTOS_DE_MIEMBRO = /** @type {const} */ ([
  "voto",
  "oposicion",
  "conflicto",
  "asistencia",
  "retirada",
  "firma_acta",
  "enterado",
  "voto_delegado",
  "delegacion",
]);

/** Los actos que la página solo enseña si las reglas admiten delegar (R8, D71). @type {readonly string[]} */
const DE_LA_DELEGACION = ["voto_delegado", "delegacion"];

/** @typedef {typeof ACTOS_DE_MIEMBRO[number]} ActoDeMiembro */

/** Las opciones de un voto (`docs/registro/README.md`, «Campos de cada acto»). */
export const OPCIONES_DE_VOTO = /** @type {const} */ (["a_favor", "en_contra", "abstencion", "bloqueo"]);
/** @typedef {(typeof OPCIONES_DE_VOTO)[number]} OpcionDeVoto */

/**
 * El algoritmo COSE de ES256: el único con el que la página crea passkeys. El
 * verificador acepta también EdDSA (Ed25519), pero ofrecerla no da nada: las
 * dos están en cuestión (D21, D53).
 */
const COSE_ES256 = -7;

/**
 * La fecha de un acto: RFC 3339 en UTC, sin fracciones de segundo.
 *
 * @param {Date} [ahora]
 * @returns {string}
 */
export function fechaDeActo(ahora = new Date()) {
  return ahora.toISOString().replace(/\.\d{3}Z$/, "Z");
}

/**
 * base64url sin relleno.
 *
 * @param {ArrayBuffer | Uint8Array} datos
 * @returns {string}
 */
export function base64url(datos) {
  const bytes = datos instanceof Uint8Array ? datos : new Uint8Array(datos);
  let binario = "";
  for (const b of bytes) binario += String.fromCharCode(b);
  return btoa(binario).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Decodifica base64url, con o sin relleno.
 *
 * @param {string} texto
 * @returns {Uint8Array}
 */
export function bytesDeBase64url(texto) {
  const b64 = texto.replace(/-/g, "+").replace(/_/g, "/");
  const binario = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  const bytes = new Uint8Array(binario.length);
  for (let i = 0; i < binario.length; i++) bytes[i] = binario.charCodeAt(i);
  return bytes;
}

/**
 * Las entradas de una exportación.
 *
 * @param {Json} exportacion
 * @returns {Json[]}
 */
function entradasDe(exportacion) {
  const entradas = exportacion?.entradas;
  if (!Array.isArray(entradas) || entradas.length === 0) throw new Error("la exportación no tiene entradas");
  return entradas;
}

/**
 * El acto de apertura del asunto: su censo y su instancia.
 *
 * @param {Json} exportacion
 * @returns {Json}
 */
export function aperturaDe(exportacion) {
  const primera = entradasDe(exportacion)[0];
  const acto = primera?.contenido?.acto;
  if (primera?.cabecera?.tipo !== "apertura" || !acto) throw new Error("la primera entrada no es la apertura");
  return acto;
}

/**
 * El origen y el identificador WebAuthn de la instancia, de un acto de
 * apertura: a ellos queda atada la firma.
 *
 * @param {Json} apertura
 * @returns {{ origen: string, rpId: string }}
 */
export function instanciaDe(apertura) {
  const origen = apertura?.instancia?.origen;
  const rpId = apertura?.instancia?.rp_id;
  if (typeof origen !== "string" || typeof rpId !== "string") throw new Error("la apertura no dice la instancia");
  return { origen, rpId };
}

/** Lo único que firma un votante invitado (D72). @type {readonly ActoDeMiembro[]} */
const ACTOS_DE_INVITADO = ["voto", "conflicto", "asistencia", "retirada"];

/**
 * Los votantes invitados de un asunto (D72): no son miembros del órgano, votan
 * solo en él y no tienen cargo. Van en la forma de un miembro del censo.
 *
 * @param {Json} exportacion
 * @returns {MiembroDelCenso[]}
 */
export function invitadosDelAsunto(exportacion) {
  return invitadosDe(aperturaDe(exportacion));
}

/** Los de una apertura. @param {Json} apertura @returns {MiembroDelCenso[]} */
function invitadosDe(apertura) {
  return (Array.isArray(apertura?.invitados) ? apertura.invitados : [])
    .filter((/** @type {Json} */ m) => typeof m?.miembro === "string")
    .map((/** @type {Json} */ m) => ({ miembro: m.miembro, cargo: null, voto: true, credenciales: Array.isArray(m.credenciales) ? m.credenciales : [] }));
}

/**
 * Si esta persona es un votante invitado del asunto (D72).
 * @param {Json} exportacion
 * @param {string | null | undefined} miembro
 */
export function esInvitado(exportacion, miembro) {
  return Boolean(miembro) && invitadosDelAsunto(exportacion).some((m) => m.miembro === miembro);
}

/**
 * Todos los que participan en un asunto: su censo y sus votantes invitados.
 * @param {Json} exportacion
 * @returns {Json[]}
 */
export function quienesParticipan(exportacion) {
  const censo = aperturaDe(exportacion)?.censo;
  return [...(Array.isArray(censo) ? censo : []), ...invitadosDelAsunto(exportacion)];
}

/**
 * Quiénes son los votantes invitados del asunto, para quien lo mira. "" si no hay.
 * @param {Json} exportacion
 */
export function notaDeInvitados(exportacion) {
  const quienes = invitadosDelAsunto(exportacion).map((m) => m.miembro);
  if (quienes.length === 0) return "";
  return quienes.length === 1
    ? `${quienes[0]} es votante invitado: no es miembro del órgano y vota solo en este asunto.`
    : `${enumerar(quienes)} son votantes invitados: no son miembros del órgano y votan solo en este asunto.`;
}

/**
 * Las passkeys de un miembro en el censo de una apertura o en la composición
 * de una constitución.
 *
 * @param {Json} acto la apertura o la constitución
 * @param {string} miembro
 * @returns {string[]} los identificadores de sus credenciales, en base64url
 */
export function passkeysDe(acto, miembro) {
  const lista = acto?.tipo === "constitucion" ? acto?.composicion : acto?.censo;
  const censo = [...(Array.isArray(lista) ? lista : []), ...invitadosDe(acto)];
  const m = censo.find((/** @type {Json} */ x) => x?.miembro === miembro);
  if (!m) throw new Error(`${miembro} no está en el censo`);
  const ids = (Array.isArray(m.credenciales) ? m.credenciales : [])
    .filter((/** @type {Json} */ c) => c?.metodo === "webauthn" && typeof c.id === "string")
    .map((/** @type {Json} */ c) => /** @type {string} */ (c.id));
  if (ids.length === 0) throw new Error(`${miembro} no tiene ninguna passkey en el censo`);
  return ids;
}

/**
 * Las passkeys activas de un miembro en un asunto abierto: las del censo de la
 * apertura con las altas y las bajas que la capa ha copiado al asunto en
 * entradas `credencial` (D25, D37). Una passkey dada de baja ya no firma.
 *
 * @param {Json} exportacion
 * @param {string} miembro
 * @returns {string[]} los identificadores de sus credenciales, en base64url
 */
export function passkeysEnElAsunto(exportacion, miembro) {
  const ids = passkeysDe(aperturaDe(exportacion), miembro);
  for (const e of entradasDe(exportacion)) {
    const acto = e?.cabecera?.tipo === "credencial" ? e?.contenido?.acto : null;
    if (acto?.miembro !== miembro || acto?.credencial?.metodo !== "webauthn") continue;
    const id = acto.credencial.id;
    if (acto.tipo === "alta_credencial" && !ids.includes(id)) ids.push(id);
    if (acto.tipo === "baja_credencial") ids.splice(0, ids.length, ...ids.filter((x) => x !== id));
  }
  if (ids.length === 0) throw new Error(`${miembro} no tiene ninguna passkey activa en este asunto`);
  return ids;
}

/**
 * La última entrada de un tipo, o null.
 *
 * @param {Json} exportacion
 * @param {string} tipo
 * @returns {Json | null}
 */
export function ultimaDeTipo(exportacion, tipo) {
  const entradas = entradasDe(exportacion);
  for (let i = entradas.length - 1; i >= 0; i--) {
    if (entradas[i]?.cabecera?.tipo === tipo) return entradas[i];
  }
  return null;
}

/**
 * Por qué se vota otra vez en la última ronda: el cierre anterior a su
 * apertura, si dice `repetir`. Con el quórum sin cumplir es una ronda por
 * escrito sin quórum (D61); con él cumplido, un empate (R6). Sin un cierre
 * que repita (la primera ronda, o la primera en sesión tras el procedimiento
 * escrito, D28), null.
 * @param {Json} exportacion
 * @returns {"sin_quorum" | "empate" | null}
 */
export function motivoDeLaRonda(exportacion) {
  const entradas = Array.isArray(exportacion?.entradas) ? exportacion.entradas : [];
  let i = entradas.length - 1;
  while (i >= 0 && entradas[i]?.cabecera?.tipo !== "apertura_votacion") i--;
  for (let j = i - 1; j >= 0; j--) {
    const tipo = entradas[j]?.cabecera?.tipo;
    if (tipo === "cierre") {
      const cierre = entradas[j]?.contenido;
      if (cierre?.resultado !== "repetir") return null;
      return cierre?.quorum?.cumple === false ? "sin_quorum" : "empate";
    }
    if (tipo === "apertura_votacion" || tipo === "fin_procedimiento_escrito") return null;
  }
  return null;
}

/**
 * El texto de una versión de la propuesta, por su SHA-256.
 *
 * @param {Json} exportacion
 * @param {string} sha256Texto
 * @returns {string | null}
 */
export function textoDeVersion(exportacion, sha256Texto) {
  const v = entradasDe(exportacion).find(
    (e) => e?.cabecera?.tipo === "version_propuesta" && e?.contenido?.sha256_texto === sha256Texto,
  );
  return typeof v?.contenido?.texto === "string" ? v.contenido.texto : null;
}

/**
 * La propuesta que se enseña en el asunto (#57): el texto que fija la última
 * `apertura_votacion` o el `fin_sin_votacion` (`fijada`), o, si no hay ninguno
 * o llegó una versión después (un asunto que pasa a sesión, D28), la última
 * `version_propuesta` hasta ahora. Con el contenido borrado (R17), versión,
 * SHA-256 y texto son null; si solo falta el texto, también. Quien lo pinta
 * coteja el texto con `sha256`. Sin ninguna versión, null.
 *
 * @param {Json} exportacion
 * @returns {{ version: string | null, sha256: string | null, texto: string | null, fijada: "apertura_votacion" | "fin_sin_votacion" | null } | null}
 */
export function propuestaDelAsunto(exportacion) {
  const entradas = entradasDe(exportacion);
  let fija = -1;
  let ultimaVersion = -1;
  entradas.forEach((e, i) => {
    const tipo = e?.cabecera?.tipo;
    if (tipo === "apertura_votacion" || tipo === "fin_sin_votacion") fija = i;
    if (tipo === "version_propuesta") ultimaVersion = i;
  });
  if (fija >= 0 && fija > ultimaVersion) {
    const c = entradas[fija]?.contenido;
    const sha256 = typeof c?.sha256_texto === "string" ? c.sha256_texto : null;
    return {
      version: typeof c?.version === "string" || typeof c?.version === "number" ? String(c.version) : null,
      sha256,
      texto: sha256 === null ? null : textoDeVersion(exportacion, sha256),
      fijada: entradas[fija].cabecera.tipo,
    };
  }
  if (ultimaVersion < 0) return null;
  const c = entradas[ultimaVersion]?.contenido;
  const sha256 = typeof c?.sha256_texto === "string" ? c.sha256_texto : null;
  return {
    version: typeof c?.version === "string" || typeof c?.version === "number" ? String(c.version) : null,
    sha256,
    texto: sha256 !== null && typeof c?.texto === "string" ? c.texto : null,
    fijada: null,
  };
}

/**
 * Los campos propios de cada acto (`docs/registro/README.md`, «Campos de cada
 * acto»), sacados de la exportación y de lo que elige quien firma.
 *
 * - voto: la ronda y el texto de la última `apertura_votacion`, y la opción;
 * - asistencia y retirada: la última `convocatoria`;
 * - enterado: la última `version_propuesta`, con el hash de su entrada, su
 *   versión y el SHA-256 de su texto (D59);
 * - firma_acta: el SHA-256 del acta, que la página calcula del texto que
 *   enseña, y el papel. Si quien firma tiene el cargo del papel en el
 *   registro del órgano y no en el censo, la posición que cita (D50,
 *   `citaParaElActa`).
 *
 * @param {Json} exportacion
 * @param {Nucleo} nucleo
 * @param {ActoDeMiembro} tipo
 * @param {{ opcion?: string, papel?: string, sha256Acta?: string, registroOrgano?: { n: number, cabeza: string } | null,
 *   en?: string, enNombreDe?: string, delegacion?: number }} eleccion `en`, en quién se delega; `enNombreDe` y `delegacion`, por
 *   quién se vota y la posición de la delegación que lo autoriza
 * @returns {Record<string, Json>}
 */
export function camposDe(exportacion, nucleo, tipo, eleccion) {
  switch (tipo) {
    case "voto": {
      const v = ultimaDeTipo(exportacion, "apertura_votacion");
      if (!v) throw new Error("no hay ninguna votación abierta");
      if (!OPCIONES_DE_VOTO.includes(/** @type {any} */ (eleccion.opcion))) throw new Error("falta la opción del voto");
      return { ronda: v.contenido.ronda, sha256_texto: v.contenido.sha256_texto, opcion: eleccion.opcion };
    }
    case "voto_delegado": {
      const cita = eleccion.delegacion === undefined ? undefined : entradasDe(exportacion)[eleccion.delegacion];
      if (!eleccion.enNombreDe || cita?.cabecera?.tipo !== "delegacion") throw new Error("elige en nombre de quién votas");
      return {
        ...camposDe(exportacion, nucleo, "voto", eleccion),
        delegacion: nucleo.hashEntrada(JSON.stringify(cita.cabecera)),
        en_nombre_de: eleccion.enNombreDe,
      };
    }
    case "delegacion": {
      if (!eleccion.en) throw new Error("elige en quién delegas tu voto");
      return { ...camposDe(exportacion, nucleo, "asistencia", {}), en: eleccion.en };
    }
    case "asistencia":
    case "retirada": {
      const c = ultimaDeTipo(exportacion, "convocatoria");
      if (!c) throw new Error("no hay ninguna convocatoria");
      return { convocatoria: nucleo.hashEntrada(JSON.stringify(c.cabecera)) };
    }
    case "firma_acta": {
      if (!ultimaDeTipo(exportacion, "acta")) throw new Error("todavía no hay acta");
      if (eleccion.papel !== "levanta" && eleccion.papel !== "visa") throw new Error("falta el papel: levanta o visa");
      if (!eleccion.sha256Acta) throw new Error("falta el acta");
      return {
        sha256_acta: eleccion.sha256Acta,
        papel: eleccion.papel,
        ...(eleccion.registroOrgano ? { registro_organo: { n: eleccion.registroOrgano.n, cabeza: eleccion.registroOrgano.cabeza } } : {}),
      };
    }
    case "enterado": {
      const v = ultimaDeTipo(exportacion, "version_propuesta");
      if (!v) throw new Error("todavía no hay ningún texto del que acusar recibo");
      return {
        entrada_version: nucleo.hashEntrada(JSON.stringify(v.cabecera)),
        version: v.contenido.version,
        sha256_texto: v.contenido.sha256_texto,
      };
    }
    case "oposicion":
    case "conflicto":
      return {};
  }
}

/**
 * Arma un acto de un miembro sobre el asunto, con la apertura y la cabeza que
 * ve ahora (`docs/registro/README.md`, «Actos firmados»). Los hashes los
 * calcula el núcleo.
 *
 * @param {Json} exportacion
 * @param {Nucleo} nucleo
 * @param {ActoDeMiembro | "convocatoria" | "registrado_en_sesion"} tipo
 * @param {string} miembro
 * @param {Record<string, Json>} campos
 * @param {string} fecha
 * @returns {Record<string, Json>}
 */
export function armarActo(exportacion, nucleo, tipo, miembro, campos, fecha) {
  const entradas = entradasDe(exportacion);
  const apertura = nucleo.hashEntrada(JSON.stringify(entradas[0].cabecera));
  const cabeza = nucleo.hashEntrada(JSON.stringify(entradas[entradas.length - 1].cabecera));
  return {
    formato: "votaciones/v1/acto",
    organo: exportacion.organo,
    asunto: exportacion.asunto,
    tipo,
    apertura,
    cabeza,
    miembro,
    fecha,
    ...campos,
  };
}

/**
 * La huella del acto, que se enseña antes de firmar y es el `challenge`.
 *
 * @param {Nucleo} nucleo
 * @param {Json} acto
 * @returns {HuellaDeActo}
 */
export function huellaDe(nucleo, acto) {
  const h = nucleo.huellaActo(JSON.stringify(acto));
  try {
    return { hex: h.hex, challenge: h.challenge };
  } finally {
    h.free();
  }
}

/**
 * Las opciones de `navigator.credentials.get`: el `challenge` es la huella
 * del acto, y solo valen las passkeys del miembro en el censo.
 *
 * @param {HuellaDeActo} huella
 * @param {string} rpId
 * @param {string[]} passkeys
 * @returns {PublicKeyCredentialRequestOptions}
 */
export function peticionDeFirma(huella, rpId, passkeys) {
  return {
    challenge: /** @type {BufferSource} */ (bytesDeBase64url(huella.challenge)),
    rpId,
    allowCredentials: passkeys.map((id) => ({ type: "public-key", id: /** @type {BufferSource} */ (bytesDeBase64url(id)) })),
    userVerification: "required",
    timeout: 120000,
  };
}

/**
 * La respuesta de una passkey, con lo que se usa de ella.
 * @typedef {object} Asercion
 * @property {string} id
 * @property {{ authenticatorData: ArrayBuffer, clientDataJSON: ArrayBuffer, signature: ArrayBuffer }} response
 */

/**
 * La firma del registro a partir de la respuesta de la passkey. Comprueba
 * antes que el navegador firmó la huella que se enseñó, en el origen de la
 * apertura.
 *
 * @param {Asercion} asercion
 * @param {HuellaDeActo} huella
 * @param {string} origen
 * @returns {Record<string, string>}
 */
export function firmaDe(asercion, huella, origen) {
  const clientData = JSON.parse(new TextDecoder().decode(asercion.response.clientDataJSON));
  if (clientData.type !== "webauthn.get") throw new Error("la passkey no ha firmado una aserción");
  if (clientData.challenge !== huella.challenge) throw new Error("la passkey ha firmado otra huella");
  if (clientData.origin !== origen) {
    throw new Error(`la firma es del origen ${clientData.origin} y la apertura dice ${origen}`);
  }
  return {
    metodo: "webauthn",
    credencial: asercion.id,
    authenticator_data: base64url(asercion.response.authenticatorData),
    client_data_json: base64url(asercion.response.clientDataJSON),
    firma: base64url(asercion.response.signature),
  };
}

/**
 * Las opciones de `navigator.credentials.get` para entrar en la instancia
 * (D34). El `challenge` es el reto de la sesión, `H("votaciones/v1/sesion",
 * nonce)`, que calcula el núcleo: no es nunca la huella de un acto (A14). Si
 * el navegador recuerda passkeys de esta instancia, solo valen esas; si no,
 * vale cualquier passkey descubrible de este sitio.
 *
 * @param {string} reto el `challenge` en base64url
 * @param {string} rpId
 * @param {string[]} passkeys los id de las passkeys recordadas
 * @returns {PublicKeyCredentialRequestOptions}
 */
export function peticionDeEntrada(reto, rpId, passkeys) {
  return {
    challenge: /** @type {BufferSource} */ (bytesDeBase64url(reto)),
    rpId,
    allowCredentials: passkeys.map((id) => ({ type: "public-key", id: /** @type {BufferSource} */ (bytesDeBase64url(id)) })),
    userVerification: "required",
    timeout: 120000,
  };
}

/**
 * El cuerpo de `POST /v1/sesion` a partir de la respuesta de la passkey.
 * Comprueba antes que firmó el reto de la sesión en este origen.
 *
 * @param {Asercion} asercion
 * @param {string} nonce el nonce del servidor, en base64url
 * @param {string} reto el reto que se pidió firmar, en base64url
 * @param {string} origen
 * @returns {Record<string, string>}
 */
export function cuerpoDeEntrada(asercion, nonce, reto, origen) {
  const clientData = JSON.parse(new TextDecoder().decode(asercion.response.clientDataJSON));
  if (clientData.type !== "webauthn.get") throw new Error("la passkey no ha firmado una aserción");
  if (clientData.challenge !== reto) throw new Error("la passkey ha firmado otro reto");
  if (clientData.origin !== origen) throw new Error(`la passkey ha firmado para ${clientData.origin}, no para ${origen}`);
  return {
    nonce,
    credencial: asercion.id,
    authenticator_data: base64url(asercion.response.authenticatorData),
    client_data_json: base64url(asercion.response.clientDataJSON),
    firma: base64url(asercion.response.signature),
  };
}

/**
 * Una passkey que recuerda el navegador: su id y el seudónimo con el que se
 * creó o con el que entró.
 * @typedef {{ id: string, miembro: string }} PasskeyRecordada
 */

/**
 * La lista de passkeys recordadas con una más, sin repetir id. La última va
 * primero.
 *
 * @param {PasskeyRecordada[]} lista
 * @param {PasskeyRecordada} nueva
 * @returns {PasskeyRecordada[]}
 */
export function recordarPasskey(lista, nueva) {
  const validas = Array.isArray(lista) ? lista.filter((p) => p && typeof p.id === "string" && typeof p.miembro === "string") : [];
  return [nueva, ...validas.filter((p) => p.id !== nueva.id)];
}

/**
 * Lo que ha pasado en el registro del órgano desde la última visita (A8,
 * D34), en palabras sencillas: las entradas con número mayor que `vista`.
 * Con `vista` nula, es la primera visita desde este navegador y son todas.
 *
 * @param {Json} registro la exportación del registro del órgano
 * @param {number | null} vista el número de la última entrada que se vio
 * @returns {{ lineas: string[], ultima: number }}
 */
export function novedadesDelRegistro(registro, vista) {
  const entradas = Array.isArray(registro?.entradas) ? registro.entradas : [];
  const ultima = entradas.length ? Number(entradas[entradas.length - 1].cabecera.n) : -1;
  const nuevas = entradas.filter((/** @type {Json} */ e) => vista === null || Number(e.cabecera.n) > vista);
  const lineas = nuevas.map((/** @type {Json} */ e) => {
    const { n, tipo, fecha } = e.cabecera;
    const c = e.contenido ?? null;
    const cuando = fechaLegible(fecha);
    switch (tipo) {
      case "constitucion": {
        const miembros = Array.isArray(c?.acto?.composicion) ? c.acto.composicion.map((/** @type {Json} */ m) => `${m.miembro}${miembrosSinPasskey([m]).length ? " (sin passkey)" : ""}`).join(", ") : "";
        return `Entrada ${n}, ${cuando}: el órgano quedó constituido${miembros ? `, con ${miembros}` : ""}.`;
      }
      case "asunto_abierto":
        return `Entrada ${n}, ${cuando}: se abrió el asunto ${c?.asunto ?? "(contenido borrado)"}.`;
      case "asunto_cerrado":
        return `Entrada ${n}, ${cuando}: se cerró el asunto ${c?.asunto ?? "(contenido borrado)"}.`;
      case "alta_credencial": {
        const a = c?.acto;
        if (!a) return `Entrada ${n}, ${cuando}: se dio de alta una passkey (contenido borrado).`;
        const fe = Array.isArray(c.firmas) ? c.firmas[1]?.miembro : null;
        return `Entrada ${n}, ${cuando}: ${a.miembro} dio de alta la passkey ${nombreDePasskey(a.credencial)}${fe ? `, y ${fe} dio fe` : ""}. Si no la diste tú, avisa a quien da fe.`;
      }
      case "baja_credencial": {
        const a = c?.acto;
        if (!a) return `Entrada ${n}, ${cuando}: se dio de baja una passkey (contenido borrado).`;
        const quien = Array.isArray(c.firmas) ? c.firmas[0]?.miembro : null;
        return `Entrada ${n}, ${cuando}: se dio de baja la passkey ${nombreDePasskey(a.credencial)} de ${a.miembro} (${NOMBRES_DE_MOTIVO[a.motivo] ?? a.motivo})${quien ? `, con la firma de ${quien}` : ""}.`;
      }
      case "composicion": {
        const a = c?.acto;
        if (!a) return `Entrada ${n}, ${cuando}: cambió la composición del órgano (contenido borrado).`;
        const fe = Array.isArray(c.firmas) ? c.firmas[c.firmas.length - 1]?.miembro : null;
        return `Entrada ${n}, ${cuando}: cambió la composición del órgano: ${cambiosLegibles(a.cambios)}${fe ? `, y ${fe} dio fe` : ""}.`;
      }
      case "invitados": {
        const a = c?.acto;
        if (!a) return `Entrada ${n}, ${cuando}: cambiaron los votantes invitados (contenido borrado).`;
        const fe = Array.isArray(c.firmas) ? c.firmas[c.firmas.length - 1]?.miembro : null;
        return `Entrada ${n}, ${cuando}: votantes invitados: ${cambiosLegibles(a.cambios)}${fe ? `, y ${fe} dio fe` : ""}.`;
      }
      case "clave_instancia": {
        const a = c?.acto;
        if (!a) return `Entrada ${n}, ${cuando}: la instancia firma los recibos con una clave nueva (contenido borrado).`;
        const quien = Array.isArray(c.firmas) ? c.firmas[0]?.miembro : null;
        const clave = String(a.clave_instancia?.id ?? "?").slice(0, 12);
        return `Entrada ${n}, ${cuando}: la instancia firma los recibos con una clave nueva (${clave}…), ${NOMBRES_DE_MOTIVO_DE_ROTACION[a.motivo] ?? a.motivo}${quien ? `, con la firma de ${quien}` : ""}.${a.motivo === "compromiso" ? " Los recibos firmados con la anterior piden atención." : ""}`;
      }
      default:
        return `Entrada ${n}, ${cuando}: «${tipo}». Léela en la exportación del registro del órgano.`;
    }
  });
  return { lineas, ultima };
}

/**
 * Las opciones de `navigator.credentials.create` para dar de alta una passkey
 * de un miembro, solo con ES256.
 *
 * @param {string} rpId
 * @param {string} miembro el seudónimo del miembro en el censo
 * @param {Uint8Array} aleatorio 64 bytes aleatorios: 32 de challenge y 32 de id de usuario
 * @returns {PublicKeyCredentialCreationOptions}
 */
export function peticionDeAlta(rpId, miembro, aleatorio) {
  if (aleatorio.length !== 64) throw new Error("hacen falta 64 bytes aleatorios");
  return {
    rp: { id: rpId, name: "votaciones" },
    user: { id: /** @type {BufferSource} */ (aleatorio.slice(32)), name: miembro, displayName: miembro },
    challenge: /** @type {BufferSource} */ (aleatorio.slice(0, 32)),
    pubKeyCredParams: [{ type: "public-key", alg: COSE_ES256 }],
    // Descubrible: así se puede entrar sin que el navegador recuerde su id (D34).
    authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
    attestation: "none",
    timeout: 120000,
  };
}

/**
 * La respuesta de una passkey nueva, con lo que se usa de ella.
 * @typedef {object} Alta
 * @property {string} id
 * @property {{ getPublicKey: () => ArrayBuffer | null, getPublicKeyAlgorithm: () => number }} response
 */

/**
 * La credencial pública de una passkey nueva, como va en el censo.
 *
 * @param {Alta} alta
 * @returns {Record<string, string>}
 */
export function credencialDe(alta) {
  if (alta.response.getPublicKeyAlgorithm() !== COSE_ES256) throw new Error("la passkey no es ES256");
  const spki = alta.response.getPublicKey();
  if (!spki) throw new Error("el navegador no da la clave pública de la passkey");
  return { metodo: "webauthn", id: alta.id, alg: "ES256", clave_publica: base64url(spki) };
}

/**
 * La entrada de la exportación cuyo acto tiene esta huella, o null. Es como la
 * página comprueba que lo registrado es lo que enseñó.
 *
 * @param {Json} exportacion
 * @param {Nucleo} nucleo
 * @param {string} huellaHex
 * @returns {Json | null}
 */
export function entradaConHuella(exportacion, nucleo, huellaHex) {
  for (const e of entradasDe(exportacion)) {
    const acto = e?.contenido?.acto;
    if (acto && typeof acto === "object" && huellaDe(nucleo, acto).hex === huellaHex) return e;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Abrir un asunto con un formulario (#20): lo que manda cada miembro al crear
// su passkey, los plazos de las reglas y la apertura.

/**
 * Un miembro de la composición del órgano o del censo de un asunto, como va
 * en el registro.
 * @typedef {{ miembro: string, cargo?: string | null, voto: boolean, credenciales: Record<string, string>[] }} MiembroDelCenso
 */

/**
 * La posición del registro del órgano que cita una apertura, con la
 * composición vigente: la de la constitución con las altas y las bajas de
 * credenciales (D37).
 * `invitados` son los votantes invitados (D72), y `salieron`, quienes ya no están
 * en el órgano ni entre ellos y tienen alguna passkey sin dar de baja (D75). Las
 * dos faltan si no hay nadie.
 * @typedef {{ miembro: string, credenciales: MiembroDelCenso["credenciales"] }} ConPasskeys
 * @typedef {{ n: number, cabeza: string, composicion: MiembroDelCenso[], invitados?: ConPasskeys[], salieron?: ConPasskeys[] }} PosicionDelOrgano
 */

/**
 * Lo que da `GET /v1/organos/{organo}`: la instancia, sus algoritmos, su
 * clave, la posición del registro del órgano (null si no está constituido) y
 * las reglas del órgano.
 * @typedef {object} InfoOrgano
 * @property {string} organo
 * @property {{ origen: string, rp_id: string }} instancia
 * @property {string[]} algoritmos
 * @property {{ id: string, alg: string, clave_publica: string }} clave_instancia
 * @property {string | null} [clave_vigente] el id de la clave con la que la instancia firma hoy los recibos del órgano (D43)
 * @property {string | null} [da_fe_vigente] el cargo que da fe de las passkeys según el registro del órgano (D51)
 * @property {PosicionDelOrgano | null} registro_organo
 * @property {{ fichero: string, yaml: string, version_esquema: number, cargos: string[],
 *   tipos_de_asunto: Record<string, { se_vota: boolean, admite_procedimiento_escrito: boolean, acuse?: boolean }>,
 *   procedimiento_escrito: { permitido: boolean, plazos_minimos: { deliberacion: string, votacion: string } | null,
 *     oposicion_hasta?: "hasta_abrir_votacion" | "hasta_cerrar_votacion" | null,
 *     oposicion_minimo?: number | null, oposicion_efecto?: "pasa_a_sesion" | "decae" | null },
 *   voto?: { opciones: OpcionDeVoto[], bloqueo_cuenta_como?: "en_contra" | "abstencion" | null,
 *     se_puede_cambiar_hasta_el_cierre?: boolean,
 *     fuera_de_la_plataforma?: { medios: string[], registra: string, confirma: string } | null },
 *   conflicto_de_intereses?: { excluye_de: string[] },
 *   delegacion?: { permitida: boolean, en: string | null, maximo_por_persona: number | null },
 *   invitados?: { tipos_de_asunto: string[], anade: string, maximo: number } | null,
 *   credenciales: { da_fe: string },
 *   acta?: { levanta: string, visa: string | null },
 *   convocatoria?: { quien_convoca: string[], antelacion_minima: string, segunda: string | null,
 *     canales: string[], formas: string[] } }} reglas
 */

/**
 * El cargo que da fe de las passkeys del órgano: el de su registro (D51), que
 * da la instancia, o el de las reglas si la instancia no lo da (una versión
 * anterior). Puede no ser el de las reglas hasta que se registre el cambio.
 *
 * @param {InfoOrgano} info
 * @returns {string}
 */
export function cargoQueDaFe(info) {
  return info.da_fe_vigente ?? info.reglas.credenciales.da_fe;
}

/**
 * Lo que «Crear mi passkey» da para mandar a quien prepara la constitución:
 * el seudónimo con su credencial.
 *
 * @param {string} miembro
 * @param {Record<string, string>} credencial
 */
export function envioDeAlta(miembro, credencial) {
  return { miembro, credencial };
}

/**
 * Lo que viaja en un enlace entre personas (D40): `envio`, lo que da «Crear mi
 * passkey», o `paquete`, un alta o una baja con sus firmas.
 * @typedef {"envio" | "paquete"} ClaveDeEnlace
 */

/** @type {readonly ClaveDeEnlace[]} */
const CLAVES_DE_ENLACE = ["envio", "paquete"];

/**
 * El enlace a la página que firma de esta instancia con un valor en el
 * fragmento, en base64url (D40). El navegador no manda el fragmento al
 * servidor: la instancia no lo ve ni lo guarda (D38).
 *
 * @param {string} origen el origen de la instancia, como `location.origin`
 * @param {string} organo el órgano, o "" para lo que da «Crear mi passkey» en el inicio
 * @param {ClaveDeEnlace} clave
 * @param {Json} valor
 * @param {string} [asunto] el asunto, si lo que lleva es de uno (D68)
 * @returns {string}
 */
export function enlaceDe(origen, organo, clave, valor, asunto = "") {
  const datos = base64url(new TextEncoder().encode(JSON.stringify(valor)));
  // Sin órgano, lo que da «Crear mi passkey» en el inicio: la passkey es de
  // la instancia, no de un órgano, y vale en cualquiera de ellos (D64).
  const consulta = organo ? `?${new URLSearchParams(asunto ? { organo, asunto } : { organo })}` : "";
  return `${origen}/firmar${consulta}#${clave}=${datos}`;
}

/**
 * Lee un enlace de `enlaceDe`. Si el texto no es un enlace con `#envio=` o
 * `#paquete=`, devuelve `null`: entonces se lee como JSON.
 *
 * @param {string} texto
 * @returns {{ origen: string, organo: string | null, asunto: string | null, clave: ClaveDeEnlace, json: string } | null}
 */
export function leerEnlace(texto) {
  const limpio = texto.trim();
  if (!/^https?:\/\//.test(limpio)) return null;
  let url;
  try {
    url = new URL(limpio);
  } catch {
    return null;
  }
  const [clave, ...resto] = url.hash.replace(/^#/, "").split("=");
  const tipo = CLAVES_DE_ENLACE.find((c) => c === clave);
  if (!tipo) return null;
  const datos = resto.join("=");
  let json;
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(datos)) throw new Error();
    json = new TextDecoder("utf-8", { fatal: true }).decode(bytesDeBase64url(datos));
    JSON.parse(json);
  } catch {
    throw new Error("el enlace está cortado o cambiado: pide que te lo manden otra vez, o pega el texto que va con él");
  }
  return { origen: url.origin, organo: url.searchParams.get("organo"), asunto: url.searchParams.get("asunto"), clave: tipo, json };
}

/**
 * El JSON de un texto pegado: el del enlace si es un enlace de la clave que se
 * espera, o el propio texto.
 *
 * @param {string} texto
 * @param {ClaveDeEnlace} clave
 * @returns {string}
 */
function jsonDeEnlaceOTexto(texto, clave) {
  const enlace = leerEnlace(texto);
  if (!enlace) return texto;
  if (enlace.clave !== clave) {
    throw new Error(
      enlace.clave === "paquete"
        ? "este enlace es un alta o una baja de una passkey: ábrelo, o pégalo en «Firmar o enviar un alta o una baja que te han mandado»"
        : "este enlace es lo que da «Crear mi passkey»: pégalo en la constitución o en «Alta de la passkey de otro miembro»",
    );
  }
  return enlace.json;
}

/**
 * Lee lo que ha mandado un miembro: el enlace de «Crear mi passkey», o su
 * JSON (`{miembro, credencial}`, o solo la credencial). Comprueba que la
 * credencial es una passkey ES256.
 *
 * @param {string} texto
 * @returns {{ miembro: string | null, credencial: Record<string, string> }}
 */
export function leerEnvioDeAlta(texto) {
  const json = jsonDeEnlaceOTexto(texto, "envio");
  let valor;
  try {
    valor = JSON.parse(json);
  } catch {
    throw new Error("no es lo que da «Crear mi passkey»: pega el enlace entero, o el texto con las llaves");
  }
  const credencial = valor?.credencial ?? valor;
  const miembro = typeof valor?.miembro === "string" && valor?.credencial ? valor.miembro : null;
  if (
    credencial?.metodo !== "webauthn" ||
    typeof credencial.id !== "string" ||
    typeof credencial.clave_publica !== "string" ||
    typeof credencial.alg !== "string"
  ) {
    throw new Error("no es lo que da «Crear mi passkey»: falta la credencial");
  }
  return {
    miembro,
    credencial: { metodo: "webauthn", id: credencial.id, alg: credencial.alg, clave_publica: credencial.clave_publica },
  };
}

/**
 * Los segundos de una duración ISO 8601 de las reglas (`PT72H`, `P5D`, `P2W`,
 * `P1DT12H`), como `duracion_segundos` del núcleo.
 *
 * @param {string} texto
 * @returns {number}
 */
export function segundosDeDuracion(texto) {
  const m = /^P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/.exec(texto);
  if (!m || m.slice(1).every((x) => x === undefined) || /T$/.test(texto)) {
    throw new Error(`la duración «${texto}» de las reglas no se puede leer`);
  }
  const [w, d, h, min, s] = m.slice(1).map((x) => Number(x ?? 0));
  return w * 604800 + d * 86400 + h * 3600 + min * 60 + s;
}

/**
 * Una duración en palabras: «1 minuto», «3 días y 2 horas».
 *
 * @param {number} segundos
 */
export function duracionLegible(segundos) {
  /** @type {[number, string, string][]} */
  const unidades = [
    [86400, "día", "días"],
    [3600, "hora", "horas"],
    [60, "minuto", "minutos"],
    [1, "segundo", "segundos"],
  ];
  const partes = [];
  let resto = segundos;
  for (const [n, una, varias] of unidades) {
    const q = Math.floor(resto / n);
    if (q) partes.push(`${q} ${q === 1 ? una : varias}`);
    resto -= q * n;
  }
  if (partes.length === 0) return "0 segundos";
  return partes.length === 1 ? partes[0] : `${partes.slice(0, -1).join(", ")} y ${partes[partes.length - 1]}`;
}

/**
 * Los plazos mínimos del procedimiento escrito, en segundos, o null si las
 * reglas no los ponen.
 *
 * @param {InfoOrgano} info
 * @returns {{ deliberacion: number, votacion: number } | null}
 */
export function plazosMinimosDe(info) {
  const p = info.reglas.procedimiento_escrito.plazos_minimos;
  return p ? { deliberacion: segundosDeDuracion(p.deliberacion), votacion: segundosDeDuracion(p.votacion) } : null;
}

/**
 * Si las reglas del órgano dejan tener miembros sin passkey: solo las que
 * admiten votos fuera de la plataforma (D68).
 * @param {InfoOrgano | null | undefined} info
 */
export function admiteSinPasskey(info) {
  return Boolean(info?.reglas.voto?.fuera_de_la_plataforma);
}

/**
 * Los seudónimos de quienes no tienen ninguna credencial en una composición o
 * un censo: ni entran ni firman (D68).
 * @param {Json} composicion
 * @returns {string[]}
 */
export function miembrosSinPasskey(composicion) {
  return (Array.isArray(composicion) ? composicion : [])
    .filter((/** @type {Json} */ m) => Array.isArray(m?.credenciales) && m.credenciales.length === 0)
    .map((/** @type {Json} */ m) => String(m.miembro));
}

/**
 * Un miembro de una composición o de un censo, en palabras: «M4 (vocalia),
 * sin voto, sin passkey».
 * @param {Json} m
 */
export function miembroLegible(m) {
  const sinPasskey = miembrosSinPasskey([m]).length > 0;
  return `${m?.miembro}${m?.cargo ? ` (${m.cargo})` : ""}${m?.voto === false ? ", sin voto" : ""}${sinPasskey ? ", sin passkey" : ""}`;
}

/**
 * Una fila del formulario de la constitución: un miembro con su passkey, o
 * sin ella (`credencial: null`) si las reglas lo admiten (D68).
 * @typedef {{ miembro: string, cargo: string | null, voto: boolean, credencial: Record<string, string> | null }} FilaDeMiembro
 */

/**
 * Si una fila del borrador de la constitución está vacía del todo: sin lo
 * que ha mandado el miembro, sin seudónimo y sin cargo. La página propone
 * una fila por cargo de las reglas, y la de un cargo que no está ocupado se
 * queda así: no cuenta (#45). Una fila a medias sí cuenta, y da su error.
 *
 * @param {{ envio: string, miembro: string, cargo: string | null, sinPasskey?: boolean }} fila
 * @returns {boolean}
 */
export function filaVacia(fila) {
  return !fila.envio.trim() && !fila.miembro.trim() && !fila.cargo && !fila.sinPasskey;
}

/**
 * La composición del órgano desde las filas del formulario, con lo que se
 * puede comprobar sin el servidor: seudónimos, cargos y algoritmos.
 *
 * @param {FilaDeMiembro[]} filas
 * @param {InfoOrgano} info
 * @returns {MiembroDelCenso[]}
 */
function composicionDeFilas(filas, info) {
  if (filas.length === 0) throw new Error("la composición está vacía: añade a cada miembro");
  const vistos = new Set();
  for (const m of filas) {
    if (!m.miembro.trim()) throw new Error("hay un miembro sin seudónimo");
    if (vistos.has(m.miembro)) throw new Error(`${m.miembro} está dos veces`);
    vistos.add(m.miembro);
    if (m.cargo !== null && !info.reglas.cargos.includes(m.cargo)) {
      throw new Error(`el cargo «${m.cargo}» de ${m.miembro} no está en las reglas`);
    }
    if (!m.credencial) {
      if (!admiteSinPasskey(info)) throw new Error(`falta la passkey de ${m.miembro}: las reglas del órgano no admiten miembros sin ella`);
    } else if (!info.algoritmos.includes(m.credencial.alg)) {
      throw new Error(`la passkey de ${m.miembro} usa ${m.credencial.alg}, que esta instancia no acepta`);
    }
  }
  if (filas.some((m) => !m.credencial)) {
    const daFe = info.reglas.credenciales.da_fe;
    if (!filas.some((m) => m.credencial && m.cargo === daFe)) {
      throw new Error(`alguien con passkey tiene que tener el cargo «${daFe}», que da fe de las passkeys`);
    }
  }
  return filas.map((m) => ({ miembro: m.miembro, cargo: m.cargo, voto: m.voto, credenciales: m.credencial ? [m.credencial] : [] }));
}

/**
 * El acto de la constitución del órgano (D15, D33; `docs/registro/README.md`,
 * «Los contenidos»): la instancia, la composición y la clave de la instancia.
 * No lleva `miembro`: lo firman todos, cada uno cuando quiere.
 *
 * @param {FilaDeMiembro[]} filas
 * @param {InfoOrgano} info
 * @param {Date} ahora
 * @returns {Record<string, Json>}
 */
export function constitucionDesdeFormulario(filas, info, ahora) {
  if (info.registro_organo) throw new Error("el órgano ya está constituido");
  const composicion = composicionDeFilas(filas, info);
  return {
    formato: "votaciones/v1/acto",
    organo: info.organo,
    asunto: null,
    tipo: "constitucion",
    fecha: fechaDeActo(ahora),
    instancia: { origen: info.instancia.origen, rp_id: info.instancia.rp_id },
    composicion,
    clave_instancia: {
      id: info.clave_instancia.id,
      alg: info.clave_instancia.alg,
      clave_publica: info.clave_instancia.clave_publica,
    },
  };
}

/**
 * El calendario de una apertura por escrito, con los plazos mínimos de las
 * reglas ya comprobados.
 *
 * @param {FormularioApertura} f
 * @param {InfoOrgano} info
 * @param {boolean} seVota
 * @param {string} fecha la de la apertura
 * @returns {Record<string, Json>}
 */
function calendarioDesdeFormulario(f, info, seVota, fecha) {
  const desde = Date.parse(fecha);
  const delib = f.deliberacionHasta ? f.deliberacionHasta.getTime() : Number.NaN;
  if (Number.isNaN(delib)) throw new Error("falta la fecha en que acaba la deliberación");
  const minimos = plazosMinimosDe(info);
  if (minimos && delib - desde < minimos.deliberacion * 1000) {
    throw new Error(`la deliberación dura menos que el mínimo de las reglas (${duracionLegible(minimos.deliberacion)})`);
  }
  /** @type {Record<string, Json>} */
  const calendario = { deliberacion_hasta: fechaDeActo(/** @type {Date} */ (f.deliberacionHasta)) };
  if (seVota) {
    const vot = f.votacionHasta ? f.votacionHasta.getTime() : Number.NaN;
    if (Number.isNaN(vot)) throw new Error("falta la fecha en que acaba la votación");
    if (vot <= delib) throw new Error("la votación tiene que acabar después de la deliberación");
    if (minimos && vot - delib < minimos.votacion * 1000) {
      throw new Error(`la votación dura menos que el mínimo de las reglas (${duracionLegible(minimos.votacion)})`);
    }
    calendario["votacion_hasta"] = fechaDeActo(/** @type {Date} */ (f.votacionHasta));
  }
  return calendario;
}

/** @typedef {"procedimiento_escrito" | "sesion"} ModalidadDeApertura */

/**
 * Por qué no se puede abrir un asunto de este tipo de cada una de las dos
 * formas; null si se puede. Son las comprobaciones de la instancia: por
 * escrito, un miembro sin passkey no podría oponerse ni votar (D68).
 *
 * @param {InfoOrgano} info
 * @param {string} tipoDeAsunto
 * @returns {Record<ModalidadDeApertura, string | null>}
 */
export function motivosParaNoAbrir(info, tipoDeAsunto) {
  const { reglas } = info;
  const sin = admiteSinPasskey(info) ? miembrosSinPasskey(info.registro_organo?.composicion) : [];
  /** @type {string | null} */
  let escrito = null;
  if (!reglas.procedimiento_escrito.permitido) escrito = "las reglas del órgano no permiten el procedimiento escrito";
  else if (reglas.tipos_de_asunto[tipoDeAsunto]?.admite_procedimiento_escrito === false) {
    escrito = `las reglas no dejan decidir un asunto de tipo «${tipoDeAsunto}» por escrito`;
  } else if (sin.length) {
    escrito = `en el órgano hay miembros sin passkey (${sin.join(", ")}), que por escrito no podrían oponerse ni votar`;
  }
  return {
    procedimiento_escrito: escrito,
    sesion: reglas.convocatoria?.formas.length ? null : "las reglas del órgano no tienen sesiones",
  };
}

/**
 * Lo que se rellena en el formulario de apertura. El censo no: es la
 * composición del registro del órgano.
 * @typedef {object} FormularioApertura
 * @property {string} asunto
 * @property {string} titulo
 * @property {string} tipoDeAsunto
 * @property {ModalidadDeApertura} [modalidad] por escrito si no se dice
 * @property {Date | null} deliberacionHasta null en sesión: las fechas las pone la convocatoria (D23)
 * @property {Date | null} votacionHasta null si el tipo de asunto no se vota (D46) o en sesión
 * @property {string} abre el seudónimo de quien abre
 * @property {string[]} [invitados] los votantes invitados que se añaden (D72)
 */

/**
 * Qué votantes invitados puede añadir a un asunto quien lo abre (D72), con el
 * motivo de cada uno que no se puede. `null` si no hay nada que enseñar: las
 * reglas no los admiten en ese tipo de asunto, o no hay ninguno.
 *
 * Quien abre tiene el cargo de `invitados.anade` y no ha dado fe de ninguna de
 * las passkeys activas de los que añade: eso lo dice el registro del órgano.
 * Sin él, decide la instancia.
 *
 * @param {InfoOrgano} info
 * @param {Json | null} registro la exportación del registro del órgano
 * @param {string} tipoDeAsunto
 * @param {string} abre
 * @returns {{ maximo: number, motivo: string | null, lista: { miembro: string, motivo: string | null }[] } | null}
 */
export function invitadosParaAbrir(info, registro, tipoDeAsunto, abre) {
  const reglas = info.reglas.invitados;
  const invitados = info.registro_organo?.invitados ?? [];
  if (!reglas || !reglas.tipos_de_asunto.includes(tipoDeAsunto) || invitados.length === 0) return null;
  const cargo = info.registro_organo?.composicion.find((m) => m.miembro === abre)?.cargo;
  const motivo = cargo === reglas.anade ? null : `los votantes invitados los añade quien tiene el cargo «${reglas.anade}», si es quien abre el asunto`;
  /** Quién dio fe de cada passkey que entró con un invitado. @type {Map<string, string>} */
  const dioFe = new Map();
  for (const e of registro ? entradasDe(registro) : []) {
    const acto = e?.contenido?.acto;
    const firmas = e?.contenido?.firmas;
    const fe = Array.isArray(firmas) ? firmas[firmas.length - 1]?.miembro : null;
    if (typeof fe !== "string") continue;
    if (acto?.tipo === "invitados" && Array.isArray(acto.cambios)) {
      for (const c of acto.cambios) if (c?.credencial) dioFe.set(canonico(c.credencial), fe);
    } else if (acto?.tipo === "alta_credencial" && acto.credencial) dioFe.set(canonico(acto.credencial), fe);
  }
  return {
    maximo: reglas.maximo,
    motivo,
    lista: invitados.map(({ miembro, credenciales }) => ({
      miembro,
      motivo:
        motivo ??
        (credenciales.length === 0
          ? "no tiene ninguna passkey activa"
          : credenciales.some((c) => dioFe.get(canonico(c)) === abre)
            ? `${abre} dio fe de una passkey suya, y no puede añadirle`
            : null),
    })),
  };
}

/**
 * La apertura de un asunto, por escrito o en sesión, desde el formulario
 * (`docs/registro/README.md`, «Tipos de entrada»). Cita la posición del
 * registro del órgano, y su censo es la composición de ese registro, tal cual
 * (paso 9). Comprueba antes lo que se puede comprobar sin el servidor: el tipo
 * de asunto, quién abre y los plazos mínimos de las reglas. El SHA-256 de las
 * reglas lo calcula la página del YAML que le da la instancia.
 *
 * Un tipo de asunto que no se vota (D46) solo lleva `deliberacion_hasta`: en
 * esa fecha, la instancia da cuenta de la última versión del texto. En sesión
 * no hay calendario: las fechas las pone la convocatoria (D23).
 *
 * @param {FormularioApertura} f
 * @param {InfoOrgano} info
 * @param {string} sha256Reglas
 * @param {Date} ahora
 * @returns {Record<string, Json>}
 */
export function aperturaDesdeFormulario(f, info, sha256Reglas, ahora) {
  const titulo = f.titulo.trim();
  if (!titulo) throw new Error("falta el título del asunto");
  if (!f.asunto.trim()) throw new Error("falta el identificador del asunto en la dirección");
  const tipo = info.reglas.tipos_de_asunto[f.tipoDeAsunto];
  if (!tipo) throw new Error("elige el tipo de asunto");
  const modalidad = f.modalidad ?? "procedimiento_escrito";
  const motivo = motivosParaNoAbrir(info, f.tipoDeAsunto)[modalidad];
  if (motivo) throw new Error(motivo);
  const registro = info.registro_organo;
  if (!registro) throw new Error("el órgano no está constituido: antes de abrir un asunto, sus miembros firman la constitución");
  if (!registro.composicion.some((m) => m.miembro === f.abre)) {
    throw new Error("quien abre el asunto tiene que estar en la composición del órgano");
  }

  const fecha = fechaDeActo(ahora);
  const calendario = modalidad === "sesion" ? null : calendarioDesdeFormulario(f, info, tipo.se_vota, fecha);
  const invitados = f.invitados ?? [];
  if (invitados.length) {
    const puede = invitadosParaAbrir(info, null, f.tipoDeAsunto, f.abre);
    if (!puede) throw new Error("este tipo de asunto no admite votantes invitados");
    if (puede.motivo) throw new Error(puede.motivo);
    if (invitados.length > puede.maximo) {
      throw new Error(`las reglas del órgano admiten ${puede.maximo === 1 ? "un votante invitado" : `${puede.maximo} votantes invitados`} como máximo en un asunto`);
    }
    for (const m of invitados) {
      const suyo = puede.lista.find((x) => x.miembro === m);
      if (!suyo) throw new Error(`${m} no está entre los votantes invitados del órgano`);
      if (suyo.motivo) throw new Error(`no se puede añadir a ${m}: ${suyo.motivo}`);
    }
  }

  return {
    formato: "votaciones/v1/acto",
    organo: info.organo,
    asunto: f.asunto,
    tipo: "apertura",
    miembro: f.abre,
    fecha,
    asunto_detalle: { tipo_de_asunto: f.tipoDeAsunto, titulo },
    modalidad,
    ...(calendario ? { calendario } : {}),
    reglas: { fichero: info.reglas.fichero, sha256: sha256Reglas, version_esquema: info.reglas.version_esquema },
    instancia: { origen: info.instancia.origen, rp_id: info.instancia.rp_id },
    deliberacion: { herramienta: "manual", hilo: null },
    registro_organo: { n: registro.n, cabeza: registro.cabeza },
    censo: structuredClone(registro.composicion),
    // Tal como están en el registro del órgano, y solo si hay alguno (D72).
    ...(invitados.length ? { invitados: structuredClone((registro.invitados ?? []).filter((m) => invitados.includes(m.miembro))) } : {}),
  };
}

// ---------------------------------------------------------------------------
// Los actos firmados del registro del órgano: el alta y la baja de una passkey
// (D37, D38), el cambio de composición (D42) y la rotación de la clave de la
// instancia (D43). Viajan como un paquete `{acto, firmas}`, el mismo cuerpo
// que recibe `POST …/registro`: quien lo prepara, quien firma y quien lo envía
// pueden ser personas distintas, cada una en su navegador.

/** Los tipos de acto del alta y la baja de una credencial. */
export const TIPOS_DE_CREDENCIAL = /** @type {const} */ (["alta_credencial", "baja_credencial"]);

/** Los tipos de acto que viajan en un paquete. */
export const TIPOS_DE_PAQUETE = /** @type {const} */ ([
  "alta_credencial",
  "baja_credencial",
  "composicion",
  "invitados",
  "clave_instancia",
  "registrado_en_sesion",
]);

/** Los motivos de una rotación de la clave de la instancia (D43). */
export const MOTIVOS_DE_ROTACION = /** @type {const} */ (["rotacion", "compromiso"]);

/** Los motivos de una rotación, para quien la lee. */
export const NOMBRES_DE_MOTIVO_DE_ROTACION = /** @type {Record<string, string>} */ ({
  rotacion: "por rotación ordinaria",
  compromiso: "porque la anterior pudo quedar comprometida",
});

/** Los motivos de una baja: una lista cerrada, sin texto libre (D37). */
export const MOTIVOS_DE_BAJA = /** @type {const} */ (["perdida", "robo", "sustitucion"]);

/** Los motivos de una baja, para quien la lee. */
export const NOMBRES_DE_MOTIVO = /** @type {Record<string, string>} */ ({
  perdida: "se ha perdido",
  robo: "la han robado",
  sustitucion: "se sustituye por otra",
});

/**
 * En qué papel firma alguien un acto del registro del órgano (D37, D42, D43):
 * - `titular_nueva`: el miembro, con la passkey nueva del alta;
 * - `da_fe`: quien tiene el cargo que da fe (`cargoQueDaFe`, D51);
 * - `titular`: el miembro de la baja, con otra passkey suya activa;
 * - `entra:<seudónimo>`: quien entra en un cambio de composición, con su
 *   passkey nueva;
 * - `invita:<seudónimo>`: el votante invitado de una invitación, con su passkey
 *   nueva (D72);
 * - `registra` y `confirma`: los dos cargos que firman lo de quien no firma en
 *   una sesión (D68). Es un acto de un asunto, no del registro del órgano.
 * @typedef {"titular_nueva" | "da_fe" | "titular" | "registra" | "confirma" | `entra:${string}` | `invita:${string}`} Papel
 */

/** Los papeles fijos, para quien firma. */
export const NOMBRES_DE_PAPEL = /** @type {Record<string, string>} */ ({
  titular_nueva: "como titular, con la passkey nueva",
  da_fe: "como quien da fe",
  titular: "como titular, con otra passkey tuya",
  registra: "como quien registra",
  confirma: "como quien confirma",
});

/**
 * Un papel, para quien firma.
 * @param {Papel} papel
 */
export function nombreDePapel(papel) {
  if (papel.startsWith("invita:")) return `como ${papel.slice(7)}, votante invitado, con su passkey nueva`;
  return papel.startsWith("entra:") ? `como ${papel.slice(6)}, que entra, con su passkey nueva` : (NOMBRES_DE_PAPEL[papel] ?? papel);
}

/**
 * Un acto del registro del órgano con las firmas que lleva hasta ahora.
 * @typedef {{ acto: Json, firmas: { miembro: string, firma: Json }[] }} Paquete
 */

/**
 * Los seudónimos que entran con su passkey en un cambio de composición, en su
 * orden: son los que lo firman. Quien entra sin ella no firma (D68).
 * @param {Json} acto
 * @returns {string[]}
 */
export function quienesEntran(acto) {
  if (acto?.tipo !== "composicion" || !Array.isArray(acto.cambios)) return [];
  return acto.cambios.filter((/** @type {Json} */ c) => typeof c?.entra === "string" && "credencial" in c).map((/** @type {Json} */ c) => String(c.entra));
}

/**
 * Los seudónimos de las personas a las que invita un acto `invitados` (D72), en
 * su orden: cada una lo firma con su passkey nueva.
 * @param {Json} acto
 * @returns {string[]}
 */
export function aQuienesInvita(acto) {
  if (acto?.tipo !== "invitados" || !Array.isArray(acto.cambios)) return [];
  return acto.cambios.filter((/** @type {Json} */ c) => typeof c?.invita === "string").map((/** @type {Json} */ c) => String(c.invita));
}

/**
 * Los cambios de una composición o de los votantes invitados (D72) en
 * palabras: «sale M2; entra M4 (secretaria)…».
 * @param {Json} cambios
 */
export function cambiosLegibles(cambios) {
  return (Array.isArray(cambios) ? cambios : [])
    .map((/** @type {Json} */ c) => {
      if (typeof c?.sale === "string") return `sale ${c.sale}`;
      if (typeof c?.invita === "string") return `se invita a ${c.invita}`;
      if (typeof c?.retira === "string") return `se retira la invitación de ${c.retira}`;
      if (typeof c?.da_fe === "string") return `el cargo que da fe pasa de «${c.antes}» a «${c.da_fe}»`;
      const voto = c?.voto === false ? ", sin voto" : "";
      if (typeof c?.entra === "string") return `entra ${c.entra} (${c.cargo}${voto})${"credencial" in c ? "" : ", sin passkey"}`;
      if (typeof c?.cambia === "string") return `${c.cambia} pasa a ${c.cargo}${c?.voto === false ? ", sin voto" : ", con voto"}`;
      return "un cambio que no se puede leer";
    })
    .join("; ");
}

/**
 * Los primeros caracteres del id de una passkey, para nombrarla.
 * @param {Json} credencial
 */
export function nombreDePasskey(credencial) {
  const id = typeof credencial?.id === "string" ? credencial.id : "?";
  return id.length > 10 ? `${id.slice(0, 10)}…` : id;
}

/**
 * JSON con las claves ordenadas, para comparar dos credenciales como las
 * compara el verificador (JCS).
 * @param {Json} v
 * @returns {string}
 */
function canonico(v) {
  if (Array.isArray(v)) return `[${v.map(canonico).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonico(v[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v);
}

/**
 * La posición del registro del órgano y un miembro de su composición vigente.
 * @param {InfoOrgano} info
 * @param {string} miembro
 */
function miembroVigente(info, miembro) {
  const pos = info.registro_organo;
  if (!pos) throw new Error("el órgano no está constituido");
  const m = pos.composicion.find((x) => x.miembro === miembro);
  if (!m) throw new Error(`${miembro} no está en la composición del órgano`);
  return { pos, m };
}

/**
 * De quién se puede dar de baja una passkey: los miembros, los votantes
 * invitados (D72) y quienes ya no están y tienen alguna sin dar de baja (D75).
 * @param {PosicionDelOrgano} pos
 * @returns {{ miembro: string, credenciales: MiembroDelCenso["credenciales"], nota: string }[]}
 */
export function aQuienDarDeBaja(pos) {
  const con = (/** @type {ConPasskeys[] | undefined} */ lista, /** @type {string} */ nota) =>
    (lista ?? []).map(({ miembro, credenciales }) => ({ miembro, credenciales, nota }));
  return [...con(pos.composicion, ""), ...con(pos.invitados, "votante invitado"), ...con(pos.salieron, "ya no está")];
}

/**
 * El acto de alta de una passkey de un miembro o de un votante invitado, con la cabeza del registro
 * del órgano que ve quien lo prepara (`docs/registro/README.md`, «El alta y la
 * baja de una credencial»).
 *
 * @param {InfoOrgano} info
 * @param {string} miembro
 * @param {Record<string, string>} credencial la passkey nueva, como la da «Crear mi passkey»
 * @param {Date} ahora
 * @returns {Record<string, Json>}
 */
export function actoDeAlta(info, miembro, credencial, ahora) {
  const pos = info.registro_organo;
  if (!pos) throw new Error("el órgano no está constituido");
  // También un votante invitado puede tener otra passkey (D72).
  const personas = [...pos.composicion, ...(pos.invitados ?? [])];
  if (!personas.some((x) => x.miembro === miembro)) {
    throw new Error(`${miembro} no está en la composición del órgano${pos.invitados?.length ? " ni entre sus votantes invitados" : ""}`);
  }
  const nueva = canonico(credencial);
  const duena = personas.find((x) => x.credenciales.some((c) => canonico(c) === nueva));
  if (duena) {
    throw new Error(
      duena.miembro === miembro ? `esa passkey ya está dada de alta para ${miembro}` : `esa passkey ya es de ${duena.miembro}`,
    );
  }
  if (!info.algoritmos.includes(credencial.alg)) {
    throw new Error(`la passkey nueva usa ${credencial.alg}, que esta instancia no acepta`);
  }
  return {
    formato: "votaciones/v1/acto",
    organo: info.organo,
    asunto: null,
    tipo: "alta_credencial",
    cabeza: pos.cabeza,
    miembro,
    credencial,
    fecha: fechaDeActo(ahora),
  };
}

/**
 * El acto de baja de una passkey activa de un miembro. La credencial va tal
 * como está en la composición.
 *
 * @param {InfoOrgano} info
 * @param {string} miembro
 * @param {string} id el id de la passkey que se quita
 * @param {string} motivo uno de `MOTIVOS_DE_BAJA`
 * @param {Date} ahora
 * @returns {Record<string, Json>}
 */
export function actoDeBaja(info, miembro, id, motivo, ahora) {
  const pos = info.registro_organo;
  if (!pos) throw new Error("el órgano no está constituido");
  const m = aQuienDarDeBaja(pos).find((x) => x.miembro === miembro);
  if (!m) throw new Error(`${miembro} no está en el órgano, y no tiene ninguna passkey sin dar de baja`);
  const credencial = m.credenciales.find((c) => c.id === id);
  if (!credencial) throw new Error(`esa passkey no está activa para ${miembro}`);
  if (!(/** @type {readonly string[]} */ (MOTIVOS_DE_BAJA).includes(motivo))) throw new Error("elige el motivo de la baja");
  return {
    formato: "votaciones/v1/acto",
    organo: info.organo,
    asunto: null,
    tipo: "baja_credencial",
    cabeza: pos.cabeza,
    miembro,
    credencial: structuredClone(credencial),
    motivo,
    fecha: fechaDeActo(ahora),
  };
}

/**
 * Un cambio de composición, como lo prepara quien da fe. `{da_fe, antes}`
 * cambia qué cargo da fe de las passkeys (D51). Quien entra sin passkey no
 * lleva `credencial`, y las reglas tienen que admitirlo (D68).
 * @typedef {{ entra: string, cargo: string, voto: boolean, credencial?: Record<string, string> }
 *   | { sale: string } | { cambia: string, cargo: string, voto: boolean } | { da_fe: string, antes: string }} Cambio
 */

/**
 * El cargo que da fe según las reglas de la instancia, si el registro del
 * órgano todavía dice otro (D51): hasta que quien da fe registra el cambio,
 * la instancia no abre asuntos en el órgano. Null si no hay nada que
 * registrar, o si la instancia no da `da_fe_vigente` (una versión anterior).
 * @param {InfoOrgano | null | undefined} info
 * @returns {string | null}
 */
export function cargoQueDaFePorRegistrar(info) {
  const deLasReglas = info?.reglas?.credenciales?.da_fe;
  if (!info?.registro_organo || !info.da_fe_vigente || !deLasReglas) return null;
  return info.da_fe_vigente === deLasReglas ? null : deLasReglas;
}

/**
 * El acto de un cambio de composición (D42), con la cabeza del registro del
 * órgano que ve quien lo prepara. Comprueba lo que se ve en la composición
 * vigente; que un seudónimo no vuelva lo comprueba la instancia con el
 * registro entero.
 *
 * @param {InfoOrgano} info
 * @param {Cambio[]} cambios en orden
 * @param {Date} ahora
 * @returns {Record<string, Json>}
 */
export function actoDeComposicion(info, cambios, ahora) {
  const pos = info.registro_organo;
  if (!pos) throw new Error("el órgano no está constituido");
  if (!Array.isArray(cambios) || cambios.length === 0) throw new Error("añade al menos un cambio");
  const cargos = info.reglas.cargos ?? [];
  const daFe = cargoQueDaFe(info);
  /** El cargo que da fe después del cambio (D51). */
  let daFeDespues = daFe;
  /** @type {Map<string, { cargo: string, voto: boolean, firma: boolean }>} */
  const estado = new Map(
    pos.composicion.map((m) => [m.miembro, { cargo: String(m.cargo), voto: m.voto !== false, firma: m.credenciales.length > 0 }]),
  );
  const activas = new Set([...pos.composicion, ...(pos.invitados ?? [])].flatMap((m) => m.credenciales.map(canonico)));
  /** @type {Set<string>} */
  const vistos = new Set();
  const cargoValido = (/** @type {string} */ cargo, /** @type {string} */ m) => {
    if (typeof cargo !== "string" || cargo === "") throw new Error(`elige el cargo de ${m}`);
    if (cargos.length && !cargos.includes(cargo)) throw new Error(`«${cargo}» no es un cargo de las reglas del órgano (${cargos.join(", ")})`);
  };
  const normalizados = cambios.map((c) => {
    if ("da_fe" in c) {
      if (daFeDespues !== daFe) throw new Error("el cargo que da fe solo cambia una vez en cada cambio");
      const nuevo = cargoQueDaFePorRegistrar(info);
      if (!nuevo) throw new Error(`las reglas de la instancia ya dicen que da fe el cargo «${daFe}»: no hay nada que registrar`);
      if (c.antes !== daFe) throw new Error(`hoy da fe el cargo «${daFe}», no «${c.antes}»`);
      if (c.da_fe !== nuevo) throw new Error(`el cargo nuevo que da fe tiene que ser el de las reglas de la instancia, «${nuevo}»`);
      if (cargos.length && !cargos.includes(nuevo)) throw new Error(`«${nuevo}» no es un cargo de las reglas del órgano (${cargos.join(", ")})`);
      daFeDespues = nuevo;
      return { da_fe: nuevo, antes: daFe };
    }
    const m = "entra" in c ? c.entra : "sale" in c ? c.sale : c.cambia;
    if (typeof m !== "string" || m.trim() === "") throw new Error("a un cambio le falta el seudónimo");
    if (vistos.has(m)) throw new Error(`${m} está más de una vez en el cambio`);
    vistos.add(m);
    if ("entra" in c) {
      if (estado.has(m)) throw new Error(`${m} ya está en el órgano`);
      if (pos.invitados?.some((x) => x.miembro === m)) {
        throw new Error(`${m} es un votante invitado: retira antes su invitación, y que entre con otro seudónimo`);
      }
      cargoValido(c.cargo, m);
      if (!c.credencial && admiteSinPasskey(info)) {
        estado.set(m, { cargo: c.cargo, voto: Boolean(c.voto), firma: false });
        return { entra: m, cargo: c.cargo, voto: Boolean(c.voto) };
      }
      if (!c.credencial || typeof c.credencial.id !== "string") throw new Error(`falta la passkey de ${m}`);
      if (!info.algoritmos.includes(c.credencial.alg)) throw new Error(`la passkey de ${m} usa ${c.credencial.alg}, que esta instancia no acepta`);
      const nueva = canonico(c.credencial);
      if (activas.has(nueva)) throw new Error(`la passkey de ${m} ya está activa en el órgano`);
      activas.add(nueva);
      estado.set(m, { cargo: c.cargo, voto: Boolean(c.voto), firma: true });
      return { entra: m, cargo: c.cargo, voto: Boolean(c.voto), credencial: structuredClone(c.credencial) };
    }
    if ("sale" in c) {
      if (!estado.has(m)) throw new Error(`${m} no está en la composición del órgano`);
      estado.delete(m);
      return { sale: m };
    }
    const actual = estado.get(m);
    if (!actual) throw new Error(`${m} no está en la composición del órgano`);
    cargoValido(c.cargo, m);
    if (actual.cargo === c.cargo && actual.voto === Boolean(c.voto)) throw new Error(`el cambio de ${m} no cambia ni su cargo ni su voto`);
    estado.set(m, { cargo: c.cargo, voto: Boolean(c.voto), firma: actual.firma });
    return { cambia: m, cargo: c.cargo, voto: Boolean(c.voto) };
  });
  if (![...estado.values()].some((x) => x.cargo === daFeDespues)) {
    throw new Error(`después del cambio no quedaría nadie con el cargo «${daFeDespues}», que da fe de las passkeys: en el mismo cambio, alguien tiene que entrar en él o pasar a él`);
  }
  if (![...estado.values()].some((x) => x.cargo === daFeDespues && x.firma)) {
    throw new Error(`después del cambio nadie con passkey tendría el cargo «${daFeDespues}», que da fe de las passkeys: en el mismo cambio, alguien con passkey tiene que entrar en él o pasar a él`);
  }
  return {
    formato: "votaciones/v1/acto",
    organo: info.organo,
    asunto: null,
    tipo: "composicion",
    cabeza: pos.cabeza,
    cambios: normalizados,
    fecha: fechaDeActo(ahora),
  };
}

/**
 * Una invitación a votar, con la passkey de la persona, o su retirada (D72).
 * @typedef {{ invita: string, credencial: Record<string, string> } | { retira: string }} CambioDeInvitados
 */

/**
 * El acto que invita a votar a personas que no son miembros, o que retira su
 * invitación (D72), con la cabeza del registro del órgano que ve quien lo
 * prepara. Una invitación se retira también si las reglas ya no las admiten.
 * Que un seudónimo no vuelva lo comprueba la instancia con el registro entero.
 *
 * @param {InfoOrgano} info
 * @param {CambioDeInvitados[]} cambios en orden
 * @param {Date} ahora
 * @returns {Record<string, Json>}
 */
export function actoDeInvitados(info, cambios, ahora) {
  const pos = info.registro_organo;
  if (!pos) throw new Error("el órgano no está constituido");
  if (!Array.isArray(cambios) || cambios.length === 0) throw new Error("añade al menos una invitación o una retirada");
  const invitados = pos.invitados ?? [];
  const activas = new Set([...pos.composicion, ...invitados].flatMap((m) => m.credenciales.map(canonico)));
  /** @type {Set<string>} */
  const vistos = new Set();
  const normalizados = cambios.map((c) => {
    const m = "invita" in c ? c.invita : c.retira;
    if (typeof m !== "string" || m.trim() === "") throw new Error("falta el seudónimo de la persona invitada");
    if (vistos.has(m)) throw new Error(`${m} está más de una vez en el cambio`);
    vistos.add(m);
    if ("retira" in c) {
      if (!invitados.some((x) => x.miembro === m)) throw new Error(`${m} no está entre los votantes invitados`);
      return { retira: m };
    }
    if (!info.reglas.invitados) throw new Error("las reglas del órgano no admiten votantes invitados");
    if (pos.composicion.some((x) => x.miembro === m)) throw new Error(`${m} ya es miembro del órgano: no hace falta invitarle`);
    if (invitados.some((x) => x.miembro === m)) throw new Error(`${m} ya está entre los votantes invitados`);
    if (pos.salieron?.some((x) => x.miembro === m)) throw new Error(`${m} ya estuvo en el órgano o entre sus invitados: tiene que usar otro seudónimo`);
    if (!c.credencial || typeof c.credencial.id !== "string") throw new Error(`falta la passkey de ${m}`);
    if (!info.algoritmos.includes(c.credencial.alg)) throw new Error(`la passkey de ${m} usa ${c.credencial.alg}, que esta instancia no acepta`);
    const nueva = canonico(c.credencial);
    if (activas.has(nueva)) throw new Error(`la passkey de ${m} ya está activa en el órgano`);
    activas.add(nueva);
    return { invita: m, credencial: structuredClone(c.credencial) };
  });
  return {
    formato: "votaciones/v1/acto",
    organo: info.organo,
    asunto: null,
    tipo: "invitados",
    cabeza: pos.cabeza,
    cambios: normalizados,
    fecha: fechaDeActo(ahora),
  };
}

/**
 * Si la instancia tiene una clave nueva que el órgano no ha autorizado en su
 * registro (D43): la que da `GET /v1/organos/{organo}` no es la vigente.
 * @param {InfoOrgano | null | undefined} info
 */
export function claveNuevaSinFirmar(info) {
  return Boolean(info?.registro_organo && info.clave_vigente && info.clave_vigente !== info.clave_instancia?.id);
}

/**
 * El acto de la rotación de la clave de la instancia (D43): la clave actual
 * de la instancia pasa a firmar los recibos del órgano.
 *
 * @param {InfoOrgano} info
 * @param {string} motivo uno de `MOTIVOS_DE_ROTACION`
 * @param {Date} ahora
 * @returns {Record<string, Json>}
 */
export function actoDeRotacion(info, motivo, ahora) {
  const pos = info.registro_organo;
  if (!pos) throw new Error("el órgano no está constituido");
  if (!claveNuevaSinFirmar(info)) throw new Error("la instancia ya firma los recibos de este órgano con su clave actual: no hay nada que rotar");
  if (!(/** @type {readonly string[]} */ (MOTIVOS_DE_ROTACION).includes(motivo))) throw new Error("elige el motivo de la rotación");
  return {
    formato: "votaciones/v1/acto",
    organo: info.organo,
    asunto: null,
    tipo: "clave_instancia",
    cabeza: pos.cabeza,
    clave_instancia: structuredClone(info.clave_instancia),
    motivo,
    fecha: fechaDeActo(ahora),
  };
}

/**
 * Lee un paquete pegado: `{acto, firmas}`, o solo el acto, sin firmas. Tiene
 * que ser un alta, una baja, un cambio de composición o una rotación de la
 * clave del registro de este órgano, o lo registrado en la sesión del asunto
 * que enseña la página (D68).
 *
 * @param {string} texto
 * @param {string} organo
 * @param {string} [asunto]
 * @returns {Paquete}
 */
export function leerPaquete(texto, organo, asunto = "") {
  const json = jsonDeEnlaceOTexto(texto, "paquete");
  let valor;
  try {
    valor = JSON.parse(json);
  } catch {
    throw new Error("no es lo que da la página al preparar un acto del registro del órgano: pega el enlace entero, o el texto con las llaves");
  }
  const acto = valor?.acto ?? valor;
  const firmas = valor?.acto ? (valor.firmas ?? []) : [];
  if (!acto || typeof acto !== "object" || !(/** @type {readonly string[]} */ (TIPOS_DE_PAQUETE).includes(acto.tipo))) {
    throw new Error(
      "lo pegado no es un alta ni una baja de una passkey, ni un cambio de composición, ni una invitación a votar, ni una rotación de la clave, ni una lista de la sesión",
    );
  }
  const deUnAsunto = acto.tipo === "registrado_en_sesion";
  if (acto.formato !== "votaciones/v1/acto" || acto.organo !== organo || (!deUnAsunto && acto.asunto !== null)) {
    throw new Error(`el acto no es del órgano ${organo}`);
  }
  if (deUnAsunto && acto.asunto !== asunto) {
    throw new Error(`la lista es del asunto ${acto.asunto}: abre ese asunto y pégala allí`);
  }
  if (typeof acto.cabeza !== "string") throw new Error("al acto le falta la cabeza del registro del órgano");
  if (acto.tipo === "alta_credencial" || acto.tipo === "baja_credencial") {
    if (typeof acto.miembro !== "string" || typeof acto.credencial?.id !== "string") {
      throw new Error("al acto le falta el miembro o la passkey");
    }
  } else if (acto.tipo === "composicion") {
    const bien = (/** @type {Json} */ c) =>
      typeof c?.sale === "string" ||
      typeof c?.cambia === "string" ||
      // Sin el campo, entra sin passkey (D68); con él, tiene que ser una.
      (typeof c?.entra === "string" && ("credencial" in c ? typeof c.credencial?.id === "string" : typeof c.cargo === "string")) ||
      (typeof c?.da_fe === "string" && typeof c?.antes === "string");
    if (!Array.isArray(acto.cambios) || acto.cambios.length === 0 || !acto.cambios.every(bien)) {
      throw new Error("los cambios de la composición no se pueden leer");
    }
  } else if (acto.tipo === "invitados") {
    const bien = (/** @type {Json} */ c) =>
      typeof c?.retira === "string" || (typeof c?.invita === "string" && typeof c.credencial?.id === "string");
    if (!Array.isArray(acto.cambios) || acto.cambios.length === 0 || !acto.cambios.every(bien)) {
      throw new Error("las invitaciones no se pueden leer");
    }
  } else if (deUnAsunto) {
    if (!listaLegible(acto)) throw new Error("la lista de la sesión no se puede leer");
  } else if (typeof acto.clave_instancia?.id !== "string" || typeof acto.motivo !== "string") {
    throw new Error("a la rotación le falta la clave nueva o el motivo");
  }
  const bien = (/** @type {Json} */ f) => typeof f?.miembro === "string" && f?.firma && typeof f.firma === "object";
  if (!Array.isArray(firmas) || !firmas.every(bien)) throw new Error("las firmas del paquete no se pueden leer");
  const maximo = ordenDePapeles(acto).length;
  if (firmas.length > maximo) {
    throw new Error(`el paquete lleva ${firmas.length} firmas y este acto lleva ${maximo === 1 ? "una" : maximo}`);
  }
  return { acto, firmas };
}

/**
 * Todas las firmas de un acto, en el orden en que van en el registro: en un
 * alta, el titular con la passkey nueva y quien da fe (D37); en un cambio de
 * composición, cada uno que entra y al final quien da fe (D42); igual con las
 * personas a las que se invita (D72). Una baja
 * lleva una de las dos que valen.
 * @param {Json} acto
 * @returns {Papel[]}
 */
function ordenDePapeles(acto) {
  switch (acto?.tipo) {
    case "alta_credencial":
      return ["titular_nueva", "da_fe"];
    case "baja_credencial":
      return ["da_fe"];
    case "composicion":
      return [...quienesEntran(acto).map((m) => /** @type {Papel} */ (`entra:${m}`)), "da_fe"];
    case "invitados":
      return [...aQuienesInvita(acto).map((m) => /** @type {Papel} */ (`invita:${m}`)), "da_fe"];
    case "registrado_en_sesion":
      return ["registra", "confirma"];
    default:
      return ["da_fe"];
  }
}

/**
 * La credencial nueva de quien entra en un cambio de composición, o de la
 * persona a la que se invita (D72).
 * @param {Json} acto
 * @param {string} miembro
 */
function credencialDeQuienEntra(acto, miembro) {
  return acto.cambios.find((/** @type {Json} */ c) => (acto.tipo === "invitados" ? c?.invita : c?.entra) === miembro)?.credencial;
}

/**
 * El papel de una firma que ya está en el paquete.
 * @param {Json} acto
 * @param {{ miembro: string, firma: Json }} f
 * @returns {Papel}
 */
function papelDe(acto, f) {
  switch (acto.tipo) {
    case "alta_credencial":
      return f.firma?.credencial === acto.credencial.id ? "titular_nueva" : "da_fe";
    case "baja_credencial":
      return f.miembro === acto.miembro ? "titular" : "da_fe";
    case "composicion":
      return quienesEntran(acto).includes(f.miembro) && f.firma?.credencial === credencialDeQuienEntra(acto, f.miembro)?.id
        ? `entra:${f.miembro}`
        : "da_fe";
    case "invitados":
      return aQuienesInvita(acto).includes(f.miembro) && f.firma?.credencial === credencialDeQuienEntra(acto, f.miembro)?.id
        ? `invita:${f.miembro}`
        : "da_fe";
    default:
      return "da_fe";
  }
}

/**
 * Las firmas que le faltan a un paquete. Un alta lleva dos: la del titular
 * con la passkey nueva y la de quien da fe. Una baja, una de las dos que
 * valen: la de quien da fe o la del titular con otra passkey suya. Un cambio
 * de composición, la de cada uno que entra y la de quien da fe; y las
 * invitaciones, la de cada persona invitada y la de quien da fe (D72). Una rotación,
 * la de quien da fe. Lo registrado en una sesión, la de quien registra y
 * después la de quien confirma: el orden dice quién es quién (D68).
 *
 * @param {Paquete} paquete
 * @returns {Papel[]}
 */
export function papelesQueFaltan(paquete) {
  const { acto, firmas } = paquete;
  if (acto.tipo === "baja_credencial") return firmas.length ? [] : ["da_fe", "titular"];
  if (acto.tipo === "registrado_en_sesion") return ordenDePapeles(acto).slice(firmas.length);
  const hay = firmas.map((f) => papelDe(acto, f));
  return ordenDePapeles(acto).filter((p) => !hay.includes(p));
}

/**
 * Quién firma en un papel y con qué passkeys. Sin `info` (sin sesión) solo
 * se puede firmar con una passkey nueva: la del alta o la de quien entra,
 * cuyo id va en el acto.
 *
 * @param {Paquete} paquete
 * @param {Papel} papel
 * @param {InfoOrgano | null} info
 * @param {string} yo el seudónimo de quien ha entrado, o ""
 * @param {Json | null} [exportacion] la del asunto, para lo registrado en su sesión
 * @param {InfoOrgano["reglas"]} [reglas] las del asunto
 * @returns {{ miembro: string, passkeys: string[] }}
 */
export function firmanteDe(paquete, papel, info, yo, exportacion = null, reglas = undefined) {
  const { acto } = paquete;
  if (papel === "registra" || papel === "confirma") return firmanteDeLaLista(paquete, papel, info, yo, exportacion, reglas);
  if (papel === "titular_nueva") {
    if (acto.tipo !== "alta_credencial") throw new Error("solo un alta se firma con la passkey nueva");
    return { miembro: acto.miembro, passkeys: [acto.credencial.id] };
  }
  if (papel.startsWith("entra:")) {
    const miembro = papel.slice(6);
    const credencial = acto.tipo === "composicion" ? credencialDeQuienEntra(acto, miembro) : null;
    if (!credencial) throw new Error(`${miembro} no entra en este acto`);
    return { miembro, passkeys: [credencial.id] };
  }
  if (papel.startsWith("invita:")) {
    const miembro = papel.slice(7);
    const credencial = acto.tipo === "invitados" ? credencialDeQuienEntra(acto, miembro) : null;
    if (!credencial) throw new Error(`este acto no invita a ${miembro}`);
    return { miembro, passkeys: [credencial.id] };
  }
  if (!info) throw new Error("para firmar en este papel, entra antes con tu passkey");
  if (!yo) throw new Error("no eres miembro de este órgano");
  // La baja de una passkey suya la firma también quien ya no está (D75).
  const suya = papel === "titular" && info.registro_organo ? aQuienDarDeBaja(info.registro_organo).find((x) => x.miembro === yo) : null;
  const m = suya ?? miembroVigente(info, yo).m;
  // Nunca con la passkey que se quita (D37).
  const quitada = acto.tipo === "baja_credencial" ? acto.credencial.id : null;
  const passkeys = m.credenciales.filter((c) => c.metodo === "webauthn" && c.id !== quitada).map((c) => c.id);
  if (papel === "da_fe") {
    const cargo = cargoQueDaFe(info);
    if (miembroVigente(info, yo).m.cargo !== cargo) throw new Error(`firma quien tiene el cargo «${cargo}», y tú (${yo}) no lo tienes`);
  } else if (acto.tipo !== "baja_credencial" || yo !== acto.miembro) {
    throw new Error(`la baja la firma ${acto.miembro} o quien da fe`);
  }
  if (passkeys.length === 0) throw new Error(`${yo} no tiene otra passkey activa con la que firmar: la firma quien da fe`);
  return { miembro: yo, passkeys };
}

/**
 * Los papeles en los que puede firmar quien está ante la página.
 *
 * @param {Paquete} paquete
 * @param {InfoOrgano | null} info
 * @param {string} yo
 * @param {Json | null} [exportacion]
 * @param {InfoOrgano["reglas"]} [reglas]
 * @returns {Papel[]}
 */
export function papelesPosibles(paquete, info, yo, exportacion = null, reglas = undefined) {
  const faltan = papelesQueFaltan(paquete);
  // Quien confirma firma después de quien registra (D68).
  const ahora = paquete.acto.tipo === "registrado_en_sesion" ? faltan.slice(0, 1) : faltan;
  return ahora.filter((p) => {
    try {
      firmanteDe(paquete, p, info, yo, exportacion, reglas);
      return true;
    } catch {
      return false;
    }
  });
}

/**
 * Añade una firma al paquete, en su sitio: en un alta, primero la del titular
 * con la passkey nueva y después la de quien da fe (D37); en un cambio de
 * composición, la de cada uno que entra, en el orden de los cambios, y al
 * final la de quien da fe (D42).
 *
 * @param {Paquete} paquete
 * @param {Papel} papel
 * @param {string} miembro
 * @param {Json} firma
 * @returns {Paquete} un paquete nuevo
 */
export function ponerFirma(paquete, papel, miembro, firma) {
  if (!papelesQueFaltan(paquete).includes(papel)) throw new Error("esa firma ya está en el paquete");
  const firmas = [...paquete.firmas, { miembro, firma }];
  const orden = ordenDePapeles(paquete.acto);
  if (paquete.acto.tipo === "registrado_en_sesion") {
    if (papel !== orden[paquete.firmas.length]) throw new Error("antes de confirmar, firma quien registra");
    return { acto: paquete.acto, firmas };
  }
  if (orden.length > 1) firmas.sort((a, b) => orden.indexOf(papelDe(paquete.acto, a)) - orden.indexOf(papelDe(paquete.acto, b)));
  return { acto: paquete.acto, firmas };
}

// ---------------------------------------------------------------------------
// Los recibos de la instancia (D17): la página los guarda en el navegador de
// quien firma y los da en un fichero para el verificador (paso 11).

/**
 * Añade un recibo a la lista, si no estaba ya.
 *
 * @param {Json[]} lista
 * @param {Json} recibo `{"recibo": …, "firma": …}`
 * @returns {Json[]} la lista nueva
 */
export function anadirRecibo(lista, recibo) {
  if (recibo?.recibo?.formato !== "votaciones/v1/recibo" || typeof recibo?.firma !== "string") {
    throw new Error("la instancia no ha dado un recibo válido");
  }
  const igual = (/** @type {Json} */ r) => r?.firma === recibo.firma;
  return lista.some(igual) ? lista : [...lista, recibo];
}

/**
 * El fichero de los recibos de un asunto (`votaciones/v1/recibos`).
 *
 * @param {string} organo
 * @param {string} asunto
 * @param {Json[]} lista
 */
export function ficheroDeRecibos(organo, asunto, lista) {
  return { formato: "votaciones/v1/recibos", organo, asunto, recibos: lista };
}

// ---------------------------------------------------------------------------
// Lo que le toca a cada papel (#25): la página enseña primero lo de quien ha
// entrado. No da ni quita permisos: el servidor y el verificador comprueban
// cada acto.

/**
 * El papel de un cargo en el acta, según las reglas: `levanta`, `visa` o null.
 * Sin `reglas.acta` (una instancia anterior), null.
 *
 * @param {string | null | undefined} cargo
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @returns {"levanta" | "visa" | null}
 */
export function papelEnElActa(cargo, reglas) {
  if (!cargo || !reglas?.acta) return null;
  if (reglas.acta.levanta === cargo) return "levanta";
  if (reglas.acta.visa === cargo) return "visa";
  return null;
}

/**
 * Las reglas con las que la página trabaja dentro de un asunto (D48, #41):
 * las que citó al abrirse, que son con las que la instancia lo juzga. Sin
 * ellas (fuera de un asunto, o una instancia anterior que no las da), las del
 * órgano. Quién da fe de las passkeys sigue con las del órgano: las altas y
 * las bajas van al registro del órgano, que las comprueba con su
 * configuración.
 *
 * @param {InfoOrgano["reglas"] | undefined} delOrgano
 * @param {InfoOrgano["reglas"] | null | undefined} delAsunto
 * @returns {InfoOrgano["reglas"] | undefined}
 */
export function reglasParaElAsunto(delOrgano, delAsunto) {
  if (!delAsunto) return delOrgano;
  if (!delOrgano) return delAsunto;
  return { ...delAsunto, credenciales: delOrgano.credenciales };
}

/**
 * Los papeles con los que puede firmar el acta quien tiene este cargo (R9):
 * los que las reglas dan a su cargo. Ninguno, uno, o los dos si las reglas
 * dan los dos al mismo cargo. Sin `reglas.acta` (una instancia anterior), los
 * dos: la página no sabe cuál toca.
 *
 * @param {string | null | undefined} cargo
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @returns {("levanta" | "visa")[]}
 */
export function papelesDelActa(cargo, reglas) {
  if (!reglas?.acta) return ["levanta", "visa"];
  /** @type {("levanta" | "visa")[]} */
  const papeles = [];
  if (cargo && reglas.acta.levanta === cargo) papeles.push("levanta");
  if (cargo && reglas.acta.visa === cargo) papeles.push("visa");
  return papeles;
}

/**
 * El cargo de un miembro en una lista de miembros (un censo o una composición).
 *
 * @param {Json} lista
 * @param {string} miembro
 * @returns {string | null}
 */
function cargoEn(lista, miembro) {
  const m = Array.isArray(lista) ? lista.find((x) => x?.miembro === miembro) : undefined;
  return typeof m?.cargo === "string" ? m.cargo : null;
}

/**
 * Los papeles con los que puede firmar el acta de un asunto un miembro de su
 * censo (R9, D50): los de su cargo en el censo y los de su cargo en el
 * registro del órgano de hoy, por ejemplo porque sustituye a quien lo tenía.
 * Quien no está en el censo, ninguno: el asunto no conoce sus passkeys.
 *
 * @param {string} miembro
 * @param {Json} censo el censo de la apertura
 * @param {{ composicion?: Json } | null | undefined} posicion la del registro del órgano, de `GET /v1/organos/{organo}`
 * @param {InfoOrgano["reglas"] | undefined} reglas las del asunto
 * @returns {("levanta" | "visa")[]}
 */
export function papelesDelActaEnElAsunto(miembro, censo, posicion, reglas) {
  if (!Array.isArray(censo) || !censo.some((m) => m?.miembro === miembro)) return [];
  const delCenso = papelesDelActa(cargoEn(censo, miembro), reglas);
  const cargoHoy = posicion ? cargoEn(posicion.composicion ?? null, miembro) : null;
  const delRegistro = cargoHoy ? papelesDelActa(cargoHoy, reglas) : [];
  return /** @type {("levanta" | "visa")[]} */ (["levanta", "visa"].filter((p) => delCenso.some((q) => q === p) || delRegistro.some((q) => q === p)));
}

/**
 * La posición del registro del órgano que cita una firma del acta (D50):
 * solo si quien firma no tiene el cargo del papel en el censo de la apertura
 * y sí en el registro del órgano de hoy. La instancia exige su última
 * posición. `null` si no hace falta citarla.
 *
 * @param {"levanta" | "visa"} papel
 * @param {string} miembro
 * @param {Json} censo el censo de la apertura
 * @param {{ n?: Json, cabeza?: Json, composicion?: Json } | null | undefined} posicion
 * @param {InfoOrgano["reglas"] | undefined} reglas las del asunto
 * @returns {{ n: number, cabeza: string } | null}
 */
export function citaParaElActa(papel, miembro, censo, posicion, reglas) {
  if (papelesDelActa(cargoEn(censo, miembro), reglas).includes(papel)) return null;
  if (!posicion || typeof posicion.n !== "number" || typeof posicion.cabeza !== "string") return null;
  const cargoHoy = cargoEn(posicion.composicion ?? null, miembro);
  if (!cargoHoy || !papelesDelActa(cargoHoy, reglas).includes(papel)) return null;
  return { n: posicion.n, cabeza: posicion.cabeza };
}

/**
 * Los actos que la página ofrece a la vista y los que deja plegados, en
 * «Otros actos». Ninguno desaparece: solo cambia dónde está.
 *
 * - El voto, a la vista mientras hay una votación abierta. En un asunto que
 *   no se vota (D46), nunca. Cuando `miembro` ya ha votado en la última ronda
 *   y las reglas no permiten cambiar el voto (D67), no está en ninguna de las
 *   dos listas, sino en `cerrados`: la instancia no aceptaría otro. Tampoco
 *   cuando ha declarado un conflicto que lo excluye de la votación (D69), ni
 *   en una votación de la sesión que se abrió sin que asistiera (#110).
 * - La oposición, a la vista mientras el asunto va por escrito y está en su
 *   plazo: hasta que se abre la votación o hasta que se cierra, según las
 *   reglas (hasta el cierre si no lo dicen). En un asunto que no se vota,
 *   hasta el fin sin votación, con los dos plazos. Para quien ya ha votado en
 *   la ronda abierta, plegada: puede oponerse, pero no es un paso pendiente
 *   (#100).
 * - La asistencia y la retirada, a la vista mientras la sesión sigue
 *   abierta: hay convocatoria, y ni la votación se ha cerrado con un
 *   resultado, ni el punto ha terminado sin votación, ni hay acta (#71). La
 *   asistencia, además, hasta que `miembro` la firma para la última
 *   convocatoria o la registran otros (D68). Con la votación abierta sin él,
 *   plegada: ya no le deja votar en ella.
 * - La firma del acta, a la vista cuando hay acta, para el cargo que la
 *   levanta o la visa (para todos si las reglas no lo dicen). Cuando
 *   `miembro` ya la ha firmado con cada uno de sus papeles, o el acta ya tiene
 *   todas las firmas, está en `cerrados`: la instancia no aceptaría otra (#116).
 * - El conflicto de intereses, plegado.
 * - El acuse de lectura (D59), a la vista si el tipo de asunto lo pide, hay
 *   un texto y el asunto no ha terminado, mientras `miembro` no haya firmado
 *   el de la última versión.
 *
 * @param {Json} exportacion
 * @param {string | null | undefined} cargo
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {string | null} [miembro] quien ha entrado
 * @param {readonly ("levanta" | "visa")[]} [papeles] con los que firma el acta (`papelesDelActaEnElAsunto`); si no, los de `cargo`
 * @param {Representado[] | null} [representados] los de la última ronda, del núcleo; `null` si no se sabe
 * @returns {{ principales: ActoDeMiembro[], otros: ActoDeMiembro[], cerrados: ActoDeMiembro[] }}
 */
export function actosQueTocan(
  exportacion,
  cargo,
  reglas,
  miembro = null,
  papeles = papelesDelActa(cargo, reglas),
  representados = null,
) {
  // La sesión sigue abierta con una convocatoria y hasta que la votación se
  // cierra con un resultado, el punto termina sin votación o hay acta (#71).
  const sesionAbierta =
    Boolean(ultimaDeTipo(exportacion, "convocatoria")) &&
    !cierreConResultado(exportacion) &&
    !ultimaDeTipo(exportacion, "fin_sin_votacion") &&
    !ultimaDeTipo(exportacion, "acta");
  const acta = Boolean(ultimaDeTipo(exportacion, "acta")) && (!reglas?.acta || papelEnElActa(cargo, reglas) !== null);
  const seVota = seVotaElAsunto(exportacion, reglas);
  const sinAsistir = faltaALaVotacion(exportacion, miembro) !== null;
  const porOtros = porQuienVota(exportacion, reglas, miembro, representados);
  const delegacion = delegacionDe(exportacion, reglas, miembro, representados);
  /** @type {Record<ActoDeMiembro, boolean>} */
  const aLaVista = {
    voto_delegado: porOtros.some((d) => d.pendiente),
    delegacion: false,
    voto: seVota && votacionAbierta(exportacion),
    oposicion: enPlazoDeOposicion(exportacion, reglas) && !haVotadoEnLaRondaAbierta(exportacion, miembro),
    conflicto: false,
    // La asistencia, hasta que quien ha entrado la firma para la última convocatoria.
    asistencia:
      sesionAbierta &&
      !sinAsistir &&
      !registradoDe(exportacion, reglas, miembro).asistencia &&
      !(miembro && actosPendientes(exportacion, ["asistencia"], miembro).length === 0),
    retirada: sesionAbierta,
    firma_acta: acta,
    enterado:
      pideAcuseElAsunto(exportacion, reglas) &&
      Boolean(ultimaDeTipo(exportacion, "version_propuesta")) &&
      !ultimaDeTipo(exportacion, "fin_sin_votacion") &&
      !(miembro && acusoLaUltimaVersion(exportacion, miembro)),
  };
  const actaCerrada = Boolean(miembro) && sinFirmasDelActaPendientes(exportacion, reglas, miembro, papeles);
  const cerrado = (/** @type {ActoDeMiembro} */ t) =>
    (t === "firma_acta" && actaCerrada) ||
    (t === "voto" &&
      (excluidoDeVotar(exportacion, reglas, miembro) ||
        sinAsistir ||
        delegacion?.estado === "sin_efecto" ||
        (reglas?.voto?.se_puede_cambiar_hasta_el_cierre === false && yaHaVotado(exportacion, miembro))));
  // Lo de la delegación solo se enseña cuando se puede firmar: sin permiso en
  // las reglas, la página no cambia.
  const seOfrece = (/** @type {ActoDeMiembro} */ t) =>
    !DE_LA_DELEGACION.includes(t) ||
    (t === "voto_delegado" ? porOtros.some((d) => d.motivo === null) : enQuienDelegar(exportacion, reglas, miembro).length > 0);
  const invitado = esInvitado(exportacion, miembro);
  const actos = ACTOS_DE_MIEMBRO.filter((t) => seOfrece(t) && (!invitado || ACTOS_DE_INVITADO.includes(t)));
  return {
    principales: actos.filter((t) => aLaVista[t] && !cerrado(t)),
    otros: actos.filter((t) => !aLaVista[t] && !cerrado(t)),
    cerrados: actos.filter(cerrado),
  };
}

/**
 * Si el asunto va por escrito y todavía se puede alguien oponer (R1), según
 * el plazo de las reglas.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @returns {boolean}
 */
function enPlazoDeOposicion(exportacion, reglas) {
  const porEscrito =
    aperturaDe(exportacion)?.modalidad === "procedimiento_escrito" && !ultimaDeTipo(exportacion, "fin_procedimiento_escrito");
  const hasta = reglas?.procedimiento_escrito?.oposicion_hasta;
  if (!porEscrito || hasta === null) return false;
  if (!seVotaElAsunto(exportacion, reglas)) return !ultimaDeTipo(exportacion, "fin_sin_votacion");
  return !ultimaDeTipo(exportacion, hasta === "hasta_abrir_votacion" ? "apertura_votacion" : "cierre");
}

/** @param {Json} exportacion @param {string | null | undefined} miembro */
function haVotadoEnLaRondaAbierta(exportacion, miembro) {
  return votacionAbierta(exportacion) && yaHaVotado(exportacion, miembro);
}

/**
 * Lo que la página dice, antes de que firme la oposición, a quien ya ha
 * votado en la ronda abierta (#100): que no es votar en contra, y qué pasa con
 * su voto si las oposiciones llegan al mínimo de las reglas (D28). `null` si
 * no ha votado, si su voto ya no cuenta (D69) o si no es el momento de oponerse.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {string | null | undefined} miembro
 * @returns {string | null}
 */
export function notaDeLaOposicion(exportacion, reglas, miembro) {
  if (
    !enPlazoDeOposicion(exportacion, reglas) ||
    !haVotadoEnLaRondaAbierta(exportacion, miembro) ||
    excluidoDeVotar(exportacion, reglas, miembro)
  ) {
    return null;
  }
  const { oposicion_minimo: minimo, oposicion_efecto: efecto } = reglas?.procedimiento_escrito ?? {};
  const cuando = minimo === 1 ? "Basta con que se oponga un miembro:" : `Si se oponen ${minimo ?? "bastantes"} miembros:`;
  const pasa =
    efecto === "pasa_a_sesion"
      ? `${cuando} el asunto pasa a una reunión, y los votos de esta ronda, también el tuyo, no cuentan. Se vota otra vez en la reunión.`
      : efecto === "decae"
        ? `${cuando} el asunto termina sin acuerdo, y los votos de esta ronda, también el tuyo, no cuentan.`
        : "Si las oposiciones llegan al mínimo de las reglas del órgano, los votos de esta ronda, también el tuyo, no cuentan.";
  return `Ya has votado. Oponerte no es votar en contra: es pedir que el asunto no se decida por escrito. ${pasa}`;
}

/**
 * Si `miembro` ya ha votado en la última ronda abierta.
 *
 * @param {Json} exportacion
 * @param {string | null | undefined} miembro
 * @returns {boolean}
 */
export function yaHaVotado(exportacion, miembro) {
  return Boolean(miembro) && actosPendientes(exportacion, ["voto"], miembro).length === 0;
}

/**
 * Si `miembro` ha declarado un conflicto de intereses y las reglas lo excluyen
 * de la votación (R5, D69). Sin las reglas no se sabe: no.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {string | null | undefined} miembro
 * @returns {boolean}
 */
export function excluidoDeVotar(exportacion, reglas, miembro) {
  return (
    Boolean(miembro) &&
    Boolean(reglas?.conflicto_de_intereses?.excluye_de?.includes("votacion")) &&
    entradasDe(exportacion).some((e) => e?.cabecera?.tipo === "conflicto" && e?.contenido?.acto?.miembro === miembro)
  );
}

/**
 * Por qué `miembro` no puede votar en la votación abierta de una sesión: solo
 * vota quien asiste cuando se abre (D23). `nunca`, si no ha firmado su
 * asistencia a la última convocatoria; `tarde`, si la firmó con la votación ya
 * abierta; `salida`, si antes de abrirse firmó que se iba. `null` si puede, si
 * no hay una votación así o si no se sabe: quien delegó su voto puede estar
 * representado (R8), y el contenido de un acto puede estar borrado. La página
 * no esconde nada que la instancia pueda aceptar.
 *
 * La asistencia que registraron otros vale como la suya, salvo que antes
 * firmara su salida. La salida que registraron otros no le quita el voto: si lo
 * firma, cuenta (D68).
 *
 * @param {Json} exportacion
 * @param {string | null | undefined} miembro
 * @returns {"nunca" | "tarde" | "salida" | null}
 */
export function faltaALaVotacion(exportacion, miembro) {
  if (!miembro || !votacionAbierta(exportacion) || !enSesion(exportacion) || yaHaVotado(exportacion, miembro)) return null;
  const entradas = entradasDe(exportacion);
  const ultima = (/** @type {string} */ tipo, /** @type {number} */ antes) => {
    let i = antes - 1;
    while (i >= 0 && entradas[i]?.cabecera?.tipo !== tipo) i--;
    return i;
  };
  const apertura = ultima("apertura_votacion", entradas.length);
  const convocatoria = ultima("convocatoria", apertura);
  if (convocatoria < 0) return null;
  /** @type {"nunca" | "tarde" | "salida" | null} */
  let falta = "nunca";
  for (let i = convocatoria + 1; i < entradas.length; i++) {
    const tipo = entradas[i]?.cabecera?.tipo;
    if (!["asistencia", "retirada", "delegacion", "registrado_en_sesion"].includes(tipo)) continue;
    const acto = entradas[i]?.contenido?.acto;
    if (!acto) return null;
    if (tipo === "registrado_en_sesion") {
      const loSuyo = acto.que === "asistencia" && Array.isArray(acto.miembros) && acto.miembros.includes(miembro);
      if (loSuyo && i < apertura && falta !== "salida") falta = null;
      continue;
    }
    if (acto.miembro !== miembro) continue;
    if (i > apertura) {
      if (tipo === "asistencia" && falta === "nunca") falta = "tarde";
    } else if (tipo === "delegacion") {
      return null;
    } else {
      falta = tipo === "asistencia" ? null : "salida";
    }
  }
  return falta;
}

/**
 * Lo que la página dice a quien ya ha votado, con la votación abierta: si
 * puede cambiar su voto o no, según las reglas (R7, D67). A quien está
 * excluido por un conflicto, que no vota y, si había votado, que su voto no
 * cuenta (D69). A quien no asistía cuando se abrió la votación de la sesión,
 * por qué no vota en ella; y antes de que se abra, a quien no ha firmado su
 * asistencia, que la firme si quiere votar (#110). `null` si no ha votado, si
 * no hay una votación abierta o si las reglas no lo dicen.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {string | null | undefined} miembro
 * @returns {string | null}
 */
export function notaDelVoto(exportacion, reglas, miembro) {
  if (votacionAbierta(exportacion) && excluidoDeVotar(exportacion, reglas, miembro)) {
    return yaHaVotado(exportacion, miembro)
      ? "Has declarado un conflicto de intereses, y las reglas del órgano te excluyen de esta votación: el voto que habías emitido no cuenta."
      : "Has declarado un conflicto de intereses, y las reglas del órgano te excluyen de esta votación.";
  }
  const falta = faltaALaVotacion(exportacion, miembro);
  if (falta) return NOTAS_DE_QUIEN_FALTA[falta];
  if (leFaltaAsistirParaVotar(exportacion, reglas, miembro)) {
    return "Si quieres votar en la sesión, firma tu asistencia antes de que se abra la votación. Si la firmas después, no podrás votar en ella.";
  }
  const cambia = reglas?.voto?.se_puede_cambiar_hasta_el_cierre;
  if (cambia === undefined || !votacionAbierta(exportacion) || !yaHaVotado(exportacion, miembro)) return null;
  return cambia
    ? "Tu voto está registrado. Puedes cambiarlo hasta que se cierre la votación: si votas otra vez, cuenta el último."
    : "Tu voto está registrado. Las reglas del órgano no permiten cambiarlo.";
}

const NOTAS_DE_QUIEN_FALTA = {
  nunca:
    "No puedes votar en esta votación: se abrió sin que hubieras firmado tu asistencia. Todavía puedes firmarla, en «Otros actos»: queda en el registro y te deja votar si la votación se repite.",
  tarde:
    "No puedes votar en esta votación: firmaste tu asistencia cuando ya estaba abierta. Si la votación se repite, podrás votar en ella.",
  salida:
    "No puedes votar en esta votación: antes de que se abriera, firmaste que te ibas de la sesión. Si la votación se repite y quieres votar, firma antes otra vez tu asistencia, en «Otros actos».",
};

/**
 * Si `miembro` tiene voto, la sesión está convocada para un asunto que se vota
 * y todavía no ha firmado su asistencia, con la votación sin abrir (#110).
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {string | null | undefined} miembro
 * @returns {boolean}
 */
function leFaltaAsistirParaVotar(exportacion, reglas, miembro) {
  if (!miembro || votacionAbierta(exportacion) || !seVotaElAsunto(exportacion, reglas)) return false;
  if (excluidoDeVotar(exportacion, reglas, miembro) || delegacionDe(exportacion, reglas, miembro)) return false;
  const yo = quienesParticipan(exportacion).find((m) => m?.miembro === miembro);
  return yo?.voto === true && actosQueTocan(exportacion, yo.cargo, reglas, miembro).principales.includes("asistencia");
}

/**
 * Si el asunto se vota, según el tipo de asunto de su apertura y las reglas
 * del órgano (`tipos_de_asunto`, D46). Si no se sabe (sin apertura, sin
 * reglas o con un tipo que no está en ellas), true: la página no esconde nada
 * que la instancia pueda aceptar.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @returns {boolean}
 */
export function seVotaElAsunto(exportacion, reglas) {
  let tipo;
  try {
    tipo = aperturaDe(exportacion)?.asunto_detalle?.tipo_de_asunto;
  } catch {
    return true;
  }
  return typeof tipo !== "string" || reglas?.tipos_de_asunto?.[tipo]?.se_vota !== false;
}

/**
 * Si el tipo de asunto de la apertura pide el acuse de lectura (D59), según
 * las reglas. Si no se sabe, false: sin `acuse: true`, la instancia no lo
 * acepta.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @returns {boolean}
 */
export function pideAcuseElAsunto(exportacion, reglas) {
  let tipo;
  try {
    tipo = aperturaDe(exportacion)?.asunto_detalle?.tipo_de_asunto;
  } catch {
    return false;
  }
  return typeof tipo === "string" && reglas?.tipos_de_asunto?.[tipo]?.acuse === true;
}

/**
 * Si `miembro` ya firmó el acuse de lectura de la última versión del texto
 * (D59): uno suyo con la versión y el SHA-256 de esa versión.
 *
 * @param {Json} exportacion
 * @param {string} miembro
 * @returns {boolean}
 */
export function acusoLaUltimaVersion(exportacion, miembro) {
  const v = ultimaDeTipo(exportacion, "version_propuesta")?.contenido;
  if (!v) return false;
  return entradasDe(exportacion).some((e) => {
    const acto = e?.cabecera?.tipo === "enterado" ? e?.contenido?.acto : null;
    return acto?.miembro === miembro && acto.version === v.version && acto.sha256_texto === v.sha256_texto;
  });
}

/**
 * Si hay una votación abierta: la última apertura de votación no tiene su
 * cierre, ni la sigue un fin del procedimiento escrito, que la deja sin
 * cierre (D28).
 *
 * @param {Json} exportacion
 * @returns {boolean}
 */
export function votacionAbierta(exportacion) {
  const entradas = entradasDe(exportacion);
  let i = entradas.length - 1;
  while (i >= 0 && entradas[i]?.cabecera?.tipo !== "apertura_votacion") i--;
  if (i < 0) return false;
  const ronda = entradas[i]?.contenido?.ronda;
  return !entradas
    .slice(i + 1)
    .some((e) => e?.cabecera?.tipo === "fin_procedimiento_escrito" || (e?.cabecera?.tipo === "cierre" && e?.contenido?.ronda === ronda));
}

// ---------------------------------------------------------------------------
// La sesión (D23, D27): quien convoca la convoca y abre y cierra su votación,
// o termina el punto si el asunto no se vota (D46, #31).

/** Las convocatorias de una sesión. */
export const CONVOCATORIAS = /** @type {const} */ (["primera", "segunda"]);
/** @typedef {(typeof CONVOCATORIAS)[number]} NumeroDeConvocatoria */

/**
 * Si el asunto está en sesión: se abrió en sesión, o la oposición lo llevó a
 * sesión (`fin_procedimiento_escrito` con `pasa_a_sesion`).
 *
 * @param {Json} exportacion
 * @returns {boolean}
 */
export function enSesion(exportacion) {
  if (aperturaDe(exportacion)?.modalidad === "sesion") return true;
  return ultimaDeTipo(exportacion, "fin_procedimiento_escrito")?.contenido?.efecto === "pasa_a_sesion";
}

/**
 * Si un cargo convoca, según las reglas (`convocatoria.quien_convoca`).
 *
 * @param {string | null | undefined} cargo
 * @param {InfoOrgano["reglas"] | undefined} reglas
 */
export function convocaElCargo(cargo, reglas) {
  return Boolean(cargo && reglas?.convocatoria?.quien_convoca.includes(cargo));
}

/**
 * Por qué no se puede convocar (o volver a convocar) la sesión del asunto, o
 * "" si se puede: en sesión, sin acta, sin una votación abierta, sin fin sin
 * votación (D46) y sin un cierre con resultado, salvo `repetir` (R6). Una
 * convocatoria nueva sustituye a la anterior: la votación en sesión y las
 * asistencias son las de la última (D23).
 *
 * @param {Json} exportacion
 * @returns {string}
 */
export function motivoParaNoConvocar(exportacion) {
  if (!enSesion(exportacion)) return "el asunto no está en sesión: va por procedimiento escrito";
  if (ultimaDeTipo(exportacion, "acta")) return "el asunto ya tiene acta";
  if (ultimaDeTipo(exportacion, "fin_sin_votacion")) return "ya se ha dado cuenta del texto en la sesión";
  if (votacionAbierta(exportacion)) return "la votación de la sesión está abierta: ciérrala antes";
  const cierre = ultimaDeTipo(exportacion, "cierre");
  if (cierre && cierre.contenido?.resultado !== "repetir") return "la votación ya está cerrada, con su resultado";
  return "";
}

/**
 * Lo que se rellena en el formulario de la convocatoria.
 * @typedef {object} FormularioConvocatoria
 * @property {string} forma `presencial`, `telematica` o `mixta`
 * @property {Date} primera la hora de la primera convocatoria
 * @property {Date | null} segunda la de la segunda, o null
 * @property {string[]} canales
 */

/**
 * El acto de la convocatoria de la sesión (`docs/registro/README.md`, «Actos
 * firmados»), desde el formulario. Comprueba antes lo que comprueba el nivel 2
 * con las reglas: quién convoca, la forma, la antelación mínima y la
 * separación de la segunda convocatoria. Los canales van en el orden de las
 * reglas.
 *
 * @param {FormularioConvocatoria} f
 * @param {Json} exportacion
 * @param {Nucleo} nucleo
 * @param {InfoOrgano} info
 * @param {string} yo quien convoca, que firma
 * @param {Date} ahora
 * @returns {Record<string, Json>}
 */
export function convocatoriaDesdeFormulario(f, exportacion, nucleo, info, yo, ahora) {
  const reglas = info.reglas.convocatoria;
  if (!reglas) throw new Error("la instancia no da las reglas de la convocatoria: pega la convocatoria en «Otros actos»");
  const motivo = motivoParaNoConvocar(exportacion);
  if (motivo) throw new Error(motivo);
  const yoEn = (aperturaDe(exportacion)?.censo ?? []).find((/** @type {Json} */ m) => m?.miembro === yo);
  if (!yoEn) throw new Error("quien convoca tiene que estar en el censo del asunto");
  if (!convocaElCargo(yoEn.cargo, info.reglas)) {
    throw new Error(`según las reglas, convoca ${reglas.quien_convoca.join(" o ") || "otro órgano o una petición de miembros"}`);
  }
  if (!reglas.formas.includes(f.forma)) throw new Error("elige la forma de la sesión que admiten las reglas");

  const fecha = fechaDeActo(ahora);
  const primera = f.primera.getTime();
  if (Number.isNaN(primera)) throw new Error("falta la hora de la sesión");
  const antelacion = segundosDeDuracion(reglas.antelacion_minima);
  if (primera - Date.parse(fecha) < antelacion * 1000) {
    throw new Error(`la sesión se convoca con menos antelación que la mínima de las reglas (${duracionLegible(antelacion)})`);
  }
  /** @type {Record<string, Json>} */
  const campos = { forma: f.forma, primera: fechaDeActo(f.primera) };
  if (f.segunda) {
    if (!reglas.segunda) throw new Error("las reglas del órgano no tienen segunda convocatoria");
    const segunda = f.segunda.getTime();
    if (Number.isNaN(segunda)) throw new Error("la hora de la segunda convocatoria no es válida");
    const separacion = segundosDeDuracion(reglas.segunda);
    if (segunda - primera < separacion * 1000) {
      throw new Error(`la segunda convocatoria tiene que ser, como pronto, ${duracionLegible(separacion)} después de la primera`);
    }
    campos["segunda"] = fechaDeActo(f.segunda);
  }
  const otros = f.canales.filter((c) => !reglas.canales.includes(c));
  if (otros.length) throw new Error(`las reglas no dicen el canal «${otros[0]}»`);
  const canales = reglas.canales.filter((c) => f.canales.includes(c));
  if (canales.length === 0) throw new Error("elige por qué canales se envía la convocatoria");
  campos["canales"] = canales;
  return armarActo(exportacion, nucleo, "convocatoria", yo, campos, fecha);
}

/**
 * Lo que se ofrece en la sesión a quien ha entrado:
 *
 * - `convocar`, a quien tiene un cargo que convoca, si el asunto está en
 *   sesión y no tiene convocatoria ni acta;
 * - `reconvocar`, a quien tiene un cargo que convoca, con una convocatoria
 *   registrada, mientras se pueda volver a convocar (`motivoParaNoConvocar`):
 *   antes de abrir la votación, o tras una ronda que se repite (#34);
 * - a quien firmó la última convocatoria, como pide la instancia (D34):
 *   - en un asunto que se vota, `abrir`, con las convocatorias cuya hora ha
 *     llegado, mientras no haya una votación abierta ni un cierre con
 *     resultado (salvo `repetir`, R6); y `cerrar`, con una votación abierta en
 *     sesión;
 *   - en uno que no se vota (D46), `terminar`, con las convocatorias cuya
 *     hora ha llegado, mientras no haya fin sin votación;
 * - `desde`: la hora de la primera convocatoria, si todavía no ha llegado.
 *
 * @param {Json} exportacion
 * @param {string | null | undefined} yo
 * @param {string | null | undefined} cargo
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {Date} ahora
 * @returns {{ convocar: boolean, reconvocar: boolean, abrir: NumeroDeConvocatoria[], cerrar: boolean, terminar: NumeroDeConvocatoria[], desde: string | null }}
 */
export function laSesion(exportacion, yo, cargo, reglas, ahora) {
  const nada = { convocar: false, reconvocar: false, abrir: [], cerrar: false, terminar: [], desde: null };
  if (!yo || !enSesion(exportacion) || ultimaDeTipo(exportacion, "acta")) return nada;
  const convocatoria = ultimaDeTipo(exportacion, "convocatoria");
  if (!convocatoria) return { ...nada, convocar: convocaElCargo(cargo, reglas) };
  // Vuelve a convocar cualquier cargo que convoca, no solo quien firmó la última.
  const reconvocar = convocaElCargo(cargo, reglas) && motivoParaNoConvocar(exportacion) === "";
  const acto = convocatoria.contenido?.acto;
  if (acto?.miembro !== yo) return { ...nada, reconvocar };
  const t = ahora.getTime();
  /** @type {NumeroDeConvocatoria[]} */
  const llegadas = CONVOCATORIAS.filter((n) => typeof acto[n] === "string" && Date.parse(acto[n]) <= t);
  const desde = llegadas.length === 0 && typeof acto.primera === "string" ? acto.primera : null;
  if (!seVotaElAsunto(exportacion, reglas)) {
    return { ...nada, reconvocar, terminar: ultimaDeTipo(exportacion, "fin_sin_votacion") ? [] : llegadas, desde };
  }
  const abierta = votacionAbierta(exportacion);
  const enLaSesion = abierta && typeof ultimaDeTipo(exportacion, "apertura_votacion")?.contenido?.convocatoria === "string";
  const cierre = ultimaDeTipo(exportacion, "cierre");
  const conResultado = Boolean(cierre) && cierre.contenido?.resultado !== "repetir";
  return { ...nada, reconvocar, abrir: abierta || conResultado ? [] : llegadas, cerrar: enLaSesion, desde };
}

/**
 * Lo que le toca a quien ha entrado, en frases cortas.
 *
 * @param {{ miembro: string, cargo?: string | null, vota: boolean, operador: boolean,
 *   reglas?: InfoOrgano["reglas"], constituido: boolean, faltaMiFirma: boolean,
 *   salio?: string[] | null, claveNueva?: boolean, seVota?: boolean, acuse?: boolean, convoca?: boolean,
 *   invitado?: string[] | null, daFe?: string | null, daFeNuevo?: string | null, parte?: "todo" | "ahora" | "siempre" }} p `acuse`: si el asunto pide el acuse de lectura (D59);
 *   `salio`: los asuntos abiertos en
 *   cuyo censo sigue quien salió del órgano (D42); `invitado`: los asuntos abiertos que
 *   llevan a un votante invitado (D72); `claveNueva`: si la instancia tiene una
 *   clave que el órgano no ha autorizado (D43); `seVota`: false dentro de un asunto que no
 *   se vota (D46); `convoca`: si su cargo convoca la sesión (R2); `daFe`: el cargo que da fe según el
 *   registro del órgano (D51), si no es el de `reglas`; `daFeNuevo`: el que dicen las reglas de la
 *   instancia si el registro todavía no lo recoge (`cargoQueDaFePorRegistrar`); `parte`:
 *   en la vista del órgano van por separado lo que el órgano espera ya (`ahora`: la constitución,
 *   la clave nueva, el cargo que da fe) y lo que hace siempre (`siempre`), detrás de los asuntos (#81)
 * @returns {string[]}
 */
export function loQueTeToca({
  miembro,
  cargo,
  vota,
  operador,
  reglas,
  constituido,
  faltaMiFirma,
  salio = null,
  invitado = null,
  claveNueva = false,
  seVota = true,
  acuse = false,
  convoca = false,
  daFe = null,
  daFeNuevo = null,
  parte = "todo",
}) {
  /** @type {string[]} */
  const lineas = [];
  /** Lo que hace en cualquier asunto. @param {string} t */
  const siempre = (t) => {
    if (parte !== "ahora") lineas.push(t);
  };
  /** Lo que el órgano espera ya de quien ha entrado. @param {string} t */
  const ahora = (t) => {
    if (parte !== "siempre") lineas.push(t);
  };
  if (miembro && invitado) {
    siempre(
      `Eres votante invitado: no eres miembro del órgano, y participas solo en los asuntos que te llevan (${invitado.join(", ")}). En ellos lees la propuesta y votas cuando se abre la votación. Si hay reunión, firmas tu asistencia, y tu salida si te vas antes.`,
    );
    siempre("Si tienes un conflicto de intereses en el asunto, declararlo. No puedes oponerte al procedimiento, delegar tu voto ni firmar el acta.");
    siempre("Descargar tu copia antes de que se cierre el asunto, en «Guardar una copia»: después ya no podrás entrar a leerlo, tampoco su acta.");
    if (!salio) return lineas;
  }
  if (miembro && salio) {
    siempre(
      `Ya no estás en el órgano. Sigues en el censo de los asuntos que estaban abiertos cuando saliste (${salio.join(", ")}): en ellos votas y firmas como antes. Cuando se cierren, ya no podrás entrar.`,
    );
    const papel = papelEnElActa(cargo, reglas);
    if (papel === "levanta") siempre("En esos asuntos, levantas el acta: cuando la instancia la escribe, la lees y la firmas.");
    if (papel === "visa") siempre("En esos asuntos, visas el acta: cuando la instancia la escribe, la lees y la firmas.");
    return lineas;
  }
  if (miembro && !constituido) {
    ahora(
      faltaMiFirma
        ? "Firmar la constitución del órgano, en «Constituir el órgano». Hasta que firmen todos sus miembros, no se puede abrir ningún asunto."
        : "Ya has firmado la constitución. Falta que la firmen los demás miembros.",
    );
  }
  if (miembro && constituido) {
    siempre(
      !seVota
        ? vota
          ? "En este asunto no se vota: se da cuenta de un texto. Léelo en «La propuesta». Mientras dure la deliberación, puedes oponerte a que se trate por escrito."
          : "En este asunto no se vota: se da cuenta de un texto. Léelo en «La propuesta»."
        : vota
          ? "Leer la propuesta de cada asunto abierto, en «La propuesta», y votarla cuando se abra la votación. Mientras se decide por escrito, también puedes oponerte a que se decida así."
          : "Seguir los asuntos abiertos. En este órgano no votas.",
    );
    if (!seVota && acuse) {
      siempre(
        "Firmar el acuse de lectura cuando hayas leído el texto: dice que lo conoces. Si llega una versión nueva antes de que termine el asunto, firma también la nueva: el acta dice quién firmó el de la última.",
      );
    }
    const papel = papelEnElActa(cargo, reglas);
    if (papel === "levanta") siempre("Levantar el acta de cada asunto: cuando la instancia la escribe, la lees y la firmas.");
    if (papel === "visa") siempre("Visar el acta de cada asunto: cuando la instancia la escribe, la lees y la firmas para dar tu visto bueno.");
    if (convoca) {
      siempre(
        seVota
          ? "Convocar la sesión cuando un asunto pasa a sesión, en «La sesión». Llegada la hora, abres la votación y, cuando han votado, la cierras. Antes de abrirla, puedes volver a convocar."
          : "Convocar la sesión cuando un asunto pasa a sesión, en «La sesión». Llegada la hora, terminas el punto: se da cuenta del texto. Antes, puedes volver a convocar.",
      );
    }
    const fuera = reglas?.voto?.fuera_de_la_plataforma;
    if (cargo && fuera?.registra === cargo) {
      siempre(
        `Registrar en una sesión lo de quien no firma (su asistencia, su salida, su conflicto de intereses o su voto), en «La sesión». Lo confirma y lo firma también el cargo «${fuera.confirma}».`,
      );
    }
    if (cargo && fuera?.confirma === cargo) {
      siempre(
        `Confirmar lo que registra en una sesión el cargo «${fuera.registra}» por quien no firma: abres el enlace que te manda, compruebas la lista entera, la firmas y la envías.`,
      );
    }
    if (cargo && (daFe ?? reglas?.credenciales.da_fe) === cargo) {
      siempre(
        "Dar fe de las passkeys de los miembros: firmas el alta de una passkey nueva después de comprobar con su titular que es suya, y la baja de una perdida o robada. También preparas los cambios de composición: quién entra, quién sale y quién cambia de cargo. Está abajo, en «Otras cosas».",
      );
      if (claveNueva) {
        ahora(
          "La instancia tiene una clave nueva para firmar los recibos. Comprueba su id con quien opera la instancia, por otra vía, y firma la rotación, en «Otras cosas».",
        );
      }
      if (daFeNuevo) {
        ahora(
          `Las reglas de la instancia dicen ahora que da fe el cargo «${daFeNuevo}». Hasta que registres el cambio, no se abre ningún asunto en el órgano: prepáralo en «Cambiar la composición», en «Otras cosas». Si nadie tiene ese cargo, en el mismo cambio alguien tiene que entrar en él o pasar a él.`,
        );
      }
    }
  }
  if (operador) {
    if (constituido) siempre("Como operas la instancia, envías el texto de la propuesta de cada asunto abierto.");
    else ahora("Como operas la instancia, preparas el borrador de la constitución con lo que te manda cada miembro.");
    if (constituido && daFeNuevo) {
      ahora(
        `Las reglas de la instancia dicen que da fe el cargo «${daFeNuevo}», y el registro del órgano sigue con «${daFe ?? reglas?.credenciales.da_fe}». No se abre ningún asunto en el órgano hasta que quien tiene el cargo «${daFe ?? reglas?.credenciales.da_fe}» registre el cambio.`,
      );
    }
    if (!miembro) siempre("No firmas en el órgano: votan y firman sus miembros.");
  }
  return lineas;
}

// ---------------------------------------------------------------------------
// El asunto de un vistazo (D64, #63): su recorrido, cómo va y lo que ha
// pasado. Todo sale del registro del asunto y de sus reglas: la instancia no
// dice en qué momento está.

/** Lo que es cada entrada del registro de un asunto, en palabras. */
export const NOMBRES_DE_ENTRADA = /** @type {Record<string, string>} */ ({
  apertura: "se abrió el asunto",
  version_propuesta: "una versión de la propuesta",
  lectura_deliberacion: "lo que se ha dicho en la deliberación",
  apertura_votacion: "se abrió la votación",
  voto: "un voto",
  oposicion: "una oposición al procedimiento escrito",
  enterado: "un acuse de lectura del texto",
  conflicto: "un conflicto de intereses",
  fin_procedimiento_escrito: "el asunto pasó a sesión",
  fin_sin_votacion: "terminó la deliberación: se dio cuenta del texto",
  convocatoria: "la convocatoria de la sesión",
  asistencia: "una asistencia a la sesión",
  retirada: "alguien se fue de la sesión",
  delegacion: "una delegación de voto",
  voto_delegado: "un voto en nombre de quien delegó",
  registrado_en_sesion: "lo que dos miembros registraron en la sesión por quien no firma",
  cierre: "se cerró la votación",
  acta: "la instancia escribió el acta",
  firma_acta: "una firma del acta",
  credencial: "un alta o una baja de passkey",
});

/**
 * Un tramo del recorrido de un asunto.
 * @typedef {object} Tramo
 * @property {"deliberacion" | "votacion" | "reunion" | "acta"} clave
 * @property {string} nombre
 * @property {"hecho" | "ahora" | "falta"} estado
 * @property {string | null} desde cuándo empezó o empieza, si se sabe
 * @property {string | null} hasta su plazo, si lo tiene
 * @property {number | null} avance de 0 a 1, en el tramo de ahora con los dos extremos
 */

/** Los resultados de un cierre, como final de una frase. */
const RESULTADOS = /** @type {Record<string, string>} */ ({
  adoptado: "se adoptó el acuerdo",
  rechazado: "se rechazó la propuesta",
  sin_quorum: "no hubo quórum: no hay acuerdo",
  elevado: "no lo decide este órgano: se eleva como dicen sus reglas",
});

/**
 * La última votación que terminó con un resultado (un cierre que no dice
 * `repetir`), o null.
 * @param {Json} exportacion
 * @returns {Json | null}
 */
function cierreConResultado(exportacion) {
  const cierre = ultimaDeTipo(exportacion, "cierre");
  return cierre && cierre.contenido?.resultado !== "repetir" ? cierre : null;
}

/**
 * Los papeles del acta que faltan por firmar en la última acta: `levanta` y,
 * si las reglas lo piden, `visa`. Sin reglas del acta, los dos. Las firmas
 * dicen quién firmó con cada papel.
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @returns {{ firmadas: { papel: string, miembro: string }[], faltan: ("levanta" | "visa")[] } | null} null sin acta
 */
export function firmasDelActa(exportacion, reglas) {
  const entradas = entradasDe(exportacion);
  let i = entradas.length - 1;
  while (i >= 0 && entradas[i]?.cabecera?.tipo !== "acta") i--;
  if (i < 0) return null;
  const firmadas = entradas
    .slice(i + 1)
    .filter((e) => e?.cabecera?.tipo === "firma_acta")
    .map((e) => ({ papel: String(e?.contenido?.acto?.papel ?? ""), miembro: String(e?.contenido?.acto?.miembro ?? "") }));
  /** @type {("levanta" | "visa")[]} */
  const piden = reglas?.acta ? (reglas.acta.visa ? ["levanta", "visa"] : ["levanta"]) : ["levanta", "visa"];
  // Con el contenido borrado (R17) no se sabe el papel: cada firma cuenta por uno.
  const sinPapel = firmadas.filter((f) => f.papel === "").length;
  const faltan = piden.filter((p) => !firmadas.some((f) => f.papel === p)).slice(sinPapel);
  return { firmadas, faltan };
}

/**
 * De sus papeles, los que a `miembro` le quedan por firmar en la última acta.
 * Con todas las firmas que piden las reglas, ninguno: un acta visada no admite
 * más. Quien tiene los dos papeles, por una sustitución (D50), firma con cada uno.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {string | null | undefined} miembro
 * @param {readonly ("levanta" | "visa")[]} papeles
 * @returns {("levanta" | "visa")[]}
 */
export function papelesPorFirmar(exportacion, reglas, miembro, papeles) {
  const acta = firmasDelActa(exportacion, reglas);
  if (!acta || acta.faltan.length === 0) return [];
  return papeles.filter((p) => !acta.firmadas.some((f) => f.papel === p && f.miembro === miembro));
}

/**
 * Si el acta ya no espera ninguna firma de `miembro`: tiene todas las que
 * piden las reglas, o él ya la ha firmado con cada uno de sus papeles.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {string | null | undefined} miembro
 * @param {readonly ("levanta" | "visa")[]} papeles
 * @returns {boolean}
 */
function sinFirmasDelActaPendientes(exportacion, reglas, miembro, papeles) {
  const acta = firmasDelActa(exportacion, reglas);
  if (!acta) return false;
  return acta.faltan.length === 0 || (papeles.length > 0 && papelesPorFirmar(exportacion, reglas, miembro, papeles).length === 0);
}

/**
 * Lo que la página dice a quien ya ha firmado el acta: que está registrada y
 * qué falta. `null` si no la ha firmado o si le queda un papel por firmar.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {string | null | undefined} miembro
 * @param {readonly ("levanta" | "visa")[]} papeles
 * @returns {string | null}
 */
export function notaDelActa(exportacion, reglas, miembro, papeles) {
  const acta = firmasDelActa(exportacion, reglas);
  if (!miembro || !acta || !acta.firmadas.some((f) => f.miembro === miembro)) return null;
  if (acta.faltan.length === 0) return "Ya has firmado el acta, y tiene todas las firmas que piden las reglas.";
  if (papelesPorFirmar(exportacion, reglas, miembro, papeles).length > 0) return null;
  const falta = acta.faltan.includes("levanta") ? "quien la levanta" : "quien la visa";
  return `Ya has firmado el acta: tu firma está registrada. Falta la de ${falta}.`;
}

/**
 * De los actos que tocan (`actosQueTocan`), los que `miembro` todavía no ha
 * firmado: el voto de la ronda abierta, la asistencia a la última
 * convocatoria, la firma de la última acta y la oposición. El acuse ya sale
 * de `actosQueTocan` (D59). Sirve para decir qué queda pendiente, no para
 * esconder actos: la instancia decide si acepta otro.
 *
 * @param {Json} exportacion
 * @param {readonly ActoDeMiembro[]} actos
 * @param {string | null | undefined} miembro
 * @returns {ActoDeMiembro[]}
 */
export function actosPendientes(exportacion, actos, miembro) {
  if (!miembro) return [...actos];
  const entradas = entradasDe(exportacion);
  /** Si `miembro` firmó una entrada de `tipo` después de la última de `desde` (o en todo el asunto). */
  const firmo = (/** @type {string} */ tipo, /** @type {string | null} */ desde) => {
    let i = 0;
    if (desde) {
      i = entradas.length - 1;
      while (i >= 0 && entradas[i]?.cabecera?.tipo !== desde) i--;
      if (i < 0) return false;
    }
    return entradas.slice(i).some((e) => e?.cabecera?.tipo === tipo && e?.contenido?.acto?.miembro === miembro);
  };
  /** @type {Partial<Record<ActoDeMiembro, boolean>>} */
  const hecho = {
    voto: firmo("voto", "apertura_votacion"),
    asistencia: firmo("asistencia", "convocatoria"),
    firma_acta: firmo("firma_acta", "acta"),
    oposicion: firmo("oposicion", null),
  };
  return actos.filter((t) => !hecho[t]);
}

/**
 * Como `actosPendientes`, para los actos a la vista de `actosQueTocan`: la
 * firma del acta solo está entre ellos si a `miembro` le queda un papel por
 * firmar, también si ya la firmó con el otro (D50).
 *
 * @param {Json} exportacion
 * @param {readonly ActoDeMiembro[]} principales
 * @param {string | null | undefined} miembro
 * @param {Delegacion | null} [delegacion] la suya (`delegacionDe`): a quien delegó no le quedan pendientes ni la
 *   asistencia ni el voto, salvo que un conflicto excluya a su representante
 * @returns {ActoDeMiembro[]}
 */
export function loPendiente(exportacion, principales, miembro, delegacion = null) {
  const delega = (/** @type {ActoDeMiembro} */ t) =>
    delegacion !== null && (t === "asistencia" || (t === "voto" && delegacion.estado !== "excluido"));
  const pendientes = actosPendientes(exportacion, principales, miembro).filter((t) => !delega(t));
  const votoRegistrado = pendientes.includes("voto") && registradoDe(exportacion, undefined, miembro).voto !== null;
  return principales.filter((t) => t === "firma_acta" || (pendientes.includes(t) && !(t === "voto" && votoRegistrado)));
}

// ---------------------------------------------------------------------------
// Lo registrado en la sesión (D68): lo que dos cargos firman por quien no
// firma. La página lo distingue siempre de lo firmado, y a quien le registran
// algo se lo dice: lo que firma él prevalece.

/**
 * Lo que registra una entrada `registrado_en_sesion`.
 * @typedef {{ i: number, que: string, medio: string | null, ronda: number | null, registra: string, confirma: string,
 *   miembros: string[], votos: { miembro: string, opcion: string }[] }} Registrado
 */

/**
 * Las entradas `registrado_en_sesion` con contenido, en el orden del registro.
 * `miembros` son de quienes se registra algo, también con votos.
 *
 * @param {Json} exportacion
 * @returns {Registrado[]}
 */
export function loRegistrado(exportacion) {
  return entradasDe(exportacion).flatMap((e, i) => leerRegistrado(e, i) ?? []);
}

/** @param {Json} e @param {number} i @returns {Registrado | null} */
function leerRegistrado(e, i) {
  const acto = e?.cabecera?.tipo === "registrado_en_sesion" ? e?.contenido?.acto : null;
  if (!acto) return null;
  const firmas = Array.isArray(e.contenido.firmas) ? e.contenido.firmas : [];
  const votos = (Array.isArray(acto.votos) ? acto.votos : []).filter(
    (/** @type {Json} */ v) => typeof v?.miembro === "string" && typeof v?.opcion === "string",
  );
  const miembros = acto.que === "voto" ? votos.map((/** @type {Json} */ v) => v.miembro) : Array.isArray(acto.miembros) ? acto.miembros : [];
  return {
    i,
    que: String(acto.que ?? ""),
    medio: typeof acto.medio === "string" ? acto.medio : null,
    ronda: typeof acto.ronda === "number" ? acto.ronda : null,
    registra: String(firmas[0]?.miembro ?? "?"),
    confirma: String(firmas[1]?.miembro ?? "?"),
    miembros,
    votos,
  };
}

/** Por qué medio se votó, en palabras. @param {string | null} medio */
function nombreDelMedio(medio) {
  return medio === "papel" ? "en papel" : medio === "mano_alzada" ? "a mano alzada" : "fuera de la plataforma";
}

/**
 * Lo que otros registraron de `miembro` y sigue valiendo, porque él no ha
 * firmado nada que prevalezca (D68): su asistencia y su salida de la última
 * convocatoria, su conflicto de intereses y su voto en la última ronda. `suyo`
 * dice si en esa ronda firmó él su voto: entonces `voto` es el registrado que
 * no cuenta.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {string | null | undefined} miembro
 * @returns {{ asistencia: Registrado | null, retirada: Registrado | null, conflicto: Registrado | null,
 *   voto: { de: Registrado, opcion: string } | null, suyo: boolean }}
 */
export function registradoDe(exportacion, reglas, miembro) {
  /** @type {ReturnType<typeof registradoDe>} */
  const r = { asistencia: null, retirada: null, conflicto: null, voto: null, suyo: false };
  const suyos = miembro ? loRegistrado(exportacion).filter((x) => x.miembros.includes(miembro)) : [];
  if (!miembro || suyos.length === 0) return r;
  const entradas = entradasDe(exportacion);
  const ronda = ultimaDeTipo(exportacion, "apertura_votacion")?.contenido?.ronda;
  const cambia = reglas?.voto?.se_puede_cambiar_hasta_el_cierre === true;
  let firmoSuSalida = false;
  entradas.forEach((e, i) => {
    const tipo = e?.cabecera?.tipo;
    if (tipo === "convocatoria") {
      r.asistencia = r.retirada = null;
      firmoSuSalida = false;
    }
    const x = suyos.find((s) => s.i === i);
    if (x?.que === "asistencia" && !firmoSuSalida) {
      r.asistencia = x;
      r.retirada = null;
    } else if (x?.que === "retirada") {
      r.retirada = x;
      r.asistencia = null;
    } else if (x?.que === "conflicto") {
      r.conflicto = x;
    } else if (x?.que === "voto" && x.ronda === ronda && (cambia || !r.voto)) {
      r.voto = { de: x, opcion: x.votos.find((v) => v.miembro === miembro)?.opcion ?? "" };
    }
    if (e?.contenido?.acto?.miembro !== miembro) return;
    if (tipo === "asistencia" || tipo === "retirada") {
      r.asistencia = r.retirada = null;
      firmoSuSalida = tipo === "retirada";
    } else if (tipo === "voto" && e.contenido.acto.ronda === ronda) {
      r.suyo = true;
    }
  });
  if (r.suyo) r.retirada = r.conflicto = null;
  if (entradas.some((e) => e?.cabecera?.tipo === "conflicto" && e?.contenido?.acto?.miembro === miembro)) r.conflicto = null;
  return r;
}

// ---------------------------------------------------------------------------
// Votar en nombre de quien delega (R8, D70, D71). Qué delegaciones cuentan en
// una ronda lo dice el núcleo (`representados`), no esta página.

/**
 * Un miembro representado en la última ronda, según el núcleo: la posición de
 * su delegación en la exportación, quién delegó y quién lo representa.
 * @typedef {{ entrada: number, miembro: string, por: string }} Representado
 */

/**
 * La delegación de un miembro que no asiste, en la sesión de ahora. `en`, quien
 * la recibe, y `entrada`, su posición en la exportación. `estado`:
 * - `antes`: no hay ninguna votación abierta ni terminada;
 * - `espera`: cuenta, y su representante no ha votado por él;
 * - `votado`: cuenta el voto que firmó su representante;
 * - `suyo`: firmó él su voto, y prevalece;
 * - `excluido`: un conflicto de intereses excluye a su representante;
 * - `titular_excluido`: un conflicto de intereses excluye a quien delegó, y nadie vota por él;
 * - `sin_efecto`: no cuenta en la ronda (D70);
 * - `sin_saber`: el núcleo no lo ha podido decir.
 * `opcion`, lo que votó su representante por él, si lo hizo. `cerrada`, si la
 * votación ya terminó.
 * @typedef {{ en: string, entrada: number, estado: "antes" | "espera" | "votado" | "suyo" | "excluido" | "titular_excluido" | "sin_efecto" | "sin_saber",
 *   opcion: string | null, cerrada: boolean }} Delegacion
 */

/** La última entrada de `tipo` antes de la posición `antes`, o -1. @param {Json[]} entradas @param {string} tipo @param {number} [antes] */
function posicionDeLaUltima(entradas, tipo, antes = entradas.length) {
  let i = antes - 1;
  while (i >= 0 && entradas[i]?.cabecera?.tipo !== tipo) i--;
  return i;
}

/**
 * La ronda por la que hay que preguntar al núcleo a quién se representa, si las
 * reglas admiten delegar y el asunto tiene una votación en sesión. `null` si no
 * hay nada que preguntar, o si hay una delegación o una asistencia firmada con
 * certificado: la página no tiene las autoridades de confianza, y el núcleo no
 * la contaría.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @returns {number | null}
 */
export function rondaConRepresentados(exportacion, reglas) {
  if (!reglas?.delegacion?.permitida || !enSesion(exportacion)) return null;
  const entradas = entradasDe(exportacion);
  const ronda = ultimaDeTipo(exportacion, "apertura_votacion")?.contenido?.ronda;
  const conCertificado = entradas.some(
    (e) => ["delegacion", "asistencia", "retirada"].includes(e?.cabecera?.tipo) && e?.contenido?.firma?.metodo !== "webauthn",
  );
  return typeof ronda === "number" && !conCertificado ? ronda : null;
}

/**
 * La exportación hasta el cierre de la última votación, si ya terminó: un
 * conflicto posterior no la toca (D69).
 * @param {Json} exportacion
 * @returns {Json}
 */
function hastaElCierre(exportacion) {
  const entradas = entradasDe(exportacion);
  return cierreConResultado(exportacion) ? { ...exportacion, entradas: entradas.slice(0, posicionDeLaUltima(entradas, "cierre")) } : exportacion;
}

/**
 * Si un conflicto de intereses, suyo o registrado por otros (D68), excluye a
 * `miembro` de la votación.
 * @param {Json} exportacion @param {InfoOrgano["reglas"] | undefined} reglas @param {string} miembro
 */
function loExcluyeUnConflicto(exportacion, reglas, miembro) {
  return (
    excluidoDeVotar(exportacion, reglas, miembro) ||
    (elConflictoExcluye(reglas) && registradoDe(exportacion, reglas, miembro).conflicto !== null)
  );
}

/**
 * Los votos que firmaron los representantes en la última ronda y cuentan, por
 * el nombre de quien delegó (D71). No cuenta el de quien firmó el suyo, ni el
 * de un titular o un representante con un conflicto que lo excluya. La
 * instancia no escribe el que cita una delegación que no cuenta.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @returns {Map<string, { por: string, opcion: string }>}
 */
export function votosDeRepresentantes(exportacion, reglas) {
  const exp = hastaElCierre(exportacion);
  const { votos, suyos } = votosDelegadosDeLaRonda(exp, reglas);
  for (const [de, { por }] of votos) {
    if (suyos.has(de) || loExcluyeUnConflicto(exp, reglas, de) || loExcluyeUnConflicto(exp, reglas, por)) votos.delete(de);
  }
  return votos;
}

/**
 * Los votos delegados de la última ronda, cuenten o no, y quién firmó el suyo.
 * @param {Json} exportacion @param {InfoOrgano["reglas"] | undefined} reglas
 */
function votosDelegadosDeLaRonda(exportacion, reglas) {
  const entradas = entradasDe(exportacion);
  const cambia = reglas?.voto?.se_puede_cambiar_hasta_el_cierre === true;
  /** @type {Map<string, { por: string, opcion: string }>} */
  const votos = new Map();
  /** @type {Set<string>} */
  const suyos = new Set();
  const apertura = posicionDeLaUltima(entradas, "apertura_votacion");
  if (apertura < 0) return { votos, suyos };
  for (const e of entradas.slice(apertura)) {
    const acto = e?.contenido?.acto;
    if (!acto || acto.ronda !== entradas[apertura]?.contenido?.ronda) continue;
    if (e.cabecera.tipo === "voto") suyos.add(acto.miembro);
    if (e.cabecera.tipo === "voto_delegado" && (cambia || !votos.has(acto.en_nombre_de))) {
      votos.set(acto.en_nombre_de, { por: String(acto.miembro), opcion: String(acto.opcion) });
    }
  }
  return { votos, suyos };
}

/**
 * La delegación de `miembro` en la sesión de ahora, y qué ha pasado con ella.
 * `null` si las reglas no admiten delegar, si no ha delegado, si asiste (asistir
 * prevalece, D70) o si no tiene voto.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {string | null | undefined} miembro
 * @param {Representado[] | null} [representados] los de la última ronda, del núcleo; `null` si no se sabe
 * @returns {Delegacion | null}
 */
export function delegacionDe(exportacion, reglas, miembro, representados = null) {
  if (!miembro || !reglas?.delegacion?.permitida || !enSesion(exportacion)) return null;
  const censo = aperturaDe(exportacion)?.censo;
  if (Array.isArray(censo) && censo.some((/** @type {Json} */ m) => m?.miembro === miembro && m.voto === false)) return null;
  const entradas = entradasDe(exportacion);
  const cerrada = Boolean(cierreConResultado(exportacion));
  const enRonda = cerrada || votacionAbierta(exportacion);
  if (!enRonda && ultimaDeTipo(exportacion, "fin_sin_votacion")) return null;
  const fin = enRonda ? posicionDeLaUltima(entradas, "apertura_votacion") : entradas.length;
  const convocatoria = posicionDeLaUltima(entradas, "convocatoria", fin);
  if (convocatoria < 0) return null;
  /** @type {string | null} */
  let en = null;
  let entrada = -1;
  let asiste = false;
  let salio = false;
  for (let i = convocatoria + 1; i < fin; i++) {
    const e = entradas[i];
    const acto = e?.contenido?.acto;
    const tipo = e?.cabecera?.tipo;
    if (tipo === "registrado_en_sesion" && Array.isArray(acto?.miembros) && acto.miembros.includes(miembro)) {
      if (acto.que === "asistencia" && !salio) asiste = true;
      if (acto.que === "retirada") asiste = false;
    }
    if (acto?.miembro !== miembro) continue;
    if (tipo === "delegacion") {
      en = String(acto.en);
      entrada = i;
    }
    if (tipo === "asistencia" || tipo === "retirada") {
      asiste = tipo === "asistencia";
      salio = !asiste;
    }
  }
  if (en === null || asiste) return null;
  const exp = hastaElCierre(exportacion);
  const base = { en, entrada, opcion: null, cerrada };
  if (loExcluyeUnConflicto(exp, reglas, miembro)) return { ...base, estado: "titular_excluido" };
  if (!enRonda) return { ...base, estado: "antes" };
  if (representados && !representados.some((r) => r.miembro === miembro)) return { ...base, estado: "sin_efecto" };
  const { votos, suyos } = votosDelegadosDeLaRonda(exp, reglas);
  const opcion = votos.get(miembro)?.opcion ?? null;
  const estado = suyos.has(miembro)
    ? "suyo"
    : loExcluyeUnConflicto(exp, reglas, en)
      ? "excluido"
      : opcion !== null
        ? "votado"
        : representados
          ? "espera"
          : "sin_saber";
  return { ...base, estado, opcion };
}

/**
 * Los miembros en los que `miembro` puede delegar su voto ahora (R8, D70): con
 * la sesión convocada y sin la votación abierta, si no asiste él. Los que
 * dicen las reglas, salvo quien no tiene credencial, que no podría firmar, y
 * quien ya tiene el máximo de otros. La instancia lo comprueba al recibirla.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {string | null | undefined} miembro
 * @returns {string[]}
 */
export function enQuienDelegar(exportacion, reglas, miembro) {
  const r8 = reglas?.delegacion;
  if (!miembro || !r8?.permitida || !enSesion(exportacion) || votacionAbierta(exportacion) || !seVotaElAsunto(exportacion, reglas)) return [];
  if (cierreConResultado(exportacion) || ultimaDeTipo(exportacion, "fin_sin_votacion") || ultimaDeTipo(exportacion, "acta")) return [];
  if (!ultimaDeTipo(exportacion, "convocatoria") || loExcluyeUnConflicto(exportacion, reglas, miembro) || asisteAhora(exportacion, miembro)) return [];
  /** @type {Json[]} */
  const censo = Array.isArray(aperturaDe(exportacion)?.censo) ? aperturaDe(exportacion).censo : [];
  if (censo.find((m) => m?.miembro === miembro)?.voto !== true) return [];
  const sinFirma = miembrosSinPasskey(censo);
  const recibidas = (/** @type {string} */ quien) =>
    censo.filter((m) => m.miembro !== miembro && delegacionDe(exportacion, reglas, m.miembro)?.en === quien).length;
  return censo
    .filter((m) => m.miembro !== miembro && (m.voto === true || r8.en === "cualquier_miembro") && !sinFirma.includes(m.miembro))
    .map((m) => String(m.miembro))
    .filter((m) => typeof r8.maximo_por_persona !== "number" || recibidas(m) < r8.maximo_por_persona);
}

/**
 * Si `miembro` asiste ahora a la sesión: firmó su asistencia a la última
 * convocatoria, o la registraron otros (D68), y no se ha ido.
 * @param {Json} exportacion @param {string} miembro
 */
function asisteAhora(exportacion, miembro) {
  if (registradoDe(exportacion, undefined, miembro).asistencia) return true;
  const entradas = entradasDe(exportacion);
  const suyas = entradas
    .slice(posicionDeLaUltima(entradas, "convocatoria") + 1)
    .filter((e) => ["asistencia", "retirada"].includes(e?.cabecera?.tipo) && e?.contenido?.acto?.miembro === miembro);
  return suyas.at(-1)?.cabecera?.tipo === "asistencia";
}

/**
 * Un miembro que delegó en quien ha entrado. `motivo`, por qué no se puede
 * votar en su nombre ahora, o `null` si se puede; `pendiente`, si se puede y
 * todavía no se ha hecho.
 * @typedef {{ miembro: string, entrada: number, motivo: string | null, pendiente: boolean }} PorQuien
 */

/**
 * Por quién vota `yo` en la votación abierta: uno por cada miembro que delegó
 * en él (D71). Vacío sin una votación abierta o sin delegaciones.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {string | null | undefined} yo
 * @param {Representado[] | null} [representados] los de la última ronda, del núcleo; `null` si no se sabe
 * @returns {PorQuien[]}
 */
export function porQuienVota(exportacion, reglas, yo, representados = null) {
  if (!yo || !reglas?.delegacion?.permitida || !votacionAbierta(exportacion)) return [];
  const cambia = reglas.voto?.se_puede_cambiar_hasta_el_cierre === true;
  return delegacionesEn(exportacion, reglas, yo, representados).map(({ miembro, entrada, estado }) => {
    const motivo = {
      antes: null,
      espera: null,
      sin_saber: null,
      votado: cambia ? null : `Ya has votado en nombre de ${miembro}. Las reglas del órgano no permiten cambiarlo.`,
      suyo: `${miembro} ha firmado su voto: cuenta el suyo, y no votas en su nombre.`,
      excluido: `No puedes votar en nombre de ${miembro}: un conflicto de intereses te excluye de esta votación, también para votar por otros.`,
      titular_excluido: `No se vota en nombre de ${miembro}: un conflicto de intereses lo excluye de esta votación.`,
      sin_efecto: `No puedes votar en nombre de ${miembro}: su delegación en ti no cuenta en esta votación. Por ejemplo, porque no asistías cuando se abrió o ya representabas al máximo de miembros.`,
    }[estado];
    return { miembro, entrada, motivo, pendiente: estado === "espera" || estado === "sin_saber" };
  });
}

/**
 * Quiénes delegaron en `yo` y no asisten, con lo que ha pasado con cada una.
 * @param {Json} exportacion @param {InfoOrgano["reglas"] | undefined} reglas @param {string} yo @param {Representado[] | null} representados
 * @returns {(Delegacion & { miembro: string })[]}
 */
function delegacionesEn(exportacion, reglas, yo, representados) {
  const censo = Array.isArray(aperturaDe(exportacion)?.censo) ? aperturaDe(exportacion).censo : [];
  return censo.flatMap((/** @type {Json} */ m) => {
    const d = m?.miembro === yo ? null : delegacionDe(exportacion, reglas, m?.miembro, representados);
    return d?.en === yo ? [{ ...d, miembro: String(m.miembro) }] : [];
  });
}

/**
 * Lo que la página dice a quien recibió delegaciones: antes de la votación, que
 * tiene que asistir; con ella abierta, por quién no puede votar y por qué.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {string | null | undefined} yo
 * @param {Representado[] | null} [representados]
 * @returns {string[]}
 */
export function notasDeQuienRepresenta(exportacion, reglas, yo, representados = null) {
  if (!yo || !reglas?.delegacion?.permitida) return [];
  if (votacionAbierta(exportacion)) return porQuienVota(exportacion, reglas, yo, representados).flatMap((d) => d.motivo ?? []);
  const de = delegacionesEn(exportacion, reglas, yo, representados).filter((d) => d.estado === "antes").map((d) => d.miembro);
  if (de.length === 0) return [];
  const quienes = `${enumerar(de)} ${de.length === 1 ? "ha" : "han"} delegado su voto en ti para esta sesión.`;
  return [
    asisteAhora(exportacion, yo)
      ? `${quienes} Cuando se abra la votación, votas también en su nombre.`
      : `${quienes} Para votar en su nombre, firma tu asistencia antes de que se abra la votación.`,
  ];
}

/** «Te toca votar en nombre de M3 y M4». @param {readonly PorQuien[]} porQuien @param {string} sinNadie el título si no hay nadie */
export function tituloDelVotoDelegado(porQuien, sinNadie) {
  const de = porQuien.filter((d) => d.pendiente).map((d) => d.miembro);
  return de.length ? `Te toca votar en nombre de ${enumerar(de)}` : sinNadie;
}

/**
 * Lo que la página dice a quien delegó su voto: quién lo representa, qué votó
 * por él y que lo que firma él prevalece (D71). Vacío si no ha delegado.
 *
 * @param {Delegacion | null} delegacion la suya (`delegacionDe`)
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @returns {string[]}
 */
export function notasDeLaDelegacion(delegacion, reglas) {
  if (!delegacion) return [];
  const { en, estado, opcion, cerrada } = delegacion;
  const cual = opcion === null ? "" : nombreDeOpcion(opcion, reglas).toLowerCase();
  switch (estado) {
    case "antes":
      return [`Has delegado tu voto en ${en} para esta sesión. Si al final asistes, firma tu asistencia: la delegación deja de valer y votas tú.`];
    case "espera":
      return [
        cerrada
          ? `${en} te representaba en la votación, y no votó en tu nombre.`
          : `${en} te representa en esta votación y todavía no ha votado en tu nombre. También puedes firmar tú el voto: cuenta el que firmas tú.`,
      ];
    case "votado":
      return [
        cerrada
          ? `En la votación contó el voto que ${en} firmó en tu nombre: ${cual}.`
          : `${en} ha votado en tu nombre: ${cual}. Si quieres votar otra cosa, firma tu voto antes de que se cierre la votación: cuenta el que firmas tú.`,
      ];
    case "suyo":
      return opcion === null ? [] : [`${en} también votó en tu nombre: ${cual}. ${cerrada ? "Contó" : "Cuenta"} el voto que firmaste tú.`];
    case "excluido":
      return [
        cerrada
          ? `${en} te representaba en la votación, pero un conflicto de intereses lo excluyó de ella: no contó ningún voto suyo en tu nombre.`
          : `${en} te representa, pero un conflicto de intereses lo excluye de la votación: su voto en tu nombre no cuenta. Puedes firmar tú el voto.`,
      ];
    case "sin_efecto":
      return [
        `Habías delegado tu voto en ${en}, pero la delegación no cuenta en esta votación: por ejemplo, porque ${en} no asistía cuando se abrió o ya representaba al máximo de miembros.`,
      ];
    case "sin_saber":
      return [`Has delegado tu voto en ${en} para esta sesión.`];
    case "titular_excluido":
      return [];
  }
}

/** «M1 por M3 y M2 por M4». @param {Map<string, { por: string }>} votos */
function quienVotoPorQuien(votos) {
  return enumerar([...votos].map(([de, { por }]) => `${por} por ${de}`));
}

/** @param {Map<string, { por: string }>} votos @param {string} de el principio de la frase */
function notaDeVotosDelegados(votos, de) {
  return `${de}, ${votos.size} ${votos.size === 1 ? "lo" : "los"} firmó un representante: ${quienVotoPorQuien(votos)}.`;
}

/** Si las reglas excluyen de la votación a quien tiene un conflicto (R5). @param {InfoOrgano["reglas"] | undefined} reglas */
function elConflictoExcluye(reglas) {
  return Boolean(reglas?.conflicto_de_intereses?.excluye_de?.includes("votacion"));
}

/** Lo que se puede registrar por quien no firma, uno por acto (D68). */
export const QUE_SE_REGISTRA = /** @type {const} */ (["asistencia", "retirada", "conflicto", "voto"]);
/** @typedef {(typeof QUE_SE_REGISTRA)[number]} QueSeRegistra */

/** Si la lista de un acto `registrado_en_sesion` se puede leer entera: lo que no se lee no se firma. @param {Json} acto */
function listaLegible(acto) {
  const texto = (/** @type {Json} */ x) => typeof x === "string" && x !== "";
  if (acto?.que === "voto") {
    return (
      texto(acto.medio) &&
      Array.isArray(acto.votos) &&
      acto.votos.length > 0 &&
      acto.votos.every((/** @type {Json} */ v) => texto(v?.miembro) && texto(v?.opcion))
    );
  }
  return QUE_SE_REGISTRA.includes(acto?.que) && Array.isArray(acto.miembros) && acto.miembros.length > 0 && acto.miembros.every(texto);
}

/**
 * Lo que firman los dos cargos, entero y en palabras: una línea por voto (D68).
 * @param {Json} acto
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @returns {string[]}
 */
function resumenDeLoRegistrado(acto, reglas) {
  if (!listaLegible(acto)) return ["Una lista de la sesión que no se puede leer: no la firmes."];
  const fin = "Lo firman dos miembros: quien lo registra y quien lo confirma. Compruébalo todo antes de firmar.";
  if (acto.que === "voto") {
    const votos = /** @type {{ miembro: string, opcion: string }[]} */ (acto.votos);
    return [
      `Se ${votos.length === 1 ? "registra 1 voto" : `registran ${votos.length} votos`} ${nombreDelMedio(acto.medio)}, en la ronda ${acto.ronda}, sobre el texto que se vota:`,
      ...votos.map((v) => `${v.miembro}: ${nombreDeOpcion(v.opcion, reglas).toLowerCase()}.`),
      fin,
    ];
  }
  const de = enumerar(acto.miembros);
  const varios = acto.miembros.length > 1;
  const que = /** @type {Record<string, string>} */ ({
    asistencia: `que ${de} ${varios ? "asisten" : "asiste"} a la sesión`,
    retirada: `que ${de} ${varios ? "se han ido" : "se ha ido"} de la sesión`,
    conflicto: `que ${de} ${varios ? "tienen" : "tiene"} un conflicto de intereses en este asunto`,
  })[acto.que];
  // Lo que firma el titular prevalece sobre el conflicto que registran otros.
  const efecto = acto.que === "conflicto" && elConflictoExcluye(reglas) ? ". Según las reglas, no cuenta su voto, salvo que lo firme su titular." : ".";
  return [`Se registra ${que}${efecto}`, fin];
}

/**
 * Si `miembro` firmó su asistencia a la última convocatoria y no su salida
 * después. Lo piden las dos firmas de lo registrado (D68).
 * @param {Json} exportacion
 * @param {string} miembro
 */
function asisteConSuFirma(exportacion, miembro) {
  return ultimaFirmaDeLaSesion(exportacion, miembro) === "asistencia";
}

/**
 * Quiénes tienen un cargo en el asunto: en el censo de la apertura y, si el
 * asunto cita el registro del órgano, en su última posición (D50). De los
 * segundos, solo quienes están en el censo.
 * @param {Json} exportacion
 * @param {PosicionDelOrgano | null | undefined} posicion
 * @param {string} cargo
 */
function quienesTienenElCargo(exportacion, posicion, cargo) {
  const apertura = aperturaDe(exportacion);
  const censo = /** @type {Json[]} */ (Array.isArray(apertura?.censo) ? apertura.censo : []);
  const del = (/** @type {Json} */ lista) => censo.map((m) => String(m?.miembro)).filter((m) => cargoEn(lista, m) === cargo);
  return { delCenso: del(censo), delRegistro: apertura?.registro_organo && posicion ? del(posicion.composicion) : [] };
}

/**
 * Lo que puede registrar quien ha entrado en la sesión del asunto (D68), o
 * null si no le toca: las reglas no lo admiten, su cargo no registra, la
 * sesión no es presencial ni mixta, o no hay sesión abierta.
 *
 * `motivo` dice por qué no puede todavía. Con cada cosa, de quiénes se puede:
 * quien ya la firmó o la tiene registrada no sale. `confirman`, quienes pueden
 * confirmar, y si con cada uno hay que citar el registro del órgano (D50).
 *
 * @param {Json} exportacion
 * @param {string} yo
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {PosicionDelOrgano | null | undefined} posicion
 * @returns {{ motivo: string | null, medios: string[], confirman: { miembro: string, cita: boolean }[],
 *   de: Record<QueSeRegistra, string[]> } | null}
 */
export function loQuePuedeRegistrar(exportacion, yo, reglas, posicion) {
  const fuera = reglas?.voto?.fuera_de_la_plataforma;
  const convocatoria = ultimaDeTipo(exportacion, "convocatoria");
  if (!fuera || !yo || !convocatoria || !["presencial", "mixta"].includes(convocatoria.contenido?.acto?.forma)) return null;
  if (cierreConResultado(exportacion) || ultimaDeTipo(exportacion, "fin_sin_votacion") || ultimaDeTipo(exportacion, "acta")) return null;
  const registran = quienesTienenElCargo(exportacion, posicion, fuera.registra);
  const porElCenso = registran.delCenso.includes(yo);
  const porElRegistro = registran.delRegistro.includes(yo);
  if (!porElCenso && !porElRegistro) return null;

  // Los dos cargos salen del mismo sitio: del censo o de la posición que se cita.
  const cargos = quienesTienenElCargo(exportacion, posicion, fuera.confirma);
  const delCenso = porElCenso ? cargos.delCenso : [];
  const delRegistro = porElRegistro ? cargos.delRegistro.filter((m) => !delCenso.includes(m)) : [];
  const confirman = [
    ...delCenso.map((miembro) => ({ miembro, cita: false })),
    ...delRegistro.map((miembro) => ({ miembro, cita: true })),
  ].filter((c) => c.miembro !== yo && asisteConSuFirma(exportacion, c.miembro));

  const cambia = reglas.voto?.se_puede_cambiar_hasta_el_cierre === true;
  const abierta = votacionAbierta(exportacion);
  const censo = /** @type {Json[]} */ (aperturaDe(exportacion)?.censo ?? []).filter((m) => m?.miembro !== yo);
  const quienes = (/** @type {(m: Json, r: ReturnType<typeof registradoDe>) => boolean} */ vale) =>
    censo.filter((m) => vale(m, registradoDe(exportacion, reglas, m.miembro))).map((m) => String(m.miembro));
  const firmoSuSalida = (/** @type {string} */ m) => ultimaFirmaDeLaSesion(exportacion, m) === "retirada";
  const declaro = (/** @type {string} */ m) =>
    entradasDe(exportacion).some((e) => e?.cabecera?.tipo === "conflicto" && e?.contenido?.acto?.miembro === m);
  return {
    motivo: !asisteConSuFirma(exportacion, yo)
      ? "Antes de registrar nada, firma tu asistencia a la sesión."
      : confirman.length === 0
        ? `Antes tiene que firmar su asistencia quien confirma: el cargo «${fuera.confirma}».`
        : null,
    medios: fuera.medios,
    confirman,
    de: {
      asistencia: quienes((m, r) => !r.asistencia && !asisteConSuFirma(exportacion, m.miembro) && !firmoSuSalida(m.miembro)),
      retirada: quienes((m, r) => !r.retirada && (r.asistencia !== null || asisteConSuFirma(exportacion, m.miembro))),
      conflicto: quienes((m, r) => !r.conflicto && !declaro(m.miembro)),
      voto: !abierta
        ? []
        : quienes(
            (m, r) =>
              m.voto === true &&
              !yaHaVotado(exportacion, m.miembro) &&
              !r.retirada &&
              (cambia || !r.voto) &&
              !excluidoDeVotar(exportacion, reglas, m.miembro) &&
              !(r.conflicto && elConflictoExcluye(reglas)) &&
              faltaALaVotacion(exportacion, m.miembro) === null,
          ),
    },
  };
}

/** Lo último que firmó `miembro` en la última convocatoria: su asistencia, su salida o nada. @param {Json} exportacion @param {string} miembro */
function ultimaFirmaDeLaSesion(exportacion, miembro) {
  /** @type {"asistencia" | "retirada" | null} */
  let ultima = null;
  for (const e of entradasDe(exportacion)) {
    const tipo = e?.cabecera?.tipo;
    if (tipo === "convocatoria") ultima = null;
    if ((tipo === "asistencia" || tipo === "retirada") && e?.contenido?.acto?.miembro === miembro) ultima = tipo;
  }
  return ultima;
}

/**
 * El acto que registra lo de quien no firma (D68), sin firmas. Con votos, sobre
 * el texto de la ronda abierta. Cita el registro del órgano si hace falta para
 * el cargo de quien confirma (D50).
 *
 * @param {Json} exportacion
 * @param {Nucleo} nucleo
 * @param {{ que: string | null, confirma: string, medio?: string | null, miembros?: string[], votos?: { miembro: string, opcion: string }[] }} eleccion
 * @param {string} yo
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {PosicionDelOrgano | null | undefined} posicion
 * @param {string} fecha
 * @returns {Json}
 */
export function actoRegistrado(exportacion, nucleo, eleccion, yo, reglas, posicion, fecha) {
  const puede = loQuePuedeRegistrar(exportacion, yo, reglas, posicion);
  if (!puede) throw new Error("ahora no puedes registrar nada en este asunto");
  if (puede.motivo) throw new Error(puede.motivo);
  const que = QUE_SE_REGISTRA.find((q) => q === eleccion.que);
  if (!que) throw new Error("elige qué vas a registrar");
  const confirma = puede.confirman.find((c) => c.miembro === eleccion.confirma);
  if (!confirma) throw new Error("elige quién lo confirma");
  const votos = eleccion.votos ?? [];
  const de = que === "voto" ? votos.map((v) => v.miembro) : (eleccion.miembros ?? []);
  if (de.length === 0) throw new Error(que === "voto" ? "elige el voto de al menos un miembro" : "elige al menos un miembro");
  if (de.includes(confirma.miembro)) throw new Error(`${confirma.miembro} lo confirma y no puede estar en la lista: nadie registra lo suyo`);
  const otro = de.find((m) => !puede.de[que].includes(m));
  if (otro) throw new Error(`eso no se puede registrar de ${otro}`);
  const convocatoria = nucleo.hashEntrada(JSON.stringify(ultimaDeTipo(exportacion, "convocatoria").cabecera));
  /** @type {Record<string, Json>} */
  const campos = { convocatoria, que };
  if (que === "voto") {
    if (!eleccion.medio || !puede.medios.includes(eleccion.medio)) throw new Error("elige cómo se ha votado");
    const raro = votos.find((v) => !(/** @type {string[]} */ (reglas?.voto?.opciones ?? [])).includes(v.opcion));
    if (raro) throw new Error(`las reglas no admiten la opción «${raro.opcion}»`);
    const ronda = ultimaDeTipo(exportacion, "apertura_votacion").contenido;
    Object.assign(campos, {
      medio: eleccion.medio,
      ronda: ronda.ronda,
      sha256_texto: ronda.sha256_texto,
      votos: votos.map(({ miembro, opcion }) => ({ miembro, opcion })),
    });
  } else {
    campos["miembros"] = [...de];
  }
  if (confirma.cita && posicion) campos["registro_organo"] = { n: posicion.n, cabeza: posicion.cabeza };
  // No es de un miembro: lo firman dos, y cada firma dice de quién es.
  const { miembro: _, ...acto } = armarActo(exportacion, nucleo, "registrado_en_sesion", yo, campos, fecha);
  return acto;
}

/**
 * Quién firma una lista de la sesión como quien registra o quien confirma, y
 * con qué passkeys (D68).
 *
 * @param {Paquete} paquete
 * @param {"registra" | "confirma"} papel
 * @param {InfoOrgano | null} info
 * @param {string} yo
 * @param {Json | null} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 */
function firmanteDeLaLista({ acto, firmas }, papel, info, yo, exportacion, reglas) {
  if (!yo || !exportacion) throw new Error("para firmar la lista, entra antes con tu passkey");
  const cargo = reglas?.voto?.fuera_de_la_plataforma?.[papel];
  if (!cargo) throw new Error("las reglas del asunto no admiten registrar lo de quien no firma");
  const { delCenso, delRegistro } = quienesTienenElCargo(exportacion, info?.registro_organo, cargo);
  if (!(acto.registro_organo ? delRegistro : delCenso).includes(yo)) {
    throw new Error(`firma quien tiene el cargo «${cargo}», y tú (${yo}) no lo tienes`);
  }
  if (firmas.some((f) => f.miembro === yo)) throw new Error("la registra y la confirma la misma persona, y tienen que ser dos");
  const de = acto.que === "voto" ? acto.votos.map((/** @type {Json} */ v) => v.miembro) : acto.miembros;
  if (de.includes(yo)) throw new Error("estás en la lista: nadie registra lo suyo");
  if (!asisteConSuFirma(exportacion, yo)) throw new Error("antes, firma tu asistencia a la sesión");
  return { miembro: yo, passkeys: passkeysEnElAsunto(exportacion, yo) };
}

/**
 * Lo que la página dice a quien le han registrado algo en la sesión (D68): qué,
 * quién lo registró y lo confirmó, y que cuenta lo que firme él. Una frase por
 * cosa; ninguna si nadie ha registrado nada suyo.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {string | null | undefined} miembro
 * @returns {string[]}
 */
export function notasDeLoRegistrado(exportacion, reglas, miembro) {
  const { asistencia, retirada, conflicto, voto, suyo } = registradoDe(exportacion, reglas, miembro);
  const abierta = votacionAbierta(exportacion);
  const terminada = Boolean(cierreConResultado(exportacion) || ultimaDeTipo(exportacion, "fin_sin_votacion"));
  const quienes = (/** @type {Registrado} */ x) => `Lo registró ${x.registra} y lo confirmó ${x.confirma}.`;
  /** @type {string[]} */
  const notas = [];
  if (asistencia && !terminada) {
    notas.push(`Tu asistencia a la sesión está registrada, aunque no la has firmado. La registró ${asistencia.registra} y la confirmó ${asistencia.confirma}.`);
  }
  if (retirada && !terminada) {
    notas.push(
      `Está registrado que te fuiste de la sesión. ${quienes(retirada)} Si no es así, ${abierta ? "firma tu voto" : "firma tu asistencia, en «Otros actos»"}: cuenta lo que firmas tú.`,
    );
  }
  if (conflicto && !terminada) {
    notas.push(
      `Está registrado que tienes un conflicto de intereses${elConflictoExcluye(reglas) ? ", y las reglas del órgano te excluyen de la votación" : ""}. ${quienes(conflicto)}${elConflictoExcluye(reglas) ? " Si no es así, firma tu voto mientras la votación está abierta: cuenta lo que firmas tú." : ""}`,
    );
  }
  if (voto) {
    const cual = `${nombreDelMedio(voto.de.medio)}: ${nombreDeOpcion(voto.opcion, reglas).toLowerCase()}`;
    const excluido = excluidoDeVotar(exportacion, reglas, miembro) || (conflicto !== null && elConflictoExcluye(reglas));
    if (suyo) notas.push(`También está registrado un voto tuyo ${cual}. ${quienes(voto.de)} Cuenta el que firmaste tú.`);
    else if (excluido) notas.push(`Está registrado un voto tuyo ${cual}. ${quienes(voto.de)} No cuenta, por el conflicto de intereses.`);
    else if (abierta) {
      notas.push(
        `Tu voto está registrado ${cual}. ${quienes(voto.de)} Si no es lo que votaste, firma el tuyo antes de que se cierre la votación: cuenta el que firmas tú.`,
      );
    } else notas.push(`En la votación contó el voto que tienes registrado ${cual}. ${quienes(voto.de)}`);
  }
  return notas;
}

/**
 * El recorrido de un asunto (D64): deliberación, votación y acta; sin votación
 * si el asunto no se vota (D46); con la reunión si va en sesión, de entrada o
 * porque la oposición lo llevó a sesión (D23, D28). Cada tramo dice si está
 * hecho, si es el de ahora o si falta, con sus fechas. Un procedimiento
 * escrito que decae deja la deliberación hecha y lo demás sin hacer, y
 * `termino` lo dice.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {Date} ahora
 * @returns {{ tramos: Tramo[], termino: "decae" | "acta" | null }}
 */
export function recorridoDelAsunto(exportacion, reglas, ahora) {
  const entradas = entradasDe(exportacion);
  const apertura = aperturaDe(exportacion);
  const calendario = apertura?.calendario ?? {};
  const fechaDe = (/** @type {Json | null} */ e) => (typeof e?.cabecera?.fecha === "string" ? e.cabecera.fecha : null);
  const texto = (/** @type {unknown} */ x) => (typeof x === "string" ? x : null);
  const hay = (/** @type {string} */ tipo) => ultimaDeTipo(exportacion, tipo);
  const seVota = seVotaElAsunto(exportacion, reglas);
  const fin = hay("fin_procedimiento_escrito");
  const decae = fin?.contenido?.efecto === "decae";
  const sesion = enSesion(exportacion);
  const convocatoria = hay("convocatoria");
  const terminado = Boolean(cierreConResultado(exportacion) || hay("fin_sin_votacion"));
  const acta = firmasDelActa(exportacion, reglas);
  const visada = acta !== null && acta.faltan.length === 0;

  /** @type {Tramo[]} */
  const tramos = [];
  const deliberacionHecha = Boolean(hay("apertura_votacion") || hay("fin_sin_votacion") || fin || convocatoria);
  tramos.push({
    clave: "deliberacion",
    nombre: "Deliberación",
    estado: deliberacionHecha ? "hecho" : "ahora",
    desde: fechaDe(entradas[0]),
    hasta: texto(calendario.deliberacion_hasta),
    avance: null,
  });
  if (sesion) {
    tramos.push({
      clave: "reunion",
      nombre: seVota ? "Reunión y votación" : "Reunión",
      estado: terminado ? "hecho" : deliberacionHecha && !decae ? "ahora" : "falta",
      desde: texto(convocatoria?.contenido?.acto?.primera),
      hasta: null,
      avance: null,
    });
  } else if (seVota) {
    const votacion = hay("apertura_votacion");
    tramos.push({
      clave: "votacion",
      nombre: "Votación",
      estado: terminado ? "hecho" : deliberacionHecha && !decae ? "ahora" : "falta",
      desde: fechaDe(votacion) ?? texto(calendario.deliberacion_hasta),
      hasta: texto(votacion?.contenido?.hasta) ?? texto(calendario.votacion_hasta),
      avance: null,
    });
  }
  tramos.push({
    clave: "acta",
    nombre: "Acta",
    estado: visada ? "hecho" : terminado || acta ? "ahora" : "falta",
    desde: fechaDe(hay("acta")),
    hasta: null,
    avance: null,
  });

  const t = ahora.getTime();
  for (const tramo of tramos) {
    if (tramo.estado !== "ahora" || !tramo.desde || !tramo.hasta) continue;
    const desde = Date.parse(tramo.desde);
    const hasta = Date.parse(tramo.hasta);
    if (Number.isNaN(desde) || Number.isNaN(hasta) || hasta <= desde) continue;
    tramo.avance = Math.min(1, Math.max(0, (t - desde) / (hasta - desde)));
  }
  return { tramos, termino: decae ? "decae" : visada ? "acta" : null };
}

/**
 * Lo que queda hasta un plazo, en palabras cortas: «Queda 1 día», «Quedan 5
 * horas». Pasado el plazo, «Ya ha pasado el plazo».
 *
 * @param {string} hasta
 * @param {Date} ahora
 * @returns {string}
 */
export function quedaHasta(hasta, ahora) {
  const segundos = Math.floor((Date.parse(hasta) - ahora.getTime()) / 1000);
  if (Number.isNaN(segundos)) return "";
  if (segundos <= 0) return "Ya ha pasado el plazo";
  /** @type {[number, string, string][]} */
  const unidades = [
    [86400, "día", "días"],
    [3600, "hora", "horas"],
    [60, "minuto", "minutos"],
  ];
  for (const [n, una, varias] of unidades) {
    const q = Math.floor(segundos / n);
    if (q >= 1) return q === 1 ? `Queda 1 ${una}` : `Quedan ${q} ${varias}`;
  }
  return "Queda menos de un minuto";
}

/**
 * Una fecha corta, en la hora de quien mira: «22 de diciembre, a las 18:00».
 * @param {string} iso
 */
export function fechaCorta(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const dia = d.toLocaleDateString("es-ES", { day: "numeric", month: "long" });
  const hora = d.toLocaleTimeString("es-ES", { hour: "2-digit", minute: "2-digit" });
  return `${dia}, a las ${hora}`;
}

/**
 * Cómo va el asunto, en frases cortas: quién ha votado, acusado, asistido o
 * firmado el acta, y el resultado. Cuenta personas, no dice cómo vota nadie
 * mientras la votación está abierta.
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @param {Representado[] | null} [representados] los de la última ronda, del núcleo; `null` si no se sabe
 * @returns {string[]}
 */
export function comoVaElAsunto(exportacion, reglas, representados = null) {
  const entradas = entradasDe(exportacion);
  const censo = Array.isArray(aperturaDe(exportacion)?.censo) ? aperturaDe(exportacion).censo : [];
  // Los votantes invitados cuentan como un miembro con voto, y no lo son (D72).
  const todos = quienesParticipan(exportacion);
  const conVoto = todos.filter((/** @type {Json} */ m) => m?.voto !== false).length;
  const deQuienes = todos.length > censo.length ? "personas" : "miembros";
  /** @type {string[]} */
  const lineas = [];
  /** Los miembros distintos que firman entradas de un tipo desde la posición `desde`. */
  const quienes = (/** @type {string} */ tipo, desde = 0) =>
    new Set(
      entradas
        .slice(desde)
        .filter((e) => e?.cabecera?.tipo === tipo)
        .map((e) => e?.contenido?.acto?.miembro ?? `#${e?.cabecera?.n}`),
    );
  const posicion = (/** @type {string} */ tipo) => {
    for (let i = entradas.length - 1; i >= 0; i--) if (entradas[i]?.cabecera?.tipo === tipo) return i;
    return -1;
  };

  const fin = ultimaDeTipo(exportacion, "fin_procedimiento_escrito");
  if (fin?.contenido?.efecto === "decae") {
    lineas.push("Las oposiciones hicieron decaer el procedimiento escrito: el asunto terminó sin votación.");
    return lineas;
  }
  const oposiciones = quienes("oposicion").size;
  if (oposiciones && !fin) {
    lineas.push(oposiciones === 1 ? "Hay 1 oposición al procedimiento escrito." : `Hay ${oposiciones} oposiciones al procedimiento escrito.`);
  }
  if (fin?.contenido?.efecto === "pasa_a_sesion") lineas.push("Por las oposiciones, el asunto se decide en sesión.");

  const convocatoria = posicion("convocatoria");
  if (convocatoria >= 0 && !cierreConResultado(exportacion) && !ultimaDeTipo(exportacion, "fin_sin_votacion")) {
    const primera = entradas[convocatoria]?.contenido?.acto?.primera;
    if (typeof primera === "string") lineas.push(`La sesión está convocada para el ${fechaCorta(primera)}.`);
    const asistencias = quienes("asistencia", convocatoria).size;
    const registradas = censo.filter((/** @type {Json} */ m) => registradoDe(exportacion, reglas, m.miembro).asistencia).length;
    lineas.push(
      `Han firmado su asistencia ${asistencias} de ${todos.length} ${deQuienes}${registradas ? `, y otros dos miembros han registrado la de ${registradas} más` : ""}.`,
    );
    const delegan = censo.flatMap((/** @type {Json} */ m) => {
      const d = delegacionDe(exportacion, reglas, m?.miembro, representados);
      return d && d.estado !== "sin_efecto" ? [`${m.miembro} en ${d.en}`] : [];
    });
    if (delegan.length) lineas.push(`${delegan.length === 1 ? "Ha" : "Han"} delegado su voto: ${enumerar(delegan)}.`);
  }

  if (votacionAbierta(exportacion)) {
    const apertura = posicion("apertura_votacion");
    const ronda = entradas[apertura]?.contenido?.ronda;
    // El conflicto que registraron otros excluye a quien no ha firmado su voto (D68).
    const excluido = (/** @type {string} */ m) => loExcluyeUnConflicto(exportacion, reglas, m);
    const delegados = votosDeRepresentantes(exportacion, reglas);
    const firmados = [...quienes("voto", apertura)].filter((m) => !excluidoDeVotar(exportacion, reglas, m)).length;
    const deOtros = censo.filter((/** @type {Json} */ m) => {
      const { voto, suyo } = registradoDe(exportacion, reglas, m.miembro);
      return voto !== null && !suyo && !excluido(m.miembro) && !delegados.has(m.miembro);
    }).length;
    const votos = firmados + delegados.size + deOtros;
    const excluidos = todos.filter((/** @type {Json} */ m) => m.voto && excluido(m.miembro));
    lineas.push(
      `${typeof ronda === "number" && ronda > 1 ? `Ronda ${ronda}: h` : "H"}an votado ${votos} de ${conVoto} ${deQuienes} con voto. El resultado se sabe al cerrar la votación.`,
    );
    if (delegados.size) lineas.push(notaDeVotosDelegados(delegados, "De esos votos"));
    if (deOtros) lineas.push(notaDeVotosRegistrados(deOtros, "De esos votos"));
    if (excluidos.length) {
      lineas.push(`No ${excluidos.length === 1 ? "vota" : "votan"}, por un conflicto de intereses: ${excluidos.map((/** @type {Json} */ m) => m.miembro).join(", ")}.`);
    }
  }
  const cierre = cierreConResultado(exportacion);
  if (cierre) {
    const c = cierre.contenido ?? {};
    const r = c.recuento ?? {};
    const recuento = [
      `${r.a_favor ?? 0} a favor`,
      `${r.en_contra ?? 0} en contra`,
      `${r.abstencion ?? 0} abstenciones`,
      ...(typeof r.bloqueo === "number" ? [`${r.bloqueo} ${r.bloqueo === 1 ? "bloqueo" : "bloqueos"}`] : []),
    ];
    lineas.push(
      typeof c.resultado === "string"
        ? `La votación terminó: ${RESULTADOS[c.resultado] ?? `«${c.resultado}»`}. ${recuento.join(", ")}.`
        : "La votación terminó. El registro ya no guarda su resultado.",
    );
    const delegados = votosDeRepresentantes(exportacion, reglas);
    if (delegados.size) lineas.push(notaDeVotosDelegados(delegados, "De los votos que cuentan"));
    if (typeof c.registrados === "number" && c.registrados > 0) lineas.push(notaDeVotosRegistrados(c.registrados, "De los votos que cuentan"));
  }
  const finSinVotacion = ultimaDeTipo(exportacion, "fin_sin_votacion");
  if (finSinVotacion) lineas.push(`Se dio cuenta de la versión ${finSinVotacion.contenido?.version ?? "final"} del texto.`);
  if (pideAcuseElAsunto(exportacion, reglas)) {
    const v = ultimaDeTipo(exportacion, "version_propuesta")?.contenido;
    if (v) {
      const acusan = censo.filter((/** @type {Json} */ m) => acusoLaUltimaVersion(exportacion, m.miembro)).length;
      lineas.push(`Han firmado el acuse de lectura de la versión ${v.version} ${acusan} de ${censo.length} miembros.`);
    }
  }

  const acta = firmasDelActa(exportacion, reglas);
  if (acta) {
    const firmadas = acta.firmadas.map((f) => (f.papel ? `${f.miembro} la ${f.papel === "levanta" ? "levantó" : "visó"}` : "una firma"));
    const faltan = acta.faltan.map((p) => (p === "levanta" ? "quien la levanta" : "quien la visa"));
    lineas.push(
      faltan.length === 0
        ? `El acta está firmada: ${firmadas.join(" y ")}.`
        : firmadas.length === 0
          ? `El acta está escrita. Falta que la firme ${faltan.join(" y ")}.`
          : `El acta: ${firmadas.join(" y ")}. Falta ${faltan.join(" y ")}.`,
    );
  } else if (cierre || finSinVotacion) {
    lineas.push("Falta que la instancia escriba el acta.");
  }
  if (lineas.length === 0) {
    const versiones = entradas.filter((e) => e?.cabecera?.tipo === "version_propuesta").length;
    lineas.push(versiones === 0 ? "Se está deliberando. Todavía no hay texto de la propuesta." : "Se está deliberando sobre la propuesta.");
  }
  return lineas;
}

/**
 * Lo que ha pasado en el asunto, de lo último a lo primero, una frase por
 * entrada. Con el contenido borrado (R17), lo que dice su tipo. Con las
 * reglas, dice qué pasa con el segundo voto de un miembro en una ronda (D67) y
 * con el de quien declara después un conflicto que lo excluye (D69).
 *
 * @param {Json} exportacion
 * @param {InfoOrgano["reglas"]} [reglas]
 * @returns {{ fecha: string, frase: string }[]}
 */
export function historiaDelAsunto(exportacion, reglas) {
  const cambia = reglas?.voto?.se_puede_cambiar_hasta_el_cierre;
  /** @type {Set<string>} */
  const votaron = new Set();
  /** @type {Set<string>} como `votaron`, con los votos que registraron otros (D68) */
  const registrados = new Set();
  /** @type {Set<string>} quienes han votado en la ronda que sigue abierta */
  const enLaRonda = new Set();
  /** @type {Map<string, string>} por cada voto delegado, su ronda y su titular, quién lo firmó (D71) */
  const delegados = new Map();
  const excluye = elConflictoExcluye(reglas);
  /** @type {number | null} la ronda abierta */
  let ronda = null;
  return entradasDe(exportacion)
    .map((e) => {
      const tipo = e?.cabecera?.tipo;
      if (tipo === "apertura_votacion" || tipo === "cierre") {
        enLaRonda.clear();
        ronda = tipo === "cierre" ? null : e?.contenido?.ronda;
      }
      const acto = e?.cabecera?.tipo === "voto" ? e?.contenido?.acto : null;
      let frase = fraseDeEntrada(e);
      if (typeof acto?.miembro === "string") {
        const clave = JSON.stringify([acto.ronda, acto.miembro]);
        if (votaron.has(clave) && cambia !== undefined) {
          frase = cambia ? `${acto.miembro} cambió su voto.` : `${acto.miembro} votó otra vez. Cuenta su primer voto.`;
        }
        if (registrados.has(clave)) frase = `${acto.miembro} firmó su voto. Cuenta este, y no el que tenía registrado.`;
        const por = delegados.get(clave);
        if (por && !votaron.has(clave)) frase = `${acto.miembro} firmó su voto. Cuenta este, y no el que ${por} firmó en su nombre.`;
        votaron.add(clave);
        enLaRonda.add(acto.miembro);
      }
      const delegado = tipo === "voto_delegado" ? e?.contenido?.acto : null;
      if (typeof delegado?.en_nombre_de === "string") {
        const clave = JSON.stringify([delegado.ronda, delegado.en_nombre_de]);
        if (delegados.has(clave) && cambia !== undefined) {
          frase = cambia
            ? `${delegado.miembro} cambió el voto que firmó en nombre de ${delegado.en_nombre_de}.`
            : `${delegado.miembro} votó otra vez en nombre de ${delegado.en_nombre_de}. Cuenta el primero.`;
        }
        if (!delegados.has(clave)) delegados.set(clave, String(delegado.miembro));
        enLaRonda.add(delegado.en_nombre_de);
      }
      for (const v of leerRegistrado(e, 0)?.votos ?? []) {
        registrados.add(JSON.stringify([e.contenido.acto.ronda, v.miembro]));
        enLaRonda.add(v.miembro);
      }
      const declara = tipo === "conflicto" ? e?.contenido?.acto?.miembro : null;
      if (excluye && typeof declara === "string" && enLaRonda.has(declara)) {
        frase = `${declara} declaró un conflicto de intereses. Su voto no cuenta.`;
      }
      if (excluye && typeof declara === "string" && ronda !== null) {
        const por = [...delegados].flatMap(([clave, quien]) => {
          const [r, de] = JSON.parse(clave);
          return quien === declara && r === ronda && !votaron.has(clave) ? [de] : [];
        });
        if (por.length) {
          frase = enLaRonda.has(declara)
            ? `${declara} declaró un conflicto de intereses. No cuentan su voto ni el que firmó en nombre de ${enumerar(por)}.`
            : `${declara} declaró un conflicto de intereses. No cuenta el voto que firmó en nombre de ${enumerar(por)}.`;
        }
      }
      return { fecha: String(e?.cabecera?.fecha ?? ""), frase };
    })
    .reverse();
}

/** Los nombres de una lista, en palabras: «M3», «M3 y M4», «M3, M4 y M5». @param {string[]} l */
function enumerar(l) {
  return l.length < 2 ? l.join("") : `${l.slice(0, -1).join(", ")} y ${l[l.length - 1]}`;
}

/** @param {number} n @param {string} de el principio de la frase */
function notaDeVotosRegistrados(n, de) {
  return `${de}, ${n} no ${n === 1 ? "lo firmó su titular: lo" : "los firmó su titular: los"} registraron y confirmaron otros dos miembros.`;
}

/**
 * Quién registró qué de quién (D68), sin decir qué votó nadie. `null` si no se
 * puede leer.
 * @param {Json} e
 * @returns {string | null}
 */
function fraseDeLoRegistrado(e) {
  const r = leerRegistrado(e, 0);
  if (!r || r.miembros.length === 0) return null;
  const de = enumerar(r.miembros);
  const varios = r.miembros.length > 1;
  const que = /** @type {Record<string, string>} */ ({
    asistencia: `la asistencia de ${de}`,
    retirada: `que ${de} ${varios ? "se fueron" : "se fue"} de la sesión`,
    conflicto: `un conflicto de intereses de ${de}`,
    voto: `${varios ? "los votos" : "el voto"} ${nombreDelMedio(r.medio)} de ${de}`,
  })[r.que];
  return que ? `${r.registra} registró y ${r.confirma} confirmó ${que}.` : null;
}

/**
 * Una entrada del registro de un asunto en una frase.
 * @param {Json} e
 * @returns {string}
 */
function fraseDeEntrada(e) {
  const tipo = String(e?.cabecera?.tipo ?? "");
  const c = e?.contenido;
  const acto = c?.acto;
  const quien = typeof acto?.miembro === "string" ? acto.miembro : null;
  const generica = () => {
    const nombre = NOMBRES_DE_ENTRADA[tipo] ?? `una entrada «${tipo}»`;
    return nombre.charAt(0).toUpperCase() + nombre.slice(1) + ".";
  };
  switch (tipo) {
    case "apertura":
      return quien ? `${quien} abrió el asunto.` : generica();
    case "version_propuesta":
      return c?.version !== undefined ? `Llegó la versión ${c.version} de la propuesta.` : "Llegó una versión de la propuesta.";
    case "lectura_deliberacion":
      return "Se guardó lo dicho en la deliberación.";
    case "apertura_votacion":
      return typeof c?.ronda === "number" && c.ronda > 1
        ? `Se abrió la votación de la versión ${c.version}, ronda ${c.ronda}.`
        : c?.version !== undefined
          ? `Se abrió la votación de la versión ${c.version}.`
          : generica();
    case "voto":
      return quien ? `${quien} votó.` : generica();
    case "delegacion":
      return quien && acto.en ? `${quien} delegó su voto en ${acto.en}.` : generica();
    case "voto_delegado":
      return quien && acto.en_nombre_de ? `${quien} votó en nombre de ${acto.en_nombre_de}.` : generica();
    case "oposicion":
      return quien ? `${quien} se opuso al procedimiento escrito.` : generica();
    case "enterado":
      return quien ? `${quien} firmó el acuse de lectura de la versión ${acto.version}.` : generica();
    case "conflicto":
      return quien ? `${quien} declaró un conflicto de intereses.` : generica();
    case "fin_procedimiento_escrito":
      return c?.efecto === "decae"
        ? "Por las oposiciones, decayó el procedimiento escrito."
        : c?.efecto === "pasa_a_sesion"
          ? "Por las oposiciones, el asunto pasó a sesión."
          : "Terminó el procedimiento escrito.";
    case "fin_sin_votacion":
      return c?.version !== undefined ? `Terminó la deliberación: se da cuenta de la versión ${c.version}.` : generica();
    case "convocatoria":
      return quien && typeof acto.primera === "string" ? `${quien} convocó la sesión para el ${fechaCorta(acto.primera)}.` : generica();
    case "asistencia":
      return quien ? `${quien} firmó su asistencia.` : generica();
    case "retirada":
      return quien ? `${quien} se fue de la sesión.` : generica();
    case "registrado_en_sesion":
      return fraseDeLoRegistrado(e) ?? generica();
    case "cierre":
      return c?.resultado === "repetir"
        ? "Se cerró la votación: se repite."
        : c?.resultado
          ? `Se cerró la votación: ${RESULTADOS[c.resultado] ?? `«${c.resultado}»`}.`
          : generica();
    case "acta":
      return "La instancia escribió el acta.";
    case "firma_acta":
      return quien ? `${quien} ${acto.papel === "visa" ? "visó" : "levantó"} el acta.` : generica();
    case "credencial":
      return acto?.miembro
        ? `Se copió ${acto.tipo === "baja_credencial" ? "la baja" : "el alta"} de una passkey de ${acto.miembro}.`
        : generica();
    default:
      return generica();
  }
}

// ---------------------------------------------------------------------------
// Lo que se firma, en una frase, y los errores en palabras sencillas (#20).

/** Los nombres de cada opción de voto, para quien firma. */
export const NOMBRES_DE_OPCION = /** @type {Record<string, string>} */ ({
  a_favor: "A favor",
  en_contra: "En contra",
  abstencion: "Abstención",
  bloqueo: "Bloqueo",
});

/**
 * Cómo cuenta el bloqueo según las reglas (D57), en palabras: «como en
 * contra» o «como abstención». Sin reglas que lo digan, vacío.
 *
 * @param {InfoOrgano["reglas"]} [reglas]
 * @returns {string}
 */
export function comoCuentaElBloqueo(reglas) {
  const como = reglas?.voto?.bloqueo_cuenta_como;
  return como ? `como ${NOMBRES_DE_OPCION[como].toLowerCase()}` : "";
}

/**
 * El nombre de una opción de voto para quien vota: el bloqueo, con cómo
 * cuenta según las reglas (D57).
 *
 * @param {string} opcion
 * @param {InfoOrgano["reglas"]} [reglas]
 * @returns {string}
 */
export function nombreDeOpcion(opcion, reglas) {
  const nombre = NOMBRES_DE_OPCION[opcion] ?? opcion;
  const como = opcion === "bloqueo" ? comoCuentaElBloqueo(reglas) : "";
  return como ? `${nombre} (cuenta ${como})` : nombre;
}

/**
 * Una fecha del registro (RFC 3339 en UTC) en la hora local y en UTC.
 *
 * @param {string} iso
 */
export function fechaLegible(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const local = d.toLocaleString("es-ES", { dateStyle: "long", timeStyle: "medium" });
  return `${local} (${iso})`;
}

/**
 * El efecto de declarar un conflicto de intereses según las reglas del órgano
 * (`conflicto_de_intereses.excluye_de`, R5), como final de la frase. Sin las
 * reglas, no afirma ningún efecto.
 *
 * @param {InfoOrgano["reglas"]} [reglas]
 * @returns {string}
 */
export function efectoDelConflicto(reglas) {
  const excluye = reglas?.conflicto_de_intereses?.excluye_de;
  if (!Array.isArray(excluye)) return ". Lo que supone lo dicen las reglas del órgano.";
  const delibera = excluye.includes("deliberacion");
  const vota = excluye.includes("votacion");
  const yaVotado = " Si ya ha votado y la votación sigue abierta, su voto deja de contar.";
  if (delibera && vota) return `: no delibera ni vota en él.${yaVotado}`;
  if (vota) return `: no vota en él, pero puede deliberar.${yaVotado}`;
  if (delibera) return ": no delibera en él, pero puede votar.";
  return ": sigue deliberando y votando; la declaración queda en el registro y en el acta.";
}

/**
 * Lo que firma quien firma, en una o varias frases. Sale del mismo acto que se
 * firma; las reglas del órgano solo dicen el efecto de un conflicto de
 * intereses (R5) y cómo cuenta un bloqueo (D57). Sin ellas, la frase no dice
 * ningún efecto.
 *
 * @param {Json} acto
 * @param {InfoOrgano["reglas"]} [reglas]
 * @returns {string[]}
 */
export function resumenDeActo(acto, reglas) {
  const quien = String(acto?.miembro ?? "?");
  switch (acto?.tipo) {
    case "constitucion": {
      const composicion = (Array.isArray(acto.composicion) ? acto.composicion : []).map(miembroLegible);
      const sin = miembrosSinPasskey(acto.composicion);
      return [
        `Los ${composicion.length} miembros constituyen el órgano «${acto.organo}» en la instancia ${acto.instancia?.origen ?? "?"}.`,
        `Composición: ${composicion.join("; ")}.`,
        `La instancia firma los recibos con la clave ${acto.clave_instancia?.alg ?? "?"} ${acto.clave_instancia?.id ?? "?"}.`,
        ...(sin.length
          ? [
              `${sin.join(", ")} no ${sin.length === 1 ? "tiene passkey y no firma" : "tienen passkey y no firman"}: con tu firma dices que ${sin.length === 1 ? "es miembro" : "son miembros"} del órgano.`,
              "Los demás firman todos el mismo acto, cada uno cuando quiere: el órgano queda constituido con la última firma.",
            ]
          : ["Firman todos el mismo acto, cada uno cuando quiere: el órgano queda constituido con la última firma."]),
      ];
    }
    case "apertura": {
      const censo = (Array.isArray(acto.censo) ? acto.censo : []).map(miembroLegible);
      const modalidad =
        acto.modalidad === "procedimiento_escrito"
          ? "por procedimiento escrito"
          : acto.modalidad === "sesion"
            ? "en sesión"
            : `en modalidad «${acto.modalidad}»`;
      const lineas = [`${quien} abre el asunto «${acto.asunto_detalle?.titulo ?? acto.asunto}» (${acto.asunto_detalle?.tipo_de_asunto ?? "?"}) ${modalidad}.`];
      if (acto.calendario?.deliberacion_hasta) lineas.push(`Se delibera hasta el ${fechaLegible(acto.calendario.deliberacion_hasta)}.`);
      if (acto.calendario?.votacion_hasta) lineas.push(`Se vota hasta el ${fechaLegible(acto.calendario.votacion_hasta)}.`);
      else if (acto.modalidad === "procedimiento_escrito" && acto.calendario?.deliberacion_hasta) {
        lineas.push("No se vota: cuando acaba la deliberación, se da cuenta de la última versión del texto.");
      }
      if (acto.modalidad === "sesion" && !acto.calendario) lineas.push("Se trata en una reunión: su fecha la pone la convocatoria.");
      lineas.push(`Censo: ${censo.join("; ")}.`);
      if (acto.registro_organo) {
        lineas.push(`Cita el registro del órgano en su entrada ${acto.registro_organo.n}: el censo es la composición que hay en ella.`);
      }
      const invitados = invitadosDe(acto).map((m) => m.miembro);
      if (invitados.length) {
        lineas.push(`Votantes invitados: ${invitados.join(", ")}. No ${invitados.length === 1 ? "es miembro" : "son miembros"} del órgano: ${invitados.length === 1 ? "vota" : "votan"} solo en este asunto.`);
      }
      lineas.push(`Reglas: ${acto.reglas?.fichero ?? "?"} (SHA-256 ${acto.reglas?.sha256 ?? "?"}).`);
      return lineas;
    }
    case "voto": {
      const como = acto.opcion === "bloqueo" ? comoCuentaElBloqueo(reglas) : "";
      return [
        `${quien} vota «${NOMBRES_DE_OPCION[acto.opcion] ?? acto.opcion}» en la ronda ${acto.ronda}, sobre el texto de arriba.` +
          (como ? ` Según las reglas, el bloqueo cuenta ${como}.` : ""),
      ];
    }
    case "voto_delegado": {
      const como = acto.opcion === "bloqueo" ? comoCuentaElBloqueo(reglas) : "";
      return [
        `${quien} vota «${NOMBRES_DE_OPCION[acto.opcion] ?? acto.opcion}» en nombre de ${acto.en_nombre_de ?? "?"} en la ronda ${acto.ronda}, sobre el texto de arriba.` +
          (como ? ` Según las reglas, el bloqueo cuenta ${como}.` : ""),
        `No es el voto de ${quien}: es el de ${acto.en_nombre_de ?? "?"}, que delegó en ${quien}. Si ${acto.en_nombre_de ?? "?"} firma el suyo, cuenta el suyo.`,
      ];
    }
    case "delegacion":
      return [
        `${quien} delega su voto en ${acto.en ?? "?"} en este asunto, para la sesión convocada.`,
        `${acto.en ?? "?"} vota lo que decida, en nombre de ${quien}. La delegación no vale si ${quien} asiste, si ${acto.en ?? "?"} no asiste o si se convoca la sesión otra vez.`,
      ];
    case "oposicion":
      return [`${quien} se opone a que el asunto se decida por procedimiento escrito.`];
    case "enterado":
      return [`${quien} firma que conoce la versión ${acto.version ?? "?"} del texto de arriba (acuse de lectura, SHA-256 ${acto.sha256_texto ?? "?"}).`];
    case "conflicto":
      return [`${quien} declara un conflicto de intereses en este asunto${efectoDelConflicto(reglas)}`];
    case "convocatoria": {
      const formas = /** @type {Record<string, string>} */ ({ presencial: "presencial", telematica: "telemática", mixta: "mixta (presencial y telemática)" });
      const canales = /** @type {Record<string, string>} */ ({ plataforma: "la plataforma", correo_electronico: "correo electrónico", correo_postal: "correo postal" });
      const lineas = [`${quien} convoca la sesión ${formas[acto.forma] ?? `«${acto.forma}»`} en la que se trata este asunto.`];
      lineas.push(`Primera convocatoria: ${fechaLegible(acto.primera)}.`);
      if (acto.segunda) lineas.push(`Segunda convocatoria: ${fechaLegible(acto.segunda)}.`);
      lineas.push(`Se envía por ${(Array.isArray(acto.canales) ? acto.canales : []).map((/** @type {string} */ c) => canales[c] ?? c).join(", ")}.`);
      lineas.push("A la hora convocada, cada miembro firma su asistencia, y quien convoca abre y cierra la votación (o termina el punto, si no se vota).");
      return lineas;
    }
    case "asistencia":
      return [`${quien} firma que asiste a la sesión convocada.`];
    case "retirada":
      return [`${quien} firma que se va de la sesión.`];
    case "registrado_en_sesion":
      return resumenDeLoRegistrado(acto, reglas);
    case "firma_acta":
      return [
        `${quien} firma el acta como ${acto.papel === "levanta" ? "quien la levanta" : acto.papel === "visa" ? "quien la visa" : `«${acto.papel}»`} (SHA-256 del acta ${acto.sha256_acta}).`,
      ];
    case "alta_credencial":
      return [
        `${quien} da de alta una passkey nueva (${acto.credencial?.alg ?? "?"}, ${nombreDePasskey(acto.credencial)}) en el órgano «${acto.organo}».`,
        "La firman el titular, con la passkey nueva, y quien da fe. Desde que se registra, esa passkey entra y firma en el órgano y en sus asuntos abiertos.",
      ];
    case "baja_credencial":
      return [
        `Se da de baja la passkey ${nombreDePasskey(acto.credencial)} de ${quien} en el órgano «${acto.organo}»: ${NOMBRES_DE_MOTIVO[acto.motivo] ?? acto.motivo}.`,
        "Desde que se registra, esa passkey ya no entra ni firma en el órgano ni en sus asuntos abiertos.",
      ];
    case "composicion": {
      const entran = quienesEntran(acto);
      const sin = (Array.isArray(acto.cambios) ? acto.cambios : [])
        .filter((/** @type {Json} */ c) => typeof c?.entra === "string" && !("credencial" in c))
        .map((/** @type {Json} */ c) => String(c.entra));
      return [
        `Cambia la composición del órgano «${acto.organo}»: ${cambiosLegibles(acto.cambios)}.`,
        entran.length
          ? `Lo firman ${entran.join(", ")}, que ${entran.length === 1 ? "entra" : "entran"}, con su passkey nueva, y al final quien da fe.`
          : "Lo firma quien da fe.",
        ...(sin.length
          ? [
              `${sin.join(", ")} ${sin.length === 1 ? "entra" : "entran"} sin passkey y no ${sin.length === 1 ? "firma" : "firman"} este cambio: solo la firma de quien da fe dice que ${sin.length === 1 ? "es miembro" : "son miembros"}.`,
            ]
          : []),
        "Los asuntos que ya están abiertos siguen con su censo: el cambio vale desde el siguiente asunto que se abra.",
      ];
    }
    case "invitados": {
      const invita = aQuienesInvita(acto);
      return [
        `Cambian los votantes invitados del órgano «${acto.organo}»: ${cambiosLegibles(acto.cambios)}.`,
        invita.length
          ? `Lo ${invita.length === 1 ? "firma" : "firman"} ${invita.join(", ")}, con su passkey nueva, y al final quien da fe.`
          : "Lo firma quien da fe.",
        ...(invita.length
          ? [
              "Estar en la lista no da voto en ningún asunto ni deja leer nada: un votante invitado vota solo en los asuntos que se abran con su seudónimo. No es miembro del órgano.",
            ]
          : []),
        ...(invita.length < acto.cambios.length
          ? ["A quien se le retira la invitación sigue en los asuntos abiertos que ya lo llevan, hasta que se cierren."]
          : []),
      ];
    }
    case "clave_instancia":
      return [
        `La instancia firma los recibos del órgano «${acto.organo}» con una clave nueva: ${acto.clave_instancia?.alg ?? "?"} ${acto.clave_instancia?.id ?? "?"}.`,
        acto.motivo === "compromiso"
          ? "Motivo: la clave anterior pudo quedar comprometida. Al verificar, los recibos firmados con ella piden atención."
          : "Motivo: rotación ordinaria. Los recibos firmados con la clave anterior siguen valiendo.",
        "La firma quien da fe. Antes, comprueba con quien opera la instancia, por otra vía, que este es el id de su clave nueva.",
      ];
    default:
      return [`Acto «${acto?.tipo ?? "?"}» de ${quien}: léelo entero en el JSON antes de firmarlo.`];
  }
}

/**
 * Por qué la instancia no ha registrado el acto, en palabras sencillas, a
 * partir de su respuesta (`crates/servidor/src/api.rs` y `aceptar.rs`).
 *
 * @param {number} estado el código HTTP
 * @param {Json} cuerpo `{"error": …, "fallos": […]}`, o null
 * @returns {string}
 */
export function mensajeDeRechazo(estado, cuerpo) {
  const error = typeof cuerpo?.error === "string" ? cuerpo.error : "";
  if (estado === 502 && /proveedor de identidad/.test(error)) {
    return "La instancia no ha podido hablar con el sitio de las cuentas de la organización: entra con tu passkey o prueba más tarde.";
  }
  const fallos = Array.isArray(cuerpo?.fallos) ? cuerpo.fallos.map(String) : [];
  const primero = fallos[0] ?? error;
  if (estado === 401) {
    if (/el reto no vale/.test(error)) return "La entrada ha caducado o ya se usó: vuelve a pulsar «Entrar con mi passkey».";
    if (/no conoce esta passkey/.test(error)) {
      return "La instancia no conoce esta passkey. Si todavía no estás en el órgano, manda tu passkey a quien prepara la constitución; si ya estás, entra con la passkey que mandaste. Si eres votante invitado, entras desde que se abre un asunto que te lleva y hasta que se cierra.";
    }
    if (/no se ha podido entrar/.test(error)) return `No se ha podido entrar: la instancia no acepta la firma de tu passkey (${error}).`;
    return "Tienes que entrar con tu passkey: pulsa «Entrar con mi passkey».";
  }
  if (estado === 403) {
    if (/entrar con la passkey/.test(error)) {
      return "Para esto tienes que entrar con tu passkey: con la cuenta de la organización se lee y se envían actos firmados. Pulsa «Entrar con mi passkey», arriba.";
    }
    if (/la cuenta se enlaza con la passkey/.test(error)) return "La cuenta se enlaza con la passkey con la que has entrado: usa esa.";
    if (/quien opera/.test(error)) return "Esto lo hace quien opera la instancia, no un miembro.";
    if (/quien convocó/.test(error)) return "La votación en sesión la abre y la cierra quien convocó la sesión.";
    if (/otro sitio/.test(error)) return "La petición viene de otro sitio: abre esta página desde la dirección de la instancia.";
    return "Tu passkey no es de un miembro de este órgano o de este asunto: no puedes hacer esto.";
  }
  if (estado === 422) {
    if (/las reglas no admiten la delegación de voto/.test(primero)) return "Las reglas del órgano no admiten delegar el voto.";
    if (/nadie delega en sí mismo/.test(primero)) return "No puedes delegar en ti: elige a otro miembro.";
    const noRecibe = /^(\S+) no puede recibir la delegación/.exec(primero);
    if (noRecibe) return `Según las reglas del órgano, no se puede delegar en ${noRecibe[1]}: elige a otro miembro.`;
    if (/la ronda \d+ ya está cerrada/.test(primero)) return "La votación ya se cerró: tu voto no entra.";
    if (/fuera de plazo/.test(primero)) return "La votación terminó antes de que llegara tu voto: no entra.";
    if (/la opción de voto .* no es una de las que acepta/.test(primero)) {
      return "Esa opción de voto no está entre las que admite este órgano: elige otra.";
    }
    if (/se abre antes de la hora convocada|termina sin votación antes de la hora convocada/.test(primero)) {
      return "Todavía no es la hora de la convocatoria: espera a que llegue y pulsa otra vez.";
    }
    if (/se convoca con menos antelación que la mínima/.test(primero)) {
      return "La sesión se convoca con menos antelación de la que piden las reglas: elige una hora más tarde.";
    }
    if (/convoca quien no tiene un cargo que pueda convocar/.test(primero)) return "Según las reglas, tu cargo no convoca la sesión.";
    if (/no se reúne en sesión/.test(primero)) return "Las reglas del órgano no admiten esa forma de sesión: elige otra.";
    if (/no se vota: no admite votos/.test(primero)) return "En este asunto no se vota: se da cuenta del texto. Tu voto no entra.";
    if (/no pide acuse de lectura/.test(primero)) return "Las reglas no piden el acuse de lectura en este asunto: no hace falta firmarlo.";
    if (/\(enterado\): el asunto ya terminó sin votación/.test(primero)) {
      return "El asunto ya terminó: tu acuse de lectura llega tarde y no entra.";
    }
    if (/el acuse no es sobre el texto de la versión que cita/.test(primero)) {
      return "El acuse no es sobre el texto de la versión que cita: vuelve a cargar la página y fírmalo otra vez.";
    }
    const papel = /firma el acta como quien la (levanta|visa) sin el cargo que piden las reglas \(«([^»]+)»\)/.exec(primero);
    if (papel) return `Según las reglas, el acta la ${papel[1]} el cargo «${papel[2]}»: tu firma no entra.`;
    if (/firma el acta como quien la visa, y las reglas no piden visto bueno/.test(primero)) {
      return "Las reglas de este órgano no piden visto bueno del acta: nadie la firma como quien la visa.";
    }
    const sustituto = /no tiene el cargo «([^»]+)» con el que firma la entrada \d+ \(firma_acta\)/.exec(primero);
    if (sustituto) return `En el registro del órgano no tienes el cargo «${sustituto[1]}»: tu firma del acta no entra.`;
    if (/no cita el registro del órgano: una firma del acta no puede citarlo/.test(primero)) {
      return "Este asunto no cita el registro del órgano: su acta solo la firma quien tenía el cargo al abrirlo.";
    }
    if (/no se vota: su calendario no lleva votacion_hasta/.test(primero)) {
      return "Un asunto de este tipo no se vota: la apertura no lleva fecha de votación. Prepárala otra vez desde el formulario.";
    }
    if (/para otra instancia|no cita las reglas del órgano/.test(primero)) {
      return "La apertura no es para esta instancia o no cita las reglas de este órgano: revísala antes de firmar otra vez.";
    }
    const alg = /una credencial de (\S+) usa (\S+), que esta instancia no acepta/.exec(primero);
    if (alg) return `La passkey de ${alg[1]} usa ${alg[2]}, que esta instancia no acepta: tiene que crear otra.`;
    const fuera = /^(\S+) no está en la composición/.exec(primero);
    if (fuera) return `${fuera[1]} no está en la composición del borrador: no puede firmar la constitución.`;
    const firma = /^la firma de (\S+) no vale/.exec(primero);
    if (firma) return `La firma no es de ninguna passkey de ${firma[1]} en la composición: firma con la passkey que mandaste.`;
    const cargo = /firma de (\S+): no (?:es el miembro ni )?tiene el cargo que da fe \((\S+)\)/.exec(primero);
    if (cargo) return `${cargo[1]} no tiene el cargo «${cargo[2]}», que es quien da fe de las passkeys: tiene que firmar quien lo tenga.`;
    const feDeQuienAbre = /(\S+) abre el asunto y dio fe de una credencial de (\S+), votante invitado/.exec(primero);
    if (feDeQuienAbre) return `${feDeQuienAbre[1]} dio fe de una passkey de ${feDeQuienAbre[2]}, y por eso no puede abrir un asunto que lleve a ${feDeQuienAbre[2]} como votante invitado.`;
    const sinInvitados = /no se puede invitar a (\S+): las reglas del órgano no admiten/.exec(primero);
    if (sinInvitados) return `No se puede invitar a ${sinInvitados[1]}: las reglas del órgano no admiten votantes invitados.`;
    const abrio = /(\S+) abrió el asunto (\S+), que lleva a (\S+) como votante invitado, y no puede dar fe/.exec(primero);
    if (abrio) {
      return `${abrio[1]} abrió el asunto ${abrio[2]}, en el que ${abrio[3]} es votante invitado, y por eso no puede dar fe de otra passkey suya hasta que se cierre. Puede darla otro miembro con el cargo.`;
    }
    const deOtro = /la credencial es la de (\S+) en el asunto (\S+), que sigue abierto/.exec(primero);
    if (deOtro) return `Esa passkey es la de ${deOtro[1]} en el asunto ${deOtro[2]}, que sigue abierto: hay que crear otra.`;
    const deOtraPersona = /la credencial de (\S+) ya está activa/.exec(primero);
    if (deOtraPersona) return `La passkey de ${deOtraPersona[1]} ya está activa en el órgano: tiene que crear otra.`;
    if (/tiene el id o la clave de otra que lo está/.test(primero)) return "Esa passkey ya está activa en el órgano, o comparte datos con otra que lo está: hay que crear otra.";
    if (/la credencial ya está activa/.test(primero)) return "Esa passkey ya está dada de alta: no hace falta otra vez.";
    if (/la credencial no está activa/.test(primero)) return "Esa passkey ya no está activa: alguien la dio de baja antes.";
    if (/la cabeza que vio quien firma no es/.test(primero)) {
      return "El alta o la baja cita una posición del registro del órgano que no existe: prepárala otra vez desde esta página.";
    }
    const conLaNueva = /firma de (\S+) con la credencial nueva:/.exec(primero);
    if (conLaNueva) return `La firma de ${conLaNueva[1]} no es de su passkey nueva: tiene que firmar con la passkey que se da de alta.`;
    const nueva = /la credencial nueva usa (\S+), que esta instancia no acepta/.exec(primero);
    if (nueva) return `La passkey nueva usa ${nueva[1]}, que esta instancia no acepta: hay que crear otra.`;
    const vuelveInvitado = /(\S+) ya está o estuvo en el órgano o entre sus invitados/.exec(primero);
    if (vuelveInvitado) return `${vuelveInvitado[1]} ya está o estuvo en el órgano o entre sus invitados: tiene que usar otro seudónimo.`;
    const noInvitado = /(\S+) no está entre los invitados/.exec(primero);
    if (noInvitado) return `${noInvitado[1]} ya no está entre los votantes invitados: vuelve a cargar la página.`;
    const vuelve = /(\S+) ya está o estuvo en el órgano/.exec(primero);
    if (vuelve) return `${vuelve[1]} ya está o estuvo en el órgano: quien vuelve entra con otro seudónimo.`;
    if (/no queda ningún miembro con credencial y con el cargo que da fe/.test(primero)) {
      return "Después del cambio, nadie con passkey tendría el cargo que da fe de las passkeys: en el mismo cambio, alguien con passkey tiene que entrar en él o pasar a él.";
    }
    if (/ningún miembro con credencial tiene el cargo que da fe/.test(primero)) {
      return "En el borrador, nadie con passkey tiene el cargo que da fe de las passkeys: alguien con passkey tiene que tenerlo.";
    }
    const sinPasskey = /(\S+) entra sin credencial, y las reglas del órgano no admiten/.exec(primero);
    if (sinPasskey) return `Falta la passkey de ${sinPasskey[1]}: las reglas del órgano no admiten miembros sin ella.`;
    const porEscrito = /no se puede abrir por escrito: en su censo hay miembros sin credencial \(([^)]+)\)/.exec(primero);
    if (porEscrito) return `El asunto no se puede abrir por escrito: hay miembros sin passkey (${porEscrito[1]}), que no podrían oponerse ni votar. Ábrelo en sesión.`;
    if (/no queda ningún miembro con el cargo que da fe/.test(primero)) {
      return "Después del cambio no quedaría nadie con el cargo que da fe de las passkeys: en el mismo cambio, alguien tiene que entrar en él o pasar a él.";
    }
    const falta = /falta la firma de (\S+), que entra/.exec(primero);
    if (falta) return `Falta la firma de ${falta[1]}, que entra: la firma con su passkey nueva antes de enviarlo.`;
    const faltaInvitado = /falta la firma de (\S+), a quien invita/.exec(primero);
    if (faltaInvitado) return `Falta la firma de ${faltaInvitado[1]}: firma la invitación con su passkey nueva antes de enviarla.`;
    if (/la clave ya estuvo en el registro del órgano/.test(primero)) return "Esa clave ya estuvo en el registro del órgano: no puede volver.";
    if (/la clave nueva no es la clave actual de esta instancia/.test(primero)) {
      return "La clave de la rotación no es la que usa hoy la instancia: vuelve a cargar la página y prepárala otra vez.";
    }
    if (/el cargo nuevo que da fe .* no es el de la configuración de esta instancia/.test(primero)) {
      return "El cargo nuevo que da fe no es el que tienen las reglas de la instancia: quien opera la instancia tiene que cambiarlas antes, y después se registra el cambio.";
    }
    const antes = primero.match(/el cargo que da fe en el registro del órgano es (\S+), no (\S+)/);
    if (antes) return `Hoy da fe el cargo «${antes[1]}», no «${antes[2]}»: el cambio sale del cargo que da fe ahora, y lo firma quien lo tiene.`;
    if (/la clave de la instancia no es la de esta instancia/.test(primero)) {
      return "El borrador lleva otra clave de la instancia: prepáralo otra vez desde esta página.";
    }
    return `La instancia no lo registra porque el registro dejaría de verificar: ${primero}`;
  }
  if (estado === 409) {
    const noVale = /^la delegación no vale: (.+)$/.exec(error);
    if (noVale) {
      const lleno = /^(\S+) ya recibe el máximo/.exec(noVale[1]);
      if (lleno) return `${lleno[1]} ya representa al máximo de miembros que admiten las reglas: delega en otro miembro.`;
      if (/ asiste$/.test(noVale[1])) return "Has firmado tu asistencia a la sesión: votas tú, y no puedes delegar. Si te vas, firma antes tu salida.";
      return `La delegación no valdría, y no se ha registrado: ${noVale[1]}.`;
    }
    const sinContar = /^el voto en nombre de otro no cuenta: (.+)$/.exec(error);
    if (sinContar) {
      if (/lo excluye de la votación el conflicto de intereses/.test(sinContar[1])) {
        return "Un conflicto de intereses te excluye de esta votación: tampoco puedes votar en nombre de otros.";
      }
      return `El voto en nombre de otro no contaría, y no se ha registrado: ${sinContar[1]}.`;
    }
    const yaFirmo = /^(\S+) ya ha firmado su voto en la ronda \d+: vale ese, y no se vota en su nombre/.exec(error);
    if (yaFirmo) return `${yaFirmo[1]} ya ha firmado su voto, y cuenta ese: no votas en su nombre.`;
    const yaVotoPor = /^(\S+) ya ha votado en nombre de (\S+) en la ronda \d+, y las reglas no permiten/.exec(error);
    if (yaVotoPor) return `Ya se ha votado en nombre de ${yaVotoPor[2]} en esta ronda, y las reglas del órgano no permiten cambiar el voto.`;
    if (/lleva votantes invitados y cita una posición del registro del órgano .* anterior a un cambio/.test(error)) {
      return "Han cambiado las personas del órgano, sus votantes invitados o sus passkeys desde que cargaste la página: vuelve a cargarla, elige otra vez a los invitados y firma la apertura.";
    }
    if (/no envía avisos por correo/.test(error)) return "Esta instancia no envía avisos por correo: no hace falta poner una dirección.";
    if (/ya ha firmado la constitución/.test(error)) return "Ya habías firmado la constitución: no hace falta otra vez.";
    if (/ya está constituido/.test(error)) return "El órgano ya está constituido. Vuelve a cargar la página.";
    if (/la firma del acta cita una posición del registro del órgano .* que no es la última/.test(error)) {
      return "El registro del órgano ha cambiado desde que cargaste la página: vuelve a cargarla y firma el acta otra vez.";
    }
    if (/el acuse de lectura no cita la última versión del texto/.test(error)) {
      return "Ha llegado una versión nueva del texto: vuelve a cargar la página, léela y firma el acuse de esa.";
    }
    if (/ya ha firmado esta acta como quien la/.test(error)) return "Ya habías firmado esta acta: no hace falta otra vez.";
    if (/el acta ya tiene todas las firmas que piden las reglas/.test(error)) {
      return "El acta ya tiene todas las firmas que piden las reglas del órgano: no admite más.";
    }
    if (/ya ha votado en la ronda \d+, y las reglas no permiten cambiar el voto/.test(error)) {
      return "Ya habías votado en esta ronda, y las reglas del órgano no permiten cambiar el voto: cuenta el que ya está registrado.";
    }
    const enLaLista = /^(\S+) ya ha firmado su voto en la ronda \d+: vale ese/.exec(error);
    if (enLaLista) return `${enLaLista[1]} ya ha firmado su voto, y cuenta ese: prepara otra lista sin ${enLaLista[1]}. No se ha registrado nada.`;
    const yaRegistrado = /^el voto de (\S+) ya está registrado en la ronda/.exec(error);
    if (yaRegistrado) return `El voto de ${yaRegistrado[1]} ya estaba registrado, y las reglas no permiten cambiarlo. No se ha registrado nada de esta lista.`;
    const conConflicto = /^(\S+) tiene un conflicto de intereses registrado/.exec(error);
    if (conConflicto) return `${conConflicto[1]} tiene un conflicto de intereses registrado y no vota: prepara otra lista sin ${conConflicto[1]}. No se ha registrado nada.`;
    if (/lo registrado en la sesión cita una posición del registro del órgano .* que no es la última/.test(error)) {
      return "El registro del órgano ha cambiado desde que se preparó la lista: hay que prepararla y firmarla otra vez.";
    }
    if (/declaró un conflicto de intereses, y las reglas lo excluyen de la votación/.test(error)) {
      return "Has declarado un conflicto de intereses en este asunto, y las reglas del órgano te excluyen de la votación.";
    }
    if (/ya está firmado el acuse de lectura de esta versión/.test(error)) {
      return "Ya habías firmado el acuse de lectura de esta versión: no hace falta otra vez.";
    }
    if (/asuntos terminados que todavía no están cerrados/.test(error)) {
      return "Un asunto del órgano acaba de terminar y la instancia todavía no lo ha cerrado. Espera un par de minutos y envíalo otra vez.";
    }
    const daFe = error.match(/el cargo que da fe en el registro del órgano \S+ es (\S+), y en la configuración es (\S+):/);
    if (daFe) {
      return `Las reglas de la instancia dicen que da fe el cargo «${daFe[2]}», y en el registro del órgano lo hace «${daFe[1]}». No se abre ningún asunto hasta que quien tiene el cargo «${daFe[1]}» registre el cambio.`;
    }
    if (/no está constituido/.test(error)) {
      return "El órgano no está constituido todavía: antes de abrir un asunto, sus miembros firman la constitución.";
    }
    if (/la ronda \d+ está abierta/.test(error)) return "Ya hay una votación abierta: ciérrala antes de abrir otra.";
    if (/ya tiene un cierre con resultado/.test(error)) return "La votación ya terminó con un resultado: no se abre otra.";
    if (/no tiene ninguna ronda abierta/.test(error)) return "No hay ninguna votación abierta que cerrar.";
    if (/ya terminó sin votación/.test(error)) return "El punto ya terminó: se dio cuenta del texto.";
    if (/no se vota: termina con el cierre de la sesión/.test(error)) return "En este asunto no se vota: termina el punto, sin abrir la votación.";
    if (/no tiene convocatoria/.test(error)) return "La sesión todavía no está convocada.";
    if (/sigue por procedimiento escrito/.test(error)) return "El asunto sigue por procedimiento escrito: no hay sesión.";
    if (/decayó por oposición/.test(error)) return "El asunto decayó por oposición: no hay sesión.";
    return "El asunto ha cambiado mientras preparabas tu acto, o ya estaba abierto. Vuelve a cargar la página y prepáralo otra vez.";
  }
  if (estado === 404 && /borrador de la constitución/.test(error)) {
    return "Todavía no hay un borrador de la constitución: alguien tiene que prepararlo antes.";
  }
  if (estado === 404) return "La instancia no conoce este órgano o este asunto: revisa la dirección de la página.";
  if (estado === 400 && /no es una dirección de correo/.test(error)) {
    return "Eso no parece una dirección de correo: escríbela entera, como nombre@dominio.";
  }
  if (estado === 400) return `La instancia dice que la petición no es válida: ${error || "sin motivo"}.`;
  if (estado >= 500) return "La instancia ha fallado. No se ha registrado nada: prueba otra vez más tarde.";
  return `La instancia responde ${estado}: ${error || "sin motivo"}.`;
}

/**
 * Por qué la passkey no ha firmado, en palabras sencillas, según el nombre
 * del error de WebAuthn.
 *
 * @param {unknown} e
 * @returns {string}
 */
export function mensajeDePasskey(e) {
  const nombre = e && typeof e === "object" && "name" in e ? String(e.name) : "";
  switch (nombre) {
    case "NotAllowedError":
      return "La passkey no ha firmado: se ha cancelado, se ha acabado el tiempo, o en este dispositivo no hay una passkey de este miembro para esta instancia.";
    case "InvalidStateError":
      return "Este dispositivo ya tiene una passkey para esta instancia con esos datos.";
    case "SecurityError":
      return "El navegador no deja usar passkeys en esta dirección: hace falta https, o localhost para pruebas.";
    case "NotSupportedError":
      return "Este navegador o este dispositivo no admite passkeys ES256.";
    case "AbortError":
      return "Se ha cancelado la petición a la passkey.";
    default:
      return `La passkey no ha podido firmar: ${e instanceof Error ? e.message : String(e)}`;
  }
}

/**
 * Los libros de actas que lee quien ha entrado (`libros` de la sesión, D47),
 * con el del órgano de la página primero, y sus direcciones en la instancia.
 *
 * @param {string[] | undefined} libros
 * @param {string} organo el órgano de la página
 * @returns {{ organo: string, html: string, json: string }[]}
 */
export function librosParaEnlazar(libros, organo) {
  const lista = [...new Set(libros ?? [])];
  lista.sort((a, b) => Number(b === organo) - Number(a === organo));
  return lista.map((o) => {
    const base = `/v1/organos/${encodeURIComponent(o)}/libro`;
    return { organo: o, html: `${base}.html`, json: base };
  });
}

// ---------------------------------------------------------------------------
// El inicio (D64, #64): lo que le toca a quien ha entrado en todos sus
// órganos. Lo calcula la página con el registro de cada asunto y sus reglas,
// con la misma lógica que dentro de un asunto: la instancia no dice qué está
// pendiente.

/**
 * Los actos que esperan a quien ha entrado, por orden de urgencia: el título
 * del bloque de firmar dentro del asunto y el nombre corto del botón en el
 * inicio. La oposición es un derecho, no un deber: dentro del asunto se
 * ofrece, pero en el inicio no cuenta como pendiente.
 */
export const LO_QUE_TOCA = /** @type {const} */ ([
  ["firma_acta", "Te toca firmar el acta", "Firmar el acta"],
  ["voto", "Te toca votar", "Votar"],
  ["voto_delegado", "Te toca votar en nombre de quien delegó en ti", "Votar por quien delegó en mí"],
  ["asistencia", "Te toca firmar tu asistencia a la sesión", "Firmar mi asistencia"],
  ["enterado", "Te toca firmar el acuse de lectura", "Leer y acusar"],
  ["oposicion", "Puedes oponerte a que se decida por escrito", "Oponerme"],
]);

/**
 * El cargo con el que quien ha entrado firma el acta de un asunto: el de su
 * censo o, si sustituye a quien levanta o visa (D50), el de hoy en el
 * registro del órgano.
 *
 * @param {string} miembro
 * @param {string | null | undefined} cargo su cargo en el censo de la apertura
 * @param {Json | null} exportacion
 * @param {PosicionDelOrgano | null | undefined} posicion la del registro del órgano de hoy
 * @param {InfoOrgano["reglas"] | undefined} reglas
 * @returns {string | null}
 */
export function cargoParaElActaEn(miembro, cargo, exportacion, posicion, reglas) {
  if (!exportacion || papelEnElActa(cargo, reglas) !== null) return cargo ?? null;
  const cargoHoy = posicion ? cargoEn(posicion.composicion ?? null, miembro) : null;
  const censo = aperturaDe(exportacion)?.censo;
  return papelesDelActaEnElAsunto(miembro, censo, posicion ?? null, reglas).length > 0 && cargoHoy ? cargoHoy : (cargo ?? null);
}

/**
 * Algo que le toca hacer a quien ha entrado.
 * @typedef {{ clave: string, titulo: string, boton: string }} Deber
 */

/** Lo que ya ha firmado quien ha entrado en el momento de ahora, en palabras. */
const YA_HECHO = /** @type {Record<string, string>} */ ({
  firma_acta: "Ya has firmado el acta.",
  voto: "Ya has votado.",
  asistencia: "Ya has firmado tu asistencia.",
});

/** Lo mismo, para quien delegó su voto (D71). @param {Delegacion} delegacion */
function hechoPorDelegacion({ en, estado }) {
  if (estado === "votado") return `${en} ha votado en tu nombre.`;
  if (estado === "sin_efecto") return "No votas: tu delegación no cuenta en esta votación.";
  return estado === "antes" || estado === "sin_saber" ? `Has delegado tu voto en ${en}.` : `${en} te representa en esta votación.`;
}

/**
 * Lo que le toca a quien ha entrado en un asunto abierto, por orden de
 * urgencia: los actos que tiene que firmar (`actosQueTocan` y
 * `actosPendientes`, como dentro del asunto), lo de la sesión a quien la
 * convoca (`laSesion`) y, a quien opera, enviar la propuesta si el asunto no
 * tiene ninguna (sin ella, la votación no se abre). Con el tramo de ahora del
 * recorrido y lo que queda de su plazo.
 *
 * @param {{ exportacion: Json, reglas: InfoOrgano["reglas"] | undefined, miembro: string,
 *   posicion?: PosicionDelOrgano | null, operador?: boolean, representados?: Representado[] | null, ahora: Date }} p
 * `enCenso`: si participa en el asunto, también como votante invitado (D72).
 * @returns {{ enCenso: boolean, cargo: string | null, deberes: Deber[], hecho: string,
 *   tramos: Tramo[], tramo: Tramo | null, plazo: string | null, termino: "decae" | "acta" | null }}
 */
export function pendienteDelAsunto({ exportacion, reglas, miembro, posicion = null, operador = false, representados = null, ahora }) {
  const apertura = aperturaDe(exportacion);
  const censo = Array.isArray(apertura?.censo) ? apertura.censo : [];
  const yoEn = miembro ? quienesParticipan(exportacion).find((m) => m?.miembro === miembro) : undefined;
  const enCenso = Boolean(yoEn);
  const cargo = typeof yoEn?.cargo === "string" ? yoEn.cargo : null;
  const { tramos, termino } = recorridoDelAsunto(exportacion, reglas, ahora);
  const tramo = tramos.find((t) => t.estado === "ahora") ?? null;
  /** @type {Deber[]} */
  const deberes = [];
  let hecho = "";
  if (enCenso) {
    const papeles = papelesDelActaEnElAsunto(miembro, censo, posicion, reglas);
    const { principales, cerrados } = actosQueTocan(
      exportacion,
      cargoParaElActaEn(miembro, cargo, exportacion, posicion, reglas),
      reglas,
      miembro,
      papeles,
      representados,
    );
    const delegacion = delegacionDe(exportacion, reglas, miembro, representados);
    const pendientes = loPendiente(exportacion, principales, miembro, delegacion);
    for (const [acto, titulo, boton] of LO_QUE_TOCA) {
      if (acto !== "oposicion" && pendientes.includes(acto)) {
        const suTitulo = acto === "voto_delegado" ? tituloDelVotoDelegado(porQuienVota(exportacion, reglas, miembro, representados), titulo) : titulo;
        deberes.push({ clave: acto, titulo: suTitulo, boton });
      }
    }
    const sesion = laSesion(exportacion, miembro, cargo, reglas, ahora);
    if (sesion.convocar) deberes.push({ clave: "convocar", titulo: "Te toca convocar la sesión", boton: "Convocar" });
    if (sesion.abrir.length) deberes.push({ clave: "abrir", titulo: "Te toca abrir la votación en la sesión", boton: "Abrir la votación" });
    if (sesion.cerrar) deberes.push({ clave: "cerrar", titulo: "Te toca cerrar la votación de la sesión", boton: "Cerrar la votación" });
    if (sesion.terminar.length) deberes.push({ clave: "terminar", titulo: "Te toca terminar el punto en la sesión", boton: "Terminar el punto" });
    const cerradosDeAhora = cerrados.filter((a) =>
      a === "voto" ? votacionAbierta(exportacion) : actosPendientes(exportacion, [a], miembro).length === 0,
    );
    const ya = [...cerradosDeAhora, ...principales].filter((a) => !pendientes.includes(a) && YA_HECHO[a]);
    hecho =
      ya[0] === "voto" && excluidoDeVotar(exportacion, reglas, miembro)
        ? "No votas: has declarado un conflicto de intereses."
        : ya[0] === "voto" && faltaALaVotacion(exportacion, miembro)
          ? "No votas: no asistías a la sesión cuando se abrió la votación."
          : delegacion && ((ya[0] === "voto" && delegacion.estado !== "suyo") || ya[0] === "asistencia")
            ? hechoPorDelegacion(delegacion)
            : ya[0] === "voto" && !yaHaVotado(exportacion, miembro)
            ? "Tu voto está registrado: no lo has firmado tú."
            : ya.length
              ? YA_HECHO[ya[0]]
              : "";
  }
  if (operador && tramo?.clave === "deliberacion" && !ultimaDeTipo(exportacion, "version_propuesta")) {
    deberes.push({ clave: "propuesta", titulo: "Te toca enviar la propuesta", boton: "Enviar la propuesta" });
  }
  return { enCenso, cargo, deberes, hecho, tramos, tramo, plazo: tramo?.hasta ?? null, termino };
}

/**
 * Un asunto de la lista de un órgano: `GET /v1/organos/{organo}/asuntos`.
 * @typedef {{ asunto: string, titulo?: string | null, tipo?: string | null, modalidad?: string | null,
 *   abierto?: string | null, ultima?: { n: number, tipo: string, fecha: string } | null, terminado: boolean,
 *   termino?: "acta" | "decae" | null }} AsuntoDeLaLista
 */

/**
 * Lo que la página ha leído de un órgano para el inicio: lo que dice la
 * instancia de él, cómo va su constitución si no está constituido, la lista
 * de sus asuntos y, de cada asunto sin terminar, su exportación y sus reglas.
 * Si algo no se pudo leer, `error`.
 * @typedef {{ organo: string, info?: InfoOrgano | null, constitucion?: Json | null,
 *   asuntos?: AsuntoDeLaLista[], detalle?: Record<string, { exportacion: Json, reglas: InfoOrgano["reglas"] | null, representados?: Representado[] | null }>,
 *   error?: string }} OrganoDelInicio
 */

/**
 * Una fila del inicio: un asunto o la constitución de un órgano.
 * @typedef {{ organo: string, asunto: string | null, titulo: string, deber: Deber | null, otros: Deber[],
 *   hecho: string, enCenso: boolean, tramos: Tramo[], tramo: Tramo | null, plazo: string | null, queda: string }} FilaDelInicio
 */

/**
 * La tarjeta de un órgano en el inicio.
 * @typedef {{ organo: string, miembro: string, cargo: string | null, vota: boolean, daFe: boolean,
 *   salio: boolean, invitado: boolean, seudonimos: string[], constituido: boolean, abiertos: number, teEsperan: number, libro: boolean,
 *   opera: boolean, error: string }} OrganoEnElInicio
 */

/**
 * Los órganos que mira el inicio: aquellos de los que es miembro quien ha
 * entrado (o de los que salió, D42) y, si opera la instancia, todos los suyos.
 *
 * @param {{ operador: boolean, organos: { organo: string }[], instancia?: { organo: string }[] }} sesion
 * @returns {string[]}
 */
export function organosDelInicio(sesion) {
  return [...new Set([...sesion.organos.map((o) => o.organo), ...(sesion.operador ? (sesion.instancia ?? []).map((o) => o.organo) : [])])];
}

/**
 * Lo que dice la sesión de quien ha entrado en un órgano. `asuntos` va solo
 * con quien no es miembro: quien salió (`salio`, D42) o un votante invitado
 * (`invitado`, D72).
 * @typedef {{ organo: string, miembro: string, constituido: boolean, salio?: boolean, invitado?: boolean, asuntos?: string[] }} Identidad
 */

/**
 * Quién es en un órgano, o en uno de sus asuntos, quien ha entrado. Una
 * persona puede tener varios seudónimos en el mismo órgano, si se la ha
 * invitado más de una vez (D72): en cada asunto vale el suyo.
 *
 * @param {{ organos: Identidad[] } | null | undefined} sesion
 * @param {string} organo
 * @param {string | null} [asunto]
 * @returns {Identidad | undefined}
 */
export function quienEsEn(sesion, organo, asunto = null) {
  const suyas = (sesion?.organos ?? []).filter((o) => o.organo === organo);
  return (asunto ? suyas.find((o) => o.asuntos?.includes(asunto)) : undefined) ?? suyas[0];
}

/**
 * El inicio de quien ha entrado (D64): lo que le toca en todos sus órganos,
 * los asuntos en marcha sin nada suyo pendiente, sus órganos y los libros de
 * actas que lee de órganos de los que no es miembro.
 *
 * - «Te toca», una fila por asunto con lo más urgente (y los demás deberes
 *   en `otros`), más la constitución que le falta firmar. Primero lo que
 *   vence antes; lo que no tiene plazo, al final.
 * - «En marcha», los asuntos sin terminar sin nada pendiente, por plazo.
 * - Los órganos, con su seudónimo, su cargo de hoy y cuántos asuntos le
 *   esperan. Quien salió (D42) ve solo los asuntos en cuyo censo sigue: la
 *   lista de la instancia ya da solo esos.
 *
 * @param {{ sesion: { operador: boolean, organos: Identidad[],
 *   libros?: string[], instancia?: { organo: string, constituido: boolean }[] },
 *   organos: OrganoDelInicio[], ahora: Date }} p
 * @returns {{ teToca: FilaDelInicio[], enMarcha: FilaDelInicio[], organos: OrganoEnElInicio[],
 *   librosAparte: string[], titulo: string, primerPlazo: string | null }}
 */
export function inicioDe({ sesion, organos, ahora }) {
  /** @type {FilaDelInicio[]} */
  const teToca = [];
  /** @type {FilaDelInicio[]} */
  const enMarcha = [];
  /** @type {OrganoEnElInicio[]} */
  const tarjetas = [];
  const libros = new Set(sesion.libros ?? []);
  for (const o of organos) {
    const deSesion = quienEsEn(sesion, o.organo);
    const suyas = sesion.organos.filter((x) => x.organo === o.organo);
    const miembro = deSesion?.miembro ?? "";
    const salio = suyas.some((x) => x.salio);
    const posicion = o.info?.registro_organo ?? null;
    const constituido = posicion
      ? true
      : (deSesion?.constituido ?? sesion.instancia?.find((x) => x.organo === o.organo)?.constituido ?? false);
    const composicion = posicion?.composicion ?? o.constitucion?.acto?.composicion ?? null;
    const yoHoy = miembro && Array.isArray(composicion) ? composicion.find((/** @type {Json} */ m) => m?.miembro === miembro) : undefined;
    const cargo = typeof yoHoy?.cargo === "string" ? yoHoy.cargo : null;
    const tarjeta = {
      organo: o.organo,
      miembro,
      cargo,
      vota: yoHoy ? yoHoy.voto !== false : false,
      daFe: Boolean(o.info && cargo && !salio && cargoQueDaFe(o.info) === cargo),
      salio,
      invitado: suyas.some((x) => x.invitado),
      seudonimos: suyas.map((x) => x.miembro),
      constituido,
      abiertos: 0,
      teEsperan: 0,
      // El libro de un órgano sin constituir está vacío.
      libro: constituido && libros.has(o.organo),
      opera: sesion.operador,
      error: o.error ?? "",
    };
    tarjetas.push(tarjeta);
    libros.delete(o.organo);
    if (!constituido) {
      // A quien opera no se le pide preparar el borrador: un órgano puede
      // esperar a constituirse mucho tiempo, y su tarjeta ya lo dice.
      const faltan = Array.isArray(o.constitucion?.faltan) ? o.constitucion.faltan.map(String) : [];
      /** @type {Deber | null} */
      const deber =
        miembro && faltan.includes(miembro)
          ? { clave: "constitucion", titulo: "Te toca firmar la constitución del órgano", boton: "Firmar la constitución" }
          : null;
      if (deber) {
        teToca.push({ organo: o.organo, asunto: null, titulo: `Constitución del órgano ${o.organo}`, deber, otros: [], hecho: "", enCenso: Boolean(miembro), tramos: [], tramo: null, plazo: null, queda: "Sin plazo" });
        tarjeta.teEsperan++;
      }
      continue;
    }
    for (const a of o.asuntos ?? []) {
      if (a.terminado) continue;
      tarjeta.abiertos++;
      const d = o.detalle?.[a.asunto];
      if (!d) continue;
      const reglas = reglasParaElAsunto(o.info?.reglas, d.reglas);
      const miembro = quienEsEn(sesion, o.organo, a.asunto)?.miembro ?? "";
      const p = pendienteDelAsunto({ exportacion: d.exportacion, reglas, miembro, posicion, operador: sesion.operador, representados: d.representados ?? null, ahora });
      // Un asunto que ya terminó (decae, o el acta visada) sin que el registro del órgano lo haya cerrado todavía.
      if (p.termino && p.deberes.length === 0) {
        tarjeta.abiertos--;
        continue;
      }
      const queda = p.plazo ? quedaHasta(p.plazo, ahora) : "Sin plazo";
      const fila = {
        organo: o.organo,
        asunto: a.asunto,
        titulo: a.titulo || a.asunto,
        deber: p.deberes[0] ?? null,
        otros: p.deberes.slice(1),
        // Quien opera sin ser miembro no está en ningún censo: no se le dice.
        hecho: p.hecho || (miembro && !p.enCenso ? "No estás en su censo." : ""),
        enCenso: p.enCenso,
        tramos: p.tramos,
        tramo: p.tramo,
        plazo: p.plazo,
        queda,
      };
      if (fila.deber) {
        teToca.push(fila);
        tarjeta.teEsperan++;
      } else enMarcha.push(fila);
    }
  }
  const porPlazo = (/** @type {FilaDelInicio} */ x, /** @type {FilaDelInicio} */ y) => {
    const px = x.plazo ? Date.parse(x.plazo) : Infinity;
    const py = y.plazo ? Date.parse(y.plazo) : Infinity;
    if (px !== py) return px - py;
    return `${x.organo}/${x.asunto ?? ""}`.localeCompare(`${y.organo}/${y.asunto ?? ""}`);
  };
  teToca.sort(porPlazo);
  enMarcha.sort(porPlazo);
  const n = teToca.length;
  return {
    teToca,
    enMarcha,
    organos: tarjetas,
    librosAparte: [...libros].sort(),
    titulo: n === 0 ? "No tienes nada pendiente" : n === 1 ? "Tienes una cosa pendiente" : `Tienes ${n} cosas pendientes`,
    primerPlazo: teToca.find((f) => f.plazo)?.plazo ?? null,
  };
}

/**
 * Los órganos donde sirve lo que da «Crear mi passkey» (D40): los que están
 * sin constituir, a quien opera, porque prepara el borrador; y los
 * constituidos donde quien ha entrado tiene el cargo que da fe, porque firma
 * el alta o el cambio de composición.
 *
 * @param {OrganoEnElInicio[]} organos los del inicio
 * @returns {string[]}
 */
export function organosParaUnaPasskey(organos) {
  return organos.filter((o) => !o.error && ((!o.constituido && o.opera) || (o.constituido && o.daFe))).map((o) => o.organo);
}

// ---------------------------------------------------------------------------
// La vista de un órgano (D64, #65): con órgano y sin asunto en la dirección.

/**
 * Un asunto terminado, en la vista del órgano: con `acta`, hay un acta visada
 * que leer; sin ella, decayó.
 * @typedef {{ asunto: string, titulo: string, frase: string, acta: boolean }} AsuntoTerminado
 */

/**
 * Un miembro del órgano hoy.
 * @typedef {{ miembro: string, yo: boolean, cargo: string, vota: boolean, daFe: boolean, passkeys: number }} QuienEsta
 */

/**
 * Un día con su año, en la hora de quien mira: «22 de diciembre de 2026».
 * @param {string} iso
 */
function diaConAnio(iso) {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString("es-ES", { day: "numeric", month: "long", year: "numeric" });
}

/**
 * Quién es en un órgano quien ha entrado, en frases: para su tarjeta del
 * inicio y para la vista del órgano.
 * @param {OrganoEnElInicio} o
 * @returns {string}
 */
export function quienEresEn(o) {
  if (!o.miembro) return o.opera ? "Operas la instancia." : "";
  const frases = [`Eres ${o.seudonimos.length > 1 ? enumerar([...new Set(o.seudonimos)]) : o.miembro}${o.cargo ? `, ${o.cargo}` : ""}.`];
  if (o.invitado) frases.push("Eres votante invitado: no eres miembro del órgano, y votas solo en los asuntos abiertos que te llevan.");
  if (o.salio) frases.push("Saliste del órgano: sigues en los asuntos abiertos en cuyo censo estabas.");
  else if (o.cargo) frases.push(`${o.vota ? "Votas" : "No votas"}${o.daFe ? " y das fe de las passkeys" : ""}.`);
  if (o.opera) frases.push("También operas la instancia.");
  return frases.join(" ");
}

/**
 * La vista de un órgano constituido para quien ha entrado: quién es en él,
 * los asuntos abiertos (primero los que le esperan, como en el inicio), los
 * terminados y quién está. Quien salió (D42) no ve quién está hoy ni abre
 * asuntos: solo los abiertos en cuyo censo sigue, que son los que le da la
 * instancia. Abre un asunto cualquier miembro de hoy.
 *
 * @param {{ sesion: Parameters<typeof inicioDe>[0]["sesion"], organo: OrganoDelInicio, ahora: Date }} p
 * @returns {{ quien: OrganoEnElInicio, abiertos: FilaDelInicio[], terminados: AsuntoTerminado[],
 *   quienEsta: QuienEsta[], invitados: { miembro: string, passkeys: number }[], puedeAbrir: boolean }}
 */
export function vistaDelOrgano({ sesion, organo, ahora }) {
  const { teToca, enMarcha, organos } = inicioDe({ sesion, organos: [organo], ahora });
  const quien = organos[0];
  const composicion = quien.salio || quien.invitado ? [] : (organo.info?.registro_organo?.composicion ?? []);
  const cargoDaFe = organo.info ? cargoQueDaFe(organo.info) : null;
  return {
    quien,
    abiertos: [...teToca, ...enMarcha],
    terminados: (organo.asuntos ?? [])
      .filter((a) => a.terminado)
      .map((a) => {
        const cuando = a.ultima?.fecha ? ` el ${diaConAnio(a.ultima.fecha)}` : "";
        const acta = a.termino !== "decae";
        return {
          asunto: a.asunto,
          titulo: a.titulo || a.asunto,
          frase: acta ? `Terminó${cuando}, con el acta visada.` : `Decayó por oposición${cuando}: no tiene acta.`,
          acta,
        };
      }),
    quienEsta: composicion.map((m) => ({
      miembro: m.miembro,
      yo: m.miembro === quien.miembro,
      cargo: String(m.cargo ?? ""),
      vota: m.voto !== false,
      daFe: cargoDaFe !== null && m.cargo === cargoDaFe,
      passkeys: Array.isArray(m.credenciales) ? m.credenciales.length : 0,
    })),
    // Los votantes invitados (D72), aparte: no son miembros.
    invitados: (quien.salio || quien.invitado ? [] : (organo.info?.registro_organo?.invitados ?? [])).map((m) => ({
      miembro: m.miembro,
      passkeys: m.credenciales.length,
    })),
    puedeAbrir: composicion.some((m) => m.miembro === quien.miembro),
  };
}

/**
 * Lo que da `GET /v1/organos/{organo}/avisos` (D65), o el error al leerlo.
 * @typedef {{ activos?: boolean, direccion?: string | null, sin_direccion?: string[], error?: string }} Avisos
 */

/**
 * La sección «Avisos por correo» de la vista del órgano (D65, #24). Sin
 * avisos en la instancia, solo sale si queda una dirección que borrar.
 *
 * @param {Avisos | null} avisos null si la instancia no conoce la ruta o quien ha entrado no es miembro
 * @param {string} miembro quien ha entrado
 * @param {boolean} [conPasskey] false si ha entrado con la cuenta de la organización, que no cambia la dirección (D66)
 * @returns {{ estado: string, sin: string, falta: boolean, puedePoner: boolean, puedeBorrar: boolean } | null}
 */
export function vistaDeLosAvisos(avisos, miembro, conPasskey = true) {
  if (!avisos) return null;
  const nada = { sin: "", falta: false, puedePoner: false, puedeBorrar: false };
  if (avisos.error) return { ...nada, estado: `No se han podido leer los avisos: ${avisos.error}` };
  const direccion = avisos.direccion ?? "";
  if (!avisos.activos) {
    return direccion
      ? { ...nada, estado: `Esta instancia ya no envía avisos por correo. Tu dirección sigue guardada: ${direccion}.`, puedeBorrar: conPasskey }
      : null;
  }
  const otros = (avisos.sin_direccion ?? []).filter((m) => m !== miembro);
  return {
    estado: [
      direccion ? `Los avisos de este órgano te llegan a ${direccion}.` : "No tienes ninguna dirección puesta: no te llega ningún aviso de este órgano.",
      conPasskey ? "" : "Para cambiarla, entra con tu passkey.",
    ].filter(Boolean).join(" "),
    sin: otros.length ? `Sin dirección puesta: ${otros.join(", ")}. No les llegan los avisos: díselo por otra vía.` : "",
    falta: !direccion,
    puedePoner: conPasskey,
    puedeBorrar: conPasskey && Boolean(direccion),
  };
}

// ---------------------------------------------------------------------------
// Entrar con la cuenta de la organización (D66, #23).

/**
 * Lo que da `GET /v1/sesion/metodos`: con qué se entra, además de la passkey.
 * @typedef {{ oidc?: { nombre: string } | null }} Metodos
 */

/**
 * Cómo acabó la entrada con la cuenta: lo que la instancia pone en `?oidc=…`
 * al volver. Null si no hay nada que decir.
 *
 * @param {string | null} fin
 * @returns {string | null}
 */
export function finDeLaCuenta(fin) {
  switch (fin) {
    case "enlazada":
      return "Tu cuenta está enlazada con esta passkey: desde ahora puedes entrar con cualquiera de las dos.";
    case "sin-enlazar":
      return "Esa cuenta no está enlazada con ninguna passkey de esta instancia. Entra una vez con tu passkey y enlázala: está arriba, en el inicio y en la página de cada órgano.";
    case "cancelada":
      return "No has entrado: se ha cancelado en el sitio de las cuentas de la organización.";
    case "caducada":
      return "Se ha tardado más de cinco minutos, o la vuelta no es de este navegador: prueba otra vez.";
    case "fallo":
      return "No se ha podido comprobar tu cuenta. Prueba otra vez o entra con tu passkey; si sigue igual, díselo a quien opera la instancia.";
    default:
      return null;
  }
}

/**
 * La cuenta de la organización en «Tu sesión»: lo que se dice a quien ha
 * entrado con ella, y a quien ha entrado con su passkey, si la enlaza o la
 * quita. Null si no hay nada que enseñar.
 *
 * @param {{ metodo?: string, cuenta_enlazada?: boolean }} sesion
 * @param {Metodos | null} metodos
 * @returns {{ metodo: string, titulo: string, estado: string, enlazar: boolean, quitar: boolean } | null}
 */
export function vistaDeLaCuenta(sesion, metodos) {
  const nombre = metodos?.oidc?.nombre;
  if (sesion.metodo === "oidc") {
    return {
      metodo: `Has entrado con ${nombre ?? "la cuenta de la organización"}: puedes leerlo todo. Para firmar, este dispositivo te pedirá tu passkey. Lo que no lleva firma, como abrir o cerrar una votación en sesión, enviar la propuesta o cambiar la dirección de los avisos, pide entrar con ella.`,
      titulo: "",
      estado: "",
      enlazar: false,
      quitar: false,
    };
  }
  if (!nombre) return null;
  const enlazada = sesion.cuenta_enlazada === true;
  return {
    metodo: "",
    titulo: `Entrar también con ${nombre}`,
    estado: enlazada
      ? `Esta passkey tiene una cuenta enlazada: puedes entrar con ${nombre}.`
      : `Puedes enlazar ${nombre} con esta passkey. Primero te pide usar la passkey; después te lleva a entrar con la cuenta y vuelve aquí.`,
    enlazar: !enlazada,
    quitar: enlazada,
  };
}
