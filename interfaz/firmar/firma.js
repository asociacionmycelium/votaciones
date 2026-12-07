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
]);

/** @typedef {typeof ACTOS_DE_MIEMBRO[number]} ActoDeMiembro */

/** Las opciones de un voto (`docs/registro/README.md`, «Campos de cada acto»). */
export const OPCIONES_DE_VOTO = /** @type {const} */ (["a_favor", "en_contra", "abstencion", "bloqueo"]);

/** El algoritmo COSE de ES256: el único que acepta hoy el verificador (D21, #14). */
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

/**
 * Las passkeys de un miembro en el censo de la apertura.
 *
 * @param {Json} apertura
 * @param {string} miembro
 * @returns {string[]} los identificadores de sus credenciales, en base64url
 */
export function passkeysDe(apertura, miembro) {
  const censo = Array.isArray(apertura?.censo) ? apertura.censo : [];
  const m = censo.find((/** @type {Json} */ x) => x?.miembro === miembro);
  if (!m) throw new Error(`${miembro} no está en el censo`);
  const ids = (Array.isArray(m.credenciales) ? m.credenciales : [])
    .filter((/** @type {Json} */ c) => c?.metodo === "webauthn" && typeof c.id === "string")
    .map((/** @type {Json} */ c) => /** @type {string} */ (c.id));
  if (ids.length === 0) throw new Error(`${miembro} no tiene ninguna passkey en el censo`);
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
 * Los campos propios de cada acto (`docs/registro/README.md`, «Campos de cada
 * acto»), sacados de la exportación y de lo que elige quien firma.
 *
 * - voto: la ronda y el texto de la última `apertura_votacion`, y la opción;
 * - asistencia y retirada: la última `convocatoria`;
 * - firma_acta: el SHA-256 del acta, que la página calcula del texto que
 *   enseña, y el papel.
 *
 * @param {Json} exportacion
 * @param {Nucleo} nucleo
 * @param {ActoDeMiembro} tipo
 * @param {{ opcion?: string, papel?: string, sha256Acta?: string }} eleccion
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
      return { sha256_acta: eleccion.sha256Acta, papel: eleccion.papel };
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
 * @param {ActoDeMiembro} tipo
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
    authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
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
