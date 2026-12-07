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
 * @returns {InformeNucleo}
 */

/** Qué es cada fichero que se da a la página. */
export const TIPOS_DE_FICHERO = /** @type {const} */ (["exportacion", "acta", "confianza"]);

/** @typedef {typeof TIPOS_DE_FICHERO[number]} TipoDeFichero */

/**
 * Verifica una exportación con su acta y su fichero de confianza, si se dan.
 * El informe del núcleo se copia y se libera. Si el fichero de confianza no
 * vale, el núcleo lanza un error, que sale tal cual.
 *
 * @param {FuncionVerificar} verificarFn
 * @param {Uint8Array} exportacion
 * @param {Uint8Array | null} acta
 * @param {Uint8Array | null} confianza
 * @returns {ResultadoVerificacion}
 */
export function informeDe(verificarFn, exportacion, acta, confianza) {
  const textoConfianza = confianza === null ? null : new TextDecoder("utf-8", { fatal: true }).decode(confianza);
  const informe = verificarFn(exportacion, acta, textoConfianza);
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
 * Dice qué es un fichero por su contenido: una exportación o un fichero de
 * confianza por su `formato`; cualquier otro texto, un acta.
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
    if (valor && typeof valor === "object" && valor.formato === "votaciones/v1/confianza") return "confianza";
    return "exportacion";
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
