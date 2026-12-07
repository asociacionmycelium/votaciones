// @ts-check
// La página que firma con passkey (D31, A7). La sirve la instancia, porque
// WebAuthn ata la firma a su origen, y solo se conecta a ella (CSP
// `connect-src 'self'`). Lee la exportación del asunto, arma el acto con el
// núcleo, lo enseña con su huella, pide la firma a la passkey, lo envía y
// vuelve a leer la exportación para verificarla y buscar el acto firmado.
//
// interfaz/ensamblar.py quita las líneas de import y junta este fichero con el
// pegamento de wasm-bindgen, verificar/verificacion.js y firma.js en un solo
// módulo.
import { initSync, verificar, huellaActo, hashEntrada } from "votaciones-wasm";
import { bytesDeBase64, informeDe, sha256Hex } from "../verificar/verificacion.js";
import {
  ACTOS_DE_MIEMBRO,
  OPCIONES_DE_VOTO,
  aperturaDe,
  armarActo,
  camposDe,
  credencialDe,
  entradaConHuella,
  fechaDeActo,
  firmaDe,
  huellaDe,
  instanciaDe,
  passkeysDe,
  peticionDeAlta,
  peticionDeFirma,
  textoDeVersion,
  ultimaDeTipo,
} from "./firma.js";

/**
 * @typedef {import("./firma.js").Json} Json
 * @typedef {import("./firma.js").HuellaDeActo} HuellaDeActo
 * @typedef {import("./firma.js").ActoDeMiembro} ActoDeMiembro
 */

const nucleoFirma = { huellaActo, hashEntrada };

/** Los nombres de cada acto, para quien firma. */
const NOMBRES_DE_ACTO = {
  voto: "Votar",
  oposicion: "Oponerme al procedimiento escrito",
  conflicto: "Declarar un conflicto de intereses",
  asistencia: "Firmar mi asistencia a la sesión",
  retirada: "Firmar que me voy de la sesión",
  firma_acta: "Firmar el acta",
  pegado: "Otro acto (pegar el JSON)",
};

/** @type {Record<string, string>} */
const NOMBRES_DE_OPCION = { a_favor: "A favor", en_contra: "En contra", abstencion: "Abstención", bloqueo: "Bloqueo" };

/** El asunto de la URL: `?organo=…&asunto=…`. */
const parametros = new URLSearchParams(location.search);
const organo = parametros.get("organo") ?? "";
const asunto = parametros.get("asunto") ?? "";

/** @type {Json | null} */
let exportacionActual = null;
/** @type {{ texto: string, sha: string } | null} */
let actaActual = null;
/** @type {{ acto: Json, huella: HuellaDeActo, rpId: string, origen: string, passkeys: string[] } | null} */
let preparado = null;

/**
 * @template {HTMLElement} T
 * @param {string} id
 * @param {new () => T} clase
 * @returns {T}
 */
function elementoFirma(id, clase) {
  const e = document.getElementById(id);
  if (!(e instanceof clase)) throw new Error(`falta el elemento #${id}`);
  return e;
}

/**
 * Un elemento nuevo con su texto, siempre con textContent.
 * @param {string} etiqueta
 * @param {string} [texto]
 * @param {string} [clase]
 */
function crear(etiqueta, texto, clase) {
  const e = document.createElement(etiqueta);
  if (texto !== undefined) e.textContent = texto;
  if (clase) e.className = clase;
  return e;
}

/** @param {string} mensaje */
function avisar(mensaje) {
  elementoFirma("estado", HTMLElement).textContent = mensaje;
}

/** @param {unknown} e */
function mensajeDe(e) {
  return e instanceof Error ? e.message : String(e);
}

/** @param {string} final_ */
function rutaApi(final_) {
  return `/v1/organos/${encodeURIComponent(organo)}/asuntos/${encodeURIComponent(asunto)}/${final_}`;
}

/**
 * La exportación del asunto, o null si todavía no está abierto.
 * @returns {Promise<{ json: Json, bytes: Uint8Array } | null>}
 */
async function leerExportacion() {
  const r = await fetch(rutaApi("exportacion"), { cache: "no-store" });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`la instancia responde ${r.status} a la exportación`);
  const bytes = new Uint8Array(await r.arrayBuffer());
  return { json: JSON.parse(new TextDecoder().decode(bytes)), bytes };
}

/** El acta del asunto, si la hay, con su SHA-256 calculado aquí. */
async function leerActa() {
  const r = await fetch(rutaApi("acta"), { cache: "no-store" });
  if (!r.ok) return null;
  const bytes = new Uint8Array(await r.arrayBuffer());
  return { texto: new TextDecoder().decode(bytes), sha: await sha256Hex(bytes) };
}

/**
 * La huella en grupos de cuatro, para leerla y compararla en voz alta.
 * @param {string} hex
 */
function agrupar(hex) {
  return hex.replace(/(.{4})(?=.)/g, "$1 ");
}

/** @returns {string} */
function tipoElegido() {
  const marcado = document.querySelector('input[name="tipo"]:checked');
  return marcado instanceof HTMLInputElement ? marcado.value : "";
}

/** @param {string} nombre */
function radioElegido(nombre) {
  const marcado = document.querySelector(`input[name="${nombre}"]:checked`);
  return marcado instanceof HTMLInputElement ? marcado.value : undefined;
}

function pintarAsunto() {
  const exp = exportacionActual;
  const seccion = elementoFirma("asunto", HTMLElement);
  const titulo = elementoFirma("titulo-asunto", HTMLElement);
  const datos = elementoFirma("datos-asunto", HTMLElement);
  const miembros = elementoFirma("miembro", HTMLSelectElement);
  seccion.hidden = false;
  if (!exp) {
    titulo.textContent = `${asunto} (todavía sin abrir)`;
    datos.textContent = `Órgano ${organo}. Para abrirlo, quien lo abre pega aquí el acto de apertura y lo firma.`;
    miembros.replaceChildren();
    miembros.disabled = true;
    return;
  }
  const apertura = aperturaDe(exp);
  const ultima = exp.entradas[exp.entradas.length - 1].cabecera;
  titulo.textContent = apertura?.asunto_detalle?.titulo ?? asunto;
  datos.replaceChildren(
    `Órgano ${organo}, asunto ${asunto}, por ${apertura.modalidad === "sesion" ? "sesión" : "procedimiento escrito"}. `,
    crear("strong", `${exp.entradas.length} entradas`),
    `; la última es «${ultima.tipo}», del ${ultima.fecha}.`,
  );
  const elegido = miembros.value;
  miembros.replaceChildren(
    ...(apertura.censo ?? []).map((/** @type {Json} */ m) => {
      const o = /** @type {HTMLOptionElement} */ (crear("option", `${m.miembro}${m.cargo ? ` (${m.cargo})` : ""}`));
      o.value = m.miembro;
      return o;
    }),
  );
  if (elegido) miembros.value = elegido;
  miembros.disabled = false;
}

function pintarTipos() {
  const tipos = elementoFirma("tipos", HTMLElement);
  /** @type {string[]} */
  const disponibles = exportacionActual ? [...ACTOS_DE_MIEMBRO, "pegado"] : ["pegado"];
  tipos.replaceChildren(
    ...disponibles.map((t) => {
      const etiqueta = crear("label");
      const radio = /** @type {HTMLInputElement} */ (crear("input"));
      radio.type = "radio";
      radio.name = "tipo";
      radio.value = t;
      radio.addEventListener("change", () => void pintarDetalle());
      etiqueta.append(radio, ` ${NOMBRES_DE_ACTO[/** @type {keyof typeof NOMBRES_DE_ACTO} */ (t)]}`);
      return etiqueta;
    }),
  );
  const opciones = elementoFirma("opciones-voto", HTMLElement);
  opciones.replaceChildren(
    ...OPCIONES_DE_VOTO.map((o) => {
      const etiqueta = crear("label");
      const radio = /** @type {HTMLInputElement} */ (crear("input"));
      radio.type = "radio";
      radio.name = "opcion";
      radio.value = o;
      etiqueta.append(radio, ` ${NOMBRES_DE_OPCION[o]}`);
      return etiqueta;
    }),
  );
  if (!exportacionActual) {
    const unico = tipos.querySelector("input");
    if (unico instanceof HTMLInputElement) unico.checked = true;
    void pintarDetalle();
  }
}

async function pintarDetalle() {
  const tipo = tipoElegido();
  const voto = elementoFirma("detalle-voto", HTMLElement);
  const acta = elementoFirma("detalle-acta", HTMLElement);
  voto.hidden = tipo !== "voto";
  acta.hidden = tipo !== "firma_acta";
  elementoFirma("detalle-pegado", HTMLElement).hidden = tipo !== "pegado";
  elementoFirma("revisar", HTMLElement).hidden = true;
  preparado = null;
  if (tipo === "voto" && exportacionActual) {
    const v = ultimaDeTipo(exportacionActual, "apertura_votacion");
    const ronda = elementoFirma("ronda-voto", HTMLElement);
    const texto = elementoFirma("texto-voto", HTMLElement);
    if (!v) {
      ronda.textContent = "No hay ninguna votación abierta.";
      texto.textContent = "";
    } else {
      ronda.textContent = `Ronda ${v.contenido.ronda}. Votas este texto (SHA-256 ${v.contenido.sha256_texto}):`;
      const t = textoDeVersion(exportacionActual, v.contenido.sha256_texto);
      const sha = t === null ? null : await sha256Hex(new TextEncoder().encode(t));
      texto.textContent =
        t === null ? "El registro no trae el texto de esta versión." : sha === v.contenido.sha256_texto ? t : "El texto del registro no da su SHA-256: no votes.";
    }
  }
  if (tipo === "firma_acta") {
    actaActual = await leerActa();
    const registrada = exportacionActual ? ultimaDeTipo(exportacionActual, "acta") : null;
    elementoFirma("texto-acta", HTMLElement).textContent = actaActual?.texto ?? "Todavía no hay acta.";
    elementoFirma("sha-acta", HTMLElement).textContent = actaActual
      ? registrada?.contenido?.sha256_acta === actaActual.sha
        ? `SHA-256 del acta, calculado aquí: ${actaActual.sha}. Es el del registro.`
        : `SHA-256 del acta, calculado aquí: ${actaActual.sha}. NO es el del registro: no la firmes.`
      : "";
  }
}

function prepararActo() {
  const tipo = tipoElegido();
  if (!tipo) throw new Error("elige el acto");
  /** @type {Json} */
  let acto;
  /** @type {Json} */
  let apertura;
  if (tipo === "pegado") {
    acto = JSON.parse(elementoFirma("acto-pegado", HTMLTextAreaElement).value);
    if (!acto || typeof acto !== "object" || Array.isArray(acto)) throw new Error("el acto no es un objeto JSON");
    if (acto.organo !== organo || acto.asunto !== asunto) throw new Error(`el acto no es del asunto ${organo}/${asunto}`);
    apertura = acto.tipo === "apertura" ? acto : aperturaDe(exportacionActual);
  } else {
    if (!exportacionActual) throw new Error("el asunto no está abierto");
    const miembro = elementoFirma("miembro", HTMLSelectElement).value;
    const eleccion = { opcion: radioElegido("opcion"), papel: radioElegido("papel"), sha256Acta: actaActual?.sha };
    const tipoMiembro = /** @type {ActoDeMiembro} */ (tipo);
    const campos = camposDe(exportacionActual, nucleoFirma, tipoMiembro, /** @type {any} */ (eleccion));
    acto = armarActo(exportacionActual, nucleoFirma, tipoMiembro, miembro, campos, fechaDeActo());
    apertura = aperturaDe(exportacionActual);
  }
  const { origen, rpId } = instanciaDe(apertura);
  if (origen !== location.origin) {
    throw new Error(`la apertura es de la instancia ${origen} y esta página está en ${location.origin}: la firma no valdría`);
  }
  const huella = huellaDe(nucleoFirma, acto);
  preparado = { acto, huella, rpId, origen, passkeys: passkeysDe(apertura, acto.miembro) };
  elementoFirma("acto-json", HTMLElement).textContent = JSON.stringify(acto, null, 2);
  elementoFirma("huella", HTMLElement).textContent = agrupar(huella.hex);
  elementoFirma("revisar", HTMLElement).hidden = false;
  elementoFirma("resultado", HTMLElement).hidden = true;
  elementoFirma("boton-firmar", HTMLButtonElement).focus();
}

/**
 * @param {boolean} bien
 * @param {string} titular
 * @param {string[]} lineas
 */
function pintarResultado(bien, titular, lineas) {
  const r = elementoFirma("resultado", HTMLElement);
  r.replaceChildren(crear("p", titular, `sello ${bien ? "bien" : "mal"}`), ...lineas.map((l) => crear("p", l, "resumen")));
  r.hidden = false;
}

async function firmar() {
  if (!preparado) throw new Error("prepara antes el acto");
  const { acto, huella, rpId, origen, passkeys } = preparado;
  avisar("Esperando a tu passkey…");
  const credencial = await navigator.credentials.get({ publicKey: peticionDeFirma(huella, rpId, passkeys) });
  if (!(credencial instanceof PublicKeyCredential)) throw new Error("la passkey no ha respondido");
  const firma = firmaDe(/** @type {any} */ (credencial), huella, origen);
  avisar("Enviando el acto firmado…");
  const respuesta = await fetch(rutaApi("actos"), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ acto, firma }),
  });
  const cuerpo = await respuesta.json().catch(() => null);
  if (!respuesta.ok) {
    const fallos = Array.isArray(cuerpo?.fallos) ? cuerpo.fallos : [];
    pintarResultado(false, "No registrado", [`La instancia lo rechaza (${respuesta.status}): ${cuerpo?.error ?? "sin motivo"}`, ...fallos]);
    avisar("La instancia no ha registrado el acto.");
    return;
  }
  avisar("Comprobando el registro…");
  await comprobarRegistro(huella);
  preparado = null;
}

/**
 * Lee la exportación otra vez, la verifica aquí y busca el acto firmado.
 * @param {HuellaDeActo} huella
 */
async function comprobarRegistro(huella) {
  const leida = await leerExportacion();
  if (!leida) throw new Error("la instancia ya no da la exportación");
  exportacionActual = leida.json;
  const informe = informeDe(verificar, leida.bytes, null, null);
  const entrada = entradaConHuella(leida.json, nucleoFirma, huella.hex);
  const lineas = [];
  lineas.push(
    entrada
      ? `El registro tiene tu acto en la entrada ${entrada.cabecera.n}, con la huella ${huella.hex}.`
      : `El registro NO tiene ningún acto con la huella ${huella.hex}.`,
  );
  lineas.push(
    informe.verifica
      ? `El verificador, aquí, da el registro por bueno: ${informe.ok.length} comprobaciones sin fallos.`
      : `El verificador, aquí, encuentra fallos. El primero: ${informe.fallos[0]}`,
  );
  if (informe.avisos.length) lineas.push(`Avisos: ${informe.avisos.length}. La página de verificación sin conexión los enseña todos.`);
  const bien = Boolean(entrada) && informe.verifica;
  pintarResultado(bien, bien ? "Registrado" : "Revísalo", lineas);
  avisar(bien ? "Tu acto está registrado y el registro verifica." : "Algo no cuadra: guarda la exportación y verifícala sin conexión.");
  pintarAsunto();
  pintarTipos();
  // Ningún acto queda elegido: se esconden sus detalles y la revisión.
  await pintarDetalle();
}

async function darDeAlta() {
  const seudonimo = elementoFirma("seudonimo", HTMLInputElement).value.trim();
  if (!seudonimo) throw new Error("escribe tu seudónimo");
  const aleatorio = globalThis.crypto.getRandomValues(new Uint8Array(64));
  const rpId = location.hostname;
  const alta = await navigator.credentials.create({ publicKey: peticionDeAlta(rpId, seudonimo, aleatorio) });
  if (!(alta instanceof PublicKeyCredential)) throw new Error("no se ha creado la passkey");
  const credencial = credencialDe(/** @type {any} */ (alta));
  const salida = elementoFirma("credencial", HTMLElement);
  salida.textContent = JSON.stringify(credencial, null, 2);
  salida.hidden = false;
  avisar(`Passkey creada para ${seudonimo} en ${rpId}. Copia la credencial de abajo para el censo.`);
}

/**
 * Un botón que enseña los errores en el estado.
 * @param {string} id
 * @param {() => unknown} accion
 */
function alPulsar(id, accion) {
  const boton = elementoFirma(id, HTMLButtonElement);
  boton.addEventListener("click", () => {
    boton.disabled = true;
    void (async () => {
      try {
        await accion();
      } catch (e) {
        avisar(`No se ha podido: ${mensajeDe(e)}`);
      } finally {
        boton.disabled = false;
      }
    })();
  });
}

async function empezar() {
  alPulsar("boton-preparar", prepararActo);
  alPulsar("boton-firmar", firmar);
  alPulsar("boton-alta", darDeAlta);
  elementoFirma("miembro", HTMLSelectElement).addEventListener("change", () => void pintarDetalle());
  try {
    const bytes = bytesDeBase64(elementoFirma("nucleo", HTMLScriptElement).text);
    initSync({ module: await WebAssembly.compile(/** @type {BufferSource} */ (bytes)) });
  } catch (e) {
    avisar(`El núcleo no ha podido arrancar: ${mensajeDe(e)}`);
    return;
  }
  if (!organo || !asunto) {
    avisar("Falta el asunto en la dirección: …/firmar?organo=…&asunto=…");
    return;
  }
  try {
    exportacionActual = (await leerExportacion())?.json ?? null;
    pintarAsunto();
    pintarTipos();
    elementoFirma("preparar", HTMLElement).hidden = false;
    avisar("Listo. Elige quién firma y qué.");
  } catch (e) {
    avisar(`No se ha podido leer el asunto: ${mensajeDe(e)}`);
  }
}

void empezar();
