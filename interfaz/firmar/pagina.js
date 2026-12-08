// @ts-check
// La página que firma con passkey (D31, A7). La sirve la instancia, porque
// WebAuthn ata la firma a su origen, y solo se conecta a ella (CSP
// `connect-src 'self'`). Lee la exportación del asunto, arma el acto con el
// núcleo, lo enseña en una frase y con su huella, pide la firma a la passkey,
// lo envía y vuelve a leer la exportación para verificarla y buscar el acto
// firmado, y guarda en el navegador el recibo que da la instancia (D17).
//
// Si el órgano no está constituido, prepara el borrador de la constitución y
// cada miembro lo firma cuando quiere (D33). Si está constituido y el asunto
// no está abierto, arma la apertura con un formulario: cita el registro del
// órgano, y el censo es su composición.
//
// interfaz/ensamblar.py quita las líneas de import y junta este fichero con el
// pegamento de wasm-bindgen, verificar/verificacion.js y firma.js en un solo
// módulo.
import { initSync, verificar, huellaActo, hashEntrada } from "votaciones-wasm";
import { bytesDeBase64, informeDe, sha256Hex } from "../verificar/verificacion.js";
import {
  ACTOS_DE_MIEMBRO,
  NOMBRES_DE_OPCION,
  OPCIONES_DE_VOTO,
  anadirRecibo,
  aperturaDe,
  aperturaDesdeFormulario,
  armarActo,
  camposDe,
  constitucionDesdeFormulario,
  credencialDe,
  duracionLegible,
  entradaConHuella,
  envioDeAlta,
  fechaDeActo,
  ficheroDeRecibos,
  firmaDe,
  huellaDe,
  instanciaDe,
  leerEnvioDeAlta,
  mensajeDePasskey,
  mensajeDeRechazo,
  passkeysDe,
  peticionDeAlta,
  peticionDeFirma,
  plazosMinimosDe,
  resumenDeActo,
  textoDeVersion,
  ultimaDeTipo,
} from "./firma.js";

/**
 * @typedef {import("./firma.js").Json} Json
 * @typedef {import("./firma.js").HuellaDeActo} HuellaDeActo
 * @typedef {import("./firma.js").ActoDeMiembro} ActoDeMiembro
 * @typedef {import("./firma.js").InfoOrgano} InfoOrgano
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

/** El órgano y el asunto de la URL: `?organo=…&asunto=…`. Sin asunto, la
 * página constituye el órgano o lleva a un asunto. */
const parametros = new URLSearchParams(location.search);
const organo = parametros.get("organo") ?? "";
const asunto = parametros.get("asunto") ?? "";

/** @type {Json | null} */
let exportacionActual = null;
/** @type {{ texto: string, sha: string, bytes: Uint8Array } | null} */
let actaActual = null;
/** @type {{ info: InfoOrgano, sha256Reglas: string } | null} */
let organoActual = null;
/**
 * Cómo va la constitución, si el órgano no está constituido: `GET …/constitucion`.
 * @type {Json | null}
 */
let constitucionActual = null;
/**
 * Lo que se va a firmar: un acto del asunto, la firma de un miembro sobre el
 * borrador de la constitución, o el borrador mismo, que se sube sin firma.
 * @typedef {"acto" | "constitucion" | "borrador"} Accion
 * @type {{ accion: Accion, acto: Json, miembro: string, huella: HuellaDeActo, rpId: string, origen: string, passkeys: string[] } | null}
 */
let preparado = null;
/** Los recibos, si el navegador no deja guardarlos. @type {Json[]} */
let recibosEnMemoria = [];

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

/** @param {string} final_ */
function rutaOrgano(final_) {
  return `/v1/organos/${encodeURIComponent(organo)}${final_ ? `/${final_}` : ""}`;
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
  return { texto: new TextDecoder().decode(bytes), sha: await sha256Hex(bytes), bytes };
}

/**
 * Lo que dice la instancia del órgano, con el SHA-256 de sus reglas calculado
 * aquí, del YAML.
 */
async function leerOrgano() {
  const r = await fetch(rutaOrgano(""), { cache: "no-store" });
  const cuerpo = await r.json().catch(() => null);
  if (!r.ok) throw new Error(mensajeDeRechazo(r.status, cuerpo));
  const info = /** @type {InfoOrgano} */ (cuerpo);
  return { info, sha256Reglas: await sha256Hex(new TextEncoder().encode(info.reglas.yaml)) };
}

/** Cómo va la constitución: el borrador, quién ha firmado y quién falta. */
async function leerConstitucion() {
  const r = await fetch(rutaOrgano("constitucion"), { cache: "no-store" });
  const cuerpo = await r.json().catch(() => null);
  if (!r.ok) throw new Error(mensajeDeRechazo(r.status, cuerpo));
  return cuerpo;
}

/**
 * La exportación del registro del órgano, o null si no está constituido.
 * @returns {Promise<{ json: Json, bytes: Uint8Array } | null>}
 */
async function leerRegistroOrgano() {
  const r = await fetch(rutaOrgano("registro"), { cache: "no-store" });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`la instancia responde ${r.status} al registro del órgano`);
  const bytes = new Uint8Array(await r.arrayBuffer());
  return { json: JSON.parse(new TextDecoder().decode(bytes)), bytes };
}

/** Lee otra vez el órgano, su constitución y el asunto, y lo pinta todo. */
async function recargar() {
  organoActual = await leerOrgano();
  constitucionActual = organoActual.info.registro_organo ? null : await leerConstitucion();
  exportacionActual = asunto ? ((await leerExportacion())?.json ?? null) : null;
  if (asunto && !exportacionActual && organoActual.info.registro_organo) prepararFormulario();
  pintarConstitucion();
  pintarAsunto();
  pintarTipos();
}

// ---------------------------------------------------------------------------
// Los recibos de la instancia (D17), guardados en este navegador.

function claveDeRecibos() {
  return `votaciones/recibos/${organo}/${asunto}`;
}

/** @returns {Json[]} */
function recibosGuardados() {
  try {
    const guardados = JSON.parse(localStorage.getItem(claveDeRecibos()) ?? "[]");
    if (Array.isArray(guardados)) return guardados.length >= recibosEnMemoria.length ? guardados : recibosEnMemoria;
  } catch {
    // Sin almacenamiento: los de la memoria.
  }
  return recibosEnMemoria;
}

/**
 * Guarda un recibo. Dice si ha quedado en el navegador o solo en la memoria
 * de esta página.
 * @param {Json} recibo
 */
function guardarRecibo(recibo) {
  recibosEnMemoria = anadirRecibo(recibosGuardados(), recibo);
  try {
    localStorage.setItem(claveDeRecibos(), JSON.stringify(recibosEnMemoria));
    return true;
  } catch {
    return false;
  }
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
  const constituido = Boolean(organoActual?.info.registro_organo);
  const titulo = elementoFirma("titulo-asunto", HTMLElement);
  const datos = elementoFirma("datos-asunto", HTMLElement);
  const miembros = elementoFirma("miembro", HTMLSelectElement);
  elementoFirma("constituir", HTMLElement).hidden = !organoActual || constituido;
  elementoFirma("ir", HTMLElement).hidden = !constituido || Boolean(asunto);
  elementoFirma("asunto", HTMLElement).hidden = !asunto;
  elementoFirma("abrir", HTMLElement).hidden = Boolean(exp) || !asunto || !constituido;
  elementoFirma("preparar", HTMLElement).hidden = !exp;
  elementoFirma("descargas", HTMLElement).hidden = !exp && !constituido;
  elementoFirma("boton-descargar-exportacion", HTMLButtonElement).hidden = !exp;
  elementoFirma("boton-descargar-acta", HTMLButtonElement).hidden = !exp || !ultimaDeTipo(exp, "acta");
  elementoFirma("boton-descargar-recibos", HTMLButtonElement).hidden = !asunto || recibosGuardados().length === 0;
  elementoFirma("boton-descargar-organo", HTMLButtonElement).hidden = !constituido;
  if (!asunto) return;
  if (!exp) {
    titulo.textContent = `${asunto} (todavía sin abrir)`;
    datos.textContent = constituido
      ? `Órgano ${organo}. Para abrirlo, quien lo abre rellena «Abrir el asunto» y lo firma con su passkey.`
      : `Órgano ${organo}. Antes de abrir un asunto, el órgano tiene que estar constituido: lo de abajo.`;
    miembros.replaceChildren();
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
}

/** El borrador de la constitución, quién ha firmado y quién falta. */
function pintarConstitucion() {
  if (!organoActual || organoActual.info.registro_organo) return;
  const { info } = organoActual;
  const borrador = constitucionActual?.acto ?? null;
  elementoFirma("constituir-borrador", HTMLElement).hidden = !borrador;
  elementoFirma("constituir-nuevo", HTMLDetailsElement).open = !borrador;
  elementoFirma("constituir-aviso", HTMLElement).textContent = borrador
    ? "Ya hay un borrador. Si subes otro distinto, se descartan las firmas que tiene y cada miembro firma el nuevo."
    : "Todavía no hay borrador. Quien lo prepara pega lo que le ha mandado cada miembro, elige su cargo y si vota, y lo sube.";
  const composicion = elementoFirma("constituir-composicion", HTMLElement);
  if (composicion.childElementCount === 0) {
    composicion.replaceChildren(...Array.from({ length: Math.max(1, info.reglas.cargos.length) }, () => filaDeMiembro(info)));
  }
  if (!borrador) return;
  elementoFirma("borrador-resumen", HTMLElement).replaceChildren(...resumenDeActo(borrador).map((l) => crear("p", l)));
  const lista = (/** @type {Json} */ x) => (Array.isArray(x) ? x.map(String) : []);
  const firmado = lista(constitucionActual?.firmado_por);
  const faltan = lista(constitucionActual?.faltan);
  elementoFirma("borrador-firmas", HTMLElement).textContent = `Han firmado: ${firmado.length ? firmado.join(", ") : "nadie todavía"}. Faltan: ${faltan.join(", ")}.`;
  const quien = elementoFirma("constituir-quien", HTMLSelectElement);
  const elegido = quien.value;
  quien.replaceChildren(
    ...faltan.map((m) => {
      const o = /** @type {HTMLOptionElement} */ (crear("option", m));
      o.value = m;
      return o;
    }),
  );
  if (faltan.includes(elegido)) quien.value = elegido;
}

function pintarTipos() {
  const tipos = elementoFirma("tipos", HTMLElement);
  /** @type {string[]} */
  const disponibles = [...ACTOS_DE_MIEMBRO, "pegado"];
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
      ronda.textContent = "Todavía no hay ninguna votación abierta.";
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

/**
 * Enseña el acto para que quien firma lo revise: la frase, el JSON y la
 * huella. Comprueba antes que la apertura, o la constitución, es de esta
 * instancia: si no, la firma no valdría.
 *
 * @param {Json} acto
 * @param {Json} referencia la apertura del asunto, o la constitución
 * @param {Accion} [accion]
 * @param {string} [miembro] quien firma; en un acto del asunto, el del acto
 */
function mostrarParaFirmar(acto, referencia, accion = "acto", miembro = acto.miembro) {
  const { origen, rpId } = instanciaDe(referencia);
  if (origen !== location.origin) {
    throw new Error(`el acto es para la instancia ${origen} y esta página está en ${location.origin}: la firma no valdría`);
  }
  const huella = huellaDe(nucleoFirma, acto);
  const passkeys = accion === "borrador" ? [] : passkeysDe(referencia, miembro);
  preparado = { accion, acto, miembro, huella, rpId, origen, passkeys };
  elementoFirma("resumen-acto", HTMLElement).replaceChildren(
    ...(accion === "constitucion" ? [crear("p", `Firmas como ${miembro}.`)] : []),
    ...resumenDeActo(acto).map((l) => crear("p", l)),
  );
  elementoFirma("acto-json", HTMLElement).textContent = JSON.stringify(acto, null, 2);
  elementoFirma("huella", HTMLElement).textContent = agrupar(huella.hex);
  elementoFirma("revisar", HTMLElement).hidden = false;
  elementoFirma("resultado", HTMLElement).hidden = true;
  const boton = elementoFirma("boton-firmar", HTMLButtonElement);
  boton.textContent = accion === "borrador" ? "Subir el borrador" : "Firmar con mi passkey";
  avisar(
    accion === "borrador"
      ? "Revisa el borrador y su huella: es lo que firmará cada miembro. Si está bien, pulsa «Subir el borrador»."
      : "Revisa el acto y su huella. Si es lo que quieres firmar, pulsa «Firmar con mi passkey».",
  );
  boton.focus();
}

function prepararActo() {
  if (!exportacionActual) throw new Error("el asunto no está abierto");
  const tipo = tipoElegido();
  if (!tipo) throw new Error("elige qué vas a firmar");
  const apertura = aperturaDe(exportacionActual);
  if (tipo === "pegado") {
    const acto = actoPegado(elementoFirma("acto-pegado", HTMLTextAreaElement).value);
    mostrarParaFirmar(acto, acto.tipo === "apertura" ? acto : apertura);
    return;
  }
  const miembro = elementoFirma("miembro", HTMLSelectElement).value;
  const eleccion = { opcion: radioElegido("opcion"), papel: radioElegido("papel"), sha256Acta: actaActual?.sha };
  const tipoMiembro = /** @type {ActoDeMiembro} */ (tipo);
  const campos = camposDe(exportacionActual, nucleoFirma, tipoMiembro, /** @type {any} */ (eleccion));
  mostrarParaFirmar(armarActo(exportacionActual, nucleoFirma, tipoMiembro, miembro, campos, fechaDeActo()), apertura);
}

/**
 * Un acto pegado en JSON, que tiene que ser de este asunto.
 * @param {string} texto
 * @returns {Json}
 */
function actoPegado(texto) {
  let acto;
  try {
    acto = JSON.parse(texto);
  } catch {
    throw new Error("lo pegado no es JSON");
  }
  if (!acto || typeof acto !== "object" || Array.isArray(acto)) throw new Error("el acto no es un objeto JSON");
  if (acto.organo !== organo || acto.asunto !== asunto) throw new Error(`el acto no es del asunto ${organo}/${asunto}`);
  return acto;
}

// ---------------------------------------------------------------------------
// Abrir el asunto con un formulario.

/**
 * Una fecha para un campo `datetime-local`: la hora local, con segundos.
 * @param {Date} d
 */
function valorDeFechaLocal(d) {
  const dos = (/** @type {number} */ n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${dos(d.getMonth() + 1)}-${dos(d.getDate())}T${dos(d.getHours())}:${dos(d.getMinutes())}:${dos(d.getSeconds())}`;
}

/**
 * El censo de la apertura, que es la composición del registro del órgano, y
 * quién abre, de entre sus miembros.
 */
function pintarCensoDeApertura() {
  const registro = organoActual?.info.registro_organo;
  if (!registro) return;
  elementoFirma("abrir-cita", HTMLElement).textContent =
    `La apertura cita la entrada ${registro.n} del registro del órgano. El censo es su composición:`;
  elementoFirma("abrir-censo", HTMLElement).replaceChildren(
    ...registro.composicion.map((m) => crear("li", `${m.miembro}${m.cargo ? ` (${m.cargo})` : ""}${m.voto === false ? ", sin voto" : ""}`)),
  );
  const quien = elementoFirma("abrir-quien", HTMLSelectElement);
  const elegido = quien.value;
  const seudonimos = registro.composicion.map((m) => m.miembro);
  quien.replaceChildren(
    ...seudonimos.map((s) => {
      const o = /** @type {HTMLOptionElement} */ (crear("option", s));
      o.value = s;
      return o;
    }),
  );
  if (seudonimos.includes(elegido)) quien.value = elegido;
}

/**
 * Una fila de la composición del órgano: lo que ha mandado el miembro, su
 * seudónimo, su cargo y si vota.
 * @param {InfoOrgano} info
 */
function filaDeMiembro(info) {
  const fila = crear("fieldset", undefined, "censo-fila");
  const envio = /** @type {HTMLTextAreaElement} */ (crear("textarea", undefined, "envio"));
  envio.spellcheck = false;
  envio.placeholder = '{ "miembro": "…", "credencial": { … } }';
  const etiquetaEnvio = crear("label", "Lo que ha mandado el miembro al crear su passkey");
  etiquetaEnvio.append(envio);

  const seudonimo = /** @type {HTMLInputElement} */ (crear("input", undefined, "seudonimo"));
  seudonimo.type = "text";
  seudonimo.autocomplete = "off";
  const etiquetaSeudonimo = crear("label", "Seudónimo ");
  etiquetaSeudonimo.append(seudonimo);

  const cargo = /** @type {HTMLSelectElement} */ (crear("select", undefined, "cargo"));
  const sinCargo = /** @type {HTMLOptionElement} */ (crear("option", "sin cargo"));
  sinCargo.value = "";
  cargo.append(
    sinCargo,
    ...info.reglas.cargos.map((c) => {
      const o = /** @type {HTMLOptionElement} */ (crear("option", c));
      o.value = c;
      return o;
    }),
  );
  const etiquetaCargo = crear("label", "Cargo ");
  etiquetaCargo.append(cargo);

  const vota = /** @type {HTMLInputElement} */ (crear("input", undefined, "vota"));
  vota.type = "checkbox";
  vota.checked = true;
  const etiquetaVota = crear("label");
  etiquetaVota.append(vota, " Vota");

  const quitar = /** @type {HTMLButtonElement} */ (crear("button", "Quitar"));
  quitar.type = "button";
  quitar.addEventListener("click", () => fila.remove());

  const aviso = crear("p", "", "aviso-fila");
  const linea = crear("div", undefined, "fila");
  linea.append(etiquetaSeudonimo, etiquetaCargo, etiquetaVota, quitar);
  fila.append(etiquetaEnvio, linea, aviso);

  envio.addEventListener("input", () => {
    aviso.textContent = "";
    if (!envio.value.trim()) return;
    try {
      const leido = leerEnvioDeAlta(envio.value);
      if (leido.miembro && (!seudonimo.value || seudonimo.dataset["auto"] === "1")) {
        seudonimo.value = leido.miembro;
        seudonimo.dataset["auto"] = "1";
      }
    } catch (e) {
      aviso.textContent = mensajeDe(e);
    }
  });
  seudonimo.addEventListener("input", () => {
    seudonimo.dataset["auto"] = "";
  });
  return fila;
}

/** El formulario de apertura, con lo que dicen las reglas del órgano. */
function prepararFormulario() {
  if (!organoActual) return;
  const { info } = organoActual;
  const tipo = elementoFirma("abrir-tipo", HTMLSelectElement);
  tipo.replaceChildren(
    ...Object.entries(info.reglas.tipos_de_asunto)
      .filter(([, t]) => t.admite_procedimiento_escrito)
      .map(([id, t]) => {
        const o = /** @type {HTMLOptionElement} */ (crear("option", `${id} (${t.se_vota ? "se vota" : "solo se da cuenta"})`));
        o.value = id;
        return o;
      }),
  );
  const votable = Object.entries(info.reglas.tipos_de_asunto).find(([, t]) => t.se_vota && t.admite_procedimiento_escrito);
  if (votable) tipo.value = votable[0];

  // Propone los mínimos de las reglas, desde el minuto siguiente. Si las reglas
  // no los ponen, no propone nada: las fechas las elige quien abre.
  const minimos = plazosMinimosDe(info);
  if (minimos) {
    const desde = Math.ceil(Date.now() / 60000) * 60000 + 60000;
    const delib = desde + minimos.deliberacion * 1000;
    const vot = delib + minimos.votacion * 1000;
    elementoFirma("abrir-deliberacion", HTMLInputElement).value = valorDeFechaLocal(new Date(delib));
    elementoFirma("abrir-votacion", HTMLInputElement).value = valorDeFechaLocal(new Date(vot));
  }
  elementoFirma("abrir-minimos", HTMLElement).textContent = minimos
    ? `Las reglas del órgano piden al menos ${duracionLegible(minimos.deliberacion)} de deliberación y ${duracionLegible(minimos.votacion)} de votación. Las fechas van en la hora de este ordenador.`
    : "Las reglas del órgano no ponen plazos mínimos: elige las dos fechas. Van en la hora de este ordenador.";
  pintarCensoDeApertura();
}

/**
 * Las filas de la composición que se han rellenado.
 * @returns {import("./firma.js").FilaDeMiembro[]}
 */
function filasDeLaComposicion() {
  const filas = [...document.querySelectorAll("#constituir-composicion .censo-fila")];
  return filas.map((fila, i) => {
    const valor = (/** @type {string} */ selector) => {
      const e = fila.querySelector(selector);
      return e instanceof HTMLInputElement || e instanceof HTMLTextAreaElement || e instanceof HTMLSelectElement ? e : null;
    };
    const envio = valor(".envio")?.value ?? "";
    if (!envio.trim()) throw new Error(`falta lo que ha mandado el miembro de la fila ${i + 1}`);
    let leido;
    try {
      leido = leerEnvioDeAlta(envio);
    } catch (e) {
      throw new Error(`fila ${i + 1}: ${mensajeDe(e)}`);
    }
    const vota = valor(".vota");
    return {
      miembro: (valor(".seudonimo")?.value ?? "").trim(),
      cargo: valor(".cargo")?.value || null,
      voto: vota instanceof HTMLInputElement ? vota.checked : true,
      credencial: leido.credencial,
    };
  });
}

/** El borrador de la constitución que da el formulario, listo para revisar y subir. */
function prepararConstitucion() {
  if (!organoActual) throw new Error("no se han podido leer las reglas del órgano");
  const acto = constitucionDesdeFormulario(filasDeLaComposicion(), organoActual.info, new Date());
  mostrarParaFirmar(acto, acto, "borrador");
}

/** La firma de un miembro sobre el borrador que tiene la instancia. */
function prepararFirmaDeConstitucion() {
  const acto = constitucionActual?.acto;
  if (!acto) throw new Error("todavía no hay un borrador de la constitución");
  const miembro = elementoFirma("constituir-quien", HTMLSelectElement).value;
  if (!miembro) throw new Error("elige quién firma");
  mostrarParaFirmar(acto, acto, "constitucion", miembro);
}

/** La apertura que da el formulario, lista para revisar y firmar. */
function prepararApertura() {
  if (!organoActual) throw new Error("no se han podido leer las reglas del órgano");
  const acto = aperturaDesdeFormulario(
    {
      asunto,
      titulo: elementoFirma("abrir-titulo", HTMLInputElement).value,
      tipoDeAsunto: elementoFirma("abrir-tipo", HTMLSelectElement).value,
      deliberacionHasta: new Date(elementoFirma("abrir-deliberacion", HTMLInputElement).value),
      votacionHasta: new Date(elementoFirma("abrir-votacion", HTMLInputElement).value),
      abre: elementoFirma("abrir-quien", HTMLSelectElement).value,
    },
    organoActual.info,
    organoActual.sha256Reglas,
    new Date(),
  );
  mostrarParaFirmar(acto, acto);
}

function prepararAperturaPegada() {
  const acto = actoPegado(elementoFirma("abrir-pegado", HTMLTextAreaElement).value);
  if (acto.tipo !== "apertura") throw new Error("lo pegado no es una apertura");
  mostrarParaFirmar(acto, acto);
}

// ---------------------------------------------------------------------------
// Firmar, enviar y comprobar lo registrado.

/**
 * @param {boolean} bien
 * @param {string} titular
 * @param {string[]} lineas
 * @param {string[]} [tecnico] lo que dijo la instancia, tal cual, para quien lo audite
 */
function pintarResultado(bien, titular, lineas, tecnico = []) {
  const r = elementoFirma("resultado", HTMLElement);
  const partes = [crear("p", titular, `sello ${bien ? "bien" : "mal"}`), ...lineas.map((l) => crear("p", l, "resumen"))];
  if (tecnico.length) {
    const d = crear("details", undefined, "plegado");
    d.append(crear("summary", "Lo que ha dicho la instancia"), ...tecnico.map((t) => crear("p", t, "tecnico")));
    partes.push(d);
  }
  r.replaceChildren(...partes);
  r.hidden = false;
}

/**
 * Lo que la instancia no ha aceptado, en el resultado.
 * @param {Response} respuesta
 * @param {Json} cuerpo
 * @param {string} titular
 */
function pintarRechazo(respuesta, cuerpo, titular) {
  const fallos = Array.isArray(cuerpo?.fallos) ? cuerpo.fallos.map(String) : [];
  pintarResultado(false, titular, [mensajeDeRechazo(respuesta.status, cuerpo)], [
    `${respuesta.status}: ${cuerpo?.error ?? "sin motivo"}`,
    ...fallos,
  ]);
}

/**
 * Sube el borrador de la constitución (D33). No lleva firma: lo firma cada
 * miembro después.
 * @param {Json} acto
 */
async function subirBorrador(acto) {
  avisar("Subiendo el borrador…");
  const respuesta = await fetch(rutaOrgano("constitucion"), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ acto }),
  });
  const cuerpo = await respuesta.json().catch(() => null);
  if (!respuesta.ok) {
    pintarRechazo(respuesta, cuerpo, "No subido");
    avisar("La instancia no ha aceptado el borrador.");
    return;
  }
  preparado = null;
  const descartadas = Array.isArray(cuerpo?.descartadas) ? cuerpo.descartadas.map(String) : [];
  const enlace = `${location.origin}/firmar?organo=${encodeURIComponent(organo)}`;
  await recargar();
  elementoFirma("revisar", HTMLElement).hidden = true;
  pintarResultado(true, "Borrador subido", [
    `Ahora cada miembro entra en ${enlace}, elige su seudónimo y firma la constitución con su passkey. El órgano queda constituido con la última firma.`,
    ...(descartadas.length ? [`El borrador ha cambiado: se han descartado las firmas de ${descartadas.join(", ")}, que tienen que firmar otra vez.`] : []),
  ]);
  avisar("Borrador subido. Falta la firma de cada miembro.");
}

/**
 * Lo que ha pasado con la firma de la constitución.
 * @param {Json} cuerpo la respuesta de la instancia
 */
async function constitucionFirmada(cuerpo) {
  await recargar();
  elementoFirma("revisar", HTMLElement).hidden = true;
  if (cuerpo?.constituido === true) {
    pintarResultado(true, "Órgano constituido", [
      "Con tu firma ya han firmado todos. La constitución es la entrada 0 del registro del órgano, y la instancia la ha sellado.",
      "Ya se pueden abrir asuntos: escribe abajo el identificador del asunto.",
    ]);
    avisar("El órgano está constituido.");
    return;
  }
  const faltan = Array.isArray(cuerpo?.faltan) ? cuerpo.faltan.map(String) : [];
  pintarResultado(true, "Firma registrada", [
    `La instancia guarda tu firma con el borrador. Faltan: ${faltan.join(", ")}. El órgano queda constituido con la última.`,
  ]);
  avisar("Tu firma de la constitución está guardada.");
}

async function firmar() {
  if (!preparado) throw new Error("prepara antes el acto");
  if (preparado.accion === "borrador") {
    await subirBorrador(preparado.acto);
    return;
  }
  const { accion, acto, miembro, huella, rpId, origen, passkeys } = preparado;
  avisar("Esperando a tu passkey…");
  let credencial;
  try {
    credencial = await navigator.credentials.get({ publicKey: peticionDeFirma(huella, rpId, passkeys) });
  } catch (e) {
    throw new Error(mensajeDePasskey(e));
  }
  if (!(credencial instanceof PublicKeyCredential)) throw new Error("la passkey no ha respondido");
  const firma = firmaDe(/** @type {any} */ (credencial), huella, origen);
  avisar("Enviando la firma…");
  const constitucion = accion === "constitucion";
  const respuesta = await fetch(constitucion ? rutaOrgano("constitucion/firmas") : rutaApi("actos"), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(constitucion ? { miembro, firma } : { acto, firma }),
  });
  const cuerpo = await respuesta.json().catch(() => null);
  if (!respuesta.ok) {
    pintarRechazo(respuesta, cuerpo, "No registrado");
    avisar(constitucion ? "La instancia no ha guardado tu firma." : "La instancia no ha registrado el acto.");
    return;
  }
  preparado = null;
  if (constitucion) {
    await constitucionFirmada(cuerpo);
    return;
  }
  const recibo = cuerpo?.recibo ?? null;
  const guardado = recibo ? guardarRecibo(recibo) : false;
  avisar("Comprobando el registro…");
  await comprobarRegistro(huella, recibo, guardado, typeof cuerpo?.error_recibo === "string" ? cuerpo.error_recibo : "");
}

/**
 * Lee la exportación otra vez, la verifica aquí con el registro del órgano y
 * el recibo del acto, y busca el acto firmado.
 * @param {HuellaDeActo} huella
 * @param {Json} recibo el recibo que ha dado la instancia, o null
 * @param {boolean} guardado si el recibo ha quedado guardado en el navegador
 * @param {string} errorRecibo por qué la instancia no ha dado recibo
 */
async function comprobarRegistro(huella, recibo, guardado, errorRecibo) {
  const leida = await leerExportacion();
  if (!leida) throw new Error("la instancia ya no da la exportación");
  exportacionActual = leida.json;
  const registro = await leerRegistroOrgano();
  const recibos = registro && recibo ? new TextEncoder().encode(JSON.stringify(ficheroDeRecibos(organo, asunto, [recibo]))) : null;
  const informe = informeDe(verificar, leida.bytes, null, null, registro?.bytes ?? null, recibos);
  const entrada = entradaConHuella(leida.json, nucleoFirma, huella.hex);
  const lineas = [];
  lineas.push(
    entrada
      ? `El registro tiene tu acto en la entrada ${entrada.cabecera.n}, con la huella ${huella.hex}.`
      : `El registro NO tiene ningún acto con la huella ${huella.hex}.`,
  );
  if (!recibo) {
    lineas.push(`La instancia no te ha dado recibo de este acto${errorRecibo ? `: ${errorRecibo}` : ""}. Sin recibo, solo tu firma prueba que lo enviaste.`);
  } else {
    const comprobado = informe.ok.some((o) => o.startsWith("paso 11, recibo 0:"));
    lineas.push(
      `La instancia te ha dado un recibo de la entrada ${recibo.recibo?.n}, firmado con su clave${comprobado ? ", y coincide con el registro" : ""}. ` +
        (guardado
          ? "Está guardado en este navegador: descárgalo en «Guardar una copia» y guárdalo tú."
          : "Este navegador no deja guardarlo: descárgalo ahora en «Guardar una copia»."),
    );
  }
  lineas.push(
    informe.verifica
      ? `El verificador, aquí, da el registro por bueno: ${informe.ok.length} comprobaciones sin fallos.`
      : `El verificador, aquí, encuentra fallos. El primero: ${informe.fallos[0]}`,
  );
  if (informe.avisos.length) lineas.push(`Avisos: ${informe.avisos.length}. La página de verificación sin conexión los explica.`);
  const bien = Boolean(entrada) && informe.verifica;
  pintarResultado(bien, bien ? "Registrado" : "Revísalo", lineas);
  avisar(bien ? "Tu acto está registrado y el registro verifica." : "Algo no cuadra: descarga la exportación y verifícala sin conexión.");
  pintarAsunto();
  pintarTipos();
  // Ningún acto queda elegido: se esconden sus detalles y la revisión.
  await pintarDetalle();
}

// ---------------------------------------------------------------------------
// Descargas, alta de una passkey y la guía del hash.

/**
 * Baja unos bytes como un fichero, sin salir de la página.
 * @param {Uint8Array} bytes
 * @param {string} nombre
 * @param {string} tipo
 */
function descargar(bytes, nombre, tipo) {
  const url = URL.createObjectURL(new Blob([/** @type {BlobPart} */ (bytes)], { type: tipo }));
  const enlace = /** @type {HTMLAnchorElement} */ (crear("a"));
  enlace.href = url;
  enlace.download = nombre;
  document.body.append(enlace);
  enlace.click();
  enlace.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

async function descargarExportacion() {
  const leida = await leerExportacion();
  if (!leida) throw new Error("el asunto no está abierto");
  descargar(leida.bytes, `${organo}-${asunto}-exportacion.json`, "application/json");
  avisar("Exportación descargada. Ábrela con la página de verificación sin conexión.");
}

async function descargarActa() {
  const acta = await leerActa();
  if (!acta) throw new Error("todavía no hay acta");
  descargar(acta.bytes, `${organo}-${asunto}-acta.txt`, "text/plain");
  avisar("Acta descargada.");
}

function descargarRecibos() {
  const lista = recibosGuardados();
  if (lista.length === 0) throw new Error("este navegador no tiene recibos de este asunto");
  const fichero = ficheroDeRecibos(organo, asunto, lista);
  descargar(new TextEncoder().encode(JSON.stringify(fichero, null, 2)), `${organo}-${asunto}-recibos.json`, "application/json");
  avisar(`Recibos descargados: ${lista.length}. Guárdalos: prueban que la instancia aceptó tus actos.`);
}

async function descargarOrgano() {
  const leido = await leerRegistroOrgano();
  if (!leido) throw new Error("el órgano no está constituido");
  descargar(leido.bytes, `${organo}-registro-organo.json`, "application/json");
  avisar("Registro del órgano descargado. Va con la exportación del asunto para verificarla entera.");
}

function irAlAsunto() {
  const elegido = elementoFirma("ir-asunto", HTMLInputElement).value.trim();
  if (!elegido) throw new Error("escribe el identificador del asunto");
  location.search = new URLSearchParams({ organo, asunto: elegido }).toString();
}

async function darDeAlta() {
  const seudonimo = elementoFirma("seudonimo", HTMLInputElement).value.trim();
  if (!seudonimo) throw new Error("escribe tu seudónimo");
  const aleatorio = globalThis.crypto.getRandomValues(new Uint8Array(64));
  const rpId = location.hostname;
  let alta;
  try {
    alta = await navigator.credentials.create({ publicKey: peticionDeAlta(rpId, seudonimo, aleatorio) });
  } catch (e) {
    throw new Error(mensajeDePasskey(e));
  }
  if (!(alta instanceof PublicKeyCredential)) throw new Error("no se ha creado la passkey");
  const envio = envioDeAlta(seudonimo, credencialDe(/** @type {any} */ (alta)));
  const salida = elementoFirma("credencial", HTMLElement);
  salida.textContent = JSON.stringify(envio, null, 2);
  salida.hidden = false;
  elementoFirma("boton-copiar", HTMLButtonElement).hidden = false;
  avisar(`Passkey creada para ${seudonimo} en ${rpId}. Manda lo de abajo a quien prepara la constitución del órgano.`);
}

async function copiarAlta() {
  await navigator.clipboard.writeText(elementoFirma("credencial", HTMLElement).textContent ?? "");
  avisar("Copiado. Pégalo en el mensaje para quien prepara la constitución.");
}

function pintarGuiaHash() {
  const url = `${location.origin}/firmar`;
  elementoFirma("orden-windows", HTMLElement).textContent = `curl.exe -s ${url} -o firmar.html && certutil -hashfile firmar.html SHA256`;
  elementoFirma("orden-macos", HTMLElement).textContent = `curl -s ${url} | shasum -a 256`;
  elementoFirma("orden-linux", HTMLElement).textContent = `curl -s ${url} | sha256sum`;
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
        // El aviso está arriba y el botón puede estar lejos: se lleva la vista a él.
        elementoFirma("estado", HTMLElement).scrollIntoView({ block: "center" });
      } finally {
        boton.disabled = false;
      }
    })();
  });
}

async function empezar() {
  pintarGuiaHash();
  alPulsar("boton-preparar", prepararActo);
  alPulsar("boton-abrir", prepararApertura);
  alPulsar("boton-abrir-pegado", prepararAperturaPegada);
  alPulsar("boton-firmar", firmar);
  alPulsar("boton-alta", darDeAlta);
  alPulsar("boton-copiar", copiarAlta);
  alPulsar("boton-descargar-exportacion", descargarExportacion);
  alPulsar("boton-descargar-acta", descargarActa);
  alPulsar("boton-descargar-recibos", descargarRecibos);
  alPulsar("boton-descargar-organo", descargarOrgano);
  alPulsar("boton-preparar-constitucion", prepararConstitucion);
  alPulsar("boton-constitucion", prepararFirmaDeConstitucion);
  alPulsar("boton-ir", irAlAsunto);
  alPulsar("boton-anadir-miembro", () => {
    if (!organoActual) return;
    elementoFirma("constituir-composicion", HTMLElement).append(filaDeMiembro(organoActual.info));
  });
  elementoFirma("miembro", HTMLSelectElement).addEventListener("change", () => void pintarDetalle());
  try {
    const bytes = bytesDeBase64(elementoFirma("nucleo", HTMLScriptElement).text);
    initSync({ module: await WebAssembly.compile(/** @type {BufferSource} */ (bytes)) });
  } catch (e) {
    avisar(`El núcleo no ha podido arrancar: ${mensajeDe(e)}`);
    return;
  }
  if (!organo) {
    avisar("Falta el órgano en la dirección: …/firmar?organo=…&asunto=…");
    return;
  }
  try {
    await recargar();
    const constituido = Boolean(organoActual?.info.registro_organo);
    avisar(
      !constituido
        ? constitucionActual?.acto
          ? "Listo. Hay un borrador de la constitución: cada miembro lo firma con su passkey."
          : "Listo. El órgano no está constituido: prepara el borrador de la constitución."
        : !asunto
          ? "Listo. El órgano está constituido: escribe el asunto."
          : exportacionActual
            ? "Listo. Elige quién firma y qué."
            : "Listo. El asunto no está abierto: quien lo abre rellena «Abrir el asunto».",
    );
  } catch (e) {
    avisar(`No se ha podido leer el órgano o el asunto: ${mensajeDe(e)}`);
  }
}

void empezar();
