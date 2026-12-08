// @ts-check
// La página que firma con passkey (D31, A7). La sirve la instancia, porque
// WebAuthn ata la firma a su origen, y solo se conecta a ella (CSP
// `connect-src 'self'`). Lee la exportación del asunto, arma el acto con el
// núcleo, lo enseña en una frase y con su huella, pide la firma a la passkey,
// lo envía y vuelve a leer la exportación para verificarla y buscar el acto
// firmado. Si el asunto no está abierto, arma la apertura con un formulario.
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
  aperturaDe,
  aperturaDesdeFormulario,
  armarActo,
  camposDe,
  credencialDe,
  duracionLegible,
  entradaConHuella,
  envioDeAlta,
  fechaDeActo,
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

/** El asunto de la URL: `?organo=…&asunto=…`. */
const parametros = new URLSearchParams(location.search);
const organo = parametros.get("organo") ?? "";
const asunto = parametros.get("asunto") ?? "";

/** @type {Json | null} */
let exportacionActual = null;
/** @type {{ texto: string, sha: string, bytes: Uint8Array } | null} */
let actaActual = null;
/** @type {{ info: InfoOrgano, sha256Reglas: string } | null} */
let organoActual = null;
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
  return { texto: new TextDecoder().decode(bytes), sha: await sha256Hex(bytes), bytes };
}

/**
 * Lo que dice la instancia del órgano, con el SHA-256 de sus reglas calculado
 * aquí, del YAML.
 */
async function leerOrgano() {
  const r = await fetch(`/v1/organos/${encodeURIComponent(organo)}`, { cache: "no-store" });
  const cuerpo = await r.json().catch(() => null);
  if (!r.ok) throw new Error(mensajeDeRechazo(r.status, cuerpo));
  const info = /** @type {InfoOrgano} */ (cuerpo);
  return { info, sha256Reglas: await sha256Hex(new TextEncoder().encode(info.reglas.yaml)) };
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
  const titulo = elementoFirma("titulo-asunto", HTMLElement);
  const datos = elementoFirma("datos-asunto", HTMLElement);
  const miembros = elementoFirma("miembro", HTMLSelectElement);
  elementoFirma("asunto", HTMLElement).hidden = false;
  elementoFirma("abrir", HTMLElement).hidden = Boolean(exp) || !organoActual;
  elementoFirma("preparar", HTMLElement).hidden = !exp;
  elementoFirma("descargas", HTMLElement).hidden = !exp;
  if (!exp) {
    titulo.textContent = `${asunto} (todavía sin abrir)`;
    datos.textContent = `Órgano ${organo}. Para abrirlo, quien lo abre rellena «Abrir el asunto» y lo firma con su passkey.`;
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
  elementoFirma("boton-descargar-acta", HTMLButtonElement).hidden = !ultimaDeTipo(exp, "acta");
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
 * huella. Comprueba antes que la apertura es de esta instancia: si no, la
 * firma no valdría.
 *
 * @param {Json} acto
 * @param {Json} apertura
 */
function mostrarParaFirmar(acto, apertura) {
  const { origen, rpId } = instanciaDe(apertura);
  if (origen !== location.origin) {
    throw new Error(`la apertura es de la instancia ${origen} y esta página está en ${location.origin}: la firma no valdría`);
  }
  const huella = huellaDe(nucleoFirma, acto);
  preparado = { acto, huella, rpId, origen, passkeys: passkeysDe(apertura, acto.miembro) };
  elementoFirma("resumen-acto", HTMLElement).replaceChildren(...resumenDeActo(acto).map((l) => crear("p", l)));
  elementoFirma("acto-json", HTMLElement).textContent = JSON.stringify(acto, null, 2);
  elementoFirma("huella", HTMLElement).textContent = agrupar(huella.hex);
  elementoFirma("revisar", HTMLElement).hidden = false;
  elementoFirma("resultado", HTMLElement).hidden = true;
  avisar("Revisa el acto y su huella. Si es lo que quieres firmar, pulsa «Firmar con mi passkey».");
  elementoFirma("boton-firmar", HTMLButtonElement).focus();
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

/** Los seudónimos de las filas del censo, para elegir quién abre. */
function pintarQuienAbre() {
  const quien = elementoFirma("abrir-quien", HTMLSelectElement);
  const elegido = quien.value;
  const seudonimos = [...document.querySelectorAll("#abrir-censo .seudonimo")]
    .map((e) => (e instanceof HTMLInputElement ? e.value.trim() : ""))
    .filter(Boolean);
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
 * Una fila del censo: lo que ha mandado el miembro, su seudónimo, su cargo y
 * si vota.
 * @param {InfoOrgano} info
 */
function filaDeCenso(info) {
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
  quitar.addEventListener("click", () => {
    fila.remove();
    pintarQuienAbre();
  });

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
        pintarQuienAbre();
      }
    } catch (e) {
      aviso.textContent = mensajeDe(e);
    }
  });
  seudonimo.addEventListener("input", () => {
    seudonimo.dataset["auto"] = "";
    pintarQuienAbre();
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

  const censo = elementoFirma("abrir-censo", HTMLElement);
  censo.replaceChildren(...Array.from({ length: Math.max(1, info.reglas.cargos.length) }, () => filaDeCenso(info)));
  pintarQuienAbre();
}

/** La apertura que da el formulario, lista para revisar y firmar. */
function prepararApertura() {
  if (!organoActual) throw new Error("no se han podido leer las reglas del órgano");
  const filas = [...document.querySelectorAll("#abrir-censo .censo-fila")];
  const censo = filas.map((fila, i) => {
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
  const acto = aperturaDesdeFormulario(
    {
      asunto,
      titulo: elementoFirma("abrir-titulo", HTMLInputElement).value,
      tipoDeAsunto: elementoFirma("abrir-tipo", HTMLSelectElement).value,
      deliberacionHasta: new Date(elementoFirma("abrir-deliberacion", HTMLInputElement).value),
      votacionHasta: new Date(elementoFirma("abrir-votacion", HTMLInputElement).value),
      abre: elementoFirma("abrir-quien", HTMLSelectElement).value,
      censo,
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

async function firmar() {
  if (!preparado) throw new Error("prepara antes el acto");
  const { acto, huella, rpId, origen, passkeys } = preparado;
  avisar("Esperando a tu passkey…");
  let credencial;
  try {
    credencial = await navigator.credentials.get({ publicKey: peticionDeFirma(huella, rpId, passkeys) });
  } catch (e) {
    throw new Error(mensajeDePasskey(e));
  }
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
    const fallos = Array.isArray(cuerpo?.fallos) ? cuerpo.fallos.map(String) : [];
    pintarResultado(false, "No registrado", [mensajeDeRechazo(respuesta.status, cuerpo)], [
      `${respuesta.status}: ${cuerpo?.error ?? "sin motivo"}`,
      ...fallos,
    ]);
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
  avisar(`Passkey creada para ${seudonimo} en ${rpId}. Manda lo de abajo a quien abre el asunto.`);
}

async function copiarAlta() {
  await navigator.clipboard.writeText(elementoFirma("credencial", HTMLElement).textContent ?? "");
  avisar("Copiado. Pégalo en el mensaje para quien abre el asunto.");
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
  alPulsar("boton-anadir-miembro", () => {
    if (!organoActual) return;
    elementoFirma("abrir-censo", HTMLElement).append(filaDeCenso(organoActual.info));
  });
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
    if (!exportacionActual) {
      organoActual = await leerOrgano();
      prepararFormulario();
    }
    pintarAsunto();
    pintarTipos();
    avisar(
      exportacionActual
        ? "Listo. Elige quién firma y qué."
        : "Listo. El asunto no está abierto: quien lo abre rellena «Abrir el asunto».",
    );
  } catch (e) {
    avisar(`No se ha podido leer el asunto: ${mensajeDe(e)}`);
  }
}

void empezar();
