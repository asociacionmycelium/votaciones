// @ts-check
// La página que firma con passkey (D31, A7). La sirve la instancia, porque
// WebAuthn ata la firma a su origen, y solo se conecta a ella (CSP
// `connect-src 'self'`). Lee la exportación del asunto, arma el acto con el
// núcleo, lo enseña en una frase y con su huella, pide la firma a la passkey,
// lo envía y vuelve a leer la exportación para verificarla y buscar el acto
// firmado, y guarda en el navegador el recibo que da la instancia (D17).
//
// Antes de nada, quien la usa entra con su passkey: firma un reto de la
// instancia con su propia etiqueta, que no es nunca la huella de un acto (D34,
// A14). Al entrar, enseña lo nuevo en el registro del órgano desde la última
// visita, que guarda este navegador (A8).
//
// Si el órgano no está constituido, prepara el borrador de la constitución y
// cada miembro lo firma cuando quiere (D33). Si está constituido y el asunto
// no está abierto, arma la apertura con un formulario: cita el registro del
// órgano, y el censo es su composición.
//
// Con el órgano constituido, prepara el alta y la baja de una passkey (D37,
// D38), y quien da fe, los cambios de composición (D42) y la rotación de la
// clave de la instancia (D43). Viajan como un paquete `{acto, firmas}` entre quienes firman, en un
// enlace a esta página con el paquete en el fragmento (D40), y lo envía un
// miembro que ha entrado. Quien ha perdido su única passkey firma su alta con
// la nueva sin entrar, y quien entra en el órgano firma así el cambio de
// composición: solo firma, no envía. Quien ha salido del órgano entra solo
// para los asuntos abiertos en cuyo censo sigue. Lo que da «Crear mi passkey»
// viaja igual. El fragmento no llega a la instancia: al abrir el enlace, la
// página lo lee y lo quita de la dirección.
//
// interfaz/ensamblar.py quita las líneas de import y junta este fichero con el
// pegamento de wasm-bindgen, verificar/verificacion.js y firma.js en un solo
// módulo.
import { initSync, verificar, verificarOrgano, huellaActo, hashEntrada, representados, retoDeSesion } from "votaciones-wasm";
import { bytesDeBase64, informeDe, sha256Hex } from "../verificar/verificacion.js";
import {
  MOTIVOS_DE_BAJA,
  MOTIVOS_DE_ROTACION,
  NOMBRES_DE_MOTIVO,
  NOMBRES_DE_MOTIVO_DE_ROTACION,
  OPCIONES_DE_VOTO,
  QUE_SE_REGISTRA,
  TIPOS_DE_CREDENCIAL,
  actoDeAlta,
  aQuienDarDeBaja,
  actoDeBaja,
  actoDeComposicion,
  actoDeInvitados,
  aQuienesInvita,
  actoDeRotacion,
  actoRegistrado,
  cambiosLegibles,
  cargoQueDaFe,
  cargoQueDaFePorRegistrar,
  claveNuevaSinFirmar,
  nombreDePapel,
  actosQueTocan,
  anadirRecibo,
  aperturaDe,
  aperturaDesdeFormulario,
  armarActo,
  camposDe,
  laSesion,
  enSesion,
  librosParaEnlazar,
  constitucionDesdeFormulario,
  convocaElCargo,
  convocatoriaDesdeFormulario,
  credencialDe,
  cuerpoDeEntrada,
  duracionLegible,
  entradaConHuella,
  enlaceDe,
  envioDeAlta,
  fechaDeActo,
  fechaLegible,
  ficheroDeRecibos,
  firmaDe,
  firmanteDe,
  huellaDe,
  instanciaDe,
  leerEnlace,
  leerEnvioDeAlta,
  leerPaquete,
  mensajeDePasskey,
  mensajeDeRechazo,
  nombreDeOpcion,
  nombreDePasskey,
  novedadesDelRegistro,
  papelesPosibles,
  papelesQueFaltan,
  passkeysDe,
  passkeysEnElAsunto,
  peticionDeAlta,
  peticionDeEntrada,
  peticionDeFirma,
  plazosMinimosDe,
  ponerFirma,
  recordarPasskey,
  resumenDeActo,
  textoDeVersion,
  propuestaDelAsunto,
  seVotaElAsunto,
  pideAcuseElAsunto,
  segundosDeDuracion,
  ultimaDeTipo,
  motivoDeLaRonda,
  filaVacia,
  loQueTeToca,
  papelesDelActaEnElAsunto,
  citaParaElActa,
  reglasParaElAsunto,
  recorridoDelAsunto,
  comoVaElAsunto,
  historiaDelAsunto,
  notaDelVoto,
  notasDeLoRegistrado,
  delegacionDe,
  notasDeLaDelegacion,
  rondaConRepresentados,
  enQuienDelegar,
  porQuienVota,
  notasDeQuienRepresenta,
  tituloDelVotoDelegado,
  notaDeLaOposicion,
  excluidoDeVotar,
  actosPendientes,
  loPendiente,
  loQuePuedeRegistrar,
  notaDelActa,
  papelesPorFirmar,
  quedaHasta,
  esInvitado,
  invitadosParaAbrir,
  notaDeInvitados,
  quienEsEn,
  quienesParticipan,
  fechaCorta,
  LO_QUE_TOCA,
  cargoParaElActaEn,
  inicioDe,
  organosDelInicio,
  organosParaUnaPasskey,
  quienEresEn,
  vistaDelOrgano,
  vistaDeLosAvisos,
  vistaDeLaCuenta,
  finDeLaCuenta,
  admiteSinPasskey,
  miembroLegible,
  miembrosSinPasskey,
  motivosParaNoAbrir,
  quienesEntran,
} from "./firma.js";

/**
 * @typedef {import("./firma.js").Json} Json
 * @typedef {import("./firma.js").HuellaDeActo} HuellaDeActo
 * @typedef {import("./firma.js").ActoDeMiembro} ActoDeMiembro
 * @typedef {import("./firma.js").InfoOrgano} InfoOrgano
 * @typedef {import("./firma.js").PasskeyRecordada} PasskeyRecordada
 * @typedef {import("./firma.js").Paquete} Paquete
 * @typedef {import("./firma.js").Papel} Papel
 * @typedef {import("./firma.js").ClaveDeEnlace} ClaveDeEnlace
 * @typedef {import("./firma.js").QueSeRegistra} QueSeRegistra
 * @typedef {import("./firma.js").Cambio} Cambio
 * @typedef {import("./firma.js").OrganoDelInicio} OrganoDelInicio
 * @typedef {import("./firma.js").FilaDelInicio} FilaDelInicio
 * @typedef {import("./firma.js").OrganoEnElInicio} OrganoEnElInicio
 * @typedef {import("./firma.js").Tramo} Tramo
 * @typedef {{ credencial: string, operador: boolean, metodo?: string, cuenta_enlazada?: boolean,
 *   organos: import("./firma.js").Identidad[],
 *   libros?: string[], instancia?: { organo: string, constituido: boolean }[] }} Sesion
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
  enterado: "Firmar el acuse de lectura del texto",
  voto_delegado: "Votar en nombre de quien delegó en mí",
  delegacion: "Delegar mi voto en otro miembro",
  pegado: "Otro acto (pegar el JSON)",
};

/** El órgano y el asunto de la URL: `?organo=…&asunto=…`. Sin asunto, la
 * página constituye el órgano o, si ya lo está, enseña sus asuntos y quién
 * está (D64, #65). Sin órgano, es el inicio: lo que le toca a quien ha entrado
 * en todos sus órganos. */
const parametros = new URLSearchParams(location.search);
const organo = parametros.get("organo") ?? "";
const asunto = parametros.get("asunto") ?? "";
const enInicio = !organo;

/** Quién ha entrado: `GET /v1/sesion`. @type {Sesion | null} */
let sesionActual = null;
/** @type {Json | null} */
let exportacionActual = null;
/**
 * Las reglas que citó el asunto al abrirse (D48, #41).
 * @type {InfoOrgano["reglas"] | null}
 */
let reglasDelAsuntoActual = null;
/** @type {{ texto: string, sha: string, bytes: Uint8Array } | null} */
let actaActual = null;
/** Para que una pintura de la propuesta que llega tarde no pise a la última. */
let pinturaDeLaPropuesta = 0;
/** @type {{ info: InfoOrgano, sha256Reglas: string } | null} */
let organoActual = null;
/**
 * Cómo va la constitución, si el órgano no está constituido: `GET …/constitucion`.
 * @type {Json | null}
 */
let constitucionActual = null;
/**
 * Los asuntos del órgano, en su vista: con órgano constituido y sin asunto.
 * @type {Pick<OrganoDelInicio, "asuntos" | "detalle" | "error"> | null}
 */
let asuntosDelOrgano = null;
/** Los avisos por correo de quien ha entrado, en la vista del órgano (D65). @type {import("./firma.js").Avisos | null} */
let avisosActuales = null;
/** Con qué se entra en esta instancia, además de la passkey (D66). @type {import("./firma.js").Metodos | null} */
let metodosActuales = null;
/** El registro del órgano, para saber quién dio fe de los invitados al abrir un asunto (D72). @type {Json | null} */
let registroParaAbrir = null;
/** El enlace de D40 que se abrió, para que siga aquí tras ir a entrar con la cuenta. @type {string | null} */
let enlaceAbierto = null;
/**
 * Lo que se va a firmar: un acto del asunto, la firma de un miembro sobre el
 * borrador de la constitución, el borrador mismo, que se sube sin firma, o
 * una firma del alta o la baja de una passkey (`papel`).
 * @typedef {"acto" | "constitucion" | "borrador" | "credencial"} Accion
 * @type {{ accion: Accion, acto: Json, miembro: string, huella: HuellaDeActo, rpId: string, origen: string, passkeys: string[], papel?: Papel | undefined } | null}
 */
let preparado = null;
/** El acto del registro del órgano (D37, D38, D42, D43) o la lista de la sesión (D68) que se está firmando. @type {Paquete | null} */
let paqueteActual = null;
/** Los cambios de composición que prepara quien da fe, en orden (D42). @type {Cambio[]} */
let cambiosActuales = [];
/** Las invitaciones y las retiradas que prepara quien da fe, en orden (D72). @type {import("./firma.js").CambioDeInvitados[]} */
let invitacionesActuales = [];
/** El cargo que da fe por registrar para el que ya se abrió «Cambiar la composición» (D51). @type {string | null} */
let composicionAbiertaPara = null;
/** Los recibos, si el navegador no deja guardarlos. @type {Json[]} */
let recibosEnMemoria = [];
/**
 * Lo que ha llegado en el fragmento de la dirección (D40), hasta que la página
 * sabe qué hacer con ello: lo que da «Crear mi passkey» espera a la sesión.
 * @type {{ clave: ClaveDeEnlace, texto: string } | null}
 */
let llegadoPorEnlace = null;
/** El enlace de «Crear mi passkey», para copiarlo o compartirlo. */
let enlaceDeAlta = "";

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

/**
 * Una petición a la instancia. Si responde 401, la sesión ha caducado: la
 * página vuelve a pedir que se entre.
 * @param {string} ruta
 * @param {RequestInit} [opciones]
 */
async function api(ruta, opciones = {}) {
  const r = await fetch(ruta, { cache: "no-store", ...opciones });
  if (r.status === 401 && sesionActual) {
    sesionActual = null;
    pintarSesion();
  }
  return r;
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
  const r = await api(rutaApi("exportacion"));
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(mensajeDeRechazo(r.status, await r.json().catch(() => null)));
  const bytes = new Uint8Array(await r.arrayBuffer());
  return { json: JSON.parse(new TextDecoder().decode(bytes)), bytes };
}

/**
 * Las reglas que citó el asunto al abrirse (D48, #41), o null si no está
 * abierto o si la instancia no las da (una anterior).
 * @returns {Promise<InfoOrgano["reglas"] | null>}
 */
async function leerReglasDelAsunto() {
  const r = await api(rutaApi("reglas"));
  if (!r.ok) return null;
  const cuerpo = await r.json().catch(() => null);
  return cuerpo?.reglas ?? null;
}

/**
 * Las reglas con las que se trabaja en la página: dentro de un asunto, las
 * suyas; fuera, las del órgano.
 */
function reglasEnUso() {
  return reglasParaElAsunto(organoActual?.info.reglas, reglasDelAsuntoActual);
}

/** Lo que el núcleo ha dicho de cada exportación leída. @type {WeakMap<object, import("./firma.js").Representado[] | null>} */
const representadosLeidos = new WeakMap();

/**
 * A quién se representa en la última ronda, según el núcleo (D70, D71), o
 * `null` si no hay nada que preguntarle o no lo puede decir.
 * @param {Json} exp
 * @param {InfoOrgano["reglas"] | undefined} reglas
 */
function representadosDe(exp, reglas) {
  const ronda = exp ? rondaConRepresentados(exp, reglas) : null;
  if (ronda === null) return null;
  let lista = representadosLeidos.get(exp);
  if (lista === undefined) {
    try {
      lista = /** @type {import("./firma.js").Representado[]} */ (JSON.parse(representados(new TextEncoder().encode(JSON.stringify(exp)), ronda)));
    } catch {
      lista = null;
    }
    representadosLeidos.set(exp, lista);
  }
  return lista;
}

/** La delegación de quien ha entrado en el asunto de la página, si delegó. */
function miDelegacion() {
  if (!exportacionActual) return null;
  const reglas = reglasEnUso();
  return delegacionDe(exportacionActual, reglas, quienSoy().yo, representadosDe(exportacionActual, reglas));
}

/** Por quién puede votar quien ha entrado en la votación abierta (D71). */
function misRepresentados() {
  if (!exportacionActual) return [];
  const reglas = reglasEnUso();
  return porQuienVota(exportacionActual, reglas, quienSoy().yo, representadosDe(exportacionActual, reglas));
}

/** El acta del asunto, si la hay, con su SHA-256 calculado aquí. */
async function leerActa() {
  const r = await api(rutaApi("acta"));
  if (!r.ok) return null;
  const bytes = new Uint8Array(await r.arrayBuffer());
  return { texto: new TextDecoder().decode(bytes), sha: await sha256Hex(bytes), bytes };
}

/**
 * Lo que dice la instancia del órgano, con el SHA-256 de sus reglas calculado
 * aquí, del YAML.
 */
async function leerOrgano() {
  const r = await api(rutaOrgano(""));
  const cuerpo = await r.json().catch(() => null);
  if (!r.ok) throw new Error(mensajeDeRechazo(r.status, cuerpo));
  const info = /** @type {InfoOrgano} */ (cuerpo);
  return { info, sha256Reglas: await sha256Hex(new TextEncoder().encode(info.reglas.yaml)) };
}

/** Cómo va la constitución: el borrador, quién ha firmado y quién falta. */
async function leerConstitucion() {
  const r = await api(rutaOrgano("constitucion"));
  const cuerpo = await r.json().catch(() => null);
  if (!r.ok) throw new Error(mensajeDeRechazo(r.status, cuerpo));
  return cuerpo;
}

/**
 * La exportación del registro del órgano (el de la página, si no se dice
 * otro), o null si no está constituido.
 * @param {string} [de]
 * @returns {Promise<{ json: Json, bytes: Uint8Array } | null>}
 */
async function leerRegistroOrgano(de = organo) {
  const r = await api(`/v1/organos/${encodeURIComponent(de)}/registro`);
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(mensajeDeRechazo(r.status, await r.json().catch(() => null)));
  const bytes = new Uint8Array(await r.arrayBuffer());
  return { json: JSON.parse(new TextDecoder().decode(bytes)), bytes };
}

/** Lee otra vez el órgano, su constitución y el asunto, y lo pinta todo. */
async function recargar() {
  organoActual = await leerOrgano();
  constitucionActual = estaConstituido() ? null : await leerConstitucion();
  exportacionActual = asunto ? ((await leerExportacion())?.json ?? null) : null;
  reglasDelAsuntoActual = exportacionActual ? await leerReglasDelAsunto() : null;
  asuntosDelOrgano =
    !asunto && estaConstituido()
      ? await leerAsuntosDe(organo).catch((e) => ({ error: mensajeDe(e) }))
      : null;
  avisosActuales = !asunto && estaConstituido() && miMiembro() ? await leerAvisos() : null;
  if (asunto && !exportacionActual && organoActual.info.registro_organo) {
    const hayInvitados = organoActual.info.reglas.invitados && organoActual.info.registro_organo.invitados?.length;
    registroParaAbrir = hayInvitados && miMiembro() ? ((await leerRegistroOrgano())?.json ?? null) : null;
    prepararFormulario();
  }
  pintarConstitucion();
  pintarAsunto();
  pintarOrgano();
  pintarAvisos();
  pintarSesionDelAsunto();
  pintarTipos();
  pintarPasskeys();
  pintarTeToca();
}

// ---------------------------------------------------------------------------
// La sesión (D34) y lo nuevo desde la última visita (A8).

/** El seudónimo de quien ha entrado en este órgano o, dentro de un asunto, en él; o "". */
function miMiembro() {
  return quienEsEn(sesionActual, organo, asunto)?.miembro ?? "";
}

/**
 * Los asuntos abiertos en los que está quien ha entrado y no es miembro del
 * órgano: como quien salió (D42) o como votante invitado (D72). Null si no es
 * ninguna de las dos cosas.
 * @param {"salio" | "invitado"} por
 * @returns {string[] | null}
 */
function misAsuntosComo(por) {
  const suyos = (sesionActual?.organos ?? []).filter((o) => o.organo === organo && o[por]);
  return suyos.length ? suyos.flatMap((o) => o.asuntos ?? []) : null;
}

/** Si quien ha entrado no es miembro del órgano y está en alguno de sus asuntos abiertos. */
function soyDeFuera() {
  return misAsuntosComo("salio") !== null || misAsuntosComo("invitado") !== null;
}

/**
 * Si el órgano está constituido. A un votante invitado la instancia no le da
 * el registro del órgano (D72), y eso no quiere decir que no lo esté.
 */
function estaConstituido() {
  return Boolean(organoActual?.info.registro_organo) || misAsuntosComo("invitado") !== null;
}

/** Si ha entrado con su passkey y no con la cuenta de la organización (D66). */
function conPasskey() {
  return sesionActual?.metodo !== "oidc";
}

/** Si esta credencial es la passkey con la que ha entrado. @param {Json} c */
function esLaDeEntrar(c) {
  return conPasskey() && c.id === sesionActual?.credencial;
}

const CLAVE_PASSKEYS = "votaciones/passkeys";
/** El enlace que se guarda, en esta pestaña, mientras se entra con la cuenta. */
const CLAVE_ENLACE = "votaciones/enlace";

/** Las passkeys de esta instancia que recuerda el navegador. @returns {PasskeyRecordada[]} */
function passkeysRecordadas() {
  try {
    const lista = JSON.parse(localStorage.getItem(CLAVE_PASSKEYS) ?? "[]");
    return Array.isArray(lista)
      ? lista.filter((p) => p && typeof p.id === "string" && p.id !== "" && typeof p.miembro === "string")
      : [];
  } catch {
    return [];
  }
}

/**
 * Recuerda una passkey en el navegador: solo su id y el seudónimo, que no
 * dan acceso a nada.
 * @param {PasskeyRecordada} passkey
 */
function recordar(passkey) {
  try {
    localStorage.setItem(CLAVE_PASSKEYS, JSON.stringify(recordarPasskey(passkeysRecordadas(), passkey)));
  } catch {
    // Sin almacenamiento: se entra con una passkey descubrible.
  }
}

/** Las passkeys que se ofrecen para entrar, en el desplegable. */
function pintarPasskeysParaEntrar() {
  const quien = elementoFirma("entrar-con", HTMLSelectElement);
  const otra = /** @type {HTMLOptionElement} */ (crear("option", "Otra passkey de este dispositivo"));
  otra.value = "";
  quien.replaceChildren(
    ...passkeysRecordadas().map((p) => {
      const o = /** @type {HTMLOptionElement} */ (crear("option", p.miembro || p.id));
      o.value = p.id;
      return o;
    }),
    otra,
  );
}

/** Esconde lo que no se puede ver sin sesión. */
function esconderSinSesion() {
  document.body.classList.remove("en-organo");
  for (const id of ["inicio", "organo-subtitulo", "organo-abiertos", "organo-terminados", "organo-quien", "te-toca", "tu-cargo", "asunto", "constituir", "ir", "abrir", "propuesta", "sesion-asunto", "preparar", "revisar", "descargas", "libro", "novedades", "passkeys"]) {
    elementoFirma(id, HTMLElement).hidden = true;
  }
}

/** Quién ha entrado, o el botón para entrar. */
function pintarSesion() {
  const texto = elementoFirma("sesion-quien", HTMLElement);
  // Quien ha entrado con la cuenta puede entrar además con su passkey (D66).
  elementoFirma("entrar", HTMLElement).hidden = Boolean(sesionActual) && conPasskey();
  if (sesionActual && !conPasskey()) pintarPasskeysParaEntrar();
  pintarCuenta();
  elementoFirma("boton-salir", HTMLButtonElement).hidden = !sesionActual;
  // Quien ha entrado ya tiene passkey: para otra, «Añadir una passkey mía».
  elementoFirma("alta", HTMLDetailsElement).hidden = Boolean(sesionActual);
  pintarLibros();
  if (!sesionActual) {
    texto.textContent = enInicio
      ? "Para ver tus órganos y lo que te toca, entra con tu passkey. Entrar no firma nada."
      : "Para ver el órgano y firmar en él, entra con tu passkey. Entrar no firma nada en el órgano.";
    pintarPasskeysParaEntrar();
    esconderSinSesion();
    return;
  }
  if (enInicio) {
    const seudonimos = [...new Set(sesionActual.organos.map((o) => o.miembro))];
    texto.textContent = [
      seudonimos.length ? `Has entrado como ${seudonimos.join(" y ")} en esta instancia.` : sesionActual.operador ? "Has entrado como quien opera la instancia." : "Has entrado, pero tu passkey no es de ningún miembro de un órgano de esta instancia.",
      seudonimos.length && sesionActual.operador ? "También operas la instancia." : "",
    ].filter(Boolean).join(" ");
    elementoFirma("sesion-asuntos", HTMLElement).hidden = true;
    return;
  }
  const yo = miMiembro();
  const salida = misAsuntosComo("salio");
  const invitado = misAsuntosComo("invitado");
  const lista = elementoFirma("sesion-asuntos", HTMLElement);
  lista.hidden = !soyDeFuera();
  lista.replaceChildren(
    ...[...(salida ?? []), ...(invitado ?? [])].map((a) => {
      const li = crear("li");
      const enlace = /** @type {HTMLAnchorElement} */ (crear("a", a));
      enlace.href = `/firmar?organo=${encodeURIComponent(organo)}&asunto=${encodeURIComponent(a)}`;
      li.append(enlace);
      return li;
    }),
  );
  const partes = [];
  if (yo && invitado) {
    partes.push(
      salida
        ? `Has entrado como ${yo} en el órgano ${organo}, del que ya has salido. Sigues en estos asuntos abiertos, en el censo o como votante invitado:`
        : `Has entrado como ${yo} en el órgano ${organo}, como votante invitado. Participas en estos asuntos abiertos:`,
    );
  } else if (yo && salida) {
    partes.push(`Has entrado como ${yo} en el órgano ${organo}, del que ya has salido. Sigues en el censo de estos asuntos abiertos, y en ellos votas y firmas:`);
  } else if (yo) partes.push(`Has entrado como ${yo} en el órgano ${organo}.`);
  else if (sesionActual.operador) {
    partes.push("Has entrado como quien opera la instancia.");
  } else partes.push(`Has entrado, pero tu passkey no es de ningún miembro del órgano ${organo}.`);
  if (yo && sesionActual.operador) partes.push("También operas la instancia.");
  texto.textContent = partes.join(" ");
}

/**
 * Quien ha entrado en el órgano: su cargo y si vota, de la composición
 * vigente o del borrador de la constitución; y si le falta firmar este.
 */
function quienSoy() {
  const yo = miMiembro();
  const pos = organoActual?.info.registro_organo ?? null;
  // Dentro de un asunto, el cargo y el voto son los de su censo: quien ha
  // cambiado de cargo o ha salido después de abrirlo sigue con los de
  // entonces (D42).
  const censo = exportacionActual ? quienesParticipan(exportacionActual) : null;
  /** @type {Json[]} */
  const composicion = censo ?? pos?.composicion ?? constitucionActual?.acto?.composicion ?? [];
  const yoEn = composicion.find((m) => m?.miembro === yo);
  const faltan = Array.isArray(constitucionActual?.faltan) ? constitucionActual.faltan.map(String) : [];
  return { yo, cargo: yoEn?.cargo ?? null, vota: yoEn ? yoEn.voto !== false : false, constituido: estaConstituido(), faltaMiFirma: faltan.includes(yo) };
}

/**
 * «Lo que te toca»: lo de quien ha entrado, antes que nada (#25). En la vista
 * del órgano, solo lo que el órgano espera ya: lo que hace siempre va detrás
 * de los asuntos, en «Qué hace tu cargo» (#81).
 */
function pintarTeToca() {
  const seccion = elementoFirma("te-toca", HTMLElement);
  const tuCargo = elementoFirma("tu-cargo", HTMLElement);
  tuCargo.hidden = true;
  if (!sesionActual || !organoActual) {
    seccion.hidden = true;
    return;
  }
  const { yo, cargo, vota, constituido, faltaMiFirma } = quienSoy();
  const reglas = reglasEnUso() ?? organoActual.info.reglas;
  // Dentro de un asunto, lo que se es en él.
  const enEste = exportacionActual ? quienEsEn(sesionActual, organo, asunto) : null;
  const salio = enEste && !enEste.salio ? null : misAsuntosComo("salio");
  const invitado = enEste && !enEste.invitado ? null : misAsuntosComo("invitado");
  const datos = {
    miembro: yo,
    cargo,
    vota,
    operador: sesionActual.operador,
    reglas,
    constituido,
    faltaMiFirma,
    salio,
    invitado,
    claveNueva: claveNuevaSinFirmar(organoActual.info),
    seVota: exportacionActual ? seVotaElAsunto(exportacionActual, reglas) : true,
    acuse: exportacionActual ? pideAcuseElAsunto(exportacionActual, reglas) : false,
    convoca: convocaElCargo(cargo, reglas),
    daFe: cargoQueDaFe(organoActual.info),
    daFeNuevo: cargoQueDaFePorRegistrar(organoActual.info),
  };
  const enElOrgano = constituido && !asunto;
  const lineas = loQueTeToca({ ...datos, parte: enElOrgano ? "ahora" : "todo" });
  if (enElOrgano) {
    const siempre = loQueTeToca({ ...datos, parte: "siempre" });
    tuCargo.hidden = siempre.length === 0;
    elementoFirma("tu-cargo-titulo", HTMLElement).textContent = yo && !salio && !invitado ? "Qué hace tu cargo" : "Qué haces en el órgano";
    elementoFirma("tu-cargo-lista", HTMLElement).replaceChildren(...siempre.map((l) => crear("li", l)));
  }
  seccion.hidden = lineas.length === 0;
  elementoFirma("te-toca-lista", HTMLElement).replaceChildren(...lineas.map((l) => crear("li", l)));
}

/**
 * Quién ha entrado, según la instancia, o null si no hay sesión.
 * @returns {Promise<Sesion | null>}
 */
async function leerSesion() {
  const r = await fetch("/v1/sesion", { cache: "no-store" });
  if (r.status === 401) return null;
  const cuerpo = await r.json().catch(() => null);
  if (!r.ok) throw new Error(mensajeDeRechazo(r.status, cuerpo));
  return /** @type {Sesion} */ (cuerpo);
}

/**
 * Usa la passkey sobre un reto nuevo de la instancia: lo que se envía para
 * entrar y para enlazar la cuenta (D34, D66). No es la firma de ningún acto.
 * @param {string} elegida el id de la passkey, o "" para cualquiera
 */
async function usarPasskey(elegida) {
  avisar("Pidiendo un reto a la instancia…");
  const r = await api("/v1/sesion/reto", { method: "POST" });
  const c = await r.json().catch(() => null);
  if (!r.ok) throw new Error(mensajeDeRechazo(r.status, c));
  const nonce = String(c?.nonce ?? "");
  const reto = retoDeSesion(nonce);
  avisar("Esperando a tu passkey…");
  let asercion;
  try {
    asercion = await navigator.credentials.get({ publicKey: peticionDeEntrada(reto, location.hostname, elegida ? [elegida] : []) });
  } catch (e) {
    throw new Error(mensajeDePasskey(e));
  }
  if (!(asercion instanceof PublicKeyCredential)) throw new Error("la passkey no ha respondido");
  return cuerpoDeEntrada(/** @type {any} */ (asercion), nonce, reto, location.origin);
}

/** Entra con la passkey: un reto de la instancia, su firma y la cookie. */
async function entrar() {
  const cuerpo = await usarPasskey(elementoFirma("entrar-con", HTMLSelectElement).value);
  const respuesta = await api("/v1/sesion", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(cuerpo),
  });
  const quien = await respuesta.json().catch(() => null);
  if (!respuesta.ok) throw new Error(mensajeDeRechazo(respuesta.status, quien));
  sesionActual = /** @type {Sesion} */ (quien);
  const anterior = passkeysRecordadas().find((p) => p.id === cuerpo.credencial);
  const seudonimo = miMiembro() || (enInicio && sesionActual.organos.length === 1 ? sesionActual.organos[0].miembro : "");
  recordar({ id: cuerpo.credencial, miembro: seudonimo || anterior?.miembro || (sesionActual.operador ? "quien opera" : "") });
  pintarSesion();
  await (enInicio ? cargarInicio() : cargar());
}

/** La entrada con la cuenta de la organización y su enlace (D66). */
function pintarCuenta() {
  const nombre = metodosActuales?.oidc?.nombre;
  const boton = elementoFirma("boton-cuenta-entrar", HTMLButtonElement);
  boton.hidden = Boolean(sesionActual) || !nombre;
  boton.textContent = `Entrar con ${nombre ?? ""}`;
  const vista = sesionActual ? vistaDeLaCuenta(sesionActual, metodosActuales) : null;
  const metodo = elementoFirma("sesion-metodo", HTMLElement);
  metodo.hidden = !vista?.metodo;
  metodo.textContent = vista?.metodo ?? "";
  // Dentro de un asunto no: se enlaza desde el inicio o desde el órgano.
  elementoFirma("cuenta", HTMLDetailsElement).hidden = !vista?.titulo || Boolean(asunto);
  elementoFirma("cuenta-titulo", HTMLElement).textContent = vista?.titulo ?? "";
  elementoFirma("cuenta-estado", HTMLElement).textContent = vista?.estado ?? "";
  elementoFirma("boton-cuenta-enlazar", HTMLButtonElement).hidden = !vista?.enlazar;
  elementoFirma("boton-cuenta-quitar", HTMLButtonElement).hidden = !vista?.quitar;
}

/**
 * Con qué se entra, además de la passkey. Si no se puede leer, solo con ella.
 * @returns {Promise<import("./firma.js").Metodos | null>}
 */
async function leerMetodos() {
  try {
    const r = await fetch("/v1/sesion/metodos", { cache: "no-store" });
    return r.ok ? await r.json() : null;
  } catch {
    return null;
  }
}

/**
 * Va al sitio de las cuentas de la organización, para entrar o para enlazar
 * la cuenta. La instancia sabe a qué órgano y asunto se vuelve; lo que llegó
 * detrás de «#» no sale de esta pestaña (D40).
 * @param {string} ruta
 * @param {object} [asercion] al enlazar, la passkey usada ahora
 */
async function irALaCuenta(ruta, asercion = {}) {
  avisar("Pidiendo la dirección a la instancia…");
  const r = await api(ruta, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ ...asercion, organo, asunto }),
  });
  const cuerpo = await r.json().catch(() => null);
  if (!r.ok) throw new Error(mensajeDeRechazo(r.status, cuerpo));
  try {
    // Con sesión, lo que ya está en su sitio no se trae otra vez.
    const enlace = sesionActual ? llegadoPorEnlace?.texto : enlaceAbierto;
    if (enlace) sessionStorage.setItem(CLAVE_ENLACE, enlace);
  } catch {
    // Sin almacenamiento, hay que volver a abrir el enlace al volver.
  }
  avisar("Te llevamos a entrar con tu cuenta…");
  location.assign(String(cuerpo?.ir));
}

/** Enlaza la cuenta: pide usar otra vez la passkey con la que se ha entrado. */
async function enlazarCuenta() {
  await irALaCuenta("/v1/sesion/oidc/enlace", await usarPasskey(sesionActual?.credencial ?? ""));
}

async function quitarCuenta() {
  const r = await api("/v1/sesion/oidc/enlace", { method: "DELETE" });
  if (!r.ok) throw new Error(mensajeDeRechazo(r.status, await r.json().catch(() => null)));
  sesionActual = await leerSesion();
  pintarSesion();
  avisar("Enlace quitado: ya no se entra con esa cuenta, y sus sesiones abiertas se han cerrado.");
}

/**
 * Lo que deja la vuelta desde el sitio de las cuentas: cómo acabó, en
 * `?oidc=…`, que se quita de la dirección, y el enlace que se había abierto.
 * @returns {string | null}
 */
function leerVuelta() {
  const fin = parametros.get("oidc");
  if (fin === null) return null;
  parametros.delete("oidc");
  const resto = parametros.toString();
  history.replaceState(history.state, "", location.pathname + (resto ? `?${resto}` : "") + location.hash);
  try {
    const guardado = sessionStorage.getItem(CLAVE_ENLACE);
    sessionStorage.removeItem(CLAVE_ENLACE);
    if (guardado) guardarLoLlegado(guardado);
  } catch {
    // Sin almacenamiento no hay enlace que recuperar.
  }
  return finDeLaCuenta(fin);
}

async function salir() {
  await api("/v1/sesion", { method: "DELETE" });
  sesionActual = null;
  preparado = null;
  if (enInicio) {
    elementoFirma("titulo-asunto", HTMLElement).textContent = "Votaciones";
    elementoFirma("inicio-subtitulo", HTMLElement).hidden = true;
  }
  pintarSesion();
  elementoFirma("resultado", HTMLElement).hidden = true;
  avisar(metodosActuales?.oidc ? "Has salido de esta instancia. Si el dispositivo no es tuyo, cierra también la sesión de tu cuenta de la organización." : "Has salido. Para volver, entra con tu passkey.");
}

/**
 * Lo nuevo en el registro del órgano desde la última visita de quien ha
 * entrado. La última visita la guarda este navegador, no la instancia, que
 * podría mentir sobre ella (A8).
 */
async function pintarNovedades() {
  const seccion = elementoFirma("novedades", HTMLElement);
  const registro = sesionActual && organoActual?.info.registro_organo ? await leerRegistroOrgano() : null;
  if (!registro || !sesionActual) {
    seccion.hidden = true;
    return;
  }
  const { intro, lineas } = novedadesDe(organo, registro.json);
  elementoFirma("novedades-intro", HTMLElement).textContent = intro;
  elementoFirma("novedades-lista", HTMLElement).replaceChildren(...lineas.map((l) => crear("li", l)));
  seccion.hidden = false;
}

/**
 * Lo nuevo en el registro de un órgano desde la última visita de quien ha
 * entrado, y apunta que lo ha visto. La última visita es de este navegador
 * y de cada órgano: la comparten el inicio y la página del órgano.
 * @param {string} de el órgano
 * @param {Json} registro su exportación
 * @returns {{ intro: string, lineas: string[], primera: boolean }}
 */
function novedadesDe(de, registro) {
  const clave = `votaciones/visto/${de}/${sesionActual?.credencial ?? ""}`;
  let vista = null;
  try {
    const guardada = localStorage.getItem(clave);
    vista = guardada === null ? null : Number(guardada);
  } catch {
    // Sin almacenamiento: cada visita es la primera.
  }
  const { lineas, ultima } = novedadesDelRegistro(registro, vista);
  const total = ultima + 1;
  const intro =
    vista === null
      ? `Es tu primera visita desde este navegador. El registro del órgano tiene ${total === 1 ? "una entrada" : `${total} entradas`}:`
      : lineas.length === 0
        ? "No hay nada nuevo en el registro del órgano desde tu última visita."
        : lineas.length === 1
          ? "Hay una entrada nueva en el registro del órgano desde tu última visita:"
          : `Hay ${lineas.length} entradas nuevas en el registro del órgano desde tu última visita:`;
  try {
    localStorage.setItem(clave, String(ultima));
  } catch {
    // Sin almacenamiento: no se recuerda.
  }
  return { intro, lineas, primera: vista === null };
}

/** La propuesta manual, de quien opera (D27, D34). */
async function enviarPropuesta() {
  const caja = elementoFirma("propuesta-texto", HTMLTextAreaElement);
  const texto = caja.value.trim();
  if (!texto) throw new Error("escribe el texto de la propuesta");
  avisar("Enviando la propuesta…");
  const respuesta = await api(rutaApi("propuesta"), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ texto }),
  });
  const cuerpo = await respuesta.json().catch(() => null);
  if (!respuesta.ok) {
    pintarRechazo(respuesta, cuerpo, "No enviada");
    avisar("La instancia no ha registrado la propuesta.");
    return;
  }
  caja.value = "";
  await recargar();
  pintarResultado(true, "Propuesta registrada", [
    `La propuesta está en la entrada ${cuerpo?.cabecera?.n} del asunto, con el origen «manual». La votación se abre sobre la última versión.`,
  ]);
  avisar("Propuesta registrada.");
}

// ---------------------------------------------------------------------------
// La sesión (D23, D27, #31): quien convoca la convoca y abre y cierra su
// votación, o termina el punto si el asunto no se vota (D46).

/** El temporizador que vuelve a pintar la sesión cuando llega su hora. @type {ReturnType<typeof setTimeout> | undefined} */
let horaDeLaSesion;
/**
 * Cuántas convocatorias tenía el asunto cuando se pulsó «Volver a convocar»,
 * o -1. Con una convocatoria nueva registrada, el formulario se esconde.
 */
let reconvocandoTras = -1;

/** Las convocatorias del asunto abierto. */
function convocatoriasDelAsunto() {
  /** @type {Json[]} */
  const entradas = exportacionActual?.entradas ?? [];
  return entradas.filter((e) => e?.cabecera?.tipo === "convocatoria").length;
}

const AVISO_RECONVOCAR =
  "Vuelves a convocar la sesión: la nueva sustituye a la anterior. Las asistencias, salidas y delegaciones firmadas para la anterior no valen para la nueva: cada asistente las vuelve a firmar a la hora nueva.";

/** Lo de la sesión que toca a quien ha entrado, según el momento del asunto. */
function pintarSesionDelAsunto() {
  const seccion = elementoFirma("sesion-asunto", HTMLElement);
  clearTimeout(horaDeLaSesion);
  const reglas = reglasEnUso();
  const s = exportacionActual && enElCenso() ? laSesion(exportacionActual, miMiembro(), quienSoy().cargo, reglas, new Date()) : null;
  const convocatorias = s ? (s.abrir.length ? s.abrir : s.terminar) : [];
  const votacion = Boolean(s && (convocatorias.length || s.cerrar || s.desde));
  const registra = pintarRegistrar();
  seccion.hidden = !registra && (!s || (!s.convocar && !s.reconvocar && !votacion));
  if (!s) return;
  const reconvocando = s.reconvocar && reconvocandoTras === convocatoriasDelAsunto();
  if (!reconvocando) reconvocandoTras = -1;
  elementoFirma("sesion-reconvocar", HTMLElement).hidden = !s.reconvocar || reconvocando;
  elementoFirma("convocar-entrada", HTMLElement).textContent = reconvocando
    ? AVISO_RECONVOCAR
    : "El asunto pasa a sesión. Convócala: cada miembro firmará su asistencia a la hora convocada, y tú abrirás y cerrarás la votación.";
  const convocar = elementoFirma("sesion-convocar", HTMLElement);
  const conFormulario = s.convocar || reconvocando;
  if (conFormulario && convocar.hidden) prepararConvocatoria();
  convocar.hidden = !conFormulario;
  elementoFirma("sesion-votacion", HTMLElement).hidden = !votacion;
  elementoFirma("boton-sesion-abrir", HTMLButtonElement).hidden = s.abrir.length === 0;
  elementoFirma("boton-sesion-cerrar", HTMLButtonElement).hidden = !s.cerrar;
  elementoFirma("boton-sesion-terminar", HTMLButtonElement).hidden = s.terminar.length === 0;
  const select = elementoFirma("sesion-convocatoria", HTMLSelectElement);
  select.replaceChildren(
    ...convocatorias.map((n) => {
      const o = /** @type {HTMLOptionElement} */ (crear("option", n === "primera" ? "Primera convocatoria" : "Segunda convocatoria"));
      o.value = n;
      return o;
    }),
  );
  // Si han llegado las dos horas, la sesión es en segunda convocatoria.
  if (convocatorias.length) select.value = convocatorias[convocatorias.length - 1];
  elementoFirma("sesion-campo-convocatoria", HTMLElement).hidden = convocatorias.length < 2;
  const seVota = seVotaElAsunto(/** @type {Json} */ (exportacionActual), reglas);
  elementoFirma("sesion-estado", HTMLElement).textContent = s.cerrar
    ? "La votación de la sesión está abierta. Ciérrala cuando hayan votado los asistentes: la instancia hace el recuento y escribe el acta."
    : convocatorias.length
      ? seVota
        ? "Es la hora de la sesión. Cuando los asistentes hayan firmado su asistencia, abre la votación."
        : "Es la hora de la sesión. Cuando los asistentes hayan firmado su asistencia, termina el punto: la instancia da cuenta de la última versión del texto y escribe el acta."
      : s.desde
        ? `La sesión está convocada para el ${fechaLegible(s.desde)}. A esa hora podrás ${seVota ? "abrir la votación" : "terminar el punto"} aquí.`
        : "";
  // Cuando llega la hora, la página ofrece lo que toca sin volver a cargarla.
  const falta = s.desde ? Date.parse(s.desde) - Date.now() : Number.NaN;
  if (falta > 0 && falta < 2 ** 31 - 1) horaDeLaSesion = setTimeout(pintarSesionDelAsunto, falta + 1000);
}

/** Lo que puede registrar en la sesión quien ha entrado (D68), o null. */
function loQueRegistro() {
  if (!exportacionActual || !enElCenso()) return null;
  return loQuePuedeRegistrar(exportacionActual, miMiembro(), reglasEnUso(), organoActual?.info.registro_organo);
}

/** Lo que se registra, para quien lo elige. @type {Record<QueSeRegistra, string>} */
const NOMBRES_DE_LO_QUE_SE_REGISTRA = {
  asistencia: "que asisten a la sesión",
  retirada: "que se han ido de la sesión",
  conflicto: "que tienen un conflicto de intereses",
  voto: "lo que han votado",
};

/** @param {HTMLSelectElement} select @param {[string, string][]} opciones el valor y su texto */
function ponerOpciones(select, opciones) {
  const elegido = select.value;
  select.replaceChildren(
    ...opciones.map(([valor, texto]) => {
      const o = /** @type {HTMLOptionElement} */ (crear("option", texto));
      o.value = valor;
      return o;
    }),
  );
  if (opciones.some(([valor]) => valor === elegido)) select.value = elegido;
}

/**
 * «Registrar lo de quien no firma» (D68): solo para el cargo que registra, en
 * una sesión presencial o mixta. Dice si se enseña.
 * @returns {boolean}
 */
function pintarRegistrar() {
  const puede = loQueRegistro();
  elementoFirma("sesion-registrar", HTMLElement).hidden = !puede;
  if (!puede) return false;
  const motivo = elementoFirma("registrar-motivo", HTMLElement);
  motivo.textContent = puede.motivo ?? "";
  motivo.hidden = puede.motivo === null;
  elementoFirma("registrar-formulario", HTMLElement).hidden = puede.motivo !== null;
  if (puede.motivo !== null) return true;
  const elegido = radioElegido("registrar-que");
  // Los votos, solo con la votación abierta; lo demás, mientras dure la sesión.
  const ofrecidos = QUE_SE_REGISTRA.filter((q) => puede.de[q].length > 0);
  const que = ofrecidos.find((q) => q === elegido) ?? (ofrecidos.includes("voto") ? "voto" : ofrecidos[0]);
  elementoFirma("registrar-que", HTMLElement).replaceChildren(
    ...ofrecidos.map((q) => {
      const etiqueta = crear("label");
      const radio = /** @type {HTMLInputElement} */ (crear("input"));
      radio.type = "radio";
      radio.name = "registrar-que";
      radio.value = q;
      radio.checked = q === que;
      radio.addEventListener("change", pintarListaDeRegistrar);
      etiqueta.append(radio, ` ${NOMBRES_DE_LO_QUE_SE_REGISTRA[q]}`);
      return etiqueta;
    }),
  );
  ponerOpciones(
    elementoFirma("registrar-medio", HTMLSelectElement),
    puede.medios.map((m) => [m, m === "papel" ? "en papel" : m === "mano_alzada" ? "a mano alzada" : m]),
  );
  ponerOpciones(
    elementoFirma("registrar-confirma", HTMLSelectElement),
    puede.confirman.map((c) => [c.miembro, c.miembro]),
  );
  pintarListaDeRegistrar();
  return true;
}

/** Los miembros de los que se puede registrar lo elegido: una casilla cada uno o, con votos, su opción. */
function pintarListaDeRegistrar() {
  const puede = loQueRegistro();
  if (!puede) return;
  const que = QUE_SE_REGISTRA.find((q) => q === radioElegido("registrar-que"));
  const confirma = elementoFirma("registrar-confirma", HTMLSelectElement).value;
  // Nadie registra lo suyo: ni quien prepara la lista ni quien la confirma.
  const miembros = que ? puede.de[que].filter((m) => m !== confirma) : [];
  const reglas = reglasEnUso();
  const admitidas = reglas?.voto?.opciones ?? [];
  elementoFirma("registrar-campo-medio", HTMLElement).hidden = que !== "voto";
  elementoFirma("registrar-de", HTMLElement).textContent = que === "voto" ? "Qué ha votado cada uno" : "De quién";
  elementoFirma("registrar-lista", HTMLElement).replaceChildren(
    ...miembros.map((m) => {
      const etiqueta = crear("label");
      if (que === "voto") {
        const select = /** @type {HTMLSelectElement} */ (crear("select"));
        select.dataset["miembro"] = m;
        ponerOpciones(select, [
          ["", "sin registrar"],
          ...OPCIONES_DE_VOTO.filter((o) => admitidas.includes(o)).map((o) => /** @type {[string, string]} */ ([o, nombreDeOpcion(o, reglas)])),
        ]);
        etiqueta.append(`${m}: `, select);
      } else {
        const casilla = /** @type {HTMLInputElement} */ (crear("input"));
        casilla.type = "checkbox";
        casilla.dataset["miembro"] = m;
        etiqueta.append(casilla, ` ${m}`);
      }
      return etiqueta;
    }),
  );
  elementoFirma("registrar-campo-lista", HTMLElement).hidden = miembros.length === 0;
  elementoFirma("boton-registrar", HTMLButtonElement).hidden = miembros.length === 0;
  const nadie = elementoFirma("registrar-nadie", HTMLElement);
  nadie.textContent = miembros.length === 0 ? "Ahora no hay nada que registrar de nadie." : "";
  nadie.hidden = miembros.length > 0;
}

/** La lista de la sesión, para que la firme quien registra (D68). */
function prepararLista() {
  if (!exportacionActual) throw new Error("el asunto no está abierto");
  const que = radioElegido("registrar-que");
  const campos = [...elementoFirma("registrar-lista", HTMLElement).querySelectorAll("[data-miembro]")];
  const votos = campos.flatMap((c) =>
    c instanceof HTMLSelectElement && c.value ? [{ miembro: c.dataset["miembro"] ?? "", opcion: c.value }] : [],
  );
  const miembros = campos.flatMap((c) => (c instanceof HTMLInputElement && c.checked ? [c.dataset["miembro"] ?? ""] : []));
  const acto = actoRegistrado(
    exportacionActual,
    nucleoFirma,
    {
      que: que ?? null,
      confirma: elementoFirma("registrar-confirma", HTMLSelectElement).value,
      medio: elementoFirma("registrar-medio", HTMLSelectElement).value,
      miembros,
      votos,
    },
    miMiembro(),
    reglasEnUso(),
    organoActual?.info.registro_organo,
    fechaDeActo(),
  );
  empezarPaquete({ acto, firmas: [] }, "registra");
}

/** El formulario de la convocatoria, con lo que dicen las reglas del órgano. */
function prepararConvocatoria() {
  const reglas = reglasEnUso()?.convocatoria;
  if (!reglas) return;
  elementoFirma("convocar-forma", HTMLSelectElement).replaceChildren(
    ...reglas.formas.map((f) => {
      const o = /** @type {HTMLOptionElement} */ (crear("option", f === "telematica" ? "telemática" : f === "mixta" ? "mixta (presencial y telemática)" : f));
      o.value = f;
      return o;
    }),
  );
  const antelacion = segundosDeDuracion(reglas.antelacion_minima);
  // Propone la antelación mínima de las reglas, desde unos minutos después:
  // la instancia la cuenta desde que registra la convocatoria.
  const primera = Math.ceil(Date.now() / 60000) * 60000 + 5 * 60000 + antelacion * 1000;
  elementoFirma("convocar-primera", HTMLInputElement).value = valorDeFechaLocal(new Date(primera));
  elementoFirma("convocar-segunda", HTMLInputElement).value = "";
  elementoFirma("convocar-campo-segunda", HTMLElement).hidden = !reglas.segunda;
  elementoFirma("convocar-canales", HTMLElement).replaceChildren(
    ...reglas.canales.map((c) => {
      const etiqueta = crear("label");
      const casilla = /** @type {HTMLInputElement} */ (crear("input"));
      casilla.type = "checkbox";
      casilla.name = "canal";
      casilla.value = c;
      casilla.checked = true;
      etiqueta.append(casilla, ` ${c === "plataforma" ? "la plataforma" : c === "correo_electronico" ? "correo electrónico" : c === "correo_postal" ? "correo postal" : c}`);
      return etiqueta;
    }),
  );
  elementoFirma("convocar-minimos", HTMLElement).textContent =
    `Las reglas del órgano piden al menos ${duracionLegible(antelacion)} de antelación` +
    (reglas.segunda ? `, y la segunda convocatoria, como pronto, ${duracionLegible(segundosDeDuracion(reglas.segunda))} después de la primera` : "") +
    ". Las horas van en la hora de este ordenador. Aquí la convocatoria queda firmada y registrada; la plataforma no la envía por correo: si los canales lo piden, envíala tú.";
}

/** La convocatoria, para revisarla y firmarla. */
function prepararConvocatoriaParaFirmar() {
  if (!organoActual || !exportacionActual) throw new Error("el asunto no está abierto");
  const segunda = elementoFirma("convocar-segunda", HTMLInputElement).value;
  const acto = convocatoriaDesdeFormulario(
    {
      forma: elementoFirma("convocar-forma", HTMLSelectElement).value,
      primera: new Date(elementoFirma("convocar-primera", HTMLInputElement).value),
      segunda: segunda ? new Date(segunda) : null,
      canales: [...document.querySelectorAll('input[name="canal"]:checked')].map((c) => (c instanceof HTMLInputElement ? c.value : "")),
    },
    exportacionActual,
    nucleoFirma,
    organoActual.info,
    miMiembro(),
    new Date(),
  );
  mostrarParaFirmar(acto, aperturaDe(exportacionActual));
  if (convocatoriasDelAsunto() > 0) elementoFirma("resumen-acto", HTMLElement).append(crear("p", AVISO_RECONVOCAR));
}

/** «Volver a convocar»: el formulario de la convocatoria, con su aviso (#34). */
function volverAConvocar() {
  if (!exportacionActual) throw new Error("el asunto no está abierto");
  reconvocandoTras = convocatoriasDelAsunto();
  pintarSesionDelAsunto();
  elementoFirma("sesion-convocar", HTMLElement).scrollIntoView({ block: "start" });
}

/**
 * Pide a la instancia que abra o cierre la votación de la sesión, o que
 * termine el punto (D27, D46). Lo pide quien firmó la convocatoria.
 *
 * @param {"votacion" | "cierre"} ruta
 * @param {boolean} conConvocatoria
 * @param {string} hecho
 */
async function pedirALaSesion(ruta, conConvocatoria, hecho) {
  const cuerpo = conConvocatoria ? { convocatoria: elementoFirma("sesion-convocatoria", HTMLSelectElement).value } : {};
  avisar("Enviando a la instancia…");
  const respuesta = await api(rutaApi(`sesion/${ruta}`), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(cuerpo),
  });
  const r = await respuesta.json().catch(() => null);
  if (!respuesta.ok) {
    pintarRechazo(respuesta, r, "No registrado");
    avisar("La instancia no lo ha registrado.");
    return;
  }
  await recargar();
  pintarResultado(true, hecho, [`Está en la entrada ${r?.cabecera?.n} del asunto.`]);
  avisar(`${hecho}.`);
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
  if (!exp) {
    pinturaDeLaPropuesta++;
    elementoFirma("propuesta-asunto", HTMLElement).hidden = true;
  }
  const constituido = estaConstituido();
  /** Un votante invitado no lee el registro del órgano (D72). */
  const conRegistro = Boolean(organoActual?.info.registro_organo);
  const titulo = elementoFirma("titulo-asunto", HTMLElement);
  const datos = elementoFirma("datos-asunto", HTMLElement);
  const miembros = elementoFirma("miembro", HTMLSelectElement);
  elementoFirma("constituir", HTMLElement).hidden = !organoActual || constituido;
  elementoFirma("asunto", HTMLElement).hidden = !asunto;
  elementoFirma("abrir", HTMLElement).hidden = Boolean(exp) || !asunto || !constituido || !miMiembro() || soyDeFuera();
  elementoFirma("propuesta", HTMLElement).hidden = !exp || !sesionActual?.operador;
  elementoFirma("constituir-nuevo", HTMLDetailsElement).hidden = !sesionActual?.operador;
  elementoFirma("preparar", HTMLElement).hidden = !exp || !enElCenso();
  elementoFirma("descargas", HTMLElement).hidden = !exp && !conRegistro;
  elementoFirma("boton-descargar-exportacion", HTMLButtonElement).hidden = !exp;
  elementoFirma("boton-descargar-acta", HTMLButtonElement).hidden = !exp || !ultimaDeTipo(exp, "acta");
  elementoFirma("boton-descargar-recibos", HTMLButtonElement).hidden = !asunto || recibosGuardados().length === 0;
  elementoFirma("boton-descargar-organo", HTMLButtonElement).hidden = !conRegistro;
  const invitados = exp ? notaDeInvitados(exp) : "";
  elementoFirma("asunto-invitados", HTMLElement).textContent = invitados;
  elementoFirma("asunto-invitados", HTMLElement).hidden = invitados === "";
  document.body.classList.toggle("en-asunto", Boolean(exp));
  pintarMigas();
  pintarRecorrido(exp);
  pintarComoVa(exp);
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
  titulo.textContent = apertura?.asunto_detalle?.titulo ?? asunto;
  const yo = miMiembro();
  datos.replaceChildren(
    `Órgano ${organo}, asunto ${asunto}, por ${enSesion(exp) ? "sesión" : "procedimiento escrito"}.`,
    yo && !enElCenso() ? ` No estás en el censo de este asunto: no firmas en él.` : "",
  );
  elementoFirma("firmas-como", HTMLElement).textContent = enElCenso() ? `Firmas como ${yo}${esInvitado(exp, yo) ? ", votante invitado" : ""}.` : "";
  void pintarPropuesta(exp);
  const elegido = miembros.value;
  miembros.replaceChildren(
    ...quienesParticipan(exp).map((/** @type {Json} */ m) => {
      const o = /** @type {HTMLOptionElement} */ (crear("option", `${m.miembro}${m.cargo ? ` (${m.cargo})` : ""}`));
      o.value = m.miembro;
      return o;
    }),
  );
  // Quien ha entrado firma como sí mismo (D34): la lista queda escondida.
  if (enElCenso()) miembros.value = yo;
  else if (elegido) miembros.value = elegido;
}

/**
 * La vista del órgano (D64, #65): quién eres en él, sus asuntos abiertos con
 * lo que te toca, los terminados con su acta y quién está. Solo con el
 * órgano constituido y sin asunto en la dirección.
 */
function pintarOrgano() {
  const info = organoActual?.info;
  const hay = Boolean(sesionActual && info && estaConstituido() && !asunto);
  document.body.classList.toggle("en-organo", hay);
  for (const id of ["organo-subtitulo", "organo-abiertos", "organo-terminados", "organo-quien", "ir"]) {
    elementoFirma(id, HTMLElement).hidden = true;
  }
  if (!hay || !sesionActual || !info) return;
  const leido = asuntosDelOrgano ?? {};
  const vista = vistaDelOrgano({ sesion: sesionActual, organo: { organo, info, ...leido }, ahora: new Date() });
  elementoFirma("titulo-asunto", HTMLElement).textContent = `Órgano ${organo}`;
  const subtitulo = elementoFirma("organo-subtitulo", HTMLElement);
  subtitulo.textContent = quienEresEn(vista.quien);
  subtitulo.hidden = subtitulo.textContent === "";

  const nada = elementoFirma("organo-abiertos-nada", HTMLElement);
  nada.classList.toggle("error", Boolean(leido.error));
  nada.textContent = leido.error ? `No se han podido leer los asuntos: ${leido.error}` : "No hay ningún asunto abierto.";
  nada.hidden = vista.abiertos.length > 0;
  const abiertos = elementoFirma("organo-abiertos-lista", HTMLElement);
  abiertos.hidden = vista.abiertos.length === 0;
  abiertos.replaceChildren(...vista.abiertos.map((f) => filaDeAsunto(f, false)));
  elementoFirma("organo-abiertos", HTMLElement).hidden = false;

  elementoFirma("ir", HTMLElement).hidden = !vista.puedeAbrir;
  // Con un cambio del cargo que da fe por registrar, la instancia no abre asuntos (D51).
  const daFeNuevo = cargoQueDaFePorRegistrar(info);
  const aviso = elementoFirma("ir-aviso", HTMLElement);
  aviso.hidden = !daFeNuevo;
  aviso.textContent = daFeNuevo
    ? `Ahora no se puede abrir ninguno: las reglas dicen que da fe el cargo «${daFeNuevo}», y falta que quien da fe hasta ahora («${cargoQueDaFe(info)}») registre el cambio.`
    : "";

  elementoFirma("organo-terminados", HTMLElement).hidden = vista.terminados.length === 0;
  elementoFirma("organo-terminados-lista", HTMLElement).replaceChildren(
    ...vista.terminados.map((t) => {
      const li = crear("li", undefined, "con-lado");
      li.dataset.asunto = t.asunto;
      const izquierda = crear("div");
      const que = crear("p", undefined, "que");
      que.append(enlaceA(`«${t.titulo}»`, direccionDe(organo, t.asunto)));
      izquierda.append(que, crear("p", `Asunto ${t.asunto}. ${t.frase}`, "donde"));
      li.append(izquierda);
      if (t.acta) {
        const lado = crear("div", undefined, "lado");
        const acta = enlaceA("Leer el acta", `/v1/organos/${encodeURIComponent(organo)}/asuntos/${encodeURIComponent(t.asunto)}/acta`);
        acta.target = "_blank";
        acta.rel = "noopener";
        lado.append(acta);
        li.append(lado);
      }
      return li;
    }),
  );

  elementoFirma("organo-quien", HTMLElement).hidden = vista.quienEsta.length === 0;
  elementoFirma("organo-quien-lista", HTMLElement).replaceChildren(
    ...vista.quienEsta.map((m) => {
      const fila = crear("tr");
      const nombre = crear("th", `${m.miembro}${m.yo ? " (tú)" : ""}`);
      nombre.setAttribute("scope", "row");
      fila.append(
        nombre,
        crear("td", `${m.cargo}${m.daFe ? " (da fe de las passkeys)" : ""}`),
        crear("td", m.vota ? "Sí" : "No"),
        crear("td", String(m.passkeys)),
      );
      return fila;
    }),
  );
  elementoFirma("organo-invitados", HTMLElement).hidden = vista.invitados.length === 0;
  elementoFirma("organo-invitados-lista", HTMLElement).replaceChildren(
    ...vista.invitados.map((m) => crear("li", `${m.miembro}${m.passkeys === 1 ? "" : ` (${m.passkeys} passkeys)`}`)),
  );
}

/**
 * Los avisos por correo de quien ha entrado (D65). Una instancia anterior no
 * tiene la ruta. Si no se pueden leer, el resto de la página sigue.
 * @returns {Promise<import("./firma.js").Avisos | null>}
 */
async function leerAvisos() {
  try {
    const r = await api(rutaOrgano("avisos"));
    if (r.status === 404) return null;
    const cuerpo = await r.json().catch(() => null);
    return r.ok ? cuerpo : { error: mensajeDeRechazo(r.status, cuerpo) };
  } catch (e) {
    return { error: mensajeDe(e) };
  }
}

function pintarAvisos() {
  const vista = sesionActual ? vistaDeLosAvisos(avisosActuales, miMiembro(), conPasskey()) : null;
  elementoFirma("avisos-correo", HTMLElement).hidden = !vista;
  elementoFirma("avisos-falta", HTMLElement).hidden = !vista?.falta;
  if (!vista) return;
  elementoFirma("avisos-estado", HTMLElement).textContent = vista.estado;
  elementoFirma("avisos-poner", HTMLElement).hidden = !vista.puedePoner;
  elementoFirma("boton-avisos-guardar", HTMLButtonElement).textContent = vista.puedeBorrar ? "Cambiar la dirección" : "Guardar la dirección";
  elementoFirma("boton-avisos-borrar", HTMLButtonElement).hidden = !vista.puedeBorrar;
  const sin = elementoFirma("avisos-sin", HTMLElement);
  sin.textContent = vista.sin;
  sin.hidden = vista.sin === "";
}

/**
 * Cambia la dirección de los avisos y vuelve a pintar la sección.
 * @param {RequestInit} opciones
 * @param {string} hecho
 */
async function cambiarAvisos(opciones, hecho) {
  const r = await api(rutaOrgano("avisos"), opciones);
  const cuerpo = await r.json().catch(() => null);
  if (!r.ok) throw new Error(mensajeDeRechazo(r.status, cuerpo));
  avisosActuales = cuerpo;
  elementoFirma("avisos-direccion", HTMLInputElement).value = "";
  pintarAvisos();
  avisar(hecho);
}

async function guardarDireccion() {
  const direccion = elementoFirma("avisos-direccion", HTMLInputElement).value.trim();
  if (!direccion) throw new Error("escribe tu dirección de correo");
  await cambiarAvisos(
    { method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify({ direccion }) },
    "Dirección guardada. En un par de minutos te llega un correo de prueba: si no llega, mira en el correo no deseado y revisa la dirección.",
  );
}

/** Dónde estás: el órgano y, si lo hay, el asunto. */
function pintarMigas() {
  const migas = elementoFirma("migas", HTMLElement);
  if (!organo) {
    migas.replaceChildren();
    return;
  }
  const inicio = /** @type {HTMLAnchorElement} */ (crear("a", "Inicio"));
  inicio.href = "/firmar";
  const enlace = /** @type {HTMLAnchorElement} */ (crear("a", `Órgano ${organo}`));
  enlace.href = `/firmar?${new URLSearchParams({ organo })}`;
  migas.replaceChildren(inicio, " › ", ...(asunto ? [enlace, ` › Asunto ${asunto}`] : [`Órgano ${organo}`]));
}

/**
 * El recorrido del asunto (D64): cada tramo con su estado, su plazo y, en el
 * de ahora, cuánto queda.
 * @param {Json | null} exp
 */
function pintarRecorrido(exp) {
  const lista = elementoFirma("recorrido-asunto", HTMLElement);
  if (!exp) {
    lista.hidden = true;
    return;
  }
  const reglas = reglasEnUso();
  const ahora = new Date();
  const { tramos } = recorridoDelAsunto(exp, reglas, ahora);
  const quienFirmaElActa = reglas?.acta
    ? `La firma${reglas.acta.visa ? "n" : ""} ${[reglas.acta.levanta, reglas.acta.visa].filter(Boolean).join(" y ")}`
    : "";
  lista.style.setProperty("--tramos", String(tramos.length));
  lista.replaceChildren(
    ...tramos.map((t) => {
      const li = crear("li", undefined, `tramo ${t.estado}`);
      if (t.estado === "ahora") li.setAttribute("aria-current", "step");
      if (t.avance !== null) li.style.setProperty("--avance", `${Math.round(t.avance * 100)}%`);
      else li.classList.add("sin-plazo");
      const queda = t.estado === "ahora" && t.hasta ? quedaHasta(t.hasta, ahora) : "";
      const estado = { hecho: "hecho", ahora: "ahora", falta: "por venir" }[t.estado];
      const cuando =
        t.clave === "reunion"
          ? t.desde
            ? `Convocada para el ${fechaCorta(t.desde)}`
            : t.estado === "ahora"
              ? "Falta convocarla"
              : ""
          : t.clave === "acta"
            ? quienFirmaElActa
            : t.hasta
              ? `Hasta el ${fechaCorta(t.hasta)}`
              : "";
      li.append(
        crear("span", undefined, "barra"),
        crear("span", queda ? `${t.nombre}, ${queda.charAt(0).toLowerCase()}${queda.slice(1)}` : t.nombre, "nombre"),
        crear("span", ` (${estado})`, "solo-lectores"),
        crear("span", cuando, "cuando"),
      );
      return li;
    }),
  );
  lista.hidden = false;
}

/**
 * Cómo va el asunto y lo que ha pasado en él, en palabras.
 * @param {Json | null} exp
 */
function pintarComoVa(exp) {
  const comoVa = elementoFirma("como-va", HTMLElement);
  const historia = elementoFirma("historia", HTMLElement);
  comoVa.hidden = !exp;
  historia.hidden = !exp;
  if (!exp) return;
  elementoFirma("como-va-lista", HTMLElement).replaceChildren(...comoVaElAsunto(exp, reglasEnUso(), representadosDe(exp, reglasEnUso())).map((l) => crear("li", l)));
  elementoFirma("historia-lista", HTMLElement).replaceChildren(
    ...historiaDelAsunto(exp, reglasEnUso()).map(({ fecha, frase }) => {
      const li = crear("li");
      const cuando = /** @type {HTMLTimeElement} */ (crear("time", fechaDeLaHistoria(fecha)));
      cuando.dateTime = fecha;
      li.append(cuando, crear("span", frase));
      return li;
    }),
  );
}

/**
 * Una fecha de «Lo que ha pasado», corta y en la hora de quien mira.
 * @param {string} iso
 */
function fechaDeLaHistoria(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("es-ES", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
}

/**
 * El texto de la propuesta, a la vista en todo el asunto (#57): el que fija la
 * votación o el fin sin votación, o la última versión hasta ahora. Se coteja
 * con su SHA-256, como en el voto.
 * @param {Json} exp
 */
async function pintarPropuesta(exp) {
  const turno = ++pinturaDeLaPropuesta;
  const caja = elementoFirma("propuesta-asunto", HTMLElement);
  const version = elementoFirma("version-propuesta-asunto", HTMLElement);
  const texto = elementoFirma("texto-propuesta-asunto", HTMLElement);
  const seVota = seVotaElAsunto(exp, reglasEnUso());
  const p = propuestaDelAsunto(exp);
  /** @type {[string, string]} */
  let pintado;
  let huella = "";
  if (!p) {
    pintado = [
      seVota
        ? "Todavía no hay texto. Lo envía quien opera la instancia, y sin él la votación no se abre."
        : "Todavía no hay texto. Lo envía quien opera la instancia.",
      "",
    ];
  } else {
    const cual = p.version === null ? "La versión" : `Versión ${p.version}`;
    huella = p.sha256 === null ? "" : ` SHA-256 ${p.sha256}`;
    const que =
      p.fijada === "apertura_votacion"
        ? `${cual}. Es el texto que se vota:`
        : p.fijada === "fin_sin_votacion"
          ? `${cual}. Es el texto del que se da cuenta:`
          : seVota
            ? `${cual}, la última hasta ahora. Se vota la última versión que haya cuando se abra la votación:`
            : `${cual}, la última hasta ahora. Se da cuenta de la última versión que haya cuando termine la deliberación:`;
    const calculado = p.texto === null ? null : await sha256Hex(new TextEncoder().encode(p.texto));
    pintado = [
      que,
      p.texto === null
        ? "El registro no trae el texto de esta versión."
        : calculado === p.sha256
          ? p.texto
          : "El texto del registro no da su SHA-256: no lo des por bueno.",
    ];
  }
  if (turno !== pinturaDeLaPropuesta) return;
  version.replaceChildren(pintado[0], ...(huella ? [crear("span", huella, "huella bloque-huella")] : []));
  texto.textContent = pintado[1];
  texto.hidden = pintado[1] === "";
  caja.hidden = false;
}

/** Si quien ha entrado participa en el asunto: está en su censo o es uno de sus votantes invitados (D72). */
function enElCenso() {
  const yo = miMiembro();
  if (!yo || !exportacionActual) return false;
  return quienesParticipan(exportacionActual).some((m) => m?.miembro === yo);
}

/** El borrador de la constitución, quién ha firmado y quién falta. */
function pintarConstitucion() {
  if (!organoActual || estaConstituido()) return;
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
  const yoFalto = faltan.includes(miMiembro());
  if (yoFalto) quien.value = miMiembro();
  else if (faltan.includes(elegido)) quien.value = elegido;
  // Quien ha entrado firma como sí mismo (D34): la lista queda escondida, y
  // el botón, para quien todavía no ha firmado.
  elementoFirma("constituir-elegir", HTMLElement).hidden = true;
  elementoFirma("boton-constitucion", HTMLButtonElement).hidden = !yoFalto;
  elementoFirma("constituir-como", HTMLElement).textContent = yoFalto
    ? `Firmas como ${miMiembro()}.`
    : miMiembro()
      ? "Ya has firmado la constitución."
      : "";
}

/**
 * El cargo con el que quien ha entrado firma el acta del asunto: el del censo
 * o, si ese no firma el acta y el del registro del órgano de hoy sí, este
 * (D50). Solo decide si la firma del acta va a la vista.
 *
 * @returns {string | null}
 */
function cargoParaElActa() {
  const { yo, cargo } = quienSoy();
  return cargoParaElActaEn(yo, cargo, exportacionActual, organoActual?.info.registro_organo, reglasEnUso());
}

/** Los papeles con los que quien ha entrado firma el acta del asunto (R9, D50). */
function misPapelesDelActa() {
  const censo = exportacionActual ? aperturaDe(exportacionActual)?.censo : null;
  return papelesDelActaEnElAsunto(quienSoy().yo, censo, organoActual?.info.registro_organo, reglasEnUso());
}

/**
 * El bloque de firmar (D64): destacado si queda algo que firmar, con lo más
 * urgente en el título; si no, lo dice, y los actos siguen en «Otros actos».
 * @param {readonly ActoDeMiembro[]} principales
 * @param {readonly ActoDeMiembro[]} cerrados los que ya no puede firmar: el voto que no se repite, el de quien está excluido o el acta ya firmada
 */
function pintarLoQueToca(principales, cerrados) {
  const { yo } = quienSoy();
  const delegacion = miDelegacion();
  const pendientes = exportacionActual ? loPendiente(exportacionActual, principales, yo, delegacion) : [];
  const loPrimero = LO_QUE_TOCA.find(([t]) => pendientes.includes(t));
  const titulo = loPrimero?.[0] === "voto_delegado" ? tituloDelVotoDelegado(misRepresentados(), loPrimero[1]) : loPrimero?.[1];
  // Quien está excluido de votar por un conflicto no ha firmado su voto: no lo cuenta (D69).
  const excluido = Boolean(exportacionActual) && excluidoDeVotar(exportacionActual, reglasEnUso(), yo);
  // Un acta con todas las firmas está cerrada también para quien no la ha firmado.
  const firmados = cerrados.filter((t) => !(t === "voto" && excluido) && actosPendientes(exportacionActual, [t], yo).length === 0);
  // Quien delegó no ha firmado nada de lo que tocaba: vota otro por él (D71).
  const delega = delegacion !== null && delegacion.estado !== "suyo";
  const yaFirmado = principales.length + firmados.length > 0 && pendientes.length === 0 && !delega;
  const nota = exportacionActual
    ? (notaDelVoto(exportacionActual, reglasEnUso(), yo) ?? notaDelActa(exportacionActual, reglasEnUso(), yo, misPapelesDelActa()))
    : null;
  elementoFirma("nota-del-voto", HTMLElement).textContent = nota ?? "";
  elementoFirma("nota-del-voto", HTMLElement).hidden = nota === null;
  const registrado = exportacionActual
    ? [
        ...notasDeLaDelegacion(delegacion, reglasEnUso()),
        ...notasDeQuienRepresenta(exportacionActual, reglasEnUso(), yo, representadosDe(exportacionActual, reglasEnUso())),
        ...notasDeLoRegistrado(exportacionActual, reglasEnUso(), yo),
      ]
    : [];
  elementoFirma("nota-registrado", HTMLElement).replaceChildren(...registrado.map((n) => crear("p", n)));
  elementoFirma("nota-registrado", HTMLElement).hidden = registrado.length === 0;
  elementoFirma("preparar-titulo", HTMLElement).textContent = titulo ?? (yaFirmado ? "Ya has firmado lo que te tocaba" : "Ahora no te toca nada");
  elementoFirma("preparar", HTMLElement).classList.toggle("accion", Boolean(titulo));
  elementoFirma("preparar-nada", HTMLElement).hidden = Boolean(titulo);
}

function pintarTipos() {
  const elegido = tipoElegido();
  const { principales, otros, cerrados } = exportacionActual
    ? actosQueTocan(exportacionActual, cargoParaElActa(), reglasEnUso(), quienSoy().yo, misPapelesDelActa(), representadosDe(exportacionActual, reglasEnUso()))
    : { principales: [], otros: [], cerrados: [] };
  const opcion = (/** @type {string} */ t) => {
    const etiqueta = crear("label");
    const radio = /** @type {HTMLInputElement} */ (crear("input"));
    radio.type = "radio";
    radio.name = "tipo";
    radio.value = t;
    radio.checked = t === elegido;
    radio.addEventListener("change", () => void pintarDetalle());
    etiqueta.append(radio, ` ${NOMBRES_DE_ACTO[/** @type {keyof typeof NOMBRES_DE_ACTO} */ (t)]}`);
    return etiqueta;
  };
  pintarLoQueToca(principales, cerrados);
  elementoFirma("tipos", HTMLElement).replaceChildren(...principales.map(opcion));
  elementoFirma("tipos-otros", HTMLElement).replaceChildren(...[...otros, "pegado"].map(opcion));
  // Si lo elegido está plegado, el pliegue se abre para que se vea.
  if (elegido && !(/** @type {string[]} */ (principales)).includes(elegido)) elementoFirma("tipos-otros-pliegue", HTMLDetailsElement).open = true;
  const opciones = elementoFirma("opciones-voto", HTMLElement);
  // Las opciones que acepta la instancia para el órgano: las de sus reglas.
  // El bloqueo dice cómo cuenta (D57).
  const reglas = reglasEnUso();
  const admitidas = reglas?.voto?.opciones ?? [];
  opciones.replaceChildren(
    ...OPCIONES_DE_VOTO.filter((o) => admitidas.includes(o)).map((o) => {
      const etiqueta = crear("label");
      const radio = /** @type {HTMLInputElement} */ (crear("input"));
      radio.type = "radio";
      radio.name = "opcion";
      radio.value = o;
      etiqueta.append(radio, ` ${nombreDeOpcion(o, reglas)}`);
      return etiqueta;
    }),
  );
}

/**
 * Las opciones de una lista de miembros, con el que ya estaba elegido. Con
 * varios y ninguno elegido, hay que elegir: no se vota ni se delega por defecto.
 * @param {string} id @param {string[]} miembros
 */
function llenarConMiembros(id, miembros) {
  const lista = elementoFirma(id, HTMLSelectElement);
  const antes = lista.value;
  const opcion = (/** @type {string} */ texto, /** @type {string} */ valor) => {
    const o = /** @type {HTMLOptionElement} */ (crear("option", texto));
    o.value = valor;
    return o;
  };
  lista.replaceChildren(...(miembros.length === 1 ? [] : [opcion("Elige a un miembro", "")]), ...miembros.map((m) => opcion(m, m)));
  lista.value = miembros.includes(antes) ? antes : miembros.length === 1 ? miembros[0] : "";
}

/** De quién es el voto que se elige: el propio o el de quien delegó. */
function pintarPorQuien() {
  const de = tipoElegido() === "voto_delegado" ? elementoFirma("votar-por", HTMLSelectElement).value : "";
  elementoFirma("leyenda-voto", HTMLElement).textContent = tipoElegido() !== "voto_delegado" ? "Tu voto" : de ? `El voto de ${de}` : "Su voto";
}

/** Cambia el miembro por el que se vota: su opción se elige de nuevo. */
function cambiarPorQuien() {
  for (const o of document.querySelectorAll('input[name="opcion"]')) if (o instanceof HTMLInputElement) o.checked = false;
  elementoFirma("revisar", HTMLElement).hidden = true;
  preparado = null;
  pintarPorQuien();
}

async function pintarDetalle() {
  const tipo = tipoElegido();
  const voto = elementoFirma("detalle-voto", HTMLElement);
  const acta = elementoFirma("detalle-acta", HTMLElement);
  const votaPorOtro = tipo === "voto_delegado";
  voto.hidden = tipo !== "voto" && !votaPorOtro;
  // Cada voto se elige de nuevo: la opción del voto propio no pasa al de otro.
  for (const o of document.querySelectorAll('input[name="opcion"]')) if (o instanceof HTMLInputElement) o.checked = false;
  elementoFirma("detalle-por-quien", HTMLElement).hidden = !votaPorOtro;
  elementoFirma("detalle-delegacion", HTMLElement).hidden = tipo !== "delegacion";
  if (votaPorOtro) {
    llenarConMiembros("votar-por", misRepresentados().filter((d) => d.motivo === null).map((d) => d.miembro));
  }
  if (tipo === "delegacion" && exportacionActual) {
    llenarConMiembros("delegar-en", enQuienDelegar(exportacionActual, reglasEnUso(), quienSoy().yo));
  }
  pintarPorQuien();
  acta.hidden = tipo !== "firma_acta";
  elementoFirma("detalle-acuse", HTMLElement).hidden = tipo !== "enterado";
  elementoFirma("detalle-pegado", HTMLElement).hidden = tipo !== "pegado";
  const sobreOponerse =
    tipo === "oposicion" && exportacionActual ? notaDeLaOposicion(exportacionActual, reglasEnUso(), quienSoy().yo) : null;
  elementoFirma("detalle-oposicion", HTMLElement).textContent = sobreOponerse ?? "";
  elementoFirma("detalle-oposicion", HTMLElement).hidden = sobreOponerse === null;
  elementoFirma("revisar", HTMLElement).hidden = true;
  preparado = null;
  if ((tipo === "voto" || votaPorOtro) && exportacionActual) {
    const v = ultimaDeTipo(exportacionActual, "apertura_votacion");
    const ronda = elementoFirma("ronda-voto", HTMLElement);
    const texto = elementoFirma("texto-voto", HTMLElement);
    if (!seVotaElAsunto(exportacionActual, reglasEnUso())) {
      ronda.textContent = "En este asunto no se vota: se da cuenta del texto.";
      texto.textContent = "";
    } else if (!v) {
      ronda.textContent = "Todavía no hay ninguna votación abierta.";
      texto.textContent = "";
    } else {
      const motivo = motivoDeLaRonda(exportacionActual);
      const porque =
        motivo === "sin_quorum"
          ? " La ronda anterior no tuvo quórum: se vota otra vez."
          : motivo === "empate"
            ? " La ronda anterior terminó en empate: se vota otra vez."
            : "";
      ronda.textContent = `Ronda ${v.contenido.ronda}.${porque} Votas este texto (SHA-256 ${v.contenido.sha256_texto}):`;
      const t = textoDeVersion(exportacionActual, v.contenido.sha256_texto);
      const sha = t === null ? null : await sha256Hex(new TextEncoder().encode(t));
      texto.textContent =
        t === null ? "El registro no trae el texto de esta versión." : sha === v.contenido.sha256_texto ? t : "El texto del registro no da su SHA-256: no votes.";
    }
  }
  if (tipo === "enterado" && exportacionActual) {
    // El texto de la última versión, que es el que se acusa (D59).
    const v = ultimaDeTipo(exportacionActual, "version_propuesta");
    const version = elementoFirma("version-acuse", HTMLElement);
    const texto = elementoFirma("texto-acuse", HTMLElement);
    if (!pideAcuseElAsunto(exportacionActual, reglasEnUso())) {
      version.textContent = "Las reglas no piden el acuse de lectura en este asunto.";
      texto.textContent = "";
    } else if (!v) {
      version.textContent = "Todavía no hay ningún texto.";
      texto.textContent = "";
    } else {
      version.textContent = `Versión ${v.contenido.version}. Firmas que conoces este texto (SHA-256 ${v.contenido.sha256_texto}):`;
      const t = typeof v.contenido.texto === "string" ? v.contenido.texto : null;
      const sha = t === null ? null : await sha256Hex(new TextEncoder().encode(t));
      texto.textContent =
        t === null ? "El registro no trae el texto de esta versión." : sha === v.contenido.sha256_texto ? t : "El texto del registro no da su SHA-256: no firmes.";
    }
  }
  if (tipo === "firma_acta") {
    // Solo los papeles que las reglas dan al cargo de quien firma (R9), en el
    // censo o en el registro del órgano de hoy (D50): la instancia rechaza los demás.
    // Y de ellos, los que no ha firmado ya.
    const suyos = misPapelesDelActa();
    const papeles = exportacionActual ? papelesPorFirmar(exportacionActual, reglasEnUso(), quienSoy().yo, suyos) : [];
    for (const opcion of document.querySelectorAll('input[name="papel"]')) {
      if (!(opcion instanceof HTMLInputElement)) continue;
      const vale = papeles.some((p) => p === opcion.value);
      opcion.disabled = !vale;
      if (!vale) opcion.checked = false;
      const etiqueta = opcion.closest("label");
      if (etiqueta) etiqueta.hidden = !vale;
      if (vale && papeles.length === 1) opcion.checked = true;
    }
    elementoFirma("sin-papel-acta", HTMLElement).hidden = suyos.length > 0;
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
 * @param {{ passkeys: string[], papel: Papel }} [credencial] en un acto del registro del órgano, con qué passkeys y en qué papel
 */
function mostrarParaFirmar(acto, referencia, accion = "acto", miembro = acto.miembro, credencial = undefined) {
  const { origen, rpId } = instanciaDe(referencia);
  if (origen !== location.origin) {
    throw new Error(`el acto es para la instancia ${origen} y esta página está en ${location.origin}: la firma no valdría`);
  }
  const huella = huellaDe(nucleoFirma, acto);
  // En un asunto abierto, valen las passkeys del censo con las altas y bajas
  // copiadas después (D25); al abrirlo, las del censo de la apertura.
  const enElAsunto = accion === "acto" && exportacionActual && referencia !== acto;
  const passkeys =
    accion === "borrador"
      ? []
      : (credencial?.passkeys ?? (enElAsunto ? passkeysEnElAsunto(exportacionActual, miembro) : passkeysDe(referencia, miembro)));
  preparado = { accion, acto, miembro, huella, rpId, origen, passkeys, papel: credencial?.papel };
  elementoFirma("resumen-acto", HTMLElement).replaceChildren(
    ...(accion === "constitucion" ? [crear("p", `Firmas como ${miembro}.`)] : []),
    ...(credencial ? [crear("p", `Firmas ${nombreDePapel(credencial.papel)} (${miembro}).`)] : []),
    ...resumenDeActo(acto, reglasEnUso()).map((l) => crear("p", l)),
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
  const papel = radioElegido("papel");
  const cita =
    tipo === "firma_acta" && (papel === "levanta" || papel === "visa")
      ? citaParaElActa(papel, miembro, apertura?.censo, organoActual?.info.registro_organo, reglasEnUso())
      : null;
  const enNombreDe = elementoFirma("votar-por", HTMLSelectElement).value;
  const eleccion = {
    opcion: radioElegido("opcion"),
    papel,
    sha256Acta: actaActual?.sha,
    registroOrgano: cita,
    en: elementoFirma("delegar-en", HTMLSelectElement).value,
    enNombreDe,
    delegacion: misRepresentados().find((d) => d.miembro === enNombreDe && d.motivo === null)?.entrada,
  };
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
    ...registro.composicion.map((m) => crear("li", miembroLegible(m))),
  );
  const quien = elementoFirma("abrir-quien", HTMLSelectElement);
  const elegido = quien.value;
  // Quien no tiene passkey no firma: no puede abrirlo (D68).
  const sinPasskey = miembrosSinPasskey(registro.composicion);
  const seudonimos = registro.composicion.map((m) => m.miembro).filter((m) => !sinPasskey.includes(m));
  quien.replaceChildren(
    ...seudonimos.map((s) => {
      const o = /** @type {HTMLOptionElement} */ (crear("option", s));
      o.value = s;
      return o;
    }),
  );
  if (seudonimos.includes(miMiembro())) quien.value = miMiembro();
  else if (seudonimos.includes(elegido)) quien.value = elegido;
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
  envio.placeholder = "https://…/firmar?organo=…#envio=…";
  const etiquetaEnvio = crear("label", "El enlace que ha mandado el miembro al crear su passkey (o el texto)");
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
  linea.append(etiquetaSeudonimo, etiquetaCargo, etiquetaVota);
  if (admiteSinPasskey(info)) {
    // Un miembro sin passkey no manda nada: se escribe su seudónimo (D68).
    const sin = /** @type {HTMLInputElement} */ (crear("input", undefined, "sin-passkey"));
    sin.type = "checkbox";
    const etiquetaSin = crear("label");
    etiquetaSin.append(sin, " No tiene passkey");
    sin.addEventListener("change", () => {
      etiquetaEnvio.hidden = sin.checked;
      aviso.textContent = "";
      nota.hidden = !sin.checked;
    });
    linea.append(etiquetaSin);
  }
  linea.append(quitar);
  const nota = crear("p", "Escribe su seudónimo. No firma la constitución: con su firma, los demás dicen que es miembro.", "dato");
  nota.hidden = true;
  fila.append(etiquetaEnvio, linea, nota, aviso);

  envio.addEventListener("input", () => {
    aviso.textContent = "";
    if (!envio.value.trim()) return;
    try {
      const leido = leerEnvioDeAlta(deEstaInstancia(envio.value));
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

/**
 * Cómo ha elegido abrir el asunto quien lo abre; null si no ha elegido.
 * @type {import("./firma.js").ModalidadDeApertura | null}
 */
let modalidadElegida = null;

/** El formulario de apertura, con lo que dicen las reglas del órgano. */
function prepararFormulario() {
  if (!organoActual) return;
  const { info } = organoActual;
  const tipo = elementoFirma("abrir-tipo", HTMLSelectElement);
  const sePuede = (/** @type {string} */ id) => Object.values(motivosParaNoAbrir(info, id)).includes(null);
  const tipos = Object.entries(info.reglas.tipos_de_asunto).filter(([id]) => sePuede(id));
  tipo.replaceChildren(
    ...tipos.map(([id]) => {
      const o = /** @type {HTMLOptionElement} */ (crear("option", id));
      o.value = id;
      return o;
    }),
  );
  const votable = tipos.find(([id, t]) => t.se_vota && motivosParaNoAbrir(info, id).procedimiento_escrito === null) ?? tipos.find(([, t]) => t.se_vota);
  if (votable) tipo.value = votable[0];
  modalidadElegida = null;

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
  pintarTipoDeApertura();
  pintarCensoDeApertura();
  pintarInvitadosDeApertura();
}

/**
 * Los votantes invitados que se pueden añadir al abrir (D72): dependen del tipo
 * de asunto y de quién lo abre. Los marcados se conservan si se puede.
 */
function pintarInvitadosDeApertura() {
  const fila = elementoFirma("abrir-invitados", HTMLElement);
  const puede = organoActual
    ? invitadosParaAbrir(
        organoActual.info,
        registroParaAbrir,
        elementoFirma("abrir-tipo", HTMLSelectElement).value,
        elementoFirma("abrir-quien", HTMLSelectElement).value,
      )
    : null;
  const marcados = puede ? invitadosMarcados() : [];
  fila.hidden = !puede;
  const lista = elementoFirma("abrir-invitados-lista", HTMLElement);
  if (!puede) {
    lista.replaceChildren();
    return;
  }
  elementoFirma("abrir-invitados-que", HTMLElement).textContent = puede.motivo
    ? `En este asunto podría haber votantes invitados, pero ${puede.motivo}.`
    : `No son miembros del órgano y votan solo en este asunto. Marca a quién añades, ${puede.maximo === 1 ? "uno como máximo" : `${puede.maximo} como máximo`}, o a nadie. Cuentan para el quórum y la mayoría como un miembro con voto, y después de abrirlo no se pueden cambiar.`;
  lista.hidden = puede.motivo !== null;
  lista.replaceChildren(
    ...puede.lista.map(({ miembro, motivo }) => {
      const etiqueta = crear("label");
      const caja = /** @type {HTMLInputElement} */ (crear("input"));
      caja.type = "checkbox";
      caja.name = "abrir-invitado";
      caja.value = miembro;
      caja.disabled = motivo !== null;
      caja.checked = motivo === null && marcados.includes(miembro);
      etiqueta.append(caja, ` ${miembro}${motivo ? `: no se puede, ${motivo}` : ""}`);
      return etiqueta;
    }),
  );
}

/** Los votantes invitados marcados en la apertura. @returns {string[]} */
function invitadosMarcados() {
  return [...document.querySelectorAll('input[name="abrir-invitado"]')].flatMap((e) =>
    e instanceof HTMLInputElement && e.checked && !e.disabled ? [e.value] : [],
  );
}

/** Si el tipo elegido en la apertura se vota (D46). */
function aperturaSeVota() {
  if (!organoActual) return true;
  const elegido = elementoFirma("abrir-tipo", HTMLSelectElement).value;
  return organoActual.info.reglas.tipos_de_asunto[elegido]?.se_vota !== false;
}

/**
 * Lo del formulario de apertura que depende del tipo de asunto: un asunto que
 * no se vota no tiene votación, y se da cuenta de él al acabar la
 * deliberación (D46).
 */
function pintarTipoDeApertura() {
  if (!organoActual) return;
  const { info } = organoActual;
  const seVota = aperturaSeVota();
  const minimos = plazosMinimosDe(info);
  const motivos = motivosParaNoAbrir(info, elementoFirma("abrir-tipo", HTMLSelectElement).value);
  // La que ha elegido quien abre, si vale para este tipo; si no, la primera que vale.
  const enSesion = modalidadElegida && motivos[modalidadElegida] === null ? modalidadElegida === "sesion" : motivos.procedimiento_escrito !== null;
  for (const [id, suya] of /** @type {const} */ ([
    ["abrir-escrito", "procedimiento_escrito"],
    ["abrir-sesion", "sesion"],
  ])) {
    const radio = elementoFirma(id, HTMLInputElement);
    radio.checked = (suya === "sesion") === enSesion;
    radio.disabled = motivos[suya] !== null;
  }
  const motivo = motivos.procedimiento_escrito ?? motivos.sesion;
  elementoFirma("abrir-motivo", HTMLElement).textContent = motivo
    ? `${motivos.procedimiento_escrito ? "No se puede abrir por escrito" : "No se puede abrir en sesión"}: ${motivo}.`
    : "";
  elementoFirma("abrir-motivo", HTMLElement).hidden = !motivo;
  elementoFirma("abrir-plazos", HTMLElement).hidden = enSesion;
  elementoFirma("abrir-campo-votacion", HTMLElement).hidden = !seVota;
  const convocan = (info.reglas.convocatoria?.quien_convoca ?? []).map((c) => `«${c}»`).join(" o ");
  elementoFirma("abrir-modo", HTMLElement).textContent = enSesion
    ? `${seVota ? "Se vota en una reunión" : "No se vota: se da cuenta del texto en una reunión"}. No lleva fechas: las pone la convocatoria, que se hace después, en «La sesión»${convocan ? `. La firma quien tiene el cargo ${convocan}` : ""}.`
    : seVota
      ? "Se decide por procedimiento escrito, sin reunión. Las reglas del órgano dicen qué pasa si alguien se opone."
      : "No se vota: se da cuenta por escrito, sin reunión. Cuando acaba la deliberación, la instancia da cuenta de la última versión del texto. Las reglas del órgano dicen qué pasa si alguien se opone.";
  elementoFirma("abrir-minimos", HTMLElement).textContent = minimos
    ? seVota
      ? `Las reglas del órgano piden al menos ${duracionLegible(minimos.deliberacion)} de deliberación y ${duracionLegible(minimos.votacion)} de votación. Las fechas van en la hora de este ordenador.`
      : `Las reglas del órgano piden al menos ${duracionLegible(minimos.deliberacion)} de deliberación. La fecha va en la hora de este ordenador.`
    : seVota
      ? "Las reglas del órgano no ponen plazos mínimos: elige las dos fechas. Van en la hora de este ordenador."
      : "Las reglas del órgano no ponen plazos mínimos: elige la fecha. Va en la hora de este ordenador.";
}

/**
 * Si en la fila se ha marcado que el miembro no tiene passkey (D68).
 * @param {Element} fila
 */
function filaSinPasskey(fila) {
  const sin = fila.querySelector(".sin-passkey");
  return sin instanceof HTMLInputElement && sin.checked;
}

/**
 * Las filas de la composición que se han rellenado.
 * @returns {import("./firma.js").FilaDeMiembro[]}
 */
function filasDeLaComposicion() {
  const filas = [...document.querySelectorAll("#constituir-composicion .censo-fila")];
  const valor = (/** @type {Element} */ fila, /** @type {string} */ selector) => {
    const e = fila.querySelector(selector);
    return e instanceof HTMLInputElement || e instanceof HTMLTextAreaElement || e instanceof HTMLSelectElement ? e : null;
  };
  // Las filas vacías del todo (la de un cargo sin ocupar) no cuentan (#45).
  const rellenas = filas
    .map((fila, i) => ({ fila, i }))
    .filter(
      ({ fila }) =>
        !filaVacia({
          envio: valor(fila, ".envio")?.value ?? "",
          miembro: valor(fila, ".seudonimo")?.value ?? "",
          cargo: valor(fila, ".cargo")?.value || null,
          sinPasskey: filaSinPasskey(fila),
        }),
    );
  return rellenas.map(({ fila, i }) => {
    const envio = valor(fila, ".envio")?.value ?? "";
    let credencial = null;
    if (!filaSinPasskey(fila)) {
      if (!envio.trim()) throw new Error(`falta lo que ha mandado el miembro de la fila ${i + 1}`);
      try {
        credencial = leerEnvioDeAlta(deEstaInstancia(envio)).credencial;
      } catch (e) {
        throw new Error(`fila ${i + 1}: ${mensajeDe(e)}`);
      }
    }
    const vota = valor(fila, ".vota");
    return {
      miembro: (valor(fila, ".seudonimo")?.value ?? "").trim(),
      cargo: valor(fila, ".cargo")?.value || null,
      voto: vota instanceof HTMLInputElement ? vota.checked : true,
      credencial,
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
  const enSesion = elementoFirma("abrir-sesion", HTMLInputElement).checked;
  const acto = aperturaDesdeFormulario(
    {
      asunto,
      titulo: elementoFirma("abrir-titulo", HTMLInputElement).value,
      tipoDeAsunto: elementoFirma("abrir-tipo", HTMLSelectElement).value,
      modalidad: enSesion ? "sesion" : "procedimiento_escrito",
      deliberacionHasta: enSesion ? null : new Date(elementoFirma("abrir-deliberacion", HTMLInputElement).value),
      votacionHasta: aperturaSeVota() && !enSesion ? new Date(elementoFirma("abrir-votacion", HTMLInputElement).value) : null,
      abre: elementoFirma("abrir-quien", HTMLSelectElement).value,
      invitados: invitadosMarcados(),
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
  const respuesta = await api(rutaOrgano("constitucion"), {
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
      "Ya se pueden abrir asuntos, abajo, en «Abrir un asunto».",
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
  if (accion === "credencial") {
    firmaDelPaquete(firma);
    return;
  }
  avisar("Enviando la firma…");
  const constitucion = accion === "constitucion";
  const respuesta = await api(constitucion ? rutaOrgano("constitucion/firmas") : rutaApi("actos"), {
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
  // A un votante invitado la instancia no le da el registro del órgano (D72).
  // Sin él no se sabe cuál es la clave con la que firma los recibos.
  const registro = organoActual?.info.registro_organo ? await leerRegistroOrgano() : null;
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
      (registro
        ? `La instancia te ha dado un recibo de la entrada ${recibo.recibo?.n}, firmado con su clave${comprobado ? ", y coincide con el registro" : ""}. `
        : `La instancia te ha dado un recibo de la entrada ${recibo.recibo?.n}. Aquí no se puede comprobar con qué clave está firmado, porque un votante invitado no lee el registro del órgano: pídeselo a un miembro y compruébalo en la página de verificación. `) +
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
  pintarSesionDelAsunto();
  pintarTipos();
  // Ningún acto queda elegido: se esconden sus detalles y la revisión.
  await pintarDetalle();
}

// ---------------------------------------------------------------------------
// El alta y la baja de una passkey (D37, D38).

/**
 * La instancia a la que queda atada la firma de un alta o una baja: la que
 * dice la instancia o, sin sesión, la de esta página. El verificador la
 * comprueba con la de la constitución.
 */
function instanciaDeLaPagina() {
  return organoActual
    ? { instancia: organoActual.info.instancia }
    : { instancia: { origen: location.origin, rp_id: location.hostname } };
}

/** Las passkeys de quien ha entrado y lo que puede hacer con las del órgano. */
function pintarPasskeys() {
  const info = organoActual?.info ?? null;
  const pos = info?.registro_organo ?? null;
  const yo = miMiembro();
  const seccion = elementoFirma("passkeys", HTMLElement);
  seccion.hidden = !pos || !yo || soyDeFuera();
  if (!info || !pos || !yo || soyDeFuera()) return;
  const cargo = cargoQueDaFe(info);
  const daFe = pos.composicion.find((m) => m.miembro === yo)?.cargo === cargo;
  elementoFirma("passkeys-da-fe", HTMLElement).textContent = `el cargo «${cargo}»`;
  const mias = pos.composicion.find((m) => m.miembro === yo)?.credenciales ?? [];
  elementoFirma("passkeys-mias", HTMLElement).textContent = `Tus passkeys activas en el órgano: ${mias
    .map((c) => `${nombreDePasskey(c)}${esLaDeEntrar(c) ? " (con la que has entrado)" : ""}`)
    .join(", ")}.${daFe ? ` Tienes el cargo «${cargo}»: das fe de las altas y bajas.` : ""}`;
  elementoFirma("passkeys-otro", HTMLElement).hidden = !daFe;
  elementoFirma("composicion", HTMLElement).hidden = !daFe;
  elementoFirma("rotacion", HTMLElement).hidden = !daFe || !claveNuevaSinFirmar(info);
  if (daFe) pintarComposicion(info);
  // Con unas reglas que ya no los admiten, queda retirar las invitaciones (D72).
  elementoFirma("invitaciones", HTMLElement).hidden = !daFe || !(info.reglas.invitados || pos.invitados?.length);
  if (daFe) pintarInvitaciones(info);
  // Quien da fe da de baja la de cualquiera, también la de quien ya no está
  // (D75); los demás, solo las suyas.
  const quien = elementoFirma("baja-miembro", HTMLSelectElement);
  const elegido = quien.value || yo;
  const deQuien = aQuienDarDeBaja(pos).filter((m) => daFe || m.miembro === yo);
  const miembros = deQuien.map((m) => m.miembro);
  quien.replaceChildren(
    ...deQuien.map((m) => {
      const o = /** @type {HTMLOptionElement} */ (crear("option", m.nota ? `${m.miembro} (${m.nota})` : m.miembro));
      o.value = m.miembro;
      return o;
    }),
  );
  quien.value = miembros.includes(elegido) ? elegido : yo;
  pintarPasskeysDeBaja();
  const motivos = elementoFirma("baja-motivos", HTMLElement);
  if (motivos.childElementCount === 0) {
    motivos.replaceChildren(
      ...MOTIVOS_DE_BAJA.map((m) => {
        const etiqueta = crear("label");
        const radio = /** @type {HTMLInputElement} */ (crear("input"));
        radio.type = "radio";
        radio.name = "motivo";
        radio.value = m;
        etiqueta.append(radio, ` ${NOMBRES_DE_MOTIVO[m]}`);
        return etiqueta;
      }),
    );
  }
}

/** Las passkeys activas del miembro elegido para la baja. */
function pintarPasskeysDeBaja() {
  const pos = organoActual?.info.registro_organo;
  const miembro = elementoFirma("baja-miembro", HTMLSelectElement).value;
  const suyas = (pos ? aQuienDarDeBaja(pos) : []).find((m) => m.miembro === miembro)?.credenciales ?? [];
  elementoFirma("baja-passkey", HTMLSelectElement).replaceChildren(
    ...suyas.map((c) => {
      const o = /** @type {HTMLOptionElement} */ (
        crear("option", `${nombreDePasskey(c)}${esLaDeEntrar(c) ? " (con la que has entrado)" : ""}`)
      );
      o.value = String(c.id);
      return o;
    }),
  );
}

/**
 * Lo que ve quien da fe para cambiar la composición (D42) y firmar la clave
 * nueva de la instancia (D43).
 * @param {InfoOrgano} info
 */
function pintarComposicion(info) {
  const pos = info.registro_organo;
  if (!pos) return;
  elementoFirma("composicion-actual", HTMLElement).textContent = `Hoy: ${pos.composicion
    .map((m) => `${m.miembro} (${m.cargo}${m.voto === false ? ", sin voto" : ""}${miembrosSinPasskey([m]).length ? ", sin passkey" : ""})`)
    .join("; ")}.`;
  const opciones = (/** @type {string[]} */ valores, /** @type {string} */ id) => {
    const select = elementoFirma(id, HTMLSelectElement);
    const elegido = select.value;
    select.replaceChildren(
      ...valores.map((v) => {
        const o = /** @type {HTMLOptionElement} */ (crear("option", v));
        o.value = v;
        return o;
      }),
    );
    if (valores.includes(elegido)) select.value = elegido;
  };
  opciones(pos.composicion.map((m) => m.miembro), "cambio-miembro");
  opciones(info.reglas.cargos ?? [], "cambio-cargo");
  // El cambio del cargo que da fe, solo si las reglas de la instancia dicen otro (D51).
  const nuevo = cargoQueDaFePorRegistrar(info);
  const vigente = cargoQueDaFe(info);
  elementoFirma("cambio-da-fe-opcion", HTMLElement).hidden = !nuevo;
  elementoFirma("cambio-da-fe-texto", HTMLElement).textContent = `El cargo que da fe pasa de «${vigente}» a «${nuevo}»`;
  const nota = elementoFirma("composicion-da-fe", HTMLElement);
  nota.hidden = !nuevo;
  nota.textContent = nuevo
    ? `Las reglas de la instancia dicen ahora que da fe el cargo «${nuevo}», y el registro del órgano sigue con «${vigente}». Hasta que registres el cambio, no se abre ningún asunto en el órgano. En «Qué cambia», elige el cambio del cargo que da fe y añádelo. Si nadie tiene el cargo «${nuevo}», añade también, en el mismo cambio, quién entra en él o pasa a él. Lo firmas tú, que das fe hasta ahora.`
    : "";
  if (nuevo && composicionAbiertaPara !== nuevo) {
    // Se abre una vez, para que se vea; si quien da fe la pliega, se queda así.
    elementoFirma("passkeys-gestion", HTMLDetailsElement).open = true;
    elementoFirma("composicion", HTMLDetailsElement).open = true;
    composicionAbiertaPara = nuevo;
  } else if (!nuevo && radioElegido("cambio") === "da_fe") {
    /** @type {HTMLInputElement} */ (document.querySelector('input[name="cambio"][value="entra"]')).checked = true;
  }
  pintarTipoDeCambio();
  pintarCambios();
  elementoFirma("rotacion-clave", HTMLElement).textContent = claveNuevaSinFirmar(info)
    ? `La clave nueva de la instancia: ${info.clave_instancia.alg} ${info.clave_instancia.id}. La que firma hoy los recibos de este órgano: ${info.clave_vigente}.`
    : "";
  const motivos = elementoFirma("rotacion-motivos", HTMLElement);
  if (motivos.childElementCount === 0) {
    motivos.replaceChildren(
      ...MOTIVOS_DE_ROTACION.map((m) => {
        const etiqueta = crear("label");
        const radio = /** @type {HTMLInputElement} */ (crear("input"));
        radio.type = "radio";
        radio.name = "motivo-rotacion";
        radio.value = m;
        etiqueta.append(radio, ` ${NOMBRES_DE_MOTIVO_DE_ROTACION[m]}`);
        return etiqueta;
      }),
    );
  }
}

/** Enseña los campos del tipo de cambio elegido. */
function pintarTipoDeCambio() {
  const tipo = radioElegido("cambio") || "entra";
  const admite = admiteSinPasskey(organoActual?.info);
  const sin = admite && elementoFirma("cambio-sin-passkey", HTMLInputElement).checked;
  elementoFirma("cambio-entra", HTMLElement).hidden = tipo !== "entra";
  elementoFirma("cambio-campo-sin-passkey", HTMLElement).hidden = !admite;
  elementoFirma("cambio-campo-envio", HTMLElement).hidden = sin;
  elementoFirma("cambio-campo-seudonimo", HTMLElement).hidden = !sin;
  elementoFirma("cambio-quien", HTMLElement).hidden = tipo === "entra" || tipo === "da_fe";
  elementoFirma("cambio-cargo-voto", HTMLElement).hidden = tipo === "sale" || tipo === "da_fe";
}

/** La lista de cambios que lleva preparados quien da fe. */
function pintarCambios() {
  elementoFirma("cambios-lista", HTMLElement).replaceChildren(...cambiosActuales.map((c) => crear("li", cambiosLegibles([c]))));
  elementoFirma("boton-cambio-quitar", HTMLButtonElement).hidden = cambiosActuales.length === 0;
  elementoFirma("boton-cambio-preparar", HTMLButtonElement).hidden = cambiosActuales.length === 0;
}

/** Añade a la lista el cambio del formulario. */
function anadirCambio() {
  const tipo = radioElegido("cambio") || "entra";
  const cargo = elementoFirma("cambio-cargo", HTMLSelectElement).value;
  const voto = elementoFirma("cambio-vota", HTMLInputElement).checked;
  /** @type {Cambio} */
  let cambio;
  if (tipo === "da_fe") {
    const info = organoActual?.info;
    const nuevo = cargoQueDaFePorRegistrar(info);
    if (!info || !nuevo) throw new Error("las reglas de la instancia no cambian el cargo que da fe: no hay nada que registrar");
    cambio = { da_fe: nuevo, antes: cargoQueDaFe(info) };
  } else if (tipo === "entra" && admiteSinPasskey(organoActual?.info) && elementoFirma("cambio-sin-passkey", HTMLInputElement).checked) {
    const seudonimo = elementoFirma("cambio-seudonimo", HTMLInputElement).value.trim();
    if (!seudonimo) throw new Error("falta el seudónimo de quien entra");
    cambio = { entra: seudonimo, cargo, voto };
    elementoFirma("cambio-seudonimo", HTMLInputElement).value = "";
  } else if (tipo === "entra") {
    const envio = leerEnvioDeAlta(deEstaInstancia(elementoFirma("cambio-envio", HTMLTextAreaElement).value));
    if (!envio.miembro) throw new Error("falta el seudónimo: pega entero el enlace o el texto de «Crear mi passkey» de quien entra");
    cambio = { entra: envio.miembro, cargo, voto, credencial: envio.credencial };
    elementoFirma("cambio-envio", HTMLTextAreaElement).value = "";
    elementoFirma("invitacion-envio", HTMLTextAreaElement).value = "";
  } else {
    const miembro = elementoFirma("cambio-miembro", HTMLSelectElement).value;
    cambio = tipo === "sale" ? { sale: miembro } : { cambia: miembro, cargo, voto };
  }
  cambiosActuales = [...cambiosActuales, cambio];
  pintarCambios();
  avisar(`Cambio añadido: ${cambiosLegibles([cambio])}. Añade otro o pulsa «Preparar el cambio».`);
}

function quitarCambio() {
  cambiosActuales = cambiosActuales.slice(0, -1);
  pintarCambios();
}

/** Prepara el cambio de composición con la lista: si nadie entra, lo firma ya quien da fe. */
function prepararCambio() {
  const info = organoActual?.info;
  if (!info) throw new Error("entra antes con tu passkey");
  const paquete = { acto: actoDeComposicion(info, cambiosActuales, new Date()), firmas: [] };
  cambiosActuales = [];
  pintarCambios();
  const entran = quienesEntran(paquete.acto);
  if (entran.length === 0) {
    empezarPaquete(paquete, "da_fe");
    return;
  }
  empezarPaquete(paquete);
  avisar(`Cambio preparado. Copia el enlace y mándaselo a ${entran.join(" y a ")} para que lo firme con su passkey nueva, sin entrar. Después firmas tú y lo envías.`);
}

/**
 * Lo que ve quien da fe para invitar a votar a quien no es miembro y para
 * retirar una invitación (D72).
 * @param {InfoOrgano} info
 */
function pintarInvitaciones(info) {
  const reglas = info.reglas.invitados ?? null;
  const invitados = info.registro_organo?.invitados ?? [];
  elementoFirma("invitaciones-que", HTMLElement).textContent = reglas
    ? `Es para quien da fe. Un votante invitado no es miembro del órgano: vota solo en los asuntos que se abren con él. La persona crea su passkey en «¿Es tu primera vez? Crea tu passkey» y te manda el enlace: comprueba con ella, por otra vía, que es suya. Después preparas la invitación y le mandas otro enlace para que la firme con su passkey nueva, sin entrar. Te lo devuelve, firmas tú y lo envías. Quien añade a los invitados al abrir un asunto es el cargo «${reglas.anade}», que no puede haber dado fe de sus passkeys.`
    : "Las reglas del órgano ya no admiten votantes invitados: solo puedes retirar las invitaciones que quedan.";
  elementoFirma("invitaciones-actuales", HTMLElement).textContent = invitados.length
    ? `Hoy: ${invitados.map((m) => m.miembro).join(", ")}.`
    : "Hoy no hay ninguno.";
  const quien = elementoFirma("invitacion-quien", HTMLSelectElement);
  const elegido = quien.value;
  quien.replaceChildren(
    ...invitados.map(({ miembro }) => {
      const o = /** @type {HTMLOptionElement} */ (crear("option", miembro));
      o.value = miembro;
      return o;
    }),
  );
  if (invitados.some((m) => m.miembro === elegido)) quien.value = elegido;
  const puede = { invita: Boolean(reglas), retira: invitados.length > 0 };
  for (const tipo of /** @type {const} */ (["invita", "retira"])) {
    elementoFirma(`invitacion-opcion-${tipo}`, HTMLElement).hidden = !puede[tipo];
  }
  const ahora = radioElegido("invitacion") === "retira" ? "retira" : "invita";
  if (!puede[ahora]) marcarInvitacion(ahora === "invita" ? "retira" : "invita");
  pintarTipoDeInvitacion();
  pintarListaDeInvitaciones();
}

/** @param {"invita" | "retira"} tipo */
function marcarInvitacion(tipo) {
  /** @type {HTMLInputElement} */ (document.querySelector(`input[name="invitacion"][value="${tipo}"]`)).checked = true;
}

/** Enseña los campos de invitar o de retirar. */
function pintarTipoDeInvitacion() {
  const retira = radioElegido("invitacion") === "retira";
  elementoFirma("invitacion-campo-envio", HTMLElement).hidden = retira;
  elementoFirma("invitacion-campo-quien", HTMLElement).hidden = !retira;
  elementoFirma("invitacion-aviso-retira", HTMLElement).hidden = !retira;
}

/** La lista que lleva preparada quien da fe. */
function pintarListaDeInvitaciones() {
  elementoFirma("invitaciones-lista", HTMLElement).replaceChildren(...invitacionesActuales.map((c) => crear("li", cambiosLegibles([c]))));
  elementoFirma("boton-invitacion-quitar", HTMLButtonElement).hidden = invitacionesActuales.length === 0;
  elementoFirma("boton-invitacion-preparar", HTMLButtonElement).hidden = invitacionesActuales.length === 0;
}

/** Añade a la lista la invitación o la retirada del formulario, si vale con las que ya hay. */
function anadirInvitacion() {
  const info = organoActual?.info;
  if (!info) throw new Error("entra antes con tu passkey");
  /** @type {import("./firma.js").CambioDeInvitados} */
  let cambio;
  if (radioElegido("invitacion") === "retira") {
    cambio = { retira: elementoFirma("invitacion-quien", HTMLSelectElement).value };
  } else {
    const envio = leerEnvioDeAlta(deEstaInstancia(elementoFirma("invitacion-envio", HTMLTextAreaElement).value));
    if (!envio.miembro) throw new Error("falta el seudónimo: pega entero el enlace o el texto de «Crear mi passkey» de la persona");
    cambio = { invita: envio.miembro, credencial: envio.credencial };
  }
  const todos = [...invitacionesActuales, cambio];
  actoDeInvitados(info, todos, new Date());
  invitacionesActuales = todos;
  elementoFirma("invitacion-envio", HTMLTextAreaElement).value = "";
  // Si llegó por un enlace, estaba también en «Cambiar la composición».
  if ("invita" in cambio) elementoFirma("cambio-envio", HTMLTextAreaElement).value = "";
  pintarListaDeInvitaciones();
  avisar(`Añadido: ${cambiosLegibles([cambio])}. Añade otro o pulsa «Preparar el acto».`);
}

function quitarInvitacion() {
  invitacionesActuales = invitacionesActuales.slice(0, -1);
  pintarListaDeInvitaciones();
}

/** Prepara el acto con la lista: si no invita a nadie, lo firma ya quien da fe. */
function prepararInvitaciones() {
  const info = organoActual?.info;
  if (!info) throw new Error("entra antes con tu passkey");
  const paquete = { acto: actoDeInvitados(info, invitacionesActuales, new Date()), firmas: [] };
  invitacionesActuales = [];
  pintarListaDeInvitaciones();
  const invita = aQuienesInvita(paquete.acto);
  if (invita.length === 0) {
    empezarPaquete(paquete, "da_fe");
    return;
  }
  empezarPaquete(paquete);
  avisar(`Invitación preparada. Copia el enlace y mándaselo a ${invita.join(" y a ")} para que ${invita.length === 1 ? "la firme" : "la firmen"} con su passkey nueva, sin entrar. Después firmas tú y la envías.`);
}

/** Prepara y firma la rotación de la clave de la instancia (D43). */
function prepararRotacion() {
  const info = organoActual?.info;
  if (!info) throw new Error("entra antes con tu passkey");
  const motivo = radioElegido("motivo-rotacion");
  if (!motivo) throw new Error("elige por qué cambia la clave");
  empezarPaquete({ acto: actoDeRotacion(info, motivo, new Date()), firmas: [] }, "da_fe");
}

/** El título de cada acto del registro del órgano, para quien firma. */
const TITULOS_DE_PAQUETE = /** @type {Record<string, string>} */ ({
  alta_credencial: "El alta de una passkey",
  baja_credencial: "La baja de una passkey",
  composicion: "Un cambio de composición",
  invitados: "Los votantes invitados",
  clave_instancia: "La clave nueva de la instancia",
  registrado_en_sesion: "Una lista de la sesión",
});

/**
 * Enseña el paquete: qué es, quién lo ha firmado, qué falta, en qué papel
 * puede firmar quien está ante la página y si ya se puede enviar.
 */
function pintarPaquete() {
  const seccion = elementoFirma("paquete", HTMLElement);
  const paquete = paqueteActual;
  seccion.hidden = !paquete;
  if (!paquete) return;
  const baja = paquete.acto.tipo === "baja_credencial";
  const lista = paquete.acto.tipo === "registrado_en_sesion";
  const fuera = lista ? reglasEnUso()?.voto?.fuera_de_la_plataforma : null;
  elementoFirma("paquete-titulo", HTMLElement).textContent = TITULOS_DE_PAQUETE[paquete.acto.tipo] ?? "Un acto del registro del órgano";
  elementoFirma("paquete-resumen", HTMLElement).replaceChildren(...resumenDeActo(paquete.acto, reglasEnUso()).map((l) => crear("p", l)));
  const faltan = papelesQueFaltan(paquete);
  const firmado = paquete.firmas.map((f) => f.miembro);
  const cargo = organoActual ? cargoQueDaFe(organoActual.info) : null;
  const queFalta = (/** @type {Papel} */ p) =>
    p === "titular_nueva"
      ? `${paquete.acto.miembro}, con la passkey nueva`
      : p.startsWith("entra:")
        ? `${p.slice(6)}, que entra, con su passkey nueva`
        : p.startsWith("invita:")
          ? `${p.slice(7)}, votante invitado, con su passkey nueva`
        : p === "da_fe"
          ? `quien da fe${cargo ? ` (el cargo «${cargo}»)` : ""}`
          : p === "registra" || p === "confirma"
            ? `quien ${p}${fuera ? ` (el cargo «${fuera[p]}»)` : ""}`
            : `${paquete.acto.miembro}, con otra passkey suya`;
  elementoFirma("paquete-firmas", HTMLElement).textContent =
    `Han firmado: ${firmado.length ? firmado.join(", ") : "nadie todavía"}. ` +
    (faltan.length === 0
      ? "Ya tiene todas las firmas."
      : baja
        ? `Falta una firma: la de ${faltan.map(queFalta).join(" o la de ")}.`
        : `Falta: ${faltan.map(queFalta).join(" y ")}.`);
  // Si quien ha entrado da fe, su papel va el primero: el de una passkey nueva
  // es de otra persona.
  const posibles = papelesPosibles(paquete, organoActual?.info ?? null, miMiembro(), exportacionActual, reglasEnUso()).sort(
    (a, b) => Number(b === "da_fe" && Boolean(miMiembro())) - Number(a === "da_fe" && Boolean(miMiembro())),
  );
  elementoFirma("paquete-firmar", HTMLElement).hidden = posibles.length === 0;
  elementoFirma("paquete-papel", HTMLSelectElement).replaceChildren(
    ...posibles.map((p) => {
      const o = /** @type {HTMLOptionElement} */ (crear("option", nombreDePapel(p)));
      o.value = p;
      return o;
    }),
  );
  const completo = faltan.length === 0;
  // Una lista de la sesión la envía cualquier miembro del asunto, también quien salió del órgano (D42).
  const puedeEnviar = completo && (lista ? enElCenso() : Boolean(miMiembro()) && !soyDeFuera());
  elementoFirma("boton-paquete-enviar", HTMLButtonElement).hidden = !puedeEnviar;
  elementoFirma("boton-paquete-compartir", HTMLButtonElement).hidden = !puedeCompartir();
  elementoFirma("paquete-siguiente", HTMLElement).textContent = puedeEnviar
    ? "Pulsa «Enviar a la instancia». Si prefieres que lo envíe otro miembro, copia el enlace y mándaselo."
    : completo
      ? `Copia el enlace y mándaselo a ${lista ? "un miembro del asunto" : "quien da fe, o a otro miembro"} que pueda entrar: lo envía un miembro que haya entrado con su passkey.`
      : posibles.length
        ? "Firma tú, o copia el enlace y mándaselo a quien tiene que firmar."
        : "Copia el enlace y mándaselo a quien tiene que firmar, por el canal que uséis. Al abrirlo, verá esto mismo.";
  elementoFirma("paquete-enlace", HTMLElement).textContent = enlaceDePaquete(paquete);
  elementoFirma("paquete-json", HTMLElement).textContent = JSON.stringify(paquete, null, 2);
}

/**
 * Empieza a firmar un paquete nuevo, en el papel que toca.
 * @param {Paquete} paquete
 * @param {Papel} [papel]
 */
function empezarPaquete(paquete, papel) {
  paqueteActual = paquete;
  elementoFirma("resultado", HTMLElement).hidden = true;
  pintarPaquete();
  if (papel) prepararFirmaDelPaquete(papel);
  else elementoFirma("paquete", HTMLElement).scrollIntoView({ block: "start" });
}

/** Crea una passkey en este dispositivo y prepara su alta, firmada con ella. */
async function anadirPasskey() {
  const info = organoActual?.info;
  const yo = miMiembro();
  if (!info?.registro_organo || !yo) throw new Error("entra antes con tu passkey en un órgano constituido");
  const aleatorio = globalThis.crypto.getRandomValues(new Uint8Array(64));
  let alta;
  try {
    alta = await navigator.credentials.create({ publicKey: peticionDeAlta(info.instancia.rp_id, yo, aleatorio) });
  } catch (e) {
    throw new Error(mensajeDePasskey(e));
  }
  if (!(alta instanceof PublicKeyCredential)) throw new Error("no se ha creado la passkey");
  const credencial = credencialDe(/** @type {any} */ (alta));
  recordar({ id: alta.id, miembro: yo });
  empezarPaquete({ acto: actoDeAlta(info, yo, credencial, new Date()), firmas: [] }, "titular_nueva");
}

/** Quien da fe prepara el alta de la passkey que le ha mandado un miembro. */
function prepararAltaDeOtro() {
  const info = organoActual?.info;
  if (!info) throw new Error("entra antes con tu passkey");
  const envio = leerEnvioDeAlta(deEstaInstancia(elementoFirma("passkeys-envio", HTMLTextAreaElement).value));
  if (!envio.miembro) throw new Error("falta el seudónimo: pega entero el enlace o el texto de «Crear mi passkey»");
  empezarPaquete({ acto: actoDeAlta(info, envio.miembro, envio.credencial, new Date()), firmas: [] });
  avisar(`Alta preparada. Copia el enlace y mándaselo a ${envio.miembro} para que la firme con su passkey nueva.`);
}

/** La baja de una passkey activa, que firma quien la prepara si puede. */
function prepararBaja() {
  const info = organoActual?.info;
  if (!info) throw new Error("entra antes con tu passkey");
  const miembro = elementoFirma("baja-miembro", HTMLSelectElement).value;
  const id = elementoFirma("baja-passkey", HTMLSelectElement).value;
  const motivo = radioElegido("motivo");
  if (!motivo) throw new Error("elige por qué das de baja la passkey");
  const paquete = { acto: actoDeBaja(info, miembro, id, motivo, new Date()), firmas: [] };
  const [papel] = papelesPosibles(paquete, info, miMiembro());
  if (!papel) throw new Error("no te queda otra passkey activa: la baja la firma quien da fe");
  empezarPaquete(paquete, papel);
}

/** Por qué quien ha entrado no puede poner la firma que falta. @param {Paquete} paquete */
function porQueNoFirmo(paquete) {
  try {
    firmanteDe(paquete, papelesQueFaltan(paquete)[0], organoActual?.info ?? null, miMiembro(), exportacionActual, reglasEnUso());
    return "";
  } catch (e) {
    return mensajeDe(e);
  }
}

/** Lee lo que han mandado y enseña qué falta. */
function leerPaquetePegado() {
  const paquete = leerPaquete(deEstaInstancia(elementoFirma("paquete-pegado", HTMLTextAreaElement).value), organo, asunto);
  empezarPaquete(paquete);
  const lista = paquete.acto.tipo === "registrado_en_sesion";
  const posibles = papelesPosibles(paquete, organoActual?.info ?? null, miMiembro(), exportacionActual, reglasEnUso());
  avisar(
    posibles.length
      ? lista
        ? "Comprueba la lista entera con lo que ha pasado en la sesión y, si está bien, prepara tu firma."
        : "Revisa el alta o la baja y, si está bien, prepara tu firma."
      : papelesQueFaltan(paquete).length === 0
        ? "Ya tiene todas las firmas."
        : sesionActual
          ? lista
            ? `No puedes firmar la lista: ${porQueNoFirmo(paquete)}.`
            : "Te faltan permisos para firmarlo: mira abajo quién tiene que firmar."
          : "Sin entrar solo se firma con una passkey nueva: la de un alta, la de quien entra en el órgano o la de un votante invitado. Para lo demás, entra con tu passkey.",
  );
}

/**
 * Enseña el acto del paquete y su huella para firmarlo en un papel.
 * @param {Papel} papel
 */
function prepararFirmaDelPaquete(papel) {
  if (!paqueteActual) throw new Error("no hay nada que firmar del registro del órgano");
  const { miembro, passkeys } = firmanteDe(
    paqueteActual,
    papel,
    organoActual?.info ?? null,
    miMiembro(),
    exportacionActual,
    reglasEnUso(),
  );
  mostrarParaFirmar(paqueteActual.acto, instanciaDeLaPagina(), "credencial", miembro, { passkeys, papel });
}

/**
 * La firma de la passkey va al paquete, en su sitio.
 * @param {Json} firma
 */
function firmaDelPaquete(firma) {
  if (!paqueteActual || !preparado?.papel) throw new Error("no hay nada que firmar del registro del órgano");
  paqueteActual = ponerFirma(paqueteActual, preparado.papel, preparado.miembro, firma);
  preparado = null;
  elementoFirma("revisar", HTMLElement).hidden = true;
  pintarPaquete();
  const completo = papelesQueFaltan(paqueteActual).length === 0;
  // Quien salió del órgano firma la baja de una passkey suya, y no la envía (D75).
  const puedeEnviar = !elementoFirma("boton-paquete-enviar", HTMLButtonElement).hidden;
  pintarResultado(true, "Firmado", [
    completo
      ? puedeEnviar
        ? "Tu firma está en el paquete y ya tiene todas. Pulsa «Enviar a la instancia»."
        : "Tu firma está en el paquete y ya tiene todas. Copia el enlace y devuélveselo a quien da fe: lo envía un miembro que haya entrado."
      : "Tu firma está en el paquete. Copia el enlace y mándaselo a quien tiene que firmar después.",
  ]);
  avisar(completo ? "Firmado: ya tiene todas las firmas." : "Firmado: falta otra firma.");
  elementoFirma("paquete", HTMLElement).scrollIntoView({ block: "start" });
}

/**
 * El enlace de un paquete, a esta página y a este órgano (D40).
 * @param {Paquete} paquete
 */
function enlaceDePaquete(paquete) {
  return enlaceDe(location.origin, organo, "paquete", paquete, paquete.acto.asunto ?? "");
}

async function copiarPaquete() {
  if (!paqueteActual) throw new Error("no hay nada que copiar");
  await navigator.clipboard.writeText(enlaceDePaquete(paqueteActual));
  avisar("Enlace copiado. Pégalo en el mensaje para quien tiene que firmar o enviar.");
}

async function compartirPaquete() {
  if (!paqueteActual) throw new Error("no hay nada que compartir");
  await compartir(TITULOS_DE_PAQUETE[paqueteActual.acto.tipo] ?? "Un acto del registro del órgano", enlaceDePaquete(paqueteActual));
}

/**
 * Envía una lista de la sesión con sus dos firmas (D68). Es un acto del asunto:
 * da un recibo, y se busca en su registro como los demás.
 * @param {Paquete} lista
 */
async function enviarLista(lista) {
  const respuesta = await api(rutaApi("actos"), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(lista),
  });
  const cuerpo = await respuesta.json().catch(() => null);
  if (!respuesta.ok) {
    pintarRechazo(respuesta, cuerpo, "No registrado");
    avisar("La instancia no ha registrado la lista.");
    return;
  }
  paqueteActual = null;
  pintarPaquete();
  const recibo = cuerpo?.recibo ?? null;
  const guardado = recibo ? guardarRecibo(recibo) : false;
  avisar("Comprobando el registro…");
  await comprobarRegistro(huellaDe(nucleoFirma, lista.acto), recibo, guardado, typeof cuerpo?.error_recibo === "string" ? cuerpo.error_recibo : "");
}

/**
 * Envía el paquete completo. Después lee otra vez el registro del órgano, lo
 * verifica aquí con el cargo que da fe y busca el acto por su huella.
 */
async function enviarPaquete() {
  if (!paqueteActual) throw new Error("no hay nada que enviar");
  avisar("Enviando…");
  if (paqueteActual.acto.tipo === "registrado_en_sesion") {
    await enviarLista(paqueteActual);
    return;
  }
  // Las altas y bajas van por su ruta de siempre; los cambios de composición
  // y la rotación de la clave, por la del registro del órgano (D44).
  const credencial = /** @type {readonly string[]} */ (TIPOS_DE_CREDENCIAL).includes(paqueteActual.acto.tipo);
  const respuesta = await api(rutaOrgano(credencial ? "credenciales" : "registro"), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(paqueteActual),
  });
  const cuerpo = await respuesta.json().catch(() => null);
  if (!respuesta.ok) {
    pintarRechazo(respuesta, cuerpo, "No registrado");
    avisar("La instancia no ha registrado el acto.");
    return;
  }
  const { acto } = paqueteActual;
  const huella = huellaDe(nucleoFirma, acto);
  const cargo = organoActual ? cargoQueDaFe(organoActual.info) : null;
  paqueteActual = null;
  pintarPaquete();
  avisar("Comprobando el registro del órgano…");
  const registro = await leerRegistroOrgano();
  if (!registro) throw new Error("la instancia ya no da el registro del órgano");
  const i = verificarOrgano(registro.bytes, null, cargo);
  const informe = { verifica: i.verifica, ok: [...i.ok], fallos: [...i.fallos] };
  i.free();
  const entrada = entradaConHuella(registro.json, nucleoFirma, huella.hex);
  const bien = Boolean(entrada) && informe.verifica;
  /** @type {Record<string, [string, string]>} */
  const que = {
    alta_credencial: [
      "el alta",
      `Desde ahora, la passkey ${nombreDePasskey(acto.credencial)} de ${acto.miembro} entra y firma. La instancia copia el alta a cada asunto abierto.`,
    ],
    baja_credencial: [
      "la baja",
      `Desde ahora, la passkey ${nombreDePasskey(acto.credencial)} de ${acto.miembro} ya no entra ni firma. La instancia copia la baja a cada asunto abierto.`,
    ],
    composicion: [
      "el cambio de composición",
      `Desde ahora, la composición del órgano cambia: ${cambiosLegibles(acto.cambios)}. Los asuntos que ya estaban abiertos siguen con su censo.`,
    ],
    invitados: [
      "el cambio de los votantes invitados",
      `Desde ahora: ${cambiosLegibles(acto.cambios)}. Un votante invitado entra y vota solo cuando se abre un asunto que lo lleva.`,
    ],
    clave_instancia: [
      "la clave nueva",
      "Desde ahora, la instancia firma los recibos de este órgano con la clave nueva. Los recibos de antes siguen valiendo con la anterior.",
    ],
  };
  const [nombre, despues] = que[acto.tipo] ?? ["el acto", ""];
  pintarResultado(bien, bien ? "Registrado" : "Revísalo", [
    entrada
      ? `El registro del órgano tiene ${nombre} en la entrada ${entrada.cabecera.n}, con la huella ${huella.hex}.`
      : `El registro del órgano NO tiene ningún acto con la huella ${huella.hex}.`,
    informe.verifica
      ? `El verificador, aquí, da el registro del órgano por bueno: ${informe.ok.length} comprobaciones sin fallos.`
      : `El verificador, aquí, encuentra fallos. El primero: ${informe.fallos[0]}`,
    despues,
  ]);
  avisar(
    bien
      ? `${nombre.charAt(0).toUpperCase()}${nombre.slice(1)} está registrad${nombre.startsWith("el ") ? "o" : "a"} y el registro del órgano verifica.`
      : "Algo no cuadra: descarga el registro del órgano y verifícalo.",
  );
  // Una baja de la passkey con la que se entró, o un cambio en el que sale
  // quien lo envía, cambian la sesión: se vuelve a leer.
  sesionActual = await leerSesion();
  pintarSesion();
  if (!sesionActual) {
    avisar("La passkey con la que habías entrado está dada de baja: entra con otra.");
    return;
  }
  try {
    await recargar();
  } catch (e) {
    avisar(`Registrado, pero la página no puede leer el órgano: ${mensajeDe(e)}`);
  }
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

/**
 * Los libros de actas que lee quien ha entrado (D47): el del órgano y los de
 * otros que lo nombran entre sus lectores. Sale también si quien ha entrado
 * no es del órgano de la página y solo lee su libro.
 */
function pintarLibros() {
  // En el inicio, cada libro va con su órgano.
  const libros = sesionActual && !enInicio ? librosParaEnlazar(sesionActual.libros, organo) : [];
  elementoFirma("libro", HTMLElement).hidden = libros.length === 0;
  elementoFirma("libro-lista", HTMLElement).replaceChildren(
    ...libros.map((l) => {
      const li = crear("li");
      const enlace = /** @type {HTMLAnchorElement} */ (crear("a", "Leer el libro de actas"));
      enlace.href = l.html;
      enlace.target = "_blank";
      enlace.rel = "noopener";
      enlace.dataset.organo = l.organo;
      const boton = /** @type {HTMLButtonElement} */ (crear("button", "Descargar el libro (JSON)"));
      boton.type = "button";
      boton.dataset.organo = l.organo;
      boton.addEventListener("click", () => {
        boton.disabled = true;
        descargarLibro(l.organo, l.json)
          .catch((e) => avisar(`No se ha podido: ${mensajeDe(e)}`))
          .finally(() => {
            boton.disabled = false;
          });
      });
      li.append(`Órgano ${l.organo}: `, enlace, " ", boton);
      return li;
    }),
  );
}

/**
 * Descarga el libro de actas de un órgano, tal como lo da la instancia.
 * @param {string} de el órgano
 * @param {string} ruta
 */
async function descargarLibro(de, ruta) {
  const r = await api(ruta);
  if (!r.ok) throw new Error(mensajeDeRechazo(r.status, await r.json().catch(() => null)));
  descargar(new Uint8Array(await r.arrayBuffer()), `${de}-libro-de-actas.json`, "application/json");
  avisar("Libro de actas descargado. El SHA-256 de cada acta es el del acta que descargas de su asunto.");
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
  recordar({ id: alta.id, miembro: seudonimo });
  if (!sesionActual) pintarPasskeysParaEntrar();
  enlaceDeAlta = enlaceDe(location.origin, organo, "envio", envio);
  elementoFirma("credencial", HTMLElement).textContent = JSON.stringify(envio, null, 2);
  elementoFirma("credencial-enlace", HTMLElement).textContent = enlaceDeAlta;
  elementoFirma("credencial-para", HTMLElement).textContent =
    "Tu passkey está creada en este dispositivo. Manda este enlace a quien prepara la constitución del órgano o, si ya está constituido, a quien da fe de las passkeys. Después, entra con tu passkey.";
  elementoFirma("boton-compartir", HTMLButtonElement).hidden = !puedeCompartir();
  elementoFirma("credencial-salida", HTMLElement).hidden = false;
  avisar(`Passkey creada para ${seudonimo} en ${rpId}. Manda el enlace de abajo a quien prepara la constitución del órgano.`);
}

async function copiarAlta() {
  if (!enlaceDeAlta) throw new Error("crea antes la passkey");
  await navigator.clipboard.writeText(enlaceDeAlta);
  avisar("Enlace copiado. Pégalo en el mensaje para quien prepara la constitución.");
}

async function compartirAlta() {
  if (!enlaceDeAlta) throw new Error("crea antes la passkey");
  await compartir("Mi passkey para el órgano", enlaceDeAlta);
}

/** Si el navegador sabe compartir un enlace con otra aplicación (sobre todo en el móvil). */
function puedeCompartir() {
  return typeof navigator.share === "function";
}

/**
 * Comparte un enlace con otra aplicación del dispositivo. Si quien comparte
 * lo cancela, no es un error.
 * @param {string} titulo
 * @param {string} url
 */
async function compartir(titulo, url) {
  try {
    await navigator.share({ title: titulo, url });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") return;
    throw new Error("este navegador no ha podido compartirlo: copia el enlace y pégalo en el mensaje");
  }
}

/**
 * Lo pegado, si es un enlace, tiene que ser de esta instancia y de este
 * órgano: una passkey solo vale en el sitio donde se creó. Lo que da «Crear
 * mi passkey» en el inicio no lleva órgano y vale en cualquiera (D64).
 * @param {string} texto
 * @returns {string}
 */
function deEstaInstancia(texto) {
  const enlace = leerEnlace(texto);
  if (enlace && enlace.origen !== location.origin) {
    throw new Error(`el enlace es de otra instancia (${enlace.origen}) y esta página está en ${location.origin}`);
  }
  if (enlace && (enlace.organo || enlace.clave === "paquete") && enlace.organo !== organo) {
    throw new Error(`el enlace es del órgano ${enlace.organo ?? "(ninguno)"} y esta página es del órgano ${organo}`);
  }
  if (enlace?.asunto && enlace.asunto !== asunto) {
    throw new Error(`el enlace es del asunto ${enlace.asunto}: ábrelo, o pégalo en ese asunto`);
  }
  return texto;
}

/**
 * Lee lo que llega en el fragmento de la dirección (D40) y lo quita en
 * seguida, para que no quede a la vista ni se reenvíe con la dirección.
 */
function leerFragmento() {
  if (!/^#(envio|paquete)=/.test(location.hash)) return;
  const texto = location.href;
  history.replaceState(history.state, "", location.pathname + location.search);
  guardarLoLlegado(texto);
}

/** @param {string} texto el enlace entero */
function guardarLoLlegado(texto) {
  try {
    const enlace = leerEnlace(texto);
    if (!enlace) return;
    llegadoPorEnlace = { clave: enlace.clave, texto };
    enlaceAbierto = texto;
  } catch (e) {
    avisar(`El enlace que has abierto no se puede leer: ${mensajeDe(e)}`);
  }
}

/**
 * Lleva lo que ha llegado por el enlace a su sitio. Un alta o una baja se
 * enseña también sin sesión, porque el titular firma el alta de su passkey
 * nueva sin entrar (D37). Lo que da «Crear mi passkey» es para quien prepara
 * la constitución o para quien da fe: espera a que entre.
 */
function usarLoLlegado() {
  const llegado = llegadoPorEnlace;
  if (!llegado) return;
  try {
    if (llegado.clave === "paquete") {
      // Una lista de la sesión (D68) se firma con la sesión abierta: espera a que entre.
      if (leerEnlace(llegado.texto)?.asunto && !sesionActual) {
        avisar("Te han mandado una lista de la sesión. Entra con tu passkey: la lista queda lista para que la compruebes.");
        return;
      }
      llegadoPorEnlace = null;
      elementoFirma("paquete-pegado", HTMLTextAreaElement).value = llegado.texto;
      elementoFirma("paquete-pegar", HTMLDetailsElement).open = true;
      leerPaquetePegado();
      return;
    }
    if (!sesionActual || !organoActual) {
      avisar("Te han mandado una passkey nueva. Entra con tu passkey: lo que te han mandado queda listo.");
      return;
    }
    llegadoPorEnlace = null;
    const envio = leerEnvioDeAlta(llegado.texto);
    const quien = envio.miembro ?? "un miembro";
    if (!organoActual.info.registro_organo && sesionActual.operador) {
      const composicion = elementoFirma("constituir-composicion", HTMLElement);
      const filas = [...composicion.querySelectorAll(".censo-fila .envio")].filter((e) => e instanceof HTMLTextAreaElement);
      const libre = /** @type {HTMLTextAreaElement | undefined} */ (
        filas.find((e) => !(/** @type {HTMLTextAreaElement} */ (e).value.trim()) && !filaSinPasskey(/** @type {Element} */ (e.closest(".censo-fila"))))
      );
      const destino = libre ?? (() => {
        const fila = filaDeMiembro(organoActual.info);
        composicion.append(fila);
        return /** @type {HTMLTextAreaElement} */ (fila.querySelector(".envio"));
      })();
      destino.value = llegado.texto;
      destino.dispatchEvent(new Event("input"));
      elementoFirma("constituir-nuevo", HTMLDetailsElement).open = true;
      destino.scrollIntoView({ block: "center" });
      avisar(`La passkey de ${quien} está en una fila de «Preparar el borrador». Elige su cargo y si vota.`);
      return;
    }
    // Quien no está en la composición entra en el órgano: va a «Cambiar la
    // composición» de quien da fe (D42).
    const composicion = elementoFirma("composicion", HTMLDetailsElement);
    const pos = organoActual.info.registro_organo;
    if (pos && !composicion.hidden && envio.miembro && ![...pos.composicion, ...(pos.invitados ?? [])].some((m) => m.miembro === envio.miembro)) {
      elementoFirma("cambio-sin-passkey", HTMLInputElement).checked = false;
      pintarTipoDeCambio();
      elementoFirma("cambio-envio", HTMLTextAreaElement).value = llegado.texto;
      elementoFirma("cambio-entra", HTMLElement).querySelector("textarea")?.focus();
      const radio = /** @type {HTMLInputElement | null} */ (document.querySelector('input[name="cambio"][value="entra"]'));
      if (radio) radio.checked = true;
      pintarTipoDeCambio();
      elementoFirma("passkeys-gestion", HTMLDetailsElement).open = true;
      composicion.open = true;
      composicion.scrollIntoView({ block: "start" });
      // Puede entrar como miembro o como votante invitado: lo decide quien da
      // fe, y queda listo en los dos sitios (D72).
      if (organoActual.info.reglas.invitados) {
        marcarInvitacion("invita");
        pintarTipoDeInvitacion();
        elementoFirma("invitacion-envio", HTMLTextAreaElement).value = llegado.texto;
        elementoFirma("invitaciones", HTMLDetailsElement).open = true;
        avisar(`Te han mandado la passkey de ${quien}, que no está en el órgano. Comprueba con esa persona, por otra vía, que es suya. Si entra como miembro, sigue en «Cambiar la composición del órgano». Si solo va a votar en algún asunto, en «Votantes invitados».`);
        return;
      }
      avisar(`Te han mandado la passkey de ${quien}, que no está en el órgano. Comprueba con esa persona, por otra vía, que es suya; elige su cargo y si vota, y pulsa «Añadir el cambio».`);
      return;
    }
    const otro = elementoFirma("passkeys-otro", HTMLDetailsElement);
    if (organoActual.info.registro_organo && !otro.hidden) {
      elementoFirma("passkeys-envio", HTMLTextAreaElement).value = llegado.texto;
      elementoFirma("passkeys-gestion", HTMLDetailsElement).open = true;
      otro.open = true;
      otro.scrollIntoView({ block: "start" });
      avisar(`Te han mandado la passkey nueva de ${quien}. Comprueba con esa persona, por otra vía, que es suya, y pulsa «Preparar el alta».`);
      return;
    }
    avisar(
      organoActual.info.registro_organo
        ? `Te han mandado la passkey nueva de ${quien}. Es para quien da fe de las passkeys: reenvíale el enlace.`
        : `Te han mandado la passkey de ${quien}. Es para quien prepara la constitución: reenvíale el enlace.`,
    );
  } catch (e) {
    avisar(`No se ha podido usar el enlace que has abierto: ${mensajeDe(e)}`);
  }
}

// ---------------------------------------------------------------------------
// El inicio (D64, #64): sin órgano en la dirección. Lo que le toca a quien ha
// entrado en todos sus órganos, los asuntos en marcha, sus órganos y sus
// libros de actas, y lo nuevo desde su última visita. Lo calcula la página
// con el registro de cada asunto y sus reglas (`inicioDe`), como dentro de un
// asunto: la instancia no dice qué está pendiente.

/**
 * Lee una ruta de la API y su JSON; si no va bien, el rechazo en palabras.
 * @param {string} ruta
 * @returns {Promise<Json>}
 */
async function leerJson(ruta) {
  const r = await api(ruta);
  const cuerpo = await r.json().catch(() => null);
  if (!r.ok) throw new Error(mensajeDeRechazo(r.status, cuerpo));
  return cuerpo;
}

/**
 * Los asuntos de un órgano constituido y, de cada uno sin terminar, su
 * exportación y sus reglas: lo que usan el inicio y la vista del órgano.
 * @param {string} id
 * @returns {Promise<Required<Pick<OrganoDelInicio, "asuntos" | "detalle">>>}
 */
async function leerAsuntosDe(id, info = organoActual?.info) {
  const base = `/v1/organos/${encodeURIComponent(id)}/asuntos`;
  const lista = await leerJson(base);
  /** @type {import("./firma.js").AsuntoDeLaLista[]} */
  const asuntos = Array.isArray(lista?.asuntos) ? lista.asuntos : [];
  /** @type {NonNullable<OrganoDelInicio["detalle"]>} */
  const detalle = {};
  await Promise.all(
    asuntos
      .filter((a) => !a.terminado)
      .map(async (a) => {
        const ruta = `${base}/${encodeURIComponent(a.asunto)}`;
        const exportacion = await leerJson(`${ruta}/exportacion`);
        // Una instancia anterior no da las reglas del asunto: las del órgano.
        const reglas = await leerJson(`${ruta}/reglas`).then((c) => c?.reglas ?? null, () => null);
        detalle[a.asunto] = { exportacion, reglas, representados: representadosDe(exportacion, reglasParaElAsunto(info?.reglas, reglas)) };
      }),
  );
  return { asuntos, detalle };
}

/**
 * Lo que necesita el inicio de un órgano: lo que dice la instancia de él, su
 * constitución si no está constituido, sus asuntos y, de cada asunto sin
 * terminar, su exportación y sus reglas. Si algo falla, el órgano lleva el
 * error y el inicio sigue con los demás.
 * @param {string} id
 * @returns {Promise<OrganoDelInicio>}
 */
async function leerOrganoDelInicio(id) {
  const base = `/v1/organos/${encodeURIComponent(id)}`;
  try {
    const info = /** @type {InfoOrgano} */ (await leerJson(base));
    // A un votante invitado no le da el registro del órgano (D72).
    const constituido = Boolean(info.registro_organo) || sesionActual?.organos.some((o) => o.organo === id && o.invitado);
    if (!constituido) return { organo: id, info, constitucion: await leerJson(`${base}/constitucion`) };
    return { organo: id, info, ...(await leerAsuntosDe(id, info)) };
  } catch (e) {
    return { organo: id, error: mensajeDe(e) };
  }
}

/** La dirección de un órgano o de un asunto en esta página. */
function direccionDe(/** @type {string} */ de, /** @type {string | null} */ elAsunto = null) {
  return `/firmar?${new URLSearchParams(elAsunto ? { organo: de, asunto: elAsunto } : { organo: de })}`;
}

/**
 * Un enlace.
 * @param {string} texto
 * @param {string} href
 * @param {string} [clase]
 */
function enlaceA(texto, href, clase) {
  const a = /** @type {HTMLAnchorElement} */ (crear("a", texto, clase));
  a.href = href;
  return a;
}

/**
 * El recorrido de un asunto en pequeño, para una fila del inicio.
 * @param {Tramo[]} tramos
 */
function recorridoMini(tramos) {
  const lista = crear("ol", undefined, "recorrido mini");
  lista.style.setProperty("--tramos", String(tramos.length));
  const ahora = tramos.find((t) => t.estado === "ahora");
  lista.setAttribute("aria-label", ahora ? `Ahora: ${ahora.nombre.toLowerCase()}` : "El recorrido del asunto");
  lista.replaceChildren(
    ...tramos.map((t) => {
      const li = crear("li", undefined, `tramo ${t.estado}`);
      if (t.avance !== null) li.style.setProperty("--avance", `${Math.round(t.avance * 100)}%`);
      else li.classList.add("sin-plazo");
      li.append(crear("span", undefined, "barra"));
      return li;
    }),
  );
  return lista;
}

/**
 * Una fila del inicio o de la vista del órgano: el asunto (o la constitución),
 * dónde está y qué toca, y al lado el plazo y el botón que lleva a hacerlo.
 * @param {FilaDelInicio} f
 * @param {boolean} conOrgano si dice el órgano: en su propia vista sobra
 */
function filaDeAsunto(f, conOrgano) {
  const destino = direccionDe(f.organo, f.asunto);
  const li = crear("li", undefined, "con-lado");
  li.dataset.organo = f.organo;
  if (f.asunto) li.dataset.asunto = f.asunto;
  if (f.deber) li.dataset.deber = f.deber.clave;
  const izquierda = crear("div");
  const que = crear("p", undefined, "que");
  que.append(enlaceA(f.asunto ? `«${f.titulo}»` : f.titulo, destino));
  const donde = [!f.asunto ? `Órgano ${f.organo}.` : conOrgano ? `Órgano ${f.organo}, asunto ${f.asunto}.` : `Asunto ${f.asunto}.`];
  if (f.deber) donde.push(`${f.deber.titulo}.`);
  if (f.otros.length) donde.push(`También: ${f.otros.map((d) => d.boton.toLowerCase()).join(", ")}.`);
  if (!f.deber) donde.push(f.hecho);
  if (f.tramo) donde.push(`Ahora: ${f.tramo.nombre.toLowerCase()}.`);
  izquierda.append(que, crear("p", donde.filter(Boolean).join(" "), "donde"));
  if (f.tramos.length) izquierda.append(recorridoMini(f.tramos));
  const lado = crear("div", undefined, "lado");
  const queda = f.plazo ? f.queda : f.tramo?.clave === "reunion" && f.tramo.desde ? `Sesión el ${fechaCorta(f.tramo.desde)}` : "Sin plazo";
  lado.append(crear("span", queda, f.plazo ? "queda" : "queda tranquilo"));
  if (f.deber) lado.append(enlaceA(f.deber.boton, destino, "boton principal"));
  li.append(izquierda, lado);
  return li;
}

/**
 * La tarjeta de un órgano en el inicio: quién eres en él, sus asuntos y su
 * libro de actas.
 * @param {OrganoEnElInicio} o
 */
function tarjetaDeOrgano(o) {
  const div = crear("div", undefined, "organo");
  div.dataset.organo = o.organo;
  const h3 = crear("h3");
  h3.append(enlaceA(`Órgano ${o.organo}`, direccionDe(o.organo)));
  const lista = crear("ul");
  if (o.error) lista.append(crear("li", `No se ha podido leer: ${o.error}`, "error"));
  else if (!o.constituido) lista.append(crear("li", "Todavía sin constituir."));
  else {
    const abiertos = o.abiertos === 0 ? "Ningún asunto abierto" : o.abiertos === 1 ? "1 asunto abierto" : `${o.abiertos} asuntos abiertos`;
    const esperan = o.abiertos === 0 ? "" : o.teEsperan === 0 ? ", ninguno te espera" : o.teEsperan === 1 ? ", 1 te espera" : `, ${o.teEsperan} te esperan`;
    lista.append(crear("li", `${abiertos}${esperan}.`));
  }
  if (o.libro) lista.append(itemDeLibro(o.organo, "Leer el libro de actas"));
  div.append(h3, crear("p", quienEresEn(o), "cargo"), lista);
  return div;
}

/**
 * Un libro de actas: el enlace a su HTML, en otra pestaña.
 * @param {string} de el órgano
 * @param {string} texto
 */
function itemDeLibro(de, texto) {
  const [libro] = librosParaEnlazar([de], de);
  const li = crear("li");
  const a = enlaceA(texto, libro.html);
  a.target = "_blank";
  a.rel = "noopener";
  a.dataset.organo = de;
  li.append(a);
  return li;
}

/**
 * Lee lo de todos los órganos de quien ha entrado y pinta el inicio.
 */
async function cargarInicio() {
  const sesion = sesionActual;
  if (!sesion) return;
  avisar("Leyendo tus órganos…");
  const leidos = await Promise.all(organosDelInicio(sesion).map(leerOrganoDelInicio));
  const inicio = inicioDe({ sesion, organos: leidos, ahora: new Date() });
  elementoFirma("titulo-asunto", HTMLElement).textContent = inicio.titulo;
  elementoFirma("entrada-pagina", HTMLElement).hidden = true;
  const subtitulo = elementoFirma("inicio-subtitulo", HTMLElement);
  subtitulo.textContent = inicio.primerPlazo ? `Lo primero vence el ${fechaCorta(inicio.primerPlazo)}.` : "";
  subtitulo.hidden = !inicio.primerPlazo;
  elementoFirma("inicio-te-toca", HTMLElement).hidden = inicio.teToca.length === 0;
  elementoFirma("inicio-te-toca-lista", HTMLElement).replaceChildren(...inicio.teToca.map((f) => filaDeAsunto(f, true)));
  elementoFirma("inicio-en-marcha", HTMLElement).hidden = inicio.enMarcha.length === 0;
  elementoFirma("inicio-en-marcha-lista", HTMLElement).replaceChildren(...inicio.enMarcha.map((f) => filaDeAsunto(f, true)));
  elementoFirma("inicio-organos-bloque", HTMLElement).hidden = inicio.organos.length === 0;
  elementoFirma("inicio-organos-titulo", HTMLElement).textContent = sesion.organos.length ? "Tus órganos" : "Los órganos de la instancia";
  elementoFirma("inicio-organos", HTMLElement).replaceChildren(...inicio.organos.map(tarjetaDeOrgano));
  elementoFirma("inicio-libros", HTMLElement).hidden = inicio.librosAparte.length === 0;
  elementoFirma("inicio-libros-lista", HTMLElement).replaceChildren(...inicio.librosAparte.map((l) => itemDeLibro(l, `Libro de actas del órgano ${l}`)));
  elementoFirma("inicio", HTMLElement).hidden = false;
  await pintarNovedadesDelInicio(leidos);
  avisar(
    inicio.organos.length === 0 && inicio.librosAparte.length === 0
      ? "Listo. Tu passkey no es de ningún miembro de un órgano de esta instancia."
      : "Listo. Esto es lo que te toca en tus órganos.",
  );
  usarLoLlegadoEnElInicio(inicio.organos);
}

/**
 * «Desde tu última visita», de todos los órganos constituidos del inicio.
 * Solo los que tienen algo nuevo; la primera visita, con todo su registro.
 * @param {OrganoDelInicio[]} leidos
 */
async function pintarNovedadesDelInicio(leidos) {
  const constituidos = leidos.filter((o) => o.info?.registro_organo);
  const registros = await Promise.all(constituidos.map((o) => leerRegistroOrgano(o.organo).catch(() => null)));
  /** @type {HTMLElement[]} */
  const partes = [];
  constituidos.forEach((o, i) => {
    const registro = registros[i];
    if (!registro) return;
    const { intro, lineas } = novedadesDe(o.organo, registro.json);
    if (lineas.length === 0) return;
    const parte = crear("section", undefined, "panel");
    parte.dataset.organo = o.organo;
    const ul = crear("ul", undefined, "lista");
    ul.replaceChildren(...lineas.map((l) => crear("li", l)));
    parte.append(crear("h3", `Órgano ${o.organo}`), crear("p", intro, "dato"), ul);
    partes.push(parte);
  });
  elementoFirma("inicio-novedades", HTMLElement).hidden = partes.length === 0;
  elementoFirma("inicio-novedades-lista", HTMLElement).replaceChildren(...partes);
}

/**
 * Lo que ha llegado por un enlace (D40) a la página sin órgano. Lo que da
 * «Crear mi passkey» en el inicio no lleva órgano: va al órgano donde sirve
 * (el que quien opera está constituyendo, o donde quien ha entrado da fe) o,
 * si hay varios, se elige. Un paquete siempre lleva su órgano.
 * @param {OrganoEnElInicio[]} [organos] los del inicio, con la sesión abierta
 */
function usarLoLlegadoEnElInicio(organos) {
  const llegado = llegadoPorEnlace;
  if (!llegado) return;
  if (llegado.clave === "paquete") {
    llegadoPorEnlace = null;
    avisar("El enlace que has abierto no dice de qué órgano es. Pide que te lo manden otra vez.");
    return;
  }
  if (!sesionActual || !organos) {
    avisar("Te han mandado una passkey nueva. Entra con tu passkey: lo que te han mandado queda listo.");
    return;
  }
  let fragmento = "";
  let quien = "un miembro";
  try {
    fragmento = new URL(llegado.texto).hash;
    quien = leerEnvioDeAlta(llegado.texto).miembro ?? quien;
  } catch (e) {
    llegadoPorEnlace = null;
    avisar(`No se ha podido usar el enlace que has abierto: ${mensajeDe(e)}`);
    return;
  }
  const destinos = organosParaUnaPasskey(organos);
  if (destinos.length === 1) {
    location.assign(`${direccionDe(destinos[0])}${fragmento}`);
    return;
  }
  llegadoPorEnlace = null;
  const seccion = elementoFirma("inicio-passkey", HTMLElement);
  elementoFirma("inicio-passkey-texto", HTMLElement).textContent =
    destinos.length === 0
      ? `Te han mandado la passkey de ${quien}. Es para quien prepara la constitución del órgano o para quien da fe de sus passkeys: reenvíale el enlace.`
      : `Te han mandado la passkey de ${quien}. Elige el órgano en el que entra:`;
  elementoFirma("inicio-passkey-lista", HTMLElement).replaceChildren(
    ...destinos.map((d) => {
      const li = crear("li");
      li.append(enlaceA(`Órgano ${d}`, `${direccionDe(d)}${fragmento}`));
      return li;
    }),
  );
  seccion.hidden = false;
  avisar(`Te han mandado la passkey de ${quien}.`);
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
  // La marca lleva al inicio (D64). La plantilla no lleva href: no carga nada de fuera.
  elementoFirma("marca", HTMLAnchorElement).href = "/firmar";
  const vuelta = leerVuelta();
  leerFragmento();
  pintarGuiaHash();
  alPulsar("boton-preparar", prepararActo);
  alPulsar("boton-abrir", prepararApertura);
  alPulsar("boton-abrir-pegado", prepararAperturaPegada);
  alPulsar("boton-firmar", firmar);
  alPulsar("boton-alta", darDeAlta);
  alPulsar("boton-copiar", copiarAlta);
  alPulsar("boton-compartir", compartirAlta);
  alPulsar("boton-paquete-compartir", compartirPaquete);
  alPulsar("boton-descargar-exportacion", descargarExportacion);
  alPulsar("boton-descargar-acta", descargarActa);
  alPulsar("boton-descargar-recibos", descargarRecibos);
  alPulsar("boton-descargar-organo", descargarOrgano);
  alPulsar("boton-preparar-constitucion", prepararConstitucion);
  alPulsar("boton-constitucion", prepararFirmaDeConstitucion);
  alPulsar("boton-ir", irAlAsunto);
  alPulsar("boton-entrar", entrar);
  alPulsar("boton-salir", salir);
  alPulsar("boton-cuenta-entrar", () => irALaCuenta("/v1/sesion/oidc"));
  alPulsar("boton-cuenta-enlazar", enlazarCuenta);
  alPulsar("boton-cuenta-quitar", quitarCuenta);
  alPulsar("boton-propuesta", enviarPropuesta);
  alPulsar("boton-convocar", prepararConvocatoriaParaFirmar);
  alPulsar("boton-reconvocar", volverAConvocar);
  alPulsar("boton-sesion-abrir", () => pedirALaSesion("votacion", true, "Votación abierta"));
  alPulsar("boton-sesion-cerrar", () => pedirALaSesion("cierre", false, "Votación cerrada"));
  alPulsar("boton-sesion-terminar", () => pedirALaSesion("cierre", true, "Punto terminado: se ha dado cuenta del texto"));
  alPulsar("boton-avisos-guardar", guardarDireccion);
  alPulsar("boton-avisos-borrar", () => cambiarAvisos({ method: "DELETE" }, "Dirección borrada: ya no te llegan los avisos de este órgano."));
  alPulsar("boton-anadir-passkey", anadirPasskey);
  alPulsar("boton-alta-otro", prepararAltaDeOtro);
  alPulsar("boton-baja", prepararBaja);
  alPulsar("boton-paquete-leer", leerPaquetePegado);
  alPulsar("boton-paquete-firmar", () => prepararFirmaDelPaquete(/** @type {Papel} */ (elementoFirma("paquete-papel", HTMLSelectElement).value)));
  alPulsar("boton-paquete-copiar", copiarPaquete);
  alPulsar("boton-paquete-enviar", enviarPaquete);
  alPulsar("boton-cambio-anadir", anadirCambio);
  alPulsar("boton-cambio-quitar", quitarCambio);
  alPulsar("boton-cambio-preparar", prepararCambio);
  alPulsar("boton-invitacion-anadir", anadirInvitacion);
  alPulsar("boton-invitacion-quitar", quitarInvitacion);
  alPulsar("boton-invitacion-preparar", prepararInvitaciones);
  for (const radio of document.querySelectorAll('input[name="invitacion"]')) radio.addEventListener("change", pintarTipoDeInvitacion);
  alPulsar("boton-rotacion", prepararRotacion);
  alPulsar("boton-registrar", prepararLista);
  elementoFirma("registrar-confirma", HTMLSelectElement).addEventListener("change", pintarListaDeRegistrar);
  for (const radio of document.querySelectorAll('input[name="cambio"]')) radio.addEventListener("change", pintarTipoDeCambio);
  elementoFirma("baja-miembro", HTMLSelectElement).addEventListener("change", pintarPasskeysDeBaja);
  elementoFirma("abrir-tipo", HTMLSelectElement).addEventListener("change", () => {
    pintarTipoDeApertura();
    pintarInvitadosDeApertura();
  });
  elementoFirma("abrir-quien", HTMLSelectElement).addEventListener("change", pintarInvitadosDeApertura);
  for (const [id, suya] of /** @type {const} */ ([
    ["abrir-escrito", "procedimiento_escrito"],
    ["abrir-sesion", "sesion"],
  ])) {
    elementoFirma(id, HTMLInputElement).addEventListener("change", () => {
      modalidadElegida = suya;
      pintarTipoDeApertura();
    });
  }
  elementoFirma("cambio-sin-passkey", HTMLInputElement).addEventListener("change", pintarTipoDeCambio);
  alPulsar("boton-anadir-miembro", () => {
    if (!organoActual) return;
    elementoFirma("constituir-composicion", HTMLElement).append(filaDeMiembro(organoActual.info));
  });
  elementoFirma("miembro", HTMLSelectElement).addEventListener("change", () => void pintarDetalle());
  elementoFirma("votar-por", HTMLSelectElement).addEventListener("change", cambiarPorQuien);
  // Un enlace abierto en una pestaña que ya tiene esta página solo cambia el
  // fragmento: el navegador no la vuelve a cargar.
  addEventListener("hashchange", () => {
    leerFragmento();
    if (!enInicio) usarLoLlegado();
    else if (sesionActual) void cargarInicio();
    else usarLoLlegadoEnElInicio();
  });
  try {
    const bytes = bytesDeBase64(elementoFirma("nucleo", HTMLScriptElement).text);
    initSync({ module: await WebAssembly.compile(/** @type {BufferSource} */ (bytes)) });
  } catch (e) {
    avisar(`El núcleo no ha podido arrancar: ${mensajeDe(e)}`);
    return;
  }
  if (asunto && !organo) {
    avisar("Falta el órgano en la dirección: …/firmar?organo=…&asunto=…");
    return;
  }
  try {
    [sesionActual, metodosActuales] = await Promise.all([leerSesion(), leerMetodos()]);
  } catch (e) {
    avisar(`No se ha podido hablar con la instancia: ${mensajeDe(e)}`);
    return;
  }
  if (enInicio) {
    elementoFirma("titulo-asunto", HTMLElement).textContent = "Votaciones";
    // Pegar un paquete es cosa de la página de su órgano.
    elementoFirma("paquete-pegar", HTMLDetailsElement).hidden = true;
    // Casi todo el mundo viene a entrar: «Crear mi passkey», después.
    elementoFirma("sesion", HTMLElement).after(elementoFirma("alta", HTMLDetailsElement));
  }
  // En la vista del órgano, el libro de actas va con los asuntos terminados.
  if (!enInicio && !asunto) elementoFirma("organo-terminados", HTMLElement).after(elementoFirma("libro", HTMLElement));
  pintarSesion();
  // Sin sesión, «Crear mi passkey» se abre solo si este navegador no recuerda
  // ninguna; en el inicio, plegado siempre: casi todo el mundo viene a entrar.
  elementoFirma("alta", HTMLDetailsElement).open = !sesionActual && !enInicio && passkeysRecordadas().length === 0;
  if (!sesionActual) {
    avisar(enInicio ? "Entra con tu passkey para ver tus órganos y lo que te toca." : "Entra con tu passkey para ver el órgano.");
    if (enInicio) usarLoLlegadoEnElInicio();
    else usarLoLlegado();
    if (vuelta) avisar(vuelta);
    return;
  }
  await (enInicio ? cargarInicio() : cargar());
  if (vuelta) avisar(vuelta);
}

/** Lee el órgano y el asunto con la sesión abierta, y lo pinta todo. */
async function cargar() {
  try {
    await recargar();
    await pintarNovedades();
    const { yo, constituido, faltaMiFirma } = quienSoy();
    avisar(
      !constituido
        ? constitucionActual?.acto
          ? faltaMiFirma
            ? "Listo. Hay un borrador de la constitución: fírmalo con tu passkey, en «Constituir el órgano»."
            : "Listo. Hay un borrador de la constitución: cada miembro lo firma con su passkey."
          : "Listo. El órgano no está constituido: prepara el borrador de la constitución."
        : !asunto
          ? "Listo. Estos son los asuntos del órgano."
          : exportacionActual
            ? enElCenso()
              ? "Listo. Elige qué firmas."
              : yo
                ? "Listo. No estás en el censo de este asunto."
                : "Listo. Como operas la instancia, envías la propuesta del asunto."
            : "Listo. El asunto no está abierto: quien lo abre rellena «Abrir el asunto».",
    );
  } catch (e) {
    avisar(
      !miMiembro() && !sesionActual?.operador && sesionActual?.libros?.includes(organo)
        ? `No eres miembro del órgano ${organo}, pero puedes leer su libro de actas: está abajo, en «El libro de actas».`
        : `No se ha podido leer el órgano o el asunto: ${mensajeDe(e)}`,
    );
    return;
  }
  usarLoLlegado();
}

void empezar();
