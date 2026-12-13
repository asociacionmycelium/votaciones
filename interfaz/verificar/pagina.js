// @ts-check
// La página de verificación sin conexión (D30, A7, R14): lee los ficheros que
// elige quien verifica, los pasa al verificador en WebAssembly y enseña el
// informe. No sale a la red: la CSP de la página no lo deja.
//
// interfaz/ensamblar.py quita las dos líneas de import y junta este fichero con
// el pegamento de wasm-bindgen y con verificacion.js en un solo módulo.
import { initSync, verificar } from "votaciones-wasm";
import {
  TIPOS_DE_FICHERO,
  bytesDeBase64,
  clasificarFichero,
  gruposDeAvisos,
  informeDe,
  resumenDeInforme,
  sha256Hex,
} from "./verificacion.js";

/**
 * @typedef {import("./verificacion.js").TipoDeFichero} TipoDeFichero
 * @typedef {import("./verificacion.js").ResultadoVerificacion} ResultadoVerificacion
 * @typedef {import("./verificacion.js").GrupoDeAvisos} GrupoDeAvisos
 * @typedef {{ nombre: string, datos: Uint8Array, sha: string }} FicheroCargado
 */

/** @type {Record<TipoDeFichero, FicheroCargado | null>} */
const cargados = { exportacion: null, acta: null, confianza: null, organo: null, recibos: null, libro: null };
let nucleoListo = false;

/**
 * @template {HTMLElement} T
 * @param {string} id
 * @param {new () => T} clase
 * @returns {T}
 */
function elemento(id, clase) {
  const e = document.getElementById(id);
  if (!(e instanceof clase)) throw new Error(`falta el elemento #${id}`);
  return e;
}

/**
 * Un elemento nuevo con su texto, siempre con textContent: el contenido de los
 * ficheros no se interpreta como HTML.
 * @param {string} etiqueta
 * @param {string} [texto]
 * @param {string} [clase]
 */
function nuevo(etiqueta, texto, clase) {
  const e = document.createElement(etiqueta);
  if (texto !== undefined) e.textContent = texto;
  if (clase) e.className = clase;
  return e;
}

/** @param {string} mensaje */
function estado(mensaje) {
  elemento("estado", HTMLElement).textContent = mensaje;
}

/** @param {TipoDeFichero} tipo */
function pintarFichero(tipo) {
  const info = elemento(`info-${tipo}`, HTMLElement);
  const quitar = document.getElementById(`quitar-${tipo}`);
  const f = cargados[tipo];
  info.replaceChildren();
  if (f) {
    info.append(nuevo("span", f.nombre, "nombre"), nuevo("code", `SHA-256 ${f.sha}`, "huella"));
  } else {
    info.append(nuevo("span", tipo === "exportacion" ? "Ningún fichero elegido." : "Sin fichero: es opcional.", "vacio"));
  }
  if (quitar) quitar.hidden = !f;
}

/** @param {File} fichero */
async function leer(fichero) {
  const datos = new Uint8Array(await fichero.arrayBuffer());
  return { nombre: fichero.name, datos, sha: await sha256Hex(datos) };
}

/**
 * @param {TipoDeFichero} tipo
 * @param {File | null} fichero
 */
async function cargar(tipo, fichero) {
  cargados[tipo] = fichero ? await leer(fichero) : null;
  pintarFichero(tipo);
  comprobar();
}

/**
 * Una lista con un elemento por mensaje.
 * @param {string} etiqueta
 * @param {string[]} mensajes
 * @param {string} [clase]
 */
function lista(etiqueta, mensajes, clase) {
  const l = nuevo(etiqueta, undefined, clase);
  for (const m of mensajes) l.append(nuevo("li", m));
  return l;
}

/**
 * Un grupo de avisos: su explicación y los mensajes del núcleo, tal cual.
 * @param {GrupoDeAvisos} g
 */
function pintarGrupo(g) {
  const item = nuevo("li");
  item.append(nuevo("p", g.explicacion, "explicacion"), lista("ul", g.avisos, "mensajes"));
  return item;
}

/** @param {ResultadoVerificacion} r */
function pintarInforme(r) {
  const resultado = elemento("resultado", HTMLElement);
  const resumen = resumenDeInforme(r, {
    conActa: cargados.acta !== null,
    conConfianza: cargados.confianza !== null,
    conOrgano: cargados.organo !== null,
    conRecibos: cargados.recibos !== null,
    conLibro: cargados.libro !== null,
  });
  /** @type {HTMLElement[]} */
  const partes = [
    nuevo("p", r.verifica ? "Verifica" : "No verifica", `sello ${r.verifica ? "bien" : "mal"}`),
    nuevo("p", resumen.titular, "titular"),
    nuevo("p", resumen.detalle, "resumen"),
  ];
  if (resumen.pasos.length) {
    partes.push(nuevo("h3", "Qué hacer ahora"), lista("ul", resumen.pasos, "pasos-siguientes"));
  }

  if (r.fallos.length) {
    partes.push(nuevo("h3", `Fallos (${r.fallos.length})`));
    const fallos = lista("ol", r.fallos, "fallos");
    fallos.firstElementChild?.classList.add("primero");
    partes.push(fallos);
  }

  const grupos = gruposDeAvisos(r.avisos);
  const atencion = grupos.filter((g) => g.grupo === "atencion");
  const normales = grupos.filter((g) => g.grupo === "normal");
  if (atencion.length) {
    const n = atencion.reduce((s, g) => s + g.avisos.length, 0);
    partes.push(nuevo("h3", `Piden atención (${n})`));
    const l = nuevo("ul", undefined, "avisos atencion");
    for (const g of atencion) l.append(pintarGrupo(g));
    partes.push(l);
  }
  if (normales.length) {
    const n = normales.reduce((s, g) => s + g.avisos.length, 0);
    const detalles = nuevo("details", undefined, "plegado normales");
    detalles.append(nuevo("summary", `Avisos normales (${n}): lo esperado, no hace falta hacer nada`));
    const l = nuevo("ul", undefined, "avisos");
    for (const g of normales) l.append(pintarGrupo(g));
    detalles.append(l);
    partes.push(detalles);
  }

  const ok = nuevo("details", undefined, "plegado ok");
  ok.append(nuevo("summary", `Lo que se ha comprobado y está bien (${r.ok.length})`), lista("ul", r.ok));
  partes.push(ok);

  resultado.replaceChildren(...partes);
  resultado.hidden = false;
}

/** @param {string} mensaje */
function pintarError(mensaje) {
  const resultado = elemento("resultado", HTMLElement);
  resultado.replaceChildren(
    nuevo("p", "No verifica", "sello mal"),
    nuevo("p", "El fichero de las autoridades de confianza no vale.", "titular"),
    nuevo("p", mensaje, "resumen"),
    nuevo("p", "Quítalo y vuelve a mirar el resultado, o pide el fichero bueno a la organización.", "resumen"),
  );
  resultado.hidden = false;
}

function comprobar() {
  const resultado = elemento("resultado", HTMLElement);
  const { exportacion, acta, confianza, organo, recibos, libro } = cargados;
  if (!nucleoListo) return;
  if (!exportacion) {
    resultado.hidden = true;
    resultado.replaceChildren();
    return;
  }
  try {
    pintarInforme(
      informeDe(
        verificar,
        exportacion.datos,
        acta?.datos ?? null,
        confianza?.datos ?? null,
        organo?.datos ?? null,
        recibos?.datos ?? null,
        libro?.datos ?? null,
      ),
    );
  } catch (e) {
    // Solo el fichero de confianza da un error: lo demás va en el informe.
    pintarError(`El fichero de confianza no vale: ${e instanceof Error ? e.message : String(e)}`);
  }
}

function prepararFicheros() {
  for (const tipo of TIPOS_DE_FICHERO) {
    const entrada = elemento(`fichero-${tipo}`, HTMLInputElement);
    entrada.addEventListener("change", () => {
      void cargar(tipo, entrada.files?.[0] ?? null);
    });
    const quitar = document.getElementById(`quitar-${tipo}`);
    quitar?.addEventListener("click", () => {
      entrada.value = "";
      void cargar(tipo, null);
    });
    pintarFichero(tipo);
  }

  // Soltar uno o varios ficheros en cualquier sitio de la página: cada uno va
  // a su sitio por su contenido.
  const zona = document.documentElement;
  zona.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    zona.classList.add("soltando");
  });
  zona.addEventListener("dragleave", (ev) => {
    if (ev.relatedTarget === null) zona.classList.remove("soltando");
  });
  zona.addEventListener("drop", (ev) => {
    ev.preventDefault();
    zona.classList.remove("soltando");
    const ficheros = Array.from(ev.dataTransfer?.files ?? []);
    void (async () => {
      for (const f of ficheros) {
        const leido = await leer(f);
        const tipo = clasificarFichero(leido.datos);
        cargados[tipo] = leido;
        elemento(`fichero-${tipo}`, HTMLInputElement).value = "";
        pintarFichero(tipo);
      }
      comprobar();
    })();
  });
}

async function arrancar() {
  prepararFicheros();
  try {
    const bytes = bytesDeBase64(elemento("nucleo", HTMLScriptElement).text);
    // Se compila de forma asíncrona: los navegadores limitan la compilación
    // síncrona de módulos grandes en el hilo principal.
    initSync({ module: await WebAssembly.compile(/** @type {BufferSource} */ (bytes)) });
    nucleoListo = true;
    estado("El verificador está listo. Esta página no se conecta a nada.");
    comprobar();
  } catch (e) {
    estado(`El verificador no ha podido arrancar: ${e instanceof Error ? e.message : String(e)}`);
  }
}

void arrancar();
