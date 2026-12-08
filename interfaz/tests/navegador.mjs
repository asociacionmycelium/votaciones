// La prueba en navegador de las dos páginas (D30, D31, #12): el programa
// `votaciones-servidor` sirve la página que firma, y un Chrome sin ventana, con
// un autenticador virtual de WebAuthn, lleva un asunto por escrito de principio
// a fin. Las passkeys se crean en la página, y la apertura, los votos y las
// firmas del acta se firman en ella. Al final, la página de verificación sin
// conexión, abierta como fichero, da el registro por bueno.
//
// No usa ninguna dependencia: habla con Chrome por el protocolo de DevTools
// (CDP) con el WebSocket de Node. Las reglas tienen plazos de un minuto
// (crates/servidor/ejemplos/junta-de-prueba-rapida.yaml), así que tarda de dos
// a tres minutos. Datos y claves inventados; los sellos no salen a ningún
// servicio (`sellado: ninguno`).
//
// Antes: interfaz/construir.sh y `cargo build --release -p votaciones-servidor`.
//
//   SERVIDOR=target/release/votaciones-servidor CHROME=<chrome o chromium> \
//     node interfaz/tests/navegador.mjs
//
// Con VOTACIONES_NAVEGADOR_SALIDA=<directorio>, deja allí `exportacion.json` y
// `acta.txt`, para pasarlos por `votaciones-verificar`. Con CI=true, Chrome va
// con --no-sandbox: Ubuntu 24.04 no deja crear el sandbox sin privilegios.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { fechaDeActo, huellaDe } from "../firmar/firma.js";

const raiz = join(dirname(fileURLToPath(import.meta.url)), "../..");
const ORGANO = "junta_de_prueba";
const ASUNTO = "A-7";
const TEXTO = "Se acuerda comprar seis sillas para la sala de reuniones, por un máximo de 600 euros.";
const ESPERA_CAPA = 4 * 60_000;
const ESPERA_PAGINA = 30_000;

const servidorBin = resolve(requerida("SERVIDOR"));
const chromeBin = requerida("CHROME");

const sha256 = (datos) => createHash("sha256").update(datos).digest();
const sumas = Object.fromEntries(
  readFileSync(join(raiz, "interfaz/SHA256SUMS"), "utf8").trim().split("\n").map((l) => l.split("  ").reverse()),
);

const { initSync, huellaActo, hashEntrada } = await import(join(raiz, "target/wasm/web/votaciones_wasm.js"));
initSync({ module: readFileSync(join(raiz, "target/wasm/web/votaciones_wasm_bg.wasm")) });
const nucleo = { huellaActo, hashEntrada };

const inicio = Date.now();
/** @param {string} mensaje */
const paso = (mensaje) => console.error(`${String(Math.round((Date.now() - inicio) / 1000)).padStart(4)} s: ${mensaje}`);

function requerida(nombre) {
  const valor = process.env[nombre];
  if (!valor) {
    console.error(`falta la variable ${nombre} (ver la cabecera de interfaz/tests/navegador.mjs)`);
    process.exit(2);
  }
  return valor;
}

const dormir = (ms) => new Promise((r) => setTimeout(r, ms));

/** Un puerto local libre en este momento. */
function puertoLibre() {
  return new Promise((ok, mal) => {
    const s = createServer();
    s.on("error", mal);
    s.listen(0, "127.0.0.1", () => {
      const { port } = /** @type {import("node:net").AddressInfo} */ (s.address());
      s.close(() => ok(port));
    });
  });
}

/** Pregunta hasta que `comprobar` da algo que no es falso, o se acaba el tiempo. */
async function esperar(descripcion, limite, comprobar, cada = 500) {
  const fin = Date.now() + limite;
  let ultimo;
  for (;;) {
    try {
      const valor = await comprobar();
      if (valor) return valor;
    } catch (e) {
      ultimo = e;
    }
    if (Date.now() > fin) throw new Error(`no llega: ${descripcion}${ultimo ? ` (${ultimo.message})` : ""}`);
    await dormir(cada);
  }
}

// ---------------------------------------------------------------------------
// Un cliente mínimo del protocolo de DevTools (CDP), sobre el WebSocket de Node.

class Cdp {
  /** @param {WebSocket} ws */
  constructor(ws) {
    this.ws = ws;
    this.siguiente = 1;
    /** @type {Map<number, { ok: (v: any) => void, mal: (e: Error) => void, metodo: string }>} */
    this.pendientes = new Map();
    ws.addEventListener("message", (ev) => {
      const m = JSON.parse(String(ev.data));
      const p = m.id !== undefined ? this.pendientes.get(m.id) : undefined;
      if (!p) return;
      this.pendientes.delete(m.id);
      if (m.error) p.mal(new Error(`${p.metodo}: ${m.error.message}`));
      else p.ok(m.result);
    });
    ws.addEventListener("close", () => {
      for (const p of this.pendientes.values()) p.mal(new Error(`${p.metodo}: Chrome cerró la conexión`));
      this.pendientes.clear();
    });
  }

  /** @param {string} url */
  static async conectar(url) {
    const ws = new WebSocket(url);
    await new Promise((ok, mal) => {
      ws.addEventListener("open", ok, { once: true });
      ws.addEventListener("error", () => mal(new Error(`no se conecta a ${url}`)), { once: true });
    });
    return new Cdp(ws);
  }

  /**
   * @param {string} metodo
   * @param {object} [params]
   * @param {string} [sesion]
   */
  enviar(metodo, params = {}, sesion) {
    const id = this.siguiente++;
    return new Promise((ok, mal) => {
      this.pendientes.set(id, { ok, mal, metodo });
      this.ws.send(JSON.stringify({ id, method: metodo, params, ...(sesion ? { sessionId: sesion } : {}) }));
    });
  }

  cerrar() {
    this.ws.close();
  }
}

/** Una pestaña: evalúa JavaScript en la página y navega. */
class Pestana {
  /**
   * @param {Cdp} cdp
   * @param {string} sesion
   */
  constructor(cdp, sesion) {
    this.cdp = cdp;
    this.sesion = sesion;
  }

  /** @param {string} metodo @param {object} [params] */
  enviar(metodo, params) {
    return this.cdp.enviar(metodo, params, this.sesion);
  }

  /** Evalúa una expresión como si la hubiera hecho la persona (userGesture). */
  async evaluar(expresion) {
    const r = await this.enviar("Runtime.evaluate", {
      expression: expresion,
      awaitPromise: true,
      returnByValue: true,
      userGesture: true,
    });
    if (r.exceptionDetails) {
      throw new Error(`en la página: ${r.exceptionDetails.exception?.description ?? r.exceptionDetails.text}`);
    }
    return r.result.value;
  }

  /** @param {string} url */
  async navegar(url) {
    const r = await this.enviar("Page.navigate", { url });
    if (r.errorText) throw new Error(`no carga ${url}: ${r.errorText}`);
    await esperar(`la carga de ${url}`, ESPERA_PAGINA, () =>
      this.evaluar(`location.href === ${JSON.stringify(url)} && document.readyState === "complete"`),
    );
  }

  texto(id) {
    return this.evaluar(`document.getElementById(${JSON.stringify(id)})?.textContent ?? ""`);
  }

  /** El texto de #estado, que la página usa para lo que está haciendo y para los errores. */
  estado() {
    return this.texto("estado");
  }

  clic(selector) {
    return this.evaluar(`(() => {
      const e = document.querySelector(${JSON.stringify(selector)});
      if (!e) throw new Error("no está ${selector.replace(/"/g, "'")}");
      e.click();
      return true;
    })()`);
  }

  /** Espera un texto en #estado; si la página dice que no ha podido, falla ya. */
  async esperarEstado(descripcion, cumple) {
    return esperar(descripcion, ESPERA_PAGINA, async () => {
      const e = await this.estado();
      if (e.startsWith("No se ha podido") || e.includes("no ha podido arrancar")) throw new Error(`la página dice: ${e}`);
      return cumple(e) ? e : false;
    });
  }
}

// ---------------------------------------------------------------------------
// Los procesos: el servidor y Chrome. Se paran al salir, también si falla.

const temporal = mkdtempSync(join(tmpdir(), "votaciones-navegador-"));
/** @type {import("node:child_process").ChildProcess[]} */
const procesos = [];

function parar() {
  for (const p of procesos) if (p.exitCode === null) p.kill("SIGKILL");
}
process.on("exit", () => {
  parar();
  rmSync(temporal, { recursive: true, force: true });
});

const yaml = (ruta) => JSON.stringify(ruta);

/** @param {number} puerto */
function escribirConfig(puerto) {
  const docs = join(raiz, "docs");
  const reglas = join(raiz, "crates/servidor/ejemplos/junta-de-prueba-rapida.yaml");
  const texto = `# Instancia local de la prueba en navegador (interfaz/tests/navegador.mjs). Datos inventados.
instancia:
  origen: http://localhost:${puerto}
  rp_id: localhost
escucha: 127.0.0.1:${puerto}
almacenamiento:
  sqlite:
    registro: ${yaml(join(temporal, "datos/registro.sqlite"))}
    contenidos: ${yaml(join(temporal, "datos/contenidos.sqlite"))}
clave_instancia: ${yaml(join(temporal, "secretos/clave-instancia.key"))}
confianza: ${yaml(join(docs, "registro/ejemplos/confianza-de-prueba.json"))}
algoritmos: [ES256]
conservacion:
  deliberacion: P26W
  actos: sin_limite
  capa: sin_limite
sellado: ninguno
interfaz:
  firmar: ${yaml(join(raiz, "target/interfaz/firmar.html"))}
organos:
  - id: ${ORGANO}
    reglas: ${yaml(reglas)}
  - id: asamblea_de_prueba
    reglas: ${yaml(join(docs, "modelo-de-reglas/ejemplos/asamblea-de-prueba.yaml"))}
`;
  const ruta = join(temporal, "instancia.yaml");
  writeFileSync(ruta, texto);
  return { ruta, reglas };
}

/** @param {string} config @param {string} base */
async function arrancarServidor(config, base) {
  const log = [];
  const p = spawn(servidorBin, [config], { stdio: ["ignore", "ignore", "pipe"] });
  procesos.push(p);
  p.stderr.on("data", (d) => log.push(String(d)));
  const errores = () => log.join("").slice(-4000);
  await esperar("el servidor", 30_000, async () => {
    if (p.exitCode !== null) throw new Error(`el servidor terminó (${p.exitCode}):\n${errores()}`);
    const r = await fetch(`${base}/firmar`);
    return r.status !== undefined;
  }, 200).catch((e) => {
    throw new Error(`${e.message}\n${errores()}`);
  });
  return errores;
}

async function arrancarChrome() {
  const args = [
    "--headless=new",
    "--remote-debugging-port=0",
    `--user-data-dir=${join(temporal, "chrome")}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    ...(process.env.CI ? ["--no-sandbox"] : []),
    "about:blank",
  ];
  const p = spawn(chromeBin, args, { stdio: ["ignore", "ignore", "pipe"] });
  procesos.push(p);
  let salida = "";
  const url = await new Promise((ok, mal) => {
    const plazo = setTimeout(() => mal(new Error(`Chrome no abre DevTools:\n${salida}`)), ESPERA_PAGINA);
    p.on("exit", (codigo) => mal(new Error(`Chrome terminó (${codigo}):\n${salida}`)));
    p.stderr.on("data", (d) => {
      salida += String(d);
      const m = salida.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) {
        clearTimeout(plazo);
        ok(m[1]);
      }
    });
  });
  const cdp = await Cdp.conectar(url);
  const version = await cdp.enviar("Browser.getVersion");
  paso(`${version.product}`);
  const { targetId } = await cdp.enviar("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await cdp.enviar("Target.attachToTarget", { targetId, flatten: true });
  const pestana = new Pestana(cdp, sessionId);
  await pestana.enviar("Page.enable");
  await pestana.enviar("Runtime.enable");
  // WebAuthn pide que el documento tenga el foco; sin ventana, se emula.
  await pestana.enviar("Emulation.setFocusEmulationEnabled", { enabled: true });
  await pestana.enviar("WebAuthn.enable", { enableUI: false });
  await pestana.enviar("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, pestana };
}

// ---------------------------------------------------------------------------
// El asunto, por la API y en la página.

/** @param {string} base */
function api(base) {
  const ruta = (final_) => `${base}/v1/organos/${ORGANO}/asuntos/${ASUNTO}/${final_}`;
  return {
    async exportacion() {
      const r = await fetch(ruta("exportacion"));
      if (r.status === 404) return null;
      assert.equal(r.status, 200, `exportación: ${r.status}`);
      return r.json();
    },
    async acta() {
      const r = await fetch(ruta("acta"));
      assert.equal(r.status, 200, `acta: ${r.status}`);
      return r.text();
    },
    async propuesta(texto) {
      const r = await fetch(ruta("propuesta"), {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ texto }),
      });
      assert.equal(r.status, 201, `propuesta: ${r.status} ${await r.text()}`);
    },
  };
}

const tipos = (exp) => (exp?.entradas ?? []).map((e) => e.cabecera.tipo);

/**
 * Prepara el acto elegido y comprueba que la huella que enseña la página es la
 * del acto que enseña. Después firma y espera a que la página diga que el
 * registro lo tiene y verifica.
 *
 * @param {Pestana} pestana
 * @param {string} quien
 */
async function prepararYFirmar(pestana, quien) {
  await pestana.clic("#boton-preparar");
  const huella = await esperar(`la huella del acto de ${quien}`, ESPERA_PAGINA, async () => {
    const visible = await pestana.evaluar(`!document.getElementById("revisar").hidden`);
    if (!visible) {
      const e = await pestana.estado();
      if (e.startsWith("No se ha podido")) throw new Error(`la página dice: ${e}`);
      return false;
    }
    return (await pestana.texto("huella")).replace(/\s+/g, "");
  });
  const acto = JSON.parse(await pestana.texto("acto-json"));
  assert.equal(huella, huellaDe(nucleo, acto).hex, `${quien}: la huella enseñada no es la del acto enseñado`);
  await pestana.clic("#boton-firmar");
  const sello = await esperar(`el resultado de ${quien}`, ESPERA_PAGINA, async () => {
    const e = await pestana.estado();
    if (e.startsWith("No se ha podido")) throw new Error(`la página dice: ${e}`);
    return pestana.evaluar(
      `document.getElementById("resultado").hidden ? "" : (document.querySelector("#resultado .sello")?.textContent ?? "")`,
    );
  });
  if (sello !== "Registrado") throw new Error(`${quien}: «${sello}»: ${await pestana.texto("resultado")}`);
  const resultado = await pestana.texto("resultado");
  assert.match(resultado, new RegExp(`con la huella ${huella}`), `${quien}: ${resultado}`);
  paso(`${quien}: registrado (${huella.slice(0, 16)}…)`);
  return acto;
}

/**
 * Carga la página que firma, espera a que lea el asunto y elige el miembro y
 * el acto.
 *
 * @param {Pestana} pestana
 * @param {string} url
 * @param {string} miembro
 * @param {string} tipo
 */
async function elegir(pestana, url, miembro, tipo) {
  await pestana.navegar(url);
  await pestana.esperarEstado("la página lista", (e) => e.startsWith("Listo"));
  await pestana.evaluar(`(() => {
    const s = document.getElementById("miembro");
    s.value = ${JSON.stringify(miembro)};
    s.dispatchEvent(new Event("change"));
    return s.value === ${JSON.stringify(miembro)};
  })()`);
  await pestana.clic(`input[name="tipo"][value="${tipo}"]`);
}

async function principal() {
  const puerto = await puertoLibre();
  const base = `http://127.0.0.1:${puerto}`;
  const origen = `http://localhost:${puerto}`;
  const { ruta: config, reglas } = escribirConfig(puerto);
  const erroresServidor = await arrancarServidor(config, base);
  paso(`servidor en ${base}`);
  const { cdp, pestana } = await arrancarChrome();
  const asunto = api(base);
  const urlFirmar = `${origen}/firmar?organo=${ORGANO}&asunto=${ASUNTO}`;

  try {
    // La página que sirve la instancia es la publicada.
    const r = await fetch(`${base}/firmar?organo=${ORGANO}&asunto=${ASUNTO}`);
    const html = Buffer.from(await r.arrayBuffer());
    assert.equal(sha256(html).toString("hex"), sumas["firmar.html"], "la página servida no es la de interfaz/SHA256SUMS");
    assert.equal(r.headers.get("repr-digest"), `sha-256=:${sha256(html).toString("base64")}:`);

    // Las passkeys de los tres miembros, creadas en la página.
    await pestana.navegar(urlFirmar);
    await pestana.esperarEstado("la página lista", (e) => e.startsWith("Listo"));
    /** @type {Record<string, object>} */
    const credenciales = {};
    for (const m of ["M1", "M2", "M3"]) {
      await pestana.evaluar(`document.getElementById("seudonimo").value = ${JSON.stringify(m)}`);
      await pestana.clic("#boton-alta");
      await pestana.esperarEstado(`la passkey de ${m}`, (e) => e.startsWith(`Passkey creada para ${m}`));
      credenciales[m] = JSON.parse(await pestana.texto("credencial"));
      assert.equal(credenciales[m].alg, "ES256");
    }
    paso("tres passkeys creadas en la página");

    // La apertura: un minuto de deliberación y uno de votación, el mínimo de las
    // reglas, con un margen.
    const ahora = Date.now();
    const yamlReglas = readFileSync(reglas);
    const apertura = {
      formato: "votaciones/v1/acto",
      organo: ORGANO,
      asunto: ASUNTO,
      tipo: "apertura",
      miembro: "M1",
      fecha: fechaDeActo(new Date(ahora)),
      asunto_detalle: { tipo_de_asunto: "acuerdo", titulo: "Comprar sillas para la sala de reuniones (prueba)" },
      modalidad: "procedimiento_escrito",
      calendario: {
        deliberacion_hasta: fechaDeActo(new Date(ahora + 65_000)),
        votacion_hasta: fechaDeActo(new Date(ahora + 130_000)),
      },
      reglas: { fichero: basename(reglas), sha256: sha256(yamlReglas).toString("hex"), version_esquema: 1 },
      instancia: { origen, rp_id: "localhost" },
      deliberacion: { herramienta: "manual", hilo: null },
      censo: [
        ["M1", "presidencia"],
        ["M2", "secretaria"],
        ["M3", "tesoreria"],
      ].map(([miembro, cargo]) => ({ miembro, cargo, voto: true, credenciales: [credenciales[miembro]] })),
    };
    await pestana.evaluar(`(() => {
      const t = document.getElementById("acto-pegado");
      t.value = ${JSON.stringify(JSON.stringify(apertura, null, 2))};
      return true;
    })()`);
    const mostrada = await prepararYFirmar(pestana, "apertura (M1)");
    assert.deepEqual(mostrada, apertura, "la página no enseña la apertura que se pegó");
    await asunto.propuesta(TEXTO);
    assert.deepEqual(tipos(await asunto.exportacion()), ["apertura", "version_propuesta"]);

    // La tarea del programa abre la votación al terminar la deliberación.
    await esperar("apertura_votacion", ESPERA_CAPA, async () => tipos(await asunto.exportacion()).includes("apertura_votacion"), 2000);
    paso("votación abierta");
    for (const [miembro, opcion] of [
      ["M1", "a_favor"],
      ["M2", "a_favor"],
      ["M3", "en_contra"],
    ]) {
      await elegir(pestana, urlFirmar, miembro, "voto");
      const texto = await esperar(`el texto que vota ${miembro}`, ESPERA_PAGINA, () => pestana.texto("texto-voto"));
      assert.equal(texto, TEXTO, `${miembro} no ve el texto propuesto`);
      await pestana.clic(`input[name="opcion"][value="${opcion}"]`);
      const acto = await prepararYFirmar(pestana, `voto de ${miembro}`);
      assert.equal(acto.opcion, opcion);
    }

    // Y la cierra al terminar la votación, con el acta.
    await esperar("acta", ESPERA_CAPA, async () => tipos(await asunto.exportacion()).includes("acta"), 2000);
    paso("acta escrita");
    for (const [miembro, papel] of [
      ["M2", "levanta"],
      ["M1", "visa"],
    ]) {
      await elegir(pestana, urlFirmar, miembro, "firma_acta");
      const sha = await esperar(`el SHA-256 del acta para ${miembro}`, ESPERA_PAGINA, () => pestana.texto("sha-acta"));
      assert.match(sha, /Es el del registro\.$/, sha);
      await pestana.clic(`input[name="papel"][value="${papel}"]`);
      await prepararYFirmar(pestana, `firma del acta de ${miembro} (${papel})`);
    }

    const exp = await asunto.exportacion();
    assert.deepEqual(tipos(exp), [
      "apertura",
      "version_propuesta",
      "apertura_votacion",
      "voto",
      "voto",
      "voto",
      "cierre",
      "acta",
      "firma_acta",
      "firma_acta",
    ]);
    const cierre = exp.entradas.find((e) => e.cabecera.tipo === "cierre").contenido;
    assert.deepEqual(cierre.recuento, { a_favor: 2, en_contra: 1, abstencion: 0 });
    assert.equal(cierre.resultado, "adoptado");
    const acta = await asunto.acta();

    const salida = process.env.VOTACIONES_NAVEGADOR_SALIDA;
    const dirFicheros = salida ? resolve(salida) : join(temporal, "salida");
    mkdirSync(dirFicheros, { recursive: true });
    writeFileSync(join(dirFicheros, "exportacion.json"), JSON.stringify(exp, null, 2));
    writeFileSync(join(dirFicheros, "acta.txt"), acta);

    // La página de verificación sin conexión, abierta como fichero.
    await pestana.navegar(pathToFileURL(join(raiz, "target/interfaz/verificar.html")).href);
    await pestana.esperarEstado("el verificador listo", (e) => e.startsWith("El verificador está listo"));
    const { root } = await pestana.enviar("DOM.getDocument");
    for (const [tipo, fichero] of [
      ["exportacion", "exportacion.json"],
      ["acta", "acta.txt"],
    ]) {
      const { nodeId } = await pestana.enviar("DOM.querySelector", { nodeId: root.nodeId, selector: `#fichero-${tipo}` });
      await pestana.enviar("DOM.setFileInputFiles", { nodeId, files: [join(dirFicheros, fichero)] });
      await esperar(`el fichero ${fichero} en la página`, ESPERA_PAGINA, async () =>
        (await pestana.texto(`info-${tipo}`)).includes(fichero),
      );
    }
    const veredicto = await esperar("el informe de la página de verificación", ESPERA_PAGINA, () =>
      pestana.evaluar(`document.querySelector("#resultado .sello")?.textContent ?? ""`),
    );
    const informe = await pestana.texto("resultado");
    assert.equal(veredicto, "Verifica", informe);
    assert.match(informe, /acta: coincide con el registro y con el sello del cierre/);
    assert.match(informe, /acta firmada: levanta, visa/);
    paso("la página de verificación da el registro por bueno");
  } catch (e) {
    console.error(`\n#estado de la página: ${await pestana.estado().catch(() => "?")}`);
    console.error(`log del servidor:\n${erroresServidor()}`);
    throw e;
  } finally {
    cdp.cerrar();
  }
}

try {
  await principal();
  paso("bien");
} catch (e) {
  console.error(e);
  process.exitCode = 1;
} finally {
  parar();
}
