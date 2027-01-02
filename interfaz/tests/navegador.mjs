// La prueba en navegador de las dos páginas (D30, D31, #12): el programa
// `votaciones-servidor` sirve la página que firma, y un Chrome sin ventana, con
// un autenticador virtual de WebAuthn, lleva un asunto por escrito de principio
// a fin. Las passkeys se crean en la página; cada uno entra con la suya antes
// de nada (D34). Quien opera la instancia, con una passkey que va en la
// configuración y se añade al autenticador, prepara la constitución del
// órgano y envía la propuesta; la firma cada miembro (D33), y se firman la
// apertura, que cita el registro del órgano, los votos y las firmas del acta.
// Cada acto trae su recibo, que la página comprueba y guarda. Con el acta
// escrita, M1 sustituye su passkey (el alta con M2, que da fe, y la baja de la
// vieja) y M3 da de alta otra sin entrar (D37, D38); después M2 deja la
// Secretaría y entra M4, que firma sin entrar (D42), la instancia se reinicia
// con una clave nueva y M4 firma su rotación (D43). M2, que salió, sigue en el
// asunto y levanta el acta, M1 la visa con su passkey nueva, y M4 da de baja la
// de M2, que ya no está (D75). Esto último
// solo en local, no en el modo remoto. M4 crea su passkey en el inicio, sin
// órgano, y el enlace lleva a M2 al órgano donde da fe (D64). Con el acta visada, la página enlaza
// el libro de actas del órgano y lo descarga, con el acta dentro (D47). Al
// final, la página de verificación sin conexión, abierta como fichero, da el
// registro por bueno.
//
// El inicio (D64, #64): quien opera ve los órganos de la instancia, y M3
// llega a votar desde «Te toca», sin escribir la dirección del asunto.
//
// A la vez lleva otro asunto, de un tipo que no se vota (D46, #33): M1 lo
// abre sin fecha de votación, la instancia da cuenta del texto al acabar la
// deliberación, y M2 y M1 firman su acta. En el modo remoto, solo si las
// reglas del órgano tienen un tipo así que admite el procedimiento escrito.
//
// Y un tercero que pasa a sesión (D23, D27, #31), solo en local: M3 se opone
// al procedimiento escrito, M1, que preside, convoca la sesión desde la
// página y la vuelve a convocar (#34), y a la hora convocada M1 y M2
// firman su asistencia, M1 abre la votación, votan, M3 llega tarde y la página
// no le ofrece votar (#110), M1 la cierra, y M2 y M1 firman el acta. Las reglas rápidas
// piden 72 horas de antelación para convocar, como las del modelo, y dev las
// usa así: la instancia local lleva una copia con un minuto
// (`junta-de-prueba-sesion.yaml`, en el directorio temporal).
//
// Y un cuarto, también solo en local, en una sesión mixta con votos fuera de la
// plataforma (D68, #110): M2 registra la asistencia y el voto en papel de M3,
// M1 abre el enlace, los confirma y los envía, y M3 ve lo que registraron de
// él. La página de verificación lo da por bueno, con su aviso.
// Al final entra en el órgano M5, sin passkey, con la firma de M4, que da fe, y
// M1 abre un quinto asunto en sesión: por escrito, la página ya no lo ofrece.
//
// Y otro más, también solo en local, con una delegación (D70, D71, #148): M3
// delega en M1, que vota por sí mismo y en nombre de M3 con opciones distintas.
// M3 ve qué se votó en su nombre, el acta lo dice, y la página de verificación
// da el asunto por bueno.
//
// Los avisos por correo (D65, #24), solo en local: la instancia los manda a un
// servidor SMTP de esta prueba, en 127.0.0.1. M1 pone su dirección en la vista
// del órgano, y al final se mira lo que le ha llegado: el correo de prueba, el
// asunto que abre después y la votación abierta, con su enlace y sin el título.
//
// Entrar con la cuenta de la organización (D66, #23), solo en local: un
// proveedor de identidad falso de esta prueba, en 127.0.0.1, otro sitio para el
// navegador que `localhost`. M3 enlaza su cuenta, sale, entra con ella, lee el
// asunto y no puede cambiar nada sin su passkey.
//
// No usa ninguna dependencia: habla con Chrome por el protocolo de DevTools
// (CDP) con el WebSocket de Node. Las reglas tienen plazos de un minuto
// (crates/servidor/ejemplos/junta-de-prueba-rapida.yaml), así que tarda de tres
// a cuatro minutos. Datos y claves inventados; los sellos no salen a ningún
// servicio (`sellado: ninguno`).
//
// Antes: interfaz/construir.sh y `cargo build --release -p votaciones-servidor`.
//
//   SERVIDOR=target/release/votaciones-servidor CHROME=<chrome o chromium> \
//     node interfaz/tests/navegador.mjs
//
// Con VOTACIONES_NAVEGADOR_SALIDA=<directorio>, deja allí `exportacion.json`,
// `acta.txt`, `organo.json` y `recibos.json`, descargados desde la página, para
// pasarlos por `votaciones-verificar`; y los del asunto que no se vota, con el
// prefijo `dar-cuenta-`, los del asunto que pasa a sesión, con `sesion-`, y los
// del que lleva votos en papel, con `papel-`, y los del que lleva un voto
// delegado, con `delegado-`, que se verifican con el mismo `organo.json`. Con CI=true, Chrome va
// con --no-sandbox: Ubuntu 24.04 no deja crear el sandbox sin privilegios.
//
// **El modo remoto** (D36, la skill validar-qa) lleva el mismo asunto en una
// instancia desplegada, sin arrancar el servidor:
//
//   VOTACIONES_VALIDACION_CLAVES=<fichero> ASUNTO=<id> CHROME=<chrome> \
//     [VOTACIONES_SUMAS=<SHA256SUMS de la versión>] [VERIFICAR=<votaciones-verificar>] \
//     node interfaz/tests/navegador.mjs
//
// El fichero, fuera de git y con permisos 600, lo crea
// `.claude/skills/validar-qa/scripts/claves.mjs`. Lleva el origen y el
// `rp_id` de la instancia, el órgano de la validación, la passkey de quien
// opera (su credencial va en `operadores` de la instancia) y, desde la primera
// ejecución, las passkeys de los miembros. La primera ejecución constituye el
// órgano y guarda esas passkeys; las siguientes las cargan en el autenticador
// virtual y solo abren un asunto nuevo. Con VERIFICAR, al final espera a que
// la instancia haya enviado a los calendarios el sello de cada fase.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { mkdtempSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createServerHttp } from "node:http";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { base64url, fechaDeActo, huellaDe } from "../firmar/firma.js";

const raiz = join(dirname(fileURLToPath(import.meta.url)), "../..");
const ficheroClaves = process.env.VOTACIONES_VALIDACION_CLAVES;
const remoto = Boolean(ficheroClaves);
/** Lo que hay en el fichero de claves de la validación (modo remoto). */
const claves = remoto ? JSON.parse(readFileSync(resolve(ficheroClaves), "utf8")) : null;
const ORGANO = remoto ? claves.organo : "junta_de_prueba";
const ASUNTO = remoto ? requerida("ASUNTO") : "A-7";
const TITULO = "Comprar sillas para la sala de reuniones (prueba)";
const TEXTO = "Se acuerda comprar seis sillas para la sala de reuniones, por un máximo de 600 euros.";
/** El asunto que no se vota (D46): se da cuenta de un texto. */
const CUENTA = remoto ? `${ASUNTO}-cuenta` : "A-8";
const TITULO_CUENTA = "Informe de la tesorería del trimestre (prueba)";
const TEXTO_CUENTA = "La tesorería informa de que en el trimestre se gastaron 120 euros en material de oficina.";
/** El asunto que pasa a sesión (D23, #31): solo en local, porque las reglas de dev piden días de antelación. */
const SESION = "A-9";
const TITULO_SESION = "Cambiar el horario de la sala de reuniones (prueba)";
const TEXTO_SESION = "Se acuerda abrir la sala de reuniones los sábados de 10 a 14 horas.";
/** El asunto con votos en papel (D68, #110): solo en local, como el de la sesión. */
const PAPEL = "A-10";
const TITULO_PAPEL = "Renovar el seguro de la sala de reuniones (prueba)";
const TEXTO_PAPEL = "Se acuerda renovar un año el seguro de la sala de reuniones.";
/** El asunto con un voto delegado (D71, #148): solo en local. */
const DELEGADO = "A-12";
const TITULO_DELEGADO = "Cambiar la cerradura de la sala de reuniones (prueba)";
const TEXTO_DELEGADO = "Se acuerda cambiar la cerradura de la sala de reuniones, por un máximo de 200 euros.";
/** El asunto con un votante invitado (D72). Solo en local. */
const INVITADO = "A-13";
const TITULO_INVITADO = "Elegir a quien da el taller de primavera (prueba)";
const TEXTO_INVITADO = "Se acuerda encargar el taller de primavera a la persona que propone la comisión.";
const REUNION = "A-11";
const TITULO_REUNION = "Pintar la sala de reuniones (prueba)";
/** La dirección inventada de M1 para los avisos (D65): solo en local. */
const CORREO_M1 = "m1@correo.example";
const SECRETO_OIDC = "secreto-inventado";
const ESPERA_CAPA = 4 * 60_000;
const ESPERA_PAGINA = 30_000;
const ESPERA_SELLOS = 10 * 60_000;

const servidorBin = remoto ? "" : resolve(requerida("SERVIDOR"));
const chromeBin = requerida("CHROME");

const sha256 = (datos) => createHash("sha256").update(datos).digest();
const sumas = Object.fromEntries(
  readFileSync(resolve(process.env.VOTACIONES_SUMAS ?? join(raiz, "interfaz/SHA256SUMS")), "utf8")
    .trim()
    .split("\n")
    .map((l) => l.split("  ").reverse()),
);

const { initSync, huellaActo, hashEntrada, retoDeSesion } = await import(join(raiz, "target/wasm/web/votaciones_wasm.js"));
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

/** Una fecha para un campo `datetime-local`, en la hora local (Chrome usa la misma zona). */
function fechaLocal(d) {
  const dos = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${dos(d.getMonth() + 1)}-${dos(d.getDate())}T${dos(d.getHours())}:${dos(d.getMinutes())}:${dos(d.getSeconds())}`;
}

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
/**
 * Un fichero descargado, cuando Chrome ha terminado de escribirlo: existe
 * antes de tener su contenido. Si es JSON, cuando se lee entero; si no,
 * `false`.
 * @param {string} ruta
 */
function descargaCompleta(ruta) {
  try {
    const b = readFileSync(ruta);
    if (b.length === 0) return false;
    if (ruta.endsWith(".json")) JSON.parse(b.toString("utf8"));
    return b;
  } catch {
    return false;
  }
}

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

  /**
   * Abre un enlace con un fragmento (D40), como si se pulsara en un mensaje.
   * La página lee el fragmento y lo quita de la dirección: espera a eso.
   * @param {string} url
   */
  async abrirEnlace(url) {
    const r = await this.enviar("Page.navigate", { url });
    if (r.errorText) throw new Error(`no carga ${url}: ${r.errorText}`);
    const sinFragmento = url.split("#")[0];
    await esperar("la página del enlace, sin el fragmento", ESPERA_PAGINA, () =>
      this.evaluar(`location.href === ${JSON.stringify(sinFragmento)} && document.readyState === "complete"`),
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

/**
 * La passkey de quien opera la instancia: la crea Node, su credencial va en
 * `operadores` y su clave privada se añade al autenticador virtual (D34).
 */
function passkeyDeOperador() {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return passkeyDesde(privateKey);
}

/**
 * La passkey de quien opera desde su clave privada. El id de la credencial es
 * el principio del SHA-256 de la clave pública, como en `claves.mjs`.
 * @param {import("node:crypto").KeyObject} privateKey
 */
function passkeyDesde(privateKey) {
  const spki = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  const idBytes = sha256(spki).subarray(0, 16);
  return {
    privateKey,
    idBytes,
    credencial: { metodo: "webauthn", id: base64url(idBytes), alg: "ES256", clave_publica: base64url(spki) },
    pkcs8: privateKey.export({ type: "pkcs8", format: "der" }),
  };
}

/** @param {string} pkcs8 en base64 */
const clavePrivada = (pkcs8) => createPrivateKey({ key: Buffer.from(pkcs8, "base64"), format: "der", type: "pkcs8" });

/** Guarda el fichero de claves de la validación sin dejarlo a medias, con permisos 600. */
function guardarClaves() {
  const temporalClaves = `${resolve(ficheroClaves)}.nuevo`;
  writeFileSync(temporalClaves, `${JSON.stringify(claves, null, 2)}\n`, { mode: 0o600 });
  renameSync(temporalClaves, resolve(ficheroClaves));
}

/**
 * Entra desde Node con la passkey de quien opera, como lo haría su
 * navegador, y da la cookie de la sesión: para leer por la API.
 * @param {string} base @param {string} origen @param {string} rpId @param {ReturnType<typeof passkeyDeOperador>} operador
 */
async function cookieDeOperador(base, origen, rpId, operador) {
  const { nonce } = await (await fetch(`${base}/v1/sesion/reto`, { method: "POST", headers: { origin: origen } })).json();
  const clientDataJSON = Buffer.from(
    JSON.stringify({ type: "webauthn.get", challenge: retoDeSesion(nonce), origin: origen, crossOrigin: false }),
  );
  const authenticatorData = Buffer.concat([sha256(rpId), Buffer.from([0x05, 0, 0, 0, 1])]);
  const firma = sign("sha256", Buffer.concat([authenticatorData, sha256(clientDataJSON)]), {
    key: operador.privateKey,
    dsaEncoding: "der",
  });
  const r = await fetch(`${base}/v1/sesion`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: origen },
    body: JSON.stringify({
      nonce,
      credencial: operador.credencial.id,
      authenticator_data: base64url(authenticatorData),
      client_data_json: base64url(clientDataJSON),
      firma: base64url(firma),
    }),
  });
  assert.equal(r.status, 200, `entrar desde Node: ${r.status} ${await r.text()}`);
  const setCookie = r.headers.get("set-cookie") ?? "";
  const cookie = setCookie.split(";")[0];
  assert.match(cookie, /^votaciones_sesion=./);
  // Lo que pide D34 a la cookie, también a través del proxy.
  const atributos = setCookie.split(";").slice(1).map((a) => a.trim().toLowerCase());
  for (const a of ["secure", "httponly", "samesite=strict", "path=/"]) {
    assert.ok(atributos.includes(a), `la cookie de sesión no lleva ${a}: ${atributos.join("; ")}`);
  }
  return cookie;
}

/**
 * Un servidor SMTP mínimo en 127.0.0.1, para los avisos (D65): acepta todo y
 * guarda cada correo con su destinatario, el título y el texto decodificados.
 */
async function arrancarCorreo() {
  /** @type {{ para: string, titulo: string, texto: string }[]} */
  const correos = [];
  const deQp = (t) => Buffer.from(t.replace(/=\r\n/g, "").replace(/=([0-9A-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))), "latin1").toString("utf8");
  const deTitulo = (t) =>
    t.replace(/\?=\s+=\?/g, "?==?").replace(/=\?utf-8\?([bq])\?([^?]*)\?=/gi, (_, como, x) =>
      como.toLowerCase() === "b" ? Buffer.from(x, "base64").toString("utf8") : deQp(x.replace(/_/g, " ")));
  const servidor = createServer((con) => {
    let resto = "";
    let para = "";
    let datos = false;
    const di = (r) => con.write(`${r}\r\n`);
    con.on("error", () => {});
    con.on("data", (d) => {
      resto += d.toString("latin1");
      for (;;) {
        const fin = resto.indexOf(datos ? "\r\n.\r\n" : "\r\n");
        if (fin < 0) return;
        const trozo = resto.slice(0, fin);
        resto = resto.slice(fin + (datos ? 5 : 2));
        if (datos) {
          datos = false;
          const corte = trozo.indexOf("\r\n\r\n");
          const cabeceras = trozo.slice(0, corte).replace(/\r\n[ \t]/g, " ");
          const cabecera = (n) => new RegExp(`^${n}: (.*)$`, "im").exec(cabeceras)?.[1].trim() ?? "";
          const cuerpo = trozo.slice(corte + 4).replace(/^\.\./gm, ".");
          const como = cabecera("Content-Transfer-Encoding").toLowerCase();
          const texto = como === "base64" ? Buffer.from(cuerpo, "base64").toString("utf8") : como === "quoted-printable" ? deQp(cuerpo) : cuerpo;
          correos.push({ para, titulo: deTitulo(cabecera("Subject")), texto });
          di("250 recibido");
          continue;
        }
        const orden = trozo.toUpperCase();
        if (orden.startsWith("RCPT TO:")) para = trozo.slice(8).replace(/[<>\s]/g, "");
        if (orden === "DATA") {
          datos = true;
          di("354 sigue");
        } else di(orden === "QUIT" ? "221 adios" : "250 vale");
      }
    });
    di("220 prueba.example");
  });
  servidor.unref();
  await new Promise((r) => servidor.listen(0, "127.0.0.1", () => r(undefined)));
  const dir = servidor.address();
  return { puerto: dir && typeof dir === "object" ? dir.port : 0, correos };
}

/**
 * Un proveedor de identidad mínimo en 127.0.0.1 (D66), con una sola cuenta:
 * una página con un botón, el código de un solo uso con PKCE y el token
 * firmado con ES256.
 */
async function arrancarProveedor() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  /** @type {Map<string, URLSearchParams>} */
  const codigos = new Map();
  let emisor = "";
  const b64 = (/** @type {unknown} */ v) => Buffer.from(JSON.stringify(v)).toString("base64url");
  const servidor = createServerHttp(async (req, res) => {
    const url = new URL(req.url ?? "/", emisor);
    const json = (/** @type {number} */ estado, /** @type {unknown} */ v) => {
      res.writeHead(estado, { "content-type": "application/json" });
      res.end(JSON.stringify(v));
    };
    if (url.pathname === "/.well-known/openid-configuration") {
      return json(200, { issuer: emisor, authorization_endpoint: `${emisor}/entrar`, token_endpoint: `${emisor}/token`, jwks_uri: `${emisor}/claves` });
    }
    if (url.pathname === "/claves") return json(200, { keys: [{ ...publicKey.export({ format: "jwk" }), kid: "1", use: "sig", alg: "ES256" }] });
    if (url.pathname === "/entrar") {
      const codigo = randomBytes(16).toString("base64url");
      codigos.set(codigo, url.searchParams);
      const vuelta = new URL(url.searchParams.get("redirect_uri") ?? "");
      vuelta.search = new URLSearchParams({ code: codigo, state: url.searchParams.get("state") ?? "" }).toString();
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      return res.end(`<!doctype html><title>Cuentas de prueba</title><a id="aceptar" href="${vuelta.href.replace(/&/g, "&amp;")}">Entrar</a>`);
    }
    if (url.pathname === "/token" && req.method === "POST") {
      let cuerpo = "";
      for await (const trozo of req) cuerpo += trozo;
      const datos = new URLSearchParams(cuerpo);
      const p = codigos.get(datos.get("code") ?? "");
      codigos.delete(datos.get("code") ?? "");
      const secreto = `Basic ${Buffer.from(`votaciones:${SECRETO_OIDC}`).toString("base64")}`;
      if (!p || req.headers.authorization !== secreto || p.get("code_challenge") !== sha256(datos.get("code_verifier") ?? "").toString("base64url")) {
        return json(400, { error: "invalid_grant" });
      }
      const ahora = Math.floor(Date.now() / 1000);
      const mensaje = `${b64({ alg: "ES256", kid: "1" })}.${b64({ iss: emisor, sub: "cuenta-inventada", aud: "votaciones", nonce: p.get("nonce"), iat: ahora, auth_time: ahora, exp: ahora + 60 })}`;
      const firma = sign("sha256", Buffer.from(mensaje), { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
      return json(200, { access_token: "x", token_type: "Bearer", id_token: `${mensaje}.${firma}` });
    }
    return json(404, {});
  });
  servidor.unref();
  await new Promise((r) => servidor.listen(0, "127.0.0.1", () => r(undefined)));
  const dir = servidor.address();
  emisor = `http://127.0.0.1:${dir && typeof dir === "object" ? dir.port : 0}`;
  return emisor;
}

/** @param {number} puerto @param {object} credencialDeOperador @param {number} puertoCorreo @param {string} emisor */
function escribirConfig(puerto, credencialDeOperador, puertoCorreo, emisor) {
  const docs = join(raiz, "docs");
  // Las reglas rápidas piden 72 horas de antelación para convocar, como las
  // del modelo, y dev las usa así. Para recorrer la sesión en minutos, esta
  // instancia lleva una copia con un minuto, con otro nombre. La copia pide
  // también el acuse de lectura en `dar_cuenta` (D59), que dev no pide.
  const rapidas = readFileSync(join(raiz, "crates/servidor/ejemplos/junta-de-prueba-rapida.yaml"), "utf8");
  const ANTELACION = "antelacion_minima: PT72H";
  if (!rapidas.includes(ANTELACION)) throw new Error(`las reglas rápidas ya no llevan «${ANTELACION}»: revisa la copia de navegador.mjs`);
  // Y la oposición, hasta el cierre: para ver qué se dice a quien ya ha votado (#100).
  const OPOSICION = "plazo: hasta_abrir_votacion";
  if (!rapidas.includes(OPOSICION)) throw new Error(`las reglas rápidas ya no llevan «${OPOSICION}»: revisa la copia de navegador.mjs`);
  const DAR_CUENTA = "dar_cuenta: { se_vota: false }";
  if (!rapidas.includes(DAR_CUENTA)) throw new Error(`las reglas rápidas ya no llevan «${DAR_CUENTA}»: revisa la copia de navegador.mjs`);
  // Y los votos en papel o a mano alzada en una sesión mixta (D68, #110).
  const SESIONES = "  sesion: [telematica]\n";
  if (!rapidas.includes(SESIONES)) throw new Error(`las reglas rápidas ya no llevan «${SESIONES.trim()}»: revisa la copia de navegador.mjs`);
  const CAMBIO = "  se_puede_cambiar_hasta_el_cierre: false\n";
  if (!rapidas.includes(CAMBIO)) throw new Error(`las reglas rápidas ya no llevan «${CAMBIO.trim()}»: revisa la copia de navegador.mjs`);
  // Y delegar el voto, una por persona (D71, #148).
  const DELEGACION = "delegacion:\n  permitida: false\n";
  if (!rapidas.includes(DELEGACION)) throw new Error("las reglas rápidas ya no llevan la delegación sin permitir: revisa la copia de navegador.mjs");
  // Y los votantes invitados, que los añade la presidencia (D72, #160).
  if (/^invitados:/m.test(rapidas)) throw new Error("las reglas rápidas ya llevan «invitados»: revisa la copia de navegador.mjs");
  const reglas = join(temporal, "junta-de-prueba-sesion.yaml");
  writeFileSync(
    reglas,
    rapidas
      .replace(
        /^# Reglas de la Junta de prueba con plazos de minutos/,
        "# Copia de la prueba en navegador: la antelación de la convocatoria, de un minuto, la oposición hasta el cierre, los votos en papel en una sesión mixta, la delegación del voto, los votantes invitados y el acuse de lectura en dar_cuenta.\n$&",
      )
      .replace(ANTELACION, "antelacion_minima: PT1M")
      .replace(SESIONES, "  sesion: [telematica, mixta]\n")
      .replace(
        CAMBIO,
        `${CAMBIO}  fuera_de_la_plataforma:\n    medios: [papel, mano_alzada]\n    registra: { cargo: secretaria }\n    confirma: { cargo: presidencia }\n`,
      )
      .replace(
        DELEGACION,
        "delegacion:\n  permitida: true\n  en: miembros_con_voto\n  maximo_por_persona: 1\n  constancia: por_escrito\n  alcance: por_asunto\n",
      )
      .replace(OPOSICION, "plazo: hasta_cerrar_votacion")
      .replace(DAR_CUENTA, "dar_cuenta: { se_vota: false, acuse: true }")
      .concat("\ninvitados:\n  tipos_de_asunto: [acuerdo]\n  anade: { cargo: presidencia }\n  maximo: 1\n"),
  );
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
  libro_de_actas: sin_limite
sellado: ninguno
interfaz:
  firmar: ${yaml(join(raiz, "target/interfaz/firmar.html"))}
organos:
  - id: ${ORGANO}
    reglas: ${yaml(reglas)}
  - id: asamblea_de_prueba
    reglas: ${yaml(join(docs, "modelo-de-reglas/ejemplos/asamblea-de-prueba.yaml"))}
operadores:
  - nombre: operador
    credencial: ${JSON.stringify(credencialDeOperador)}
avisos:
  correo:
    servidor: 127.0.0.1
    puerto: ${puertoCorreo}
    cifrado: ninguno
    remitente: avisos@votaciones.example
oidc:
  emisor: ${emisor}
  cliente: votaciones
  secreto_en: VOTACIONES_OIDC_SECRETO
  nombre: la cuenta de prueba
`;
  const ruta = join(temporal, "instancia.yaml");
  writeFileSync(ruta, texto);
  return { ruta, reglas };
}

/**
 * Crea una clave de la instancia con el programa, como en una instalación.
 * @param {string} ruta
 */
function claveNueva(ruta) {
  mkdirSync(join(temporal, "secretos"), { recursive: true });
  const clave = spawnSync(servidorBin, ["--clave-nueva", ruta]);
  if (clave.status !== 0) throw new Error(`no se pudo crear la clave de la instancia:\n${clave.stderr}`);
}

/** @param {string} config @param {string} base */
async function arrancarServidor(config, base) {
  claveNueva(join(temporal, "secretos/clave-instancia.key"));
  return lanzarServidor(config, base);
}

/**
 * Rota la clave de la instancia como dice `docs/despliegue.md` (D43): la
 * nueva en otro fichero, la anterior en `claves_anteriores`, y el servidor se
 * reinicia sobre los mismos datos. Las sesiones, en memoria, se pierden.
 * @param {string} config @param {string} base
 */
async function reiniciarConClaveNueva(config, base) {
  const anterior = servidorActual;
  if (anterior && anterior.exitCode === null) {
    const fin = new Promise((r) => anterior.once("exit", r));
    anterior.kill("SIGTERM");
    await fin;
  }
  const nueva = join(temporal, "secretos/clave-instancia-2.key");
  claveNueva(nueva);
  const texto = readFileSync(config, "utf8").replace(
    /^clave_instancia: .*$/m,
    `clave_instancia: ${yaml(nueva)}\nclaves_anteriores: [${yaml(join(temporal, "secretos/clave-instancia.key"))}]`,
  );
  writeFileSync(config, texto);
  return lanzarServidor(config, base);
}

/** El proceso del servidor que está en marcha. @type {import("node:child_process").ChildProcess | null} */
let servidorActual = null;

/** @param {string} config @param {string} base */
async function lanzarServidor(config, base) {
  const log = [];
  const p = spawn(servidorBin, [config], {
    stdio: ["ignore", "ignore", "pipe"],
    env: { ...process.env, VOTACIONES_OIDC_SECRETO: SECRETO_OIDC },
  });
  procesos.push(p);
  servidorActual = p;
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
  const { authenticatorId } = await pestana.enviar("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, pestana, authenticatorId };
}

// ---------------------------------------------------------------------------
// El asunto, por la API y en la página.

/**
 * @param {string} base
 * @param {string} cookie la sesión de quien opera
 * @param {string} [id] el asunto
 */
function api(base, cookie, id = ASUNTO) {
  const ruta = (final_) => `${base}/v1/organos/${ORGANO}/asuntos/${id}/${final_}`;
  const conSesion = { headers: { cookie } };
  return {
    /** Una lectura con la sesión de quien opera. @param {string} url */
    leer: (url) => fetch(url, conSesion),
    async exportacion() {
      const r = await fetch(ruta("exportacion"), conSesion);
      if (r.status === 404) return null;
      assert.equal(r.status, 200, `exportación: ${r.status}`);
      return r.json();
    },
    async acta() {
      const r = await fetch(ruta("acta"), conSesion);
      assert.equal(r.status, 200, `acta: ${r.status}`);
      return r.text();
    },
  };
}

/**
 * El texto de la propuesta está a la vista en el asunto (#57), con su versión
 * y su SHA-256, y no está escondido.
 *
 * @param {Pestana} pestana
 * @param {string} texto
 * @param {RegExp} version lo que dice la línea de la versión
 */
async function propuestaALaVista(pestana, texto, version) {
  const visto = await esperar("el texto de la propuesta en el asunto", ESPERA_PAGINA, async () => {
    const v = await pestana.evaluar(`({
      escondida: document.getElementById("propuesta-asunto").hidden,
      version: document.getElementById("version-propuesta-asunto").textContent,
      texto: document.getElementById("texto-propuesta-asunto").textContent,
    })`);
    return !v.escondida && v.texto === texto ? v : null;
  });
  assert.match(visto.version, version);
  assert.ok(visto.version.includes(`SHA-256 ${sha256(Buffer.from(texto, "utf8")).toString("hex")}`), visto.version);
}

/**
 * Entra en la página con la passkey de `quien` (D34), si no ha entrado ya:
 * sale de la sesión que haya, elige su passkey y la firma el reto. Al final,
 * la página está en `url` y lista.
 *
 * @param {Pestana} pestana
 * @param {string} url
 * @param {string} quien el seudónimo, o «quien opera»
 * @param {string} credencial el id de su passkey
 * @param {(e: string) => boolean} lista cuándo está lista la página
 */
async function entrarComo(pestana, url, quien, credencial, lista) {
  await pestana.navegar(url);
  await pestana.esperarEstado("la página", (e) => e.startsWith("Listo") || e.startsWith("Entra con tu passkey"));
  const yaEs = await pestana.evaluar(`document.getElementById("sesion-quien").textContent`);
  if (!(await pestana.evaluar(`document.getElementById("boton-salir").hidden`))) {
    if (yaEs.includes(quien === "quien opera" ? "como quien opera" : `como ${quien} `)) {
      await pestana.esperarEstado(`la página para ${quien}`, lista);
      return;
    }
    await pestana.clic("#boton-salir");
    await pestana.esperarEstado("la salida", (e) => e.startsWith("Has salido"));
  }
  const elegida = await pestana.evaluar(`(() => {
    const s = document.getElementById("entrar-con");
    s.value = ${JSON.stringify(credencial)};
    return s.value;
  })()`);
  assert.equal(elegida, credencial, `la página no ofrece la passkey de ${quien} para entrar`);
  await pestana.clic("#boton-entrar");
  await pestana.esperarEstado(`la entrada de ${quien}`, (e) => {
    if (e.startsWith("No se ha podido")) throw new Error(`la página dice: ${e}`);
    return lista(e);
  });
  const texto = await pestana.evaluar(`document.getElementById("sesion-quien").textContent`);
  assert.ok(texto.includes(quien === "quien opera" ? "como quien opera" : `como ${quien} `), texto);
  paso(`${quien} entra con su passkey`);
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
async function prepararYFirmar(pestana, quien, { boton = "#boton-preparar", esperado = "Registrado", invitado = false } = {}) {
  await pestana.clic(boton);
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
  const resumen = await pestana.evaluar(
    `[...document.querySelectorAll("#resumen-acto p")].map((p) => p.textContent)`,
  );
  await pestana.clic("#boton-firmar");
  const sello = await esperar(`el resultado de ${quien}`, ESPERA_PAGINA, async () => {
    const e = await pestana.estado();
    if (e.startsWith("No se ha podido")) throw new Error(`la página dice: ${e}`);
    return pestana.evaluar(
      `document.getElementById("resultado").hidden ? "" : (document.querySelector("#resultado .sello")?.textContent ?? "")`,
    );
  });
  const resultado = await pestana.texto("resultado");
  if (sello !== esperado) throw new Error(`${quien}: «${sello}»: ${resultado}`);
  if (esperado === "Registrado") {
    assert.match(resultado, new RegExp(`con la huella ${huella}`), `${quien}: ${resultado}`);
    // El recibo de la instancia, comprobado en la página con el registro del órgano (paso 11).
    // Un votante invitado no lo lee, y la página lo dice (D72).
    const delRecibo = invitado
      ? /te ha dado un recibo de la entrada \d+\. Aquí no se puede comprobar con qué clave está firmado/
      : /te ha dado un recibo de la entrada \d+, firmado con su clave, y coincide con el registro/;
    assert.match(resultado, delRecibo, `${quien}: ${resultado}`);
    paso(`${quien}: registrado, con recibo (${huella.slice(0, 16)}…)`);
  }
  return { acto, resumen, resultado };
}

/**
 * Otro voto de quien ya ha votado, pegado como JSON, porque la página ya no
 * se lo ofrece (D67). La instancia lo rechaza, y la página dice por qué.
 *
 * @param {Pestana} pestana
 * @param {string} url
 * @param {string} miembro
 * @param {Json} exp la exportación del asunto en este momento
 * @returns {Promise<string>} lo que dice la página
 */
async function votarOtraVez(pestana, url, miembro, exp) {
  return repetirActo(pestana, url, miembro, exp, "voto");
}

/**
 * Comprueba que la página no ofrece a `miembro` un acto que ya ha firmado, lo
 * envía otra vez, pegado en JSON y firmado con su passkey, y devuelve lo que
 * dice la página del rechazo.
 *
 * @param {Pestana} pestana
 * @param {string} url
 * @param {string} miembro
 * @param {any} exp la exportación del asunto
 * @param {"voto" | "firma_acta"} tipo
 */
async function repetirActo(pestana, url, miembro, exp, tipo) {
  const suyo = exp.entradas.find((e) => e.cabecera.tipo === tipo && e.contenido.acto.miembro === miembro).contenido.acto;
  const acto = { ...suyo, cabeza: nucleo.hashEntrada(JSON.stringify(exp.entradas.at(-1).cabecera)), fecha: fechaDeActo(new Date()) };
  await elegir(pestana, url, miembro, "pegado");
  assert.equal(await pestana.evaluar(`document.querySelector('input[name="tipo"][value="${tipo}"]') === null`), true, `la página ofrece otra vez «${tipo}» a ${miembro}`);
  await pestana.evaluar(`document.getElementById("acto-pegado").value = ${JSON.stringify(JSON.stringify(acto))}`);
  const { resultado } = await prepararYFirmar(pestana, `${tipo} de ${miembro}, repetido`, { esperado: "No registrado" });
  return resultado;
}

/**
 * Envía el alta o la baja que enseña la página y espera a que diga que el
 * registro del órgano la tiene y verifica (D38).
 *
 * @param {Pestana} pestana
 * @param {string} que
 */
async function enviarPaquete(pestana, que) {
  assert.equal(await pestana.evaluar(`document.getElementById("boton-paquete-enviar").hidden`), false, `${que}: no se puede enviar`);
  await pestana.clic("#boton-paquete-enviar");
  const sello = await esperar(`el envío de ${que}`, ESPERA_PAGINA, async () => {
    const e = await pestana.estado();
    if (e.startsWith("No se ha podido") || e.startsWith("La instancia no ha")) throw new Error(`la página dice: ${e}`);
    if (!/registrad[ao] y el registro del órgano verifica|Algo no cuadra/.test(e)) return false;
    return pestana.evaluar(`document.querySelector("#resultado .sello")?.textContent ?? ""`);
  });
  const resultado = await pestana.texto("resultado");
  if (sello !== "Registrado") throw new Error(`${que}: «${sello}»: ${resultado}`);
  assert.match(resultado, /da el registro del órgano por bueno/, resultado);
  // Después de decirlo, la página vuelve a leer la sesión y el órgano. El botón
  // sigue desactivado hasta que acaba: sin esperar, se mira la página de antes.
  await esperar(`la página al día tras ${que}`, ESPERA_PAGINA, () =>
    pestana.evaluar(`!document.getElementById("boton-paquete-enviar").disabled`),
  );
  paso(`${que}: registrado en el registro del órgano`);
}

/**
 * Pega un alta o una baja en la página y la lee.
 *
 * @param {Pestana} pestana
 * @param {object} paquete
 */
async function pegarPaquete(pestana, paquete) {
  await pestana.evaluar(`document.getElementById("paquete-pegado").value = ${JSON.stringify(JSON.stringify(paquete, null, 2))}`);
  await pestana.clic("#boton-paquete-leer");
  await esperar("el paquete en la página", ESPERA_PAGINA, () => pestana.evaluar(`!document.getElementById("paquete").hidden`));
}

/** El alta o la baja que enseña la página. @param {Pestana} pestana */
async function paqueteDe(pestana) {
  return JSON.parse(await pestana.texto("paquete-json"));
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
  // Quien ha entrado ya está elegido (D34).
  const elegido = await pestana.evaluar(`document.getElementById("miembro").value`);
  assert.equal(elegido, miembro, `la página no elige a ${miembro}, que ha entrado`);
  await pestana.evaluar(`document.getElementById("miembro").dispatchEvent(new Event("change"))`);
  await pestana.clic(`input[name="tipo"][value="${tipo}"]`);
}

/** La instancia local, con el programa: el modo de siempre. */
async function prepararLocal() {
  const puerto = await puertoLibre();
  const base = `http://127.0.0.1:${puerto}`;
  const origen = `http://localhost:${puerto}`;
  const operador = passkeyDeOperador();
  const { puerto: puertoCorreo, correos } = await arrancarCorreo();
  const { ruta: config, reglas } = escribirConfig(puerto, operador.credencial, puertoCorreo, await arrancarProveedor());
  const erroresServidor = await arrancarServidor(config, base);
  paso(`servidor en ${base}`);
  return { base, origen, rpId: "localhost", operador, reglas, erroresServidor, config, correos };
}

/** Una instancia desplegada (D36): todo sale del fichero de claves. */
function prepararRemoto() {
  for (const campo of ["origen", "rp_id", "organo", "operador"]) {
    if (!claves[campo]) throw new Error(`al fichero de claves le falta «${campo}» (ver .claude/skills/validar-qa/scripts/claves.mjs)`);
  }
  const origen = String(claves.origen).replace(/\/$/, "");
  const operador = passkeyDesde(clavePrivada(claves.operador.pkcs8));
  paso(`instancia remota: órgano ${ORGANO}, asunto ${ASUNTO}`);
  return {
    base: origen,
    origen,
    rpId: String(claves.rp_id),
    operador,
    reglas: null,
    erroresServidor: () => "(instancia remota: su log está en el clúster)",
    config: "",
    correos: [],
  };
}

/**
 * M3 enlaza su cuenta de la organización, sale, entra con ella y lee el
 * asunto (D66). El enlace de D40 que había abierto sigue ahí a la vuelta.
 *
 * @param {Pestana} pestana @param {string} urlOrgano @param {string} urlAsunto
 * @param {string} credencial la passkey de M3 @param {string} enlace uno de «Crear mi passkey»
 */
async function entrarConLaCuenta(pestana, urlOrgano, urlAsunto, credencial, enlace) {
  /** Pulsa el botón de la página, entra en el proveedor y vuelve. @param {string} boton @param {string} url */
  const porElProveedor = async (boton, url) => {
    await pestana.clic(boton);
    await esperar("la página del proveedor", ESPERA_PAGINA, () => pestana.evaluar(`document.title === "Cuentas de prueba" && document.readyState === "complete"`));
    await pestana.clic("#aceptar");
    // La vuelta quita `?oidc=…` de la dirección.
    await esperar("la vuelta del proveedor", ESPERA_PAGINA, () => pestana.evaluar(`location.href === ${JSON.stringify(url)} && document.readyState === "complete"`));
  };
  const visible = (/** @type {string} */ id) => pestana.evaluar(`!document.getElementById(${JSON.stringify(id)}).hidden`);
  await entrarComo(pestana, urlOrgano, "M3", credencial, (e) => e.startsWith("Listo"));
  assert.equal(await pestana.texto("cuenta-titulo"), "Entrar también con la cuenta de prueba");
  await pestana.evaluar(`document.getElementById("cuenta").open = true`);
  await porElProveedor("#boton-cuenta-enlazar", urlOrgano);
  await pestana.esperarEstado("la cuenta enlazada", (e) => e.startsWith("Tu cuenta está enlazada"));
  assert.deepEqual([await visible("boton-cuenta-enlazar"), await visible("boton-cuenta-quitar")], [false, true]);
  await pestana.clic("#boton-salir");
  await pestana.esperarEstado("la salida", (e) => e.startsWith("Has salido"));

  // Sin sesión, abre un enlace de D40 y entra con la cuenta: el fragmento no
  // sale hacia la instancia ni hacia el proveedor, y sigue ahí al volver.
  await pestana.abrirEnlace(enlace);
  await pestana.esperarEstado("el enlace, sin sesión", (e) => e.startsWith("Te han mandado una passkey nueva"));
  assert.equal(await pestana.texto("boton-cuenta-entrar"), "Entrar con la cuenta de prueba");
  await porElProveedor("#boton-cuenta-entrar", urlOrgano);
  await pestana.esperarEstado("el enlace, con la cuenta", (e) => e.startsWith("Te han mandado la passkey"));
  assert.match(await pestana.texto("sesion-quien"), /^Has entrado como M3 /);
  assert.match(await pestana.texto("sesion-metodo"), /^Has entrado con la cuenta de prueba: puedes leerlo todo/);
  assert.deepEqual([await visible("cuenta"), await visible("avisos-poner"), await visible("boton-entrar")], [false, false, true]);

  // Lee el asunto, y la instancia no le deja cambiar nada sin firma.
  await pestana.navegar(urlAsunto);
  await pestana.esperarEstado("el asunto con la cuenta", (e) => e.startsWith("Listo. Elige qué firmas"));
  await propuestaALaVista(pestana, TEXTO_CUENTA, /^Versión /);
  const estado = await pestana.evaluar(`fetch("/v1/organos/${ORGANO}/avisos", { method: "DELETE" }).then((r) => r.status)`);
  assert.equal(estado, 403);
  // Desde ahí entra con su passkey, sin salir antes.
  await pestana.evaluar(`document.getElementById("entrar-con").value = ${JSON.stringify(credencial)}`);
  await pestana.clic("#boton-entrar");
  await esperar("la sesión con la passkey", ESPERA_PAGINA, async () => !(await visible("sesion-metodo")));
  await pestana.esperarEstado("el asunto con la passkey", (e) => e.startsWith("Listo. Elige qué firmas"));
  await pestana.clic("#boton-salir");
  await pestana.esperarEstado("la salida", (e) => e.startsWith("Has salido"));
  paso("M3 enlaza su cuenta de la organización, entra con ella, lee el asunto y vuelve a su passkey");
}

async function principal() {
  const preparada = remoto ? prepararRemoto() : await prepararLocal();
  const { base, origen, rpId, operador, reglas, config, correos } = preparada;
  let { erroresServidor } = preparada;
  const { cdp, pestana, authenticatorId } = await arrancarChrome();
  // Sin sesión, la API no da nada (D34).
  for (const ruta of [`/v1/organos/${ORGANO}`, `/v1/organos/${ORGANO}/registro`, `/v1/organos/${ORGANO}/asuntos/${ASUNTO}/exportacion`]) {
    assert.equal((await fetch(`${base}${ruta}`)).status, 401, `${ruta} sin sesión`);
  }
  let asunto = api(base, await cookieDeOperador(base, origen, rpId, operador));
  const OPERA = "quien opera";
  const urlInicio = `${origen}/firmar`;
  const urlOrgano = `${origen}/firmar?organo=${ORGANO}`;
  const urlFirmar = `${urlOrgano}&asunto=${ASUNTO}`;
  const urlCuenta = `${urlOrgano}&asunto=${CUENTA}`;
  const urlSesion = `${urlOrgano}&asunto=${SESION}`;
  const urlPapel = `${urlOrgano}&asunto=${PAPEL}`;
  const urlDelegado = `${urlOrgano}&asunto=${DELEGADO}`;
  const urlInvitado = `${urlOrgano}&asunto=${INVITADO}`;
  const urlReunion = `${urlOrgano}&asunto=${REUNION}`;
  const salida = process.env.VOTACIONES_NAVEGADOR_SALIDA;
  const dirFicheros = salida ? resolve(salida) : join(temporal, "salida");
  mkdirSync(dirFicheros, { recursive: true });
  /** El registro del órgano, o null si no está constituido. */
  const leerRegistro = async () => {
    const r = await asunto.leer(`${base}/v1/organos/${ORGANO}/registro`);
    if (r.status === 404) return null;
    assert.equal(r.status, 200, `registro del órgano: ${r.status}`);
    return r.json();
  };
  /**
   * Descarga desde la página la exportación, el acta y los recibos de un
   * asunto, comprueba que son los bytes de la instancia y los deja en la
   * salida con un prefijo. Devuelve los recibos.
   * @param {string} id @param {string} prefijo @param {ReturnType<typeof api>} lector
   */
  const descargarAsunto = async (id, prefijo, lector) => {
    const dir = join(temporal, `descargas-${id}`);
    mkdirSync(dir, { recursive: true });
    await cdp.enviar("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dir });
    await pestana.navegar(`${urlOrgano}&asunto=${id}`);
    await pestana.esperarEstado("la página lista", (e) => e.startsWith("Listo"));
    const del = `${base}/v1/organos/${ORGANO}/asuntos/${id}`;
    for (const [boton, final_, original] of [
      ["#boton-descargar-exportacion", "exportacion.json", `${del}/exportacion`],
      ["#boton-descargar-acta", "acta.txt", `${del}/acta`],
      ["#boton-descargar-recibos", "recibos.json", null],
    ]) {
      const fichero = `${ORGANO}-${id}-${final_}`;
      await pestana.clic(boton);
      const bytes = await esperar(`la descarga de ${fichero}`, ESPERA_PAGINA, () => descargaCompleta(join(dir, fichero)));
      if (original) assert.ok(bytes.equals(Buffer.from(await (await lector.leer(original)).arrayBuffer())), `${fichero}: no son los bytes de la instancia`);
      writeFileSync(join(dirFicheros, `${prefijo}-${final_}`), bytes);
    }
    return JSON.parse(readFileSync(join(dirFicheros, `${prefijo}-recibos.json`), "utf8"));
  };

  try {
    // La página que sirve la instancia es la publicada: sin codificar, con su
    // hash en Repr-Digest, y comprimida, como la pide un navegador (D56).
    const pagina = `${base}/firmar?organo=${ORGANO}&asunto=${ASUNTO}`;
    const r = await fetch(pagina, { headers: { "accept-encoding": "identity" } });
    const html = Buffer.from(await r.arrayBuffer());
    assert.equal(r.headers.get("content-encoding"), null);
    assert.equal(sha256(html).toString("hex"), sumas["firmar.html"], "la página servida no es la de SHA256SUMS");
    // Repr-Digest solo va sin comprimir. Un proxy que pide la página comprimida
    // al origen y la descomprime la entrega sin él (D56): en remoto puede faltar.
    const repr = r.headers.get("repr-digest");
    if (!remoto || repr !== null) assert.equal(repr, `sha-256=:${sha256(html).toString("base64")}:`);
    // fetch decodifica solo: aquí se comprueba lo decodificado. Comprimida no
    // lleva Repr-Digest: un proxy que la descomprime lo dejaría pasar.
    const rc = await fetch(pagina, { headers: { "accept-encoding": "br, gzip" } });
    assert.ok(["br", "gzip"].includes(rc.headers.get("content-encoding") ?? ""), `la página no llega comprimida: ${rc.headers.get("content-encoding")}`);
    assert.equal(rc.headers.get("repr-digest"), null, "la página comprimida lleva Repr-Digest");
    assert.equal(sha256(Buffer.from(await rc.arrayBuffer())).toString("hex"), sumas["firmar.html"], "la página comprimida no es la de SHA256SUMS");
    // Un asunto que ya existe no se puede abrir otra vez.
    assert.equal(await asunto.exportacion(), null, `el asunto ${ASUNTO} ya existe en la instancia`);
    const cuenta = api(base, await cookieDeOperador(base, origen, rpId, operador), CUENTA);
    assert.equal(await cuenta.exportacion(), null, `el asunto ${CUENTA} ya existe en la instancia`);
    const sesion = api(base, await cookieDeOperador(base, origen, rpId, operador), SESION);
    if (!remoto) assert.equal(await sesion.exportacion(), null, `el asunto ${SESION} ya existe en la instancia`);
    const papel = api(base, await cookieDeOperador(base, origen, rpId, operador), PAPEL);
    const delegado = api(base, await cookieDeOperador(base, origen, rpId, operador), DELEGADO);

    const conInvitado = api(base, await cookieDeOperador(base, origen, rpId, operador), INVITADO);

    // Sin sesión, la página solo deja entrar y crear una passkey.
    await pestana.navegar(urlOrgano);
    await pestana.esperarEstado("la página sin sesión", (e) => e.startsWith("Entra con tu passkey"));
    assert.equal(await pestana.evaluar(`document.getElementById("constituir").hidden`), true);
    const cargos = { M1: "presidencia", M2: "secretaria", M3: "tesoreria" };
    /** @type {Record<string, any>} */
    const credenciales = {};
    /** Los enlaces que da «Crear mi passkey» (D40). @type {Record<string, string>} */
    const enlaces = {};
    let registroOrgano = await leerRegistro();
    const constituido = (registroOrgano?.entradas?.length ?? 0) > 0;
    if (constituido && !remoto) throw new Error("la instancia local ya tiene el órgano constituido");
    const operadorEnElAutenticador = async () => {
      await pestana.enviar("WebAuthn.addCredential", {
        authenticatorId,
        credential: {
          credentialId: operador.idBytes.toString("base64"),
          isResidentCredential: true,
          rpId,
          privateKey: operador.pkcs8.toString("base64"),
          userHandle: randomBytes(16).toString("base64"),
          signCount: 0,
        },
      });
    };
    /** El navegador recuerda estas passkeys como si ya hubieran entrado. @param {{ id: string, miembro: string }[]} nuevas */
    const recordar = (nuevas) =>
      pestana.evaluar(`(() => {
        const lista = JSON.parse(localStorage.getItem("votaciones/passkeys") ?? "[]");
        localStorage.setItem("votaciones/passkeys", JSON.stringify([...lista, ...${JSON.stringify(nuevas)}]));
        return true;
      })()`);
    const idDe = (/** @type {string} */ m) => (m === OPERA ? operador.credencial.id : credenciales[m].credencial.id);

    if (constituido) {
      // Una validación anterior constituyó el órgano (D36): sus passkeys
      // vuelven al autenticador virtual desde el fichero de claves.
      if (!claves.miembros) {
        throw new Error(
          `${ORGANO} ya está constituido y el fichero de claves no tiene las passkeys de sus miembros: sin ellas no se puede firmar en ese órgano`,
        );
      }
      for (const m of ["M1", "M2", "M3"]) {
        const guardada = claves.miembros[m];
        await pestana.enviar("WebAuthn.addCredential", {
          authenticatorId,
          credential: {
            credentialId: guardada.credentialId,
            isResidentCredential: true,
            rpId,
            privateKey: guardada.privateKey,
            userHandle: guardada.userHandle,
            signCount: guardada.signCount ?? 0,
          },
        });
        credenciales[m] = { miembro: m, credencial: guardada.credencial };
      }
      await operadorEnElAutenticador();
      await recordar([...["M1", "M2", "M3"].map((m) => ({ id: idDe(m), miembro: m })), { id: idDe(OPERA), miembro: OPERA }]);
      paso(`${ORGANO} ya está constituido: las passkeys de sus miembros salen del fichero de claves`);
    } else {
      // Las passkeys de los tres miembros, creadas en la página.
      for (const m of ["M1", "M2", "M3"]) {
        await pestana.evaluar(`document.getElementById("seudonimo").value = ${JSON.stringify(m)}`);
        await pestana.clic("#boton-alta");
        await pestana.esperarEstado(`la passkey de ${m}`, (e) => e.startsWith(`Passkey creada para ${m}`));
        const envio = JSON.parse(await pestana.texto("credencial"));
        assert.equal(envio.miembro, m);
        assert.equal(envio.credencial.alg, "ES256");
        credenciales[m] = envio;
        // Lo mismo viaja en un enlace a esta página, con el envío en el fragmento (D40).
        enlaces[m] = await pestana.texto("credencial-enlace");
        assert.ok(enlaces[m].startsWith(`${urlOrgano}#envio=`), enlaces[m]);
        const fragmento = enlaces[m].slice(enlaces[m].indexOf("#envio=") + "#envio=".length);
        assert.deepEqual(JSON.parse(Buffer.from(fragmento, "base64url").toString("utf8")), envio);
      }
      paso("tres passkeys creadas en la página");
      // La passkey de quien opera, en el mismo autenticador, después de las de
      // los miembros: con ella antes, el autenticador virtual no crea la tercera.
      await operadorEnElAutenticador();
      await recordar([{ id: idDe(OPERA), miembro: OPERA }]);

      // El borrador de la constitución (D33): cada fila de la composición
      // recibe lo que dio «Crear mi passkey» a cada miembro. Quien lo sube no
      // firma. El enlace de M1 lo abre quien opera, en la misma pestaña (solo
      // cambia el fragmento); el de M2 se pega como texto y el de M3, como enlace.
      await entrarComo(pestana, urlOrgano, OPERA, idDe(OPERA), (e) => e.startsWith("Listo. El órgano no está constituido"));
      // Sin constituir, la página constituye el órgano: no hay asuntos que ver.
      assert.deepEqual(
        await pestana.evaluar(`["constituir", "organo-abiertos", "organo-terminados", "organo-quien", "ir"].map((id) => document.getElementById(id).hidden)`),
        [false, true, true, true, true],
      );
      await pestana.abrirEnlace(enlaces.M1);
      await pestana.esperarEstado("la passkey de M1 desde su enlace", (e) => e.startsWith("La passkey de M1 está en una fila"));
      if (!remoto) {
        // Una fila de un miembro sin passkey (D68): pide su seudónimo y no su enlace.
        await pestana.clic("#boton-anadir-miembro");
        assert.deepEqual(
          await pestana.evaluar(`(() => {
            const fila = [...document.querySelectorAll("#constituir-composicion .censo-fila")].at(-1);
            const sin = fila.querySelector(".sin-passkey");
            const antes = fila.querySelector(".envio").closest("label").hidden;
            sin.checked = true;
            sin.dispatchEvent(new Event("change"));
            const despues = fila.querySelector(".envio").closest("label").hidden;
            const nota = fila.querySelector(".dato");
            const aviso = nota.hidden ? "" : nota.textContent;
            [...fila.querySelectorAll("button")].find((b) => b.textContent === "Quitar").click();
            return { antes, despues, aviso };
          })()`),
          { antes: false, despues: true, aviso: "Escribe su seudónimo. No firma la constitución: con su firma, los demás dicen que es miembro." },
        );
      }
      await pestana.evaluar(`(() => {
        const envios = ${JSON.stringify([null, JSON.stringify(credenciales.M2, null, 2), enlaces.M3])};
        const cargos = ${JSON.stringify(Object.values(cargos))};
        const filas = [...document.querySelectorAll("#constituir-composicion .censo-fila")];
        if (filas.length !== 3) throw new Error("el formulario propone " + filas.length + " filas, no 3");
        filas.forEach((fila, i) => {
          const envio = fila.querySelector(".envio");
          if (envios[i] === null) {
            if (!envio.value.includes("#envio=")) throw new Error("el enlace de M1 no está en la primera fila");
          } else {
            envio.value = envios[i];
            envio.dispatchEvent(new Event("input"));
          }
          if (fila.querySelector(".seudonimo").value !== "M" + (i + 1)) throw new Error("la fila " + (i + 1) + " no lleva el seudónimo M" + (i + 1));
          fila.querySelector(".cargo").value = cargos[i];
        });
        return true;
      })()`);
      const { acto: constitucion, resumen: resumenConstitucion } = await prepararYFirmar(pestana, "borrador de la constitución", {
        boton: "#boton-preparar-constitucion",
        esperado: "Borrador subido",
      });
      assert.equal(constitucion.tipo, "constitucion");
      assert.deepEqual(
        constitucion.composicion,
        ["M1", "M2", "M3"].map((m) => ({ miembro: m, cargo: cargos[m], voto: true, credenciales: [credenciales[m].credencial] })),
      );
      assert.equal(resumenConstitucion[1], "Composición: M1 (presidencia); M2 (secretaria); M3 (tesoreria).");
      paso("borrador de la constitución subido");

      // Cada miembro firma el borrador cuando quiere: con la última firma, el
      // órgano queda constituido.
      for (const m of ["M2", "M1", "M3"]) {
        await entrarComo(pestana, urlOrgano, m, idDe(m), (e) => e.startsWith("Listo. Hay un borrador"));
        // Quien ha entrado ya está elegido para firmar.
        assert.equal(await pestana.evaluar(`document.getElementById("constituir-quien").value`), m);
        const { acto } = await prepararYFirmar(pestana, `firma de la constitución de ${m}`, {
          boton: "#boton-constitucion",
          esperado: m === "M3" ? "Órgano constituido" : "Firma registrada",
        });
        assert.deepEqual(acto, constitucion, `${m} no firma el borrador que se subió`);
      }
      registroOrgano = await leerRegistro();
      assert.deepEqual(
        registroOrgano.entradas.map((e) => e.cabecera.tipo),
        ["constitucion"],
      );
      assert.deepEqual(registroOrgano.entradas[0].contenido.firmas.map((f) => f.miembro), ["M1", "M2", "M3"]);
      paso("órgano constituido con la firma de los tres, cada uno por su lado");
      if (remoto) {
        // Las passkeys de los miembros se guardan para las validaciones
        // siguientes: sin ellas, nadie puede firmar en este órgano.
        const { credentials } = await pestana.enviar("WebAuthn.getCredentials", { authenticatorId });
        claves.miembros = Object.fromEntries(
          ["M1", "M2", "M3"].map((m) => {
            const c = credentials.find((c) => base64url(Buffer.from(c.credentialId, "base64")) === credenciales[m].credencial.id);
            assert.ok(c, `el autenticador virtual no tiene la passkey de ${m}`);
            return [m, { credencial: credenciales[m].credencial, credentialId: c.credentialId, privateKey: c.privateKey, userHandle: c.userHandle, signCount: c.signCount }];
          }),
        );
        guardarClaves();
        paso("las passkeys de los miembros, guardadas en el fichero de claves");
      }
    }

    // La apertura, con el formulario: un minuto de deliberación y uno de
    // votación, el mínimo de las reglas, con un margen. El censo es la
    // composición del registro del órgano.
    // En el modo remoto, el registro del órgano puede traer los asuntos de
    // validaciones anteriores: la apertura cita su última entrada.
    const nOrgano = registroOrgano.entradas.length;
    const entradas = (/** @type {number} */ n) => (n === 1 ? "una entrada" : `${n} entradas`);
    await entrarComo(pestana, urlFirmar, "M1", idDe("M1"), (e) => e.startsWith("Listo. El asunto no está abierto"));
    // Al entrar, lo nuevo en el registro del órgano desde la última visita (A8).
    assert.match(await pestana.texto("novedades-intro"), new RegExp(`primera visita desde este navegador\\. El registro del órgano tiene ${entradas(nOrgano)}:`));
    assert.match(await pestana.texto("novedades-lista"), /el órgano quedó constituido, con M1, M2, M3/);
    const ahora = Date.now();
    const deliberacionHasta = new Date(Math.ceil((ahora + 65_000) / 1000) * 1000);
    const votacionHasta = new Date(deliberacionHasta.getTime() + 65_000);
    const censoEnseñado = await pestana.evaluar(`[...document.querySelectorAll("#abrir-censo li")].map((li) => li.textContent)`);
    assert.deepEqual(censoEnseñado, ["M1 (presidencia)", "M2 (secretaria)", "M3 (tesoreria)"]);
    await pestana.evaluar(`(() => {
      const poner = (id, valor) => { const e = document.getElementById(id); e.value = valor; e.dispatchEvent(new Event("input")); };
      poner("abrir-titulo", ${JSON.stringify(TITULO)});
      poner("abrir-tipo", "acuerdo");
      poner("abrir-deliberacion", ${JSON.stringify(fechaLocal(deliberacionHasta))});
      poner("abrir-votacion", ${JSON.stringify(fechaLocal(votacionHasta))});
      if (document.getElementById("abrir-quien").value !== "M1") throw new Error("la página no elige a M1, que ha entrado");
      return true;
    })()`);
    const { acto: apertura, resumen } = await prepararYFirmar(pestana, "apertura (M1)", { boton: "#boton-abrir" });
    assert.match(resumen[0], new RegExp(`^M1 abre el asunto «${TITULO.replace(/[()]/g, "\\$&")}» \\(acuerdo\\) por procedimiento escrito\\.$`), resumen[0]);
    assert.ok(resumen.includes("Censo: M1 (presidencia); M2 (secretaria); M3 (tesoreria)."), resumen.join("\n"));
    assert.ok(resumen.some((l) => l.startsWith(`Cita el registro del órgano en su entrada ${nOrgano - 1}`)), resumen.join("\n"));
    assert.equal(apertura.registro_organo.n, nOrgano - 1);
    assert.equal(apertura.registro_organo.cabeza, hashEntrada(JSON.stringify(registroOrgano.entradas[nOrgano - 1].cabecera)));
    assert.deepEqual(apertura.calendario, {
      deliberacion_hasta: fechaDeActo(deliberacionHasta),
      votacion_hasta: fechaDeActo(votacionHasta),
    });
    // Las reglas: en local, el fichero; en remoto, las que sirve la instancia.
    const infoOrgano = reglas ? null : await (await asunto.leer(`${base}/v1/organos/${ORGANO}`)).json();
    assert.deepEqual(apertura.reglas, {
      fichero: reglas ? basename(reglas) : infoOrgano.reglas.fichero,
      sha256: sha256(reglas ? readFileSync(reglas) : Buffer.from(infoOrgano.reglas.yaml, "utf8")).toString("hex"),
      version_esquema: 1,
    });
    assert.deepEqual(apertura.instancia, { origen, rp_id: rpId });
    assert.deepEqual(
      apertura.censo,
      ["M1", "M2", "M3"].map((m) => ({ miembro: m, cargo: cargos[m], voto: true, credenciales: [credenciales[m].credencial] })),
    );
    // La propuesta la envía quien opera, desde la página (D34).
    await entrarComo(pestana, urlFirmar, OPERA, idDe(OPERA), (e) => e.startsWith("Listo. Como operas la instancia"));
    await pestana.evaluar(`document.getElementById("propuesta-texto").value = ${JSON.stringify(TEXTO)}`);
    await pestana.clic("#boton-propuesta");
    await pestana.esperarEstado("la propuesta", (e) => {
      if (e.startsWith("No se ha podido") || e.startsWith("La instancia no ha")) throw new Error(`la página dice: ${e}`);
      return e === "Propuesta registrada.";
    });
    assert.deepEqual(tipos(await asunto.exportacion()), ["apertura", "version_propuesta"]);
    // El texto se ve en el asunto antes de que se abra la votación (#57).
    await propuestaALaVista(pestana, TEXTO, /^Versión .*(la última hasta ahora|Es el texto que se vota)/);
    // En el inicio, quien opera ve los órganos de la instancia (D64).
    await entrarComo(pestana, urlInicio, OPERA, idDe(OPERA), (e) => e.startsWith("Listo. Esto es lo que te toca"));
    const inicioOperador = await pestana.evaluar(`({
      titulo: document.getElementById("inicio-organos-titulo").textContent,
      organos: [...document.querySelectorAll("#inicio-organos .organo")].map((o) => o.dataset.organo),
      enviarPropuesta: Boolean(document.querySelector('#inicio-te-toca-lista li[data-asunto=${JSON.stringify(ASUNTO)}]')),
    })`);
    assert.equal(inicioOperador.titulo, "Los órganos de la instancia");
    assert.ok(inicioOperador.organos.includes(ORGANO), inicioOperador.organos.join(", "));
    if (!remoto) assert.ok(inicioOperador.organos.includes("asamblea_de_prueba"), inicioOperador.organos.join(", "));
    // Con la propuesta enviada, A-1 no le espera.
    assert.equal(inicioOperador.enviarPropuesta, false);
    paso("quien opera ve en el inicio los órganos de la instancia");

    // El asunto que no se vota (D46): un tipo de las reglas que no se vota y
    // admite el procedimiento escrito. En local, `dar_cuenta`.
    const infoReglas = (await (await asunto.leer(`${base}/v1/organos/${ORGANO}`)).json()).reglas;
    const tipoCuenta =
      Object.entries(infoReglas.tipos_de_asunto).find(([, t]) => t.se_vota === false && t.admite_procedimiento_escrito)?.[0] ?? null;
    if (!remoto) assert.equal(tipoCuenta, "dar_cuenta");
    // En local, el tipo pide el acuse de lectura (D59); en dev, según sus reglas.
    const acuseCuenta = Boolean(tipoCuenta && infoReglas.tipos_de_asunto[tipoCuenta].acuse);
    if (!remoto) assert.equal(acuseCuenta, true);
    /** @param {string[]} t los tipos sin el acuse */
    const conAcuse = (t) => (acuseCuenta ? [...t.slice(0, 2), "enterado", ...t.slice(2)] : t);
    if (tipoCuenta) {
      // M1 lo abre desde la vista del órgano (D64, #65): «Abrir un asunto».
      await entrarComo(pestana, urlOrgano, "M1", idDe("M1"), (e) => e.startsWith("Listo. Estos son los asuntos del órgano"));
      assert.equal(await pestana.texto("titulo-asunto"), `Órgano ${ORGANO}`);
      assert.equal(await pestana.texto("organo-subtitulo"), "Eres M1, presidencia. Votas.");
      assert.deepEqual(
        await pestana.evaluar(`[...document.querySelectorAll("#organo-quien-lista tr")].map((f) => [...f.children].slice(0, 3).map((c) => c.textContent))`),
        [
          ["M1 (tú)", "presidencia", "Sí"],
          ["M2", "secretaria (da fe de las passkeys)", "Sí"],
          ["M3", "tesoreria", "Sí"],
        ],
      );
      assert.equal(await pestana.evaluar(`document.getElementById("ir").hidden`), false);
      // Los asuntos van antes que lo que hace siempre su cargo (#81).
      assert.deepEqual(
        await pestana.evaluar(`({
          teToca: document.getElementById("te-toca").hidden,
          titulo: document.getElementById("tu-cargo-titulo").textContent,
          detras: document.getElementById("organo-abiertos").getBoundingClientRect().top < document.getElementById("tu-cargo").getBoundingClientRect().top,
        })`),
        { teToca: true, titulo: "Qué hace tu cargo", detras: true },
      );
      assert.match(await pestana.texto("tu-cargo-lista"), /Visar el acta de cada asunto/);
      if (!remoto) {
        // M1 pone su dirección para los avisos (D65). Antes, la página le dice que le falta.
        assert.equal(await pestana.evaluar(`document.getElementById("avisos-falta").hidden`), false);
        await pestana.evaluar(`document.getElementById("avisos-direccion").value = "m1"`);
        await pestana.clic("#boton-avisos-guardar");
        await esperar("el rechazo de la dirección", ESPERA_PAGINA, async () => /nombre@dominio/.test(await pestana.estado()));
        await pestana.evaluar(`document.getElementById("avisos-direccion").value = ${JSON.stringify(CORREO_M1)}`);
        await pestana.clic("#boton-avisos-guardar");
        await pestana.esperarEstado("la dirección guardada", (e) => e.startsWith("Dirección guardada."));
        assert.equal(await pestana.texto("avisos-estado"), `Los avisos de este órgano te llegan a ${CORREO_M1}.`);
        assert.match(await pestana.texto("avisos-sin"), /^Sin dirección puesta: M2, M3\./);
        assert.equal(await pestana.evaluar(`document.getElementById("avisos-falta").hidden`), true);
        paso("M1 pone su dirección para los avisos por correo");
      }
      await pestana.evaluar(`document.getElementById("ir-asunto").value = ${JSON.stringify(CUENTA)}`);
      await pestana.clic("#boton-ir");
      await esperar(`${CUENTA} desde el órgano`, ESPERA_PAGINA, () =>
        pestana.evaluar(`location.href === ${JSON.stringify(urlCuenta)} && document.readyState === "complete"`),
      );
      await pestana.esperarEstado(`${CUENTA} sin abrir`, (e) => e.startsWith("Listo. El asunto no está abierto"));
      const deliberacionCuenta = new Date(Math.ceil((Date.now() + 90_000) / 1000) * 1000);
      const formulario = await pestana.evaluar(`(() => {
        const poner = (id, valor, evento = "input") => { const e = document.getElementById(id); e.value = valor; e.dispatchEvent(new Event(evento)); };
        poner("abrir-titulo", ${JSON.stringify(TITULO_CUENTA)});
        poner("abrir-tipo", ${JSON.stringify(tipoCuenta)}, "change");
        poner("abrir-deliberacion", ${JSON.stringify(fechaLocal(deliberacionCuenta))});
        return {
          votacionEscondida: document.getElementById("abrir-campo-votacion").hidden,
          modo: document.getElementById("abrir-modo").textContent,
          quien: document.getElementById("abrir-quien").value,
        };
      })()`);
      assert.deepEqual(formulario, {
        votacionEscondida: true,
        modo: "No se vota: se da cuenta por escrito, sin reunión. Cuando acaba la deliberación, la instancia da cuenta de la última versión del texto. Las reglas del órgano dicen qué pasa si alguien se opone.",
        quien: "M1",
      });
      const { acto: aperturaCuenta, resumen: resumenCuenta } = await prepararYFirmar(pestana, `apertura de ${CUENTA}, que no se vota (M1)`, {
        boton: "#boton-abrir",
      });
      assert.deepEqual(aperturaCuenta.calendario, { deliberacion_hasta: fechaDeActo(deliberacionCuenta) });
      assert.equal(aperturaCuenta.asunto_detalle.tipo_de_asunto, tipoCuenta);
      assert.ok(resumenCuenta.includes("No se vota: cuando acaba la deliberación, se da cuenta de la última versión del texto."), resumenCuenta.join("\n"));
      // El texto del que se da cuenta lo envía quien opera.
      await entrarComo(pestana, urlCuenta, OPERA, idDe(OPERA), (e) => e.startsWith("Listo. Como operas la instancia"));
      await pestana.evaluar(`document.getElementById("propuesta-texto").value = ${JSON.stringify(TEXTO_CUENTA)}`);
      await pestana.clic("#boton-propuesta");
      await pestana.esperarEstado("el texto del que se da cuenta", (e) => {
        if (e.startsWith("No se ha podido") || e.startsWith("La instancia no ha")) throw new Error(`la página dice: ${e}`);
        return e === "Propuesta registrada.";
      });
      // Mientras delibera, M3 puede oponerse; el voto queda plegado.
      await entrarComo(pestana, urlCuenta, "M3", idDe("M3"), (e) => e.startsWith("Listo. Elige qué firmas"));
      const vista = await pestana.evaluar(`({
        principales: [...document.querySelectorAll("#tipos input")].map((i) => i.value),
        otros: [...document.querySelectorAll("#tipos-otros input")].map((i) => i.value),
        teToca: document.getElementById("te-toca-lista").textContent,
      })`);
      assert.ok(!tipos(await cuenta.exportacion()).includes("fin_sin_votacion"), `${CUENTA} terminó antes de que M3 lo viera`);
      assert.deepEqual(vista.principales, acuseCuenta ? ["oposicion", "enterado"] : ["oposicion"]);
      assert.ok(vista.otros.includes("voto"), vista.otros.join(", "));
      assert.match(vista.teToca, /En este asunto no se vota: se da cuenta de un texto/);
      await propuestaALaVista(pestana, TEXTO_CUENTA, /^Versión .*la última hasta ahora\. Se da cuenta de la última versión/);
      await pestana.clic('input[name="tipo"][value="voto"]');
      assert.equal(
        await esperar("el detalle del voto", ESPERA_PAGINA, () => pestana.texto("ronda-voto")),
        "En este asunto no se vota: se da cuenta del texto.",
      );
      paso(`${CUENTA}: abierto sin votación; M3 ve la oposición y no el voto`);
      if (acuseCuenta) {
        // M3 lee el texto y firma su acuse de lectura (D59); después se le pliega.
        assert.match(vista.teToca, /Firmar el acuse de lectura/);
        await pestana.clic('input[name="tipo"][value="enterado"]');
        assert.equal(await esperar("el texto que acusa M3", ESPERA_PAGINA, () => pestana.texto("texto-acuse")), TEXTO_CUENTA);
        assert.match(await pestana.texto("version-acuse"), /^Versión v1\. Firmas que conoces este texto/);
        const { acto: acuse, resumen: resumenAcuse } = await prepararYFirmar(pestana, `acuse de lectura de ${CUENTA} (M3)`);
        assert.equal(acuse.tipo, "enterado");
        assert.equal(acuse.version, "v1");
        assert.equal(acuse.sha256_texto, sha256(TEXTO_CUENTA).toString("hex"));
        assert.match(resumenAcuse.join("\n"), /^M3 firma que conoce la versión v1 del texto de arriba/);
        assert.ok(!tipos(await cuenta.exportacion()).includes("fin_sin_votacion"), `${CUENTA} terminó antes del acuse de M3`);
        await entrarComo(pestana, urlCuenta, "M3", idDe("M3"), (e) => e.startsWith("Listo. Elige qué firmas"));
        assert.deepEqual(await pestana.evaluar(`[...document.querySelectorAll("#tipos input")].map((i) => i.value)`), ["oposicion"]);
        paso(`${CUENTA}: M3 firma el acuse de lectura y deja de tenerlo a la vista`);
      }
      if (!remoto) await entrarConLaCuenta(pestana, urlOrgano, urlCuenta, idDe("M3"), enlaces.M3);
    } else {
      paso("las reglas del órgano no tienen un tipo de asunto que no se vote: sin el segundo asunto");
    }

    // La tarea del programa abre la votación al terminar la deliberación.
    await esperar("apertura_votacion", ESPERA_CAPA, async () => tipos(await asunto.exportacion()).includes("apertura_votacion"), 2000);
    paso("votación abierta");
    for (const [miembro, opcion] of [
      ["M1", "a_favor"],
      ["M2", "a_favor"],
      ["M3", "en_contra"],
    ]) {
      if (miembro === "M3") {
        // M3 entra por el inicio (D64): «Te toca» le pide votar el asunto, con
        // su plazo, y el botón le lleva a él.
        const r = await fetch(`${base}/`, { redirect: "manual" });
        assert.equal(r.status, 303);
        assert.equal(r.headers.get("location"), "/firmar");
        await entrarComo(pestana, urlInicio, "M3", idDe("M3"), (e) => e.startsWith("Listo. Esto es lo que te toca"));
        const fila = await pestana.evaluar(`(() => {
          const li = document.querySelector('#inicio-te-toca-lista li[data-asunto=${JSON.stringify(ASUNTO)}]');
          if (!li) return null;
          return { deber: li.dataset.deber, queda: li.querySelector(".queda").textContent, boton: li.querySelector(".lado a").textContent };
        })()`);
        assert.ok(fila, "el inicio de M3 no tiene el asunto en «Te toca»");
        assert.deepEqual({ deber: fila.deber, boton: fila.boton }, { deber: "voto", boton: "Votar" });
        assert.match(fila.queda, /^(Quedan? .+|Ya ha pasado el plazo)$/);
        assert.match(await pestana.texto("titulo-asunto"), /^Tienes (una cosa|\d+ cosas) pendientes?$/);
        assert.match(await pestana.evaluar(`document.querySelector('#inicio-organos .organo[data-organo=${JSON.stringify(ORGANO)}] .cargo').textContent`), /^Eres M3, tesoreria\. Votas\.$/);
        await pestana.clic(`#inicio-te-toca-lista li[data-asunto=${JSON.stringify(ASUNTO)}] .lado a`);
        await esperar("el asunto desde el inicio", ESPERA_PAGINA, () =>
          pestana.evaluar(`location.href === ${JSON.stringify(urlFirmar)} && document.readyState === "complete"`),
        );
        await pestana.esperarEstado("el asunto de M3", (e) => e.startsWith("Listo. Elige qué firmas"));
        paso("M3 llega desde «Te toca» del inicio al asunto que vota");
      } else if (miembro === "M1") {
        // M1 llega por la vista del órgano (D64, #65): el asunto está entre los
        // abiertos, con lo que le toca, y el botón le lleva a él.
        await entrarComo(pestana, urlOrgano, "M1", idDe("M1"), (e) => e.startsWith("Listo. Estos son los asuntos del órgano"));
        const enElOrgano = `#organo-abiertos-lista li[data-asunto=${JSON.stringify(ASUNTO)}]`;
        assert.deepEqual(
          await pestana.evaluar(`(() => {
            const li = document.querySelector(${JSON.stringify(enElOrgano)});
            return li && [li.dataset.deber, li.querySelector(".lado a").textContent];
          })()`),
          ["voto", "Votar"],
        );
        await pestana.clic(`${enElOrgano} .lado a`);
        await esperar("el asunto desde el órgano", ESPERA_PAGINA, () =>
          pestana.evaluar(`location.href === ${JSON.stringify(urlFirmar)} && document.readyState === "complete"`),
        );
        await pestana.esperarEstado("el asunto de M1", (e) => e.startsWith("Listo. Elige qué firmas"));
        paso("M1 llega desde la vista del órgano al asunto que vota");
      } else await entrarComo(pestana, urlFirmar, miembro, idDe(miembro), (e) => e.startsWith("Listo. Elige qué firmas"));
      // Lo nuevo desde la última visita lo guarda el navegador por passkey (A8).
      // M1 ya vio el asunto abierto al cargar la página con su sesión, antes
      // de salir; M2 no ha visto el registro del órgano desde que existe.
      if (miembro === "M1") {
        assert.equal(await pestana.texto("novedades-intro"), "No hay nada nuevo en el registro del órgano desde tu última visita.");
      }
      if (miembro === "M2") {
        assert.match(
          await pestana.texto("novedades-intro"),
          new RegExp(`primera visita desde este navegador\\. El registro del órgano tiene ${entradas(nOrgano + (tipoCuenta ? 2 : 1))}:`),
        );
        assert.match(await pestana.texto("novedades-lista"), new RegExp(`se abrió el asunto ${ASUNTO}`));
      }
      await elegir(pestana, urlFirmar, miembro, "voto");
      const texto = await esperar(`el texto que vota ${miembro}`, ESPERA_PAGINA, () => pestana.texto("texto-voto"));
      assert.equal(texto, TEXTO, `${miembro} no ve el texto propuesto`);
      await pestana.clic(`input[name="opcion"][value="${opcion}"]`);
      const { acto, resumen } = await prepararYFirmar(pestana, `voto de ${miembro}`);
      assert.equal(acto.opcion, opcion);
      const nombre = { a_favor: "A favor", en_contra: "En contra" }[opcion];
      assert.deepEqual(resumen, [`${miembro} vota «${nombre}» en la ronda 1, sobre el texto de arriba.`]);
      // Las reglas no permiten cambiar el voto (D67): la página lo dice y deja
      // de ofrecerlo, sin volver a cargarla.
      assert.equal(
        await esperar(`el voto registrado de ${miembro}`, ESPERA_PAGINA, () => pestana.texto("nota-del-voto")),
        "Tu voto está registrado. Las reglas del órgano no permiten cambiarlo.",
      );
      assert.equal(await pestana.evaluar(`document.querySelector('input[name="tipo"][value="voto"]') === null`), true);
      if (miembro === "M3") {
        const antes = await asunto.exportacion();
        assert.match(await votarOtraVez(pestana, urlFirmar, miembro, antes), /Ya habías votado en esta ronda/);
        assert.equal(tipos(await asunto.exportacion()).filter((t) => t === "voto").length, 3, "el segundo voto de M3 no se registra");
        paso("M3 no puede votar otra vez: la página no lo ofrece y la instancia lo rechaza");
        if (!remoto) {
          // Puede oponerse hasta el cierre, pero en «Otros actos» y sabiendo
          // qué pasa con su voto (#100). No lo firma.
          await elegir(pestana, urlFirmar, miembro, "oposicion");
          assert.equal(await pestana.evaluar(`document.querySelector('#tipos-otros input[value="oposicion"]') !== null`), true);
          assert.match(await pestana.texto("detalle-oposicion"), /^Ya has votado\. .*el asunto pasa a una reunión, y los votos de esta ronda, también el tuyo, no cuentan/);
          paso("M3 ya ha votado: la oposición está en «Otros actos», con lo que pasa con su voto");
        }
      }
    }

    if (!remoto) {
      // Un asunto que pasa a sesión (D23, D27, #31), mientras la instancia
      // cierra la votación del primero. M3 se opone al procedimiento escrito;
      // M1, que preside, convoca la sesión, abre su votación a la hora y la
      // cierra, todo desde la página. En el modo remoto no: las reglas de dev
      // piden días de antelación para convocar.
      /**
       * M1 abre el asunto por escrito, quien opera envía la propuesta y M3 se opone.
       * @param {string} id @param {string} url @param {ReturnType<typeof api>} lector @param {string} titulo @param {string} texto
       */
      const pasarASesion = async (id, url, lector, titulo, texto) => {
        await entrarComo(pestana, url, "M1", idDe("M1"), (e) => e.startsWith("Listo. El asunto no está abierto"));
        const deliberacionSesion = new Date(Math.ceil((Date.now() + 65_000) / 1000) * 1000);
        await pestana.evaluar(`(() => {
          const poner = (id, valor, evento = "input") => { const e = document.getElementById(id); e.value = valor; e.dispatchEvent(new Event(evento)); };
          poner("abrir-titulo", ${JSON.stringify(titulo)});
          poner("abrir-tipo", "acuerdo", "change");
          poner("abrir-deliberacion", ${JSON.stringify(fechaLocal(deliberacionSesion))});
          poner("abrir-votacion", ${JSON.stringify(fechaLocal(new Date(deliberacionSesion.getTime() + 65_000)))});
          return true;
        })()`);
        await prepararYFirmar(pestana, `apertura de ${id} (M1)`, { boton: "#boton-abrir" });
        await entrarComo(pestana, url, OPERA, idDe(OPERA), (e) => e.startsWith("Listo. Como operas la instancia"));
        await pestana.evaluar(`document.getElementById("propuesta-texto").value = ${JSON.stringify(texto)}`);
        await pestana.clic("#boton-propuesta");
        await pestana.esperarEstado(`la propuesta de ${id}`, (e) => {
          if (e.startsWith("No se ha podido") || e.startsWith("La instancia no ha")) throw new Error(`la página dice: ${e}`);
          return e === "Propuesta registrada.";
        });
        // M3 se opone: con una oposición, el asunto pasa a sesión.
        await entrarComo(pestana, url, "M3", idDe("M3"), (e) => e.startsWith("Listo. Elige qué firmas"));
        await elegir(pestana, url, "M3", "oposicion");
        await prepararYFirmar(pestana, `oposición de M3 en ${id}`);
        await esperar(`el paso a sesión de ${id}`, ESPERA_CAPA, async () =>
          (await lector.exportacion()).entradas.some((e) => e.cabecera.tipo === "fin_procedimiento_escrito" && e.contenido.efecto === "pasa_a_sesion"),
        1000);
      };
      await pasarASesion(SESION, urlSesion, sesion, TITULO_SESION, TEXTO_SESION);
      // M1 preside: la página le ofrece la convocatoria, con las reglas.
      await entrarComo(pestana, urlSesion, "M1", idDe("M1"), (e) => e.startsWith("Listo. Elige qué firmas"));
      assert.match(await pestana.texto("te-toca-lista"), /Convocar la sesión cuando un asunto pasa a sesión, en «La sesión»/);
      assert.deepEqual(
        await pestana.evaluar(`({
          seccion: document.getElementById("sesion-asunto").hidden,
          convocar: document.getElementById("sesion-convocar").hidden,
          formas: [...document.getElementById("convocar-forma").options].map((o) => o.value),
          canales: [...document.querySelectorAll('input[name="canal"]')].map((c) => [c.value, c.checked]),
        })`),
        { seccion: false, convocar: false, formas: ["telematica", "mixta"], canales: [["plataforma", true], ["correo_electronico", true]] },
      );
      // La primera convocatoria, con el minuto de antelación de estas reglas y un margen.
      let primera = new Date(Math.ceil((Date.now() + 80_000) / 1000) * 1000);
      await pestana.evaluar(`document.getElementById("convocar-primera").value = ${JSON.stringify(fechaLocal(primera))}`);
      const { acto: convocatoria } = await prepararYFirmar(pestana, `convocatoria de ${SESION} (M1)`, { boton: "#boton-convocar" });
      assert.equal(convocatoria.tipo, "convocatoria");
      assert.equal(convocatoria.miembro, "M1");
      assert.equal(convocatoria.forma, "telematica");
      assert.equal(convocatoria.primera, fechaDeActo(primera));
      assert.equal(convocatoria.segunda, undefined);
      assert.deepEqual(convocatoria.canales, ["plataforma", "correo_electronico"]);
      // Antes de la hora, la página dice cuándo; a la hora, sin volver a
      // cargarla, ofrece abrir la votación.
      await pestana.navegar(urlSesion);
      await pestana.esperarEstado("la página lista", (e) => e.startsWith("Listo"));
      assert.match(await pestana.texto("sesion-estado"), /^La sesión está convocada para el .+\. A esa hora podrás abrir la votación aquí\.$/);
      assert.equal(await pestana.evaluar(`document.getElementById("boton-sesion-abrir").hidden`), true);
      paso(`${SESION}: M3 se opone, pasa a sesión y M1 la convoca desde la página`);
      // Mientras llega la hora, el asunto con votos en papel (D68, #110), en una
      // sesión mixta.
      await pasarASesion(PAPEL, urlPapel, papel, TITULO_PAPEL, TEXTO_PAPEL);
      await entrarComo(pestana, urlPapel, "M1", idDe("M1"), (e) => e.startsWith("Listo. Elige qué firmas"));
      const horaPapel = new Date(Math.ceil((Date.now() + 70_000) / 1000) * 1000);
      await pestana.evaluar(`(() => {
        document.getElementById("convocar-forma").value = "mixta";
        document.getElementById("convocar-primera").value = ${JSON.stringify(fechaLocal(horaPapel))};
      })()`);
      const { acto: convocatoriaPapel } = await prepararYFirmar(pestana, `convocatoria de ${PAPEL} (M1)`, { boton: "#boton-convocar" });
      assert.equal(convocatoriaPapel.forma, "mixta");
      await pestana.navegar(urlSesion);
      await entrarComo(pestana, urlSesion, "M1", idDe("M1"), (e) => e.startsWith("Listo. Elige qué firmas"));
      // Antes de la hora, M1 vuelve a convocar desde la página (#34): la
      // nueva sustituye a la anterior, y la página avisa de las asistencias.
      assert.equal(await pestana.evaluar(`document.getElementById("sesion-reconvocar").hidden`), false);
      assert.equal(await pestana.evaluar(`document.getElementById("sesion-convocar").hidden`), true);
      await pestana.clic("#boton-reconvocar");
      assert.match(await pestana.texto("convocar-entrada"), /no valen para la nueva/);
      primera = new Date(Math.ceil((Date.now() + 80_000) / 1000) * 1000);
      await pestana.evaluar(`document.getElementById("convocar-primera").value = ${JSON.stringify(fechaLocal(primera))}`);
      const { acto: otra } = await prepararYFirmar(pestana, `nueva convocatoria de ${SESION} (M1)`, { boton: "#boton-convocar" });
      assert.equal(otra.tipo, "convocatoria");
      assert.equal(otra.primera, fechaDeActo(primera));
      assert.match(await pestana.texto("resumen-acto"), /no valen para la nueva/);
      await pestana.navegar(urlSesion);
      await pestana.esperarEstado("la página lista", (e) => e.startsWith("Listo"));
      assert.equal(await pestana.evaluar(`document.getElementById("sesion-convocar").hidden`), true);
      assert.equal(await pestana.evaluar(`document.getElementById("sesion-reconvocar").hidden`), false);
      paso(`${SESION}: M1 vuelve a convocar desde la página`);
      // Mientras llega la hora, un asunto en el que M3 no va a estar: M1 lo abre
      // en sesión y la convoca, y M3 delega en M1 (D70, D71, #148).
      await entrarComo(pestana, urlDelegado, "M1", idDe("M1"), (e) => e.startsWith("Listo. El asunto no está abierto"));
      await pestana.clic("#abrir-sesion");
      await pestana.evaluar(`(() => {
        const poner = (id, valor, evento = "input") => { const e = document.getElementById(id); e.value = valor; e.dispatchEvent(new Event(evento)); };
        poner("abrir-titulo", ${JSON.stringify(TITULO_DELEGADO)});
        poner("abrir-tipo", "acuerdo", "change");
      })()`);
      await prepararYFirmar(pestana, `apertura de ${DELEGADO} (M1)`, { boton: "#boton-abrir" });
      await entrarComo(pestana, urlDelegado, OPERA, idDe(OPERA), (e) => e.startsWith("Listo. Como operas la instancia"));
      await pestana.evaluar(`document.getElementById("propuesta-texto").value = ${JSON.stringify(TEXTO_DELEGADO)}`);
      await pestana.clic("#boton-propuesta");
      await pestana.esperarEstado(`la propuesta de ${DELEGADO}`, (e) => {
        if (e.startsWith("No se ha podido") || e.startsWith("La instancia no ha")) throw new Error(`la página dice: ${e}`);
        return e === "Propuesta registrada.";
      });
      const tiposDeLaPagina = () => pestana.evaluar(`[...document.querySelectorAll('input[name="tipo"]')].map((i) => i.value)`);
      await entrarComo(pestana, urlDelegado, "M1", idDe("M1"), (e) => e.startsWith("Listo. Elige qué firmas"));
      assert.ok(!(await tiposDeLaPagina()).includes("delegacion"), "sin convocatoria no se delega");
      const horaDelegado = new Date(Math.ceil((Date.now() + 70_000) / 1000) * 1000);
      await pestana.evaluar(`document.getElementById("convocar-primera").value = ${JSON.stringify(fechaLocal(horaDelegado))}`);
      await prepararYFirmar(pestana, `convocatoria de ${DELEGADO} (M1)`, { boton: "#boton-convocar" });
      await entrarComo(pestana, urlDelegado, "M3", idDe("M3"), (e) => e.startsWith("Listo. Elige qué firmas"));
      await elegir(pestana, urlDelegado, "M3", "delegacion");
      assert.deepEqual(
        await pestana.evaluar(`[...document.getElementById("delegar-en").options].map((o) => o.value)`),
        ["", "M1", "M2"],
      );
      await pestana.evaluar(`document.getElementById("delegar-en").value = "M1"`);
      const { acto: laDelegacion, resumen: loQueDelega } = await prepararYFirmar(pestana, `delegación de M3 en M1 en ${DELEGADO}`);
      assert.deepEqual([laDelegacion.tipo, laDelegacion.miembro, laDelegacion.en], ["delegacion", "M3", "M1"]);
      assert.match(loQueDelega[0], /^M3 delega su voto en M1 en este asunto/);
      await pestana.navegar(urlDelegado);
      await pestana.esperarEstado("la página lista", (e) => e.startsWith("Listo"));
      assert.match(await pestana.texto("nota-registrado"), /^Has delegado tu voto en M1 para esta sesión\./);
      assert.equal(await pestana.texto("preparar-titulo"), "Ahora no te toca nada");
      paso(`${DELEGADO}: M1 lo abre en sesión y la convoca, y M3 delega su voto en M1`);
      await entrarComo(pestana, urlSesion, "M1", idDe("M1"), (e) => e.startsWith("Listo. Elige qué firmas"));
      await esperar("«Abrir la votación» a la hora convocada", ESPERA_CAPA, () =>
        pestana.evaluar(`!document.getElementById("boton-sesion-abrir").hidden`),
      1000);
      assert.ok(Date.now() >= primera.getTime(), "la página ofrece abrir la votación antes de la hora");
      assert.match(await pestana.texto("sesion-estado"), /^Es la hora de la sesión\./);
      // A la hora, M1 y M2 firman su asistencia. A M3, que no la ha firmado, la
      // página le dice que la firme antes de que se abra la votación (#110).
      await entrarComo(pestana, urlSesion, "M3", idDe("M3"), (e) => e.startsWith("Listo. Elige qué firmas"));
      assert.match(await pestana.texto("nota-del-voto"), /^Si quieres votar en la sesión, firma tu asistencia antes/);
      for (const m of ["M1", "M2"]) {
        await entrarComo(pestana, urlSesion, m, idDe(m), (e) => e.startsWith("Listo. Elige qué firmas"));
        await elegir(pestana, urlSesion, m, "asistencia");
        await prepararYFirmar(pestana, `asistencia de ${m} en ${SESION}`);
      }
      // M1 abre la votación de la sesión.
      await entrarComo(pestana, urlSesion, "M1", idDe("M1"), (e) => e.startsWith("Listo. Elige qué firmas"));
      assert.equal(await pestana.evaluar(`document.getElementById("boton-sesion-abrir").hidden`), false);
      assert.equal(await pestana.evaluar(`document.getElementById("sesion-campo-convocatoria").hidden`), true);
      await pestana.clic("#boton-sesion-abrir");
      await pestana.esperarEstado("la votación de la sesión abierta", (e) => {
        if (e.startsWith("La instancia no lo ha")) throw new Error(`la página dice: ${e}`);
        return e === "Votación abierta.";
      });
      const abierta = (await sesion.exportacion()).entradas.find((e) => e.cabecera.tipo === "apertura_votacion");
      assert.equal(abierta.contenido.convocatoria, "primera");
      for (const [miembro, opcion] of [
        ["M1", "a_favor"],
        ["M2", "a_favor"],
      ]) {
        await entrarComo(pestana, urlSesion, miembro, idDe(miembro), (e) => e.startsWith("Listo. Elige qué firmas"));
        await elegir(pestana, urlSesion, miembro, "voto");
        assert.equal(await esperar(`el texto que vota ${miembro} en ${SESION}`, ESPERA_PAGINA, () => pestana.texto("texto-voto")), TEXTO_SESION);
        await pestana.clic(`input[name="opcion"][value="${opcion}"]`);
        await prepararYFirmar(pestana, `voto de ${miembro} en la sesión de ${SESION}`);
      }
      // M3 llega con la votación abierta: la página no le ofrece votar y le dice
      // por qué. Su asistencia, en «Otros actos», queda en el registro (#110).
      const ofrecidos = () => pestana.evaluar(`[...document.querySelectorAll('input[name="tipo"]')].map((i) => i.value)`);
      await entrarComo(pestana, urlSesion, "M3", idDe("M3"), (e) => e.startsWith("Listo. Elige qué firmas"));
      assert.match(await pestana.texto("nota-del-voto"), /^No puedes votar en esta votación: se abrió sin que/);
      assert.ok(!(await ofrecidos()).includes("voto"));
      await elegir(pestana, urlSesion, "M3", "asistencia");
      await prepararYFirmar(pestana, `asistencia de M3 en ${SESION}, con la votación abierta`);
      await pestana.navegar(urlSesion);
      await pestana.esperarEstado("la página lista", (e) => e.startsWith("Listo"));
      assert.match(await pestana.texto("nota-del-voto"), /cuando ya estaba abierta/);
      assert.ok(!(await ofrecidos()).includes("voto"));
      // M1 la cierra: la instancia hace el recuento y escribe el acta.
      await entrarComo(pestana, urlSesion, "M1", idDe("M1"), (e) => e.startsWith("Listo. Elige qué firmas"));
      assert.equal(await pestana.evaluar(`document.getElementById("boton-sesion-cerrar").hidden`), false);
      await pestana.clic("#boton-sesion-cerrar");
      await pestana.esperarEstado("la votación de la sesión cerrada", (e) => {
        if (e.startsWith("La instancia no lo ha")) throw new Error(`la página dice: ${e}`);
        return e === "Votación cerrada.";
      });
      await esperar(`el acta de ${SESION}`, ESPERA_CAPA, async () => tipos(await sesion.exportacion()).includes("acta"), 1000);
      const cierreSesion = (await sesion.exportacion()).entradas.find((e) => e.cabecera.tipo === "cierre").contenido;
      assert.deepEqual(cierreSesion.recuento, { a_favor: 2, en_contra: 0, abstencion: 0 });
      assert.equal(cierreSesion.quorum.asistentes, 2);
      assert.equal(cierreSesion.resultado, "adoptado");
      paso(`${SESION}: M3 llega tarde y no vota, M1 abre y cierra la votación de la sesión y la instancia escribe el acta`);
      for (const [miembro, papel] of [
        ["M2", "levanta"],
        ["M1", "visa"],
      ]) {
        await entrarComo(pestana, urlSesion, miembro, idDe(miembro), (e) => e.startsWith("Listo. Elige qué firmas"));
        await elegir(pestana, urlSesion, miembro, "firma_acta");
        const sha = await esperar(`el SHA-256 del acta de ${SESION} para ${miembro}`, ESPERA_PAGINA, () => pestana.texto("sha-acta"));
        assert.match(sha, /Es el del registro\.$/, sha);
        await pestana.clic(`input[name="papel"][value="${papel}"]`);
        await prepararYFirmar(pestana, `firma del acta de ${SESION} de ${miembro} (${papel})`);
      }
      // El registro del órgano lo cierra antes de las altas y bajas de abajo.
      await esperar(`el cierre de ${SESION} en el registro del órgano`, ESPERA_CAPA, async () =>
        (await leerRegistro()).entradas.some((e) => e.cabecera.tipo === "asunto_cerrado" && e.contenido.asunto === SESION),
      2000);
      assert.deepEqual(tipos(await sesion.exportacion()), [
        "apertura",
        "version_propuesta",
        "oposicion",
        "fin_procedimiento_escrito",
        "convocatoria",
        "convocatoria",
        "asistencia",
        "asistencia",
        "apertura_votacion",
        "voto",
        "voto",
        "asistencia",
        "cierre",
        "acta",
        "firma_acta",
        "firma_acta",
      ]);
      // Un recibo por acto firmado: la apertura, la oposición, las dos convocatorias,
      // tres asistencias, dos votos y dos firmas del acta.
      const recibosSesion = await descargarAsunto(SESION, "sesion", sesion);
      assert.equal(recibosSesion.recibos.length, 11);
      paso(`${SESION}: el acta firmada, el asunto cerrado y sus ficheros descargados`);

      // El asunto con votos en papel, cuya hora ya ha llegado.
      await esperar(`la hora de ${PAPEL}`, ESPERA_CAPA, async () => Date.now() > horaPapel.getTime() + 1000);
      const registrarOculto = () => pestana.evaluar(`document.getElementById("sesion-registrar").hidden`);
      const listo = (/** @type {string} */ e) => e.startsWith("Listo. Elige qué firmas");
      await entrarComo(pestana, urlPapel, "M1", idDe("M1"), listo);
      assert.equal(await registrarOculto(), true, "M1 confirma: la página no le ofrece registrar");
      await elegir(pestana, urlPapel, "M1", "asistencia");
      await prepararYFirmar(pestana, `asistencia de M1 en ${PAPEL}`);
      await entrarComo(pestana, urlPapel, "M2", idDe("M2"), listo);
      assert.equal(await registrarOculto(), false);
      assert.match(await pestana.texto("registrar-motivo"), /^Antes de registrar nada, firma tu asistencia/);
      await elegir(pestana, urlPapel, "M2", "asistencia");
      await prepararYFirmar(pestana, `asistencia de M2 en ${PAPEL}`);

      /**
       * M2 prepara la lista y la firma; M1 abre el enlace, la firma y la envía.
       * @param {string} que @param {string} elegirEnLaLista lo que se elige en la lista, en JavaScript @param {string[]} dice
       */
      const registrar = async (que, elegirEnLaLista, dice) => {
        await entrarComo(pestana, urlPapel, "M2", idDe("M2"), listo);
        await pestana.clic(`input[name="registrar-que"][value="${que}"]`);
        await pestana.evaluar(`(() => { const lista = document.getElementById("registrar-lista"); ${elegirEnLaLista} })()`);
        const { resumen } = await prepararYFirmar(pestana, `${que} de M3 en ${PAPEL} (registra M2)`, { boton: "#boton-registrar", esperado: "Firmado" });
        assert.equal(resumen[0], "Firmas como quien registra (M2).");
        assert.deepEqual(resumen.slice(1, -1), dice);
        assert.equal(await pestana.evaluar(`document.getElementById("boton-paquete-enviar").hidden`), true, "falta quien confirma");
        const enlace = await pestana.texto("paquete-enlace");
        const antes = (await papel.exportacion()).entradas.length;
        // M1 entra y abre el enlace que le ha mandado M2.
        await entrarComo(pestana, urlPapel, "M1", idDe("M1"), listo);
        await pestana.abrirEnlace(enlace);
        await pestana.esperarEstado("la lista en la página de M1", (e) => e.startsWith("Comprueba la lista entera"));
        assert.match(await pestana.texto("paquete-firmas"), /^Han firmado: M2\. Falta: quien confirma \(el cargo «presidencia»\)\.$/);
        const { acto, resumen: loQueConfirma } = await prepararYFirmar(pestana, `${que} de M3 en ${PAPEL} (confirma M1)`, {
          boton: "#boton-paquete-firmar",
          esperado: "Firmado",
        });
        assert.deepEqual(loQueConfirma, ["Firmas como quien confirma (M1).", ...resumen.slice(1)]);
        assert.equal((await papel.exportacion()).entradas.length, antes, "sin enviar no hay nada registrado");
        await pestana.clic("#boton-paquete-enviar");
        await pestana.esperarEstado(`el registro de ${que}`, (e) => {
          if (e.startsWith("No se ha podido") || e.startsWith("La instancia no ha") || e.startsWith("Algo no cuadra")) throw new Error(`la página dice: ${e}`);
          return e.startsWith("Tu acto está registrado");
        });
        const entrada = (await papel.exportacion()).entradas.at(-1);
        assert.equal(entrada.cabecera.tipo, "registrado_en_sesion");
        assert.deepEqual(entrada.contenido.acto, acto);
        assert.deepEqual(entrada.contenido.firmas.map((/** @type {any} */ f) => f.miembro), ["M2", "M1"]);
        paso(`${PAPEL}: M2 registra ${que} de M3, y M1 lo confirma y lo envía`);
      };
      await registrar("asistencia", `lista.querySelector('input[data-miembro="M3"]').checked = true;`, ["Se registra que M3 asiste a la sesión."]);
      // M1 abre la votación; votan M1 y M2, y el voto en papel de M3 se registra.
      await pestana.navegar(urlPapel);
      await pestana.esperarEstado("la página lista", listo);
      await pestana.clic("#boton-sesion-abrir");
      await pestana.esperarEstado(`la votación de ${PAPEL} abierta`, (e) => {
        if (e.startsWith("La instancia no lo ha")) throw new Error(`la página dice: ${e}`);
        return e === "Votación abierta.";
      });
      for (const [miembro, opcion] of [
        ["M1", "a_favor"],
        ["M2", "en_contra"],
      ]) {
        await entrarComo(pestana, urlPapel, miembro, idDe(miembro), listo);
        await elegir(pestana, urlPapel, miembro, "voto");
        await pestana.clic(`input[name="opcion"][value="${opcion}"]`);
        await prepararYFirmar(pestana, `voto de ${miembro} en ${PAPEL}`);
      }
      await registrar(
        "voto",
        `const s = lista.querySelector('select[data-miembro="M3"]'); s.value = "a_favor"; document.getElementById("registrar-medio").value = "papel";`,
        ["Se registra 1 voto en papel, en la ronda 1, sobre el texto que se vota:", "M3: a favor."],
      );
      // M3 ve qué registraron de él, y que puede firmar su voto.
      await entrarComo(pestana, urlPapel, "M3", idDe("M3"), listo);
      assert.match(await pestana.texto("nota-registrado"), /Tu voto está registrado en papel: a favor\. Lo registró M2 y lo confirmó M1\..*firma el tuyo/);
      assert.ok(await pestana.evaluar(`document.querySelector('input[name="tipo"][value="voto"]') !== null`), "M3 puede firmar su voto");
      // M1 cierra: cuenta el voto registrado, y el cierre y el acta lo dicen.
      await entrarComo(pestana, urlPapel, "M1", idDe("M1"), listo);
      await pestana.clic("#boton-sesion-cerrar");
      await pestana.esperarEstado(`la votación de ${PAPEL} cerrada`, (e) => {
        if (e.startsWith("La instancia no lo ha")) throw new Error(`la página dice: ${e}`);
        return e === "Votación cerrada.";
      });
      await esperar(`el acta de ${PAPEL}`, ESPERA_CAPA, async () => tipos(await papel.exportacion()).includes("acta"), 1000);
      const cierrePapel = (await papel.exportacion()).entradas.find((e) => e.cabecera.tipo === "cierre").contenido;
      assert.deepEqual(cierrePapel.recuento, { a_favor: 2, en_contra: 1, abstencion: 0 });
      assert.equal(cierrePapel.registrados, 1);
      assert.equal(cierrePapel.resultado, "adoptado");
      for (const [miembro, suPapel] of [
        ["M2", "levanta"],
        ["M1", "visa"],
      ]) {
        await entrarComo(pestana, urlPapel, miembro, idDe(miembro), listo);
        await elegir(pestana, urlPapel, miembro, "firma_acta");
        assert.match(await esperar(`el SHA-256 del acta de ${PAPEL}`, ESPERA_PAGINA, () => pestana.texto("sha-acta")), /Es el del registro\.$/);
        await pestana.clic(`input[name="papel"][value="${suPapel}"]`);
        await prepararYFirmar(pestana, `firma del acta de ${PAPEL} de ${miembro} (${suPapel})`);
      }
      await esperar(`el cierre de ${PAPEL} en el registro del órgano`, ESPERA_CAPA, async () =>
        (await leerRegistro()).entradas.some((e) => e.cabecera.tipo === "asunto_cerrado" && e.contenido.asunto === PAPEL),
      2000);
      // Un recibo por acto: la apertura, la oposición, la convocatoria, dos
      // asistencias, dos listas, dos votos y dos firmas del acta.
      assert.equal((await descargarAsunto(PAPEL, "papel", papel)).recibos.length, 11);
      paso(`${PAPEL}: el acta firmada, con un voto en papel, y sus ficheros descargados`);

      // El asunto en el que M3 delegó en M1 (D70, D71, #148).
      await esperar(`la hora de ${DELEGADO}`, ESPERA_CAPA, async () => Date.now() > horaDelegado.getTime() + 1000);
      await entrarComo(pestana, urlDelegado, "M1", idDe("M1"), listo);
      assert.match(await pestana.texto("nota-registrado"), /^M3 ha delegado su voto en ti para esta sesión\. Para votar en su nombre, firma tu asistencia/);
      for (const m of ["M2", "M1"]) {
        await entrarComo(pestana, urlDelegado, m, idDe(m), listo);
        await elegir(pestana, urlDelegado, m, "asistencia");
        await prepararYFirmar(pestana, `asistencia de ${m} en ${DELEGADO}`);
      }
      await pestana.navegar(urlDelegado);
      await pestana.esperarEstado("la página lista", listo);
      await pestana.clic("#boton-sesion-abrir");
      await pestana.esperarEstado(`la votación de ${DELEGADO} abierta`, (e) => {
        if (e.startsWith("La instancia no lo ha")) throw new Error(`la página dice: ${e}`);
        return e === "Votación abierta.";
      });
      await elegir(pestana, urlDelegado, "M1", "voto");
      await pestana.clic('input[name="opcion"][value="a_favor"]');
      await prepararYFirmar(pestana, `voto de M1 en ${DELEGADO}`);
      // Con su voto firmado le queda el de M3, también en el inicio.
      await pestana.navegar(`${origen}/firmar`);
      const enElInicio = await esperar(`${DELEGADO} en el inicio de M1`, ESPERA_PAGINA, () =>
        pestana.evaluar(`(() => {
          const li = document.querySelector('#inicio-te-toca-lista li[data-asunto="${DELEGADO}"]');
          return li && { deber: li.dataset.deber, donde: li.querySelector(".donde").textContent };
        })()`),
      );
      assert.equal(enElInicio.deber, "voto_delegado");
      assert.match(enElInicio.donde, /Te toca votar en nombre de M3\./);
      await elegir(pestana, urlDelegado, "M1", "voto_delegado");
      assert.equal(await pestana.texto("preparar-titulo"), "Te toca votar en nombre de M3");
      assert.equal(await pestana.evaluar(`document.getElementById("votar-por").value`), "M3");
      assert.equal(await pestana.texto("leyenda-voto"), "El voto de M3");
      assert.equal(await pestana.evaluar(`document.querySelector('input[name="opcion"]:checked') === null`), true, "la opción se elige para cada voto");
      await pestana.clic('input[name="opcion"][value="en_contra"]');
      const { acto: votoPorM3, resumen: loQueVotaPorM3 } = await prepararYFirmar(pestana, `voto de M1 en nombre de M3 en ${DELEGADO}`);
      assert.deepEqual([votoPorM3.tipo, votoPorM3.miembro, votoPorM3.en_nombre_de, votoPorM3.opcion], ["voto_delegado", "M1", "M3", "en_contra"]);
      assert.match(loQueVotaPorM3[0], /^M1 vota «En contra» en nombre de M3 en la ronda 1/);
      await pestana.navegar(urlDelegado);
      await pestana.esperarEstado("la página lista", listo);
      assert.ok(!(await tiposDeLaPagina()).includes("voto_delegado"), "ya votó por M3");
      assert.match(await pestana.texto("nota-registrado"), /^Ya has votado en nombre de M3\./);
      // M3 ve qué se votó en su nombre, y que puede firmar el suyo.
      await entrarComo(pestana, urlDelegado, "M3", idDe("M3"), listo);
      assert.match(await pestana.texto("nota-registrado"), /^M1 ha votado en tu nombre: en contra\./);
      assert.ok((await tiposDeLaPagina()).includes("voto"), "M3 puede firmar su voto");
      await entrarComo(pestana, urlDelegado, "M2", idDe("M2"), listo);
      await elegir(pestana, urlDelegado, "M2", "voto");
      await pestana.clic('input[name="opcion"][value="a_favor"]');
      await prepararYFirmar(pestana, `voto de M2 en ${DELEGADO}`);
      assert.match(await pestana.texto("como-va-lista"), /Han votado 3 de 3 miembros con voto\..*1 lo firmó un representante: M1 por M3\./);
      paso(`${DELEGADO}: M1 vota a favor y, en nombre de M3, en contra; M3 lo ve`);
      await entrarComo(pestana, urlDelegado, "M1", idDe("M1"), listo);
      await pestana.clic("#boton-sesion-cerrar");
      await pestana.esperarEstado(`la votación de ${DELEGADO} cerrada`, (e) => {
        if (e.startsWith("La instancia no lo ha")) throw new Error(`la página dice: ${e}`);
        return e === "Votación cerrada.";
      });
      await esperar(`el acta de ${DELEGADO}`, ESPERA_CAPA, async () => tipos(await delegado.exportacion()).includes("acta"), 1000);
      const cierreDelegado = (await delegado.exportacion()).entradas.find((e) => e.cabecera.tipo === "cierre").contenido;
      assert.deepEqual(cierreDelegado.recuento, { a_favor: 2, en_contra: 1, abstencion: 0 });
      assert.equal(cierreDelegado.quorum.asistentes, 3);
      const actaDelegado = await delegado.acta();
      assert.match(actaDelegado, /Representados: M3/);
      assert.match(actaDelegado, /Votos firmados por un representante: /);
      for (const [miembro, suPapel] of [
        ["M2", "levanta"],
        ["M1", "visa"],
      ]) {
        await entrarComo(pestana, urlDelegado, miembro, idDe(miembro), listo);
        await elegir(pestana, urlDelegado, miembro, "firma_acta");
        assert.match(await esperar(`el SHA-256 del acta de ${DELEGADO}`, ESPERA_PAGINA, () => pestana.texto("sha-acta")), /Es el del registro\.$/);
        await pestana.clic(`input[name="papel"][value="${suPapel}"]`);
        await prepararYFirmar(pestana, `firma del acta de ${DELEGADO} de ${miembro} (${suPapel})`);
      }
      await esperar(`el cierre de ${DELEGADO} en el registro del órgano`, ESPERA_CAPA, async () =>
        (await leerRegistro()).entradas.some((e) => e.cabecera.tipo === "asunto_cerrado" && e.contenido.asunto === DELEGADO),
      2000);
      // Un recibo por acto: la apertura, la convocatoria, la delegación, dos
      // asistencias, dos votos, el voto delegado y dos firmas del acta.
      assert.equal((await descargarAsunto(DELEGADO, "delegado", delegado)).recibos.length, 10);
      paso(`${DELEGADO}: el acta dice quién representó a quién, y sus ficheros están descargados`);

      // Un asunto con un votante invitado, de la invitación al acta (D72, #160).
      // I1 crea su passkey sin entrar y manda el enlace a M2, que da fe.
      await pestana.navegar(urlOrgano);
      await pestana.esperarEstado("la página", (e) => e.startsWith("Listo") || e.startsWith("Entra con tu passkey"));
      if (!(await pestana.evaluar(`document.getElementById("boton-salir").hidden`))) {
        await pestana.clic("#boton-salir");
        await pestana.esperarEstado("la salida", (e) => e.startsWith("Has salido"));
      }
      await pestana.evaluar(`document.getElementById("seudonimo").value = "I1"`);
      await pestana.clic("#boton-alta");
      await pestana.esperarEstado("la passkey de I1", (e) => e.startsWith("Passkey creada para I1"));
      credenciales.I1 = JSON.parse(await pestana.texto("credencial"));
      const enlaceI1 = await pestana.texto("credencial-enlace");
      await entrarComo(pestana, urlOrgano, "M2", idDe("M2"), (e) => e.startsWith("Listo"));
      await pestana.abrirEnlace(enlaceI1);
      await pestana.esperarEstado("el enlace de I1 en la página de M2", (e) => e.startsWith("Te han mandado la passkey de I1"));
      assert.equal(await pestana.evaluar(`document.getElementById("invitaciones").hidden`), false);
      assert.equal(await pestana.evaluar(`document.getElementById("invitacion-envio").value`), enlaceI1);
      await pestana.evaluar(`document.getElementById("invitaciones").open = true`);
      await pestana.clic("#boton-invitacion-anadir");
      await esperar("la invitación en la lista", ESPERA_PAGINA, () => pestana.evaluar(`document.getElementById("invitaciones-lista").childElementCount === 1`));
      await pestana.clic("#boton-invitacion-preparar");
      await esperar("la invitación preparada", ESPERA_PAGINA, () => pestana.evaluar(`!document.getElementById("paquete").hidden`));
      let invitacion = await paqueteDe(pestana);
      assert.deepEqual(invitacion.acto.cambios, [{ invita: "I1", credencial: credenciales.I1.credencial }]);
      const enlaceInvitacion = await pestana.texto("paquete-enlace");
      // I1 la firma sin entrar, y M2 la firma y la envía.
      await pestana.clic("#boton-salir");
      await pestana.esperarEstado("la salida", (e) => e.startsWith("Has salido"));
      await pestana.abrirEnlace(enlaceInvitacion);
      await esperar("la invitación del enlace en la página", ESPERA_PAGINA, () => pestana.evaluar(`!document.getElementById("paquete").hidden`));
      assert.deepEqual(await pestana.evaluar(`[...document.getElementById("paquete-papel").options].map((o) => o.value)`), ["invita:I1"]);
      await prepararYFirmar(pestana, "invitación de I1 (I1, sin entrar)", { boton: "#boton-paquete-firmar", esperado: "Firmado" });
      invitacion = await paqueteDe(pestana);
      await entrarComo(pestana, urlOrgano, "M2", idDe("M2"), (e) => e.startsWith("Listo"));
      await pegarPaquete(pestana, invitacion);
      await prepararYFirmar(pestana, "invitación de I1 (M2 da fe)", { boton: "#boton-paquete-firmar", esperado: "Firmado" });
      assert.deepEqual((await paqueteDe(pestana)).firmas.map((f) => f.miembro), ["I1", "M2"]);
      await enviarPaquete(pestana, "la invitación de I1");
      assert.match(await pestana.texto("organo-invitados"), /I1/);
      // Invitado y sin ningún asunto que le lleve, no entra.
      await pestana.clic("#boton-salir");
      await pestana.esperarEstado("la salida", (e) => e.startsWith("Has salido"));
      const noEntra = async (/** @type {string} */ cuando) => {
        await recordar([{ id: idDe("I1"), miembro: "I1" }]);
        await pestana.navegar(urlOrgano);
        await pestana.esperarEstado("la página sin sesión", (e) => e.startsWith("Entra con tu passkey"));
        await pestana.evaluar(`document.getElementById("entrar-con").value = ${JSON.stringify(idDe("I1"))}`);
        await pestana.clic("#boton-entrar");
        const dice = await esperar(`el rechazo de I1, ${cuando}`, ESPERA_PAGINA, async () => {
          const e = await pestana.estado();
          return e.startsWith("No se ha podido") ? e : false;
        });
        assert.match(dice, /Si eres votante invitado, entras desde que se abre un asunto que te lleva y hasta que se cierra/, dice);
      };
      await noEntra("antes de abrir el asunto");
      paso("M2 invita a I1, que firma sin entrar; sin ningún asunto abierto que le lleve, no entra");

      // M1 abre el asunto en sesión y le añade.
      await entrarComo(pestana, urlInvitado, "M1", idDe("M1"), (e) => e.startsWith("Listo. El asunto no está abierto"));
      await pestana.clic("#abrir-sesion");
      await pestana.evaluar(`(() => {
        const poner = (id, valor, evento = "input") => { const e = document.getElementById(id); e.value = valor; e.dispatchEvent(new Event(evento)); };
        poner("abrir-titulo", ${JSON.stringify(TITULO_INVITADO)});
        poner("abrir-tipo", "acuerdo", "change");
        poner("abrir-quien", "M2", "change");
      })()`);
      // Solo los añade la presidencia.
      assert.match(await pestana.texto("abrir-invitados-que"), /quien tiene el cargo «presidencia»/);
      assert.equal(await pestana.evaluar(`document.getElementById("abrir-invitados-lista").hidden`), true);
      await pestana.evaluar(`(() => { const e = document.getElementById("abrir-quien"); e.value = "M1"; e.dispatchEvent(new Event("change")); })()`);
      assert.deepEqual(
        await pestana.evaluar(`[...document.querySelectorAll('input[name="abrir-invitado"]')].map((i) => [i.value, i.checked, i.disabled])`),
        [["I1", false, false]],
      );
      await pestana.clic('input[name="abrir-invitado"][value="I1"]');
      const { acto: abreConI1, resumen: loQueAbre } = await prepararYFirmar(pestana, `apertura de ${INVITADO} (M1)`, { boton: "#boton-abrir" });
      assert.deepEqual(abreConI1.invitados, [{ miembro: "I1", credenciales: [credenciales.I1.credencial] }]);
      assert.deepEqual(abreConI1.censo.map((m) => m.miembro), ["M1", "M2", "M3"]);
      assert.match(loQueAbre.join("\n"), /Votantes invitados: I1\./);
      await entrarComo(pestana, urlInvitado, OPERA, idDe(OPERA), (e) => e.startsWith("Listo. Como operas la instancia"));
      await pestana.evaluar(`document.getElementById("propuesta-texto").value = ${JSON.stringify(TEXTO_INVITADO)}`);
      await pestana.clic("#boton-propuesta");
      await pestana.esperarEstado(`la propuesta de ${INVITADO}`, (e) => {
        if (e.startsWith("No se ha podido") || e.startsWith("La instancia no ha")) throw new Error(`la página dice: ${e}`);
        return e === "Propuesta registrada.";
      });
      await entrarComo(pestana, urlInvitado, "M1", idDe("M1"), listo);
      assert.match(await pestana.texto("asunto-invitados"), /^I1 es votante invitado: no es miembro del órgano/);
      const horaInvitado = new Date(Math.ceil((Date.now() + 70_000) / 1000) * 1000);
      await pestana.evaluar(`document.getElementById("convocar-primera").value = ${JSON.stringify(fechaLocal(horaInvitado))}`);
      await prepararYFirmar(pestana, `convocatoria de ${INVITADO} (M1)`, { boton: "#boton-convocar" });

      // I1 entra: ve el órgano constituido, su asunto y nada de lo que es de los miembros.
      const escondidos = (/** @type {string[]} */ ids) =>
        pestana.evaluar(`${JSON.stringify(ids)}.filter((id) => !document.getElementById(id).hidden)`);
      await entrarComo(pestana, urlOrgano, "I1", idDe("I1"), (e) => e.startsWith("Listo. Estos son los asuntos del órgano"));
      assert.match(await pestana.texto("sesion-quien"), /como votante invitado/);
      assert.deepEqual(await escondidos(["constituir", "passkeys", "abrir", "invitaciones", "composicion", "boton-descargar-organo"]), []);
      assert.deepEqual(
        await pestana.evaluar(`[...document.querySelectorAll("#organo-abiertos li[data-asunto]")].map((li) => li.dataset.asunto)`),
        [INVITADO],
      );
      assert.match(await pestana.texto("tu-cargo"), /Eres votante invitado/);
      await pestana.navegar(`${origen}/firmar`);
      assert.match(
        await esperar("el inicio de I1", ESPERA_PAGINA, () => pestana.evaluar(`document.querySelector("#inicio-organos .organo")?.textContent ?? ""`)),
        /Eres I1\. Eres votante invitado/,
      );
      await entrarComo(pestana, urlInvitado, "I1", idDe("I1"), listo);
      assert.deepEqual(await escondidos(["constituir", "passkeys", "abrir", "sesion-convocar", "sesion-reconvocar"]), []);
      assert.deepEqual((await tiposDeLaPagina()).filter((t) => t !== "pegado").sort(), ["asistencia", "conflicto", "retirada", "voto"]);
      paso(`${INVITADO}: M1 lo abre con I1, que entra y ve solo su asunto`);

      await esperar(`la hora de ${INVITADO}`, ESPERA_CAPA, async () => Date.now() > horaInvitado.getTime() + 1000);
      for (const m of ["I1", "M2", "M1"]) {
        await entrarComo(pestana, urlInvitado, m, idDe(m), listo);
        await elegir(pestana, urlInvitado, m, "asistencia");
        await prepararYFirmar(pestana, `asistencia de ${m} en ${INVITADO}`, { invitado: m === "I1" });
      }
      await pestana.navegar(urlInvitado);
      await pestana.esperarEstado("la página lista", listo);
      await pestana.clic("#boton-sesion-abrir");
      await pestana.esperarEstado(`la votación de ${INVITADO} abierta`, (e) => {
        if (e.startsWith("La instancia no lo ha")) throw new Error(`la página dice: ${e}`);
        return e === "Votación abierta.";
      });
      for (const [m, opcion] of [["I1", "a_favor"], ["M2", "en_contra"], ["M1", "a_favor"]]) {
        await entrarComo(pestana, urlInvitado, m, idDe(m), listo);
        await elegir(pestana, urlInvitado, m, "voto");
        await pestana.clic(`input[name="opcion"][value="${opcion}"]`);
        await prepararYFirmar(pestana, `voto de ${m} en ${INVITADO}`, { invitado: m === "I1" });
      }
      assert.match(await pestana.texto("como-va-lista"), /Han votado 3 de 4 personas con voto\./);
      await pestana.navegar(urlInvitado);
      await pestana.esperarEstado("la página lista", listo);
      await pestana.clic("#boton-sesion-cerrar");
      await pestana.esperarEstado(`la votación de ${INVITADO} cerrada`, (e) => {
        if (e.startsWith("La instancia no lo ha")) throw new Error(`la página dice: ${e}`);
        return e === "Votación cerrada.";
      });
      await esperar(`el acta de ${INVITADO}`, ESPERA_CAPA, async () => tipos(await conInvitado.exportacion()).includes("acta"), 1000);
      const cierreInvitado = (await conInvitado.exportacion()).entradas.find((e) => e.cabecera.tipo === "cierre").contenido;
      assert.deepEqual(cierreInvitado.recuento, { a_favor: 2, en_contra: 1, abstencion: 0 });
      assert.deepEqual([cierreInvitado.quorum.base, cierreInvitado.quorum.asistentes], [4, 3]);
      assert.match(await conInvitado.acta(), /Votantes invitados, que no son miembros del órgano: I1\./);
      // I1 no firma el acta. La firman M2 y M1.
      await entrarComo(pestana, urlInvitado, "I1", idDe("I1"), listo);
      assert.ok(!(await tiposDeLaPagina()).includes("firma_acta"), "un invitado no firma el acta");
      for (const [miembro, suPapel] of [["M2", "levanta"], ["M1", "visa"]]) {
        await entrarComo(pestana, urlInvitado, miembro, idDe(miembro), listo);
        await elegir(pestana, urlInvitado, miembro, "firma_acta");
        assert.match(await esperar(`el SHA-256 del acta de ${INVITADO}`, ESPERA_PAGINA, () => pestana.texto("sha-acta")), /Es el del registro\.$/);
        await pestana.clic(`input[name="papel"][value="${suPapel}"]`);
        await prepararYFirmar(pestana, `firma del acta de ${INVITADO} de ${miembro} (${suPapel})`);
      }
      await esperar(`el cierre de ${INVITADO} en el registro del órgano`, ESPERA_CAPA, async () =>
        (await leerRegistro()).entradas.some((e) => e.cabecera.tipo === "asunto_cerrado" && e.contenido.asunto === INVITADO),
      2000);
      // Un recibo por acto: la apertura, la convocatoria, tres asistencias, tres votos y dos firmas del acta.
      assert.equal((await descargarAsunto(INVITADO, "invitado", conInvitado)).recibos.length, 10);
      // Con el asunto cerrado, I1 ya no entra. M2 retira la invitación.
      await pestana.clic("#boton-salir");
      await pestana.esperarEstado("la salida", (e) => e.startsWith("Has salido"));
      await noEntra("con el asunto cerrado");
      await entrarComo(pestana, urlOrgano, "M2", idDe("M2"), (e) => e.startsWith("Listo"));
      await pestana.evaluar(`(() => { document.getElementById("passkeys-gestion").open = true; document.getElementById("invitaciones").open = true; })()`);
      await pestana.clic('input[name="invitacion"][value="retira"]');
      await pestana.evaluar(`document.getElementById("invitacion-quien").value = "I1"`);
      await pestana.clic("#boton-invitacion-anadir");
      await esperar("la retirada en la lista", ESPERA_PAGINA, () => pestana.evaluar(`document.getElementById("invitaciones-lista").childElementCount === 1`));
      await pestana.clic("#boton-invitacion-preparar");
      await esperar("la retirada preparada", ESPERA_PAGINA, () => pestana.evaluar(`!document.getElementById("paquete").hidden`));
      await prepararYFirmar(pestana, "retirada de la invitación de I1 (M2)", { boton: "#boton-paquete-firmar", esperado: "Firmado" });
      assert.deepEqual((await paqueteDe(pestana)).acto.cambios, [{ retira: "I1" }]);
      await enviarPaquete(pestana, "la retirada de la invitación de I1");
      paso(`${INVITADO}: I1 vota, el acta le nombra aparte, y M2 retira la invitación`);
    }

    // Y la cierra al terminar la votación, con el acta.
    await esperar("acta", ESPERA_CAPA, async () => tipos(await asunto.exportacion()).includes("acta"), 2000);
    paso("acta escrita");

    if (tipoCuenta) {
      // El asunto que no se vota: al acabar la deliberación, la instancia da
      // cuenta del texto y escribe el acta (D46). M2 la levanta y M1 la visa.
      await esperar(`el acta de ${CUENTA}`, ESPERA_CAPA, async () => tipos(await cuenta.exportacion()).includes("acta"), 2000);
      assert.deepEqual(tipos(await cuenta.exportacion()), conAcuse(["apertura", "version_propuesta", "fin_sin_votacion", "acta"]));
      const actaCuenta = await cuenta.acta();
      assert.match(actaCuenta, /Resultado: se da cuenta; el asunto no se vota\./);
      if (acuseCuenta) {
        assert.match(actaCuenta, /Acuse de lectura de la versión v1: M3, tesoreria\. Sin acuse: M1, presidencia; M2, secretaria\./);
      }
      // Cita el texto del que se da cuenta por su SHA-256 (D46).
      assert.ok(actaCuenta.includes(`SHA-256 ${sha256(TEXTO_CUENTA).toString("hex")}`), actaCuenta);
      for (const [miembro, papel] of [
        ["M2", "levanta"],
        ["M1", "visa"],
      ]) {
        await entrarComo(pestana, urlCuenta, miembro, idDe(miembro), (e) => e.startsWith("Listo. Elige qué firmas"));
        assert.deepEqual(await pestana.evaluar(`[...document.querySelectorAll("#tipos input")].map((i) => i.value)`), ["firma_acta"]);
        await elegir(pestana, urlCuenta, miembro, "firma_acta");
        const sha = await esperar(`el SHA-256 del acta de ${CUENTA} para ${miembro}`, ESPERA_PAGINA, () => pestana.texto("sha-acta"));
        assert.match(sha, /Es el del registro\.$/, sha);
        await pestana.clic(`input[name="papel"][value="${papel}"]`);
        await prepararYFirmar(pestana, `firma del acta de ${CUENTA} de ${miembro} (${papel})`);
      }
      // El registro del órgano lo cierra: ya no recibe copias de altas ni bajas.
      await esperar(`el cierre de ${CUENTA} en el registro del órgano`, ESPERA_CAPA, async () =>
        (await leerRegistro()).entradas.some((e) => e.cabecera.tipo === "asunto_cerrado" && e.contenido.asunto === CUENTA),
      2000);
      assert.deepEqual(
        tipos(await cuenta.exportacion()),
        conAcuse(["apertura", "version_propuesta", "fin_sin_votacion", "acta", "firma_acta", "firma_acta"]),
      );
      // La exportación, el acta y los recibos, descargados desde la página.
      const recibosCuenta = await descargarAsunto(CUENTA, "dar-cuenta", cuenta);
      // Un recibo por acto firmado: la apertura, el acuse si lo hay y las dos firmas del acta.
      assert.equal(recibosCuenta.recibos.length, acuseCuenta ? 4 : 3);
      paso(`${CUENTA}: se da cuenta del texto, el acta firmada y el asunto cerrado`);
    }

    if (!remoto) {
      // Las passkeys del órgano (D37, D38), con el asunto abierto: la capa
      // copia cada alta y cada baja al asunto, y M1 visa el acta con la nueva.
      // En el modo remoto no: gastaría passkeys del órgano de la validación.
      //
      // 1. M1 sustituye su passkey. Crea la nueva y firma el alta con ella.
      await entrarComo(pestana, urlFirmar, "M1", idDe("M1"), (e) => e.startsWith("Listo. Elige qué firmas"));
      assert.equal(await pestana.texto("passkeys-da-fe"), "el cargo «secretaria»");
      const { acto: altaM1 } = await prepararYFirmar(pestana, "alta de la passkey nueva de M1 (M1)", {
        boton: "#boton-anadir-passkey",
        esperado: "Firmado",
      });
      const nuevaM1 = altaM1.credencial;
      assert.equal(altaM1.tipo, "alta_credencial");
      assert.equal(altaM1.miembro, "M1");
      let paquete = await paqueteDe(pestana);
      assert.deepEqual(paquete.firmas.map((f) => [f.miembro, f.firma.credencial]), [["M1", nuevaM1.id]]);
      assert.equal(await pestana.evaluar(`document.getElementById("boton-paquete-enviar").hidden`), true);
      // 2. M2, que da fe, lo recibe, lo firma y lo envía.
      await entrarComo(pestana, urlFirmar, "M2", idDe("M2"), (e) => e.startsWith("Listo. Elige qué firmas"));
      await pegarPaquete(pestana, paquete);
      assert.match(await pestana.texto("paquete-firmas"), /^Han firmado: M1\. Falta: quien da fe \(el cargo «secretaria»\)\.$/);
      await prepararYFirmar(pestana, "alta de la passkey nueva de M1 (M2 da fe)", { boton: "#boton-paquete-firmar", esperado: "Firmado" });
      paquete = await paqueteDe(pestana);
      assert.deepEqual(paquete.firmas.map((f) => f.miembro), ["M1", "M2"]);
      await enviarPaquete(pestana, "el alta de la passkey nueva de M1");
      // 3. M1 entra con la nueva y da de baja la vieja, firmada con la nueva.
      const viejaM1 = idDe("M1");
      credenciales.M1 = { miembro: "M1", credencial: nuevaM1 };
      await entrarComo(pestana, urlFirmar, "M1", idDe("M1"), (e) => e.startsWith("Listo. Elige qué firmas"));
      assert.match(await pestana.texto("novedades-lista"), /M1 dio de alta la passkey .+, y M2 dio fe\. Si no la diste tú, avisa a quien da fe\./);
      await pestana.evaluar(`(() => {
        document.getElementById("baja-passkey").value = ${JSON.stringify(viejaM1)};
        if (document.getElementById("baja-passkey").value !== ${JSON.stringify(viejaM1)}) throw new Error("la página no ofrece la passkey vieja de M1");
        document.querySelector('input[name="motivo"][value="sustitucion"]').click();
        return true;
      })()`);
      const { acto: bajaM1, resumen: resumenBaja } = await prepararYFirmar(pestana, "baja de la passkey vieja de M1", {
        boton: "#boton-baja",
        esperado: "Firmado",
      });
      assert.equal(bajaM1.credencial.id, viejaM1);
      assert.match(resumenBaja[0], /^Firmas como titular, con otra passkey tuya \(M1\)\.$/);
      assert.match(resumenBaja[1], /de M1 en el órgano «.+»: se sustituye por otra\.$/);
      paquete = await paqueteDe(pestana);
      assert.deepEqual(paquete.firmas.map((f) => [f.miembro, f.firma.credencial]), [["M1", nuevaM1.id]]);
      await enviarPaquete(pestana, "la baja de la passkey vieja de M1");
      // La passkey vieja ya no entra.
      await pestana.clic("#boton-salir");
      await pestana.esperarEstado("la salida", (e) => e.startsWith("Has salido"));
      await pestana.evaluar(`document.getElementById("entrar-con").value = ${JSON.stringify(viejaM1)}`);
      await pestana.clic("#boton-entrar");
      const rechazada = await esperar("el rechazo de la passkey vieja", ESPERA_PAGINA, async () => {
        const e = await pestana.estado();
        return e.startsWith("No se ha podido") ? e : false;
      });
      assert.match(rechazada, /no conoce esta passkey/, rechazada);
      paso("la passkey dada de baja ya no entra");
      // 4. M3 ha perdido su única passkey: crea otra sin entrar y la manda a
      // M2, que prepara el alta. M3 la firma sin entrar, y M2 la firma y la envía.
      await pestana.navegar(urlFirmar);
      await pestana.esperarEstado("la página sin sesión", (e) => e.startsWith("Entra con tu passkey"));
      await pestana.evaluar(`document.getElementById("seudonimo").value = "M3"`);
      await pestana.clic("#boton-alta");
      await pestana.esperarEstado("la passkey nueva de M3", (e) => e.startsWith("Passkey creada para M3"));
      const envioM3 = await pestana.texto("credencial");
      const enlaceM3 = await pestana.texto("credencial-enlace");
      // M2 abre el enlace que le manda M3: la página carga de nuevo, con la
      // sesión de M2, y lo pone en «Alta de la passkey de otro miembro».
      await entrarComo(pestana, urlFirmar, "M2", idDe("M2"), (e) => e.startsWith("Listo. Elige qué firmas"));
      await pestana.abrirEnlace(enlaceM3);
      await pestana.esperarEstado("el enlace de M3 en la página de M2", (e) => e.startsWith("Te han mandado la passkey nueva de M3"));
      assert.equal(await pestana.evaluar(`document.getElementById("passkeys-otro").open`), true);
      assert.equal(await pestana.evaluar(`document.getElementById("passkeys-gestion").open`), true);
      assert.equal(await pestana.evaluar(`document.getElementById("passkeys-envio").value`), enlaceM3);
      await pestana.clic("#boton-alta-otro");
      await pestana.esperarEstado("el alta preparada por M2", (e) => e.startsWith("Alta preparada"));
      paquete = await paqueteDe(pestana);
      assert.deepEqual(paquete.firmas, []);
      assert.equal(paquete.acto.credencial.id, JSON.parse(envioM3).credencial.id);
      // M3 abre, sin entrar, el enlace del alta que le manda M2.
      const enlaceAlta = await pestana.texto("paquete-enlace");
      assert.ok(enlaceAlta.startsWith(`${urlOrgano}#paquete=`), enlaceAlta);
      await pestana.clic("#boton-salir");
      await pestana.esperarEstado("la salida", (e) => e.startsWith("Has salido"));
      await pestana.abrirEnlace(enlaceAlta);
      await esperar("el alta del enlace en la página", ESPERA_PAGINA, () => pestana.evaluar(`!document.getElementById("paquete").hidden`));
      assert.deepEqual(await paqueteDe(pestana), paquete);
      assert.deepEqual(await pestana.evaluar(`[...document.getElementById("paquete-papel").options].map((o) => o.value)`), ["titular_nueva"]);
      await prepararYFirmar(pestana, "alta de la passkey nueva de M3 (M3, sin entrar)", { boton: "#boton-paquete-firmar", esperado: "Firmado" });
      paquete = await paqueteDe(pestana);
      assert.deepEqual(paquete.firmas.map((f) => f.miembro), ["M3"]);
      await entrarComo(pestana, urlFirmar, "M2", idDe("M2"), (e) => e.startsWith("Listo. Elige qué firmas"));
      await pegarPaquete(pestana, paquete);
      await prepararYFirmar(pestana, "alta de la passkey nueva de M3 (M2 da fe)", { boton: "#boton-paquete-firmar", esperado: "Firmado" });
      await enviarPaquete(pestana, "el alta de la passkey nueva de M3");
      const organoAhora = await leerRegistro();
      assert.deepEqual(organoAhora.entradas.slice(-3).map((e) => e.cabecera.tipo), ["alta_credencial", "baja_credencial", "alta_credencial"]);
      assert.deepEqual(
        organoAhora.entradas.slice(-3).map((e) => e.contenido.firmas.map((f) => f.miembro)),
        [["M1", "M2"], ["M1"], ["M3", "M2"]],
      );
      paso("M1 sustituye su passkey y M3 da de alta otra sin entrar, con M2 dando fe");

      // 5. Un cambio de composición (D42): M2 deja la Secretaría y entra M4.
      // M4 crea su passkey sin entrar y manda el enlace a M2, que da fe. M2
      // prepara el cambio y lo firma; M4 lo firma sin entrar, y M2 lo envía.
      // M4 la crea en el inicio (D64): el enlace no lleva órgano.
      await pestana.navegar(urlInicio);
      await pestana.esperarEstado("la página", (e) => e.startsWith("Listo") || e.startsWith("Entra con tu passkey"));
      if (!(await pestana.evaluar(`document.getElementById("boton-salir").hidden`))) {
        await pestana.clic("#boton-salir");
        await pestana.esperarEstado("la salida", (e) => e.startsWith("Has salido"));
      }
      assert.equal(await pestana.evaluar(`document.getElementById("alta").open`), false, "en el inicio, «Crear mi passkey» va plegado");
      await pestana.evaluar(`document.getElementById("seudonimo").value = "M4"`);
      await pestana.clic("#boton-alta");
      await pestana.esperarEstado("la passkey nueva de M4", (e) => e.startsWith("Passkey creada para M4"));
      const credencialM4 = JSON.parse(await pestana.texto("credencial")).credencial;
      const enlaceM4 = await pestana.texto("credencial-enlace");
      assert.ok(enlaceM4.startsWith(`${urlInicio}#envio=`), enlaceM4);
      // M2 lo abre: el inicio le lleva al órgano donde da fe, con el enlace.
      await entrarComo(pestana, urlFirmar, "M2", idDe("M2"), (e) => e.startsWith("Listo. Elige qué firmas"));
      const navegacion = await pestana.enviar("Page.navigate", { url: enlaceM4 });
      if (navegacion.errorText) throw new Error(`no carga ${enlaceM4}: ${navegacion.errorText}`);
      await esperar("el órgano de M2 desde el inicio", ESPERA_PAGINA, () =>
        pestana.evaluar(`location.href === ${JSON.stringify(urlOrgano)} && document.readyState === "complete"`),
      );
      await pestana.esperarEstado("el enlace de M4 en la página de M2", (e) => e.startsWith("Te han mandado la passkey de M4, que no está en el órgano"));
      assert.equal(await pestana.evaluar(`document.getElementById("composicion").open`), true);
      // Llega con la dirección del órgano y el mismo fragmento.
      assert.equal(await pestana.evaluar(`document.getElementById("cambio-envio").value`), `${urlOrgano}${enlaceM4.slice(enlaceM4.indexOf("#"))}`);
      await pestana.evaluar(`document.getElementById("cambio-cargo").value = "secretaria"`);
      await pestana.clic("#boton-cambio-anadir");
      await pestana.esperarEstado("el cambio de M4", (e) => e.startsWith("Cambio añadido: entra M4 (secretaria)"));
      await pestana.clic('input[name="cambio"][value="sale"]');
      await pestana.evaluar(`document.getElementById("cambio-miembro").value = "M2"`);
      await pestana.clic("#boton-cambio-anadir");
      await pestana.esperarEstado("la salida de M2", (e) => e.startsWith("Cambio añadido: sale M2"));
      await pestana.clic("#boton-cambio-preparar");
      await pestana.esperarEstado("el cambio preparado", (e) => e.startsWith("Cambio preparado"));
      paquete = await paqueteDe(pestana);
      assert.deepEqual(paquete.acto.cambios, [{ entra: "M4", cargo: "secretaria", voto: true, credencial: credencialM4 }, { sale: "M2" }]);
      assert.deepEqual(paquete.firmas, []);
      // Quien da fe ve su papel el primero.
      assert.deepEqual(await pestana.evaluar(`[...document.getElementById("paquete-papel").options].map((o) => o.value)`), ["da_fe", "entra:M4"]);
      const { resumen: resumenCambio } = await prepararYFirmar(pestana, "cambio de composición (M2 da fe)", { boton: "#boton-paquete-firmar", esperado: "Firmado" });
      assert.deepEqual(resumenCambio.slice(0, 2), [
        "Firmas como quien da fe (M2).",
        `Cambia la composición del órgano «${ORGANO}»: entra M4 (secretaria); sale M2.`,
      ]);
      const enlaceCambio = await pestana.texto("paquete-enlace");
      await pestana.clic("#boton-salir");
      await pestana.esperarEstado("la salida", (e) => e.startsWith("Has salido"));
      await pestana.abrirEnlace(enlaceCambio);
      await esperar("el cambio del enlace en la página", ESPERA_PAGINA, () => pestana.evaluar(`!document.getElementById("paquete").hidden`));
      assert.deepEqual(await pestana.evaluar(`[...document.getElementById("paquete-papel").options].map((o) => o.value)`), ["entra:M4"]);
      await prepararYFirmar(pestana, "cambio de composición (M4, sin entrar)", { boton: "#boton-paquete-firmar", esperado: "Firmado" });
      paquete = await paqueteDe(pestana);
      assert.deepEqual(paquete.firmas.map((f) => f.miembro), ["M4", "M2"]);
      credenciales.M4 = { miembro: "M4", credencial: credencialM4 };
      await entrarComo(pestana, urlFirmar, "M2", idDe("M2"), (e) => e.startsWith("Listo. Elige qué firmas"));
      await pegarPaquete(pestana, paquete);
      await enviarPaquete(pestana, "el cambio de composición");
      // M2 ya no está en el órgano, pero sigue en el censo de este asunto.
      assert.match(await pestana.texto("sesion-quien"), new RegExp(`como M2 en el órgano ${ORGANO}, del que ya has salido`));
      assert.equal(await pestana.texto("sesion-asuntos"), ASUNTO);
      assert.equal(await pestana.evaluar(`document.getElementById("passkeys").hidden`), true);
      const conCambio = await leerRegistro();
      const ultimaCambio = conCambio.entradas[conCambio.entradas.length - 1];
      assert.equal(ultimaCambio.cabecera.tipo, "composicion");
      assert.deepEqual(ultimaCambio.contenido.firmas.map((f) => f.miembro), ["M4", "M2"]);
      paso("M2 deja la Secretaría y entra M4, que firma sin entrar; M2 sigue en el asunto");

      // 6. Quien opera rota la clave de la instancia y reinicia; M4, que ahora
      // da fe, firma la rotación en la página (D43).
      erroresServidor = await reiniciarConClaveNueva(config, base);
      asunto = api(base, await cookieDeOperador(base, origen, rpId, operador));
      const antes = await (await asunto.leer(`${base}/v1/organos/${ORGANO}`)).json();
      assert.notEqual(antes.clave_vigente, antes.clave_instancia.id);
      await entrarComo(pestana, urlOrgano, "M4", idDe("M4"), (e) => e.startsWith("Listo"));
      assert.match(await pestana.texto("te-toca-lista"), /^La instancia tiene una clave nueva[^]*firma la rotación/);
      assert.equal(
        await pestana.evaluar(`document.getElementById("te-toca").getBoundingClientRect().top < document.getElementById("organo-abiertos").getBoundingClientRect().top`),
        true,
      );
      assert.equal(await pestana.evaluar(`document.getElementById("rotacion").hidden`), false);
      assert.match(await pestana.texto("rotacion-clave"), new RegExp(`La clave nueva de la instancia: ML-DSA-87 ${antes.clave_instancia.id}\\.`));
      await pestana.clic('input[name="motivo-rotacion"][value="rotacion"]');
      await prepararYFirmar(pestana, "rotación de la clave (M4 da fe)", { boton: "#boton-rotacion", esperado: "Firmado" });
      await enviarPaquete(pestana, "la rotación de la clave de la instancia");
      const despues = await (await asunto.leer(`${base}/v1/organos/${ORGANO}`)).json();
      assert.equal(despues.clave_vigente, despues.clave_instancia.id);
      assert.equal(await pestana.evaluar(`document.getElementById("rotacion").hidden`), true);
      paso("la instancia rota su clave y M4 firma la rotación");

      // 7. Entra M5, sin passkey (D68): lo firma solo M4, que da fe.
      await pestana.evaluar(`document.getElementById("passkeys-gestion").open = document.getElementById("composicion").open = true`);
      await pestana.clic('input[name="cambio"][value="entra"]');
      await pestana.clic("#cambio-sin-passkey");
      assert.deepEqual(
        await pestana.evaluar(`["cambio-campo-sin-passkey", "cambio-campo-envio", "cambio-campo-seudonimo"].map((id) => document.getElementById(id).hidden)`),
        [false, true, false],
      );
      await pestana.evaluar(`(() => {
        document.getElementById("cambio-seudonimo").value = "M5";
        document.getElementById("cambio-cargo").value = "tesoreria";
      })()`);
      await pestana.clic("#boton-cambio-anadir");
      await pestana.esperarEstado("el cambio de M5", (e) => e.startsWith("Cambio añadido: entra M5 (tesoreria), sin passkey."));
      const { acto: cambioM5, resumen: resumenM5 } = await prepararYFirmar(pestana, "entrada de M5, sin passkey (M4 da fe)", { boton: "#boton-cambio-preparar", esperado: "Firmado" });
      assert.deepEqual(cambioM5.cambios, [{ entra: "M5", cargo: "tesoreria", voto: true }]);
      assert.ok(resumenM5.some((l) => l.startsWith("M5 entra sin passkey y no firma este cambio")), resumenM5.join("\n"));
      await enviarPaquete(pestana, "la entrada de M5");
      const conM5 = (await leerRegistro()).entradas.at(-1);
      assert.deepEqual([conM5.cabecera.tipo, conM5.contenido.firmas.map((f) => f.miembro)], ["composicion", ["M4"]]);
      assert.match(await pestana.texto("composicion-actual"), /M5 \(tesoreria, sin passkey\)/);
      paso("entra M5, sin passkey, con la firma de quien da fe");

      // Desde entonces los asuntos se abren en sesión: la página lo dice y no
      // ofrece hacerlo por escrito, ni a M5 como quien abre.
      await entrarComo(pestana, urlReunion, "M1", idDe("M1"), (e) => e.startsWith("Listo. El asunto no está abierto"));
      const formularioReunion = await pestana.evaluar(`({
        escrito: document.getElementById("abrir-escrito").disabled,
        sesion: document.getElementById("abrir-sesion").checked,
        plazos: document.getElementById("abrir-plazos").hidden,
        motivo: document.getElementById("abrir-motivo").textContent,
        modo: document.getElementById("abrir-modo").textContent,
        censo: [...document.querySelectorAll("#abrir-censo li")].map((li) => li.textContent),
        abren: [...document.getElementById("abrir-quien").options].map((o) => o.value),
      })`);
      assert.deepEqual(formularioReunion, {
        escrito: true,
        sesion: true,
        plazos: true,
        motivo: "No se puede abrir por escrito: en el órgano hay miembros sin passkey (M5), que por escrito no podrían oponerse ni votar.",
        modo: "Se vota en una reunión. No lleva fechas: las pone la convocatoria, que se hace después, en «La sesión». La firma quien tiene el cargo «presidencia».",
        censo: ["M1 (presidencia)", "M3 (tesoreria)", "M4 (secretaria)", "M5 (tesoreria), sin passkey"],
        abren: ["M1", "M3", "M4"],
      });
      await pestana.evaluar(`document.getElementById("abrir-titulo").value = ${JSON.stringify(TITULO_REUNION)}`);
      const { acto: aperturaReunion, resumen: resumenReunion } = await prepararYFirmar(pestana, `apertura de ${REUNION}, en sesión (M1)`, { boton: "#boton-abrir" });
      assert.equal(aperturaReunion.modalidad, "sesion");
      assert.equal(aperturaReunion.calendario, undefined);
      assert.deepEqual(aperturaReunion.censo.at(-1), { miembro: "M5", cargo: "tesoreria", voto: true, credenciales: [] });
      assert.match(resumenReunion[0], /\(acuerdo\) en sesión\.$/);
      assert.equal(await pestana.evaluar(`document.getElementById("sesion-convocar").hidden`), false);
      paso(`${REUNION}: M1 lo abre en sesión, con M5 en el censo, y ya lo puede convocar`);
    }
    for (const [miembro, papel] of [
      ["M2", "levanta"],
      ["M1", "visa"],
    ]) {
      await entrarComo(pestana, urlFirmar, miembro, idDe(miembro), (e) => e.startsWith("Listo. Elige qué firmas"));
      await elegir(pestana, urlFirmar, miembro, "firma_acta");
      const sha = await esperar(`el SHA-256 del acta para ${miembro}`, ESPERA_PAGINA, () => pestana.texto("sha-acta"));
      assert.match(sha, /Es el del registro\.$/, sha);
      await pestana.clic(`input[name="papel"][value="${papel}"]`);
      await prepararYFirmar(pestana, `firma del acta de ${miembro} (${papel})`);
      // La firma del acta no se repite, ni antes ni después del visto bueno.
      const rechazoActa = await repetirActo(pestana, urlFirmar, miembro, await asunto.exportacion(), "firma_acta");
      assert.match(rechazoActa, /Ya habías firmado esta acta/, rechazoActa);
      assert.match(await pestana.texto("nota-del-voto"), /^Ya has firmado el acta/);
      paso(`${miembro} no puede firmar el acta otra vez: la página no lo ofrece y la instancia lo rechaza`);
    }

    if (!remoto) {
      // M2 ya no está en el órgano, y su passkey sigue activa: M4, que da fe, la
      // da de baja (D75). Un miembro que no da fe solo ve las suyas.
      const deQuien = `[...document.getElementById("baja-miembro").options].map((o) => o.textContent)`;
      await entrarComo(pestana, urlOrgano, "M1", idDe("M1"), (e) => e.startsWith("Listo"));
      assert.deepEqual(await pestana.evaluar(deQuien), ["M1"]);
      await entrarComo(pestana, urlOrgano, "M4", idDe("M4"), (e) => e.startsWith("Listo"));
      assert.deepEqual(await pestana.evaluar(deQuien), ["M1", "M3", "M4", "M5", "I1 (ya no está)", "M2 (ya no está)"]);
      await pestana.evaluar(`(() => {
        const quien = document.getElementById("baja-miembro");
        quien.value = "M2";
        quien.dispatchEvent(new Event("change"));
        if (document.getElementById("baja-passkey").value !== ${JSON.stringify(idDe("M2"))}) throw new Error("la página no ofrece la passkey de M2");
        document.querySelector('input[name="motivo"][value="robo"]').click();
        return true;
      })()`);
      await prepararYFirmar(pestana, "baja de la passkey de M2, que ya no está (M4 da fe)", { boton: "#boton-baja", esperado: "Firmado" });
      await enviarPaquete(pestana, "la baja de la passkey de M2");
      const conLaBaja = await (await asunto.leer(`${base}/v1/organos/${ORGANO}/registro`)).json();
      const bajaM2 = conLaBaja.entradas.filter((e) => e.cabecera.tipo === "baja_credencial").at(-1).contenido;
      assert.deepEqual([bajaM2.acto.miembro, bajaM2.acto.credencial.id, bajaM2.firmas.map((f) => f.miembro)], ["M2", idDe("M2"), ["M4"]]);
      assert.deepEqual(await pestana.evaluar(deQuien), ["M1", "M3", "M4", "M5", "I1 (ya no está)"]);
      paso("M4 da de baja la passkey de M2, que ya no está en el órgano");
    }

    // Con la votación cerrada, la página explica por qué no entra un voto.
    await entrarComo(pestana, urlFirmar, "M3", idDe("M3"), (e) => e.startsWith("Listo. Elige qué firmas"));
    const rechazo = await votarOtraVez(pestana, urlFirmar, "M3", await asunto.exportacion());
    assert.match(rechazo, /La votación ya se cerró: tu voto no entra\./, rechazo);
    paso("un voto con la votación cerrada: la página dice por qué no entra");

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
      // La capa copia al asunto cada alta y cada baja (D25).
      ...(remoto ? [] : ["credencial", "credencial", "credencial"]),
      "firma_acta",
      "firma_acta",
    ]);
    const cierre = exp.entradas.find((e) => e.cabecera.tipo === "cierre").contenido;
    assert.deepEqual(cierre.recuento, { a_favor: 2, en_contra: 1, abstencion: 0 });
    assert.equal(cierre.resultado, "adoptado");
    const acta = await asunto.acta();

    // Las descargas de la página dan los mismos bytes que la instancia.
    const descargas = join(temporal, "descargas");
    mkdirSync(descargas, { recursive: true });
    await cdp.enviar("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: descargas });
    const descargado = {};
    const delAsunto = `${base}/v1/organos/${ORGANO}/asuntos/${ASUNTO}`;
    for (const [boton, fichero, clave, original] of [
      ["#boton-descargar-exportacion", `${ORGANO}-${ASUNTO}-exportacion.json`, "exportacion", `${delAsunto}/exportacion`],
      ["#boton-descargar-acta", `${ORGANO}-${ASUNTO}-acta.txt`, "acta", `${delAsunto}/acta`],
      ["#boton-descargar-organo", `${ORGANO}-registro-organo.json`, "organo", `${base}/v1/organos/${ORGANO}/registro`],
      ["#boton-descargar-recibos", `${ORGANO}-${ASUNTO}-recibos.json`, "recibos", null],
    ]) {
      await pestana.clic(boton);
      descargado[clave] = await esperar(`la descarga de ${fichero}`, ESPERA_PAGINA, () =>
        descargaCompleta(join(descargas, fichero)),
      );
      if (original) {
        const bytes = Buffer.from(await (await asunto.leer(original)).arrayBuffer());
        assert.ok(descargado[clave].equals(bytes), `${fichero}: no son los bytes de la instancia`);
      }
    }
    assert.equal(descargado.acta.toString("utf8"), acta);
    // Un recibo por cada acto firmado que entró: la apertura, tres votos y las
    // dos firmas del acta. El voto tardío no entró y no tiene recibo.
    const recibos = JSON.parse(descargado.recibos.toString("utf8"));
    assert.equal(recibos.formato, "votaciones/v1/recibos");
    // Las copias de las altas y bajas no tienen recibo: las escribe la capa.
    const conActo = exp.entradas.flatMap((e, i) => (e.contenido?.acto && e.cabecera.tipo !== "credencial" ? [i] : []));
    assert.deepEqual(recibos.recibos.map((r) => r.recibo.n), conActo);
    assert.equal(conActo.length, 6);
    paso("la exportación, el acta, el registro del órgano y los recibos, descargados desde la página");

    // El libro de actas (D47, #36): la página lo enlaza, y el acta visada está
    // en él con el SHA-256 del acta descargada. No se comparan los bytes con
    // los de la instancia: los sellos se completan entre una lectura y otra.
    const shaActa = sha256(descargado.acta).toString("hex");
    const enlaceLibro = await pestana.evaluar(`(() => {
      const s = document.getElementById("libro");
      const a = document.querySelector('#libro-lista a[data-organo=${JSON.stringify(ORGANO)}]');
      return s && !s.hidden && a ? a.getAttribute("href") : "";
    })()`);
    assert.equal(enlaceLibro, `/v1/organos/${ORGANO}/libro.html`);
    await pestana.clic(`#libro-lista button[data-organo=${JSON.stringify(ORGANO)}]`);
    const libro = JSON.parse(
      (
        await esperar("la descarga del libro de actas", ESPERA_PAGINA, () =>
          descargaCompleta(join(descargas, `${ORGANO}-libro-de-actas.json`)),
        )
      ).toString("utf8"),
    );
    assert.equal(libro.formato, "votaciones/v1/libro");
    assert.equal(libro.organo, ORGANO);
    const enElLibro = libro.actas.find((a) => a.sha256_acta === shaActa);
    assert.ok(enElLibro, "el acta visada no está en el libro descargado");
    assert.equal(enElLibro.asunto, ASUNTO);
    assert.equal(enElLibro.acta, acta);
    const libroHtml = await pestana.evaluar(`fetch(${JSON.stringify(enlaceLibro)}).then((r) => r.ok ? r.text() : "")`);
    assert.ok(libroHtml.includes(shaActa), "el libro en HTML no lleva el SHA-256 del acta");
    paso("el libro de actas, enlazado y descargado desde la página, con el acta visada");

    if (!remoto) {
      // Los avisos que le han llegado a M1 (D65), y a nadie más: la prueba, el
      // asunto que abrió después y la votación del primero, sin el título.
      const de = (/** @type {string} */ titulo, /** @type {string} */ url) =>
        correos.find((c) => c.titulo.endsWith(`: ${titulo}`) && c.texto.split(/\r?\n/).includes(url));
      await esperar("los avisos de M1", ESPERA_PAGINA * 3, () =>
        de("avisos activados", urlOrgano) && de("asunto abierto", urlCuenta) && de("votación abierta", urlFirmar) && de("asunto terminado", urlFirmar),
      );
      assert.deepEqual([...new Set(correos.map((c) => c.para))], [CORREO_M1]);
      for (const c of correos) {
        for (const ajeno of [TITULO, TITULO_CUENTA, TITULO_SESION, TITULO_PAPEL, TITULO_DELEGADO, TITULO_INVITADO, TITULO_REUNION, TEXTO, "M1", "M2", "M3"]) {
          assert.ok(!c.titulo.includes(ajeno) && !c.texto.includes(ajeno), `un aviso lleva «${ajeno}»: ${c.titulo}`);
        }
      }
      paso(`a M1 le han llegado ${correos.length} avisos por correo, con su enlace y sin el título de ningún asunto`);
    }

    // En la vista del órgano (D64, #65), el asunto está entre los terminados,
    // con el enlace a su acta.
    await pestana.navegar(urlOrgano);
    await pestana.esperarEstado("la vista del órgano", (e) => e.startsWith("Listo. Estos son los asuntos del órgano"));
    const terminado = await pestana.evaluar(`(() => {
      const li = document.querySelector('#organo-terminados-lista li[data-asunto=${JSON.stringify(ASUNTO)}]');
      return li && { donde: li.querySelector(".donde").textContent, acta: li.querySelector(".lado a").getAttribute("href") };
    })()`);
    assert.ok(terminado, `${ASUNTO} no está entre los asuntos terminados`);
    assert.match(terminado.donde, /Terminó el .+, con el acta visada\.$/);
    assert.equal(await pestana.evaluar(`fetch(${JSON.stringify(terminado.acta)}).then((r) => r.text())`), acta);
    assert.equal(await pestana.evaluar(`document.getElementById("libro").hidden`), false);
    // Lo de las passkeys sigue ahí, plegado.
    assert.deepEqual(await pestana.evaluar(`[document.getElementById("passkeys").hidden, document.getElementById("passkeys-gestion").open]`), [false, false]);
    paso("la vista del órgano enlaza el acta del asunto terminado");

    writeFileSync(join(dirFicheros, "exportacion.json"), descargado.exportacion);
    writeFileSync(join(dirFicheros, "acta.txt"), descargado.acta);
    writeFileSync(join(dirFicheros, "organo.json"), descargado.organo);
    writeFileSync(join(dirFicheros, "recibos.json"), descargado.recibos);

    /**
     * Lo que dice de unos ficheros la página de verificación sin conexión, abierta como fichero.
     * @param {string} prefijo
     */
    const verificarEnLaPagina = async (prefijo) => {
      await pestana.navegar(pathToFileURL(join(raiz, "target/interfaz/verificar.html")).href);
      await pestana.esperarEstado("el verificador listo", (e) => e.startsWith("El verificador está listo"));
      const { root } = await pestana.enviar("DOM.getDocument");
      for (const [tipo, fichero] of [
        ["exportacion", `${prefijo}exportacion.json`],
        ["acta", `${prefijo}acta.txt`],
        ["organo", "organo.json"],
        ["recibos", `${prefijo}recibos.json`],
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
      return { veredicto, informe };
    };
    if (!remoto) {
      // El asunto con un voto en papel: vale, y la página avisa de que no lo firmó su titular (#110).
      const conPapel = await verificarEnLaPagina("papel-");
      assert.equal(conPapel.veredicto, "Verifica", conPapel.informe);
      assert.match(conPapel.informe, /Quien vota así no firma: responden de su voto los dos miembros que lo registraron y lo confirmaron/);
      paso(`la página de verificación da ${PAPEL} por bueno, con el aviso del voto en papel`);
      // Y el asunto con un voto delegado (#148).
      const conDelegacion = await verificarEnLaPagina("delegado-");
      assert.equal(conDelegacion.veredicto, "Verifica", conDelegacion.informe);
      assert.match(conDelegacion.informe, /\(voto_delegado\): firma de M1 en nombre de M3 con webauthn/);
      paso(`la página de verificación da ${DELEGADO} por bueno, con el voto de M1 en nombre de M3`);
      // Y el asunto con un votante invitado (D72, #160).
      const conI1 = await verificarEnLaPagina("invitado-");
      assert.equal(conI1.veredicto, "Verifica", conI1.informe);
      assert.match(conI1.informe, /votante\(s\) invitado\(s\)|votantes? invitados?/);
      paso(`la página de verificación da ${INVITADO} por bueno, con el aviso del votante invitado`);
    }
    const { veredicto, informe } = await verificarEnLaPagina("");
    assert.equal(veredicto, "Verifica", informe);
    assert.match(informe, /acta: coincide con el registro y con el sello del cierre/);
    assert.match(informe, /acta firmada: levanta, visa/);
    assert.match(informe, /paso 9: el censo es la composición del registro del órgano/);
    assert.match(informe, /paso 11, recibo 5: entrada \d+ \(firma_acta\), firmado con la clave de la instancia/);
    if (!remoto) {
      assert.match(informe, /\(credencial\): alta de una credencial de M1, firmada con ella y por M2/);
      assert.match(informe, /\(credencial\): baja de una credencial de M1 \(sustitucion\), firmada por M1/);
    }
    assert.match(informe, /Los 6 recibos coinciden con el registro/);
    paso("la página de verificación da el registro por bueno, con el registro del órgano y los recibos");

    if (remoto) {
      // El contador de firmas de cada passkey, para la validación siguiente.
      const { credentials } = await pestana.enviar("WebAuthn.getCredentials", { authenticatorId });
      for (const m of ["M1", "M2", "M3"]) {
        const c = credentials.find((c) => c.credentialId === claves.miembros[m].credentialId);
        if (c) claves.miembros[m].signCount = c.signCount;
      }
      guardarClaves();
      // La instancia envía cada sello a los calendarios fuera del cerrojo de
      // escritura (D29): se espera a que ninguna fase se quede sin prueba.
      const verificar = process.env.VERIFICAR;
      if (verificar) {
        const ultimo = await esperar("los sellos enviados a los calendarios", ESPERA_SELLOS, async () => {
          writeFileSync(join(dirFicheros, "exportacion-final.json"), JSON.stringify(await asunto.exportacion()));
          writeFileSync(join(dirFicheros, "organo-final.json"), JSON.stringify(await leerRegistro()));
          const v = spawnSync(resolve(verificar), [
            join(dirFicheros, "exportacion-final.json"),
            "--acta", join(dirFicheros, "acta.txt"),
            "--organo", join(dirFicheros, "organo-final.json"),
            "--recibos", join(dirFicheros, "recibos.json"),
          ], { encoding: "utf8" });
          const salida = `${v.stdout}${v.stderr}`;
          if (v.status !== 0) throw new Error(`votaciones-verificar no da el registro por bueno:\n${salida}`);
          return /sin prueba de/.test(salida) ? false : salida;
        }, 30_000);
        assert.match(ultimo, /OpenTimestamps/, "ningún sello de OpenTimestamps en la exportación");
        paso("cada fase tiene su sello enviado a los calendarios (exportacion-final.json, organo-final.json)");
      }
    }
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
