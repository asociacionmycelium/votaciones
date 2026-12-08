// La lógica de la página que firma (D31) con el mismo WebAssembly que lleva la
// página, y una passkey falsa con node:crypto. Antes: interfaz/construir.sh.
//
//   node --test interfaz/tests/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign, verify, createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import {
  ACTOS_DE_MIEMBRO,
  anadirRecibo,
  aperturaDe,
  aperturaDesdeFormulario,
  constitucionDesdeFormulario,
  ficheroDeRecibos,
  duracionLegible,
  envioDeAlta,
  leerEnvioDeAlta,
  mensajeDePasskey,
  mensajeDeRechazo,
  plazosMinimosDe,
  resumenDeActo,
  segundosDeDuracion,
  armarActo,
  base64url,
  bytesDeBase64url,
  camposDe,
  credencialDe,
  cuerpoDeEntrada,
  entradaConHuella,
  fechaDeActo,
  firmaDe,
  huellaDe,
  instanciaDe,
  passkeysDe,
  novedadesDelRegistro,
  peticionDeAlta,
  peticionDeEntrada,
  peticionDeFirma,
  recordarPasskey,
  textoDeVersion,
} from "../firmar/firma.js";

const raiz = join(dirname(fileURLToPath(import.meta.url)), "../..");
const web = join(raiz, "target/wasm/web");
const ejemplos = join(raiz, "docs/registro/ejemplos");

const { initSync, huellaActo, hashEntrada, retoDeSesion } = await import(join(web, "votaciones_wasm.js"));
initSync({ module: readFileSync(join(web, "votaciones_wasm_bg.wasm")) });
const nucleo = { huellaActo, hashEntrada };

const exportacion = (nombre) => JSON.parse(readFileSync(join(ejemplos, nombre), "utf8"));
const sha256 = (datos) => createHash("sha256").update(datos).digest();

test("arma cada acto de miembro de los ejemplos igual que el script de referencia", () => {
  // Con la exportación tal como estaba antes de cada acto, la página arma el
  // mismo acto (con la misma fecha y la misma elección), y su huella es el
  // challenge que firmó la passkey del ejemplo.
  let comprobados = 0;
  const tipos = new Set();
  for (const ejemplo of ["v1-a1.json", "v2-a1.json"]) {
    const exp = exportacion(ejemplo);
    exp.entradas.forEach((entrada, n) => {
      const { acto, firma } = entrada.contenido ?? {};
      if (!acto || firma?.metodo !== "webauthn" || !ACTOS_DE_MIEMBRO.includes(acto.tipo)) return;
      const antes = { ...exp, entradas: exp.entradas.slice(0, n) };
      const eleccion = { opcion: acto.opcion, papel: acto.papel, sha256Acta: acto.sha256_acta };
      const campos = camposDe(antes, nucleo, acto.tipo, eleccion);
      const armado = armarActo(antes, nucleo, acto.tipo, acto.miembro, campos, acto.fecha);
      assert.deepEqual(armado, acto, `${ejemplo}, entrada ${n} (${acto.tipo})`);
      const clientData = JSON.parse(Buffer.from(firma.client_data_json, "base64url").toString("utf8"));
      assert.equal(huellaDe(nucleo, armado).challenge, clientData.challenge);
      comprobados++;
      tipos.add(acto.tipo);
    });
  }
  assert.ok(comprobados >= 6, `solo ${comprobados} actos`);
  for (const t of ["voto", "oposicion", "asistencia", "firma_acta"]) assert.ok(tipos.has(t), t);
});

test("el voto lleva la ronda y el texto de la última votación, y ese texto está en el registro", () => {
  const exp = exportacion("v1-a1.json");
  const campos = camposDe(exp, nucleo, "voto", { opcion: "a_favor" });
  assert.equal(campos.opcion, "a_favor");
  const texto = textoDeVersion(exp, campos.sha256_texto);
  assert.equal(sha256(Buffer.from(texto, "utf8")).toString("hex"), campos.sha256_texto);
  assert.throws(() => camposDe(exp, nucleo, "voto", {}), /opción/);
  assert.throws(() => camposDe(exp, nucleo, "voto", { opcion: "quizá" }), /opción/);
  const sinVotacion = { ...exp, entradas: exp.entradas.slice(0, 1) };
  assert.throws(() => camposDe(sinVotacion, nucleo, "voto", { opcion: "a_favor" }), /ninguna votación/);
  assert.throws(() => camposDe(sinVotacion, nucleo, "asistencia", {}), /convocatoria/);
  assert.throws(() => camposDe(sinVotacion, nucleo, "firma_acta", { papel: "visa", sha256Acta: "00" }), /acta/);
});

test("la fecha del acto va en UTC y sin fracciones de segundo", () => {
  assert.equal(fechaDeActo(new Date(Date.UTC(2026, 2, 5, 11, 0, 7, 123))), "2026-03-05T11:00:07Z");
});

/** Una passkey falsa: lo que haría el autenticador de un navegador, con ES256. */
function passkeyFalsa(rpId) {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const id = base64url(sha256(spki).subarray(0, 16));
  return {
    alta: { id, response: { getPublicKey: () => spki.buffer.slice(spki.byteOffset, spki.byteOffset + spki.length), getPublicKeyAlgorithm: () => -7 } },
    /** Firma como navigator.credentials.get, con el origen que le dé el navegador. */
    obtener(peticion, origen) {
      assert.equal(peticion.rpId, rpId);
      assert.equal(peticion.userVerification, "required");
      assert.ok(peticion.allowCredentials.some((c) => base64url(c.id) === id));
      const clientDataJSON = Buffer.from(
        JSON.stringify({ type: "webauthn.get", challenge: base64url(peticion.challenge), origin: origen, crossOrigin: false }),
      );
      const authenticatorData = Buffer.concat([sha256(rpId), Buffer.from([0x05, 0, 0, 0, 1])]);
      const signature = sign("sha256", Buffer.concat([authenticatorData, sha256(clientDataJSON)]), { key: privateKey, dsaEncoding: "der" });
      const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.length);
      return { id, response: { authenticatorData: ab(authenticatorData), clientDataJSON: ab(clientDataJSON), signature: ab(signature) } };
    },
  };
}

test("una passkey nueva da la credencial del censo, y su firma de un acto se comprueba con ella", () => {
  const origen = "https://votaciones.example";
  const rpId = "votaciones.example";
  const pk = passkeyFalsa(rpId);

  const alta = peticionDeAlta(rpId, "M9", new Uint8Array(64).fill(7));
  assert.deepEqual(alta.pubKeyCredParams, [{ type: "public-key", alg: -7 }]);
  assert.equal(alta.rp.id, rpId);
  assert.equal(alta.user.name, "M9");
  // Descubrible, para entrar sin que el navegador recuerde su id (D34).
  assert.equal(alta.authenticatorSelection?.residentKey, "required");
  assert.throws(() => peticionDeAlta(rpId, "M9", new Uint8Array(10)), /64 bytes/);
  const credencial = credencialDe(pk.alta);
  assert.deepEqual(Object.keys(credencial).sort(), ["alg", "clave_publica", "id", "metodo"]);
  assert.equal(credencial.alg, "ES256");
  assert.throws(() => credencialDe({ id: "x", response: { getPublicKey: () => null, getPublicKeyAlgorithm: () => -8 } }), /ES256/);

  // Un acto con esa passkey en el censo.
  const apertura = { instancia: { origen, rp_id: rpId }, censo: [{ miembro: "M9", credenciales: [credencial] }] };
  assert.deepEqual(instanciaDe(apertura), { origen, rpId });
  const acto = { formato: "votaciones/v1/acto", organo: "o", asunto: "a", tipo: "oposicion", miembro: "M9", fecha: "2026-03-05T11:00:00Z" };
  const huella = huellaDe(nucleo, acto);
  const peticion = peticionDeFirma(huella, rpId, passkeysDe(apertura, "M9"));
  assert.equal(base64url(peticion.challenge), huella.challenge);

  const firma = firmaDe(pk.obtener(peticion, origen), huella, origen);
  assert.equal(firma.metodo, "webauthn");
  assert.equal(firma.credencial, credencial.id);
  // Lo que comprueba el verificador (paso 4): la firma de authenticatorData ‖ SHA-256(clientDataJSON) con la clave del censo.
  const clave = createPublicKey({ key: Buffer.from(bytesDeBase64url(credencial.clave_publica)), format: "der", type: "spki" });
  const mensaje = Buffer.concat([Buffer.from(bytesDeBase64url(firma.authenticator_data)), sha256(Buffer.from(bytesDeBase64url(firma.client_data_json)))]);
  assert.ok(verify("sha256", mensaje, { key: clave, dsaEncoding: "der" }, Buffer.from(bytesDeBase64url(firma.firma))));

  // Si el navegador firma otra huella u otro origen, la página no la envía.
  const otra = huellaDe(nucleo, { ...acto, tipo: "conflicto" });
  assert.throws(() => firmaDe(pk.obtener(peticionDeFirma(otra, rpId, [credencial.id]), origen), huella, origen), /otra huella/);
  assert.throws(() => firmaDe(pk.obtener(peticion, "https://otra.example"), huella, origen), /origen/);
});

test("las passkeys del censo son las del miembro, y sin ninguna no se puede firmar", () => {
  const apertura = aperturaDe(exportacion("v1-a1.json"));
  const m = apertura.censo.find((x) => x.credenciales.some((c) => c.metodo === "webauthn"));
  assert.ok(passkeysDe(apertura, m.miembro).length >= 1);
  assert.throws(() => passkeysDe(apertura, "M99"), /no está en el censo/);
  assert.throws(() => passkeysDe({ censo: [{ miembro: "M1", credenciales: [{ metodo: "certificado" }] }] }, "M1"), /ninguna passkey/);
  assert.throws(() => aperturaDe({ entradas: [] }), /no tiene entradas/);
});

test("encuentra en la exportación el acto que se firmó, por su huella", () => {
  const exp = exportacion("v1-a1.json");
  const n = exp.entradas.findIndex((e) => e.cabecera.tipo === "voto");
  const huella = huellaDe(nucleo, exp.entradas[n].contenido.acto);
  assert.equal(entradaConHuella(exp, nucleo, huella.hex)?.cabecera.n, n);
  assert.equal(entradaConHuella(exp, nucleo, "00".repeat(32)), null);
});

test("base64url de ida y vuelta, con y sin relleno", () => {
  const bytes = new Uint8Array([0, 251, 255, 1, 2]);
  assert.equal(base64url(bytes), Buffer.from(bytes).toString("base64url"));
  assert.deepEqual(bytesDeBase64url(base64url(bytes)), bytes);
  assert.deepEqual(bytesDeBase64url("APv_AQI="), bytes);
});

// --- Abrir un asunto con el formulario, la frase del acto y los errores (#20).

test("las duraciones de las reglas, como las lee el núcleo", () => {
  assert.equal(segundosDeDuracion("PT1M"), 60);
  assert.equal(segundosDeDuracion("PT72H"), 259200);
  assert.equal(segundosDeDuracion("P5D"), 432000);
  assert.equal(segundosDeDuracion("P2W"), 1209600);
  assert.equal(segundosDeDuracion("P1DT12H"), 129600);
  for (const mala of ["", "P", "PT", "P1M", "PT1H1D", "1H", "P1DT"]) assert.throws(() => segundosDeDuracion(mala), /no se puede leer/, mala);
  assert.equal(duracionLegible(60), "1 minuto");
  assert.equal(duracionLegible(259200), "3 días");
  assert.equal(duracionLegible(90061), "1 día, 1 hora, 1 minuto y 1 segundo");
});

test("lo que manda un miembro al crear su passkey se lee con su seudónimo, o solo la credencial", () => {
  const credencial = aperturaDe(exportacion("v1-a1.json")).censo[0].credenciales[0];
  const envio = envioDeAlta("M1", credencial);
  assert.deepEqual(leerEnvioDeAlta(JSON.stringify(envio)), { miembro: "M1", credencial });
  assert.deepEqual(leerEnvioDeAlta(JSON.stringify(credencial)), { miembro: null, credencial });
  assert.throws(() => leerEnvioDeAlta("M1"), /pégalo entero/);
  assert.throws(() => leerEnvioDeAlta(JSON.stringify({ miembro: "M1" })), /falta la credencial/);
});

/** La constitución de v1, del registro del órgano del ejemplo. */
const organoDeV1 = () => exportacion("v1-organo.json");
const constitucionDeV1 = () => organoDeV1().entradas[0].contenido.acto;

/**
 * Lo que daría `GET /v1/organos/junta_de_prueba` para la apertura de v1, con
 * el órgano constituido (`constituido`) o sin constituir.
 */
function infoDeV1(constituido = true) {
  const a = aperturaDe(exportacion("v1-a1.json"));
  const c = constitucionDeV1();
  const cabecera = organoDeV1().entradas[0].cabecera;
  return {
    apertura: a,
    info: {
      organo: "junta_de_prueba",
      instancia: a.instancia,
      algoritmos: ["ES256"],
      clave_instancia: c.clave_instancia,
      registro_organo: constituido
        ? { n: 0, cabeza: hashEntrada(JSON.stringify(cabecera)), composicion: c.composicion }
        : null,
      reglas: {
        fichero: a.reglas.fichero,
        yaml: "(no se usa)",
        version_esquema: a.reglas.version_esquema,
        cargos: ["presidencia", "secretaria", "tesoreria"],
        tipos_de_asunto: {
          acuerdo: { se_vota: true, admite_procedimiento_escrito: true },
          dar_cuenta: { se_vota: false, admite_procedimiento_escrito: true },
          estatutos: { se_vota: true, admite_procedimiento_escrito: false },
        },
        procedimiento_escrito: { permitido: true, plazos_minimos: { deliberacion: "PT72H", votacion: "PT48H" } },
      },
    },
  };
}

/** El formulario que da la apertura de v1. */
function formularioDeV1(a) {
  return {
    asunto: a.asunto,
    titulo: a.asunto_detalle.titulo,
    tipoDeAsunto: a.asunto_detalle.tipo_de_asunto,
    deliberacionHasta: new Date(a.calendario.deliberacion_hasta),
    votacionHasta: new Date(a.calendario.votacion_hasta),
    abre: a.miembro,
  };
}

test("el formulario da la apertura de v1, que cita el registro del órgano, salvo la herramienta de deliberación", () => {
  const { apertura, info } = infoDeV1();
  assert.deepEqual(plazosMinimosDe(info), { deliberacion: 259200, votacion: 172800 });
  const armada = aperturaDesdeFormulario(formularioDeV1(apertura), info, apertura.reglas.sha256, new Date(apertura.fecha));
  const esperada = structuredClone(apertura);
  esperada.deliberacion = { herramienta: "manual", hilo: null };
  assert.deepEqual(armada, esperada);
  // El censo es una copia: cambiarlo no cambia la composición.
  armada.censo[0].voto = false;
  assert.equal(info.registro_organo.composicion[0].voto, true);
});

test("el formulario no prepara una apertura que las reglas o el órgano no admiten", () => {
  const { apertura, info } = infoDeV1();
  const fecha = new Date(apertura.fecha);
  const con = (cambio) => {
    const f = formularioDeV1(apertura);
    cambio(f);
    return () => aperturaDesdeFormulario(f, info, apertura.reglas.sha256, fecha);
  };
  assert.throws(con((f) => (f.titulo = "  ")), /título/);
  assert.throws(con((f) => (f.tipoDeAsunto = "")), /tipo de asunto/);
  assert.throws(con((f) => (f.tipoDeAsunto = "estatutos")), /por escrito/);
  assert.throws(con((f) => (f.abre = "M9")), /composición del órgano/);
  assert.throws(con((f) => (f.deliberacionHasta = new Date(fecha.getTime() + 3600_000))), /deliberación dura menos.*3 días/);
  assert.throws(con((f) => (f.votacionHasta = new Date(f.deliberacionHasta.getTime() + 3600_000))), /votación dura menos.*2 días/);
  assert.throws(con((f) => (f.votacionHasta = f.deliberacionHasta)), /después de la deliberación/);
  assert.throws(con((f) => (f.votacionHasta = new Date(NaN))), /faltan las fechas/);
  const sinEscrito = structuredClone(info);
  sinEscrito.reglas.procedimiento_escrito.permitido = false;
  assert.throws(() => aperturaDesdeFormulario(formularioDeV1(apertura), sinEscrito, "x", fecha), /no permiten el procedimiento escrito/);
  const sinConstituir = infoDeV1(false).info;
  assert.throws(() => aperturaDesdeFormulario(formularioDeV1(apertura), sinConstituir, "x", fecha), /no está constituido/);
});

/**
 * Las filas que dan la constitución de v1. En v1, M3 firma con certificado; el
 * formulario solo admite passkeys, así que M3 lleva una inventada.
 */
const PASSKEY_DE_M3 = { metodo: "webauthn", id: "M3-passkey-inventada", alg: "ES256", clave_publica: "AAAA" };
function filasDeV1() {
  return constitucionDeV1().composicion.map((m) => ({
    miembro: m.miembro,
    cargo: m.cargo,
    voto: m.voto,
    credencial: m.credenciales.find((c) => c.metodo === "webauthn") ?? PASSKEY_DE_M3,
  }));
}

test("el formulario da la constitución de v1, con la clave de la instancia", () => {
  const { info } = infoDeV1(false);
  const c = constitucionDeV1();
  const armada = constitucionDesdeFormulario(filasDeV1(), info, new Date(c.fecha));
  const esperada = structuredClone(c);
  esperada.composicion[2].credenciales = [PASSKEY_DE_M3];
  assert.deepEqual(armada, esperada);
  // Sin cargo, la composición lleva «cargo»: null, como pide el servidor.
  const filas = filasDeV1();
  filas[2].cargo = null;
  assert.equal(constitucionDesdeFormulario(filas, info, new Date(c.fecha)).composicion[2].cargo, null);
  // Todos firman el mismo acto: la passkey de cada uno sale de la composición.
  assert.deepEqual(passkeysDe(armada, "M2"), [c.composicion[1].credenciales[0].id]);
});

test("el formulario no prepara una constitución que las reglas o la instancia no admiten", () => {
  const { info } = infoDeV1(false);
  const con = (cambio) => {
    const filas = filasDeV1();
    cambio(filas);
    return () => constitucionDesdeFormulario(filas, info, new Date());
  };
  assert.throws(con((f) => f.splice(0)), /composición está vacía/);
  assert.throws(con((f) => (f[1].miembro = "M1")), /dos veces/);
  assert.throws(con((f) => (f[1].miembro = " ")), /sin seudónimo/);
  assert.throws(con((f) => (f[0].cargo = "tesorería general")), /no está en las reglas/);
  assert.throws(con((f) => (f[0].credencial = { ...f[0].credencial, alg: "RS256" })), /no acepta/);
  assert.throws(() => constitucionDesdeFormulario(filasDeV1(), infoDeV1(true).info, new Date()), /ya está constituido/);
});

test("los recibos se guardan sin repetir y van en el fichero del verificador", () => {
  const ejemplo = exportacion("v1-a1-recibos.json");
  let lista = [];
  for (const r of ejemplo.recibos) lista = anadirRecibo(lista, r);
  lista = anadirRecibo(lista, ejemplo.recibos[0]);
  assert.equal(lista.length, ejemplo.recibos.length);
  const { nota, ...sinNota } = ejemplo;
  assert.equal(typeof nota, "string");
  assert.deepEqual(ficheroDeRecibos(ejemplo.organo, ejemplo.asunto, lista), sinNota);
  assert.throws(() => anadirRecibo(lista, null), /recibo válido/);
  assert.throws(() => anadirRecibo(lista, { recibo: { formato: "otro" }, firma: "x" }), /recibo válido/);
});

test("lo que se firma, en una frase, sale del acto", () => {
  const exp = exportacion("v1-a1.json");
  const [abre, ...resto] = resumenDeActo(aperturaDe(exp));
  assert.match(abre, /^M1 abre el asunto «Contratar un servicio de alojamiento[^»]*» \(acuerdo\) por procedimiento escrito\.$/);
  assert.ok(resto.some((l) => l.startsWith("Censo: M1 (presidencia); M2 (secretaria); M3 (tesoreria).")), resto.join("\n"));
  assert.ok(resto.some((l) => l.includes("(2026-03-05T09:00:00Z)")), resto.join("\n"));
  const actos = exp.entradas.map((e) => e.contenido?.acto).filter(Boolean);
  const voto = actos.find((a) => a.tipo === "voto");
  assert.deepEqual(resumenDeActo(voto), [`${voto.miembro} vota «A favor» en la ronda 1, sobre el texto de arriba.`]);
  const firma = actos.find((a) => a.tipo === "firma_acta" && a.papel === "levanta");
  assert.match(resumenDeActo(firma)[0], /^M2 firma el acta como quien la levanta \(SHA-256 del acta [0-9a-f]{64}\)\.$/);
  assert.ok(resto.some((l) => l.startsWith("Cita el registro del órgano en su entrada 0")), resto.join("\n"));
  assert.match(resumenDeActo({ tipo: "delegacion", miembro: "M3" })[0], /^Acto «delegacion» de M3: léelo entero/);
  const [constituyen, composicion, clave] = resumenDeActo(constitucionDeV1());
  assert.equal(constituyen, "Los 3 miembros constituyen el órgano «junta_de_prueba» en la instancia https://votaciones.example.");
  assert.equal(composicion, "Composición: M1 (presidencia); M2 (secretaria); M3 (tesoreria).");
  assert.match(clave, /^La instancia firma los recibos con la clave ML-DSA-87 [0-9a-f]{64}\.$/);
});

test("los rechazos de la instancia y los errores de la passkey, en palabras sencillas", () => {
  const fallo = (f) => ({ error: "el verificador rechazaría el registro con este acto", fallos: [f] });
  assert.equal(mensajeDeRechazo(422, fallo("la ronda 1 ya está cerrada")), "La votación ya se cerró: tu voto no entra.");
  assert.match(mensajeDeRechazo(422, fallo("la votación de la ronda 1 terminó el 2026-03-07T09:00:00Z: el voto llega fuera de plazo")), /terminó antes/);
  assert.match(mensajeDeRechazo(422, fallo("la apertura es para otra instancia; la de esta es https://x (x)")), /no es para esta instancia/);
  assert.match(mensajeDeRechazo(422, fallo("una credencial de M2 usa RS256, que esta instancia no acepta (ES256)")), /^La passkey de M2 usa RS256/);
  assert.equal(
    mensajeDeRechazo(422, fallo("entrada 5 (voto): la firma no vale")),
    "La instancia no lo registra porque el registro dejaría de verificar: entrada 5 (voto): la firma no vale",
  );
  assert.match(mensajeDeRechazo(409, { error: "conflicto: el asunto ya existe" }), /Vuelve a cargar la página/);
  // La constitución y la apertura en un órgano sin constituir (D33).
  assert.match(mensajeDeRechazo(409, { error: "conflicto: M2 ya ha firmado la constitución" }), /Ya habías firmado/);
  assert.match(mensajeDeRechazo(409, { error: "conflicto: el órgano junta ya está constituido" }), /ya está constituido/);
  assert.match(
    mensajeDeRechazo(409, { error: "conflicto: el órgano junta no está constituido: antes de abrir un asunto, sus miembros firman la constitución" }),
    /no está constituido todavía/,
  );
  assert.match(mensajeDeRechazo(422, fallo("M9 no está en la composición")), /^M9 no está en la composición del borrador/);
  assert.match(mensajeDeRechazo(422, fallo("la firma de M2 no vale: la firma no es de su credencial")), /passkey de M2/);
  assert.match(mensajeDeRechazo(422, fallo("la clave de la instancia no es la de esta instancia (id ab)")), /otra clave de la instancia/);
  assert.match(mensajeDeRechazo(404, { error: "no existe: el borrador de la constitución de junta" }), /no hay un borrador/);
  assert.match(mensajeDeRechazo(404, { error: "no existe: el asunto" }), /revisa la dirección/);
  assert.match(mensajeDeRechazo(400, { error: "petición no válida: falta «firma»" }), /falta «firma»/);
  assert.match(mensajeDeRechazo(500, null), /No se ha registrado nada/);
  const error = (name) => Object.assign(new Error("x"), { name });
  assert.match(mensajeDePasskey(error("NotAllowedError")), /se ha cancelado/);
  assert.match(mensajeDePasskey(error("SecurityError")), /https/);
  assert.match(mensajeDePasskey(new Error("otra cosa")), /otra cosa/);
});

test("entrar: la passkey firma el reto de la sesión, que no es la huella de ningún acto (D34, A14)", () => {
  const origen = "https://votaciones.example";
  const rpId = "votaciones.example";
  const pk = passkeyFalsa(rpId);
  const credencial = credencialDe(pk.alta);
  // El mismo vector que formato.rs: H("votaciones/v1/sesion", nonce).
  const nonce = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
  const reto = retoDeSesion(nonce);
  assert.equal(reto, "Jj5K8PZkchBLRnO8y4vNbGz1QUnKlrM0xGgOJJjklIA");
  assert.equal(base64url(sha256(Buffer.concat([Buffer.from("votaciones/v1/sesion\0"), Buffer.from(bytesDeBase64url(nonce))]))), reto);

  const peticion = peticionDeEntrada(reto, rpId, [credencial.id]);
  assert.equal(base64url(peticion.challenge), reto);
  assert.equal(peticion.userVerification, "required");
  assert.deepEqual(peticionDeEntrada(reto, rpId, []).allowCredentials, []);
  const cuerpo = cuerpoDeEntrada(pk.obtener(peticion, origen), nonce, reto, origen);
  assert.deepEqual(Object.keys(cuerpo).sort(), ["authenticator_data", "client_data_json", "credencial", "firma", "nonce"]);
  assert.equal(cuerpo.nonce, nonce);
  assert.equal(cuerpo.credencial, credencial.id);
  // Lo que firmó la passkey no es la huella de un acto.
  const acto = { formato: "votaciones/v1/acto", organo: "o", asunto: "a", tipo: "voto", miembro: "M9" };
  assert.notEqual(huellaDe(nucleo, acto).challenge, reto);
  // Otro reto u otro origen: la página no lo envía.
  const otro = peticionDeEntrada(huellaDe(nucleo, acto).challenge, rpId, [credencial.id]);
  assert.throws(() => cuerpoDeEntrada(pk.obtener(otro, origen), nonce, reto, origen), /otro reto/);
  assert.throws(() => cuerpoDeEntrada(pk.obtener(peticion, "https://otra.example"), nonce, reto, origen), /otra\.example/);
  assert.throws(() => retoDeSesion("AAEC"), /32 bytes/);
});

test("el navegador recuerda las passkeys sin repetir, la última primero", () => {
  let lista = recordarPasskey([], { id: "a", miembro: "M1" });
  lista = recordarPasskey(lista, { id: "b", miembro: "M2" });
  lista = recordarPasskey(lista, { id: "a", miembro: "M1" });
  assert.deepEqual(lista, [{ id: "a", miembro: "M1" }, { id: "b", miembro: "M2" }]);
  assert.deepEqual(recordarPasskey(/** @type {any} */ ("no es una lista"), { id: "c", miembro: "" }), [{ id: "c", miembro: "" }]);
  assert.deepEqual(recordarPasskey(/** @type {any} */ ([null, { id: 1 }]), { id: "c", miembro: "" }), [{ id: "c", miembro: "" }]);
});

test("lo nuevo en el registro del órgano desde la última visita (A8)", () => {
  const registro = exportacion("v1-organo.json");
  const primera = novedadesDelRegistro(registro, null);
  assert.equal(primera.ultima, 2);
  assert.equal(primera.lineas.length, 3);
  assert.match(primera.lineas[0], /^Entrada 0, .*: el órgano quedó constituido, con M1, M2, M3\.$/);
  assert.match(primera.lineas[1], /^Entrada 1, .*: se abrió el asunto A-1\.$/);
  assert.match(primera.lineas[2], /^Entrada 2, .*: se cerró el asunto A-1\.$/);
  assert.deepEqual(novedadesDelRegistro(registro, 1).lineas, primera.lineas.slice(2));
  assert.deepEqual(novedadesDelRegistro(registro, 2).lineas, []);
  // Un contenido borrado por su plazo, o un tipo que la página no conoce.
  const borrado = structuredClone(registro);
  borrado.entradas[1].contenido = null;
  borrado.entradas[2].cabecera.tipo = "alta_credencial";
  const [, abierto, otro] = novedadesDelRegistro(borrado, null).lineas;
  assert.match(abierto, /contenido borrado/);
  assert.match(otro, /«alta_credencial»/);
  assert.deepEqual(novedadesDelRegistro({}, null), { lineas: [], ultima: -1 });
});

test("sin sesión o sin permiso, en palabras sencillas (D34)", () => {
  assert.match(mensajeDeRechazo(401, { error: "sin sesión: entra con tu passkey" }), /Entrar con mi passkey/);
  assert.match(
    mensajeDeRechazo(401, { error: "no se ha podido entrar: el reto no vale o ha caducado, vuelve a intentarlo" }),
    /ha caducado/,
  );
  assert.match(mensajeDeRechazo(401, { error: "no se ha podido entrar: la instancia no conoce esta passkey" }), /no conoce esta passkey/);
  assert.match(mensajeDeRechazo(401, { error: "no se ha podido entrar: origen distinto del de la apertura" }), /no acepta la firma/);
  assert.match(mensajeDeRechazo(403, { error: "sin permiso: solo quien opera la instancia" }), /quien opera/);
  assert.match(
    mensajeDeRechazo(403, { error: "sin permiso: la votación en sesión la abre y la cierra quien convocó (M1)" }),
    /quien convocó/,
  );
  assert.match(mensajeDeRechazo(403, { error: "sin permiso: la petición viene de otro sitio" }), /otro sitio/);
  assert.match(mensajeDeRechazo(403, { error: "sin permiso: solo los miembros del órgano junta" }), /no es de un miembro/);
});
