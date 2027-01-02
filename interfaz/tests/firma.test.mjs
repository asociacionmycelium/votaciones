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
  actosQueTocan,
  seVotaElAsunto,
  votacionAbierta,
  pideAcuseElAsunto,
  acusoLaUltimaVersion,
  loQueTeToca,
  papelEnElActa,
  papelesDelActa,
  papelesDelActaEnElAsunto,
  citaParaElActa,
  reglasParaElAsunto,
  actoDeAlta,
  aQuienDarDeBaja,
  actoDeBaja,
  actoDeComposicion,
  actoDeInvitados,
  invitadosParaAbrir,
  aQuienesInvita,
  actoDeRotacion,
  claveNuevaSinFirmar,
  nombreDeOpcion,
  nombreDePapel,
  quienesEntran,
  firmanteDe,
  leerPaquete,
  cargoQueDaFe,
  cargoQueDaFePorRegistrar,
  cambiosLegibles,
  papelesPosibles,
  papelesQueFaltan,
  ponerFirma,
  anadirRecibo,
  aperturaDe,
  admiteSinPasskey,
  aperturaDesdeFormulario,
  constitucionDesdeFormulario,
  miembrosSinPasskey,
  motivosParaNoAbrir,
  convocaElCargo,
  convocatoriaDesdeFormulario,
  enSesion,
  laSesion,
  librosParaEnlazar,
  ficheroDeRecibos,
  duracionLegible,
  envioDeAlta,
  leerEnvioDeAlta,
  enlaceDe,
  leerEnlace,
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
  passkeysEnElAsunto,
  novedadesDelRegistro,
  peticionDeAlta,
  peticionDeEntrada,
  peticionDeFirma,
  recordarPasskey,
  textoDeVersion,
  propuestaDelAsunto,
  motivoDeLaRonda,
  filaVacia,
  loPendiente,
  notaDelActa,
  papelesPorFirmar,
} from "../firmar/firma.js";

const raiz = join(dirname(fileURLToPath(import.meta.url)), "../..");
const web = join(raiz, "target/wasm/web");
const ejemplos = join(raiz, "docs/registro/ejemplos");

const { initSync, huellaActo, hashEntrada, retoDeSesion } = await import(join(web, "votaciones_wasm.js"));
initSync({ module: readFileSync(join(web, "votaciones_wasm_bg.wasm")) });
const nucleo = { huellaActo, hashEntrada };

const exportacion = (nombre) => JSON.parse(readFileSync(join(ejemplos, nombre), "utf8"));
const sha256 = (datos) => createHash("sha256").update(datos).digest();

test("propuestaDelAsunto da el texto que se enseña en el asunto, también en la deliberación (#57)", () => {
  const sha = (/** @type {string} */ t) => sha256(Buffer.from(t, "utf8")).toString("hex");
  // Sin ninguna versión: null.
  assert.equal(propuestaDelAsunto(hasta("v1-a1.json", 1)), null);
  // En la deliberación, la última versión hasta ahora, con su texto.
  const v1 = exportacion("v1-a1.json");
  const deliberacion = propuestaDelAsunto(hasta("v1-a1.json", 2));
  assert.equal(deliberacion?.fijada, null);
  assert.equal(deliberacion?.version, v1.entradas[1].contenido.version);
  assert.equal(deliberacion?.texto, v1.entradas[1].contenido.texto);
  assert.equal(sha(deliberacion?.texto ?? ""), deliberacion?.sha256);
  const segunda = propuestaDelAsunto(hasta("v1-a1.json", 4));
  assert.equal(segunda?.version, v1.entradas[3].contenido.version);
  assert.equal(segunda?.texto, v1.entradas[3].contenido.texto);
  // Con la votación abierta y después del acta, el texto que fija la votación.
  for (const n of [5, v1.entradas.length]) {
    const p = propuestaDelAsunto(hasta("v1-a1.json", n));
    assert.equal(p?.fijada, "apertura_votacion");
    assert.equal(p?.sha256, v1.entradas[4].contenido.sha256_texto);
    assert.equal(sha(p?.texto ?? ""), p?.sha256);
  }
  // Un asunto que no se vota (D46): el texto del que se da cuenta.
  const v5 = exportacion("v5-a1.json");
  const fin = propuestaDelAsunto(v5);
  assert.equal(fin?.fijada, "fin_sin_votacion");
  assert.equal(fin?.sha256, v5.entradas[4].contenido.sha256_texto);
  assert.equal(sha(fin?.texto ?? ""), fin?.sha256);
  // Una versión que llega después de la votación por escrito (el asunto pasa
  // a sesión, D28) es la que se enseña, sin fijar.
  const nueva = { cabecera: { tipo: "version_propuesta" }, contenido: { version: "v3", texto: "Otra.", sha256_texto: sha("Otra.") } };
  const sesion = { ...v1, entradas: [...v1.entradas.slice(0, 6), { cabecera: { tipo: "fin_procedimiento_escrito" }, contenido: {} }, nueva] };
  assert.deepEqual(propuestaDelAsunto(sesion), { version: "v3", sha256: sha("Otra."), texto: "Otra.", fijada: null });
  // Con el contenido borrado (R17), hay versión pero sin texto.
  const borrado = hasta("v1-a1.json", 2);
  borrado.entradas[1] = { ...borrado.entradas[1], contenido: null, nonce: null };
  assert.deepEqual(propuestaDelAsunto(borrado), { version: null, sha256: null, texto: null, fijada: null });
  const votacionSinTexto = hasta("v1-a1.json", 5);
  votacionSinTexto.entradas[3] = { ...votacionSinTexto.entradas[3], contenido: null, nonce: null };
  const p = propuestaDelAsunto(votacionSinTexto);
  assert.equal(p?.fijada, "apertura_votacion");
  assert.equal(p?.texto, null);
});

test("arma cada acto de miembro de los ejemplos igual que el script de referencia", () => {
  // Con la exportación tal como estaba antes de cada acto, la página arma el
  // mismo acto (con la misma fecha y la misma elección), y su huella es el
  // challenge que firmó la passkey del ejemplo.
  let comprobados = 0;
  const tipos = new Set();
  for (const ejemplo of ["v1-a1.json", "v2-a1.json", "v6-a1.json", "v12-a1.json"]) {
    const exp = exportacion(ejemplo);
    exp.entradas.forEach((entrada, n) => {
      const { acto, firma } = entrada.contenido ?? {};
      if (!acto || firma?.metodo !== "webauthn" || !ACTOS_DE_MIEMBRO.includes(acto.tipo)) return;
      const antes = { ...exp, entradas: exp.entradas.slice(0, n) };
      const eleccion = { opcion: acto.opcion, papel: acto.papel, sha256Acta: acto.sha256_acta, registroOrgano: acto.registro_organo };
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
  for (const t of ["voto", "oposicion", "asistencia", "firma_acta", "enterado"]) assert.ok(tipos.has(t), t);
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
  assert.throws(() => leerEnvioDeAlta("M1"), /pega el enlace entero/);
  assert.throws(() => leerEnvioDeAlta(JSON.stringify({ miembro: "M1" })), /falta la credencial/);
});

test("lo que manda un miembro viaja en un enlace con el fragmento, y se lee igual que el texto (D40)", () => {
  const credencial = aperturaDe(exportacion("v1-a1.json")).censo[0].credenciales[0];
  const envio = envioDeAlta("Señora Ñ", credencial);
  const enlace = enlaceDe("https://votaciones.example", "junta_de_prueba", "envio", envio);
  assert.match(enlace, /^https:\/\/votaciones\.example\/firmar\?organo=junta_de_prueba#envio=[A-Za-z0-9_-]+$/);
  // Lo que va detrás de # no llega al servidor: la consulta solo lleva el órgano.
  assert.equal(new URL(enlace).search, "?organo=junta_de_prueba");
  assert.deepEqual(leerEnlace(enlace), {
    origen: "https://votaciones.example",
    organo: "junta_de_prueba",
    asunto: null,
    clave: "envio",
    json: JSON.stringify(envio),
  });
  assert.deepEqual(leerEnvioDeAlta(enlace), { miembro: "Señora Ñ", credencial });
  // Con espacios o saltos de línea alrededor, como sale al pegar de un mensaje.
  assert.deepEqual(leerEnvioDeAlta(`\n  ${enlace}  \n`), { miembro: "Señora Ñ", credencial });
  // El texto sin enlace sigue valiendo, y un enlace sin fragmento no es un enlace de la página.
  assert.equal(leerEnlace(JSON.stringify(envio)), null);
  assert.equal(leerEnlace("https://votaciones.example/firmar?organo=x"), null);
  assert.equal(leerEnlace("https://votaciones.example/firmar?organo=x#otra=abc"), null);
  // Un enlace cortado o cambiado se explica.
  assert.throws(() => leerEnvioDeAlta(enlace.slice(0, -7)), /cortado o cambiado/);
  assert.throws(() => leerEnvioDeAlta(enlace.replace("#envio=", "#envio=%%")), /cortado o cambiado/);
  // El enlace de la otra clave dice dónde va.
  const dePaquete = enlaceDe("https://votaciones.example", "junta_de_prueba", "paquete", { acto: {}, firmas: [] });
  assert.throws(() => leerEnvioDeAlta(dePaquete), /es un alta o una baja de una passkey/);
  assert.throws(() => leerPaquete(enlace, "junta_de_prueba"), /es lo que da «Crear mi passkey»/);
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
        credenciales: { da_fe: "secretaria" },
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
  assert.throws(con((f) => (f.votacionHasta = new Date(NaN))), /falta la fecha en que acaba la votación/);
  assert.throws(con((f) => (f.votacionHasta = null)), /falta la fecha en que acaba la votación/);
  assert.throws(con((f) => (f.deliberacionHasta = new Date(NaN))), /falta la fecha en que acaba la deliberación/);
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

/** La información de v1 con unas reglas que admiten votos fuera de la plataforma (D68). */
function infoConPapel(constituido = true) {
  const { apertura, info } = infoDeV1(constituido);
  const conPapel = structuredClone(info);
  conPapel.reglas.voto = { opciones: [], fuera_de_la_plataforma: { medios: ["papel"], registra: "secretaria", confirma: "presidencia" } };
  conPapel.reglas.convocatoria = { quien_convoca: ["presidencia"], antelacion_minima: "PT72H", segunda: null, canales: ["plataforma"], formas: ["presencial"] };
  return { apertura, info: conPapel };
}

test("un miembro sin passkey está en la constitución solo si las reglas lo admiten, y no firma", () => {
  const filas = filasDeV1();
  filas[2].credencial = null;
  assert.equal(admiteSinPasskey(infoDeV1(false).info), false);
  assert.throws(() => constitucionDesdeFormulario(filas, infoDeV1(false).info, new Date()), /falta la passkey de M3: las reglas del órgano no admiten/);
  const { info } = infoConPapel(false);
  assert.equal(admiteSinPasskey(info), true);
  const acto = constitucionDesdeFormulario(filas, info, new Date());
  assert.deepEqual(acto.composicion[2].credenciales, []);
  assert.deepEqual(miembrosSinPasskey(acto.composicion), ["M3"]);
  const resumen = resumenDeActo(acto).join("\n");
  assert.match(resumen, /M3 \([^)]+\), sin passkey\./);
  assert.match(resumen, /M3 no tiene passkey y no firma: con tu firma dices que es miembro/);
  // Alguien con passkey tiene que poder dar fe, como pide la instancia.
  const sinFe = filasDeV1();
  sinFe.find((f) => f.cargo === "secretaria").credencial = null;
  assert.throws(() => constitucionDesdeFormulario(sinFe, info, new Date()), /alguien con passkey tiene que tener el cargo «secretaria»/);
  // Una fila con solo la marca está a medias: cuenta, y da su error.
  assert.equal(filaVacia({ envio: "", miembro: "", cargo: null, sinPasskey: true }), false);
});

test("un asunto se abre en sesión sin calendario, y con un miembro sin passkey, solo así", () => {
  const { apertura, info } = infoConPapel();
  const fecha = new Date(apertura.fecha);
  const f = { ...formularioDeV1(apertura), modalidad: "sesion", deliberacionHasta: null, votacionHasta: null };
  assert.deepEqual(motivosParaNoAbrir(info, "acuerdo"), { procedimiento_escrito: null, sesion: null });
  const acto = aperturaDesdeFormulario(f, info, apertura.reglas.sha256, fecha);
  assert.equal(acto.modalidad, "sesion");
  assert.equal("calendario" in acto, false);
  assert.match(resumenDeActo(acto).join("\n"), /en sesión\.\nSe trata en una reunión: su fecha la pone la convocatoria\./);
  // Lo que por escrito no se admite, en sesión sí.
  assert.match(motivosParaNoAbrir(info, "estatutos").procedimiento_escrito, /«estatutos» por escrito/);
  assert.equal(aperturaDesdeFormulario({ ...f, tipoDeAsunto: "estatutos" }, info, "x", fecha).modalidad, "sesion");
  // Unas reglas sin sesiones.
  const sinSesion = structuredClone(info);
  sinSesion.reglas.convocatoria.formas = [];
  assert.throws(() => aperturaDesdeFormulario(f, sinSesion, "x", fecha), /no tienen sesiones/);
  // Con un miembro sin passkey, por escrito no.
  const conM4 = structuredClone(info);
  conM4.registro_organo.composicion.push({ miembro: "M4", cargo: "tesoreria", voto: true, credenciales: [] });
  assert.match(motivosParaNoAbrir(conM4, "acuerdo").procedimiento_escrito, /sin passkey \(M4\)/);
  assert.throws(() => aperturaDesdeFormulario(formularioDeV1(apertura), conM4, "x", fecha), /no podrían oponerse ni votar/);
  assert.deepEqual(aperturaDesdeFormulario(f, conM4, "x", fecha).censo.at(-1).credenciales, []);
  // Sin la opción en las reglas, la instancia no lo mira: la página tampoco lo impide.
  conM4.reglas.voto.fuera_de_la_plataforma = null;
  assert.equal(motivosParaNoAbrir(conM4, "acuerdo").procedimiento_escrito, null);
});

test("quien entra sin passkey no firma el cambio: solo quien da fe", () => {
  const ahora = new Date();
  const cambio = { entra: "M4", cargo: "tesoreria", voto: true };
  assert.throws(() => actoDeComposicion(infoDeV1().info, [cambio], ahora), /falta la passkey de M4/);
  const { info } = infoConPapel();
  const acto = actoDeComposicion(info, [cambio], ahora);
  assert.deepEqual(acto.cambios, [cambio]);
  assert.equal("credencial" in acto.cambios[0], false);
  assert.deepEqual(papelesQueFaltan({ acto, firmas: [] }), ["da_fe"]);
  assert.deepEqual(leerPaquete(JSON.stringify({ acto, firmas: [] }), info.organo).acto, acto);
  const resumen = resumenDeActo(acto).join("\n");
  assert.match(resumen, /entra M4 \(tesoreria\), sin passkey\./);
  assert.match(resumen, /M4 entra sin passkey y no firma este cambio: solo la firma de quien da fe dice que es miembro\./);
  // Con el campo, tiene que ser una passkey: no se lee como «sin passkey».
  const rota = structuredClone(acto);
  rota.cambios[0].credencial = null;
  assert.throws(() => leerPaquete(JSON.stringify({ acto: rota, firmas: [] }), info.organo), /no se pueden leer/);
  // El cargo que da fe no puede quedar solo en quien no tiene passkey.
  assert.throws(
    () => actoDeComposicion(info, [{ sale: "M2" }, { ...cambio, cargo: "secretaria" }], ahora),
    /nadie con passkey tendría el cargo «secretaria»/,
  );
  assert.match(
    mensajeDeRechazo(422, { error: "x", fallos: ["el asunto no se puede abrir por escrito: en su censo hay miembros sin credencial (M4), que no podrían oponerse ni votar"] }),
    /hay miembros sin passkey \(M4\).*Ábrelo en sesión/,
  );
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

test("la frase del conflicto de intereses sale de las reglas del órgano (R5, #40)", () => {
  const conflicto = { formato: "votaciones/v1/acto", tipo: "conflicto", miembro: "M3" };
  const con = (/** @type {string[]} */ excluye_de) => /** @type {any} */ ({ conflicto_de_intereses: { excluye_de } });
  assert.deepEqual(resumenDeActo(conflicto, con(["deliberacion", "votacion"])), [
    "M3 declara un conflicto de intereses en este asunto: no delibera ni vota en él. Si ya ha votado y la votación sigue abierta, su voto deja de contar.",
  ]);
  assert.deepEqual(resumenDeActo(conflicto, con(["votacion"])), [
    "M3 declara un conflicto de intereses en este asunto: no vota en él, pero puede deliberar. Si ya ha votado y la votación sigue abierta, su voto deja de contar.",
  ]);
  assert.deepEqual(resumenDeActo(conflicto, con(["deliberacion"])), [
    "M3 declara un conflicto de intereses en este asunto: no delibera en él, pero puede votar.",
  ]);
  assert.match(resumenDeActo(conflicto, con([]))[0], /: sigue deliberando y votando; la declaración queda en el registro y en el acta\.$/);
  // Sin las reglas, no afirma ningún efecto.
  const [sin] = resumenDeActo(conflicto);
  assert.equal(sin, "M3 declara un conflicto de intereses en este asunto. Lo que supone lo dicen las reglas del órgano.");
  assert.doesNotMatch(sin, /delibera|vota/);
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
  assert.match(resumenDeActo({ tipo: "desconocido", miembro: "M3" })[0], /^Acto «desconocido» de M3: léelo entero/);
  const [constituyen, composicion, clave] = resumenDeActo(constitucionDeV1());
  assert.equal(constituyen, "Los 3 miembros constituyen el órgano «junta_de_prueba» en la instancia https://votaciones.example.");
  assert.equal(composicion, "Composición: M1 (presidencia); M2 (secretaria); M3 (tesoreria).");
  assert.match(clave, /^La instancia firma los recibos con la clave ML-DSA-87 [0-9a-f]{64}\.$/);
});

test("el voto de bloqueo dice cómo cuenta según las reglas (D57)", () => {
  const conBloqueo = (como) => ({ voto: { opciones: ["a_favor", "en_contra", "abstencion", "bloqueo"], bloqueo_cuenta_como: como } });
  assert.equal(nombreDeOpcion("bloqueo", conBloqueo("en_contra")), "Bloqueo (cuenta como en contra)");
  assert.equal(nombreDeOpcion("bloqueo", conBloqueo("abstencion")), "Bloqueo (cuenta como abstención)");
  assert.equal(nombreDeOpcion("bloqueo"), "Bloqueo");
  assert.equal(nombreDeOpcion("a_favor", conBloqueo("en_contra")), "A favor");
  // V11: M2 bloquea, y las reglas lo cuentan como en contra.
  const voto = exportacion("v11-a1.json").entradas.map((e) => e.contenido?.acto).find((a) => a?.tipo === "voto" && a.opcion === "bloqueo");
  assert.deepEqual(resumenDeActo(voto, conBloqueo("en_contra")), [
    "M2 vota «Bloqueo» en la ronda 1, sobre el texto de arriba. Según las reglas, el bloqueo cuenta como en contra.",
  ]);
  assert.deepEqual(resumenDeActo(voto), ["M2 vota «Bloqueo» en la ronda 1, sobre el texto de arriba."]);
});

test("los rechazos de una delegación y de un voto delegado, en palabras sencillas (#148)", () => {
  // Los textos son los de `aceptar.rs` y `nivel2.rs`.
  const fallo = (/** @type {string} */ f) => mensajeDeRechazo(422, { error: "el verificador rechazaría el registro con este acto", fallos: [f] });
  const conflicto = (/** @type {string} */ error) => mensajeDeRechazo(409, { error });
  assert.equal(fallo("las reglas no admiten la delegación de voto"), "Las reglas del órgano no admiten delegar el voto.");
  assert.match(fallo("nadie delega en sí mismo"), /elige a otro miembro/);
  assert.match(fallo("M2 no puede recibir la delegación"), /no se puede delegar en M2/);
  assert.match(conflicto("la delegación no vale: M1 ya recibe el máximo de delegaciones"), /^M1 ya representa al máximo/);
  assert.match(conflicto("la delegación no vale: M3 asiste"), /^Has firmado tu asistencia/);
  assert.match(conflicto("la delegación no vale: M3 delegó después otra vez"), /no se ha registrado: M3 delegó después/);
  assert.match(
    conflicto("el voto en nombre de otro no cuenta: a M1 lo excluye de la votación el conflicto de intereses de la entrada 9"),
    /tampoco puedes votar en nombre de otros/,
  );
  assert.match(conflicto("el voto en nombre de otro no cuenta: M1 no asiste"), /no se ha registrado: M1 no asiste/);
  assert.match(conflicto("M3 ya ha firmado su voto en la ronda 1: vale ese, y no se vota en su nombre"), /^M3 ya ha firmado su voto, y cuenta ese/);
  assert.match(
    conflicto("M1 ya ha votado en nombre de M3 en la ronda 1, y las reglas no permiten cambiar el voto"),
    /^Ya se ha votado en nombre de M3 en esta ronda/,
  );
});

test("los rechazos de la instancia y los errores de la passkey, en palabras sencillas", () => {
  const fallo = (f) => ({ error: "el verificador rechazaría el registro con este acto", fallos: [f] });
  assert.equal(mensajeDeRechazo(422, fallo("la ronda 1 ya está cerrada")), "La votación ya se cerró: tu voto no entra.");
  assert.match(mensajeDeRechazo(422, fallo("la votación de la ronda 1 terminó el 2026-03-07T09:00:00Z: el voto llega fuera de plazo")), /terminó antes/);
  assert.equal(
    mensajeDeRechazo(422, fallo('la opción de voto "bloqueo" no es una de las que acepta esta instancia para este órgano (a_favor, en_contra, abstencion)')),
    "Esa opción de voto no está entre las que admite este órgano: elige otra.",
  );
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
  borrado.entradas[2].cabecera.tipo = "tipo_futuro";
  const [, abierto, otro] = novedadesDelRegistro(borrado, null).lineas;
  assert.match(abierto, /contenido borrado/);
  assert.match(otro, /«tipo_futuro»/);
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

/**
 * Lo que daría `GET /v1/organos/junta_de_prueba` en V3 con el registro del
 * órgano hasta su entrada `k`: la cabeza de esa entrada y la composición
 * vigente, la de la constitución con las altas y bajas aplicadas (D37).
 */
function infoDeV3(k) {
  const registro = exportacion("v3-organo.json");
  const composicion = structuredClone(registro.entradas[0].contenido.acto.composicion);
  for (const e of registro.entradas.slice(1, k + 1)) {
    const a = e.contenido?.acto;
    if (!a) continue;
    const m = composicion.find((x) => x.miembro === a.miembro);
    if (e.cabecera.tipo === "alta_credencial") m.credenciales.push(a.credencial);
    if (e.cabecera.tipo === "baja_credencial") m.credenciales = m.credenciales.filter((c) => c.id !== a.credencial.id);
  }
  const { info } = infoDeV1();
  info.registro_organo = { n: k, cabeza: hashEntrada(JSON.stringify(registro.entradas[k].cabecera)), composicion };
  info.reglas.credenciales = { da_fe: "secretaria" };
  return { registro, info };
}

test("arma el alta y la baja de V3 igual que el script de referencia, y sus firmas van en el orden de D37", () => {
  const { registro } = infoDeV3(0);
  let comprobados = 0;
  registro.entradas.forEach((e, n) => {
    if (!["alta_credencial", "baja_credencial"].includes(e.cabecera.tipo)) return;
    const { acto, firmas } = e.contenido;
    // El acto se prepara con el registro tal como estaba en la entrada anterior.
    const { info } = infoDeV3(n - 1);
    const armado =
      acto.tipo === "alta_credencial"
        ? actoDeAlta(info, acto.miembro, acto.credencial, new Date(acto.fecha))
        : actoDeBaja(info, acto.miembro, acto.credencial.id, acto.motivo, new Date(acto.fecha));
    assert.deepEqual(armado, acto, `entrada ${n}`);
    // Su huella es el challenge que firmaron las passkeys del ejemplo.
    for (const f of firmas) {
      const clientData = JSON.parse(Buffer.from(f.firma.client_data_json, "base64url").toString("utf8"));
      assert.equal(huellaDe(nucleo, armado).challenge, clientData.challenge, `entrada ${n}, firma de ${f.miembro}`);
    }
    // Se firme en el orden que se firme, el paquete queda como en el registro.
    let paquete = leerPaquete(JSON.stringify(armado), "junta_de_prueba");
    assert.deepEqual(paquete.firmas, []);
    for (const f of [...firmas].reverse()) {
      const [papel] = papelesQueFaltan(paquete).filter((p) =>
        acto.tipo === "alta_credencial" ? (p === "titular_nueva") === (f.firma.credencial === acto.credencial.id) : (p === "titular") === (f.miembro === acto.miembro),
      );
      paquete = ponerFirma(paquete, papel, f.miembro, f.firma);
    }
    assert.deepEqual(paquete, { acto, firmas }, `entrada ${n}`);
    assert.deepEqual(papelesQueFaltan(paquete), []);
    assert.deepEqual(leerPaquete(JSON.stringify(paquete), "junta_de_prueba"), paquete);
    // Con todas sus firmas, el paquete cabe en un enlace que se manda por mensaje (D40).
    const enlace = enlaceDe("https://votaciones.example", "junta_de_prueba", "paquete", paquete);
    assert.deepEqual(leerPaquete(enlace, "junta_de_prueba"), paquete);
    assert.ok(enlace.length < 8000, `el enlace mide ${enlace.length} caracteres`);
    comprobados++;
  });
  assert.equal(comprobados, 3);
});

test("quién firma un alta o una baja, y con qué passkeys", () => {
  const { registro, info } = infoDeV3(2);
  const alta = registro.entradas[3].contenido.acto;
  const baja = registro.entradas[4].contenido.acto;
  const viejaDeM1 = baja.credencial.id;
  const paqueteAlta = { acto: alta, firmas: [] };
  assert.deepEqual(papelesQueFaltan(paqueteAlta), ["titular_nueva", "da_fe"]);
  // El titular firma con la passkey nueva, también sin sesión.
  assert.deepEqual(firmanteDe(paqueteAlta, "titular_nueva", null, ""), { miembro: "M1", passkeys: [alta.credencial.id] });
  assert.deepEqual(papelesPosibles(paqueteAlta, null, ""), ["titular_nueva"]);
  // Quien da fe es M2, la Secretaría, con sus passkeys activas.
  assert.deepEqual(papelesPosibles(paqueteAlta, info, "M2"), ["titular_nueva", "da_fe"]);
  assert.equal(firmanteDe(paqueteAlta, "da_fe", info, "M2").miembro, "M2");
  assert.throws(() => firmanteDe(paqueteAlta, "da_fe", info, "M3"), /cargo «secretaria», y tú \(M3\) no lo tienes/);
  assert.throws(() => firmanteDe(paqueteAlta, "da_fe", null, ""), /entra antes/);
  // La baja: M1 con otra passkey suya, nunca con la que se quita, o quien da fe.
  const { info: conLaNueva } = infoDeV3(3);
  const paqueteBaja = { acto: baja, firmas: [] };
  assert.deepEqual(papelesPosibles(paqueteBaja, conLaNueva, "M1"), ["titular"]);
  assert.deepEqual(firmanteDe(paqueteBaja, "titular", conLaNueva, "M1").passkeys, [alta.credencial.id]);
  assert.ok(!firmanteDe(paqueteBaja, "titular", conLaNueva, "M1").passkeys.includes(viejaDeM1));
  assert.deepEqual(papelesPosibles(paqueteBaja, conLaNueva, "M2"), ["da_fe"]);
  assert.deepEqual(papelesPosibles(paqueteBaja, conLaNueva, "M3"), []);
  // Sin otra passkey activa, la baja de la única la firma quien da fe.
  assert.throws(() => firmanteDe(paqueteBaja, "titular", info, "M1"), /no tiene otra passkey activa/);
  // Una baja lleva una sola firma.
  const firmada = ponerFirma(paqueteBaja, "titular", "M1", { metodo: "webauthn" });
  assert.deepEqual(papelesQueFaltan(firmada), []);
  assert.throws(() => ponerFirma(firmada, "da_fe", "M2", { metodo: "webauthn" }), /ya está en el paquete/);
});

test("la baja de una passkey de quien ya no está en el órgano (D75)", () => {
  // El registro del órgano de V19: I1 y M3 se fueron con passkeys sin dar de baja.
  const registro = exportacion("v19-organo.json");
  const { info } = infoDeV3(2);
  const pos = info.registro_organo;
  const [deI1, deM3] = [7, 8].map((n) => registro.entradas[n].contenido.acto);
  const otraDeI1 = registro.entradas[3].contenido.acto.credencial;
  const conSalidas = {
    ...info,
    registro_organo: {
      ...pos,
      composicion: pos.composicion.filter((m) => m.miembro !== "M3"),
      invitados: [{ miembro: "I2", credenciales: [registro.entradas[1].contenido.acto.cambios[1].credencial] }],
      salieron: [
        { miembro: "I1", credenciales: [deI1.credencial, otraDeI1] },
        { miembro: "M3", credenciales: [deM3.credencial] },
      ],
    },
  };
  assert.deepEqual(
    aQuienDarDeBaja(conSalidas.registro_organo).map((m) => [m.miembro, m.nota]),
    [["M1", ""], ["M2", ""], ["I2", "votante invitado"], ["I1", "ya no está"], ["M3", "ya no está"]],
  );
  const acto = actoDeBaja(conSalidas, "M3", deM3.credencial.id, deM3.motivo, new Date(deM3.fecha));
  assert.deepEqual({ ...acto, cabeza: null }, { ...deM3, cabeza: null });
  // La firma quien da fe, o la propia persona con otra passkey suya.
  assert.deepEqual(papelesPosibles({ acto: deM3, firmas: [] }, conSalidas, "M2"), ["da_fe"]);
  assert.deepEqual(papelesPosibles({ acto: deI1, firmas: [] }, conSalidas, "I1"), ["titular"]);
  assert.deepEqual(firmanteDe({ acto: deI1, firmas: [] }, "titular", conSalidas, "I1").passkeys, [otraDeI1.id]);
  assert.throws(() => firmanteDe({ acto: deM3, firmas: [] }, "titular", conSalidas, "M3"), /no tiene otra passkey activa/);
  assert.deepEqual(papelesPosibles({ acto: deM3, firmas: [] }, conSalidas, "I1"), []);
  // Un alta no: a quien ya no está no se le añade nada.
  assert.throws(() => actoDeAlta(conSalidas, "M3", otraDeI1, new Date(deM3.fecha)), /M3 no está en la composición/);
  assert.throws(() => actoDeBaja(info, "I1", deI1.credencial.id, "robo", new Date(deI1.fecha)), /I1 no está en el órgano/);
});

test("no prepara un alta ni una baja que el registro del órgano no admite", () => {
  const { registro, info } = infoDeV3(2);
  const alta = registro.entradas[3].contenido.acto;
  const ahora = new Date(alta.fecha);
  const deM3 = registro.entradas[1].contenido.acto.credencial;
  assert.throws(() => actoDeAlta(info, "M9", alta.credencial, ahora), /M9 no está en la composición/);
  assert.throws(() => actoDeAlta(info, "M3", deM3, ahora), /ya está dada de alta para M3/);
  assert.throws(() => actoDeAlta(info, "M1", deM3, ahora), /ya es de M3/);
  assert.throws(() => actoDeAlta(info, "M1", { ...alta.credencial, alg: "EdDSA" }, ahora), /EdDSA, que esta instancia no acepta/);
  assert.throws(() => actoDeAlta({ ...info, registro_organo: null }, "M1", alta.credencial, ahora), /no está constituido/);
  assert.throws(() => actoDeBaja(info, "M1", alta.credencial.id, "sustitucion", ahora), /no está activa para M1/);
  assert.throws(() => actoDeBaja(info, "M1", deM3.id, "sustitucion", ahora), /no está activa para M1/);
  assert.throws(() => actoDeBaja(info, "M3", deM3.id, "me apetece", ahora), /elige el motivo/);
  // Lo pegado tiene que ser un alta o una baja de este órgano.
  assert.throws(() => leerPaquete("no es json", "junta_de_prueba"), /pega el enlace entero/);
  assert.throws(() => leerPaquete(JSON.stringify({ tipo: "voto" }), "junta_de_prueba"), /no es un alta ni una baja/);
  assert.throws(() => leerPaquete(JSON.stringify(alta), "otro_organo"), /no es del órgano otro_organo/);
  const tres = { acto: alta, firmas: [1, 2, 3].map(() => ({ miembro: "M2", firma: {} })) };
  assert.throws(() => leerPaquete(JSON.stringify(tres), "junta_de_prueba"), /lleva 3 firmas/);
  assert.throws(() => leerPaquete(JSON.stringify({ acto: alta, firmas: [{ miembro: "M2" }] }), "junta_de_prueba"), /no se pueden leer/);
});

test("el alta y la baja, en una frase y en lo nuevo del registro del órgano (A8)", () => {
  const { registro } = infoDeV3(0);
  const alta = registro.entradas[1].contenido.acto;
  const baja = registro.entradas[4].contenido.acto;
  assert.match(resumenDeActo(alta)[0], /^M3 da de alta una passkey nueva \(ES256, .+\) en el órgano «junta_de_prueba»\.$/);
  assert.match(resumenDeActo(baja)[0], /^Se da de baja la passkey .+ de M1 en el órgano «junta_de_prueba»: se sustituye por otra\.$/);
  const lineas = novedadesDelRegistro(registro, 0).lineas;
  assert.match(lineas[0], /^Entrada 1, .*: M3 dio de alta la passkey .+, y M2 dio fe\. Si no la diste tú, avisa a quien da fe\.$/);
  assert.match(lineas[3], /^Entrada 4, .*: se dio de baja la passkey .+ de M1 \(se sustituye por otra\), con la firma de M1\.$/);
  // Los rechazos de la ruta de credenciales.
  assert.match(
    mensajeDeRechazo(422, { fallos: ["registro del órgano, entrada 3 (alta_credencial): firma de M3: no tiene el cargo que da fe (secretaria)"] }),
    /M3 no tiene el cargo «secretaria»/,
  );
  assert.match(mensajeDeRechazo(422, { fallos: ["x: la credencial no está activa"] }), /ya no está activa/);
  assert.match(mensajeDeRechazo(409, { error: "hay asuntos terminados que todavía no están cerrados en el registro del órgano (A-1); vuelve a intentarlo" }), /Espera un par de minutos/);
});

test("en un asunto abierto, firman las passkeys del censo con las altas y bajas copiadas (D25)", () => {
  const exp = exportacion("v3-a1.json");
  const vieja = aperturaDe(exp).censo.find((m) => m.miembro === "M1").credenciales[0].id;
  const nueva = exp.entradas[4].contenido.acto.credencial.id;
  // Antes de la copia del alta, solo la vieja; entre el alta y la baja, las dos;
  // después de la baja, solo la nueva, que es con la que M1 vota en V3.
  const hasta = (n) => ({ ...exp, entradas: exp.entradas.slice(0, n) });
  assert.deepEqual(passkeysEnElAsunto(hasta(4), "M1"), [vieja]);
  assert.deepEqual(passkeysEnElAsunto(hasta(5), "M1"), [vieja, nueva]);
  assert.deepEqual(passkeysEnElAsunto(exp, "M1"), [nueva]);
  assert.equal(exp.entradas[7].contenido.firma.credencial, nueva);
  // Los demás no cambian.
  assert.deepEqual(passkeysEnElAsunto(exp, "M2"), passkeysDe(aperturaDe(exp), "M2"));
  assert.throws(() => passkeysEnElAsunto(exp, "M9"), /M9 no está en el censo/);
});

// ---------------------------------------------------------------------------
// Lo que le toca a cada papel (#25).

const REGLAS_CON_ACTA = {
  ...infoDeV1().info.reglas,
  credenciales: { da_fe: "secretaria" },
  acta: { levanta: "secretaria", visa: "presidencia" },
};

test("el papel en el acta sale de las reglas", () => {
  assert.equal(papelEnElActa("secretaria", REGLAS_CON_ACTA), "levanta");
  assert.equal(papelEnElActa("presidencia", REGLAS_CON_ACTA), "visa");
  assert.equal(papelEnElActa("tesoreria", REGLAS_CON_ACTA), null);
  assert.equal(papelEnElActa(null, REGLAS_CON_ACTA), null);
  // Una instancia que no da quién levanta el acta.
  assert.equal(papelEnElActa("secretaria", infoDeV1().info.reglas), null);
});

test("la página solo ofrece firmar el acta con el papel del cargo (R9, #39)", () => {
  assert.deepEqual(papelesDelActa("secretaria", REGLAS_CON_ACTA), ["levanta"]);
  assert.deepEqual(papelesDelActa("presidencia", REGLAS_CON_ACTA), ["visa"]);
  assert.deepEqual(papelesDelActa("tesoreria", REGLAS_CON_ACTA), []);
  assert.deepEqual(papelesDelActa(null, REGLAS_CON_ACTA), []);
  // Sin visto bueno en las reglas, nadie visa.
  const sinVisa = { ...REGLAS_CON_ACTA, acta: { levanta: "secretaria", visa: null } };
  assert.deepEqual(papelesDelActa("presidencia", sinVisa), []);
  // El mismo cargo levanta y visa.
  const mismo = { ...REGLAS_CON_ACTA, acta: { levanta: "secretaria", visa: "secretaria" } };
  assert.deepEqual(papelesDelActa("secretaria", mismo), ["levanta", "visa"]);
  // Una instancia que no da quién levanta el acta: los dos.
  assert.deepEqual(papelesDelActa("tesoreria", infoDeV1().info.reglas), ["levanta", "visa"]);
});

test("el rechazo de una firma del acta con otro cargo se explica (R9, #39)", () => {
  const fallo = (f) => mensajeDeRechazo(422, { error: "el verificador lo rechazaría", fallos: [f] });
  assert.equal(
    fallo("entrada 10 (firma_acta): nivel 2: M3 firma el acta como quien la levanta sin el cargo que piden las reglas («secretaria»)"),
    "Según las reglas, el acta la levanta el cargo «secretaria»: tu firma no entra.",
  );
  assert.equal(
    fallo("entrada 11 (firma_acta): nivel 2: M2 firma el acta como quien la visa sin el cargo que piden las reglas («presidencia»)"),
    "Según las reglas, el acta la visa el cargo «presidencia»: tu firma no entra.",
  );
  assert.match(
    fallo("entrada 11 (firma_acta): nivel 2: M1 firma el acta como quien la visa, y las reglas no piden visto bueno"),
    /no piden visto bueno/,
  );
});

test("quien sustituye a un cargo firma el acta citando el registro del órgano (D50)", () => {
  // V6: con el asunto abierto, M3 pasa a la Presidencia y M1 a la Tesorería.
  const exp = exportacion("v6-a1.json");
  const censo = aperturaDe(exp).censo;
  const organo = JSON.parse(readFileSync(join(ejemplos, "v6-organo.json"), "utf8"));
  const cambio = organo.entradas.findIndex((e) => e.cabecera.tipo === "composicion");
  const composicion = censo.map((m) =>
    m.miembro === "M3" ? { ...m, cargo: "presidencia" } : m.miembro === "M1" ? { ...m, cargo: "tesoreria" } : m,
  );
  const posicion = { n: cambio, cabeza: nucleo.hashEntrada(JSON.stringify(organo.entradas[cambio].cabecera)), composicion };
  // M3 visa con el cargo de hoy; M1, con el del censo; M2 levanta con el del censo.
  assert.deepEqual(papelesDelActaEnElAsunto("M3", censo, posicion, REGLAS_CON_ACTA), ["visa"]);
  assert.deepEqual(papelesDelActaEnElAsunto("M1", censo, posicion, REGLAS_CON_ACTA), ["visa"]);
  assert.deepEqual(papelesDelActaEnElAsunto("M2", censo, posicion, REGLAS_CON_ACTA), ["levanta"]);
  // Sin el registro del órgano, solo el censo.
  assert.deepEqual(papelesDelActaEnElAsunto("M3", censo, null, REGLAS_CON_ACTA), []);
  // Quien no está en el censo no firma, aunque hoy tenga el cargo.
  const conM9 = { ...posicion, composicion: [...composicion, { miembro: "M9", cargo: "secretaria", voto: true, credenciales: [] }] };
  assert.deepEqual(papelesDelActaEnElAsunto("M9", censo, conM9, REGLAS_CON_ACTA), []);
  // Solo cita el registro del órgano quien no tiene el cargo en el censo, y con la posición que tiene la página.
  const cita = citaParaElActa("visa", "M3", censo, posicion, REGLAS_CON_ACTA);
  assert.deepEqual(cita, { n: posicion.n, cabeza: posicion.cabeza });
  assert.deepEqual(cita, exp.entradas.at(-1).contenido.acto.registro_organo);
  assert.equal(citaParaElActa("visa", "M1", censo, posicion, REGLAS_CON_ACTA), null);
  assert.equal(citaParaElActa("levanta", "M3", censo, posicion, REGLAS_CON_ACTA), null);
  // La firma del acta la lleva.
  const campos = camposDe(exp, nucleo, "firma_acta", { papel: "visa", sha256Acta: "ab".repeat(32), registroOrgano: cita });
  assert.deepEqual(campos.registro_organo, cita);
  assert.equal(camposDe(exp, nucleo, "firma_acta", { papel: "levanta", sha256Acta: "ab".repeat(32) }).registro_organo, undefined);
  // Y los rechazos se explican.
  assert.match(
    mensajeDeRechazo(422, {
      fallos: ["paso 9: en la posición 2 del registro del órgano, M2 no tiene el cargo «presidencia» con el que firma la entrada 11 (firma_acta)"],
    }),
    /no tienes el cargo «presidencia»/,
  );
  assert.match(
    mensajeDeRechazo(409, {
      error: "la firma del acta cita una posición del registro del órgano junta_de_prueba que no es la última: vuelve a leerlo y firma otra vez",
    }),
    /ha cambiado desde que cargaste la página/,
  );
  assert.match(
    mensajeDeRechazo(422, { fallos: ["el asunto junta_de_prueba/A-1 no cita el registro del órgano: una firma del acta no puede citarlo"] }),
    /no cita el registro del órgano/,
  );
});

/** Las primeras `n` entradas de un ejemplo: el asunto en ese momento. */
function hasta(ejemplo, n) {
  const exp = exportacion(ejemplo);
  exp.entradas = exp.entradas.slice(0, n);
  return exp;
}

test("dentro de un asunto, la página usa las reglas que citó al abrirse (D48, #41)", () => {
  // El órgano tiene hoy otras reglas: la tesorería levanta el acta, solo se
  // vota a favor o en contra, y da fe la presidencia.
  const hoy = {
    ...REGLAS_CON_ACTA,
    credenciales: { da_fe: "presidencia" },
    acta: { levanta: "tesoreria", visa: "presidencia" },
    voto: { opciones: ["a_favor", "en_contra"] },
  };
  const delAsunto = { ...REGLAS_CON_ACTA, voto: { opciones: ["a_favor", "en_contra", "abstencion"] } };
  const enUso = reglasParaElAsunto(hoy, delAsunto);
  assert.deepEqual(enUso?.acta, REGLAS_CON_ACTA.acta);
  assert.deepEqual(enUso?.voto?.opciones, ["a_favor", "en_contra", "abstencion"]);
  // Quién da fe de las passkeys es del registro del órgano: el de hoy.
  assert.equal(enUso?.credenciales.da_fe, "presidencia");
  // El acta la ofrece al cargo de las reglas del asunto, no al de hoy.
  const conActa = exportacion("v1-a1.json");
  assert.ok(actosQueTocan(conActa, "secretaria", enUso).principales.includes("firma_acta"));
  assert.ok(!actosQueTocan(conActa, "tesoreria", enUso).principales.includes("firma_acta"));
  assert.deepEqual(papelesDelActa("secretaria", enUso), ["levanta"]);
  assert.deepEqual(papelesDelActa("tesoreria", enUso), []);
  // Fuera de un asunto, o sin las reglas del asunto, las del órgano.
  assert.equal(reglasParaElAsunto(hoy, null), hoy);
  assert.equal(reglasParaElAsunto(undefined, delAsunto), delAsunto);
});

test("por escrito, la oposición está a la vista y la sesión plegada", () => {
  // Con la votación abierta (v1: la entrada 4 la abre).
  const { principales, otros } = actosQueTocan(hasta("v1-a1.json", 5), "tesoreria", REGLAS_CON_ACTA);
  assert.deepEqual(principales, ["voto", "oposicion"]);
  assert.deepEqual(otros, ["conflicto", "asistencia", "retirada", "firma_acta", "enterado"]);
});

test("el voto está a la vista solo con la votación abierta", () => {
  // En la deliberación, antes de abrir la votación.
  assert.deepEqual(actosQueTocan(hasta("v1-a1.json", 4), "tesoreria", REGLAS_CON_ACTA).principales, ["oposicion"]);
  // Con la votación cerrada (v1: la entrada 8 la cierra).
  assert.ok(!actosQueTocan(hasta("v1-a1.json", 9), "tesoreria", REGLAS_CON_ACTA).principales.includes("voto"));
  assert.equal(votacionAbierta(hasta("v1-a1.json", 4)), false);
  assert.equal(votacionAbierta(hasta("v1-a1.json", 5)), true);
  assert.equal(votacionAbierta(hasta("v1-a1.json", 9)), false);
  // En sesión (v2): la votación se abre en la entrada 7 y se cierra en la 10.
  assert.equal(votacionAbierta(hasta("v2-a1.json", 8)), true);
  assert.equal(votacionAbierta(hasta("v2-a1.json", 11)), false);
  // Un fin del procedimiento escrito deja sin cierre la ronda abierta (D28).
  const fin = hasta("v1-a1.json", 5);
  fin.entradas.push({ cabecera: { tipo: "fin_procedimiento_escrito" }, contenido: {} });
  assert.equal(votacionAbierta(fin), false);
});

test("la oposición está a la vista mientras dura su plazo, según las reglas", () => {
  const conPlazo = (plazo) => ({
    ...REGLAS_CON_ACTA,
    procedimiento_escrito: { ...REGLAS_CON_ACTA.procedimiento_escrito, oposicion_hasta: plazo },
  });
  const oposicion = (n, reglas) => actosQueTocan(hasta("v1-a1.json", n), "tesoreria", reglas).principales.includes("oposicion");
  // Hasta que se abre la votación.
  assert.equal(oposicion(4, conPlazo("hasta_abrir_votacion")), true);
  assert.equal(oposicion(5, conPlazo("hasta_abrir_votacion")), false);
  // Hasta que se cierra.
  assert.equal(oposicion(5, conPlazo("hasta_cerrar_votacion")), true);
  assert.equal(oposicion(9, conPlazo("hasta_cerrar_votacion")), false);
  // Unas reglas sin oposición.
  assert.equal(oposicion(4, conPlazo(null)), false);
});

test("la firma del acta está a la vista cuando hay acta, para quien la levanta o la visa", () => {
  // v1: el acta es la entrada 9.
  assert.ok(!actosQueTocan(hasta("v1-a1.json", 9), "secretaria", REGLAS_CON_ACTA).principales.includes("firma_acta"));
  assert.ok(actosQueTocan(hasta("v1-a1.json", 10), "secretaria", REGLAS_CON_ACTA).principales.includes("firma_acta"));
  assert.ok(!actosQueTocan(hasta("v1-a1.json", 10), "tesoreria", REGLAS_CON_ACTA).principales.includes("firma_acta"));
});

test("la firma del acta no se ofrece a quien ya la ha firmado (#116)", () => {
  const donde = (exp, cargo, miembro, papeles) => {
    const a = actosQueTocan(exp, cargo, REGLAS_CON_ACTA, miembro, papeles);
    return Object.keys(a).filter((k) => a[k].includes("firma_acta")).join();
  };
  // v1: M2 levanta en la entrada 10 y M1 visa en la 11.
  const escrita = hasta("v1-a1.json", 10);
  const levantada = hasta("v1-a1.json", 11);
  const visada = exportacion("v1-a1.json");
  assert.equal(donde(escrita, "secretaria", "M2"), "principales");
  assert.equal(donde(levantada, "secretaria", "M2"), "cerrados");
  assert.equal(donde(levantada, "presidencia", "M1"), "principales");
  for (const [cargo, miembro] of [["secretaria", "M2"], ["presidencia", "M1"], ["tesoreria", "M3"]]) {
    assert.equal(donde(visada, cargo, miembro), "cerrados", miembro);
  }
  // Quien tiene los dos papeles, por una sustitución (D50), firma con cada uno.
  const dos = /** @type {const} */ (["levanta", "visa"]);
  assert.equal(donde(levantada, "secretaria", "M2", dos), "principales");
  assert.deepEqual(papelesPorFirmar(levantada, REGLAS_CON_ACTA, "M2", dos), ["visa"]);
  assert.deepEqual(loPendiente(levantada, ["firma_acta"], "M2"), ["firma_acta"]);
  assert.deepEqual(papelesPorFirmar(visada, REGLAS_CON_ACTA, "M2", dos), []);
  // Lo que dice la página.
  assert.equal(notaDelActa(escrita, REGLAS_CON_ACTA, "M2", ["levanta"]), null);
  assert.match(notaDelActa(levantada, REGLAS_CON_ACTA, "M2", ["levanta"]) ?? "", /^Ya has firmado el acta: tu firma está registrada\. Falta la de quien la visa\.$/);
  assert.equal(notaDelActa(levantada, REGLAS_CON_ACTA, "M2", dos), null);
  assert.equal(notaDelActa(levantada, REGLAS_CON_ACTA, "M1", ["visa"]), null);
  assert.match(notaDelActa(visada, REGLAS_CON_ACTA, "M1", ["visa"]) ?? "", /tiene todas las firmas/);
  assert.equal(notaDelActa(visada, REGLAS_CON_ACTA, "M3", []), null);
  // Y los rechazos de la instancia.
  assert.match(mensajeDeRechazo(409, { error: "M2 ya ha firmado esta acta como quien la levanta" }), /Ya habías firmado esta acta/);
  assert.match(mensajeDeRechazo(409, { error: "el acta ya tiene todas las firmas que piden las reglas: no admite más" }), /no admite más/);
});

test("en sesión, la asistencia y la retirada están a la vista solo con la sesión abierta (#71)", () => {
  const aLaVista = (n, miembro = null) =>
    actosQueTocan(hasta("v2-a1.json", n), "presidencia", REGLAS_CON_ACTA, miembro).principales;
  // Antes de convocar, por escrito con la oposición ya hecha: ninguno.
  assert.deepEqual(aLaVista(4), []);
  // Convocada: la asistencia, hasta que la firma quien ha entrado, y la retirada.
  assert.deepEqual(aLaVista(5), ["asistencia", "retirada"]);
  assert.deepEqual(aLaVista(5, "M1"), ["asistencia", "retirada"]);
  assert.deepEqual(aLaVista(6, "M1"), ["retirada"]);
  // Votando: el voto a quien asiste. A quien no, ni el voto ni la asistencia (#110).
  assert.deepEqual(aLaVista(8, "M1"), ["voto", "retirada"]);
  assert.deepEqual(aLaVista(8, "M3"), ["retirada"]);
  // Con la votación cerrada, ninguno; con el acta visada, tampoco.
  assert.deepEqual(aLaVista(11, "M3"), []);
  const { principales, otros, cerrados } = actosQueTocan(exportacion("v2-a1.json"), "presidencia", REGLAS_CON_ACTA, "M1");
  assert.deepEqual(principales, []);
  assert.deepEqual(cerrados, ["firma_acta"]);
  assert.deepEqual(otros, ["voto", "oposicion", "conflicto", "asistencia", "retirada", "enterado"]);
});

test("ningún acto desaparece: los que no están a la vista están plegados", () => {
  for (const ejemplo of ["v1-a1.json", "v2-a1.json"]) {
    for (const cargo of [null, "presidencia", "secretaria", "tesoreria"]) {
      for (const reglas of [REGLAS_CON_ACTA, infoDeV1().info.reglas]) {
        const { principales, otros } = actosQueTocan(exportacion(ejemplo), cargo, reglas);
        // Lo de la delegación solo aparece cuando se puede firmar (#148).
        const siempre = ACTOS_DE_MIEMBRO.filter((t) => t !== "voto_delegado" && t !== "delegacion");
        assert.deepEqual([...principales, ...otros].sort(), siempre.sort());
      }
    }
  }
  // Sin quién levanta el acta en las reglas, su firma está a la vista para todos.
  assert.ok(actosQueTocan(exportacion("v1-a1.json"), "tesoreria", infoDeV1().info.reglas).principales.includes("firma_acta"));
});

test("lo que le toca a cada papel", () => {
  const base = { miembro: "M3", cargo: "tesoreria", vota: true, operador: false, reglas: REGLAS_CON_ACTA, constituido: true, faltaMiFirma: false };
  const de = (cambios) => loQueTeToca({ ...base, ...cambios }).join("\n");
  assert.match(de({}), /^Leer la propuesta de cada asunto abierto, en «La propuesta», y votarla cuando se abra la votación/);
  assert.doesNotMatch(de({}), /acta|passkeys|operas/);
  assert.match(de({ cargo: "secretaria" }), /Levantar el acta/);
  assert.match(de({ cargo: "secretaria" }), /Dar fe de las passkeys/);
  assert.match(de({ cargo: "presidencia" }), /Visar el acta/);
  assert.match(de({ vota: false }), /En este órgano no votas/);
  assert.match(de({ constituido: false, faltaMiFirma: true }), /^Firmar la constitución/);
  assert.match(de({ constituido: false }), /^Ya has firmado la constitución/);
  assert.equal(de({ miembro: "", operador: true, cargo: null, constituido: false }).split("\n")[0], "Como operas la instancia, preparas el borrador de la constitución con lo que te manda cada miembro.");
  assert.match(de({ miembro: "", operador: true, cargo: null }), /envías el texto de la propuesta[^]*No firmas en el órgano/);
  assert.doesNotMatch(de({ operador: true }), /No firmas/);
});

test("en la vista del órgano, lo que se espera ya va aparte de lo que hace siempre el cargo (#81)", () => {
  const base = { miembro: "M3", cargo: "tesoreria", vota: true, operador: false, reglas: REGLAS_CON_ACTA, constituido: true, faltaMiFirma: false, convoca: true };
  const casos = [
    {},
    { cargo: "secretaria" },
    { cargo: "presidencia" },
    { cargo: "secretaria", claveNueva: true, daFeNuevo: "presidencia" },
    { miembro: "", cargo: null, operador: true, daFeNuevo: "presidencia" },
    { operador: true },
    { salio: ["A-1"] },
    { constituido: false, faltaMiFirma: true, operador: true },
  ];
  for (const caso of casos) {
    const de = (parte) => loQueTeToca({ ...base, ...caso, parte });
    // Entre las dos partes está todo, y nada dos veces.
    assert.deepEqual([...de("ahora"), ...de("siempre")].sort(), loQueTeToca({ ...base, ...caso }).sort());
  }
  const ahora = (caso) => loQueTeToca({ ...base, ...caso, parte: "ahora" });
  // Sin nada pendiente en el órgano, ningún cargo tiene nada delante de los asuntos.
  for (const cargo of ["presidencia", "secretaria", "tesoreria"]) assert.deepEqual(ahora({ cargo }), []);
  assert.deepEqual(ahora({ miembro: "", cargo: null, operador: true }), []);
  // Las tres cosas que piden algo ya: la constitución, la clave nueva y el cargo que da fe.
  assert.match(ahora({ constituido: false, faltaMiFirma: true }).join("\n"), /^Firmar la constitución/);
  assert.match(ahora({ cargo: "secretaria", claveNueva: true }).join("\n"), /^La instancia tiene una clave nueva[^]*firma la rotación/);
  assert.match(ahora({ cargo: "secretaria", daFeNuevo: "presidencia" }).join("\n"), /^Las reglas de la instancia dicen ahora/);
  assert.match(ahora({ miembro: "", cargo: null, operador: true, daFeNuevo: "presidencia" }).join("\n"), /No se abre ningún asunto/);
});

test("un asunto que no se vota se abre sin votación: solo la deliberación, con su mínimo (D46)", () => {
  const { apertura, info } = infoDeV1();
  const fecha = new Date(apertura.fecha);
  const f = { ...formularioDeV1(apertura), tipoDeAsunto: "dar_cuenta", votacionHasta: null };
  const armada = aperturaDesdeFormulario(f, info, apertura.reglas.sha256, fecha);
  assert.deepEqual(armada.calendario, { deliberacion_hasta: apertura.calendario.deliberacion_hasta });
  assert.equal(armada.asunto_detalle.tipo_de_asunto, "dar_cuenta");
  // La fecha de la votación, si llega, no se usa.
  const conVotacion = aperturaDesdeFormulario(formularioDeV1(apertura), info, apertura.reglas.sha256, fecha);
  assert.ok(conVotacion.calendario.votacion_hasta);
  assert.deepEqual(
    aperturaDesdeFormulario({ ...formularioDeV1(apertura), tipoDeAsunto: "dar_cuenta" }, info, apertura.reglas.sha256, fecha).calendario,
    armada.calendario,
  );
  // La deliberación mínima sigue valiendo.
  assert.throws(
    () => aperturaDesdeFormulario({ ...f, deliberacionHasta: new Date(fecha.getTime() + 3600_000) }, info, "x", fecha),
    /deliberación dura menos.*3 días/,
  );
  // El resumen dice que no se vota.
  const resumen = resumenDeActo(armada);
  assert.ok(resumen.includes("No se vota: cuando acaba la deliberación, se da cuenta de la última versión del texto."), resumen.join("\n"));
  assert.ok(!resumen.some((l) => l.startsWith("Se vota hasta")));
  assert.ok(!resumenDeActo(conVotacion).some((l) => l.startsWith("No se vota")));
  // Lo que rechaza la instancia en esos asuntos, en palabras sencillas.
  const fallo = (t) => ({ error: "el acto no se acepta", fallos: [t] });
  assert.equal(
    mensajeDeRechazo(422, fallo("el asunto junta_de_prueba/A-8 no se vota: no admite votos")),
    "En este asunto no se vota: se da cuenta del texto. Tu voto no entra.",
  );
  assert.match(mensajeDeRechazo(422, fallo("un asunto de tipo «dar_cuenta» no se vota: su calendario no lleva votacion_hasta")), /no lleva fecha de votación/);
});

test("en un asunto que no se vota, el voto queda plegado y la oposición vale hasta el fin (D46)", () => {
  const v5 = (n) => hasta("v5-a1.json", n);
  assert.equal(seVotaElAsunto(v5(1), REGLAS_CON_ACTA), false);
  assert.equal(seVotaElAsunto(hasta("v1-a1.json", 1), REGLAS_CON_ACTA), true);
  // Sin reglas o sin apertura, no se esconde nada.
  assert.equal(seVotaElAsunto(v5(1), undefined), true);
  assert.equal(seVotaElAsunto({ entradas: [] }, REGLAS_CON_ACTA), true);
  // En la deliberación (V5: la entrada 4 es el fin sin votación).
  const deliberando = actosQueTocan(v5(4), "tesoreria", REGLAS_CON_ACTA);
  assert.deepEqual(deliberando.principales, ["oposicion"]);
  assert.ok(deliberando.otros.includes("voto"));
  // Con los dos plazos de la oposición: no hay votación que la corte antes.
  const conPlazo = (plazo) => ({ ...REGLAS_CON_ACTA, procedimiento_escrito: { ...REGLAS_CON_ACTA.procedimiento_escrito, oposicion_hasta: plazo } });
  for (const plazo of ["hasta_abrir_votacion", "hasta_cerrar_votacion"]) {
    assert.deepEqual(actosQueTocan(v5(4), "tesoreria", conPlazo(plazo)).principales, ["oposicion"], plazo);
    assert.deepEqual(actosQueTocan(v5(5), "tesoreria", conPlazo(plazo)).principales, [], plazo);
  }
  assert.deepEqual(actosQueTocan(v5(4), "tesoreria", conPlazo(null)).principales, []);
  // Después del fin, nada; con el acta, su firma para quien la levanta y quien la visa.
  assert.deepEqual(actosQueTocan(v5(5), "tesoreria", REGLAS_CON_ACTA).principales, []);
  assert.deepEqual(actosQueTocan(v5(6), "secretaria", REGLAS_CON_ACTA).principales, ["firma_acta"]);
  assert.deepEqual(actosQueTocan(v5(6), "presidencia", REGLAS_CON_ACTA).principales, ["firma_acta"]);
  assert.deepEqual(actosQueTocan(v5(6), "tesoreria", REGLAS_CON_ACTA).principales, []);
});

test("lo que le toca en un asunto que no se vota (D46)", () => {
  const base = { miembro: "M3", cargo: "tesoreria", vota: true, operador: false, reglas: REGLAS_CON_ACTA, constituido: true, faltaMiFirma: false, seVota: false };
  const de = (cambios) => loQueTeToca({ ...base, ...cambios }).join("\n");
  assert.match(de({}), /^En este asunto no se vota: se da cuenta de un texto\. Léelo en «La propuesta»\. Mientras dure la deliberación, puedes oponerte/);
  assert.doesNotMatch(de({}), /Votar/);
  assert.equal(de({ vota: false }), "En este asunto no se vota: se da cuenta de un texto. Léelo en «La propuesta».");
  assert.match(de({ cargo: "secretaria" }), /Levantar el acta/);
  assert.match(de({ cargo: "presidencia" }), /Visar el acta/);
  // Sin acuse en las reglas, no se habla de él (D59).
  assert.doesNotMatch(de({}), /acuse/);
  assert.match(de({ acuse: true }), /Firmar el acuse de lectura cuando hayas leído el texto/);
  assert.match(de({ acuse: true, vota: false }), /Firmar el acuse de lectura/);
});

/** Las reglas de V12: `dar_cuenta` pide el acuse de lectura (D59). */
const REGLAS_CON_ACUSE = {
  ...REGLAS_CON_ACTA,
  tipos_de_asunto: { ...REGLAS_CON_ACTA.tipos_de_asunto, dar_cuenta: { se_vota: false, admite_procedimiento_escrito: true, acuse: true } },
};

test("el acuse de lectura está a la vista mientras no se ha firmado el de la última versión (D59)", () => {
  // V12: 1 v1, 2 acuse de M1 (v1), 3 lectura, 4 v2, 5 y 6 acuses de M1 y M3 (v2), 7 fin sin votación.
  const v12 = (n) => hasta("v12-a1.json", n);
  assert.equal(pideAcuseElAsunto(v12(1), REGLAS_CON_ACUSE), true);
  assert.equal(pideAcuseElAsunto(v12(1), REGLAS_CON_ACTA), false);
  assert.equal(pideAcuseElAsunto(hasta("v1-a1.json", 1), REGLAS_CON_ACUSE), false);
  assert.equal(pideAcuseElAsunto(v12(1), undefined), false);
  // Sin texto todavía, no; con la v1, sí.
  assert.ok(!actosQueTocan(v12(1), "presidencia", REGLAS_CON_ACUSE, "M1").principales.includes("enterado"));
  assert.deepEqual(actosQueTocan(v12(2), "presidencia", REGLAS_CON_ACUSE, "M1").principales, ["oposicion", "enterado"]);
  // M1 ya firmó el de la v1: se le pliega; a M3, no.
  assert.equal(acusoLaUltimaVersion(v12(3), "M1"), true);
  assert.ok(actosQueTocan(v12(3), "presidencia", REGLAS_CON_ACUSE, "M1").otros.includes("enterado"));
  assert.ok(actosQueTocan(v12(3), "tesoreria", REGLAS_CON_ACUSE, "M3").principales.includes("enterado"));
  // Con la v2, M1 vuelve a tenerlo a la vista hasta que la firma.
  assert.equal(acusoLaUltimaVersion(v12(5), "M1"), false);
  assert.ok(actosQueTocan(v12(5), "presidencia", REGLAS_CON_ACUSE, "M1").principales.includes("enterado"));
  assert.ok(!actosQueTocan(v12(6), "presidencia", REGLAS_CON_ACUSE, "M1").principales.includes("enterado"));
  // M2 no lo firmó: lo tiene a la vista hasta el fin, y después ya no.
  assert.ok(actosQueTocan(v12(7), "secretaria", REGLAS_CON_ACUSE, "M2").principales.includes("enterado"));
  assert.ok(!actosQueTocan(v12(8), "secretaria", REGLAS_CON_ACUSE, "M2").principales.includes("enterado"));
  // Sin acuse en las reglas, plegado.
  assert.ok(actosQueTocan(v12(2), "presidencia", REGLAS_CON_ACTA, "M1").otros.includes("enterado"));
});

test("el acuse de lectura cita la última versión, y su frase y sus rechazos se entienden (D59)", () => {
  const exp = hasta("v12-a1.json", 5);
  const campos = camposDe(exp, nucleo, "enterado", {});
  assert.equal(campos.entrada_version, hashEntrada(JSON.stringify(exp.entradas[4].cabecera)));
  assert.equal(campos.version, "v2");
  assert.equal(campos.sha256_texto, exp.entradas[4].contenido.sha256_texto);
  assert.throws(() => camposDe(hasta("v12-a1.json", 1), nucleo, "enterado", {}), /ningún texto/);
  const acto = exportacion("v12-a1.json").entradas[6].contenido.acto;
  assert.match(resumenDeActo(acto).join("\n"), /^M3 firma que conoce la versión v2 del texto de arriba \(acuse de lectura/);
  const fallo = (t) => ({ error: "el acto no se acepta", fallos: [t] });
  assert.match(mensajeDeRechazo(422, fallo("nivel 2: plazos: el tipo de asunto «dar_cuenta» no pide acuse de lectura")), /no piden el acuse/);
  assert.match(mensajeDeRechazo(422, fallo("entrada 8 (enterado): el asunto ya terminó sin votación")), /llega tarde/);
  assert.match(mensajeDeRechazo(422, fallo("entrada 5 (enterado): el acuse no es sobre el texto de la versión que cita")), /vuelve a cargar/);
  const conflicto = (e) => mensajeDeRechazo(409, { error: `conflicto: ${e}` });
  assert.match(conflicto("el acuse de lectura no cita la última versión del texto: vuelve a leer el asunto y firma otra vez"), /versión nueva/);
  assert.match(conflicto("M2 ya ha votado en la ronda 1, y las reglas no permiten cambiar el voto"), /Ya habías votado en esta ronda/);
  assert.match(conflicto("ya está firmado el acuse de lectura de esta versión del texto"), /Ya habías firmado/);
});

/**
 * Lo que daría `GET /v1/organos/junta_de_prueba` en V4 con el registro del
 * órgano hasta su entrada `k`: la composición vigente, con los cambios de
 * composición y las altas y bajas aplicados en orden (D42), y la clave
 * vigente de los recibos (D43). La instancia ya tiene la clave nueva de V4.
 */
function infoDeV4(k) {
  const registro = exportacion("v4-organo.json");
  const constitucion = registro.entradas[0].contenido.acto;
  let composicion = structuredClone(constitucion.composicion);
  let vigente = constitucion.clave_instancia.id;
  for (const e of registro.entradas.slice(1, k + 1)) {
    const a = e.contenido?.acto;
    if (!a) continue;
    const m = composicion.find((x) => x.miembro === a.miembro);
    if (e.cabecera.tipo === "alta_credencial") m.credenciales.push(a.credencial);
    if (e.cabecera.tipo === "baja_credencial") m.credenciales = m.credenciales.filter((c) => c.id !== a.credencial.id);
    if (e.cabecera.tipo === "clave_instancia") vigente = a.clave_instancia.id;
    if (e.cabecera.tipo === "composicion") {
      for (const c of a.cambios) {
        if (c.sale) composicion = composicion.filter((x) => x.miembro !== c.sale);
        if (c.entra) composicion.push({ miembro: c.entra, cargo: c.cargo, voto: c.voto, credenciales: [c.credencial] });
        if (c.cambia) Object.assign(composicion.find((x) => x.miembro === c.cambia), { cargo: c.cargo, voto: c.voto });
      }
    }
  }
  const { info } = infoDeV1();
  info.registro_organo = { n: k, cabeza: hashEntrada(JSON.stringify(registro.entradas[k].cabecera)), composicion };
  info.reglas.credenciales = { da_fe: "secretaria" };
  info.clave_instancia = registro.entradas[6].contenido.acto.clave_instancia;
  info.clave_vigente = vigente;
  return { registro, info };
}

test("arma los cambios de composición y la rotación de V4 igual que el script de referencia, con las firmas en el orden de D42", () => {
  const { registro } = infoDeV4(0);
  let comprobados = 0;
  registro.entradas.forEach((e, n) => {
    if (!["composicion", "clave_instancia"].includes(e.cabecera.tipo)) return;
    const { acto, firmas } = e.contenido;
    const { info } = infoDeV4(n - 1);
    const armado =
      acto.tipo === "composicion"
        ? actoDeComposicion(info, acto.cambios, new Date(acto.fecha))
        : actoDeRotacion(info, acto.motivo, new Date(acto.fecha));
    assert.deepEqual(armado, acto, `entrada ${n}`);
    for (const f of firmas) {
      const clientData = JSON.parse(Buffer.from(f.firma.client_data_json, "base64url").toString("utf8"));
      assert.equal(huellaDe(nucleo, armado).challenge, clientData.challenge, `entrada ${n}, firma de ${f.miembro}`);
    }
    // Se firme en el orden que se firme, el paquete queda como en el registro.
    let paquete = leerPaquete(JSON.stringify(armado), "junta_de_prueba");
    for (const f of [...firmas].reverse()) {
      const papel = quienesEntran(acto).includes(f.miembro) ? `entra:${f.miembro}` : "da_fe";
      paquete = ponerFirma(paquete, papel, f.miembro, f.firma);
    }
    assert.deepEqual(paquete, { acto, firmas }, `entrada ${n}`);
    assert.deepEqual(papelesQueFaltan(paquete), []);
    const enlace = enlaceDe("https://votaciones.example", "junta_de_prueba", "paquete", paquete);
    assert.deepEqual(leerPaquete(enlace, "junta_de_prueba"), paquete);
    comprobados++;
  });
  assert.equal(comprobados, 3);
});

test("quién firma un cambio de composición y una rotación, y con qué passkeys", () => {
  const { registro, info } = infoDeV4(0);
  const cambio = registro.entradas[1].contenido.acto;
  const nuevaDeM4 = cambio.cambios[1].credencial.id;
  const paquete = { acto: cambio, firmas: [] };
  assert.deepEqual(quienesEntran(cambio), ["M4"]);
  assert.deepEqual(papelesQueFaltan(paquete), ["entra:M4", "da_fe"]);
  assert.equal(nombreDePapel("entra:M4"), "como M4, que entra, con su passkey nueva");
  assert.equal(nombreDePapel("da_fe"), "como quien da fe");
  // Quien entra firma sin sesión, con su passkey nueva.
  assert.deepEqual(firmanteDe(paquete, "entra:M4", null, ""), { miembro: "M4", passkeys: [nuevaDeM4] });
  assert.deepEqual(papelesPosibles(paquete, null, ""), ["entra:M4"]);
  assert.throws(() => firmanteDe(paquete, "entra:M9", null, ""), /M9 no entra en este acto/);
  // Quien da fe es quien tiene el cargo en el estado anterior.
  assert.deepEqual(papelesPosibles(paquete, info, "M2"), ["entra:M4", "da_fe"]);
  assert.throws(() => firmanteDe(paquete, "da_fe", info, "M1"), /cargo «secretaria», y tú \(M1\) no lo tienes/);
  // Un paquete con más firmas de las que lleva no se lee.
  const de_mas = { acto: cambio, firmas: [1, 2, 3].map(() => ({ miembro: "M2", firma: {} })) };
  assert.throws(() => leerPaquete(JSON.stringify(de_mas), "junta_de_prueba"), /lleva 3 firmas y este acto lleva 2/);
  // La rotación la firma quien da fe: en V4, M5.
  const { info: conM5 } = infoDeV4(5);
  const rotacion = { acto: registro.entradas[6].contenido.acto, firmas: [] };
  assert.deepEqual(papelesQueFaltan(rotacion), ["da_fe"]);
  assert.deepEqual(papelesPosibles(rotacion, conM5, "M5"), ["da_fe"]);
  assert.deepEqual(papelesPosibles(rotacion, conM5, "M1"), []);
  assert.throws(() => leerPaquete(JSON.stringify({ ...rotacion, firmas: [{ miembro: "M5", firma: {} }, { miembro: "M1", firma: {} }] }), "junta_de_prueba"), /lleva 2 firmas y este acto lleva una/);
});

test("no prepara un cambio de composición ni una rotación que el registro del órgano no admite", () => {
  const { registro, info } = infoDeV4(0);
  const ahora = new Date("2026-03-01T11:00:00Z");
  const nueva = registro.entradas[1].contenido.acto.cambios[1].credencial;
  const deM1 = info.registro_organo.composicion[0].credenciales[0];
  const entra = (m, extra = {}) => ({ entra: m, cargo: "tesoreria", voto: true, credencial: nueva, ...extra });
  assert.throws(() => actoDeComposicion(info, [], ahora), /al menos un cambio/);
  assert.throws(() => actoDeComposicion(info, [entra("M1")], ahora), /M1 ya está en el órgano/);
  assert.throws(() => actoDeComposicion(info, [{ sale: "M9" }], ahora), /M9 no está en la composición/);
  assert.throws(() => actoDeComposicion(info, [{ sale: "M3" }, { cambia: "M3", cargo: "tesoreria", voto: true }], ahora), /M3 está más de una vez/);
  assert.throws(() => actoDeComposicion(info, [entra("M4", { cargo: "tesorera" })], ahora), /«tesorera» no es un cargo de las reglas/);
  assert.throws(() => actoDeComposicion(info, [entra("M4", { credencial: deM1 })], ahora), /la passkey de M4 ya está activa/);
  assert.throws(() => actoDeComposicion(info, [entra("M4", { credencial: { ...nueva, alg: "EdDSA" } })], ahora), /EdDSA, que esta instancia no acepta/);
  assert.throws(() => actoDeComposicion(info, [{ cambia: "M3", cargo: "tesoreria", voto: true }], ahora), /no cambia ni su cargo ni su voto/);
  assert.throws(() => actoDeComposicion(info, [{ sale: "M2" }], ahora), /no quedaría nadie con el cargo «secretaria»/);
  // Una vacante se cubre con la salida y la entrada en el mismo acto.
  assert.equal(actoDeComposicion(info, [{ sale: "M2" }, entra("M4", { cargo: "secretaria" })], ahora).cambios.length, 2);
  assert.throws(() => actoDeComposicion({ ...info, registro_organo: null }, [{ sale: "M3" }], ahora), /no está constituido/);
  // La rotación: solo si la instancia tiene una clave que el órgano no ha autorizado.
  assert.equal(claveNuevaSinFirmar(info), true);
  assert.throws(() => actoDeRotacion(info, "porque sí", ahora), /elige el motivo/);
  const { info: rotada } = infoDeV4(6);
  assert.equal(claveNuevaSinFirmar(rotada), false);
  assert.throws(() => actoDeRotacion(rotada, "rotacion", ahora), /no hay nada que rotar/);
  assert.equal(claveNuevaSinFirmar({ ...info, clave_vigente: null }), false);
  assert.throws(() => leerPaquete(JSON.stringify({ ...registro.entradas[1].contenido.acto, cambios: [{ entra: "M4" }] }), "junta_de_prueba"), /no se pueden leer/);
});

test("el cambio de composición y la rotación, en una frase, en lo nuevo del registro y en los rechazos", () => {
  const { registro } = infoDeV4(0);
  const cambio = registro.entradas[3].contenido.acto;
  const rotacion = registro.entradas[6].contenido.acto;
  assert.deepEqual(resumenDeActo(cambio).slice(0, 2), [
    "Cambia la composición del órgano «junta_de_prueba»: sale M2; entra M5 (secretaria).",
    "Lo firman M5, que entra, con su passkey nueva, y al final quien da fe.",
  ]);
  assert.match(resumenDeActo(rotacion)[0], /^La instancia firma los recibos del órgano «junta_de_prueba» con una clave nueva: ML-DSA-87 [0-9a-f]{64}\.$/);
  assert.match(resumenDeActo(rotacion)[1], /^Motivo: rotación ordinaria\./);
  assert.match(resumenDeActo({ ...rotacion, motivo: "compromiso" })[1], /piden atención/);
  const lineas = novedadesDelRegistro(registro, 0).lineas;
  assert.match(lineas[0], /^Entrada 1, .*: cambió la composición del órgano: sale M3; entra M4 \(tesoreria\), y M2 dio fe\.$/);
  assert.match(lineas[5], /^Entrada 6, .*: la instancia firma los recibos con una clave nueva \([0-9a-f]{12}…\), por rotación ordinaria, con la firma de M5\.$/);
  assert.match(mensajeDeRechazo(422, { fallos: ["registro del órgano, entrada 3 (composicion): M3 ya está o estuvo en el órgano"] }), /^M3 ya está o estuvo en el órgano: quien vuelve entra con otro seudónimo\.$/);
  assert.match(mensajeDeRechazo(422, { fallos: ["x: después del cambio no queda ningún miembro con el cargo que da fe (secretaria)"] }), /no quedaría nadie/);
  assert.match(mensajeDeRechazo(422, { fallos: ["x: falta la firma de M4, que entra, en su sitio"] }), /^Falta la firma de M4, que entra/);
  assert.match(mensajeDeRechazo(422, { fallos: ["x: firma de M4 con la credencial nueva: no vale"] }), /^La firma de M4 no es de su passkey nueva/);
  assert.match(mensajeDeRechazo(422, { fallos: ["la clave nueva no es la clave actual de esta instancia (id ab): la instancia no podría firmar con ella"] }), /vuelve a cargar la página/);
});

/**
 * Lo que daría `GET /v1/organos/junta_de_prueba` en V18 con el registro del
 * órgano hasta su entrada `k`, con los votantes invitados (D72).
 */
function infoDeV18(k) {
  const registro = exportacion("v18-organo.json");
  const { info } = infoDeV1();
  let invitados = [];
  for (const e of registro.entradas.slice(1, k + 1)) {
    const a = e.contenido?.acto;
    if (e.cabecera.tipo === "alta_credencial") invitados.find((m) => m.miembro === a.miembro)?.credenciales.push(a.credencial);
    if (e.cabecera.tipo !== "invitados") continue;
    for (const c of a.cambios) {
      if (c.invita) invitados.push({ miembro: c.invita, credenciales: [c.credencial] });
      if (c.retira) invitados = invitados.filter((m) => m.miembro !== c.retira);
    }
  }
  info.registro_organo = {
    n: k,
    cabeza: hashEntrada(JSON.stringify(registro.entradas[k].cabecera)),
    composicion: structuredClone(registro.entradas[0].contenido.acto.composicion),
    ...(invitados.length ? { invitados: structuredClone(invitados) } : {}),
  };
  info.reglas.credenciales = { da_fe: "secretaria" };
  info.reglas.invitados = { tipos_de_asunto: ["acuerdo"], anade: "presidencia", maximo: 2 };
  return { registro, info };
}

test("arma las invitaciones de V18 igual que el script de referencia, con las firmas en su orden (D72)", () => {
  const { registro } = infoDeV18(0);
  let comprobados = 0;
  registro.entradas.forEach((e, n) => {
    if (e.cabecera.tipo !== "invitados") return;
    const { acto, firmas } = e.contenido;
    const { info } = infoDeV18(n - 1);
    const armado = actoDeInvitados(info, acto.cambios, new Date(acto.fecha));
    assert.deepEqual(armado, acto, `entrada ${n}`);
    for (const f of firmas) {
      const clientData = JSON.parse(Buffer.from(f.firma.client_data_json, "base64url").toString("utf8"));
      assert.equal(huellaDe(nucleo, armado).challenge, clientData.challenge, `entrada ${n}, firma de ${f.miembro}`);
    }
    // Se firme en el orden que se firme, el paquete queda como en el registro.
    let paquete = leerPaquete(JSON.stringify(armado), "junta_de_prueba");
    for (const f of [...firmas].reverse()) {
      paquete = ponerFirma(paquete, aQuienesInvita(acto).includes(f.miembro) ? `invita:${f.miembro}` : "da_fe", f.miembro, f.firma);
    }
    assert.deepEqual(paquete, { acto, firmas }, `entrada ${n}`);
    assert.deepEqual(papelesQueFaltan(paquete), []);
    assert.deepEqual(leerPaquete(enlaceDe("https://votaciones.example", "junta_de_prueba", "paquete", paquete), "junta_de_prueba"), paquete);
    comprobados++;
  });
  assert.ok(comprobados >= 1);
});

test("quién firma una invitación y una retirada, y con qué passkeys (D72)", () => {
  const { registro, info } = infoDeV18(0);
  const acto = registro.entradas.find((e) => e.cabecera.tipo === "invitados").contenido.acto;
  const paquete = { acto, firmas: [] };
  assert.deepEqual(aQuienesInvita(acto), ["I1", "I2"]);
  assert.deepEqual(papelesQueFaltan(paquete), ["invita:I1", "invita:I2", "da_fe"]);
  assert.equal(nombreDePapel("invita:I1"), "como I1, votante invitado, con su passkey nueva");
  // La persona invitada firma sin sesión, con su passkey nueva.
  assert.deepEqual(papelesPosibles(paquete, null, ""), ["invita:I1", "invita:I2"]);
  assert.deepEqual(firmanteDe(paquete, "invita:I1", null, ""), { miembro: "I1", passkeys: [acto.cambios[0].credencial.id] });
  assert.throws(() => firmanteDe(paquete, "invita:I9", null, ""), /no invita a I9/);
  assert.throws(() => firmanteDe(paquete, "entra:I1", null, ""), /I1 no entra en este acto/);
  assert.ok(papelesPosibles(paquete, info, "M2").includes("da_fe"));
  assert.ok(!papelesPosibles(paquete, info, "M1").includes("da_fe"));
  // Retirar una invitación lo firma solo quien da fe.
  const { info: conInvitados } = infoDeV18(1);
  const retirada = actoDeInvitados(conInvitados, [{ retira: "I2" }], new Date(acto.fecha));
  assert.deepEqual(papelesQueFaltan({ acto: retirada, firmas: [] }), ["da_fe"]);
  assert.match(resumenDeActo(retirada)[0], /se retira la invitación de I2\.$/);
  assert.match(resumenDeActo(retirada).join(" "), /sigue en los asuntos abiertos/);
  assert.match(resumenDeActo(acto)[1], /^Lo firman I1, I2, con su passkey nueva, y al final quien da fe\.$/);
  assert.match(novedadesDelRegistro(registro, 0).lineas[0], /: votantes invitados: se invita a I1; se invita a I2, y M2 dio fe\.$/);
});

test("no prepara una invitación que el registro del órgano no admite (D72)", () => {
  const { registro, info } = infoDeV18(0);
  const ahora = new Date("2026-03-01T11:00:00Z");
  const [{ credencial: deI1 }, { credencial: deI2 }] = registro.entradas.find((e) => e.cabecera.tipo === "invitados").contenido.acto.cambios;
  const invita = (m, credencial = deI1) => ({ invita: m, credencial });
  const deM1 = info.registro_organo.composicion[0].credenciales[0];
  assert.throws(() => actoDeInvitados(info, [], ahora), /al menos una invitación/);
  assert.throws(() => actoDeInvitados(info, [invita("M1")], ahora), /M1 ya es miembro/);
  assert.throws(() => actoDeInvitados(info, [invita("I1", deM1)], ahora), /la passkey de I1 ya está activa/);
  assert.throws(() => actoDeInvitados(info, [invita("I1"), invita("I2")], ahora), /la passkey de I2 ya está activa/);
  assert.throws(() => actoDeInvitados(info, [invita("I1"), invita("I1", deI2)], ahora), /I1 está más de una vez/);
  assert.throws(() => actoDeInvitados(info, [invita("I1", { ...deI1, alg: "EdDSA" })], ahora), /EdDSA, que esta instancia no acepta/);
  assert.throws(() => actoDeInvitados(info, [{ retira: "I1" }], ahora), /I1 no está entre los votantes invitados/);
  assert.throws(() => actoDeInvitados({ ...info, registro_organo: null }, [invita("I1")], ahora), /no está constituido/);
  const { info: conInvitados } = infoDeV18(1);
  assert.throws(() => actoDeInvitados(conInvitados, [invita("I1")], ahora), /I1 ya está entre los votantes invitados/);
  // Sin la opción en las reglas no se invita, pero se retira.
  const sinOpcion = { ...conInvitados, reglas: { ...conInvitados.reglas, invitados: null } };
  const nueva = { ...deI1, id: "otra" };
  assert.throws(() => actoDeInvitados(sinOpcion, [invita("I3", nueva)], ahora), /no admiten votantes invitados/);
  assert.equal(actoDeInvitados(sinOpcion, [{ retira: "I1" }], ahora).cambios.length, 1);
  // Otra passkey de un invitado; y un invitado no entra como miembro con su seudónimo.
  assert.equal(actoDeAlta(conInvitados, "I1", nueva, ahora).miembro, "I1");
  assert.throws(() => actoDeAlta(conInvitados, "M1", deI2, ahora), /ya es de I2/);
  assert.throws(() => actoDeAlta(conInvitados, "I9", nueva, ahora), /I9 no está en la composición del órgano ni entre sus votantes invitados/);
  const entra = { cargo: "tesoreria", voto: true };
  assert.throws(() => actoDeComposicion(conInvitados, [{ entra: "I1", ...entra, credencial: nueva }], ahora), /I1 es un votante invitado/);
  assert.throws(() => actoDeComposicion(conInvitados, [{ entra: "M4", ...entra, credencial: deI1 }], ahora), /la passkey de M4 ya está activa/);
  const acto = registro.entradas.find((e) => e.cabecera.tipo === "invitados").contenido.acto;
  assert.throws(() => leerPaquete(JSON.stringify({ ...acto, cambios: [{ invita: "I1" }] }), "junta_de_prueba"), /no se pueden leer/);
});

test("el formulario da la apertura de V18, con su votante invitado copiado del registro del órgano (D72)", () => {
  const { registro, info } = infoDeV18(1);
  const apertura = exportacion("v18-a1.json").entradas[0].contenido.acto;
  info.reglas.fichero = apertura.reglas.fichero;
  info.reglas.version_esquema = apertura.reglas.version_esquema;
  info.reglas.convocatoria = { formas: ["telematica"] };
  const f = {
    asunto: apertura.asunto,
    titulo: apertura.asunto_detalle.titulo,
    tipoDeAsunto: "acuerdo",
    modalidad: "sesion",
    deliberacionHasta: null,
    votacionHasta: null,
    abre: "M1",
    invitados: ["I1"],
  };
  const fecha = new Date(apertura.fecha);
  const arma = (/** @type {any} */ cambios = {}, /** @type {any} */ deInfo = info) =>
    aperturaDesdeFormulario({ ...f, ...cambios }, deInfo, apertura.reglas.sha256, fecha);
  const armada = arma();
  assert.deepEqual(armada, { ...apertura, deliberacion: { herramienta: "manual", hilo: null } });
  assert.match(resumenDeActo(armada).join("\n"), /Votantes invitados: I1\. No es miembro del órgano: vota solo en este asunto\./);
  // Sin nadie marcado, la apertura no lleva el campo.
  assert.equal("invitados" in arma({ invitados: [] }), false);
  assert.equal("invitados" in arma({ invitados: undefined }), false);

  assert.throws(() => arma({ abre: "M2" }), /quien tiene el cargo «presidencia»/);
  assert.throws(() => arma({ tipoDeAsunto: "estatutos" }), /este tipo de asunto no admite votantes invitados/);
  assert.throws(() => arma({ invitados: ["I9"] }), /I9 no está entre los votantes invitados/);
  const conUno = structuredClone(info);
  conUno.reglas.invitados.maximo = 1;
  assert.throws(() => arma({ invitados: ["I1", "I2"] }, conUno), /admiten un votante invitado como máximo/);

  // Lo que se enseña al abrir: quién se puede añadir, y por qué no los demás.
  assert.deepEqual(invitadosParaAbrir(info, registro, "acuerdo", "M1"), {
    maximo: 2,
    motivo: null,
    lista: [{ miembro: "I1", motivo: null }, { miembro: "I2", motivo: null }],
  });
  assert.equal(invitadosParaAbrir(info, registro, "estatutos", "M1"), null);
  assert.equal(invitadosParaAbrir(infoDeV18(0).info, registro, "acuerdo", "M1"), null);
  assert.equal(invitadosParaAbrir({ ...info, reglas: { ...info.reglas, invitados: null } }, registro, "acuerdo", "M1"), null);
  assert.match(invitadosParaAbrir(info, registro, "acuerdo", "M2").motivo, /«presidencia»/);
  // Si quien abre dio fe de una passkey suya, no le puede añadir.
  const cambiada = structuredClone(info);
  cambiada.reglas.invitados.anade = "secretaria";
  assert.match(invitadosParaAbrir(cambiada, registro, "acuerdo", "M2").lista[0].motivo, /^M2 dio fe de una passkey suya/);
  // Sin el registro del órgano, decide la instancia.
  assert.equal(invitadosParaAbrir(cambiada, null, "acuerdo", "M2").lista[0].motivo, null);
  // Sin ninguna passkey activa no podría votar.
  const sinPasskey = structuredClone(info);
  sinPasskey.registro_organo.invitados[0].credenciales = [];
  assert.equal(invitadosParaAbrir(sinPasskey, registro, "acuerdo", "M1").lista[0].motivo, "no tiene ninguna passkey activa");
});

test("las passkeys de un votante invitado en el asunto, con su alta y su baja (V18, D72)", () => {
  const exp = exportacion("v18-a1.json");
  const [suya] = exp.entradas[0].contenido.acto.invitados[0].credenciales;
  assert.deepEqual(passkeysEnElAsunto({ ...exp, entradas: exp.entradas.slice(0, 3) }, "I1"), [suya.id]);
  const nueva = exp.entradas[3].contenido.acto.credencial.id;
  assert.deepEqual(passkeysEnElAsunto(exp, "I1"), [nueva]);
  assert.throws(() => passkeysEnElAsunto(exp, "I2"), /I2 no está en el censo/);
});

test("lo que le toca a un votante invitado (D72)", () => {
  const datos = { miembro: "I1", cargo: null, vota: true, operador: false, constituido: true, faltaMiFirma: false };
  const lineas = loQueTeToca({ ...datos, invitado: ["A-1"] });
  assert.match(lineas[0], /^Eres votante invitado: .*\(A-1\)/);
  assert.match(lineas.join("\n"), /No puedes oponerte al procedimiento, delegar tu voto ni firmar el acta/);
  assert.match(lineas.join("\n"), /antes de que se cierre el asunto/);
  assert.equal(lineas.some((l) => /constitución/.test(l)), false);
  // Quien además salió del órgano, con la misma passkey, ve las dos cosas.
  assert.equal(loQueTeToca({ ...datos, invitado: ["A-1"], salio: ["A-2"] }).some((l) => /^Ya no estás en el órgano/.test(l)), true);
});

test("los rechazos de una invitación, en palabras sencillas (D72, D74)", () => {
  const de = (fallo) => mensajeDeRechazo(422, { fallos: [fallo] });
  assert.match(de("no se puede invitar a I1: las reglas del órgano no admiten votantes invitados"), /^No se puede invitar a I1/);
  assert.match(de("x: I2 ya está o estuvo en el órgano o entre sus invitados"), /^I2 .* tiene que usar otro seudónimo\.$/);
  assert.match(de("x: la credencial de I1 ya está activa"), /^La passkey de I1 ya está activa/);
  assert.match(de("x: falta la firma de I1, a quien invita, en su sitio"), /^Falta la firma de I1/);
  assert.match(de("x: I2 no está entre los invitados"), /^I2 ya no está/);
  assert.match(
    de("M2 abrió el asunto A-1, que lleva a I1 como votante invitado, y no puede dar fe de otra credencial suya mientras esté abierto: da fe otro miembro con el cargo, o se espera al cierre"),
    /^M2 abrió el asunto A-1, en el que I1 es votante invitado/,
  );
  assert.match(de("la credencial es la de M3 en el asunto A-1, que sigue abierto, y I1 también está en él: usa otra, o espera al cierre"), /^Esa passkey es la de M3 en el asunto A-1/);
  assert.match(de("la credencial ya está activa en el órgano, o tiene el id o la clave de otra que lo está (M3, I1)"), /hay que crear otra/);
  assert.match(de("paso 9: M1 abre el asunto y dio fe de una credencial de I1, votante invitado"), /^M1 dio fe de una passkey de I1, y por eso no puede abrir/);
  assert.match(
    mensajeDeRechazo(409, { error: "la apertura lleva votantes invitados y cita una posición del registro del órgano junta_de_prueba anterior a un cambio de sus personas o de sus credenciales: vuelve a prepararla" }),
    /^Han cambiado las personas del órgano/,
  );
});

test("el cargo que da fe es el del registro del órgano (D51)", () => {
  const { info } = infoDeV4(0);
  // Sin da_fe_vigente (una instancia anterior), el de las reglas.
  assert.equal(cargoQueDaFe(info), "secretaria");
  // Las reglas ya dicen la Presidencia, pero el registro sigue con la Secretaría.
  const enTransicion = { ...info, reglas: { ...info.reglas, credenciales: { da_fe: "presidencia" } }, da_fe_vigente: "secretaria" };
  assert.equal(cargoQueDaFe(enTransicion), "secretaria");
  // El cambio de V7: lo firma quien da fe hasta entonces, M2.
  const registro = exportacion("v7-organo.json");
  const cambio = registro.entradas[2].contenido.acto;
  assert.equal(cambiosLegibles(cambio.cambios), "el cargo que da fe pasa de «secretaria» a «presidencia»");
  const paquete = leerPaquete(JSON.stringify({ acto: cambio, firmas: [] }), "junta_de_prueba");
  assert.deepEqual(papelesQueFaltan(paquete), ["da_fe"]);
  assert.deepEqual(papelesPosibles(paquete, enTransicion, "M2"), ["da_fe"]);
  assert.deepEqual(papelesPosibles(paquete, enTransicion, "M1"), []);
  // Registrado el cambio, da fe la Presidencia (M1).
  const despues = { ...enTransicion, da_fe_vigente: "presidencia" };
  const alta = { acto: registro.entradas[3].contenido.acto, firmas: [] };
  assert.ok(papelesPosibles(alta, despues, "M1").includes("da_fe"));
  assert.ok(!papelesPosibles(alta, despues, "M2").includes("da_fe"));
  // «Lo que te toca» sigue el cargo del registro, no el de las reglas del asunto.
  const base = { miembro: "M2", cargo: "secretaria", vota: true, operador: false, reglas: REGLAS_CON_ACTA, constituido: true, faltaMiFirma: false };
  assert.match(loQueTeToca(base).join("\n"), /Dar fe de las passkeys/);
  assert.doesNotMatch(loQueTeToca({ ...base, daFe: "presidencia" }).join("\n"), /Dar fe de las passkeys/);
  assert.match(loQueTeToca({ ...base, miembro: "M1", cargo: "presidencia", daFe: "presidencia" }).join("\n"), /Dar fe de las passkeys/);
  // Los rechazos de la instancia, en palabras sencillas.
  assert.match(
    mensajeDeRechazo(409, { error: "el cargo que da fe en el registro del órgano junta_de_prueba es secretaria, y en la configuración es presidencia: no se abre ningún asunto hasta que quien tiene el cargo secretaria registre el cambio (D51)" }),
    /^Las reglas de la instancia dicen que da fe el cargo «presidencia», y en el registro del órgano lo hace «secretaria»/,
  );
  assert.match(
    mensajeDeRechazo(422, { fallos: ["el cargo nuevo que da fe (tesoreria) no es el de la configuración de esta instancia (presidencia): la instancia no podría comprobar lo que firme"] }),
    /^El cargo nuevo que da fe no es el que tienen las reglas de la instancia/,
  );
  assert.match(
    mensajeDeRechazo(422, { fallos: ["el cargo que da fe en el registro del órgano es secretaria, no tesoreria"] }),
    /^Hoy da fe el cargo «secretaria», no «tesoreria»/,
  );
});

/**
 * Lo que daría `GET /v1/organos/junta_de_prueba` en V7 justo antes del cambio
 * del cargo que da fe (entrada 2): la composición de la constitución, las
 * reglas de la instancia ya con la Presidencia y el registro con la
 * Secretaría (D51).
 */
function infoDeV7AntesDelCambio() {
  const registro = exportacion("v7-organo.json");
  const constitucion = registro.entradas[0].contenido.acto;
  const { info } = infoDeV1();
  info.registro_organo = {
    n: 1,
    cabeza: hashEntrada(JSON.stringify(registro.entradas[1].cabecera)),
    composicion: structuredClone(constitucion.composicion),
  };
  info.clave_instancia = constitucion.clave_instancia;
  info.reglas.credenciales = { da_fe: "presidencia" };
  info.da_fe_vigente = "secretaria";
  return { registro, info };
}

test("arma el cambio del cargo que da fe de V7 igual que el script de referencia (D51)", () => {
  const { registro, info } = infoDeV7AntesDelCambio();
  const { acto, firmas } = registro.entradas[2].contenido;
  assert.equal(cargoQueDaFePorRegistrar(info), "presidencia");
  const armado = actoDeComposicion(info, [{ da_fe: "presidencia", antes: "secretaria" }], new Date(acto.fecha));
  assert.deepEqual(armado, acto);
  // La huella es la que firmó M2, que daba fe hasta entonces.
  const clientData = JSON.parse(Buffer.from(firmas[0].firma.client_data_json, "base64url").toString("utf8"));
  assert.equal(huellaDe(nucleo, armado).challenge, clientData.challenge);
  let paquete = leerPaquete(enlaceDe("https://votaciones.example", "junta_de_prueba", "paquete", { acto: armado, firmas: [] }), "junta_de_prueba");
  assert.deepEqual(papelesPosibles(paquete, info, "M2"), ["da_fe"]);
  assert.deepEqual(papelesPosibles(paquete, info, "M1"), []);
  paquete = ponerFirma(paquete, "da_fe", "M2", firmas[0].firma);
  assert.deepEqual(paquete, { acto, firmas });
  assert.deepEqual(papelesQueFaltan(paquete), []);
});

test("no prepara un cambio del cargo que da fe que la instancia rechazaría (D51)", () => {
  const { info } = infoDeV7AntesDelCambio();
  const ahora = new Date("2026-03-04T11:00:00Z");
  const cambio = { da_fe: "presidencia", antes: "secretaria" };
  // Solo hay algo que registrar si las reglas de la instancia dicen otro cargo.
  assert.equal(cargoQueDaFePorRegistrar({ ...info, da_fe_vigente: "presidencia" }), null);
  assert.equal(cargoQueDaFePorRegistrar({ ...info, da_fe_vigente: null }), null);
  assert.equal(cargoQueDaFePorRegistrar({ ...info, registro_organo: null }), null);
  assert.equal(cargoQueDaFePorRegistrar(null), null);
  assert.throws(() => actoDeComposicion({ ...info, da_fe_vigente: "presidencia" }, [cambio], ahora), /ya dicen que da fe el cargo «presidencia»: no hay nada que registrar/);
  assert.throws(() => actoDeComposicion(info, [{ ...cambio, antes: "tesoreria" }], ahora), /hoy da fe el cargo «secretaria», no «tesoreria»/);
  assert.throws(() => actoDeComposicion(info, [{ ...cambio, da_fe: "tesoreria" }], ahora), /tiene que ser el de las reglas de la instancia, «presidencia»/);
  assert.throws(() => actoDeComposicion(info, [cambio, cambio], ahora), /solo cambia una vez/);
  const sinCargo = { ...info, reglas: { ...info.reglas, credenciales: { da_fe: "vicepresidencia" }, cargos: [...info.reglas.cargos, "vicepresidencia"] } };
  const aVice = { da_fe: "vicepresidencia", antes: "secretaria" };
  // Nadie tiene el cargo nuevo: en el mismo cambio, alguien pasa a él.
  assert.throws(() => actoDeComposicion(sinCargo, [aVice], ahora), /no quedaría nadie con el cargo «vicepresidencia»/);
  const conCargo = actoDeComposicion(sinCargo, [{ cambia: "M3", cargo: "vicepresidencia", voto: true }, aVice], ahora);
  assert.deepEqual(conCargo.cambios, [{ cambia: "M3", cargo: "vicepresidencia", voto: true }, aVice]);
  assert.equal(cambiosLegibles(conCargo.cambios), "M3 pasa a vicepresidencia, con voto; el cargo que da fe pasa de «secretaria» a «vicepresidencia»");
  // Un cargo que no está en las reglas no vale.
  assert.throws(() => actoDeComposicion({ ...sinCargo, reglas: { ...sinCargo.reglas, cargos: info.reglas.cargos } }, [aVice], ahora), /«vicepresidencia» no es un cargo de las reglas/);
  // Sin el cambio, el órgano sigue necesitando a alguien con el cargo vigente.
  assert.throws(() => actoDeComposicion(info, [{ sale: "M2" }], ahora), /no quedaría nadie con el cargo «secretaria»/);
  // Con el cambio, quien daba fe puede salir en el mismo acto: firma al final y entrega el puesto.
  assert.deepEqual(actoDeComposicion(info, [cambio, { sale: "M2" }], ahora).cambios, [cambio, { sale: "M2" }]);
});

test("lo que le toca a quien da fe y a quien opera mientras falta registrar el cambio del cargo que da fe (D51)", () => {
  const base = { miembro: "M2", cargo: "secretaria", vota: true, operador: false, reglas: REGLAS_CON_ACTA, constituido: true, faltaMiFirma: false, daFe: "secretaria" };
  assert.doesNotMatch(loQueTeToca(base).join("\n"), /registres el cambio/);
  const conCambio = loQueTeToca({ ...base, daFeNuevo: "presidencia" }).join("\n");
  assert.match(conCambio, /Dar fe de las passkeys/);
  assert.match(conCambio, /dicen ahora que da fe el cargo «presidencia»\. Hasta que registres el cambio, no se abre ningún asunto/);
  // A otro miembro no le toca.
  assert.doesNotMatch(loQueTeToca({ ...base, miembro: "M1", cargo: "presidencia", daFeNuevo: "presidencia" }).join("\n"), /registres el cambio/);
  // Quien opera sabe por qué no se abren asuntos.
  const opera = loQueTeToca({ ...base, miembro: "", cargo: null, operador: true, daFeNuevo: "presidencia" }).join("\n");
  assert.match(opera, /da fe el cargo «presidencia», y el registro del órgano sigue con «secretaria»\. No se abre ningún asunto/);
  assert.doesNotMatch(loQueTeToca({ ...base, miembro: "", cargo: null, operador: true }).join("\n"), /sigue con/);
});

test("lo que le toca a quien sale del órgano y a quien da fe con una clave nueva", () => {
  const base = { miembro: "M2", cargo: "secretaria", vota: true, operador: false, reglas: REGLAS_CON_ACTA, constituido: true, faltaMiFirma: false };
  const salio = loQueTeToca({ ...base, salio: ["A-1", "A-2"] });
  assert.match(salio[0], /^Ya no estás en el órgano\. Sigues en el censo de los asuntos que estaban abiertos cuando saliste \(A-1, A-2\)/);
  assert.match(salio.join("\n"), /levantas el acta/);
  assert.doesNotMatch(salio.join("\n"), /Dar fe/);
  assert.match(loQueTeToca({ ...base, claveNueva: true }).join("\n"), /firma la rotación/);
  assert.doesNotMatch(loQueTeToca(base).join("\n"), /rotación/);
  assert.doesNotMatch(loQueTeToca({ ...base, cargo: "tesoreria", claveNueva: true }).join("\n"), /rotación/);
});

// ---------------------------------------------------------------------------
// La sesión desde la página (#31): la convocatoria y lo que se ofrece a quien
// convoca en cada momento.

/** Las reglas de V2 con la convocatoria, como las da la instancia. */
const REGLAS_CON_SESION = {
  ...REGLAS_CON_ACTA,
  convocatoria: {
    quien_convoca: ["presidencia"],
    antelacion_minima: "PT72H",
    segunda: null,
    canales: ["plataforma", "correo_electronico"],
    formas: ["telematica"],
  },
};
const infoConSesion = (reglas = REGLAS_CON_SESION) => ({ ...infoDeV1().info, reglas });

/** La convocatoria de V2 (entrada 4) y el formulario que la da. */
function convocatoriaDeV2() {
  const acto = exportacion("v2-a1.json").entradas[4].contenido.acto;
  const formulario = { forma: acto.forma, primera: new Date(acto.primera), segunda: null, canales: [...acto.canales].reverse() };
  return { acto, formulario, ahora: new Date(acto.fecha) };
}

test("el formulario da la convocatoria de V2 igual que el script de referencia, con la huella que firmó", () => {
  const { acto, formulario, ahora } = convocatoriaDeV2();
  const exp = exportacion("v2-a1.json");
  const antes = hasta("v2-a1.json", 4);
  assert.equal(enSesion(hasta("v2-a1.json", 3)), false);
  assert.equal(enSesion(antes), true);
  const armado = convocatoriaDesdeFormulario(formulario, antes, nucleo, infoConSesion(), "M1", ahora);
  // Los canales van en el orden de las reglas, aunque se marquen en otro.
  assert.deepEqual(armado, acto);
  const clientData = JSON.parse(Buffer.from(exp.entradas[4].contenido.firma.client_data_json, "base64url").toString("utf8"));
  assert.equal(huellaDe(nucleo, armado).challenge, clientData.challenge);
  assert.match(resumenDeActo(armado).join("\n"), /M1 convoca la sesión telemática[^]*Primera convocatoria: [^]*2026-03-06T18:00:00Z[^]*correo electrónico/);
});

test("el formulario no prepara una convocatoria que las reglas o el asunto no admiten", () => {
  const { formulario, ahora } = convocatoriaDeV2();
  const antes = hasta("v2-a1.json", 4);
  const con = (cambios, { exp = antes, info = infoConSesion(), yo = "M1", cuando = ahora } = {}) =>
    convocatoriaDesdeFormulario({ ...formulario, ...cambios }, exp, nucleo, info, yo, cuando);
  assert.throws(() => con({}, { exp: hasta("v2-a1.json", 3) }), /no está en sesión/);
  // Volver a convocar (#34): antes de abrir la votación, sí; con la votación
  // abierta, con el cierre o con el acta, no.
  assert.equal(con({}, { exp: hasta("v2-a1.json", 7) }).tipo, "convocatoria");
  assert.throws(() => con({}, { exp: hasta("v2-a1.json", 8) }), /votación de la sesión está abierta/);
  assert.throws(() => con({}, { exp: hasta("v2-a1.json", 11) }), /ya está cerrada/);
  assert.throws(() => con({}, { exp: hasta("v2-a1.json", 14) }), /ya tiene acta/);
  assert.throws(() => con({}, { yo: "M2" }), /convoca presidencia/);
  assert.throws(() => con({}, { yo: "M9" }), /censo/);
  assert.throws(() => con({ forma: "presencial" }), /forma/);
  // 72 horas de antelación: con una hora menos, no.
  assert.throws(() => con({}, { cuando: new Date(formulario.primera.getTime() - 71 * 3600 * 1000) }), /menos antelación[^]*3 días/);
  assert.throws(() => con({ segunda: new Date(formulario.primera.getTime() + 3600 * 1000) }), /no tienen segunda convocatoria/);
  const conSegunda = infoConSesion({ ...REGLAS_CON_SESION, convocatoria: { ...REGLAS_CON_SESION.convocatoria, segunda: "PT1H" } });
  assert.throws(() => con({ segunda: new Date(formulario.primera.getTime() + 1800 * 1000) }, { info: conSegunda }), /1 hora después/);
  const segunda = con({ segunda: new Date(formulario.primera.getTime() + 3600 * 1000) }, { info: conSegunda });
  assert.equal(segunda.segunda, "2026-03-06T19:00:00Z");
  assert.throws(() => con({ canales: [] }), /canales/);
  assert.throws(() => con({ canales: ["correo_postal"] }), /correo_postal/);
  assert.throws(() => con({}, { info: infoDeV1().info }), /no da las reglas de la convocatoria/);
});

test("lo que se ofrece en la sesión a quien convoca, en cada momento de V2", () => {
  const sesion = (n, yo = "M1", cargo = "presidencia", ahora = "2026-03-06T18:05:00Z") =>
    laSesion(hasta("v2-a1.json", n), yo, cargo, REGLAS_CON_SESION, new Date(ahora));
  const nada = { convocar: false, reconvocar: false, abrir: [], cerrar: false, terminar: [], desde: null };
  // Por escrito, nada; al pasar a sesión, convocar, solo a quien convoca.
  assert.deepEqual(sesion(3), nada);
  assert.deepEqual(sesion(4), { ...nada, convocar: true });
  assert.deepEqual(sesion(4, "M2", "secretaria"), nada);
  // Convocada: antes de la hora, cuándo; después, abrir; y, hasta abrir la
  // votación, volver a convocar (#34). A los demás, nada.
  assert.deepEqual(sesion(5, "M1", "presidencia", "2026-03-05T10:00:00Z"), { ...nada, reconvocar: true, desde: "2026-03-06T18:00:00Z" });
  assert.deepEqual(sesion(7), { ...nada, reconvocar: true, abrir: ["primera"] });
  assert.deepEqual(sesion(7, "M2", "secretaria"), nada);
  // Con la votación abierta, cerrar; con el cierre, nada más.
  assert.deepEqual(sesion(8), { ...nada, cerrar: true });
  assert.deepEqual(sesion(11), nada);
  assert.deepEqual(sesion(14), nada);
  // Un empate con «repetir» deja abrir la ronda siguiente (R6).
  const repetir = hasta("v2-a1.json", 11);
  repetir.entradas[10] = structuredClone(repetir.entradas[10]);
  repetir.entradas[10].contenido.resultado = "repetir";
  assert.deepEqual(laSesion(repetir, "M1", "presidencia", REGLAS_CON_SESION, new Date("2026-03-06T18:40:00Z")), {
    ...nada,
    reconvocar: true,
    abrir: ["primera"],
  });
  // Otro cargo que convoca vuelve a convocar, aunque no abra ni cierre: eso es
  // de quien firmó la última convocatoria.
  const dosCargos = { ...REGLAS_CON_SESION, convocatoria: { ...REGLAS_CON_SESION.convocatoria, quien_convoca: ["presidencia", "secretaria"] } };
  assert.deepEqual(laSesion(hasta("v2-a1.json", 7), "M2", "secretaria", dosCargos, new Date("2026-03-06T18:05:00Z")), { ...nada, reconvocar: true });
  assert.deepEqual(laSesion(hasta("v2-a1.json", 8), "M2", "secretaria", dosCargos, new Date("2026-03-06T18:05:00Z")), nada);
  // Quien no está en las reglas de la convocatoria no convoca.
  assert.equal(convocaElCargo("presidencia", REGLAS_CON_SESION), true);
  assert.equal(convocaElCargo("tesoreria", REGLAS_CON_SESION), false);
  assert.equal(convocaElCargo("presidencia", REGLAS_CON_ACTA), false);
});

test("en sesión, un asunto que no se vota lo termina quien convocó, en la convocatoria cuya hora ha llegado (D46)", () => {
  const exp = hasta("v5-a1.json", 2);
  exp.entradas.push({ cabecera: { tipo: "oposicion" }, contenido: {} });
  exp.entradas.push({ cabecera: { tipo: "fin_procedimiento_escrito" }, contenido: { efecto: "pasa_a_sesion" } });
  const nada = { convocar: false, reconvocar: false, abrir: [], cerrar: false, terminar: [], desde: null };
  const sesion = (yo, ahora) => laSesion(exp, yo, yo === "M1" ? "presidencia" : "tesoreria", REGLAS_CON_SESION, new Date(ahora));
  assert.deepEqual(sesion("M1", "2026-03-06T18:05:00Z"), { ...nada, convocar: true });
  exp.entradas.push({
    cabecera: { tipo: "convocatoria" },
    contenido: { acto: { tipo: "convocatoria", miembro: "M1", primera: "2026-03-06T18:00:00Z", segunda: "2026-03-06T19:00:00Z" } },
  });
  assert.deepEqual(sesion("M1", "2026-03-06T17:00:00Z"), { ...nada, reconvocar: true, desde: "2026-03-06T18:00:00Z" });
  assert.deepEqual(sesion("M1", "2026-03-06T18:05:00Z"), { ...nada, reconvocar: true, terminar: ["primera"] });
  assert.deepEqual(sesion("M1", "2026-03-06T19:05:00Z"), { ...nada, reconvocar: true, terminar: ["primera", "segunda"] });
  assert.deepEqual(sesion("M3", "2026-03-06T19:05:00Z"), nada);
  exp.entradas.push({ cabecera: { tipo: "fin_sin_votacion" }, contenido: { convocatoria: "segunda" } });
  assert.deepEqual(sesion("M1", "2026-03-06T19:10:00Z"), nada);
});

test("lo que le toca a quien convoca, y los rechazos de la sesión en palabras sencillas", () => {
  const base = { miembro: "M1", cargo: "presidencia", vota: true, operador: false, reglas: REGLAS_CON_SESION, constituido: true, faltaMiFirma: false };
  assert.match(loQueTeToca({ ...base, convoca: true }).join("\n"), /Convocar la sesión[^]*abres la votación/);
  assert.match(loQueTeToca({ ...base, convoca: true, seVota: false }).join("\n"), /Convocar la sesión[^]*terminas el punto/);
  assert.doesNotMatch(loQueTeToca(base).join("\n"), /Convocar/);
  assert.match(mensajeDeRechazo(409, { error: "la ronda 1 está abierta" }), /Ya hay una votación abierta/);
  assert.match(mensajeDeRechazo(409, { error: "el asunto junta_de_prueba/A-1 ya tiene un cierre con resultado" }), /ya terminó con un resultado/);
  assert.match(mensajeDeRechazo(409, { error: "el asunto junta_de_prueba/A-1 no tiene ninguna ronda abierta" }), /ninguna votación abierta/);
  assert.match(mensajeDeRechazo(409, { error: "el asunto junta_de_prueba/A-1 no tiene convocatoria" }), /no está convocada/);
  assert.match(mensajeDeRechazo(409, { error: "el asunto junta_de_prueba/A-1 sigue por procedimiento escrito" }), /sigue por procedimiento escrito/);
  assert.match(mensajeDeRechazo(409, { error: "el asunto junta_de_prueba/A-1 ya terminó sin votación" }), /ya terminó/);
  assert.match(mensajeDeRechazo(422, { error: "x", fallos: ["nivel 2: la ronda 1 se abre antes de la hora convocada"] }), /Todavía no es la hora/);
  assert.match(mensajeDeRechazo(422, { error: "x", fallos: ["nivel 2: el asunto termina sin votación antes de la hora convocada"] }), /Todavía no es la hora/);
  assert.match(mensajeDeRechazo(422, { error: "x", fallos: ["nivel 2: la sesión se convoca con menos antelación que la mínima (PT72H)"] }), /menos antelación/);
  assert.match(mensajeDeRechazo(403, { error: "la votación en sesión la abre y la cierra quien convocó (M1)" }), /quien convocó/);
});

test("los libros de actas que se enlazan: el del órgano de la página primero (D47)", () => {
  assert.deepEqual(librosParaEnlazar(undefined, "junta"), []);
  assert.deepEqual(librosParaEnlazar(["asamblea", "junta", "junta"], "junta"), [
    { organo: "junta", html: "/v1/organos/junta/libro.html", json: "/v1/organos/junta/libro" },
    { organo: "asamblea", html: "/v1/organos/asamblea/libro.html", json: "/v1/organos/asamblea/libro" },
  ]);
  // Quien solo es lector: el libro del otro órgano, aunque no sea el de la página.
  assert.deepEqual(
    librosParaEnlazar(["junta"], "asamblea").map((l) => l.organo),
    ["junta"],
  );
  assert.equal(librosParaEnlazar(["a b"], "x")[0].html, "/v1/organos/a%20b/libro.html");
});

test("motivoDeLaRonda dice si la ronda se repite por falta de quórum o por empate (D61, R6)", () => {
  const apertura = (/** @type {number} */ ronda) => ({ cabecera: { tipo: "apertura_votacion" }, contenido: { ronda } });
  const cierre = (/** @type {string} */ resultado, /** @type {boolean} */ cumple) => ({
    cabecera: { tipo: "cierre" },
    contenido: { resultado, quorum: { cumple } },
  });
  assert.equal(motivoDeLaRonda({ entradas: [] }), null);
  assert.equal(motivoDeLaRonda({ entradas: [apertura(1)] }), null);
  assert.equal(motivoDeLaRonda({ entradas: [apertura(1), cierre("repetir", false), apertura(2)] }), "sin_quorum");
  assert.equal(motivoDeLaRonda({ entradas: [apertura(1), cierre("repetir", true), apertura(2)] }), "empate");
  // Con la ronda 2 abierta y votos dentro, sigue siendo la de la repetición.
  const conVoto = [apertura(1), cierre("repetir", false), apertura(2), { cabecera: { tipo: "voto" }, contenido: {} }];
  assert.equal(motivoDeLaRonda({ entradas: conVoto }), "sin_quorum");
  // La primera ronda en sesión tras una ronda por escrito sin cierre (D28) no repite nada.
  const sesion = [apertura(1), { cabecera: { tipo: "fin_procedimiento_escrito" }, contenido: {} }, apertura(2)];
  assert.equal(motivoDeLaRonda({ entradas: sesion }), null);
  // Un cierre que no repite, antes de un asunto que sigue, tampoco.
  assert.equal(motivoDeLaRonda({ entradas: [apertura(1), cierre("adoptado", true), apertura(2)] }), null);
  assert.equal(motivoDeLaRonda(hasta("v1-a1.json", 9)), null);
});

test("filaVacia: la fila de un cargo sin ocupar no cuenta, una a medias sí (#45)", () => {
  assert.equal(filaVacia({ envio: "", miembro: "", cargo: null }), true);
  assert.equal(filaVacia({ envio: "  \n", miembro: " ", cargo: "" }), true);
  assert.equal(filaVacia({ envio: "https://x/firmar?organo=o#envio=e", miembro: "", cargo: null }), false);
  assert.equal(filaVacia({ envio: "", miembro: "M4", cargo: null }), false);
  assert.equal(filaVacia({ envio: "", miembro: "", cargo: "vocalia" }), false);
});
