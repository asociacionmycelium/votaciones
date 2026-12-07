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
  aperturaDe,
  armarActo,
  base64url,
  bytesDeBase64url,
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
} from "../firmar/firma.js";

const raiz = join(dirname(fileURLToPath(import.meta.url)), "../..");
const web = join(raiz, "target/wasm/web");
const ejemplos = join(raiz, "docs/registro/ejemplos");

const { initSync, huellaActo, hashEntrada } = await import(join(web, "votaciones_wasm.js"));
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
