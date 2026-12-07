// La lógica de la página de verificación (D30) con el mismo WebAssembly que
// lleva la página. Antes: interfaz/construir.sh.
//
//   node --test interfaz/tests/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { bytesDeBase64, clasificarFichero, informeDe, sha256Hex } from "../verificar/verificacion.js";

const raiz = join(dirname(fileURLToPath(import.meta.url)), "../..");
const web = join(raiz, "target/wasm/web");
const ejemplos = join(raiz, "docs/registro/ejemplos");

const { initSync, verificar } = await import(join(web, "votaciones_wasm.js"));
initSync({ module: readFileSync(join(web, "votaciones_wasm_bg.wasm")) });

const leer = (nombre) => new Uint8Array(readFileSync(join(ejemplos, nombre)));
const confianza = leer("confianza-de-prueba.json");

test("los dos ejemplos verifican con su acta y la confianza de prueba", () => {
  for (const ejemplo of ["v1-a1", "v2-a1"]) {
    const r = informeDe(verificar, leer(`${ejemplo}.json`), leer(`${ejemplo}-acta.txt`), confianza);
    assert.equal(r.verifica, true, `${ejemplo}: ${r.fallos.join("; ")}`);
    assert.deepEqual(r.fallos, []);
    assert.ok(r.ok.some((m) => m.startsWith("acta: coincide")), ejemplo);
  }
});

test("cada manipulación da el primer fallo del índice", () => {
  const { casos } = JSON.parse(readFileSync(join(ejemplos, "manipulaciones/indice.json"), "utf8"));
  assert.equal(casos.length, 13);
  for (const caso of casos) {
    const r = informeDe(verificar, leer(`manipulaciones/${caso.fichero}`), caso.acta ? leer(caso.acta) : null, confianza);
    assert.equal(r.verifica, false, caso.fichero);
    assert.equal(r.fallos[0], caso.primer_fallo, caso.fichero);
  }
});

test("sin confianza falla la firma con certificado, y una confianza mala es un error", () => {
  const r = informeDe(verificar, leer("v1-a1.json"), null, null);
  assert.equal(r.fallos[0], "entrada 7 (voto): el certificado no encadena con ninguna autoridad de confianza");
  assert.throws(() => informeDe(verificar, leer("v1-a1.json"), null, new TextEncoder().encode("{}")), /confianza/);
  assert.throws(() => informeDe(verificar, leer("v1-a1.json"), null, new Uint8Array([0xff])));
});

test("cada fichero va a su sitio por su contenido", () => {
  assert.equal(clasificarFichero(leer("v1-a1.json")), "exportacion");
  assert.equal(clasificarFichero(leer("v1-a1-acta.txt")), "acta");
  assert.equal(clasificarFichero(confianza), "confianza");
  assert.equal(clasificarFichero(new Uint8Array([0xff, 0xfe])), "exportacion");
});

test("el SHA-256 y el base64 son los de siempre", async () => {
  const datos = leer("v1-a1.json");
  assert.equal(await sha256Hex(datos), createHash("sha256").update(datos).digest("hex"));
  const b64 = Buffer.from(datos).toString("base64");
  assert.deepEqual(bytesDeBase64(b64.replace(/(.{120})/g, "$1\n")), datos);
});
