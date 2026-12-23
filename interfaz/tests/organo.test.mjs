// La vista de un órgano en la página que firma (D64, #65): sus asuntos
// abiertos con lo que le toca a quien ha entrado, los terminados con su acta y
// quién está, con los ejemplos del registro. No necesita el WebAssembly.
//
//   node --test interfaz/tests/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { quienEresEn, vistaDelOrgano } from "../firmar/firma.js";

const ejemplos = join(dirname(fileURLToPath(import.meta.url)), "../../docs/registro/ejemplos");
/** Las `n` primeras entradas de V1: el asunto en ese momento. */
const hasta = (n) => {
  const exp = JSON.parse(readFileSync(join(ejemplos, "v1-a1.json"), "utf8"));
  exp.entradas = exp.entradas.slice(0, n);
  return exp;
};

const REGLAS = {
  cargos: ["presidencia", "secretaria", "tesoreria"],
  tipos_de_asunto: { acuerdo: { se_vota: true, admite_procedimiento_escrito: true } },
  procedimiento_escrito: { permitido: true, plazos_minimos: null, oposicion_hasta: "hasta_abrir_votacion" },
  credenciales: { da_fe: "secretaria" },
  acta: { levanta: "secretaria", visa: "presidencia" },
  convocatoria: { quien_convoca: ["presidencia"], antelacion_minima: "PT72H", segunda: null, canales: ["correo_electronico"], formas: ["telematica"] },
};
/** La composición de V1: M1 preside, M2 es la secretaría y M3 la tesorería. */
const COMPOSICION = hasta(1).entradas[0].contenido.acto.censo;
const JUNTA = {
  organo: "junta_de_prueba",
  registro_organo: { n: 3, cabeza: "c".repeat(64), composicion: COMPOSICION },
  reglas: REGLAS,
  da_fe_vigente: null,
};
const AHORA = new Date("2026-03-06T12:00:00Z");
const sesionDe = (miembro, mas = {}) => ({
  credencial: "x",
  operador: false,
  organos: miembro ? [{ organo: "junta_de_prueba", miembro, constituido: true }] : [],
  libros: ["junta_de_prueba"],
  ...mas,
});
/** Dos abiertos (en uno M2 ya votó) y dos terminados, como los da la instancia. */
const LEIDO = {
  organo: "junta_de_prueba",
  info: JUNTA,
  asuntos: [
    { asunto: "A-4", titulo: "Uno votado", terminado: false, termino: null },
    { asunto: "A-3", titulo: "Contratar el alojamiento", terminado: false, termino: null },
    { asunto: "A-2", titulo: "Uno que decayó", terminado: true, termino: "decae", ultima: { n: 2, tipo: "fin_procedimiento_escrito", fecha: "2026-02-10T12:00:00Z" } },
    { asunto: "A-1", titulo: "", terminado: true, termino: "acta", ultima: { n: 11, tipo: "firma_acta", fecha: "2025-12-22T12:00:00Z" } },
  ],
  detalle: {
    "A-3": { exportacion: hasta(6), reglas: null },
    "A-4": { exportacion: hasta(7), reglas: null },
  },
};

test("un miembro ve primero lo que le espera, después lo demás, los terminados y quién está", () => {
  const vista = vistaDelOrgano({ sesion: sesionDe("M2"), organo: LEIDO, ahora: AHORA });
  assert.equal(quienEresEn(vista.quien), "Eres M2, secretaria. Votas y das fe de las passkeys.");
  assert.deepEqual(vista.abiertos.map((f) => [f.asunto, f.deber?.clave ?? null, f.hecho]), [
    ["A-3", "voto", ""],
    ["A-4", null, "Ya has votado."],
  ]);
  // Un asunto que decae no tiene acta que leer. Sin título, el identificador.
  assert.deepEqual(vista.terminados, [
    { asunto: "A-2", titulo: "Uno que decayó", frase: "Decayó por oposición el 10 de febrero de 2026: no tiene acta.", acta: false },
    { asunto: "A-1", titulo: "A-1", frase: "Terminó el 22 de diciembre de 2025, con el acta visada.", acta: true },
  ]);
  assert.deepEqual(vista.quienEsta, [
    { miembro: "M1", yo: false, cargo: "presidencia", vota: true, daFe: false, passkeys: 1 },
    { miembro: "M2", yo: true, cargo: "secretaria", vota: true, daFe: true, passkeys: 1 },
    { miembro: "M3", yo: false, cargo: "tesoreria", vota: true, daFe: false, passkeys: 1 },
  ]);
  assert.equal(vista.puedeAbrir, true);
});

test("quien da fe es el cargo vigente en el registro del órgano, no el de las reglas (D51)", () => {
  const info = { ...JUNTA, da_fe_vigente: "tesoreria" };
  const vista = vistaDelOrgano({ sesion: sesionDe("M3"), organo: { ...LEIDO, info }, ahora: AHORA });
  assert.deepEqual(vista.quienEsta.map((m) => m.daFe), [false, false, true]);
  assert.equal(vista.quien.daFe, true);
});

test("quien opera sin ser miembro ve los asuntos y quién está, y no abre ninguno", () => {
  const sesion = sesionDe("", { operador: true, instancia: [{ organo: "junta_de_prueba", constituido: true }] });
  const vista = vistaDelOrgano({ sesion, organo: LEIDO, ahora: AHORA });
  assert.equal(quienEresEn(vista.quien), "Operas la instancia.");
  assert.equal(vista.abiertos.length, 2);
  assert.equal(vista.terminados.length, 2);
  assert.equal(vista.quienEsta.length, 3);
  assert.equal(vista.puedeAbrir, false);
});

test("quien salió ve sus asuntos abiertos, no quién está hoy, y no abre ninguno (D42)", () => {
  const sesion = sesionDe("", { organos: [{ organo: "junta_de_prueba", miembro: "M3", constituido: true, salio: true, asuntos: ["A-3"] }] });
  const info = { ...JUNTA, registro_organo: { ...JUNTA.registro_organo, composicion: COMPOSICION.filter((m) => m.miembro !== "M3") } };
  const vista = vistaDelOrgano({ sesion, organo: { ...LEIDO, info, asuntos: [LEIDO.asuntos[1]] }, ahora: AHORA });
  assert.match(quienEresEn(vista.quien), /^Eres M3\. Saliste del órgano/);
  assert.deepEqual(vista.abiertos.map((f) => [f.asunto, f.deber?.clave]), [["A-3", "voto"]]);
  assert.deepEqual(vista.terminados, []);
  assert.deepEqual(vista.quienEsta, []);
  assert.equal(vista.puedeAbrir, false);
});

test("si no se pueden leer los asuntos, el resto de la vista sigue", () => {
  const vista = vistaDelOrgano({ sesion: sesionDe("M1"), organo: { organo: "junta_de_prueba", info: JUNTA, error: "no responde" }, ahora: AHORA });
  assert.deepEqual([vista.abiertos, vista.terminados], [[], []]);
  assert.equal(vista.quienEsta.length, 3);
  assert.equal(vista.puedeAbrir, true);
});
