// El inicio de la página que firma (D64, #64): lo que le toca a quien ha
// entrado en cada asunto abierto de sus órganos, los asuntos en marcha, sus
// órganos y dónde sirve una passkey nueva, con los ejemplos del registro. No
// necesita el WebAssembly.
//
//   node --test interfaz/tests/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import {
  cargoParaElActaEn,
  enlaceDe,
  inicioDe,
  leerEnlace,
  organosDelInicio,
  organosParaUnaPasskey,
  pendienteDelAsunto,
  quienEsEn,
  quienEresEn,
} from "../firmar/firma.js";

const ejemplos = join(dirname(fileURLToPath(import.meta.url)), "../../docs/registro/ejemplos");
const exportacion = (nombre) => JSON.parse(readFileSync(join(ejemplos, nombre), "utf8"));
/** Las `n` primeras entradas de un ejemplo: el asunto en ese momento. */
const hasta = (nombre, n) => {
  const exp = exportacion(nombre);
  exp.entradas = exp.entradas.slice(0, n);
  return exp;
};

/** Lo que usan estas funciones de las reglas de la Junta de prueba A. */
const REGLAS = {
  cargos: ["presidencia", "secretaria", "tesoreria"],
  tipos_de_asunto: {
    acuerdo: { se_vota: true, admite_procedimiento_escrito: true },
    dar_cuenta: { se_vota: false, admite_procedimiento_escrito: true },
  },
  procedimiento_escrito: { permitido: true, plazos_minimos: null, oposicion_hasta: "hasta_abrir_votacion" },
  credenciales: { da_fe: "secretaria" },
  acta: { levanta: "secretaria", visa: "presidencia" },
  convocatoria: { quien_convoca: ["presidencia"], antelacion_minima: "PT72H", segunda: null, canales: ["correo_electronico"], formas: ["telematica"] },
};
const CON_ACUSE = {
  ...REGLAS,
  tipos_de_asunto: { ...REGLAS.tipos_de_asunto, dar_cuenta: { se_vota: false, admite_procedimiento_escrito: true, acuse: true } },
};

/** La composición de V1: M1 preside, M2 es la secretaría y M3 la tesorería. */
const COMPOSICION = exportacion("v1-a1.json").entradas[0].contenido.acto.censo;
const POSICION = { n: 3, cabeza: "c".repeat(64), composicion: COMPOSICION };
/** Lo que dice la instancia de la Junta, constituida. */
const JUNTA = { organo: "junta_de_prueba", registro_organo: POSICION, reglas: REGLAS, da_fe_vigente: null };

const claves = (p) => p.deberes.map((d) => d.clave);

test("lo que toca en un asunto por escrito que se vota, en cada momento (V1)", () => {
  const enLaDeliberacion = new Date("2026-03-03T21:00:00Z");
  const sinPropuesta = hasta("v1-a1.json", 1);
  // La oposición es un derecho: en el inicio no cuenta como pendiente.
  const m1 = pendienteDelAsunto({ exportacion: sinPropuesta, reglas: REGLAS, miembro: "M1", posicion: POSICION, ahora: enLaDeliberacion });
  assert.deepEqual(claves(m1), []);
  assert.equal(m1.enCenso, true);
  assert.equal(m1.cargo, "presidencia");
  assert.equal(m1.tramo?.clave, "deliberacion");
  assert.equal(m1.plazo, "2026-03-05T09:00:00Z");
  // Sin propuesta, la votación no se abre: a quien opera le toca enviarla.
  const operador = pendienteDelAsunto({ exportacion: sinPropuesta, reglas: REGLAS, miembro: "", operador: true, ahora: enLaDeliberacion });
  assert.deepEqual(claves(operador), ["propuesta"]);
  assert.equal(operador.enCenso, false);
  const conPropuesta = pendienteDelAsunto({ exportacion: hasta("v1-a1.json", 2), reglas: REGLAS, miembro: "", operador: true, ahora: enLaDeliberacion });
  assert.deepEqual(claves(conPropuesta), []);

  // Con la votación abierta y el voto de M1.
  const votando = hasta("v1-a1.json", 6);
  const ahora = new Date("2026-03-06T09:00:00Z");
  const m2 = pendienteDelAsunto({ exportacion: votando, reglas: REGLAS, miembro: "M2", posicion: POSICION, ahora });
  assert.deepEqual(claves(m2), ["voto"]);
  assert.equal(m2.deberes[0].boton, "Votar");
  assert.equal(m2.plazo, "2026-03-07T09:00:00Z");
  const yaVoto = pendienteDelAsunto({ exportacion: votando, reglas: REGLAS, miembro: "M1", posicion: POSICION, ahora });
  assert.deepEqual(claves(yaVoto), []);
  assert.equal(yaVoto.hecho, "Ya has votado.");

  // Con el acta escrita: la firman quien la levanta y quien la visa, no la tesorería.
  const conActa = hasta("v1-a1.json", 10);
  const tarde = new Date("2026-03-07T10:30:00Z");
  for (const [miembro, esperado] of [["M1", ["firma_acta"]], ["M2", ["firma_acta"]], ["M3", []]]) {
    const p = pendienteDelAsunto({ exportacion: conActa, reglas: REGLAS, miembro, posicion: POSICION, ahora: tarde });
    assert.deepEqual(claves(p), esperado, miembro);
    assert.equal(p.plazo, null);
  }
  // Levantada, solo falta el visto bueno.
  const levantada = hasta("v1-a1.json", 11);
  assert.deepEqual(claves(pendienteDelAsunto({ exportacion: levantada, reglas: REGLAS, miembro: "M2", posicion: POSICION, ahora: tarde })), []);
  assert.deepEqual(claves(pendienteDelAsunto({ exportacion: levantada, reglas: REGLAS, miembro: "M1", posicion: POSICION, ahora: tarde })), ["firma_acta"]);
  // Y a quien la levantó, el inicio le dice que ya la firmó.
  assert.equal(pendienteDelAsunto({ exportacion: levantada, reglas: REGLAS, miembro: "M2", posicion: POSICION, ahora: tarde }).hecho, "Ya has firmado el acta.");
  // Visada, termina.
  assert.equal(pendienteDelAsunto({ exportacion: exportacion("v1-a1.json"), reglas: REGLAS, miembro: "M1", posicion: POSICION, ahora: tarde }).termino, "acta");
});

test("quien no está en el censo no tiene nada pendiente en el asunto", () => {
  const p = pendienteDelAsunto({ exportacion: hasta("v1-a1.json", 6), reglas: REGLAS, miembro: "M4", posicion: POSICION, ahora: new Date("2026-03-06T09:00:00Z") });
  assert.equal(p.enCenso, false);
  assert.deepEqual(claves(p), []);
  assert.equal(p.hecho, "");
});

test("quien sustituye a quien levanta el acta la firma (D50)", () => {
  // Hoy M3 tiene la secretaría: firma el acta del asunto abierto antes.
  const hoy = { ...POSICION, composicion: COMPOSICION.map((m) => (m.miembro === "M3" ? { ...m, cargo: "secretaria" } : m.miembro === "M2" ? { ...m, cargo: "tesoreria" } : m)) };
  const conActa = hasta("v1-a1.json", 10);
  assert.equal(cargoParaElActaEn("M3", "tesoreria", conActa, hoy, REGLAS), "secretaria");
  assert.equal(cargoParaElActaEn("M2", "secretaria", conActa, hoy, REGLAS), "secretaria");
  const m3 = pendienteDelAsunto({ exportacion: conActa, reglas: REGLAS, miembro: "M3", posicion: hoy, ahora: new Date("2026-03-07T10:30:00Z") });
  assert.deepEqual(claves(m3), ["firma_acta"]);
});

test("lo que toca en la sesión: convocar, asistir, abrir y cerrar (V2)", () => {
  // Pasa a sesión: preside M1, que convoca.
  const sinConvocar = hasta("v2-a1.json", 4);
  const antes = new Date("2026-03-03T10:30:00Z");
  assert.deepEqual(claves(pendienteDelAsunto({ exportacion: sinConvocar, reglas: REGLAS, miembro: "M1", posicion: POSICION, ahora: antes })), ["convocar"]);
  assert.deepEqual(claves(pendienteDelAsunto({ exportacion: sinConvocar, reglas: REGLAS, miembro: "M2", posicion: POSICION, ahora: antes })), []);

  // Convocada: la asistencia a cada miembro; la votación todavía no.
  const convocada = hasta("v2-a1.json", 5);
  const m2 = pendienteDelAsunto({ exportacion: convocada, reglas: REGLAS, miembro: "M2", posicion: POSICION, ahora: new Date("2026-03-04T10:00:00Z") });
  assert.deepEqual(claves(m2), ["asistencia"]);
  assert.equal(m2.tramo?.clave, "reunion");
  assert.deepEqual(claves(pendienteDelAsunto({ exportacion: convocada, reglas: REGLAS, miembro: "M1", posicion: POSICION, ahora: new Date("2026-03-04T10:00:00Z") })), ["asistencia"]);

  // A la hora, con las asistencias: quien convocó abre la votación.
  const ala = new Date("2026-03-06T18:05:00Z");
  const m1 = pendienteDelAsunto({ exportacion: hasta("v2-a1.json", 7), reglas: REGLAS, miembro: "M1", posicion: POSICION, ahora: ala });
  assert.ok(claves(m1).includes("abrir"), JSON.stringify(m1.deberes));
  // Abierta: votar y, a quien convocó, cerrar.
  const abierta = pendienteDelAsunto({ exportacion: hasta("v2-a1.json", 8), reglas: REGLAS, miembro: "M1", posicion: POSICION, ahora: ala });
  assert.deepEqual(claves(abierta), ["voto", "cerrar"]);
});

test("el acuse de lectura cuenta como pendiente hasta que se firma (V12)", () => {
  const ahora = new Date("2026-03-02T10:00:00Z");
  const conTexto = hasta("v12-a1.json", 2);
  const m1 = pendienteDelAsunto({ exportacion: conTexto, reglas: CON_ACUSE, miembro: "M1", posicion: POSICION, ahora });
  assert.deepEqual(claves(m1), ["enterado"]);
  assert.equal(m1.deberes[0].boton, "Leer y acusar");
  const acusado = pendienteDelAsunto({ exportacion: hasta("v12-a1.json", 3), reglas: CON_ACUSE, miembro: "M1", posicion: POSICION, ahora });
  assert.deepEqual(claves(acusado), []);
  // Sin acuse en las reglas, un asunto que no se vota no pide nada.
  assert.deepEqual(claves(pendienteDelAsunto({ exportacion: conTexto, reglas: REGLAS, miembro: "M1", posicion: POSICION, ahora })), []);
});

test("el inicio junta lo pendiente de todos los órganos, por plazo", () => {
  const sesion = {
    credencial: "x",
    operador: false,
    organos: [
      { organo: "junta_de_prueba", miembro: "M2", constituido: true },
      { organo: "asamblea_de_prueba", miembro: "M2", constituido: false },
    ],
    libros: ["junta_de_prueba", "comision_de_prueba"],
  };
  const organos = [
    {
      organo: "junta_de_prueba",
      info: JUNTA,
      asuntos: [
        { asunto: "A-3", titulo: "Un acta por firmar", terminado: false },
        { asunto: "A-1", titulo: "Contratar el alojamiento", terminado: false },
        { asunto: "A-2", titulo: "Uno votado", terminado: false },
        { asunto: "A-0", titulo: "Uno terminado", terminado: true },
      ],
      detalle: {
        "A-1": { exportacion: hasta("v1-a1.json", 6), reglas: null },
        "A-2": { exportacion: hasta("v1-a1.json", 7), reglas: null },
        "A-3": { exportacion: hasta("v1-a1.json", 10), reglas: null },
      },
    },
    {
      organo: "asamblea_de_prueba",
      info: { ...JUNTA, organo: "asamblea_de_prueba", registro_organo: null },
      constitucion: { acto: { tipo: "constitucion", composicion: COMPOSICION }, faltan: ["M2", "M3"] },
    },
  ];
  const inicio = inicioDe({ sesion, organos, ahora: new Date("2026-03-06T12:00:00Z") });
  assert.equal(inicio.titulo, "Tienes 3 cosas pendientes");
  // Primero lo que vence (el voto de A-1); lo que no tiene plazo, después.
  assert.deepEqual(
    inicio.teToca.map((f) => [f.organo, f.asunto, f.deber?.clave]),
    [
      ["junta_de_prueba", "A-1", "voto"],
      ["asamblea_de_prueba", null, "constitucion"],
      ["junta_de_prueba", "A-3", "firma_acta"],
    ],
  );
  assert.equal(inicio.primerPlazo, "2026-03-07T09:00:00Z");
  assert.equal(inicio.teToca[0].queda, "Quedan 21 horas");
  // A-2: M2 ya votó.
  assert.deepEqual(inicio.enMarcha.map((f) => [f.asunto, f.hecho]), [["A-2", "Ya has votado."]]);
  const [junta, asamblea] = inicio.organos;
  assert.deepEqual(
    { cargo: junta.cargo, vota: junta.vota, daFe: junta.daFe, abiertos: junta.abiertos, teEsperan: junta.teEsperan, libro: junta.libro },
    { cargo: "secretaria", vota: true, daFe: true, abiertos: 3, teEsperan: 2, libro: true },
  );
  assert.deepEqual({ constituido: asamblea.constituido, teEsperan: asamblea.teEsperan, libro: asamblea.libro }, { constituido: false, teEsperan: 1, libro: false });
  // El libro de un órgano del que no es miembro va aparte.
  assert.deepEqual(inicio.librosAparte, ["comision_de_prueba"]);
  // La passkey nueva de otro sirve donde da fe.
  assert.deepEqual(organosParaUnaPasskey(inicio.organos), ["junta_de_prueba"]);
});

test("sin nada pendiente, el inicio lo dice; un órgano que no se pudo leer no rompe el resto", () => {
  const sesion = { credencial: "x", operador: false, organos: [{ organo: "junta_de_prueba", miembro: "M3", constituido: true }, { organo: "otra", miembro: "M3", constituido: true }] };
  const inicio = inicioDe({
    sesion,
    organos: [
      { organo: "junta_de_prueba", info: JUNTA, asuntos: [{ asunto: "A-1", titulo: "", terminado: false }], detalle: { "A-1": { exportacion: hasta("v1-a1.json", 10), reglas: null } } },
      { organo: "otra", error: "la instancia no responde" },
    ],
    ahora: new Date("2026-03-07T10:30:00Z"),
  });
  assert.equal(inicio.titulo, "No tienes nada pendiente");
  assert.equal(inicio.primerPlazo, null);
  // Sin título en la lista, el identificador.
  assert.deepEqual(inicio.enMarcha.map((f) => f.titulo), ["A-1"]);
  assert.equal(inicio.enMarcha[0].hecho, "");
  assert.equal(inicio.organos[1].error, "la instancia no responde");
});

test("quien salió del órgano ve solo los asuntos en cuyo censo sigue (D42)", () => {
  const sesion = { credencial: "x", operador: false, organos: [{ organo: "junta_de_prueba", miembro: "M3", constituido: true, salio: true, asuntos: ["A-1"] }] };
  const sinM3 = { ...JUNTA, registro_organo: { ...POSICION, composicion: COMPOSICION.filter((m) => m.miembro !== "M3") } };
  const inicio = inicioDe({
    sesion,
    organos: [{ organo: "junta_de_prueba", info: sinM3, asuntos: [{ asunto: "A-1", titulo: "t", terminado: false }], detalle: { "A-1": { exportacion: hasta("v1-a1.json", 6), reglas: null } } }],
    ahora: new Date("2026-03-06T09:00:00Z"),
  });
  assert.deepEqual(inicio.teToca.map((f) => [f.asunto, f.deber?.clave]), [["A-1", "voto"]]);
  assert.equal(inicio.organos[0].salio, true);
  assert.equal(inicio.organos[0].cargo, null);
  assert.equal(inicio.organos[0].daFe, false);
});

test("quien opera ve los órganos de la instancia y lo que le toca en ellos", () => {
  const sesion = {
    credencial: "x",
    operador: true,
    organos: [],
    libros: ["junta_de_prueba", "asamblea_de_prueba"],
    instancia: [
      { organo: "junta_de_prueba", constituido: true },
      { organo: "asamblea_de_prueba", constituido: false },
    ],
  };
  assert.deepEqual(organosDelInicio(sesion), ["junta_de_prueba", "asamblea_de_prueba"]);
  // Un miembro no recibe `instancia`; si la recibiera sin operar, no cuenta.
  assert.deepEqual(organosDelInicio({ ...sesion, operador: false, organos: [{ organo: "junta_de_prueba" }] }), ["junta_de_prueba"]);
  const inicio = inicioDe({
    sesion,
    organos: [
      { organo: "junta_de_prueba", info: JUNTA, asuntos: [{ asunto: "A-1", titulo: "t", terminado: false }], detalle: { "A-1": { exportacion: hasta("v1-a1.json", 1), reglas: null } } },
      { organo: "asamblea_de_prueba", info: { ...JUNTA, registro_organo: null }, constitucion: { acto: null, faltan: [] } },
    ],
    ahora: new Date("2026-03-03T09:00:00Z"),
  });
  // Enviar la propuesta, sí; preparar el borrador de un órgano sin constituir, no.
  assert.deepEqual(inicio.teToca.map((f) => [f.organo, f.asunto, f.deber?.clave]), [["junta_de_prueba", "A-1", "propuesta"]]);
  assert.equal(inicio.organos[0].miembro, "");
  assert.deepEqual(inicio.organos.map((o) => o.libro), [true, false]);
  assert.deepEqual(inicio.librosAparte, []);
  // El enlace de una passkey nueva, a quien opera, sirve en el órgano sin constituir.
  assert.deepEqual(organosParaUnaPasskey(inicio.organos), ["asamblea_de_prueba"]);
});

test("el enlace de «Crear mi passkey» en el inicio no lleva órgano", () => {
  const envio = { miembro: "M4", credencial: { metodo: "webauthn", id: "abc" } };
  const sin = enlaceDe("https://votaciones.example", "", "envio", envio);
  assert.match(sin, /^https:\/\/votaciones\.example\/firmar#envio=/);
  const leido = leerEnlace(sin);
  assert.equal(leido?.organo, null);
  assert.equal(leido?.clave, "envio");
  assert.deepEqual(JSON.parse(leido?.json ?? ""), envio);
  // Con órgano, como siempre.
  assert.match(enlaceDe("https://votaciones.example", "junta_de_prueba", "envio", envio), /\/firmar\?organo=junta_de_prueba#envio=/);
});

test("a quien delegó su voto, el inicio no le pide nada y le dice quién vota por él (#148, D71, V17)", () => {
  const reglas = { ...REGLAS, delegacion: { permitida: true, en: "miembros_con_voto", maximo_por_persona: 1 } };
  const ahora = new Date("2026-03-06T18:19:00Z");
  const sesion = { operador: false, organos: [{ organo: "junta_de_prueba", miembro: "M3", constituido: true }], libros: [] };
  const inicio = (n, representados) =>
    inicioDe({
      sesion,
      organos: [
        {
          organo: "junta_de_prueba",
          info: { ...JUNTA, reglas },
          asuntos: [{ asunto: "A-1", titulo: "Alojamiento", terminado: false }],
          detalle: { "A-1": { exportacion: hasta("v17-a1.json", n), reglas, representados } },
        },
      ],
      ahora,
    });
  const deM3 = [{ entrada: 3, miembro: "M3", por: "M1" }];
  for (const [n, representados, hecho] of [
    [6, null, "Has delegado tu voto en M1."],
    [9, deM3, "M1 te representa en esta votación."],
    [9, null, "Has delegado tu voto en M1."],
    [9, [], "No votas: tu delegación no cuenta en esta votación."],
    [10, deM3, "M1 ha votado en tu nombre."],
  ]) {
    const i = inicio(n, representados);
    assert.equal(i.teToca.length, 0, hecho);
    assert.equal(i.enMarcha[0].hecho, hecho);
  }
  // Sin la delegación en las reglas, todo sigue como antes.
  const sin = pendienteDelAsunto({ exportacion: hasta("v17-a1.json", 9), reglas: REGLAS, miembro: "M3", ahora });
  assert.deepEqual(claves(sin), ["voto", "asistencia"]);
});

test("un votante invitado ve en el inicio solo sus asuntos, con su seudónimo en cada uno (D72, V18)", () => {
  const sesion = {
    credencial: "x",
    operador: false,
    organos: [
      { organo: "junta_de_prueba", miembro: "I7", constituido: true, invitado: true, asuntos: ["A-2"] },
      { organo: "junta_de_prueba", miembro: "I1", constituido: true, invitado: true, asuntos: ["A-1"] },
    ],
  };
  assert.equal(quienEsEn(sesion, "junta_de_prueba", "A-1")?.miembro, "I1");
  assert.equal(quienEsEn(sesion, "junta_de_prueba", "A-2")?.miembro, "I7");
  assert.equal(quienEsEn(sesion, "junta_de_prueba")?.miembro, "I7");
  assert.equal(quienEsEn(sesion, "otra"), undefined);
  assert.equal(quienEsEn(null, "junta_de_prueba"), undefined);
  // La instancia no le da el registro del órgano, y no por eso está sin constituir.
  const info = { ...JUNTA, registro_organo: null };
  const inicio = inicioDe({
    sesion,
    organos: [
      {
        organo: "junta_de_prueba",
        info,
        asuntos: [{ asunto: "A-1", titulo: "t", terminado: false }],
        detalle: { "A-1": { exportacion: hasta("v18-a1.json", 11), reglas: null } },
      },
    ],
    ahora: new Date("2026-03-06T18:16:30Z"),
  });
  assert.deepEqual(organosDelInicio(sesion), ["junta_de_prueba"]);
  assert.deepEqual(inicio.teToca.map((f) => [f.asunto, f.deber?.clave, f.enCenso]), [["A-1", "voto", true]]);
  const [o] = inicio.organos;
  assert.deepEqual([o.constituido, o.invitado, o.salio, o.cargo, o.daFe, o.abiertos, o.teEsperan], [true, true, false, null, false, 1, 1]);
  assert.match(quienEresEn(o), /^Eres I7 y I1\. Eres votante invitado/);
  // Ahí no da fe de nadie: su passkey nueva no va a ese órgano.
  assert.deepEqual(organosParaUnaPasskey(inicio.organos), []);
});
