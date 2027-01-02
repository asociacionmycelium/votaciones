// El asunto de un vistazo en la página que firma (D64, #63): su recorrido,
// cómo va, lo que ha pasado y lo que queda por firmar, con los ejemplos del
// registro. No necesita el WebAssembly.
//
//   node --test interfaz/tests/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import {
  actoRegistrado,
  actosPendientes,
  enlaceDe,
  firmanteDe,
  leerEnlace,
  leerPaquete,
  loQuePuedeRegistrar,
  papelesPosibles,
  papelesQueFaltan,
  ponerFirma,
  resumenDeActo,
  camposDe,
  comoVaElAsunto,
  enQuienDelegar,
  notasDeQuienRepresenta,
  porQuienVota,
  delegacionDe,
  notasDeLaDelegacion,
  rondaConRepresentados,
  firmasDelActa,
  historiaDelAsunto,
  faltaALaVotacion,
  loPendiente,
  notasDeLoRegistrado,
  notaDelVoto,
  notaDeLaOposicion,
  actosQueTocan,
  esInvitado,
  notaDeInvitados,
  quienesParticipan,
  pendienteDelAsunto,
  quedaHasta,
  recorridoDelAsunto,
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
  tipos_de_asunto: {
    acuerdo: { se_vota: true, admite_procedimiento_escrito: true },
    dar_cuenta: { se_vota: false, admite_procedimiento_escrito: true },
  },
  procedimiento_escrito: { permitido: true, plazos_minimos: null, oposicion_hasta: "hasta_abrir_votacion" },
  credenciales: { da_fe: "secretaria" },
  acta: { levanta: "secretaria", visa: "presidencia" },
};
const CON_ACUSE = {
  ...REGLAS,
  tipos_de_asunto: { ...REGLAS.tipos_de_asunto, dar_cuenta: { se_vota: false, admite_procedimiento_escrito: true, acuse: true } },
};

/** El estado de cada tramo, por su clave. */
const estados = (r) => Object.fromEntries(r.tramos.map((t) => [t.clave, t.estado]));

test("el recorrido de un asunto por escrito que se vota, en cada momento (V1)", () => {
  const enLaDeliberacion = new Date("2026-03-03T21:00:00Z");
  const r = recorridoDelAsunto(hasta("v1-a1.json", 2), REGLAS, enLaDeliberacion);
  assert.deepEqual(estados(r), { deliberacion: "ahora", votacion: "falta", acta: "falta" });
  assert.equal(r.tramos[0].hasta, "2026-03-05T09:00:00Z");
  assert.equal(r.tramos[0].avance, 0.5);
  assert.equal(r.tramos[1].avance, null);
  assert.equal(r.termino, null);

  const votando = recorridoDelAsunto(hasta("v1-a1.json", 6), REGLAS, new Date("2026-03-06T09:00:00Z"));
  assert.deepEqual(estados(votando), { deliberacion: "hecho", votacion: "ahora", acta: "falta" });
  assert.equal(votando.tramos[1].desde, "2026-03-05T09:00:00Z");
  assert.equal(votando.tramos[1].hasta, "2026-03-07T09:00:00Z");
  assert.equal(votando.tramos[1].avance, 0.5);

  // Cerrada la votación, el acta es lo de ahora, antes y después de escribirse.
  for (const n of [9, 10, 11]) {
    assert.deepEqual(estados(recorridoDelAsunto(hasta("v1-a1.json", n), REGLAS, new Date())), { deliberacion: "hecho", votacion: "hecho", acta: "ahora" });
  }
  const visada = recorridoDelAsunto(exportacion("v1-a1.json"), REGLAS, new Date());
  assert.deepEqual(estados(visada), { deliberacion: "hecho", votacion: "hecho", acta: "hecho" });
  assert.equal(visada.termino, "acta");
  // Sin visto bueno en las reglas, basta quien la levanta.
  const sinVisa = { ...REGLAS, acta: { levanta: "secretaria", visa: null } };
  assert.equal(recorridoDelAsunto(hasta("v1-a1.json", 11), sinVisa, new Date()).termino, "acta");
});

test("el recorrido de un asunto que pasa a sesión tiene la reunión (V2)", () => {
  const ahora = new Date("2026-03-03T10:30:00Z");
  assert.deepEqual(estados(recorridoDelAsunto(hasta("v2-a1.json", 3), REGLAS, ahora)), { deliberacion: "ahora", votacion: "falta", acta: "falta" });
  const aSesion = recorridoDelAsunto(hasta("v2-a1.json", 4), REGLAS, ahora);
  assert.deepEqual(estados(aSesion), { deliberacion: "hecho", reunion: "ahora", acta: "falta" });
  assert.equal(aSesion.tramos[1].nombre, "Reunión y votación");
  assert.equal(aSesion.tramos[1].desde, null);
  const convocada = recorridoDelAsunto(hasta("v2-a1.json", 5), REGLAS, ahora);
  assert.equal(convocada.tramos[1].desde, "2026-03-06T18:00:00Z");
  assert.deepEqual(estados(recorridoDelAsunto(hasta("v2-a1.json", 10), REGLAS, ahora)), { deliberacion: "hecho", reunion: "ahora", acta: "falta" });
  assert.deepEqual(estados(recorridoDelAsunto(hasta("v2-a1.json", 11), REGLAS, ahora)), { deliberacion: "hecho", reunion: "hecho", acta: "ahora" });
  assert.deepEqual(estados(recorridoDelAsunto(exportacion("v2-a1.json"), REGLAS, ahora)), { deliberacion: "hecho", reunion: "hecho", acta: "hecho" });
});

test("un asunto que no se vota no tiene votación, y uno que decae termina sin acta (D46)", () => {
  const ahora = new Date("2026-03-04T09:00:00Z");
  const v5 = recorridoDelAsunto(hasta("v5-a1.json", 4), REGLAS, ahora);
  assert.deepEqual(estados(v5), { deliberacion: "ahora", acta: "falta" });
  assert.deepEqual(estados(recorridoDelAsunto(hasta("v5-a1.json", 5), REGLAS, ahora)), { deliberacion: "hecho", acta: "ahora" });
  // Sin las reglas no se sabe que no se vota: la votación sigue en el recorrido.
  assert.deepEqual(Object.keys(estados(recorridoDelAsunto(hasta("v5-a1.json", 4), undefined, ahora))), ["deliberacion", "votacion", "acta"]);

  const decae = hasta("v2-a1.json", 4);
  decae.entradas[3].contenido.efecto = "decae";
  const r = recorridoDelAsunto(decae, REGLAS, ahora);
  assert.deepEqual(estados(r), { deliberacion: "hecho", votacion: "falta", acta: "falta" });
  assert.equal(r.termino, "decae");
  assert.deepEqual(comoVaElAsunto(decae, REGLAS), ["Las oposiciones hicieron decaer el procedimiento escrito: el asunto terminó sin votación."]);
});

test("lo que queda hasta un plazo, en palabras", () => {
  const ahora = new Date("2026-03-05T09:00:00Z");
  assert.equal(quedaHasta("2026-03-06T10:00:00Z", ahora), "Queda 1 día");
  assert.equal(quedaHasta("2026-03-08T09:00:00Z", ahora), "Quedan 3 días");
  assert.equal(quedaHasta("2026-03-05T14:30:00Z", ahora), "Quedan 5 horas");
  assert.equal(quedaHasta("2026-03-05T09:01:30Z", ahora), "Queda 1 minuto");
  assert.equal(quedaHasta("2026-03-05T09:00:30Z", ahora), "Queda menos de un minuto");
  assert.equal(quedaHasta("2026-03-05T09:00:00Z", ahora), "Ya ha pasado el plazo");
  assert.equal(quedaHasta("no es una fecha", ahora), "");
});

test("cómo va cuenta personas, sin decir cómo vota nadie mientras se vota", () => {
  assert.deepEqual(comoVaElAsunto(hasta("v1-a1.json", 1), REGLAS), ["Se está deliberando. Todavía no hay texto de la propuesta."]);
  assert.deepEqual(comoVaElAsunto(hasta("v1-a1.json", 4), REGLAS), ["Se está deliberando sobre la propuesta."]);
  const votando = comoVaElAsunto(hasta("v1-a1.json", 7), REGLAS);
  assert.deepEqual(votando, ["Han votado 2 de 3 miembros con voto. El resultado se sabe al cerrar la votación."]);
  assert.doesNotMatch(votando.join(" "), /favor|contra/);
  assert.deepEqual(comoVaElAsunto(hasta("v1-a1.json", 9), REGLAS), [
    "La votación terminó: se adoptó el acuerdo. 2 a favor, 1 en contra, 0 abstenciones.",
    "Falta que la instancia escriba el acta.",
  ]);
  assert.match(comoVaElAsunto(hasta("v1-a1.json", 10), REGLAS).join(" "), /El acta está escrita\. Falta que la firme quien la levanta y quien la visa\./);
  assert.match(comoVaElAsunto(hasta("v1-a1.json", 11), REGLAS).join(" "), /El acta: M2 la levantó\. Falta quien la visa\./);
  assert.match(comoVaElAsunto(exportacion("v1-a1.json"), REGLAS).join(" "), /El acta está firmada: M2 la levantó y M1 la visó\./);
  // El bloqueo, aparte y solo si lo hay (D57).
  assert.match(comoVaElAsunto(exportacion("v11-a1.json"), REGLAS).join(" "), /se rechazó la propuesta\. 1 a favor, 1 en contra, 0 abstenciones, 1 bloqueo\./);
  // En sesión: la convocatoria y las asistencias (V2).
  assert.deepEqual(comoVaElAsunto(hasta("v2-a1.json", 3), REGLAS), ["Hay 1 oposición al procedimiento escrito."]);
  const sesion = comoVaElAsunto(hasta("v2-a1.json", 7), REGLAS);
  assert.equal(sesion[0], "Por las oposiciones, el asunto se decide en sesión.");
  assert.match(sesion[1], /^La sesión está convocada para el /);
  assert.equal(sesion[2], "Han firmado su asistencia 2 de 3 miembros.");
  // El acuse de lectura (D59) y el fin sin votación (V12).
  assert.deepEqual(comoVaElAsunto(hasta("v12-a1.json", 6), CON_ACUSE), ["Han firmado el acuse de lectura de la versión v2 1 de 3 miembros."]);
  assert.deepEqual(comoVaElAsunto(hasta("v12-a1.json", 8), CON_ACUSE), [
    "Se dio cuenta de la versión v2 del texto.",
    "Han firmado el acuse de lectura de la versión v2 2 de 3 miembros.",
    "Falta que la instancia escriba el acta.",
  ]);
});

test("quien ya ha votado no vuelve a votar si las reglas no lo permiten (D67, V13)", () => {
  const con = (/** @type {boolean} */ cambia) => ({
    ...REGLAS,
    voto: { opciones: ["a_favor", "en_contra", "abstencion"], bloqueo_cuenta_como: null, se_puede_cambiar_hasta_el_cierre: cambia },
  });
  // V13: 5 M1, 6 M2, 7 M3, 8 M2 otra vez, 9 cierre.
  const votando = hasta("v13-a1.json", 7);
  const deM2 = actosQueTocan(votando, "secretaria", con(false), "M2");
  assert.ok(!deM2.principales.includes("voto") && !deM2.otros.includes("voto"));
  assert.deepEqual(deM2.cerrados, ["voto"]);
  assert.match(notaDelVoto(votando, con(false), "M2") ?? "", /no permiten cambiarlo/);
  // Quien no ha votado, sí.
  assert.ok(actosQueTocan(votando, "tesoreria", con(false), "M3").principales.includes("voto"));
  assert.equal(notaDelVoto(votando, con(false), "M3"), null);
  // Con el cambio de voto, o si la instancia no dice si lo hay, sigue a la vista.
  assert.ok(actosQueTocan(votando, "secretaria", con(true), "M2").principales.includes("voto"));
  assert.match(notaDelVoto(votando, con(true), "M2") ?? "", /cuenta el último/);
  assert.ok(actosQueTocan(votando, "secretaria", REGLAS, "M2").principales.includes("voto"));
  assert.equal(notaDelVoto(votando, REGLAS, "M2"), null);
  // Una ronda nueva se vota otra vez.
  const otraRonda = hasta("v13-a1.json", 7);
  otraRonda.entradas.push(structuredClone(otraRonda.entradas[4]));
  assert.ok(actosQueTocan(otraRonda, "secretaria", con(false), "M2").principales.includes("voto"));
  // El inicio y el órgano: nada pendiente, y dicen que ya ha votado.
  const fila = pendienteDelAsunto({ exportacion: votando, reglas: con(false), miembro: "M2", ahora: new Date("2026-03-06T12:00:00Z") });
  assert.deepEqual(fila.deberes, []);
  assert.equal(fila.hecho, "Ya has votado.");
  // Lo que ha pasado dice cuál cuenta.
  const frases = (/** @type {any} */ reglas) => historiaDelAsunto(hasta("v13-a1.json", 9), reglas).map((h) => h.frase);
  assert.equal(frases(con(false))[0], "M2 votó otra vez. Cuenta su primer voto.");
  assert.equal(frases(con(false))[2], "M2 votó.");
  assert.equal(frases(con(true))[0], "M2 cambió su voto.");
  assert.equal(frases(undefined)[0], "M2 votó.");
});

test("el voto de quien declara después un conflicto que lo excluye no cuenta (D69, V14)", () => {
  const con = (/** @type {string[]} */ excluye_de) => ({ ...REGLAS, conflicto_de_intereses: { excluye_de } });
  const excluye = con(["deliberacion", "votacion"]);
  // V14: 5 M1, 6 M2, 7 M3, 8 el conflicto de M3, 9 cierre.
  const votando = hasta("v14-a1.json", 9);
  const deM3 = actosQueTocan(votando, "tesoreria", excluye, "M3");
  assert.deepEqual(deM3.cerrados, ["voto"]);
  assert.ok(!deM3.principales.includes("voto") && !deM3.otros.includes("voto"));
  assert.match(notaDelVoto(votando, excluye, "M3") ?? "", /el voto que habías emitido no cuenta/);
  assert.deepEqual(comoVaElAsunto(votando, excluye), [
    "Han votado 2 de 3 miembros con voto. El resultado se sabe al cerrar la votación.",
    "No vota, por un conflicto de intereses: M3.",
  ]);
  const ahora = new Date("2026-03-06T17:00:00Z");
  const fila = pendienteDelAsunto({ exportacion: votando, reglas: excluye, miembro: "M3", ahora });
  assert.deepEqual(fila.deberes, []);
  assert.equal(fila.hecho, "No votas: has declarado un conflicto de intereses.");
  assert.equal(historiaDelAsunto(votando, excluye)[0].frase, "M3 declaró un conflicto de intereses. Su voto no cuenta.");
  // Los demás siguen igual.
  assert.equal(pendienteDelAsunto({ exportacion: votando, reglas: excluye, miembro: "M2", ahora }).hecho, "Ya has votado.");
  // Quien lo declara sin haber votado tampoco vota.
  const sinVotar = hasta("v14-a1.json", 9);
  sinVotar.entradas.splice(7, 1);
  assert.deepEqual(actosQueTocan(sinVotar, "tesoreria", excluye, "M3").cerrados, ["voto"]);
  assert.match(notaDelVoto(sinVotar, excluye, "M3") ?? "", /te excluyen de esta votación\.$/);
  // Si las reglas no lo excluyen de votar, no cambia nada.
  const deja = con(["deliberacion"]);
  assert.ok(actosQueTocan(votando, "tesoreria", deja, "M3").principales.includes("voto"));
  assert.equal(comoVaElAsunto(votando, deja).length, 1);
  assert.equal(historiaDelAsunto(votando, deja)[0].frase, "M3 declaró un conflicto de intereses.");
});

test("en la sesión solo se ofrece votar a quien asistía al abrirse la votación (#110, V2)", () => {
  const ahora = new Date("2026-03-06T18:05:00Z");
  // V2: 4 convocatoria, 5 asiste M1, 6 asiste M2, 7 se abre la votación, 8 M1, 9 M2.
  const convocada = hasta("v2-a1.json", 7);
  assert.match(notaDelVoto(convocada, REGLAS, "M3") ?? "", /firma tu asistencia antes de que se abra la votación/);
  assert.equal(notaDelVoto(convocada, REGLAS, "M1"), null);
  assert.equal(notaDelVoto(hasta("v2-a1.json", 4), REGLAS, "M3"), null, "sin convocatoria no hay nada que firmar");
  // Quien no tiene voto, y un asunto que no se vota: nada que decir del voto.
  const sinVoto = structuredClone(convocada);
  sinVoto.entradas[0].contenido.acto.censo.find((/** @type {any} */ m) => m.miembro === "M3").voto = false;
  assert.equal(notaDelVoto(sinVoto, REGLAS, "M3"), null);
  const cuenta = structuredClone(convocada);
  cuenta.entradas[0].contenido.acto.asunto_detalle.tipo_de_asunto = "dar_cuenta";
  assert.equal(notaDelVoto(cuenta, REGLAS, "M3"), null);

  // Abierta la votación, M3 no vota ni tiene nada pendiente.
  const votando = hasta("v2-a1.json", 8);
  assert.equal(faltaALaVotacion(votando, "M1"), null);
  assert.equal(faltaALaVotacion(votando, "M3"), "nunca");
  const deM3 = actosQueTocan(votando, "tesoreria", REGLAS, "M3");
  assert.deepEqual(deM3.cerrados, ["voto"]);
  assert.ok(deM3.otros.includes("asistencia"));
  assert.match(notaDelVoto(votando, REGLAS, "M3") ?? "", /^No puedes votar en esta votación: se abrió sin que/);
  const fila = pendienteDelAsunto({ exportacion: votando, reglas: REGLAS, miembro: "M3", ahora });
  assert.deepEqual(fila.deberes, []);
  assert.equal(fila.hecho, "No votas: no asistías a la sesión cuando se abrió la votación.");

  const acto = (/** @type {string} */ tipo, /** @type {any} */ campos) => ({ cabecera: { tipo }, contenido: { acto: { tipo, ...campos } } });
  /** El asunto con más entradas antes de abrir la votación, o después. */
  const con = (/** @type {any[]} */ antes, /** @type {any[]} */ despues = []) => {
    const exp = hasta("v2-a1.json", 8);
    exp.entradas.splice(7, 0, ...antes);
    exp.entradas.push(...despues);
    return exp;
  };
  const asiste = acto("asistencia", { miembro: "M3" });
  const seVa = acto("retirada", { miembro: "M3" });
  // La firma con la votación abierta, o se fue antes.
  assert.equal(faltaALaVotacion(con([], [asiste]), "M3"), "tarde");
  assert.match(notaDelVoto(con([], [asiste]), REGLAS, "M3") ?? "", /cuando ya estaba abierta/);
  assert.equal(faltaALaVotacion(con([asiste, seVa]), "M3"), "salida");
  assert.match(notaDelVoto(con([asiste, seVa]), REGLAS, "M3") ?? "", /firmaste que te ibas/);
  // Asiste, vuelve, o se va con la votación ya abierta: vota.
  for (const exp of [con([asiste]), con([seVa, asiste]), con([asiste], [seVa])]) {
    assert.equal(faltaALaVotacion(exp, "M3"), null);
    assert.ok(actosQueTocan(exp, "tesoreria", REGLAS, "M3").principales.includes("voto"));
  }
  // Lo que la página no puede saber no lo esconde: decide la instancia.
  for (const e of [
    acto("delegacion", { miembro: "M3", en: "M1" }),
    acto("registrado_en_sesion", { que: "asistencia", miembros: ["M3"] }),
    { cabecera: { tipo: "asistencia" }, contenido: null },
  ]) {
    assert.equal(faltaALaVotacion(con([e]), "M3"), null, e.cabecera.tipo);
  }
  assert.equal(faltaALaVotacion(con([acto("registrado_en_sesion", { que: "asistencia", miembros: ["M4"] })]), "M3"), "nunca");
  // Si la votación se repite, vota quien firmó tarde en la anterior.
  const otraRonda = con([], [asiste]);
  const cierre = { cabecera: { tipo: "cierre" }, contenido: { ronda: 1, resultado: "repetir" } };
  const apertura = structuredClone(otraRonda.entradas[7]);
  apertura.contenido.ronda = 2;
  otraRonda.entradas.push(cierre, apertura);
  assert.equal(faltaALaVotacion(otraRonda, "M3"), null);
  // Por escrito no hay asistencia.
  assert.equal(faltaALaVotacion(hasta("v1-a1.json", 6), "M3"), null);
});

test("lo registrado en la sesión se distingue de lo firmado (#110, D68, V16)", () => {
  // V16: 3 asiste M1, 4 M2, 5 registrada la de M3 y M4, 6 se abre la votación,
  // 7 vota M1, 8 M2, 9 registrados los votos de M3 y M4, 10 vota M3, 11 cierre.
  const ahora = new Date("2026-03-06T18:19:00Z");
  const reglas = { ...REGLAS, conflicto_de_intereses: { excluye_de: ["deliberacion", "votacion"] } };
  const pendiente = (/** @type {any} */ exp, /** @type {string} */ miembro) => pendienteDelAsunto({ exportacion: exp, reglas, miembro, ahora });

  // La asistencia: ni pendiente ni un impedimento para votar.
  const asistidos = hasta("v16-a1.json", 6);
  assert.match(comoVaElAsunto(asistidos, reglas).join(" "), /Han firmado su asistencia 2 de 4 miembros, y otros dos miembros han registrado la de 2 más\./);
  assert.ok(!actosQueTocan(asistidos, "tesoreria", reglas, "M3").principales.includes("asistencia"));
  assert.equal(notaDelVoto(asistidos, reglas, "M3"), null);
  assert.deepEqual(notasDeLoRegistrado(asistidos, reglas, "M3"), [
    "Tu asistencia a la sesión está registrada, aunque no la has firmado. La registró M2 y la confirmó M1.",
  ]);
  assert.deepEqual(notasDeLoRegistrado(asistidos, reglas, "M1"), []);
  assert.equal(faltaALaVotacion(hasta("v16-a1.json", 7), "M3"), null);
  assert.deepEqual(pendiente(hasta("v16-a1.json", 7), "M3").deberes.map((d) => d.clave), ["voto"]);

  // El voto registrado cuenta, y M3 puede firmar el suyo: no es un deber.
  const votado = hasta("v16-a1.json", 10);
  const va = comoVaElAsunto(votado, reglas).join(" ");
  assert.match(va, /Han votado 4 de 4 miembros con voto\./);
  assert.match(va, /De esos votos, 2 no los firmó su titular: los registraron y confirmaron otros dos miembros\./);
  assert.doesNotMatch(va, /favor|contra/);
  const deM3 = actosQueTocan(votado, "tesoreria", reglas, "M3");
  assert.ok(deM3.principales.includes("voto"));
  assert.ok(!loPendiente(votado, deM3.principales, "M3").includes("voto"));
  assert.deepEqual(pendiente(votado, "M3").deberes, []);
  assert.equal(pendiente(votado, "M3").hecho, "Tu voto está registrado: no lo has firmado tú.");
  assert.match(notasDeLoRegistrado(votado, reglas, "M3")[1], /^Tu voto está registrado en papel: a favor\. Lo registró M2 y lo confirmó M1\. Si no es lo que votaste, firma el tuyo/);

  // M3 firma el suyo: vale ese.
  const firmado = hasta("v16-a1.json", 11);
  assert.match(comoVaElAsunto(firmado, reglas).join(" "), /Han votado 4 de 4.*De esos votos, 1 no lo firmó su titular: lo registraron/);
  assert.match(notasDeLoRegistrado(firmado, reglas, "M3").at(-1) ?? "", /^También está registrado un voto tuyo en papel: a favor\..*Cuenta el que firmaste tú\.$/);
  assert.equal(pendiente(firmado, "M3").hecho, "Ya has votado.");
  const cerrado = hasta("v16-a1.json", 12);
  assert.match(comoVaElAsunto(cerrado, reglas).join(" "), /De los votos que cuentan, 1 no lo firmó su titular/);
  assert.deepEqual(notasDeLoRegistrado(cerrado, reglas, "M4"), ["En la votación contó el voto que tienes registrado en papel: a favor. Lo registró M2 y lo confirmó M1."]);

  // Lo que ha pasado dice quién registró qué, y no qué votó nadie.
  const frases = historiaDelAsunto(firmado, reglas).map((h) => h.frase);
  assert.equal(frases[0], "M3 firmó su voto. Cuenta este, y no el que tenía registrado.");
  assert.equal(frases[1], "M2 registró y M1 confirmó los votos en papel de M3 y M4.");
  assert.equal(frases[5], "M2 registró y M1 confirmó la asistencia de M3 y M4.");
  const borrada = structuredClone(asistidos);
  borrada.entradas[5].contenido = null;
  assert.equal(historiaDelAsunto(borrada, reglas)[0].frase, "Lo que dos miembros registraron en la sesión por quien no firma.");

  // Una salida o un conflicto registrados: prevalece el voto que firma el miembro.
  const registro = (/** @type {string} */ que, /** @type {string[]} */ miembros) => ({
    cabecera: { tipo: "registrado_en_sesion" },
    contenido: { acto: { que, miembros }, firmas: [{ miembro: "M2" }, { miembro: "M1" }] },
  });
  const con = (/** @type {number} */ n, /** @type {any[]} */ mas) => {
    const exp = hasta("v16-a1.json", n);
    exp.entradas.push(...mas);
    return exp;
  };
  const conConflicto = con(10, [registro("conflicto", ["M3"])]);
  assert.match(comoVaElAsunto(conConflicto, reglas).join(" "), /Han votado 3 de 4.*No vota, por un conflicto de intereses: M3\./);
  assert.ok(actosQueTocan(conConflicto, "tesoreria", reglas, "M3").principales.includes("voto"), "puede firmar el suyo");
  const notas = notasDeLoRegistrado(conConflicto, reglas, "M3").join(" ");
  assert.match(notas, /Está registrado que tienes un conflicto de intereses, y las reglas del órgano te excluyen.*firma tu voto/);
  assert.match(notas, /No cuenta, por el conflicto de intereses\./);
  const votoDeM3 = exportacion("v16-a1.json").entradas[10];
  assert.match(comoVaElAsunto(con(10, [registro("conflicto", ["M3"]), votoDeM3]), reglas).join(" "), /Han votado 4 de 4/);
  assert.equal(historiaDelAsunto(conConflicto, reglas)[0].frase, "M2 registró y M1 confirmó un conflicto de intereses de M3.");
  const seFue = con(6, [registro("retirada", ["M3", "M4"])]);
  assert.match(notasDeLoRegistrado(seFue, reglas, "M3")[0], /Está registrado que te fuiste de la sesión\..*firma tu asistencia/);
  assert.equal(historiaDelAsunto(seFue, reglas)[0].frase, "M2 registró y M1 confirmó que M3 y M4 se fueron de la sesión.");
  // Quien firmó su salida no vuelve porque otros registren su asistencia.
  const salio = hasta("v16-a1.json", 7);
  salio.entradas.splice(5, 0, { cabecera: { tipo: "retirada" }, contenido: { acto: { miembro: "M3" } } });
  assert.equal(faltaALaVotacion(salio, "M3"), "salida");
  // Otra convocatoria deja atrás lo registrado en la anterior.
  assert.deepEqual(notasDeLoRegistrado(con(6, [exportacion("v16-a1.json").entradas[2]]), reglas, "M3"), []);
});

test("registrar y confirmar lo de quien no firma: a quién se lo ofrece la página y qué arma (#110, D68, V16)", () => {
  const FUERA = { medios: ["papel", "mano_alzada"], registra: "secretaria", confirma: "presidencia" };
  const reglas = {
    ...REGLAS,
    conflicto_de_intereses: { excluye_de: ["deliberacion", "votacion"] },
    voto: { opciones: ["a_favor", "en_contra", "abstencion"], se_puede_cambiar_hasta_el_cierre: false, fuera_de_la_plataforma: FUERA },
  };
  const nucleo = { hashEntrada: (/** @type {string} */ c) => `h${JSON.parse(c).n}`, huellaActo: () => new Uint8Array(32) };
  const puede = (/** @type {number} */ n, yo = "M2", r = reglas, posicion = null) => loQuePuedeRegistrar(hasta("v16-a1.json", n), yo, /** @type {any} */ (r), posicion);

  // Solo el cargo que registra, si las reglas lo admiten y la sesión no es telemática.
  assert.equal(puede(5, "M1"), null);
  assert.equal(puede(5, "M3"), null);
  assert.equal(puede(5, "M2", /** @type {any} */ (REGLAS)), null);
  assert.equal(puede(2), null, "sin convocatoria no hay sesión");
  assert.equal(puede(12), null, "con el cierre, se acabó");
  const telematica = hasta("v16-a1.json", 5);
  telematica.entradas[2].contenido.acto.forma = "telematica";
  assert.equal(loQuePuedeRegistrar(telematica, "M2", /** @type {any} */ (reglas), null), null);
  // Antes, los dos cargos firman su asistencia.
  assert.match(puede(4)?.motivo ?? "", /^Antes de registrar nada, firma tu asistencia/);
  const sinM1 = hasta("v16-a1.json", 5);
  sinM1.entradas.splice(3, 1);
  assert.match(loQuePuedeRegistrar(sinM1, "M2", /** @type {any} */ (reglas), null)?.motivo ?? "", /quien confirma: el cargo «presidencia»/);
  // En la sesión: quien no ha firmado. Con la votación abierta, los votos.
  assert.deepEqual(puede(5), {
    motivo: null,
    medios: FUERA.medios,
    confirman: [{ miembro: "M1", cita: false }],
    de: { asistencia: ["M3", "M4"], retirada: ["M1"], conflicto: ["M1", "M3", "M4"], voto: [] },
  });
  assert.deepEqual(puede(6)?.de, { asistencia: [], retirada: ["M1", "M3", "M4"], conflicto: ["M1", "M3", "M4"], voto: [] });
  assert.deepEqual(puede(9)?.de.voto, ["M3", "M4"]);
  assert.deepEqual(puede(10)?.de.voto, [], "un voto registrado no se cambia");
  const cambia = { ...reglas, voto: { ...reglas.voto, se_puede_cambiar_hasta_el_cierre: true } };
  assert.deepEqual(puede(10, "M2", cambia)?.de.voto, ["M3", "M4"]);
  assert.deepEqual(puede(11, "M2", cambia)?.de.voto, ["M4"], "M3 ya firmó el suyo");
  const sinAsistencia = hasta("v16-a1.json", 9);
  sinAsistencia.entradas.splice(5, 1);
  assert.deepEqual(loQuePuedeRegistrar(sinAsistencia, "M2", /** @type {any} */ (reglas), null)?.de.voto, [], "quien no asiste no vota");

  // El acto es el del ejemplo, salvo los hashes de este núcleo de prueba.
  const armar = (/** @type {number} */ n, /** @type {any} */ eleccion, posicion = null) =>
    actoRegistrado(hasta("v16-a1.json", n), /** @type {any} */ (nucleo), { confirma: "M1", ...eleccion }, "M2", /** @type {any} */ (reglas), posicion, "2026-03-06T18:18:00Z");
  const deEjemplo = exportacion("v16-a1.json").entradas[9].contenido.acto;
  const votos = armar(9, { que: "voto", medio: "papel", votos: deEjemplo.votos });
  assert.deepEqual(Object.keys(votos).sort(), Object.keys(deEjemplo).sort());
  assert.deepEqual({ ...votos, apertura: 0, cabeza: 0, convocatoria: 0, fecha: 0 }, { ...deEjemplo, apertura: 0, cabeza: 0, convocatoria: 0, fecha: 0 });
  assert.deepEqual([votos.apertura, votos.convocatoria, votos.cabeza], ["h0", "h2", "h8"]);
  const asistencia = armar(5, { que: "asistencia", miembros: ["M3", "M4"] });
  assert.deepEqual(Object.keys(asistencia).sort(), Object.keys(exportacion("v16-a1.json").entradas[5].contenido.acto).sort());
  assert.throws(() => armar(5, { que: "asistencia", miembros: [] }), /al menos un miembro/);
  assert.throws(() => armar(5, { que: "conflicto", miembros: ["M1"] }), /nadie registra lo suyo/);
  assert.throws(() => armar(5, { que: "voto", medio: "papel", votos: deEjemplo.votos }), /no se puede registrar de M3/);
  assert.throws(() => armar(9, { que: "voto", medio: "correo", votos: deEjemplo.votos }), /cómo se ha votado/);
  assert.throws(() => armar(9, { que: "voto", medio: "papel", votos: [{ miembro: "M3", opcion: "bloqueo" }] }), /no admiten la opción/);

  // Quien confirma lee la lista entera, voto a voto.
  assert.deepEqual(resumenDeActo(votos, /** @type {any} */ (reglas)), [
    "Se registran 2 votos en papel, en la ronda 1, sobre el texto que se vota:",
    "M3: a favor.",
    "M4: a favor.",
    "Lo firman dos miembros: quien lo registra y quien lo confirma. Compruébalo todo antes de firmar.",
  ]);
  assert.equal(resumenDeActo(asistencia, /** @type {any} */ (reglas))[0], "Se registra que M3 y M4 asisten a la sesión.");
  assert.match(resumenDeActo(armar(5, { que: "conflicto", miembros: ["M3"] }), /** @type {any} */ (reglas))[0], /no cuenta su voto, salvo que lo firme su titular\.$/);
  assert.match(resumenDeActo({ ...votos, votos: [{ miembro: "M3" }] }, /** @type {any} */ (reglas))[0], /no la firmes/);

  // El paquete: primero quien registra y después quien confirma, en su asunto.
  const { organo, asunto } = votos;
  const enlace = enlaceDe("https://v.example", organo, "paquete", { acto: votos, firmas: [] }, asunto);
  assert.equal(leerEnlace(enlace)?.asunto, asunto);
  let paquete = leerPaquete(enlace, organo, asunto);
  assert.throws(() => leerPaquete(enlace, organo, "A-99"), /la lista es del asunto/);
  assert.throws(() => leerPaquete(JSON.stringify({ ...votos, votos: [{ miembro: "M3" }] }), organo, asunto), /no se puede leer/);
  const exp = hasta("v16-a1.json", 9);
  const posibles = (/** @type {string} */ yo) => papelesPosibles(paquete, null, yo, exp, /** @type {any} */ (reglas));
  assert.deepEqual(papelesQueFaltan(paquete), ["registra", "confirma"]);
  assert.deepEqual([posibles("M2"), posibles("M1"), posibles("M3"), posibles("")], [["registra"], [], [], []]);
  assert.throws(() => ponerFirma(paquete, "confirma", "M1", {}), /antes de confirmar/);
  paquete = ponerFirma(paquete, "registra", "M2", { metodo: "webauthn" });
  assert.deepEqual([posibles("M2"), posibles("M1")], [[], ["confirma"]]);
  assert.equal(firmanteDe(paquete, "confirma", null, "M1", exp, /** @type {any} */ (reglas)).passkeys.length, 1);
  assert.throws(() => firmanteDe(paquete, "confirma", null, "M3", exp, /** @type {any} */ (reglas)), /cargo «presidencia», y tú \(M3\)/);
  const conM1 = { ...paquete, acto: { ...votos, votos: [{ miembro: "M1", opcion: "a_favor" }] } };
  assert.throws(() => firmanteDe(conM1, "confirma", null, "M1", exp, /** @type {any} */ (reglas)), /nadie registra lo suyo/);
  paquete = ponerFirma(paquete, "confirma", "M1", { metodo: "webauthn" });
  assert.deepEqual(paquete.firmas.map((f) => f.miembro), ["M2", "M1"]);
  assert.deepEqual(papelesQueFaltan(paquete), []);

  // Un cargo que cambió después de abrirse el asunto: el acto cita el registro
  // del órgano, y los dos cargos salen de esa posición (D50).
  const sustituida = hasta("v16-a1.json", 5);
  sustituida.entradas[0].contenido.acto.registro_organo ??= { n: 0, cabeza: "h" };
  sustituida.entradas[4].contenido.acto.miembro = "M3";
  const posicion = /** @type {any} */ ({
    n: 4,
    cabeza: "c4",
    composicion: [
      { miembro: "M1", cargo: "presidencia" },
      { miembro: "M3", cargo: "secretaria" },
    ],
  });
  assert.equal(loQuePuedeRegistrar(sustituida, "M3", /** @type {any} */ (reglas), null), null);
  assert.deepEqual(loQuePuedeRegistrar(sustituida, "M3", /** @type {any} */ (reglas), posicion)?.confirman, [{ miembro: "M1", cita: true }]);
  const citado = actoRegistrado(sustituida, /** @type {any} */ (nucleo), { que: "asistencia", confirma: "M1", miembros: ["M4"] }, "M3", /** @type {any} */ (reglas), posicion, "2026-03-06T18:18:00Z");
  assert.deepEqual(citado.registro_organo, { n: 4, cabeza: "c4" });
});

test("la oposición, en «Otros actos» para quien ya ha votado, con lo que pasa con su voto (#100)", () => {
  const con = (/** @type {any} */ escrito, /** @type {any} */ mas = {}) => ({
    ...REGLAS,
    ...mas,
    procedimiento_escrito: { ...REGLAS.procedimiento_escrito, oposicion_hasta: "hasta_cerrar_votacion", ...escrito },
  });
  const sesion = con({ oposicion_minimo: 1, oposicion_efecto: "pasa_a_sesion" });
  // V1: 5 M1, 6 M2, 7 M3, 8 cierre. Con el voto de M1, y no el de M3.
  const votando = hasta("v1-a1.json", 6);
  const deM1 = actosQueTocan(votando, "presidencia", sesion, "M1");
  assert.ok(!deM1.principales.includes("oposicion") && deM1.otros.includes("oposicion"));
  const nota = notaDeLaOposicion(votando, sesion, "M1") ?? "";
  assert.match(nota, /^Ya has votado\. Oponerte no es votar en contra/);
  assert.match(nota, /Basta con que se oponga un miembro: el asunto pasa a una reunión, y los votos de esta ronda, también el tuyo, no cuentan/);
  assert.match(notaDeLaOposicion(votando, con({ oposicion_minimo: 2, oposicion_efecto: "decae" }), "M1") ?? "", /Si se oponen 2 miembros: el asunto termina sin acuerdo/);
  // Una instancia que no dice el efecto.
  assert.match(notaDeLaOposicion(votando, con({}), "M1") ?? "", /llegan al mínimo de las reglas/);
  // Quien no ha votado, igual que antes.
  assert.ok(actosQueTocan(votando, "tesoreria", sesion, "M3").principales.includes("oposicion"));
  assert.equal(notaDeLaOposicion(votando, sesion, "M3"), null);
  // Fuera de plazo no hay nada que avisar.
  assert.equal(notaDeLaOposicion(votando, REGLAS, "M1"), null);
  assert.equal(notaDeLaOposicion(hasta("v1-a1.json", 9), sesion, "M1"), null);
  // Quien está excluido por un conflicto ya sabe que su voto no cuenta (D69).
  const excluye = con({ oposicion_minimo: 1, oposicion_efecto: "pasa_a_sesion" }, { conflicto_de_intereses: { excluye_de: ["votacion"] } });
  assert.equal(notaDeLaOposicion(hasta("v14-a1.json", 9), excluye, "M3"), null);
  // Un asunto que no se vota no cambia.
  assert.ok(actosQueTocan(hasta("v5-a1.json", 4), "tesoreria", sesion, "M3").principales.includes("oposicion"));
});

test("lo que ha pasado, de lo último a lo primero, también con el contenido borrado", () => {
  const v1 = historiaDelAsunto(exportacion("v1-a1.json"));
  assert.equal(v1.length, 12);
  assert.deepEqual(v1[0], { fecha: "2026-03-07T12:00:00Z", frase: "M1 visó el acta." });
  assert.deepEqual(
    v1.slice(1, 6).map((h) => h.frase),
    ["M2 levantó el acta.", "La instancia escribió el acta.", "Se cerró la votación: se adoptó el acuerdo.", "M3 votó.", "M2 votó."],
  );
  assert.equal(v1.at(-1)?.frase, "M1 abrió el asunto.");
  assert.equal(v1.at(-2)?.frase, "Llegó la versión v1 de la propuesta.");
  assert.equal(v1.at(-5)?.frase, "Se abrió la votación de la versión v2.");
  const v2 = historiaDelAsunto(exportacion("v2-a1.json")).map((h) => h.frase);
  assert.ok(v2.includes("M2 se opuso al procedimiento escrito."));
  assert.ok(v2.includes("Por las oposiciones, el asunto pasó a sesión."));
  assert.ok(v2.includes("M1 firmó su asistencia."));
  assert.ok(v2.some((f) => /^M1 convocó la sesión para el /.test(f)));
  const v12 = historiaDelAsunto(exportacion("v12-a1.json")).map((h) => h.frase);
  assert.ok(v12.includes("M3 firmó el acuse de lectura de la versión v2."));
  assert.ok(v12.includes("Terminó la deliberación: se da cuenta de la versión v2."));
  // Con el contenido borrado (R17), lo que dice el tipo de cada entrada.
  const borrado = historiaDelAsunto(exportacion("v1-a1-borrado.json")).map((h) => h.frase);
  assert.deepEqual(borrado.slice(0, 3), ["Una firma del acta.", "Una firma del acta.", "La instancia escribió el acta."]);
  assert.equal(borrado.at(-1), "M1 abrió el asunto.");
  assert.equal(borrado.at(-2), "Llegó una versión de la propuesta.");
  // Y el asunto borrado se lee entero: el acta tiene sus dos firmas.
  assert.deepEqual(firmasDelActa(exportacion("v1-a1-borrado.json"), REGLAS)?.faltan, []);
  assert.match(comoVaElAsunto(exportacion("v1-a1-borrado.json"), REGLAS).join(" "), /La votación terminó\. El registro ya no guarda su resultado\./);
});

test("lo que queda por firmar: lo que toca menos lo ya firmado", () => {
  const todos = /** @type {const} */ (["voto", "oposicion", "asistencia", "firma_acta", "enterado"]);
  // V1 con dos votos: M1 y M2 ya han votado, M3 no.
  const v1 = hasta("v1-a1.json", 7);
  assert.deepEqual(actosPendientes(v1, ["voto"], "M1"), []);
  assert.deepEqual(actosPendientes(v1, ["voto"], "M3"), ["voto"]);
  // Con el acta, M2 la levantó; M1 todavía no la ha visado.
  const acta = hasta("v1-a1.json", 11);
  assert.deepEqual(actosPendientes(acta, ["firma_acta"], "M2"), []);
  assert.deepEqual(actosPendientes(acta, ["firma_acta"], "M1"), ["firma_acta"]);
  // La asistencia es a la última convocatoria; la oposición, una vez en el asunto (V2).
  const v2 = hasta("v2-a1.json", 7);
  assert.deepEqual(actosPendientes(v2, todos, "M2"), ["voto", "firma_acta", "enterado"]);
  assert.deepEqual(actosPendientes(v2, todos, "M3"), ["voto", "oposicion", "asistencia", "firma_acta", "enterado"]);
  // Sin saber quién es, todo lo que toca.
  assert.deepEqual(actosPendientes(v2, todos, null), [...todos]);
});

test("el voto de quien delegó: cómo va, lo que ha pasado y lo que se le dice (#148, D71, V17)", () => {
  // V17: 3 M3 delega en M1, 4 asiste M1, 5 M2, 6 se abre la votación, 7 vota M1,
  // 8 M2, 9 M1 en nombre de M3, 10 cierre, 11 acta.
  const ahora = new Date("2026-03-06T18:19:00Z");
  const reglas = /** @type {any} */ ({
    ...REGLAS,
    voto: { opciones: ["a_favor", "en_contra", "abstencion"], se_puede_cambiar_hasta_el_cierre: false },
    conflicto_de_intereses: { excluye_de: ["deliberacion", "votacion"] },
    delegacion: { permitida: true, en: "miembros_con_voto", maximo_por_persona: 1 },
  });
  const deM3 = [{ entrada: 3, miembro: "M3", por: "M1" }];
  const nota = (/** @type {any} */ exp, r = deM3, quien = "M3") => notasDeLaDelegacion(delegacionDe(exp, reglas, quien, r), reglas).join(" ");
  const pendiente = (/** @type {any} */ exp, r = deM3, miembro = "M3") =>
    pendienteDelAsunto({ exportacion: exp, reglas, miembro, representados: r, ahora });
  const va = (/** @type {any} */ exp, r = deM3) => comoVaElAsunto(exp, reglas, r).join(" ");
  const con = (/** @type {number} */ n, /** @type {any[]} */ ...mas) => {
    const exp = hasta("v17-a1.json", n);
    exp.entradas.push(...mas);
    return exp;
  };
  const acto = (/** @type {string} */ tipo, /** @type {any} */ campos) => ({ cabecera: { tipo }, contenido: { acto: { ronda: 1, ...campos } } });

  // Antes de la votación: ni la asistencia ni una nota que la pida.
  const antes = hasta("v17-a1.json", 6);
  assert.match(va(antes), /Han firmado su asistencia 2 de 3 miembros\. Ha delegado su voto: M3 en M1\./);
  assert.match(nota(antes), /^Has delegado tu voto en M1 para esta sesión\. Si al final asistes/);
  assert.equal(notaDelVoto(antes, reglas, "M3"), null);
  assert.deepEqual(pendiente(antes).deberes, []);
  assert.equal(pendiente(antes).hecho, "Has delegado tu voto en M1.");
  assert.equal(nota(antes, deM3, "M2"), "");

  // Abierta, sin que su representante haya votado por él.
  const abierta = hasta("v17-a1.json", 9);
  assert.match(va(abierta), /Han votado 2 de 3 miembros con voto\./);
  assert.match(nota(abierta), /^M1 te representa en esta votación y todavía no ha votado en tu nombre\./);
  assert.deepEqual(pendiente(abierta).deberes, []);
  assert.equal(pendiente(abierta).hecho, "M1 te representa en esta votación.");
  // Sin la respuesta del núcleo, no dice que cuente ni que no.
  assert.equal(nota(abierta, /** @type {any} */ (null)), "Has delegado tu voto en M1 para esta sesión.");
  // La delegación no cuenta: no se le pide un voto que la instancia rechaza.
  assert.match(nota(abierta, []), /la delegación no cuenta en esta votación/);
  assert.equal(pendiente(abierta, []).hecho, "No votas: tu delegación no cuenta en esta votación.");

  // El representante vota por él.
  const votado = hasta("v17-a1.json", 10);
  assert.match(va(votado), /Han votado 3 de 3.*De esos votos, 1 lo firmó un representante: M1 por M3\./);
  assert.doesNotMatch(va(votado), /favor|contra/);
  assert.match(nota(votado), /^M1 ha votado en tu nombre: a favor\. Si quieres votar otra cosa, firma tu voto/);
  assert.deepEqual(pendiente(votado).deberes, []);
  assert.equal(pendiente(votado).hecho, "M1 ha votado en tu nombre.");
  assert.ok(actosQueTocan(votado, "tesoreria", reglas, "M3").principales.includes("voto"), "puede firmar el suyo");
  const frases = historiaDelAsunto(votado, reglas).map((h) => h.frase);
  assert.equal(frases[0], "M1 votó en nombre de M3.");
  assert.equal(frases[6], "M3 delegó su voto en M1.");

  // M3 firma el suyo: cuenta ese, y una sola vez.
  const suyo = con(10, acto("voto", { miembro: "M3", opcion: "en_contra" }));
  assert.match(va(suyo), /Han votado 3 de 3 miembros/);
  assert.doesNotMatch(va(suyo), /representante/);
  assert.equal(nota(suyo), "M1 también votó en tu nombre: a favor. Cuenta el voto que firmaste tú.");
  assert.equal(pendiente(suyo).hecho, "Ya has votado.");
  assert.equal(historiaDelAsunto(suyo, reglas)[0].frase, "M3 firmó su voto. Cuenta este, y no el que M1 firmó en su nombre.");

  // Un conflicto del representante: no cuentan ni el suyo ni el que firmó por M3.
  const conflicto = con(10, acto("conflicto", { miembro: "M1" }));
  assert.match(va(conflicto), /Han votado 1 de 3.*No vota, por un conflicto de intereses: M1\./);
  assert.match(nota(conflicto), /un conflicto de intereses lo excluye de la votación/);
  assert.deepEqual(pendiente(conflicto).deberes.map((d) => d.clave), ["voto"]);
  assert.equal(historiaDelAsunto(conflicto, reglas)[0].frase, "M1 declaró un conflicto de intereses. No cuentan su voto ni el que firmó en nombre de M3.");
  // Y uno de quien delegó.
  const deQuienDelego = con(10, acto("conflicto", { miembro: "M3" }));
  assert.match(va(deQuienDelego), /Han votado 2 de 3/);
  assert.equal(nota(deQuienDelego), "");
  assert.equal(historiaDelAsunto(deQuienDelego, reglas)[0].frase, "M3 declaró un conflicto de intereses. Su voto no cuenta.");

  // Votar dos veces por el mismo: según las reglas.
  const otraVez = con(10, acto("voto_delegado", { miembro: "M1", en_nombre_de: "M3", opcion: "en_contra" }));
  assert.match(nota(otraVez), /en tu nombre: a favor/);
  assert.equal(historiaDelAsunto(otraVez, reglas)[0].frase, "M1 votó otra vez en nombre de M3. Cuenta el primero.");
  const cambia = { ...reglas, voto: { ...reglas.voto, se_puede_cambiar_hasta_el_cierre: true } };
  assert.match(notasDeLaDelegacion(delegacionDe(otraVez, cambia, "M3", deM3), cambia)[0], /en tu nombre: en contra/);
  assert.equal(historiaDelAsunto(otraVez, cambia)[0].frase, "M1 cambió el voto que firmó en nombre de M3.");

  // Cerrada. Un conflicto posterior al cierre no la toca (D69).
  const cerrada = hasta("v17-a1.json", 11);
  for (const exp of [cerrada, con(11, acto("conflicto", { miembro: "M1" }))]) {
    assert.match(va(exp), /2 a favor, 1 en contra.*De los votos que cuentan, 1 lo firmó un representante: M1 por M3\./);
    assert.equal(nota(exp), "En la votación contó el voto que M1 firmó en tu nombre: a favor.");
  }

  // Asistir prevalece: su delegación ya no está.
  const asiste = structuredClone(antes);
  asiste.entradas.push(acto("asistencia", { miembro: "M3" }));
  assert.equal(delegacionDe(asiste, reglas, "M3", null), null);
  // Con otra convocatoria, la delegación de la anterior no vale.
  assert.equal(delegacionDe(con(6, exportacion("v17-a1.json").entradas[2]), reglas, "M3", null), null);
  // Si las reglas no admiten delegar, no se dice nada.
  const sin = { ...reglas, delegacion: { permitida: false, en: null, maximo_por_persona: null } };
  assert.equal(delegacionDe(votado, sin, "M3", deM3), null);
  assert.equal(delegacionDe(votado, /** @type {any} */ (REGLAS), "M3", deM3), null);
});

test("cuándo se pregunta al núcleo a quién se representa (#148, D70)", () => {
  const reglas = /** @type {any} */ ({ ...REGLAS, delegacion: { permitida: true, en: "miembros_con_voto", maximo_por_persona: 1 } });
  assert.equal(rondaConRepresentados(hasta("v17-a1.json", 6), reglas), null, "sin votación");
  const passkeys = hasta("v17-a1.json", 7);
  passkeys.entradas[3].contenido.firma.metodo = "webauthn";
  assert.equal(rondaConRepresentados(passkeys, reglas), 1);
  assert.equal(rondaConRepresentados(exportacion("v17-a1.json"), /** @type {any} */ (REGLAS)), null, "sin permiso");
  assert.equal(rondaConRepresentados(exportacion("v1-a1.json"), reglas), null, "por escrito");
  // La delegación de V17 va firmada con certificado: sin autoridades de confianza no se sabe.
  assert.equal(rondaConRepresentados(exportacion("v17-a1.json"), reglas), null);
});

test("delegar y votar por quien delegó: a quién se lo ofrece la página y qué arma (#148, D70, D71, V17)", () => {
  const reglas = /** @type {any} */ ({
    ...REGLAS,
    voto: { opciones: ["a_favor", "en_contra", "abstencion"], se_puede_cambiar_hasta_el_cierre: false },
    conflicto_de_intereses: { excluye_de: ["deliberacion", "votacion"] },
    delegacion: { permitida: true, en: "miembros_con_voto", maximo_por_persona: 1 },
  });
  const nucleo = /** @type {any} */ ({ hashEntrada: (/** @type {string} */ c) => `h${JSON.parse(c).n}` });
  const deM3 = [{ entrada: 3, miembro: "M3", por: "M1" }];
  const acto = (/** @type {string} */ tipo, /** @type {any} */ campos) => ({ cabecera: { tipo }, contenido: { acto: { ronda: 1, ...campos } } });
  const con = (/** @type {number} */ n, /** @type {any[]} */ ...mas) => {
    const exp = hasta("v17-a1.json", n);
    exp.entradas.push(...mas);
    return exp;
  };
  const actos = (/** @type {any} */ exp, yo = "M1", r = deM3, rr = reglas) => actosQueTocan(exp, null, rr, yo, [], r);
  const ofrece = (/** @type {any} */ a, /** @type {any} */ t) => a.principales.includes(t) || a.otros.includes(t) || a.cerrados.includes(t);

  // Delegar: con la sesión convocada, quien no asiste y antes de la votación.
  assert.deepEqual(enQuienDelegar(hasta("v17-a1.json", 2), reglas, "M3"), [], "sin convocatoria");
  const convocada = hasta("v17-a1.json", 3);
  assert.deepEqual(enQuienDelegar(convocada, reglas, "M3"), ["M1", "M2"]);
  assert.ok(actos(convocada, "M3").otros.includes("delegacion"));
  assert.deepEqual(enQuienDelegar(hasta("v17-a1.json", 4), reglas, "M2"), ["M3"], "M1 ya tiene el máximo");
  assert.deepEqual(enQuienDelegar(hasta("v17-a1.json", 4), reglas, "M3"), ["M1", "M2"], "puede cambiar de representante");
  assert.deepEqual(enQuienDelegar(hasta("v17-a1.json", 5), reglas, "M1"), [], "quien asiste no delega");
  assert.deepEqual(enQuienDelegar(hasta("v17-a1.json", 7), reglas, "M3"), [], "con la votación abierta ya no cuenta");
  assert.deepEqual(enQuienDelegar(exportacion("v17-a1.json"), reglas, "M3"), []);
  const sinCredencial = structuredClone(convocada);
  sinCredencial.entradas[0].contenido.acto.censo.find((/** @type {any} */ m) => m.miembro === "M2").credenciales = [];
  assert.deepEqual(enQuienDelegar(sinCredencial, reglas, "M3"), ["M1"], "quien no firma no puede representar");
  const sinVoto = structuredClone(convocada);
  sinVoto.entradas[0].contenido.acto.censo.find((/** @type {any} */ m) => m.miembro === "M2").voto = false;
  assert.deepEqual(enQuienDelegar(sinVoto, reglas, "M3"), ["M1"]);
  assert.deepEqual(enQuienDelegar(sinVoto, { ...reglas, delegacion: { ...reglas.delegacion, en: "cualquier_miembro" } }, "M3"), ["M1", "M2"]);
  assert.deepEqual(camposDe(convocada, nucleo, "delegacion", { en: "M1" }), { convocatoria: "h2", en: "M1" });
  assert.throws(() => camposDe(convocada, nucleo, "delegacion", { en: "" }), /elige en quién/);

  // A quien representa se le dice antes que asista.
  assert.deepEqual(notasDeQuienRepresenta(hasta("v17-a1.json", 4), reglas, "M1"), [
    "M3 ha delegado su voto en ti para esta sesión. Para votar en su nombre, firma tu asistencia antes de que se abra la votación.",
  ]);
  assert.match(notasDeQuienRepresenta(hasta("v17-a1.json", 5), reglas, "M1")[0], /Cuando se abra la votación, votas también en su nombre\.$/);
  assert.deepEqual(notasDeQuienRepresenta(hasta("v17-a1.json", 5), reglas, "M2"), []);

  // Votar por él: pendiente aparte del voto propio, y también en el inicio.
  const abierta = hasta("v17-a1.json", 9);
  assert.ok(actos(abierta).principales.includes("voto_delegado"));
  assert.ok(!ofrece(actos(abierta, "M2"), "voto_delegado"));
  const ahora = new Date("2026-03-06T18:19:00Z");
  const p = pendienteDelAsunto({ exportacion: abierta, reglas, miembro: "M1", representados: deM3, ahora });
  // (M1 convocó la sesión: también le toca cerrar la votación.)
  assert.deepEqual(p.deberes.map((d) => [d.clave, d.titulo]), [
    ["voto_delegado", "Te toca votar en nombre de M3"],
    ["cerrar", "Te toca cerrar la votación de la sesión"],
  ]);
  const sinVotar = pendienteDelAsunto({ exportacion: hasta("v17-a1.json", 7), reglas, miembro: "M1", representados: deM3, ahora });
  assert.deepEqual(sinVotar.deberes.map((d) => d.clave), ["voto", "voto_delegado", "cerrar"]);
  // Si el núcleo no lo sabe, la página lo ofrece y la instancia decide.
  assert.ok(actos(abierta, "M1", /** @type {any} */ (null)).principales.includes("voto_delegado"));

  // El acto es el del ejemplo, salvo los hashes de este núcleo de prueba.
  const [de] = porQuienVota(abierta, reglas, "M1", deM3);
  const campos = camposDe(abierta, nucleo, "voto_delegado", { opcion: "a_favor", enNombreDe: de.miembro, delegacion: de.entrada });
  const delEjemplo = exportacion("v17-a1.json").entradas[9].contenido.acto;
  assert.deepEqual(campos, { ronda: 1, sha256_texto: delEjemplo.sha256_texto, opcion: "a_favor", delegacion: "h3", en_nombre_de: "M3" });
  assert.throws(() => camposDe(abierta, nucleo, "voto_delegado", { opcion: "a_favor", enNombreDe: "M3" }), /en nombre de quién/);
  assert.throws(() => camposDe(abierta, nucleo, "voto_delegado", { enNombreDe: "M3", delegacion: 3 }), /falta la opción/);
  assert.match(resumenDeActo(delEjemplo, reglas).join(" "), /^M1 vota «A favor» en nombre de M3 en la ronda 1.*No es el voto de M1: es el de M3/);
  assert.match(resumenDeActo({ tipo: "delegacion", miembro: "M3", en: "M1" }, reglas)[0], /^M3 delega su voto en M1 en este asunto/);

  // Por qué no puede: lo dice, y no lo ofrece.
  for (const [exp, r, motivo] of /** @type {[any, any, RegExp][]} */ ([
    [hasta("v17-a1.json", 10), deM3, /^Ya has votado en nombre de M3\. Las reglas/],
    [con(9, acto("voto", { miembro: "M3", opcion: "en_contra" })), deM3, /^M3 ha firmado su voto: cuenta el suyo/],
    [con(9, acto("conflicto", { miembro: "M1" })), deM3, /un conflicto de intereses te excluye de esta votación, también para votar por otros/],
    [con(9, acto("conflicto", { miembro: "M3" })), deM3, /^No se vota en nombre de M3: un conflicto de intereses lo excluye/],
    [abierta, [], /su delegación en ti no cuenta en esta votación/],
  ])) {
    assert.match(notasDeQuienRepresenta(exp, reglas, "M1", r)[0], motivo);
    assert.ok(!ofrece(actos(exp, "M1", r), "voto_delegado"), String(motivo));
  }
  // Con cambio de voto en las reglas, se puede otra vez, sin estar pendiente.
  const cambia = { ...reglas, voto: { ...reglas.voto, se_puede_cambiar_hasta_el_cierre: true } };
  assert.ok(actos(hasta("v17-a1.json", 10), "M1", deM3, cambia).otros.includes("voto_delegado"));
  assert.deepEqual(pendienteDelAsunto({ exportacion: hasta("v17-a1.json", 10), reglas: cambia, miembro: "M1", representados: deM3, ahora }).deberes.map((d) => d.clave), ["cerrar"]);
  // Quien delegó y no está representado no vota: la instancia lo rechazaría.
  assert.ok(actos(abierta, "M3", []).cerrados.includes("voto"));

  // Sin permiso en las reglas, ninguna de las dos aparece en ningún sitio.
  for (const n of [3, 5, 9, 10]) {
    for (const yo of ["M1", "M2", "M3"]) {
      for (const t of ["voto_delegado", "delegacion"]) assert.ok(!ofrece(actos(hasta("v17-a1.json", n), yo, deM3, REGLAS), t));
    }
  }
});

test("un votante invitado vota, asiste y declara conflictos, y nada más (D72, V18)", () => {
  const reglas = {
    ...REGLAS,
    convocatoria: { quien_convoca: ["presidencia"], formas: ["telematica"] },
    acta: { levanta: "secretaria", visa: "presidencia" },
    delegacion: { permitida: true, en: "miembros_con_voto", maximo_por_persona: 1 },
  };
  const todos = (/** @type {number} */ n, /** @type {string} */ m) => {
    const { principales, otros, cerrados } = actosQueTocan(hasta("v18-a1.json", n), null, reglas, m);
    return { principales, todos: [...principales, ...otros, ...cerrados].sort() };
  };
  const suyos = ["asistencia", "conflicto", "retirada", "voto"];
  // Convocada la sesión, su asistencia; en la votación, su voto.
  assert.deepEqual(todos(5, "I1").todos, suyos);
  assert.ok(todos(5, "I1").principales.includes("asistencia"));
  assert.deepEqual(todos(11, "I1").todos, suyos);
  assert.ok(todos(11, "I1").principales.includes("voto"));
  // Un miembro sigue teniendo los demás.
  assert.ok(todos(5, "M3").todos.includes("delegacion"));
  // Nadie delega en un invitado.
  assert.ok(!enQuienDelegar(hasta("v18-a1.json", 5), reglas, "M3").includes("I1"));

  const exp = hasta("v18-a1.json", 12);
  assert.equal(esInvitado(exp, "I1"), true);
  assert.equal(esInvitado(exp, "M1"), false);
  assert.equal(esInvitado(exp, ""), false);
  assert.deepEqual(quienesParticipan(exp).map((m) => m.miembro), ["M1", "M2", "M3", "I1"]);
  assert.equal(notaDeInvitados(exp), "I1 es votante invitado: no es miembro del órgano y vota solo en este asunto.");
  assert.equal(notaDeInvitados(hasta("v1-a1.json", 3)), "");
  // Los recuentos son sobre los cuatro, que no son todos miembros.
  assert.match(comoVaElAsunto(exp, reglas).join("\n"), /an votado 3 de 4 personas con voto\./);
  assert.match(comoVaElAsunto(hasta("v18-a1.json", 8), reglas).join("\n"), /Han firmado su asistencia 3 de 4 personas/);
  assert.match(comoVaElAsunto(hasta("v1-a1.json", 7), REGLAS).join("\n"), /miembros con voto\./);
});
