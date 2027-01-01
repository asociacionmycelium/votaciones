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

import {
  CLASES_DE_AVISO,
  bytesDeBase64,
  clasificarFichero,
  gruposDeAvisos,
  informeDe,
  resumenDeInforme,
  sha256Hex,
} from "../verificar/verificacion.js";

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
  assert.equal(casos.length, 180);
  for (const caso of casos) {
    // Los del registro del órgano y los de los recibos se verifican con los
    // suyos: la página todavía no los pide, así que se llama al núcleo directamente.
    const i = verificar(
      leer(`manipulaciones/${caso.fichero}`),
      caso.acta ? leer(caso.acta) : null,
      new TextDecoder().decode(confianza),
      caso.organo ? leer(`manipulaciones/${caso.organo}`) : null,
      caso.recibos ? leer(`manipulaciones/${caso.recibos}`) : null,
      caso.libro ? leer(`manipulaciones/${caso.libro}`) : null,
    );
    const [verifica, primero] = [i.verifica, i.fallos[0]];
    i.free();
    assert.equal(verifica, false, caso.fichero);
    assert.equal(primero, caso.primer_fallo, caso.fichero);
  }
});

test("sin confianza falla la firma con certificado, y una confianza mala es un error", () => {
  const r = informeDe(verificar, leer("v1-a1.json"), null, null);
  assert.equal(r.fallos[0], "entrada 7 (voto): el certificado no encadena con ninguna autoridad de confianza");
  assert.throws(() => informeDe(verificar, leer("v1-a1.json"), null, new TextEncoder().encode("{}")), /confianza/);
  assert.throws(() => informeDe(verificar, leer("v1-a1.json"), null, new Uint8Array([0xff])));
});

test("con el registro del órgano y los recibos, el informe trae los pasos 9 a 11", () => {
  const r = informeDe(
    verificar,
    leer("v1-a1.json"),
    leer("v1-a1-acta.txt"),
    leer("confianza-de-prueba.json"),
    leer("v1-organo.json"),
    leer("v1-a1-recibos.json"),
  );
  assert.deepEqual(r.fallos, []);
  assert.ok(r.ok.some((o) => o.startsWith("paso 9:")), r.ok.join("\n"));
  assert.ok(r.ok.some((o) => o.startsWith("paso 11, recibo 5:")), r.ok.join("\n"));
});

test("cada fichero va a su sitio por su contenido", () => {
  assert.equal(clasificarFichero(leer("v1-a1.json")), "exportacion");
  assert.equal(clasificarFichero(leer("v1-a1-acta.txt")), "acta");
  assert.equal(clasificarFichero(confianza), "confianza");
  assert.equal(clasificarFichero(leer("v1-organo.json")), "organo");
  assert.equal(clasificarFichero(leer("v1-a1-recibos.json")), "recibos");
  assert.equal(clasificarFichero(new Uint8Array([0xff, 0xfe])), "exportacion");
});

test("el SHA-256 y el base64 son los de siempre", async () => {
  const datos = leer("v1-a1.json");
  assert.equal(await sha256Hex(datos), createHash("sha256").update(datos).digest("hex"));
  const b64 = Buffer.from(datos).toString("base64");
  assert.deepEqual(bytesDeBase64(b64.replace(/(.{120})/g, "$1\n")), datos);
});

// Los avisos tal como los escribe el núcleo (crates/registro/src/verificar.rs,
// nivel2.rs, crates/reglas/src/plazos.rs), uno de cada tipo.
const AVISOS_DEL_NUCLEO = {
  algoritmo_en_cuestion: "3 firma(s) de M1 con ES256: algoritmo en cuestión (D21); su prueba de fecha es el sello",
  sello_pendiente: "sello cierre: OpenTimestamps pendiente en https://a.pool.opentimestamps.org",
  contenido_borrado: "entrada 3 (version_propuesta): contenido borrado; solo se comprueba la cadena",
  acta_borrada: "el acta no se puede cotejar: el contenido de su entrada está borrado",
  sin_sello: "sello apertura: sin prueba de opentimestamps (sin sellar: esta instancia no envía nada a servicios públicos)",
  sello_desconocido: "sello cierre: atestación de OpenTimestamps desconocida (0102030405060708), sin comprobar",
  reglas_no_valen: "nivel 2: las reglas de la apertura no valen; no se comprueban los plazos ni se recalcula el resultado",
  plazos: "nivel 2: plazos: el tipo de asunto «estatutos» pide una convocatoria específica, que el registro todavía no recoge",
  sin_registro_del_organo: "sin el registro del órgano no se comprueban los pasos 9 y 10",
  recibo_de_contenido_borrado:
    "paso 11, recibo 2: la entrada 4 (voto) tiene el contenido borrado; solo se comprueban su número y su cabeza",
  recibos_sin_registro_del_organo: "sin el registro del órgano no se comprueban los recibos (paso 11)",
  da_fe_sin_comprobar:
    "registro del órgano, entrada 3 (alta_credencial): sin las reglas no se comprueba que M2 tenga el cargo que da fe",
  copia_de_credencial_que_falta:
    "paso 9: el asunto no tiene la copia de la entrada 4 (baja_credencial) del registro del órgano; su exportación puede ser anterior",
  da_fe_fuera_del_censo:
    "entrada 4 (credencial): firma de M5: no está en el censo del asunto; sin el registro del órgano no se comprueba",
  voto_repetido:
    "entrada 8 (voto): M2 ya había votado en la ronda 1 y las reglas no permiten cambiar el voto: vale el de la entrada 6",
  voto_de_un_excluido:
    "entrada 7 (voto): M3 declaró un conflicto de intereses en la entrada 8 y las reglas lo excluyen de la votación: su voto no cuenta en la ronda 1",
  delegacion_que_no_cuenta:
    "entrada 6 (delegacion): la delegación de M3 en M1 no cuenta en la ronda 1: las reglas no admiten la delegación de voto",
  voto_delegado_que_no_cuenta: "entrada 9 (voto_delegado): el voto de M1 en nombre de M3 no cuenta en la ronda 1: M3 asiste",
  voto_delegado_que_contradice:
    "entrada 9 (voto_delegado): el voto de M1 en nombre de M3 en la ronda 1 no es el que firmó en la entrada 10: vale el que firmó",
  miembros_sin_credencial:
    "registro del órgano, entrada 0 (constitucion): 1 miembro(s) sin credencial (M4): los respaldan las firmas de los demás",
  votantes_invitados: "el asunto tiene 2 votante(s) invitado(s), que no son miembros del órgano (I1, I2)",
  votos_registrados:
    "cierre 11: 1 de los votos que cuentan no los firmó su titular: los registraron y confirmaron otros dos miembros",
  registrado_que_contradice:
    "entrada 9 (registrado_en_sesion): el voto registrado de M3 en la ronda 1 no es el que firmó en la entrada 10: vale el que firmó",
  cargo_de_lo_registrado_sin_comprobar:
    "entrada 10 (registrado_en_sesion): M3 confirma con el cargo «presidencia» del registro del órgano; sin el registro del órgano no se comprueba (D50)",
  da_fe_con_otro_cargo:
    "entrada 4 (credencial): firma de M1: no tiene en el censo el cargo que da fe en las reglas del asunto (secretaria); sin el registro del órgano no se comprueba",
  clave_rotada_por_compromiso: "paso 11, recibo 0: su clave se rotó por compromiso; quien la tenía pudo firmarlo",
  cargo_del_acta_sin_comprobar:
    "entrada 11 (firma_acta): M3 firma el acta como quien la visa con el cargo «presidencia» del registro del órgano; sin el registro del órgano no se comprueba (D50)",
  cargo_del_acta_sin_reglas:
    "paso 9: sin las reglas no se comprueba el cargo con el que firma la entrada 11 (firma_acta) en la posición 2 del registro del órgano",
};

test("cada tipo de aviso del núcleo tiene su clase, y lo que no se conoce pide atención", () => {
  assert.deepEqual(Object.keys(AVISOS_DEL_NUCLEO).sort(), CLASES_DE_AVISO.map((c) => c.clave).sort());
  for (const [clave, aviso] of Object.entries(AVISOS_DEL_NUCLEO)) {
    const [g] = gruposDeAvisos([aviso]);
    assert.equal(g.clave, clave, aviso);
  }
  const [desconocido] = gruposDeAvisos(["un aviso que el núcleo todavía no daba"]);
  assert.equal(desconocido.grupo, "atencion");
  assert.deepEqual(desconocido.avisos, ["un aviso que el núcleo todavía no daba"]);
});

test("los normales son el algoritmo en cuestión, el sello pendiente, el contenido borrado, la falta del registro del órgano, los miembros sin credencial, los votantes invitados, los votos registrados, el voto de un excluido, la delegación que no cuenta y el voto delegado que no cuenta o que el titular cambia", () => {
  const normales = CLASES_DE_AVISO.filter((c) => c.grupo === "normal").map((c) => c.clave);
  assert.deepEqual(normales.sort(), [
    "algoritmo_en_cuestion",
    "contenido_borrado",
    "delegacion_que_no_cuenta",
    "miembros_sin_credencial",
    "recibo_de_contenido_borrado",
    "sello_pendiente",
    "sin_registro_del_organo",
    "votantes_invitados",
    "voto_de_un_excluido",
    "voto_delegado_que_contradice",
    "voto_delegado_que_no_cuenta",
    "votos_registrados",
  ]);
});

test("los recibos sin el registro del órgano piden atención: no se han comprobado", () => {
  const r = informeDe(verificar, leer("v1-a1.json"), null, confianza, null, leer("v1-a1-recibos.json"));
  const g = gruposDeAvisos(r.avisos).find((x) => x.clave === "recibos_sin_registro_del_organo");
  assert.equal(g?.grupo, "atencion");
  assert.ok(!r.ok.some((o) => o.startsWith("paso 11")), r.ok.join("\n"));
});

test("los avisos del registro del órgano son de los mismos tipos que los del asunto", () => {
  for (const [aviso, clave] of [
    ["registro del órgano, entrada 1 (composicion): 1 miembro(s) sin credencial (M5): los respalda solo la firma de quien da fe", "miembros_sin_credencial"],
    ["entrada 9 (registrado_en_sesion): M4 tiene un conflicto de intereses registrado en la entrada 11 y las reglas lo excluyen de la votación: su voto no cuenta en la ronda 1", "voto_de_un_excluido"],
    ["entrada 11 (registrado_en_sesion): el voto de M4 ya estaba registrado en la ronda 1 y las reglas no permiten cambiar el voto: vale el de la entrada 9", "voto_repetido"],
    ["entrada 10 (voto_delegado): M1 ya había votado en nombre de M3 en la ronda 1 y las reglas no permiten cambiar el voto: vale el de la entrada 9", "voto_repetido"],
    ["entrada 9 (voto_delegado): M3 declaró un conflicto de intereses en la entrada 10 y las reglas lo excluyen de la votación: su voto no cuenta en la ronda 1", "voto_de_un_excluido"],
    ["entrada 10 (registrado_en_sesion): el voto registrado de M3 en la ronda 1 no es el que firmó M1 en su nombre en la entrada 9: vale el que firmó M1", "registrado_que_contradice"],
    ["entrada 11 (registrado_en_sesion): el conflicto de intereses registrado de M3 no lo excluye de la ronda 1: firmó su voto en la entrada 10", "registrado_que_contradice"],
    ["paso 9: sin las reglas no se comprueba el cargo con el que firma la entrada 10 (registrado_en_sesion) en la posición 2 del registro del órgano", "cargo_del_acta_sin_reglas"],
    ["registro del órgano: 1 firma(s) de M1 con ES256: algoritmo en cuestión (D21); su prueba de fecha es el sello", "algoritmo_en_cuestion"],
    ["registro del órgano, sello constitucion: sin prueba de opentimestamps (no sellado)", "sin_sello"],
    ["registro del órgano, sello asunto_abierto: OpenTimestamps pendiente en https://a.pool.opentimestamps.org", "sello_pendiente"],
    ["registro del órgano, entrada 2 (asunto_cerrado): contenido borrado; solo se comprueba la cadena", "contenido_borrado"],
  ]) {
    assert.equal(gruposDeAvisos([aviso])[0].clave, clave, aviso);
  }
  // Y los que da el ejemplo con su registro del órgano, todos conocidos.
  const i = verificar(leer("v1-a1.json"), leer("v1-a1-acta.txt"), new TextDecoder().decode(confianza), leer("v1-organo.json"));
  const avisos = [...i.avisos];
  i.free();
  assert.ok(avisos.some((a) => a.startsWith("registro del órgano, ")));
  for (const g of gruposDeAvisos(avisos)) assert.ok(!g.clave.startsWith("otro:"), g.avisos[0]);
});

test("con un votante invitado (V18), el registro verifica y lo dice como un aviso normal (D72)", () => {
  const r = informeDe(
    verificar,
    leer("v18-a1.json"),
    leer("v18-a1-acta.txt"),
    confianza,
    leer("v18-organo.json"),
    leer("v18-a1-recibos.json"),
  );
  assert.equal(r.verifica, true, r.fallos.join("\n"));
  const grupos = gruposDeAvisos(r.avisos);
  const g = grupos.find((x) => x.clave === "votantes_invitados");
  assert.equal(g?.grupo, "normal");
  assert.equal(g?.avisos.length, 1);
  for (const x of grupos) assert.ok(!x.clave.startsWith("otro:"), x.avisos[0]);
});

test("con altas y bajas de credenciales (V3), el registro verifica y sus avisos son conocidos", () => {
  const r = informeDe(
    verificar,
    leer("v3-a1.json"),
    leer("v3-a1-acta.txt"),
    confianza,
    leer("v3-organo.json"),
    leer("v3-a1-recibos.json"),
  );
  assert.equal(r.verifica, true, r.fallos.join("\n"));
  assert.ok(r.ok.includes("paso 9: la entrada 5 (credencial) copia la entrada 4 del registro del órgano"), r.ok.join("\n"));
  for (const g of gruposDeAvisos(r.avisos)) assert.ok(!g.clave.startsWith("otro:"), g.avisos[0]);
});

test("con cambios de composición y la clave rotada (V4), el registro verifica y sus avisos son conocidos", () => {
  const r = informeDe(
    verificar,
    leer("v4-a1.json"),
    leer("v4-a1-acta.txt"),
    confianza,
    leer("v4-organo.json"),
    leer("v4-a1-recibos.json"),
  );
  assert.equal(r.verifica, true, r.fallos.join("\n"));
  assert.ok(r.ok.some((o) => o.includes("(composicion): sale M2, entra M5 (secretaria)")), r.ok.join("\n"));
  for (const g of gruposDeAvisos(r.avisos)) assert.ok(!g.clave.startsWith("otro:"), g.avisos[0]);
  // Sin el registro del órgano, la firma de quien da fe fuera del censo pide atención.
  const sin = informeDe(verificar, leer("v4-a1.json"), leer("v4-a1-acta.txt"), confianza);
  assert.equal(gruposDeAvisos(sin.avisos).find((g) => g.clave === "da_fe_fuera_del_censo")?.grupo, "atencion");
});

test("V6: quien sustituye visa el acta con el cargo del registro del órgano (D50)", () => {
  const r = informeDe(verificar, leer("v6-a1.json"), leer("v6-a1-acta.txt"), confianza, leer("v6-organo.json"));
  assert.equal(r.verifica, true, r.fallos.join("\n"));
  assert.ok(r.ok.some((o) => o.startsWith("paso 9: en la posición 2 del registro del órgano, M3 tiene el cargo")), r.ok.join("\n"));
  // Sin el registro del órgano, el cargo de quien sustituye pide atención.
  const sin = informeDe(verificar, leer("v6-a1.json"), leer("v6-a1-acta.txt"), confianza);
  assert.equal(sin.verifica, true, sin.fallos.join("\n"));
  assert.equal(gruposDeAvisos(sin.avisos).find((g) => g.clave === "cargo_del_acta_sin_comprobar")?.grupo, "atencion");
});

test("V7: el cargo que da fe cambia en el registro del órgano con el asunto abierto (D51)", () => {
  const r = informeDe(verificar, leer("v7-a1.json"), leer("v7-a1-acta.txt"), confianza, leer("v7-organo.json"));
  assert.equal(r.verifica, true, r.fallos.join("\n"));
  assert.ok(r.ok.some((o) => o.includes("(composicion): el cargo que da fe pasa de secretaria a presidencia")), r.ok.join("\n"));
  for (const g of gruposDeAvisos(r.avisos)) assert.ok(!g.clave.startsWith("otro:"), g.avisos[0]);
  // Sin el registro del órgano, el cargo de quien da fe en la copia pide atención.
  const sin = informeDe(verificar, leer("v7-a1.json"), leer("v7-a1-acta.txt"), confianza);
  assert.equal(sin.verifica, true, sin.fallos.join("\n"));
  assert.equal(gruposDeAvisos(sin.avisos).find((g) => g.clave === "da_fe_con_otro_cargo")?.grupo, "atencion");
});

test("con el libro de actas, el acta borrada se coteja y el resumen lo dice (D52)", () => {
  const libro = leer("v1-libro.json");
  assert.equal(clasificarFichero(libro), "libro");
  const r = informeDe(verificar, leer("v1-a1-borrado.json"), null, confianza, leer("v1-organo.json"), null, libro);
  assert.equal(r.verifica, true, r.fallos.join("; "));
  assert.ok(!gruposDeAvisos(r.avisos).some((g) => g.clave === "acta_borrada"));
  const resumen = resumenDeInforme(r, { conActa: false, conConfianza: true, conOrgano: true, conLibro: true });
  assert.match(resumen.detalle, /con la copia del libro de actas/);
  assert.ok(!resumen.pasos.some((p) => /Si tienes el acta/.test(p)));
  // Sin el libro, el acta no se coteja, y el aviso lo pide.
  const sin = informeDe(verificar, leer("v1-a1-borrado.json"), leer("v1-a1-acta.txt"), confianza, leer("v1-organo.json"));
  const borrada = gruposDeAvisos(sin.avisos).find((g) => g.clave === "acta_borrada");
  assert.match(borrada?.explicacion ?? "", /libro de actas/);
  // Un libro que no cuadra: el resumen dice qué hacer.
  const malo = informeDe(verificar, leer("manipulaciones/45-libro-sin-una-firma.json"), null, confianza, null, null, leer("manipulaciones/45-libro-sin-una-firma-libro.json"));
  assert.equal(malo.verifica, false);
  assert.match(resumenDeInforme(malo, { conActa: false, conConfianza: true, conLibro: true }).pasos.join(" "), /libro de actas no cuadra/);
});

test("los avisos de los ejemplos y de las manipulaciones son todos de un tipo conocido", () => {
  const { casos } = JSON.parse(readFileSync(join(ejemplos, "manipulaciones/indice.json"), "utf8"));
  const ficheros = ["v1-a1.json", "v2-a1.json", "v3-a1.json", "v4-a1.json", "v5-a1.json", "v6-a1.json", "v7-a1.json", "v8-a1.json", "v9-a1.json", "v10-a1.json", "v11-a1.json", ...casos.map((c) => `manipulaciones/${c.fichero}`)];
  for (const f of ficheros) {
    const r = informeDe(verificar, leer(f), null, confianza);
    for (const g of gruposDeAvisos(r.avisos)) assert.ok(!g.clave.startsWith("otro:"), `${f}: ${g.avisos[0]}`);
  }
});

test("los avisos van juntos por tipo, primero los que piden atención", () => {
  const r = informeDe(verificar, leer("v1-a1.json"), leer("v1-a1-acta.txt"), confianza);
  const grupos = gruposDeAvisos(r.avisos);
  assert.deepEqual(
    grupos.map((g) => [g.clave, g.grupo, g.avisos.length]),
    [
      ["sin_sello", "atencion", 4],
      ["algoritmo_en_cuestion", "normal", 2],
      ["sin_registro_del_organo", "normal", 1],
    ],
  );
  assert.equal(grupos.flatMap((g) => g.avisos).length, r.avisos.length);
});

test("el resumen dice en palabras sencillas qué significa el resultado y qué hacer", () => {
  const bien = informeDe(verificar, leer("v1-a1.json"), leer("v1-a1-acta.txt"), confianza);
  const r = resumenDeInforme(bien, { conActa: true, conConfianza: true, conOrgano: true });
  assert.equal(r.titular, "El acuerdo verifica.");
  assert.deepEqual(r.pasos, ["Lee los avisos que piden atención, abajo."]);
  assert.doesNotMatch(r.detalle, /recibos/);

  const sinActa = resumenDeInforme({ ...bien, avisos: [] }, { conActa: false, conConfianza: true, conOrgano: true });
  assert.equal(sinActa.pasos.length, 1);
  assert.match(sinActa.pasos[0], /el acta/);

  // Sin el registro del órgano, lo pide.
  const sinOrgano = resumenDeInforme({ ...bien, avisos: [] }, { conActa: true, conConfianza: true });
  assert.deepEqual(sinOrgano.pasos.length, 1);
  assert.match(sinOrgano.pasos[0], /registro del órgano/);

  // Con el registro del órgano y los recibos, dice que coinciden.
  const entero = informeDe(
    verificar,
    leer("v1-a1.json"),
    leer("v1-a1-acta.txt"),
    confianza,
    leer("v1-organo.json"),
    leer("v1-a1-recibos.json"),
  );
  const e = resumenDeInforme(entero, { conActa: true, conConfianza: true, conOrgano: true, conRecibos: true });
  assert.match(e.detalle, /Los 6 recibos coinciden con el registro/);

  // Un recibo que no coincide, y un asunto que no cuadra con el registro del órgano.
  for (const [caso, paso] of [
    ["18-recibo-de-otra-historia", /Un recibo no coincide con el registro/],
    ["14-asunto-oculto", /no cuadra con el registro del órgano/],
  ]) {
    const m = (f) => leer(`manipulaciones/${f}`);
    const recibos = caso.startsWith("18") ? m(`${caso}-recibos.json`) : null;
    const informe = informeDe(verificar, m(`${caso}.json`), null, confianza, m(`${caso}-organo.json`), recibos);
    const x = resumenDeInforme(informe, { conActa: false, conConfianza: true, conOrgano: true, conRecibos: Boolean(recibos) });
    assert.match(x.titular, /^No te fíes/);
    assert.ok(x.pasos.some((p) => paso.test(p)), x.pasos.join(" "));
  }

  // Sin el fichero de confianza falla la firma con certificado: el resumen lo pide.
  const sinConfianza = informeDe(verificar, leer("v1-a1.json"), null, null);
  const s = resumenDeInforme(sinConfianza, { conActa: false, conConfianza: false });
  assert.match(s.titular, /^No te fíes/);
  assert.match(s.pasos[0], /autoridades de confianza/);

  const manipulado = informeDe(verificar, leer("manipulaciones/01-voto-cambiado.json"), null, confianza);
  const m = resumenDeInforme(manipulado, { conActa: false, conConfianza: true });
  assert.match(m.titular, /^No te fíes/);
  assert.ok(m.pasos.every((p) => !/confianza/.test(p)), m.pasos.join(" "));
});
