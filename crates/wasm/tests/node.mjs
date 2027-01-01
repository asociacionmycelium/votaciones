// El núcleo en WebAssembly, probado en Node con el mismo pegamento que usa el
// navegador (`wasm-bindgen --target web`). Antes: crates/wasm/construir.sh.
//
//   node --test crates/wasm/tests/node.mjs
//
// Con VOTACIONES_VERIFICAR=<ruta del programa votaciones-verificar>, compara
// además el informe entero con el del programa nativo.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const raiz = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const web = join(raiz, "target/wasm/web");
const ejemplos = join(raiz, "docs/registro/ejemplos");

const { initSync, verificar, verificarOrgano, huellaActo, hashEntrada, representados, retoDeSesion } = await import(join(web, "votaciones_wasm.js"));
initSync({ module: readFileSync(join(web, "votaciones_wasm_bg.wasm")) });

const leer = (nombre) => readFileSync(join(ejemplos, nombre));
const texto = (nombre) => leer(nombre).toString("utf8");
const confianza = texto("confianza-de-prueba.json");

function informe(exportacion, acta, conConfianza = true, organo = null, recibos = null, libro = null) {
  const i = verificar(
    leer(exportacion),
    acta ? leer(acta) : null,
    conConfianza ? confianza : null,
    organo ? leer(organo) : null,
    recibos ? leer(recibos) : null,
    libro ? leer(libro) : null,
  );
  const r = { verifica: i.verifica, ok: i.ok, fallos: i.fallos, avisos: i.avisos };
  i.free();
  return r;
}

test("los diecinueve ejemplos verifican", () => {
  for (const [ejemplo, esperados] of [
    ["v1", ["entrada 7 (voto): firma de M3 con certificado", "cierre 8: nivel 2: el resultado «adoptado» es el que dan las reglas", "acta: coincide con el registro y con el sello del cierre"]],
    ["v2", ["entrada 6 (asistencia): firma de M2 con webauthn", "nivel 2: plazos de la sesión convocada en la entrada 4", "cierre 10: nivel 2: el resultado «adoptado» es el que dan las reglas"]],
    ["v3", ["entrada 4 (credencial): alta de una credencial de M1, firmada con ella y por M2", "entrada 9 (voto): firma de M3 con webauthn", "cierre 10: nivel 2: el resultado «adoptado» es el que dan las reglas"]],
    ["v4", ["entrada 4 (credencial): alta de una credencial de M1, firmada con ella y por M5, que no está en el censo", "entrada 8 (voto): firma de M2 con webauthn", "cierre 10: nivel 2: el resultado «adoptado» es el que dan las reglas"]],
    ["v5", ["entrada 4 (fin_sin_votacion): se da cuenta de la versión v2; el asunto termina sin votación", "sello fin_sin_votacion: compromiso de la cabeza en la entrada 4", "acta firmada: levanta, visa"]],
    ["v6", ["entrada 10 (firma_acta): nivel 2: M2 tiene el cargo que piden las reglas para su papel", "acta firmada: levanta, visa"]],
    ["v7", ["entrada 4 (credencial): alta de una credencial de M3, firmada con ella y por M1, con otro cargo que el de las reglas", "entrada 8 (voto): firma de M3 con webauthn"]],
    ["v8", ["entrada 6 (voto): firma de M2 con webauthn", "acta firmada: levanta, visa"]],
    ["v9", ["entrada 7 (voto): firma de M3 con certificado", "acta firmada: levanta, visa"]],
    ["v10", ["entrada 7 (voto): firma de M3 con certificado", "acta firmada: levanta, visa"]],
    ["v11", ["cierre 8: nivel 2: el resultado «rechazado» es el que dan las reglas", "acta firmada: levanta, visa"]],
    ["v12", ["entrada 6 (enterado): firma de M3 con certificado", "nivel 2: plazos de los acuses de lectura", "acta firmada: levanta, visa"]],
    ["v13", ["cierre 9: recuento", "cierre 9: nivel 2: el resultado «adoptado» es el que dan las reglas", "acta firmada: levanta, visa"]],
    ["v14", ["cierre 9: recuento", "cierre 9: nivel 2: el resultado «adoptado» es el que dan las reglas", "acta firmada: levanta, visa"]],
    ["v15", ["entrada 7 (asistencia): firma de M4 con webauthn", "cierre 13: nivel 2: el resultado «adoptado» es el que dan las reglas", "acta firmada: levanta, visa"]],
    ["v16", ["entrada 9 (registrado_en_sesion): voto de M3, M4; registra M2 y confirma M1", "cierre 11: nivel 2: el resultado «adoptado» es el que dan las reglas", "acta firmada: levanta, visa"]],
    ["v17", ["entrada 9 (voto_delegado): firma de M1 en nombre de M3 con webauthn", "cierre 10: 1 de los votos que cuentan los firmó quien representa a su titular", "cierre 10: nivel 2: el resultado «adoptado» es el que dan las reglas", "acta firmada: levanta, visa"]],
    ["v18", ["entrada 0 (apertura): nivel 2: las reglas admiten sus votantes invitados", "entrada 11 (voto): firma de I1 con webauthn", "cierre 12: nivel 2: el resultado «adoptado» es el que dan las reglas", "acta firmada: levanta, visa"]],
    ["v19", ["entrada 5 (credencial): baja de una credencial de I1 (robo), firmada por I1", "entrada 6 (credencial): baja de una credencial de M3 (perdida), firmada por M2", "cierre 14: nivel 2: el resultado «adoptado» es el que dan las reglas", "acta firmada: levanta, visa"]],
  ]) {
    const i = informe(`${ejemplo}-a1.json`, `${ejemplo}-a1-acta.txt`);
    assert.equal(i.verifica, true, `${ejemplo}: ${i.fallos.join("; ")}`);
    for (const e of esperados) {
      assert.ok(i.ok.some((m) => m.includes(e)), `${ejemplo}: falta «${e}»`);
    }
    assert.ok(i.avisos.includes("sin el registro del órgano no se comprueban los pasos 9 y 10"), ejemplo);
    // Con su registro del órgano, también los pasos 9 y 10.
    const c = informe(`${ejemplo}-a1.json`, `${ejemplo}-a1-acta.txt`, true, `${ejemplo}-organo.json`);
    assert.equal(c.verifica, true, `${ejemplo} con su órgano: ${c.fallos.join("; ")}`);
    // En V3, el asunto se abre después del alta de la passkey de M3 (D37); en V4, después de que entre M4 (D42); en V15, después de que entre M5 (D68); en V18 y V19, después de invitar a I1 (D72).
    const [posicion, abierto] = ["v3", "v4", "v15", "v18", "v19"].includes(ejemplo) ? [1, 2] : [0, 1];
    assert.ok(c.ok.includes(`paso 9: el censo es la composición del registro del órgano en su entrada ${posicion}`), ejemplo);
    assert.ok(c.ok.includes(`paso 10: asunto número 1 del registro del órgano, en su entrada ${abierto}`), ejemplo);
    // Y con sus recibos, el paso 11 (ML-DSA-87).
    const r = informe(`${ejemplo}-a1.json`, `${ejemplo}-a1-acta.txt`, true, `${ejemplo}-organo.json`, `${ejemplo}-a1-recibos.json`);
    assert.equal(r.verifica, true, `${ejemplo} con sus recibos: ${r.fallos.join("; ")}`);
    assert.ok(r.ok.includes("paso 11, recibo 0: entrada 0 (apertura), firmado con la clave de la instancia"), ejemplo);
  }
});

test("sin ancla de confianza la firma con certificado no vale", () => {
  const i = informe("v1-a1.json", null, false);
  assert.equal(i.verifica, false);
  assert.equal(i.fallos[0], "entrada 7 (voto): el certificado no encadena con ninguna autoridad de confianza");
});

test("cada manipulación se detecta con su primer fallo", () => {
  const { casos } = JSON.parse(texto("manipulaciones/indice.json"));
  assert.equal(casos.length, 180);
  for (const caso of casos) {
    const i = informe(
      `manipulaciones/${caso.fichero}`,
      caso.acta,
      true,
      caso.organo && `manipulaciones/${caso.organo}`,
      caso.recibos && `manipulaciones/${caso.recibos}`,
      caso.libro && `manipulaciones/${caso.libro}`,
    );
    assert.equal(i.verifica, false, `NO se detecta: ${caso.descripcion} (${caso.fichero})`);
    assert.equal(i.fallos[0], caso.primer_fallo, caso.fichero);
  }
});

test("con el libro de actas, el acta borrada se coteja (D52)", () => {
  const con = informe("v1-a1-borrado.json", null, true, "v1-organo.json", "v1-a1-recibos.json", "v1-libro.json");
  assert.equal(con.verifica, true, con.fallos.join("; "));
  assert.ok(con.ok.includes("libro de actas: el acta de A-1 y sus 2 firmas coinciden con la exportación"));
  assert.ok(con.ok.includes("acta firmada: levanta, visa"));
  const sin = informe("v1-a1-borrado.json", "v1-a1-acta.txt", true, "v1-organo.json");
  assert.equal(sin.verifica, true);
  assert.ok(sin.avisos.includes("el acta no se puede cotejar: el contenido de su entrada está borrado"));
});

test("la huella del acto es el challenge que firmó la passkey (A7)", () => {
  let firmas = 0;
  for (const ejemplo of ["v1-a1.json", "v2-a1.json", "v3-a1.json", "v4-a1.json", "v5-a1.json", "v6-a1.json", "v7-a1.json", "v8-a1.json", "v9-a1.json", "v10-a1.json", "v11-a1.json", "v12-a1.json", "v13-a1.json", "v14-a1.json", "v15-a1.json", "v16-a1.json", "v17-a1.json", "v18-a1.json", "v19-a1.json"]) {
    for (const { contenido } of JSON.parse(texto(ejemplo)).entradas) {
      if (contenido?.firma?.metodo !== "webauthn") continue;
      const clientData = JSON.parse(Buffer.from(contenido.firma.client_data_json, "base64url").toString("utf8"));
      const h = huellaActo(JSON.stringify(contenido.acto));
      assert.equal(h.challenge, clientData.challenge, ejemplo);
      assert.match(h.hex, /^[0-9a-f]{64}$/);
      assert.equal(Buffer.from(h.hex, "hex").toString("base64url"), h.challenge);
      h.free();
      firmas++;
    }
  }
  assert.ok(firmas >= 8, `solo ${firmas} firmas con passkey`);
});

test("el hash de cada entrada es el anterior de la siguiente (D31)", () => {
  for (const ejemplo of ["v1-a1.json", "v2-a1.json", "v3-a1.json", "v4-a1.json", "v5-a1.json", "v6-a1.json", "v7-a1.json", "v8-a1.json", "v9-a1.json", "v10-a1.json", "v11-a1.json", "v12-a1.json", "v13-a1.json", "v14-a1.json", "v15-a1.json", "v16-a1.json", "v17-a1.json", "v18-a1.json", "v19-a1.json"]) {
    const { entradas } = JSON.parse(texto(ejemplo));
    for (let i = 1; i < entradas.length; i++) {
      assert.equal(hashEntrada(JSON.stringify(entradas[i - 1].cabecera)), entradas[i].cabecera.anterior, ejemplo);
    }
  }
  assert.throws(() => hashEntrada("[1]"), /no es un objeto/);
});

test("a quién se representa en una ronda (D70, D71)", () => {
  const en = (ejemplo, ronda, c = confianza) => JSON.parse(representados(leer(ejemplo), ronda, c));
  assert.deepEqual(en("v17-a1.json", 1), [{ entrada: 3, miembro: "M3", por: "M1" }]);
  assert.deepEqual(en("v17-a1.json", 2), []);
  assert.deepEqual(en("v1-a1.json", 1), [], "por escrito no se representa a nadie");
  // La delegación de V17 va firmada con certificado: sin confianza, no cuenta.
  assert.deepEqual(en("v17-a1.json", 1, null), []);
  assert.throws(() => representados(new TextEncoder().encode("{}"), 1));
});

test("el reto de sesión tiene su propia etiqueta (D34)", () => {
  assert.equal(
    retoDeSesion("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"),
    "Jj5K8PZkchBLRnO8y4vNbGz1QUnKlrM0xGgOJJjklIA",
  );
  assert.throws(() => retoDeSesion("AAEC"), /32 bytes/);
});

test("lo que no vale da un error de JavaScript, no un pánico", () => {
  assert.throws(() => huellaActo("no es json"), /el acto no es JSON/);
  assert.throws(() => huellaActo("[1, 2]"), /no es un objeto/);
  assert.throws(() => huellaActo('{"n": 1.5}'), /decimales/);
  assert.throws(() => verificar(leer("v1-a1.json"), null, "{}"), /confianza/);
  // Una exportación que no es JSON no es un error: es un informe que no verifica.
  const i = verificar(Buffer.from("no es json"), null, null);
  assert.equal(i.verifica, false);
  // Y el módulo sigue funcionando después.
  assert.equal(informe("v1-a1.json", "v1-a1-acta.txt").verifica, true);
});

test("el mismo informe que el programa nativo", { skip: !process.env.VOTACIONES_VERIFICAR }, () => {
  const casos = [
    ["v1-a1.json", "v1-a1-acta.txt", null, null],
    ["v2-a1.json", "v2-a1-acta.txt", null, null],
    ["v1-a1.json", "v1-a1-acta.txt", "v1-organo.json", null],
    ["v2-a1.json", "v2-a1-acta.txt", "v2-organo.json", null],
    ["v1-a1.json", "v1-a1-acta.txt", "v1-organo.json", "v1-a1-recibos.json"],
    ["v2-a1.json", "v2-a1-acta.txt", "v2-organo.json", "v2-a1-recibos.json"],
    ["v3-a1.json", "v3-a1-acta.txt", null, null],
    ["v3-a1.json", "v3-a1-acta.txt", "v3-organo.json", "v3-a1-recibos.json"],
    ["v5-a1.json", "v5-a1-acta.txt", null, null],
    ["v5-a1.json", "v5-a1-acta.txt", "v5-organo.json", "v5-a1-recibos.json"],
    ["v6-a1.json", "v6-a1-acta.txt", null, null],
    ["v6-a1.json", "v6-a1-acta.txt", "v6-organo.json", "v6-a1-recibos.json"],
    ["v7-a1.json", "v7-a1-acta.txt", null, null],
    ["v7-a1.json", "v7-a1-acta.txt", "v7-organo.json", "v7-a1-recibos.json"],
    ["v8-a1.json", "v8-a1-acta.txt", "v8-organo.json", "v8-a1-recibos.json"],
    ["v9-a1.json", "v9-a1-acta.txt", "v9-organo.json", "v9-a1-recibos.json"],
    ["v10-a1.json", "v10-a1-acta.txt", "v10-organo.json", "v10-a1-recibos.json"],
    ["v11-a1.json", "v11-a1-acta.txt", "v11-organo.json", "v11-a1-recibos.json"],
    ["v12-a1.json", "v12-a1-acta.txt", "v12-organo.json", "v12-a1-recibos.json"],
    ["v13-a1.json", "v13-a1-acta.txt", "v13-organo.json", "v13-a1-recibos.json"],
    ["v14-a1.json", "v14-a1-acta.txt", "v14-organo.json", "v14-a1-recibos.json"],
    ["v15-a1.json", "v15-a1-acta.txt", "v15-organo.json", "v15-a1-recibos.json"],
    ["v16-a1.json", "v16-a1-acta.txt", "v16-organo.json", "v16-a1-recibos.json"],
    ["v17-a1.json", "v17-a1-acta.txt", "v17-organo.json", "v17-a1-recibos.json"],
    ["v18-a1.json", "v18-a1-acta.txt", "v18-organo.json", "v18-a1-recibos.json"],
    ["v19-a1.json", "v19-a1-acta.txt", "v19-organo.json", "v19-a1-recibos.json"],
    ["v1-a1.json", null, null, "v1-a1-recibos.json"],
    ["v1-a1-borrado.json", null, "v1-organo.json", "v1-a1-recibos.json", "v1-libro.json"],
    ["v1-a1-borrado.json", "v1-a1-acta.txt", "v1-organo.json", null, null],
    ...JSON.parse(texto("manipulaciones/indice.json")).casos.map((c) => [
      `manipulaciones/${c.fichero}`,
      c.acta,
      c.organo && `manipulaciones/${c.organo}`,
      c.recibos && `manipulaciones/${c.recibos}`,
      c.libro && `manipulaciones/${c.libro}`,
    ]),
  ];
  for (const [exportacion, acta, organo, recibos, libro] of casos) {
    const args = [join(ejemplos, exportacion), "--confianza", join(ejemplos, "confianza-de-prueba.json")];
    if (acta) args.push("--acta", join(ejemplos, acta));
    if (organo) args.push("--organo", join(ejemplos, organo));
    if (recibos) args.push("--recibos", join(ejemplos, recibos));
    if (libro) args.push("--libro", join(ejemplos, libro));
    let salida;
    try {
      salida = execFileSync(process.env.VOTACIONES_VERIFICAR, args, { encoding: "utf8" });
    } catch (e) {
      salida = e.stdout; // sale con 1 si no verifica
    }
    const lineas = salida.split("\n");
    const con = (prefijo) => lineas.filter((l) => l.startsWith(prefijo)).map((l) => l.slice(prefijo.length));
    const i = informe(exportacion, acta, true, organo, recibos, libro);
    assert.deepEqual(i.ok, con("  ok  "), `${exportacion}: ok`);
    assert.deepEqual(i.fallos, con("  MAL "), `${exportacion}: fallos`);
    assert.deepEqual(i.avisos, con("  --  "), `${exportacion}: avisos`);
  }
});

test("verificarOrgano: el registro del órgano solo, con el cargo que da fe (D37)", () => {
  const solo = (organo, daFe) => {
    const i = verificarOrgano(leer(organo), confianza, daFe);
    const r = { verifica: i.verifica, ok: i.ok, fallos: i.fallos, avisos: i.avisos };
    i.free();
    return r;
  };
  const bien = solo("v3-organo.json", "secretaria");
  assert.equal(bien.verifica, true, bien.fallos.join("; "));
  assert.ok(bien.ok.some((m) => m.includes("alta de una credencial de M3, firmada con ella y por M2")));
  assert.ok(!bien.avisos.some((a) => a.includes("cargo que da fe")));
  assert.ok(solo("v3-organo.json", null).avisos.some((a) => a.includes("cargo que da fe")));
  assert.equal(solo("manipulaciones/22-v3-alta-sin-quien-da-fe-organo.json", "secretaria").verifica, false);
  assert.throws(() => verificarOrgano(leer("v3-organo.json"), "{}", null), /confianza/);
});
