// La página armada (D30): un solo fichero, sin nada de fuera, con la CSP que
// corresponde a lo que lleva dentro y el .wasm de SHA256SUMS.
// Antes: interfaz/construir.sh.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const raiz = join(dirname(fileURLToPath(import.meta.url)), "../..");
const salida = join(raiz, "target/interfaz");
const html = readFileSync(join(salida, "verificar.html"), "utf8");
const sha256 = (datos) => createHash("sha256").update(datos).digest("hex");
const cspHash = (texto) => `'sha256-${createHash("sha256").update(texto, "utf8").digest("base64")}'`;

const bloque = (re) => {
  const todos = [...html.matchAll(re)];
  assert.equal(todos.length, 1, String(re));
  return todos[0][1];
};
const modulo = bloque(/<script type="module">([\s\S]*?)<\/script>/g);
const estilo = bloque(/<style>([\s\S]*?)<\/style>/g);
const nucleo = bloque(/<script type="application\/octet-stream" id="nucleo">([\s\S]*?)<\/script>/g);
const csp = bloque(/<meta http-equiv="Content-Security-Policy" content="([^"]*)">/g);

test("la CSP no deja conectarse a nada y solo admite el script y el estilo que lleva", () => {
  const directivas = Object.fromEntries(csp.split("; ").map((d) => [d.split(" ")[0], d.split(" ").slice(1)]));
  assert.deepEqual(directivas["default-src"], ["'none'"]);
  assert.deepEqual(directivas["script-src"], [cspHash(modulo), "'wasm-unsafe-eval'"]);
  assert.deepEqual(directivas["style-src"], [cspHash(estilo)]);
  assert.deepEqual(directivas["base-uri"], ["'none'"]);
  assert.deepEqual(directivas["form-action"], ["'none'"]);
  assert.equal(directivas["connect-src"], undefined);
});

test("no hay más scripts ni nada que se cargue de fuera", () => {
  assert.equal([...html.matchAll(/<script\b/g)].length, 2);
  assert.doesNotMatch(html, /\s(?:src|href|action|srcset)\s*=/i);
  assert.doesNotMatch(estilo, /url\(|@import/i);
});

test("el código propio no usa la red", () => {
  for (const f of ["verificacion.js", "pagina.js"]) {
    const codigo = readFileSync(join(raiz, "interfaz/verificar", f), "utf8");
    assert.doesNotMatch(codigo, /\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|importScripts)\b/, f);
    assert.doesNotMatch(codigo, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/, f);
  }
});

test("el .wasm de dentro es el de SHA256SUMS, y la página también", () => {
  const sumas = Object.fromEntries(
    readFileSync(join(raiz, "interfaz/SHA256SUMS"), "utf8").trim().split("\n").map((l) => l.split("  ").reverse()),
  );
  const wasm = Buffer.from(nucleo.replace(/\s+/g, ""), "base64");
  assert.equal(sha256(wasm), sumas["votaciones_wasm_bg.wasm"]);
  assert.equal(sha256(readFileSync(join(salida, "verificar.html"))), sumas["verificar.html"]);
  assert.ok(html.includes(`SHA-256 del verificador que lleva dentro: ${sumas["votaciones_wasm_bg.wasm"]}`));
});

test("armar otra vez da los mismos bytes", () => {
  const otra = mkdtempSync(join(tmpdir(), "votaciones-interfaz-"));
  try {
    // Una copia de lo que lee ensamblar.py, en otra ruta: la salida no depende de dónde se arma.
    execFileSync("cp", ["-r", join(raiz, "interfaz"), join(raiz, "Cargo.toml"), otra]);
    execFileSync("mkdir", ["-p", join(otra, "target/wasm")]);
    execFileSync("cp", ["-r", join(raiz, "target/wasm/web"), join(otra, "target/wasm/")]);
    execFileSync("python3", ["-I", join(otra, "interfaz/ensamblar.py"), otra]);
    assert.equal(sha256(readFileSync(join(otra, "target/interfaz/verificar.html"))), sha256(readFileSync(join(salida, "verificar.html"))));
  } finally {
    rmSync(otra, { recursive: true, force: true });
  }
});
