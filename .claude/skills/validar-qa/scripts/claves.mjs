// El fichero de claves de la validación de dev (D36). Vive fuera de git, con
// permisos 600, en el equipo de quien valida. Lleva:
// - el origen y el `rp_id` de dev;
// - el órgano de la validación;
// - la passkey de quien opera en la validación (P-256; su credencial va en
//   `operadores` de la configuración de dev);
// - desde la primera validación, las passkeys de los miembros
//   (las guarda interfaz/tests/navegador.mjs).
//
//   node claves.mjs nueva <fichero> [--organo junta_de_prueba]
//   node claves.mjs origen <fichero> <https://origen> <rp_id>
//   node claves.mjs operador <fichero>     la entrada de `operadores`, en YAML
//   node claves.mjs estado <fichero>       qué tiene, sin enseñar claves
//
// No imprime nunca una clave privada. La credencial pública de quien opera no
// es secreta, pero es un dato de la instancia: no va al repositorio.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const [orden, fichero, ...resto] = process.argv.slice(2);

const base64url = (b) => Buffer.from(b).toString("base64url");
const sha256 = (d) => createHash("sha256").update(d).digest();

function fallar(mensaje) {
  console.error(mensaje);
  process.exit(2);
}

function leer() {
  if (!existsSync(fichero)) fallar(`no existe ${fichero}: créalo con «node claves.mjs nueva ${fichero}»`);
  return JSON.parse(readFileSync(fichero, "utf8"));
}

function guardar(datos) {
  const temporal = `${fichero}.nuevo`;
  writeFileSync(temporal, `${JSON.stringify(datos, null, 2)}\n`, { mode: 0o600 });
  renameSync(temporal, fichero);
}

/** La credencial de quien opera, como la espera `operadores` (D34). */
function credencialDeOperador(datos) {
  const privada = createPrivateKey({ key: Buffer.from(datos.operador.pkcs8, "base64"), format: "der", type: "pkcs8" });
  const spki = createPublicKey(privada).export({ type: "spki", format: "der" });
  return { metodo: "webauthn", id: base64url(sha256(spki).subarray(0, 16)), alg: "ES256", clave_publica: base64url(spki) };
}

if (!orden || !fichero) fallar("uso: node claves.mjs nueva|origen|operador|estado <fichero> …");

switch (orden) {
  case "nueva": {
    if (existsSync(fichero)) {
      fallar(`${fichero} ya existe. Si se pierde, se pierden las passkeys del órgano de validación: no se sobrescribe`);
    }
    const i = resto.indexOf("--organo");
    const organo = i >= 0 ? resto[i + 1] : "junta_de_prueba";
    const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const datos = {
      formato: "votaciones/validacion-dev/v1",
      origen: null,
      rp_id: null,
      organo,
      operador: { pkcs8: privateKey.export({ type: "pkcs8", format: "der" }).toString("base64") },
    };
    guardar(datos);
    console.log(`creado ${resolve(fichero)} (600), órgano ${organo}. Falta el origen: node claves.mjs origen ${fichero} <https://…> <rp_id>`);
    break;
  }
  case "origen": {
    const [origen, rpId] = resto;
    if (!origen?.startsWith("https://") && !origen?.startsWith("http://localhost:")) fallar("el origen tiene que ser https (o http://localhost:<puerto> para probar)");
    if (!rpId) fallar("falta el rp_id");
    const datos = leer();
    if (datos.miembros && datos.rp_id && datos.rp_id !== rpId) {
      fallar("las passkeys de los miembros están atadas al rp_id que ya tiene el fichero: con otro rp_id hace falta un órgano de validación nuevo y un fichero nuevo");
    }
    guardar({ ...datos, origen: origen.replace(/\/$/, ""), rp_id: rpId });
    console.log(`origen ${origen}, rp_id ${rpId}`);
    break;
  }
  case "operador": {
    const c = credencialDeOperador(leer());
    console.log(`operadores:\n  - nombre: validacion\n    credencial: ${JSON.stringify(c)}`);
    break;
  }
  case "estado": {
    const d = leer();
    console.log(
      JSON.stringify(
        {
          origen: d.origen,
          rp_id: d.rp_id,
          organo: d.organo,
          operador: credencialDeOperador(d).id,
          miembros: d.miembros ? Object.keys(d.miembros) : "todavía no: la primera validación constituye el órgano",
        },
        null,
        2,
      ),
    );
    break;
  }
  default:
    fallar(`orden desconocida: ${orden}`);
}
