//! Las funciones que exporta el WebAssembly, probadas en nativo. La misma
//! prueba, a través del `.wasm` y su pegamento de JavaScript, está en `node.mjs`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::path::PathBuf;

use serde_json::Value;
use votaciones_registro::formato::de_b64u;
use votaciones_wasm::{
    hash_de_entrada, huella_del_acto, representados_en, reto_de_sesion_b64u, verificar_exportacion,
    verificar_registro_organo,
};

fn ejemplos() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/registro/ejemplos")
}

fn leer(nombre: &str) -> Vec<u8> {
    std::fs::read(ejemplos().join(nombre)).unwrap_or_else(|e| panic!("{nombre}: {e}"))
}

#[test]
fn la_huella_es_el_challenge_que_firmo_la_passkey() {
    // A7: la huella que enseña la interfaz es la que firma la passkey. Los
    // `challenge` los escribió el script de Python, otra implementación.
    let mut firmas = 0;
    for ejemplo in ["v1-a1.json", "v2-a1.json"] {
        let exp: Value = serde_json::from_slice(&leer(ejemplo)).unwrap();
        for entrada in exp["entradas"].as_array().unwrap() {
            let contenido = &entrada["contenido"];
            if contenido["firma"]["metodo"] != "webauthn" {
                continue;
            }
            let client_data = de_b64u(contenido["firma"]["client_data_json"].as_str().unwrap()).unwrap();
            let client_data: Value = serde_json::from_slice(&client_data).unwrap();
            let huella = huella_del_acto(&contenido["acto"].to_string()).unwrap();
            assert_eq!(
                huella.challenge,
                client_data["challenge"].as_str().unwrap(),
                "{ejemplo}"
            );
            assert_eq!(huella.hex.len(), 64);
            firmas += 1;
        }
    }
    assert!(firmas >= 8, "solo {firmas} firmas con passkey");
}

#[test]
fn el_hash_de_cada_entrada_es_el_anterior_de_la_siguiente() {
    for ejemplo in ["v1-a1.json", "v2-a1.json"] {
        let exp: Value = serde_json::from_slice(&leer(ejemplo)).unwrap();
        let entradas = exp["entradas"].as_array().unwrap();
        for par in entradas.windows(2) {
            let hash = hash_de_entrada(&par[0]["cabecera"].to_string()).unwrap();
            assert_eq!(hash, par[1]["cabecera"]["anterior"].as_str().unwrap(), "{ejemplo}");
        }
    }
    assert!(hash_de_entrada("no es json").is_err());
    assert!(hash_de_entrada("[1]").is_err());
}

#[test]
fn un_acto_que_no_vale_da_error() {
    assert!(huella_del_acto("no es json").is_err());
    assert!(huella_del_acto("[1, 2]").is_err());
    // JCS no admite números no enteros en el formato del registro.
    assert!(huella_del_acto(r#"{"n": 1.5}"#).is_err());
}

#[test]
fn verifica_como_el_programa() {
    let confianza = String::from_utf8(leer("confianza-de-prueba.json")).unwrap();
    let informe = verificar_exportacion(
        &leer("v1-a1.json"),
        Some(&leer("v1-a1-acta.txt")),
        Some(&confianza),
        None,
        None,
        None,
    )
    .unwrap();
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    // Sin confianza, el voto con certificado no vale.
    let informe = verificar_exportacion(&leer("v1-a1.json"), None, None, None, None, None).unwrap();
    assert!(!informe.verifica());
    // Un fichero de confianza que no vale es un error, no un informe.
    assert!(verificar_exportacion(&leer("v1-a1.json"), None, Some("{}"), None, None, None).is_err());
}

#[test]
fn dice_a_quien_se_representa_en_una_ronda() {
    let confianza = String::from_utf8(leer("confianza-de-prueba.json")).unwrap();
    let en = |ejemplo: &str, ronda| representados_en(&leer(ejemplo), ronda, Some(&confianza)).unwrap();
    assert_eq!(en("v17-a1.json", 1), r#"[{"entrada":3,"miembro":"M3","por":"M1"}]"#);
    assert_eq!(en("v17-a1.json", 2), "[]");
    assert_eq!(en("v1-a1.json", 1), "[]");
    assert!(representados_en(b"{}", 1, None).is_err());
}

#[test]
fn el_reto_de_sesion_tiene_su_propia_etiqueta() {
    // D34: el mismo vector que `formato.rs` y `node.mjs`.
    let nonce = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    assert_eq!(
        reto_de_sesion_b64u(nonce).unwrap(),
        "Jj5K8PZkchBLRnO8y4vNbGz1QUnKlrM0xGgOJJjklIA"
    );
    assert!(reto_de_sesion_b64u("no es base64url!").is_err());
    assert!(reto_de_sesion_b64u("AAEC").is_err());
}

#[test]
fn verifica_el_registro_del_organo_solo() {
    // V3: el alta de M3 y la sustitución de M1, con la Secretaría dando fe (D37).
    let confianza = String::from_utf8(leer("confianza-de-prueba.json")).unwrap();
    let informe = verificar_registro_organo(&leer("v3-organo.json"), Some(&confianza), Some("secretaria")).unwrap();
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    let sin_cargo = |i: &votaciones_registro::Informe| i.avisos.iter().any(|a| a.contains("cargo que da fe"));
    assert!(!sin_cargo(&informe), "{:#?}", informe.avisos);
    // Sin el cargo, se comprueban las firmas y se avisa.
    let informe = verificar_registro_organo(&leer("v3-organo.json"), Some(&confianza), None).unwrap();
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    assert!(sin_cargo(&informe), "{:#?}", informe.avisos);
    // Un alta que no firma quien da fe no vale.
    let manipulado = leer("manipulaciones/22-v3-alta-sin-quien-da-fe-organo.json");
    let informe = verificar_registro_organo(&manipulado, Some(&confianza), Some("secretaria")).unwrap();
    assert!(!informe.verifica());
    assert!(verificar_registro_organo(&leer("v3-organo.json"), Some("{}"), None).is_err());
}
