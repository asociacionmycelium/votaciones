//! El vector de test del registro: `v1-a1.json` verifica, y cada manipulación
//! que genera el script de referencia en Python se detecta (D20).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::path::PathBuf;

use serde_json::Value;
use votaciones_registro::formato::hash_entrada;
use votaciones_registro::{Confianza, verificar};

fn ejemplos() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/registro/ejemplos")
}

fn leer(nombre: &str) -> Vec<u8> {
    std::fs::read(ejemplos().join(nombre)).unwrap_or_else(|e| panic!("{nombre}: {e}"))
}

fn confianza() -> Confianza {
    Confianza::desde_json(&String::from_utf8(leer("confianza-de-prueba.json")).unwrap()).unwrap()
}

#[test]
fn el_ejemplo_verifica() {
    let informe = verificar(&leer("v1-a1.json"), Some(&leer("v1-a1-acta.txt")), &confianza());
    assert!(informe.verifica(), "fallos: {:#?}", informe.fallos);
    // Las cinco firmas, el recuento y su resultado, los cuatro sellos y el acta.
    for esperado in [
        "entrada 0 (apertura): firma de M1 con webauthn",
        "entrada 7 (voto): firma de M3 con certificado",
        "cierre 8: recuento",
        "cierre 8: nivel 2: el resultado «adoptado» es el que dan las reglas",
        "sello acta_visada",
        "acta: coincide con el registro y con el sello del cierre",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|m| m.contains(esperado)),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    // Avisos: los sellos sin prueba y las passkeys ES256 (D21).
    assert_eq!(
        informe
            .avisos
            .iter()
            .filter(|a| a.contains("sin prueba de opentimestamps"))
            .count(),
        4
    );
    assert!(
        informe
            .avisos
            .iter()
            .any(|a| a.contains("de M1 con ES256: algoritmo en cuestión"))
    );
    assert!(
        informe
            .avisos
            .iter()
            .any(|a| a.contains("de M2 con ES256: algoritmo en cuestión"))
    );
    assert!(
        !informe.avisos.iter().any(|a| a.contains("M3")),
        "M3 firma con RSA: {:#?}",
        informe.avisos
    );
}

#[test]
fn las_cabeceras_dan_la_misma_cadena_que_python() {
    // Dos implementaciones independientes: el hash que calcula Rust de cada
    // cabecera es el «anterior» que escribió Python en la siguiente.
    let exp: Value = serde_json::from_slice(&leer("v1-a1.json")).unwrap();
    let entradas = exp["entradas"].as_array().unwrap();
    for par in entradas.windows(2) {
        assert_eq!(
            hash_entrada(&par[0]["cabecera"]).unwrap(),
            par[1]["cabecera"]["anterior"].as_str().unwrap()
        );
    }
}

#[test]
fn sin_ancla_de_confianza_la_firma_con_certificado_no_vale() {
    let informe = verificar(&leer("v1-a1.json"), None, &Confianza::vacia());
    // El voto de M3 no vale, y por eso tampoco el recuento del cierre.
    assert_eq!(
        informe.fallos[0],
        "entrada 7 (voto): el certificado no encadena con ninguna autoridad de confianza"
    );
    assert!(
        informe
            .fallos
            .iter()
            .all(|f| f.starts_with("entrada 7") || f.starts_with("cierre 8")),
        "{:#?}",
        informe.fallos
    );
}

#[test]
fn cada_manipulacion_se_detecta() {
    let indice: Value = serde_json::from_slice(&leer("manipulaciones/indice.json")).unwrap();
    let casos = indice["casos"].as_array().unwrap();
    assert_eq!(casos.len(), 9);
    let acta = leer("v1-a1-acta.txt");
    let confianza = confianza();
    for caso in casos {
        let fichero = caso["fichero"].as_str().unwrap();
        let con_acta = caso["con_acta"].as_bool().unwrap();
        let informe = verificar(
            &leer(&format!("manipulaciones/{fichero}")),
            con_acta.then_some(&acta[..]),
            &confianza,
        );
        assert!(
            !informe.verifica(),
            "NO se detecta: {} ({fichero})",
            caso["descripcion"]
        );
        // Las dos implementaciones lo detectan por el mismo motivo.
        assert_eq!(informe.fallos[0], caso["primer_fallo"].as_str().unwrap(), "{fichero}");
    }
}

#[test]
fn lo_que_no_es_una_exportacion() {
    let confianza = Confianza::vacia();
    assert!(!verificar(b"no es json", None, &confianza).verifica());
    assert!(!verificar(br#"{"formato":"otra/cosa"}"#, None, &confianza).verifica());
    assert!(
        !verificar(
            br#"{"formato":"votaciones/v1/exportacion","organo":"o","asunto":"a","entradas":[]}"#,
            None,
            &confianza
        )
        .verifica()
    );
}
