//! Los vectores de test del registro: `v1-a1.json` y `v2-a1.json` verifican, y
//! cada manipulación que genera el script de referencia en Python se detecta
//! (D20), con el primer fallo que dice su índice.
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
fn el_ejemplo_en_sesion_verifica() {
    // V2: M2 se opone, el asunto pasa a sesión y se adopta con M1 y M2 presentes.
    let informe = verificar(&leer("v2-a1.json"), Some(&leer("v2-a1-acta.txt")), &confianza());
    assert!(informe.verifica(), "fallos: {:#?}", informe.fallos);
    for esperado in [
        "entrada 2 (oposicion): firma de M2 con webauthn",
        "entrada 3 (fin_procedimiento_escrito): pasa_a_sesion",
        "entrada 4 (convocatoria): firma de M1 con webauthn",
        "entrada 6 (asistencia): firma de M2 con webauthn",
        "nivel 2: plazos del procedimiento escrito",
        "nivel 2: plazos de la sesión convocada en la entrada 4",
        "cierre 10: nivel 2: el resultado «adoptado» es el que dan las reglas",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|m| m.contains(esperado)),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    assert!(
        !informe.avisos.iter().any(|a| a.contains("nivel 2")),
        "{:#?}",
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
    assert_eq!(casos.len(), 13);
    let confianza = confianza();
    for caso in casos {
        let fichero = caso["fichero"].as_str().unwrap();
        assert!(!leer(caso["original"].as_str().unwrap()).is_empty(), "{fichero}");
        let acta = caso["acta"].as_str().map(leer);
        let informe = verificar(&leer(&format!("manipulaciones/{fichero}")), acta.as_deref(), &confianza);
        assert!(
            !informe.verifica(),
            "NO se detecta: {} ({fichero})",
            caso["descripcion"]
        );
        // Las dos implementaciones lo detectan por el mismo motivo. Los de nivel
        // 2 los detecta solo el motor de reglas: el script no tiene nivel 2.
        assert_eq!(informe.fallos[0], caso["primer_fallo"].as_str().unwrap(), "{fichero}");
        let nivel = caso["nivel"].as_u64().unwrap();
        assert_eq!(
            informe.fallos[0].contains("nivel 2"),
            nivel == 2,
            "{fichero}: nivel {nivel}"
        );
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
