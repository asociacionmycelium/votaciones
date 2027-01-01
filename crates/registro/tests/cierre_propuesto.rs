//! El cierre que propone el núcleo (D27) es el que trae cada ejemplo: con el
//! registro hasta antes del cierre, `cierre_propuesto` da los mismos votos, el
//! mismo recuento y el mismo resultado.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::path::PathBuf;

use serde_json::{Value, json};
use votaciones_registro::{Confianza, Representado, cierre_propuesto, representados, voto_delegado_sin_efecto};

fn ejemplos() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/registro/ejemplos")
}

fn leer(nombre: &str) -> Vec<u8> {
    std::fs::read(ejemplos().join(nombre)).unwrap_or_else(|e| panic!("{nombre}: {e}"))
}

fn confianza() -> Confianza {
    Confianza::desde_json(&String::from_utf8(leer("confianza-de-prueba.json")).unwrap()).unwrap()
}

/// La exportación hasta antes de su primer cierre, y ese cierre.
fn antes_del_cierre(ejemplo: &str) -> (Value, Value) {
    let mut exp: Value = serde_json::from_slice(&leer(&format!("{ejemplo}.json"))).unwrap();
    let entradas = exp["entradas"].as_array().unwrap();
    let i = entradas.iter().position(|e| e["cabecera"]["tipo"] == "cierre").unwrap();
    let cierre = entradas[i]["contenido"].clone();
    exp["entradas"].as_array_mut().unwrap().truncate(i);
    exp["sellos"]
        .as_array_mut()
        .unwrap()
        .retain(|s| s["hasta_n"].as_u64().unwrap() < i as u64);
    (exp, cierre)
}

#[test]
fn propone_el_cierre_de_cada_ejemplo() {
    for ejemplo in [
        "v1-a1", "v2-a1", "v13-a1", "v14-a1", "v15-a1", "v16-a1", "v17-a1", "v18-a1", "v19-a1",
    ] {
        let (exp, esperado) = antes_del_cierre(ejemplo);
        let propuesto = cierre_propuesto(&serde_json::to_vec(&exp).unwrap(), &confianza(), 1).unwrap();
        assert_eq!(propuesto, esperado, "{ejemplo}");
    }
}

#[test]
fn sin_votos_no_hay_quorum() {
    let (mut exp, _) = antes_del_cierre("v1-a1");
    exp["entradas"]
        .as_array_mut()
        .unwrap()
        .retain(|e| e["cabecera"]["tipo"] != "voto");
    let propuesto = cierre_propuesto(&serde_json::to_vec(&exp).unwrap(), &confianza(), 1).unwrap();
    assert_eq!(propuesto["votos"], json!([]));
    assert_eq!(
        propuesto["recuento"],
        json!({"a_favor": 0, "en_contra": 0, "abstencion": 0})
    );
    assert_eq!(propuesto["resultado"], "sin_quorum");
}

#[test]
fn una_ronda_sin_apertura_no_se_cierra() {
    let (exp, _) = antes_del_cierre("v1-a1");
    let error = cierre_propuesto(&serde_json::to_vec(&exp).unwrap(), &confianza(), 2).unwrap_err();
    assert!(error.contains("ronda 2"), "{error}");
}

/// Lo que se pregunta de un voto delegado (D71): si el último de la cadena vale,
/// y a quién representan en la ronda, con cierre o sin él.
#[test]
fn dice_quien_representa_y_si_su_voto_vale() {
    let entero: Value = serde_json::from_slice(&leer("v17-a1.json")).unwrap();
    let (exp, _) = antes_del_cierre("v17-a1");
    let m3_por_m1 = Representado {
        entrada: 3,
        miembro: "M3".into(),
        por: "M1".into(),
    };
    for e in [&entero, &exp] {
        let quienes = representados(&serde_json::to_vec(e).unwrap(), &confianza(), 1).unwrap();
        assert_eq!(quienes, std::slice::from_ref(&m3_por_m1));
    }
    let por_escrito = representados(&leer("v1-a1.json"), &confianza(), 1).unwrap();
    assert_eq!(por_escrito, []);
    let vale = voto_delegado_sin_efecto(&serde_json::to_vec(&exp).unwrap(), &confianza());
    assert_eq!(vale, Ok(None));
    let otra = voto_delegado_sin_efecto(&leer("v17-a1.json"), &confianza());
    assert!(otra.unwrap_err().contains("no es un voto delegado"));
}
