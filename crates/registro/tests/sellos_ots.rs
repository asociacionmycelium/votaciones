//! El paso 8 con pruebas de OpenTimestamps (D29): el verificador comprueba sin
//! conexión que la prueba sale del compromiso del sello, avisa de lo pendiente
//! y da el bloque de lo confirmado. Las pruebas son inventadas: se construyen
//! aquí sobre el ejemplo `v1-a1.json`, que no se edita a mano.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use votaciones_registro::formato::de_hex;
use votaciones_registro::ots::{self, Atestacion, Marca, Op};
use votaciones_registro::{Confianza, Informe, verificar};

const URI: &str = "https://alice.calendario.example";

fn ejemplos() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/registro/ejemplos")
}

fn leer(nombre: &str) -> Vec<u8> {
    std::fs::read(ejemplos().join(nombre)).unwrap()
}

fn confianza() -> Confianza {
    Confianza::desde_json(&String::from_utf8(leer("confianza-de-prueba.json")).unwrap()).unwrap()
}

/// Una prueba inventada del mensaje `c`: pendiente en un calendario y, si se
/// pide, confirmada en el bloque 812345.
fn prueba(c: &[u8], confirmada: bool) -> String {
    let mut m = Marca::nueva(c);
    let hoja = m
        .op(Op::Prepend(vec![1, 2, 3, 4]))
        .unwrap()
        .op(Op::Append(vec![5; 8]))
        .unwrap()
        .op(Op::Sha256)
        .unwrap();
    hoja.atestaciones.insert(Atestacion::Pendiente(URI.into()));
    if confirmada {
        hoja.op(Op::Append(vec![6; 32]))
            .unwrap()
            .op(Op::Sha256)
            .unwrap()
            .atestaciones
            .insert(Atestacion::Bitcoin(812_345));
    }
    STANDARD.encode(ots::escribir_fichero(&m).unwrap())
}

/// Verifica el ejemplo con la prueba que da `f` en el sello de la apertura.
fn con_prueba(f: impl Fn(&[u8]) -> Value) -> Informe {
    let mut exp: Value = serde_json::from_slice(&leer("v1-a1.json")).unwrap();
    let sello = &mut exp["sellos"][0];
    let c = de_hex(sello["compromiso"].as_str().unwrap()).unwrap();
    sello["pruebas"] = json!([{ "servicio": "opentimestamps", "prueba": f(&c) }]);
    verificar(
        &serde_json::to_vec(&exp).unwrap(),
        Some(&leer("v1-a1-acta.txt")),
        &confianza(),
    )
}

fn tiene(lineas: &[String], texto: &str) -> bool {
    lineas.iter().any(|l| l.contains(texto))
}

#[test]
fn una_prueba_pendiente_verifica_con_aviso() {
    let inf = con_prueba(|c| json!(prueba(c, false)));
    assert!(inf.verifica(), "fallos: {:#?}", inf.fallos);
    assert!(tiene(
        &inf.avisos,
        &format!("sello apertura: OpenTimestamps pendiente en {URI}")
    ));
    // Los otros tres sellos siguen sin prueba.
    assert_eq!(inf.avisos.iter().filter(|a| a.contains("sin prueba de")).count(), 3);
}

#[test]
fn una_prueba_confirmada_da_el_bloque_y_la_raiz() {
    let inf = con_prueba(|c| json!(prueba(c, true)));
    assert!(inf.verifica(), "fallos: {:#?}", inf.fallos);
    let linea = inf
        .ok
        .iter()
        .find(|l| l.contains("OpenTimestamps en el bloque 812345 de Bitcoin"))
        .unwrap_or_else(|| panic!("{:#?}", inf.ok));
    assert!(linea.starts_with("sello apertura: "));
    assert!(linea.contains("ots verify"));
}

#[test]
fn la_prueba_de_otro_compromiso_falla() {
    let inf = con_prueba(|_| json!(prueba(&[7; 32], true)));
    assert!(tiene(
        &inf.fallos,
        "sello apertura: la prueba de OpenTimestamps no es del compromiso"
    ));
}

#[test]
fn una_prueba_ilegible_falla() {
    for mala in [json!("no es base64 ¿"), json!(STANDARD.encode(b"basura")), json!(12)] {
        let inf = con_prueba(|_| mala.clone());
        assert!(
            tiene(
                &inf.fallos,
                "sello apertura: la prueba de OpenTimestamps no se puede leer"
            ),
            "{mala}: {:#?}",
            inf.fallos
        );
    }
}
