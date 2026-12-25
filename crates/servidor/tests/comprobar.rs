//! `votaciones-servidor --comprobar`: comprueba la configuración sin arrancar.
//! Con las reglas del modelo de reglas da 0 y el SHA-256 de cada fichero de
//! reglas; con unas reglas rotas, o sin el órgano superior, da 1. Datos y
//! claves inventados.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod comun;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use comun::Directorio;
use votaciones_registro::formato::sha256_hex;

fn docs() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs")
}

fn ruta_yaml(ruta: &Path) -> String {
    serde_json::to_string(ruta.to_str().unwrap()).unwrap()
}

/// Una configuración con una clave creada por el programa y los órganos que se
/// den, cada uno con la ruta de sus reglas.
fn config(dir: &Path, organos: &[(&str, &Path)]) -> PathBuf {
    let clave = dir.join("secretos/clave-instancia.key");
    if !clave.exists() {
        std::fs::create_dir_all(clave.parent().unwrap()).unwrap();
        let creada = Command::new(env!("CARGO_BIN_EXE_votaciones-servidor"))
            .arg("--clave-nueva")
            .arg(&clave)
            .output()
            .unwrap();
        assert!(creada.status.success(), "{creada:?}");
    }
    let lista: String = organos
        .iter()
        .map(|(id, reglas)| format!("  - id: {id}\n    reglas: {}\n", ruta_yaml(reglas)))
        .collect();
    let texto = format!(
        "instancia:
  origen: https://votaciones.example
  rp_id: votaciones.example
escucha: 127.0.0.1:8080
almacenamiento:
  sqlite:
    registro: {registro}
    contenidos: {contenidos}
clave_instancia: {clave}
confianza: {confianza}
algoritmos: [ES256]
conservacion:
  deliberacion: P26W
  actos: sin_limite
  capa: sin_limite
  libro_de_actas: sin_limite
sellado: ninguno
organos:
{lista}",
        registro = ruta_yaml(&dir.join("datos/registro.sqlite")),
        contenidos = ruta_yaml(&dir.join("datos/contenidos.sqlite")),
        clave = ruta_yaml(&clave),
        confianza = ruta_yaml(&docs().join("registro/ejemplos/confianza-de-prueba.json")),
    );
    let ruta = dir.join("instancia.yaml");
    std::fs::write(&ruta, texto).unwrap();
    ruta
}

fn comprobar(config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_votaciones-servidor"))
        .arg("--comprobar")
        .arg(config)
        .output()
        .unwrap()
}

#[test]
fn una_configuracion_correcta_da_los_hashes_de_las_reglas() {
    let dir = Directorio::nuevo();
    let junta = docs().join("modelo-de-reglas/ejemplos/junta-de-prueba-a.yaml");
    let asamblea = docs().join("modelo-de-reglas/ejemplos/asamblea-de-prueba.yaml");
    let ruta = config(
        &dir.0,
        &[("junta_de_prueba", &junta), ("asamblea_de_prueba", &asamblea)],
    );
    let salida = comprobar(&ruta);
    let texto = String::from_utf8(salida.stdout).unwrap();
    assert!(
        salida.status.success(),
        "{texto}{}",
        String::from_utf8_lossy(&salida.stderr)
    );
    for (id, reglas) in [("junta_de_prueba", &junta), ("asamblea_de_prueba", &asamblea)] {
        let sha = sha256_hex(&std::fs::read(reglas).unwrap());
        assert!(
            texto.contains(&format!("órgano {id}: ")) && texto.contains(&sha),
            "{texto}"
        );
    }
    assert!(texto.contains("clave de la instancia: ML-DSA-87"), "{texto}");
    // No abre el almacenamiento: no crea las bases de datos.
    assert!(!dir.0.join("datos").exists());
}

#[test]
fn sin_el_organo_superior_falla() {
    let dir = Directorio::nuevo();
    let junta = docs().join("modelo-de-reglas/ejemplos/junta-de-prueba-a.yaml");
    let salida = comprobar(&config(&dir.0, &[("junta_de_prueba", &junta)]));
    assert_eq!(salida.status.code(), Some(1));
    let errores = String::from_utf8(salida.stderr).unwrap();
    assert!(errores.contains("asamblea_de_prueba"), "{errores}");
}

#[test]
fn unas_reglas_rotas_fallan() {
    let dir = Directorio::nuevo();
    let asamblea = docs().join("modelo-de-reglas/ejemplos/asamblea-de-prueba.yaml");
    // Un plazo en meses: no tiene una duración fija y el esquema lo rechaza.
    let rotas = dir.0.join("asamblea-rota.yaml");
    let texto = std::fs::read_to_string(&asamblea).unwrap();
    assert_eq!(texto.matches("antelacion_minima: P21D").count(), 1);
    std::fs::write(
        &rotas,
        texto.replace("antelacion_minima: P21D", "antelacion_minima: P1M"),
    )
    .unwrap();
    let salida = comprobar(&config(&dir.0, &[("asamblea_de_prueba", &rotas)]));
    assert_eq!(salida.status.code(), Some(1));
    let errores = String::from_utf8(salida.stderr).unwrap();
    assert!(errores.contains("reglas no válidas"), "{errores}");
}

#[test]
fn unas_reglas_con_votos_fuera_de_la_plataforma_no_arrancan_todavia() {
    // Las reglas valen, pero la instancia no aplica la opción (D67, D68).
    let dir = Directorio::nuevo();
    let en_papel = docs().join("modelo-de-reglas/ejemplos/asamblea-de-prueba-en-papel.yaml");
    let junta = docs().join("modelo-de-reglas/ejemplos/junta-de-prueba-a.yaml");
    let ruta = config(
        &dir.0,
        &[("junta_de_prueba", &junta), ("asamblea_de_prueba", &en_papel)],
    );
    let arranque = Command::new(env!("CARGO_BIN_EXE_votaciones-servidor"))
        .arg(&ruta)
        .output()
        .unwrap();
    for salida in [comprobar(&ruta), arranque] {
        assert_eq!(salida.status.code(), Some(1));
        let errores = String::from_utf8(salida.stderr).unwrap();
        assert!(
            errores.contains("organo asamblea_de_prueba: voto.fuera_de_la_plataforma: esta versión todavía no admite"),
            "{errores}"
        );
    }
    // Ni siquiera crea las bases de datos.
    assert!(!dir.0.join("datos").exists());
}

#[test]
fn las_claves_anteriores_se_leen_y_no_se_repiten() {
    // D43: la clave que algún órgano todavía no ha rotado va en claves_anteriores.
    let dir = Directorio::nuevo();
    let junta = docs().join("modelo-de-reglas/ejemplos/junta-de-prueba-a.yaml");
    let asamblea = docs().join("modelo-de-reglas/ejemplos/asamblea-de-prueba.yaml");
    let ruta = config(
        &dir.0,
        &[("junta_de_prueba", &junta), ("asamblea_de_prueba", &asamblea)],
    );
    let anterior = dir.0.join("secretos/clave-anterior.key");
    let creada = Command::new(env!("CARGO_BIN_EXE_votaciones-servidor"))
        .arg("--clave-nueva")
        .arg(&anterior)
        .output()
        .unwrap();
    assert!(creada.status.success(), "{creada:?}");
    let texto = std::fs::read_to_string(&ruta).unwrap();
    let con = |claves: &[&Path]| {
        let lista: Vec<String> = claves.iter().map(|c| ruta_yaml(c)).collect();
        let nuevo = texto.replacen(
            "confianza:",
            &format!("claves_anteriores: [{}]\nconfianza:", lista.join(", ")),
            1,
        );
        std::fs::write(&ruta, nuevo).unwrap();
        comprobar(&ruta)
    };
    let salida = con(&[&anterior]);
    let stdout = String::from_utf8(salida.stdout).unwrap();
    assert!(
        salida.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&salida.stderr)
    );
    assert!(
        stdout.contains("clave anterior de la instancia: ML-DSA-87, id "),
        "{stdout}"
    );
    // La actual no puede estar también entre las anteriores.
    let salida = con(&[&anterior, &dir.0.join("secretos/clave-instancia.key")]);
    assert_eq!(salida.status.code(), Some(1));
    let errores = String::from_utf8(salida.stderr).unwrap();
    assert!(errores.contains("está dos veces"), "{errores}");
}
