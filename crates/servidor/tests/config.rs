//! La configuración de la instancia (D24): el ejemplo carga, y lo que no
//! tiene valor por defecto o no es válido se rechaza.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::path::{Path, PathBuf};

use votaciones_servidor::Config;
use votaciones_servidor::config::{Almacenamiento, Categoria, Plazo, Sellado};

fn ejemplos() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ejemplos")
}

fn ejemplo() -> String {
    std::fs::read_to_string(ejemplos().join("instancia-de-prueba.yaml")).unwrap()
}

fn error(yaml: &str) -> String {
    Config::desde_yaml(yaml, &ejemplos()).unwrap_err().to_string()
}

#[test]
fn el_ejemplo_carga() {
    let config = Config::cargar(&ejemplos().join("instancia-de-prueba.yaml")).unwrap();
    assert_eq!(config.instancia.rp_id, "votaciones.example");
    assert_eq!(config.organos.len(), 2);
    assert_eq!(config.organos[0].id, "junta_de_prueba");
    assert_eq!(config.organos[0].fichero_reglas, "junta-de-prueba-a.yaml");
    assert_eq!(config.algoritmos_en_cuestion(), ["ES256", "EdDSA"]);
    assert_eq!(
        config.conservacion.plazo(Categoria::Deliberacion),
        Plazo::Segundos(26 * 7 * 86_400)
    );
    assert_eq!(config.conservacion.plazo(Categoria::Actos), Plazo::SinLimite);
    let Almacenamiento::Sqlite { registro, contenidos } = &config.almacenamiento else {
        panic!("{:?}", config.almacenamiento);
    };
    assert!(registro.starts_with(ejemplos()) && contenidos.starts_with(ejemplos()));
    assert!(config.clave_instancia.starts_with(ejemplos()));
    assert_eq!(config.sellado, Sellado::Ninguno);
}

const OTS: &str = "sellado:
  opentimestamps:
    calendarios: [https://a.pool.opentimestamps.org/, https://b.pool.opentimestamps.org, http://127.0.0.1:9]
    minimo: 2
    confianza: [\"https://*.calendar.opentimestamps.org\", \"https://calendario.example\"]
    revisar_cada: PT1H
";

fn con_sellado(sellado: &str) -> String {
    let yaml = ejemplo().replace("sellado: ninguno\n", sellado);
    assert_ne!(yaml, ejemplo());
    yaml
}

#[test]
fn el_sellado_no_tiene_valor_por_defecto() {
    let sin = con_sellado("");
    assert!(error(&sin).contains("sellado"), "{}", error(&sin));
}

#[test]
fn sellado_con_opentimestamps() {
    let config = Config::desde_yaml(&con_sellado(OTS), &ejemplos()).unwrap();
    let Sellado::OpenTimestamps(ots) = config.sellado else {
        panic!("{:?}", config.sellado);
    };
    assert_eq!(
        ots.calendarios,
        [
            "https://a.pool.opentimestamps.org",
            "https://b.pool.opentimestamps.org",
            "http://127.0.0.1:9"
        ]
    );
    assert_eq!(ots.minimo, 2);
    assert_eq!(ots.revisar_cada, 3_600);
}

#[test]
fn sellado_mal_escrito() {
    for (cambio, por) in [
        ("http://127.0.0.1:9", "http://calendario.example"),
        ("http://127.0.0.1:9", "https://u@calendario.example"),
        ("http://127.0.0.1:9", "https://calendario.example/?x=1"),
        ("http://127.0.0.1:9", "https://b.pool.opentimestamps.org"),
        ("http://127.0.0.1:9", "no es una url"),
        ("minimo: 2", "minimo: 0"),
        ("minimo: 2", "minimo: 4"),
        ("revisar_cada: PT1H", "revisar_cada: mañana"),
        ("\"https://calendario.example\"", "\"http://calendario.example\""),
        ("\"https://calendario.example\"", "\"https://*\""),
        ("\"https://calendario.example\"", "\"https://calendario.example:443\""),
        ("\"https://calendario.example\"", "\"https://calendario.example/ruta\""),
    ] {
        let yaml = con_sellado(&OTS.replace(cambio, por));
        let e = error(&yaml);
        assert!(e.contains("sellado.opentimestamps"), "{por}: {e}");
    }
    let otro = con_sellado("sellado: rfc3161\n");
    assert!(
        error(&otro).contains("sellado") || error(&otro).contains("rfc3161"),
        "{}",
        error(&otro)
    );
}

#[test]
fn postgres_con_la_url_en_una_variable() {
    let yaml = ejemplo().replace(
        "  sqlite:\n    registro: datos/registro.sqlite\n    contenidos: datos/contenidos.sqlite\n",
        "  postgres:\n    url_en: VOTACIONES_PG_URL\n",
    );
    let config = Config::desde_yaml(&yaml, &ejemplos()).unwrap();
    assert_eq!(
        config.almacenamiento,
        Almacenamiento::Postgres {
            url_en: "VOTACIONES_PG_URL".into()
        }
    );
    // La URL no va en el fichero.
    let con_url = yaml.replace("url_en: VOTACIONES_PG_URL", "url: postgres://u:p@localhost/x");
    assert!(error(&con_url).contains("url"), "{}", error(&con_url));
}

#[test]
fn la_conservacion_no_tiene_valor_por_defecto() {
    let sin_capa = ejemplo().replace("  capa: sin_limite\n", "");
    assert!(error(&sin_capa).contains("falta «capa»"), "{}", error(&sin_capa));
    let sin_nada = ejemplo().replace(
        "conservacion:\n  deliberacion: P26W\n  actos: sin_limite\n  capa: sin_limite\n",
        "",
    );
    assert!(error(&sin_nada).contains("conservacion"), "{}", error(&sin_nada));
    for (malo, esperado) in [
        ("deliberacion: P6M", "no es una duración"),
        ("deliberacion: siempre", "no es una duración"),
        ("deliberacion: P26W\n  otros: P1D", "categoría desconocida"),
    ] {
        let yaml = ejemplo().replace("deliberacion: P26W", malo);
        assert!(error(&yaml).contains(esperado), "{malo}: {}", error(&yaml));
    }
}

#[test]
fn algoritmos_conocidos_y_sin_repetir() {
    for (malo, esperado) in [
        ("[ES256, MD5]", "no es un algoritmo conocido"),
        ("[ES256, ES256]", "repetido"),
        ("[]", "al menos uno"),
    ] {
        let yaml = ejemplo().replace("[ES256, EdDSA, ML-DSA-65, RSA]", malo);
        assert!(error(&yaml).contains(esperado), "{malo}: {}", error(&yaml));
    }
}

#[test]
fn organos_y_sus_reglas() {
    // Las reglas de la junta citan a la asamblea como órgano superior.
    let sin_asamblea = ejemplo().replace(
        "  - id: asamblea_de_prueba\n    reglas: ../../../docs/modelo-de-reglas/ejemplos/asamblea-de-prueba.yaml\n",
        "",
    );
    assert!(
        error(&sin_asamblea).contains("asamblea_de_prueba"),
        "{}",
        error(&sin_asamblea)
    );
    // Unas reglas que son de otro órgano.
    let cambiado = ejemplo().replace("- id: junta_de_prueba", "- id: junta_b");
    assert!(error(&cambiado).contains("otro órgano"), "{}", error(&cambiado));
    // Unas reglas que no validan contra el esquema.
    let dir = std::env::temp_dir().join(format!("votaciones-prueba-config-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("malas.yaml"), "version: 1\norgano: {id: junta_de_prueba}\n").unwrap();
    let yaml = ejemplo().replace(
        "../../../docs/modelo-de-reglas/ejemplos/junta-de-prueba-a.yaml",
        &dir.join("malas.yaml").display().to_string(),
    );
    let e = error(&yaml);
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(e.contains("reglas no válidas"), "{e}");
    // Un campo desconocido.
    assert!(!error(&format!("{}otro: 1\n", ejemplo())).is_empty());
    // Los dos ficheros de SQLite tienen que ser distintos.
    let mismo = ejemplo().replace("datos/contenidos.sqlite", "datos/registro.sqlite");
    assert!(error(&mismo).contains("distintos"), "{}", error(&mismo));
    let _ = Path::new(".");
}

#[test]
fn escucha_solo_en_local_mientras_no_haya_autenticacion() {
    let sin_escucha = ejemplo().replace("escucha: 127.0.0.1:8080\n", "");
    let config = Config::desde_yaml(&sin_escucha, &ejemplos()).unwrap();
    assert_eq!(config.escucha.to_string(), "127.0.0.1:8080");
    let ipv6 = ejemplo().replace("escucha: 127.0.0.1:8080", "escucha: \"[::1]:9000\"");
    assert_eq!(
        Config::desde_yaml(&ipv6, &ejemplos()).unwrap().escucha.to_string(),
        "[::1]:9000"
    );
    for (malo, esperado) in [
        ("escucha: 0.0.0.0:8080", "no es una dirección local"),
        ("escucha: 192.0.2.10:8080", "no es una dirección local"),
        ("escucha: localhost", "no es una dirección y un puerto"),
    ] {
        let yaml = ejemplo().replace("escucha: 127.0.0.1:8080", malo);
        assert!(error(&yaml).contains(esperado), "{malo}: {}", error(&yaml));
    }
}

#[test]
fn la_confianza_es_opcional_y_se_comprueba() {
    let sin = ejemplo().replace(
        "confianza: ../../../docs/registro/ejemplos/confianza-de-prueba.json\n",
        "",
    );
    assert!(Config::desde_yaml(&sin, &ejemplos()).is_ok());
    let no_existe = ejemplo().replace("confianza-de-prueba.json", "no-existe.json");
    assert!(error(&no_existe).starts_with("confianza:"), "{}", error(&no_existe));
    let no_es = ejemplo().replace(
        "confianza: ../../../docs/registro/ejemplos/confianza-de-prueba.json",
        "confianza: instancia-de-prueba.yaml",
    );
    assert!(error(&no_es).starts_with("confianza:"), "{}", error(&no_es));
}

#[test]
fn la_pagina_que_firma_es_opcional_y_relativa_al_fichero() {
    let config = Config::desde_yaml(&ejemplo(), &ejemplos()).unwrap();
    assert_eq!(config.interfaz_firmar, None);
    let yaml = format!(
        "{}interfaz:\n  firmar: ../../../target/interfaz/firmar.html\n",
        ejemplo()
    );
    let config = Config::desde_yaml(&yaml, &ejemplos()).unwrap();
    assert_eq!(
        config.interfaz_firmar,
        Some(ejemplos().join("../../../target/interfaz/firmar.html"))
    );
    let mal = format!("{}interfaz:\n  firmar: a.html\n  verificar: b.html\n", ejemplo());
    assert!(error(&mal).contains("verificar"), "{}", error(&mal));
}
