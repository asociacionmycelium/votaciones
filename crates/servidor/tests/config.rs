//! La configuración de la instancia (D24): el ejemplo carga, y lo que no
//! tiene valor por defecto o no es válido se rechaza.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::path::{Path, PathBuf};

use votaciones_servidor::Config;
use votaciones_servidor::config::{Almacenamiento, Categoria, Cifrado, Plazo, Sellado};
use votaciones_servidor::sesion::Credencial;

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
    assert_eq!(config.conservacion.plazo(Categoria::LibroDeActas), Plazo::SinLimite);
    let Almacenamiento::Sqlite { registro, contenidos } = &config.almacenamiento else {
        panic!("{:?}", config.almacenamiento);
    };
    assert!(registro.starts_with(ejemplos()) && contenidos.starts_with(ejemplos()));
    assert!(config.clave_instancia.starts_with(ejemplos()));
    assert_eq!(config.sellado, Sellado::Ninguno);
}

/// El ejemplo de la imagen (D35): escucha fuera de local con un origen https,
/// sella con OpenTimestamps y sirve la página de la imagen. Sus reglas se
/// montan en /config/reglas; aquí, las del ejemplo del modelo de reglas.
#[test]
fn el_ejemplo_en_contenedor_carga() {
    let docs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/modelo-de-reglas/ejemplos");
    let yaml = std::fs::read_to_string(ejemplos().join("instancia-en-contenedor.yaml"))
        .unwrap()
        .replace("reglas: reglas/", &format!("reglas: {}/", docs.display()));
    let config = Config::desde_yaml(&yaml, Path::new("/config")).unwrap();
    assert!(!config.escucha.ip().is_loopback());
    assert_eq!(config.instancia.origen, "https://votaciones.example");
    assert_eq!(config.clave_instancia, Path::new("/secretos/clave-instancia.key"));
    assert_eq!(
        config.interfaz_firmar.as_deref(),
        Some(Path::new("/usr/share/votaciones/firmar.html"))
    );
    let Almacenamiento::Sqlite { registro, contenidos } = &config.almacenamiento else {
        panic!("{:?}", config.almacenamiento);
    };
    assert!(registro.starts_with("/datos") && contenidos.starts_with("/datos"));
    let Sellado::OpenTimestamps(ots) = &config.sellado else {
        panic!("{:?}", config.sellado);
    };
    assert_eq!((ots.calendarios.len(), ots.minimo), (4, 2));
    assert_eq!(config.organos.len(), 2);
    assert!(config.operadores.is_empty());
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
    // El libro de actas tiene su propio plazo, también sin valor por defecto (D47).
    let sin_libro = ejemplo().replace("  libro_de_actas: sin_limite\n", "");
    assert!(
        error(&sin_libro).contains("falta «libro_de_actas»"),
        "{}",
        error(&sin_libro)
    );
    let sin_nada = ejemplo().replace(
        "conservacion:\n  deliberacion: P26W\n  actos: sin_limite\n  capa: sin_limite\n  libro_de_actas: sin_limite\n",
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
fn escucha_fuera_de_local_solo_con_https() {
    let sin_escucha = ejemplo().replace("escucha: 127.0.0.1:8080\n", "");
    let config = Config::desde_yaml(&sin_escucha, &ejemplos()).unwrap();
    assert_eq!(config.escucha.to_string(), "127.0.0.1:8080");
    let ipv6 = ejemplo().replace("escucha: 127.0.0.1:8080", "escucha: \"[::1]:9000\"");
    assert_eq!(
        Config::desde_yaml(&ipv6, &ejemplos()).unwrap().escucha.to_string(),
        "[::1]:9000"
    );
    // D34: con autenticación, escucha en cualquier dirección si el origen es https.
    let fuera = ejemplo().replace("escucha: 127.0.0.1:8080", "escucha: 0.0.0.0:8080");
    assert_eq!(
        Config::desde_yaml(&fuera, &ejemplos()).unwrap().escucha.to_string(),
        "0.0.0.0:8080"
    );
    let sin_https = fuera.replace(
        "origen: https://votaciones.example",
        "origen: http://votaciones.example",
    );
    assert!(
        error(&sin_https).contains("el origen no es https"),
        "{}",
        error(&sin_https)
    );
    let en_local = ejemplo().replace("origen: https://votaciones.example", "origen: http://localhost:8080");
    assert!(Config::desde_yaml(&en_local, &ejemplos()).is_ok());
    let malo = ejemplo().replace("escucha: 127.0.0.1:8080", "escucha: localhost");
    assert!(
        error(&malo).contains("no es una dirección y un puerto"),
        "{}",
        error(&malo)
    );
}

#[test]
fn operadores_con_su_passkey() {
    // Las claves públicas de M1 y de M2 del ejemplo V1.
    let clave = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvMhyXJjh5GF68zYgz76kWjmdmevLv22cMpmeiTOkO5uAheUWoClAKYuPIzDYkXS9Bir3PIpuMguRLXaK_gN6LA";
    let otra_clave = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEELqi3YK1flmaYVO8_hqYwnawo8cEDsWRB-I9AoXXdsvWnuBkfYn1MBpMf_BnxKF8cL-EtEmKKYuwbHV_YYllOA";
    let operador = |nombre: &str, id: &str, alg: &str| {
        format!(
            "  - nombre: {nombre}\n    credencial: {{ metodo: webauthn, id: {id}, alg: {alg}, clave_publica: {clave} }}\n"
        )
    };
    let con = |lista: &str| format!("{}operadores:\n{lista}", ejemplo());
    // Sin operadores, la instancia no tiene a nadie que suba un borrador.
    assert!(
        Config::desde_yaml(&ejemplo(), &ejemplos())
            .unwrap()
            .operadores
            .is_empty()
    );
    let config = Config::desde_yaml(&con(&operador("operacion", "b3A", "ES256")), &ejemplos()).unwrap();
    assert_eq!(config.operadores.len(), 1);
    let quien = |id: &str, clave: &str| {
        let credencial = Credencial::de(&serde_json::json!({ "id": id, "clave_publica": clave })).unwrap();
        config.operador(&credencial).map(|o| o.nombre.clone())
    };
    assert_eq!(quien("b3A", clave).as_deref(), Some("operacion"));
    assert_eq!(quien("otra", clave), None);
    // El mismo id con otra clave no es la suya.
    assert_eq!(quien("b3A", otra_clave), None);
    for (lista, esperado) in [
        (operador("o", "b3A", "ML-DSA-87"), "no acepta el algoritmo"),
        (operador("o", "\"\"", "ES256"), "falta «id»"),
        (
            operador("o", "b3A", "ES256") + &operador("p", "b3A", "ES256"),
            "repetidos",
        ),
        (
            operador("o", "b3A", "ES256") + &operador("p", "cXE", "ES256"),
            "repetidos",
        ),
        (
            operador("o", "b3A", "ES256").replace(clave, "MFkw"),
            "no es una clave P-256 ni Ed25519",
        ),
        (
            operador("o", "b3A", "ES256") + &operador("o", "cXE", "ES256"),
            "repetidos",
        ),
        (
            "  - nombre: o\n    credencial: { metodo: certificado, id: b3A }\n".to_string(),
            "no es una passkey",
        ),
    ] {
        let e = error(&con(&lista));
        assert!(e.contains(esperado), "{lista}: {e}");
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

/// Los avisos por correo (D65) son opcionales. Sin cifrar, solo hacia esta
/// máquina, y la clave no va en el fichero.
#[test]
fn los_avisos_por_correo() {
    assert_eq!(Config::desde_yaml(&ejemplo(), &ejemplos()).unwrap().correo, None);
    let con = |campos: &str| format!("{}\navisos:\n  correo: {{ {campos} }}\n", ejemplo());
    let bien = "servidor: smtp.example, puerto: 465, cifrado: tls, usuario: avisos, \
                clave_en: VOTACIONES_SMTP_CLAVE, remitente: avisos@votaciones.example";
    let correo = Config::desde_yaml(&con(bien), &ejemplos()).unwrap().correo.unwrap();
    assert_eq!(correo.cifrado, Cifrado::Tls);
    assert_eq!(correo.clave_en.as_deref(), Some("VOTACIONES_SMTP_CLAVE"));
    let local = "servidor: 127.0.0.1, puerto: 2525, cifrado: ninguno, remitente: avisos@votaciones.example";
    assert!(Config::desde_yaml(&con(local), &ejemplos()).is_ok());
    for (cambio, por, mensaje) in [
        ("cifrado: tls", "cifrado: ninguno", "dirección local"),
        ("cifrado: tls", "cifrado: si_se_puede", "configuración no válida"),
        ("cifrado: tls, ", "", "configuración no válida"),
        ("usuario: avisos, ", "", "clave_en"),
        ("clave_en: VOTACIONES_SMTP_CLAVE, ", "", "clave_en"),
        ("usuario: avisos", "usuario: ''", "vacíos"),
        ("puerto: 465", "puerto: 0", "puerto"),
        ("servidor: smtp.example", "servidor: 'https://smtp.example'", "servidor"),
        ("avisos@votaciones.example", "avisos", "remitente"),
        (
            "usuario: avisos",
            "usuario: avisos, clave: secreta",
            "configuración no válida",
        ),
    ] {
        let e = error(&con(&bien.replace(cambio, por)));
        assert!(e.contains(mensaje), "{por}: {e}");
    }
}

/// La entrada con la cuenta de la organización (D66) es opcional. El emisor va
/// por https fuera de esta máquina, y el secreto no va en el fichero.
#[test]
fn la_entrada_con_la_cuenta() {
    assert_eq!(Config::desde_yaml(&ejemplo(), &ejemplos()).unwrap().oidc, None);
    let con = |campos: &str| format!("{}\noidc: {{ {campos} }}\n", ejemplo());
    let bien = "emisor: 'https://identidad.example/organizacion', cliente: votaciones, \
                secreto_en: VOTACIONES_OIDC_SECRETO, nombre: la cuenta de la organización";
    let oidc = Config::desde_yaml(&con(bien), &ejemplos()).unwrap().oidc.unwrap();
    assert_eq!(oidc.secreto_en, "VOTACIONES_OIDC_SECRETO");
    let local = bien.replace("https://identidad.example", "http://127.0.0.1:9000");
    assert!(Config::desde_yaml(&con(&local), &ejemplos()).is_ok());
    for (cambio, por, mensaje) in [
        ("https://", "http://", "tiene que ser https"),
        ("https://identidad.example/organizacion", "identidad", "no es una URL"),
        ("https://", "https://quien:clave@", "usuario"),
        ("/organizacion", "/organizacion?a=b", "consulta"),
        ("cliente: votaciones", "cliente: ''", "cliente"),
        ("cliente: votaciones, ", "", "configuración no válida"),
        ("secreto_en: VOTACIONES_OIDC_SECRETO", "secreto_en: ''", "secreto_en"),
        ("secreto_en: ", "secreto: ", "configuración no válida"),
        ("nombre: la cuenta de la organización", "nombre: ' '", "nombre"),
    ] {
        let e = error(&con(&bien.replace(cambio, por)));
        assert!(e.contains(mensaje), "{por}: {e}");
    }
}
