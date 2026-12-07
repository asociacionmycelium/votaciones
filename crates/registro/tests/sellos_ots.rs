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

// Una prueba real (#19). El 07/12/2026 a las 14:04 (hora peninsular) el
// sellador del servidor envió un `c` aleatorio, sin ningún registro detrás, a
// los cuatro calendarios del ejemplo de producción. A las 21:00 la completó
// (`ots-748be3a5-servidor.ots`), y `ots upgrade` de opentimestamps-client 0.8.0
// completó la misma prueba pendiente (`ots-748be3a5-referencia.ots`). Las raíces
// de Merkle coinciden con la cabecera de los bloques 979161 y 979162 en dos
// exploradores (mempool.space y blockstream.info). Para comprobarlo fuera, con
// un nodo de Bitcoin: `ots verify -d <C_REAL> <fichero>`.
//
// Las dos pruebas son válidas y no son iguales. La del servidor guarda el
// camino de cada calendario que responde. `ots upgrade` solo une la respuesta de
// un calendario si trae una atestación que la prueba no tiene, así que descarta
// el segundo camino al bloque 979162 (el de finney.calendar.eternitywall.com).

const C_REAL: &str = "748be3a545bf5602229529ff730de51e85b7b19aed359f5d2c78eba3bbd1dc3a";
const RAIZ_979161: &str = "23e4eb0a34099e8cc9863618793a215b58831dca8da72ecb6ff794e1b2ea7197";
const RAIZ_979162: &str = "633e6c34b32d0f689d22b8f8269ef84f6b598ec54b69cc4701280ac5938d45dc";
const PENDIENTES_REALES: [&str; 4] = [
    "https://alice.btc.calendar.opentimestamps.org",
    "https://bob.btc.calendar.opentimestamps.org",
    "https://btc.calendar.catallaxy.com",
    "https://finney.calendar.eternitywall.com",
];

fn prueba_real(nombre: &str) -> (Vec<u8>, Marca) {
    let ruta = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/datos")
        .join(format!("ots-748be3a5-{nombre}.ots"));
    let bytes = std::fs::read(ruta).unwrap();
    let marca = ots::leer_fichero(&bytes).unwrap();
    (bytes, marca)
}

/// Las atestaciones de Bitcoin, con su raíz mostrada, y las URI pendientes.
fn atestaciones(m: &Marca) -> (Vec<(u32, String)>, Vec<String>) {
    let mut bitcoin = Vec::new();
    let mut pendientes = Vec::new();
    for (mensaje, a) in m.todas() {
        match a {
            Atestacion::Bitcoin(altura) => bitcoin.push((*altura, ots::raiz_merkle_mostrada(mensaje))),
            Atestacion::Pendiente(uri) => pendientes.push(uri.clone()),
            otra => panic!("atestación inesperada: {otra:?}"),
        }
    }
    bitcoin.sort();
    pendientes.sort();
    (bitcoin, pendientes)
}

#[test]
fn una_prueba_real_confirmada() {
    let c = de_hex(C_REAL).unwrap();
    let (_, pendiente) = prueba_real("pendiente");
    assert_eq!(pendiente.mensaje, c);
    let (b, p) = atestaciones(&pendiente);
    assert!(b.is_empty());
    assert_eq!(p, PENDIENTES_REALES);

    let esperadas = [
        (
            "servidor",
            vec![(979_161, RAIZ_979161), (979_162, RAIZ_979162), (979_162, RAIZ_979162)],
        ),
        ("referencia", vec![(979_161, RAIZ_979161), (979_162, RAIZ_979162)]),
    ];
    for (nombre, bloques) in esperadas {
        let (bytes, marca) = prueba_real(nombre);
        assert_eq!(marca.mensaje, c, "{nombre}");
        // Se escribe igual que se leyó.
        assert_eq!(ots::escribir_fichero(&marca).unwrap(), bytes, "{nombre}");
        let (b, p) = atestaciones(&marca);
        let bloques: Vec<(u32, String)> = bloques.into_iter().map(|(h, r)| (h, r.to_string())).collect();
        assert_eq!(b, bloques, "{nombre}");
        // Las atestaciones pendientes se quedan: catallaxy sigue sin confirmar.
        assert_eq!(p, PENDIENTES_REALES, "{nombre}");
        // La prueba completada contiene la pendiente de la que sale.
        let mut unida = marca.clone();
        unida.fusionar(pendiente.clone()).unwrap();
        assert_eq!(unida, marca, "{nombre}");
    }
}
