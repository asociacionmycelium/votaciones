//! La comprobación de plazos (nivel 2) da lo que dicen los casos de
//! `docs/modelo-de-reglas/casos/plazos.json`. Todos los datos son inventados.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::path::PathBuf;

use serde_json::{Value, json};
use votaciones_reglas::{
    AcusesLeidos, ProcedimientoEscritoLeido, SesionLeida, cargar, comprobar_acuses, comprobar_procedimiento_escrito,
    comprobar_sesion,
};

fn modelo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/modelo-de-reglas")
}

fn leer(ruta: PathBuf) -> String {
    std::fs::read_to_string(&ruta).unwrap_or_else(|e| panic!("{}: {e}", ruta.display()))
}

fn lista(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|l| l.iter().map(|x| x.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

#[test]
fn los_casos_dan_lo_esperado() {
    let casos: Value = serde_json::from_str(&leer(modelo().join("casos/plazos.json"))).unwrap();
    assert_eq!(casos["formato"], "votaciones/v1/casos-plazos");
    let censos = &casos["censos"];
    let lista_casos = casos["casos"].as_array().unwrap();
    assert!(lista_casos.len() >= 25);
    for caso in lista_casos {
        let nombre = caso["nombre"].as_str().unwrap();
        let yaml = leer(modelo().join("ejemplos").join(caso["reglas"].as_str().unwrap()));
        let reglas = cargar(&yaml).unwrap_or_else(|e| panic!("{nombre}: {e:?}"));
        let obtenido = match (caso.get("procedimiento_escrito"), caso.get("sesion")) {
            (None, None) if caso.get("acuses").is_some() => {
                let leidos: AcusesLeidos =
                    serde_json::from_value(caso["acuses"].clone()).unwrap_or_else(|e| panic!("{nombre}: {e}"));
                comprobar_acuses(&reglas, &leidos)
            }
            (Some(escrito), None) => {
                let mut escrito = escrito.clone();
                if let Some(censo) = escrito["censo"].as_str() {
                    escrito["censo"] = censos[censo].clone();
                }
                let leido: ProcedimientoEscritoLeido =
                    serde_json::from_value(escrito).unwrap_or_else(|e| panic!("{nombre}: {e}"));
                comprobar_procedimiento_escrito(&reglas, &leido)
            }
            (None, Some(sesion)) => {
                let leida: SesionLeida =
                    serde_json::from_value(sesion.clone()).unwrap_or_else(|e| panic!("{nombre}: {e}"));
                comprobar_sesion(&reglas, &leida)
            }
            _ => panic!("{nombre}: tiene que llevar «procedimiento_escrito», «sesion» o «acuses»"),
        };
        assert_eq!(obtenido.errores, lista(caso.get("errores")), "{nombre}: errores");
        assert_eq!(obtenido.avisos, lista(caso.get("avisos")), "{nombre}: avisos");
    }
}

/// La Junta de prueba A, con la oposición abierta hasta el cierre de la votación.
fn reglas_hasta_cerrar() -> votaciones_reglas::Reglas {
    let yaml = leer(modelo().join("ejemplos/junta-de-prueba-a.yaml"));
    let de = "plazo: hasta_abrir_votacion";
    assert_eq!(yaml.matches(de).count(), 1);
    cargar(&yaml.replace(de, "plazo: hasta_cerrar_votacion")).unwrap()
}

fn escrito(oposicion: &str, cierre: Option<&str>, fin: bool) -> ProcedimientoEscritoLeido {
    let mut v = json!({
        "tipo_de_asunto": "acuerdo",
        "censo": [
            { "miembro": "M1", "cargo": "presidencia", "voto": true },
            { "miembro": "M2", "cargo": "secretaria", "voto": true },
            { "miembro": "M3", "cargo": "tesoreria", "voto": true }
        ],
        "apertura": "2026-03-02T09:00:00Z",
        "oposiciones": [{ "miembro": "M2", "fecha": oposicion }],
        "votaciones": [{ "apertura": "2026-03-05T09:00:00Z", "hasta": "2026-03-07T09:00:00Z" }]
    });
    if let Some(c) = cierre {
        v["votaciones"][0]["cierre"] = json!(c);
    }
    if fin {
        v["fin"] = json!({ "fecha": "2026-03-06T10:05:00Z", "efecto": "pasa_a_sesion" });
    }
    serde_json::from_value(v).unwrap()
}

#[test]
fn hasta_cerrar_la_votacion_la_oposicion_la_interrumpe() {
    let reglas = reglas_hasta_cerrar();
    // Se opone durante la votación y el procedimiento termina sin cierre: bien.
    let bien = comprobar_procedimiento_escrito(&reglas, &escrito("2026-03-06T10:00:00Z", None, true));
    assert!(bien.errores.is_empty(), "{:?}", bien.errores);
    // Con la oposición en plazo, la votación no puede cerrarse con un resultado.
    let mal = comprobar_procedimiento_escrito(
        &reglas,
        &escrito("2026-03-06T10:00:00Z", Some("2026-03-07T09:00:00Z"), false),
    );
    assert_eq!(
        mal.errores,
        ["las oposiciones en plazo (1) llegan al mínimo (1): la votación no puede cerrarse con un resultado"]
    );
    // Después del cierre ya no hay plazo.
    let tarde = comprobar_procedimiento_escrito(
        &reglas,
        &escrito("2026-03-07T10:00:00Z", Some("2026-03-07T09:00:00Z"), false),
    );
    assert_eq!(tarde.errores, ["M2 se opone fuera de plazo"]);
}

#[test]
fn una_duracion_que_no_cabe_no_carga() {
    let yaml = leer(modelo().join("ejemplos/junta-de-prueba-a.yaml"));
    let yaml = yaml.replace("antelacion_minima: PT72H", "antelacion_minima: P99999999999999999999D");
    let errores = cargar(&yaml).unwrap_err();
    assert_eq!(
        errores.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["convocatoria.antelacion_minima: la duración «P99999999999999999999D» no se puede leer"]
    );
}
