//! La API HTTP (D26), con SQLite y sin abrir un puerto: cada petición va
//! directa al enrutador. La entrada con passkey se prueba aparte
//! (`comun::sesiones`): aquí, cada petición lleva una sesión abierta sin
//! aserción, la de M1 del ejemplo para escribir y la de quien opera para leer.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod comun;

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use votaciones_reglas::fecha_unix;
use votaciones_servidor::Sqlite;
use votaciones_servidor::almacen::Resultado;
use votaciones_servidor::api::{CUERPO_MAXIMO, Estado, rutas};
use votaciones_servidor::sesion::{COOKIE, Credencial, Identidad};

/// Un directorio nuevo para cada prueba, que se borra al terminar.
struct Directorio(PathBuf);

impl Directorio {
    fn nuevo() -> Directorio {
        let mut azar = [0u8; 8];
        getrandom::fill(&mut azar).unwrap();
        let nombre: String = azar.iter().map(|b| format!("{b:02x}")).collect();
        let ruta = std::env::temp_dir().join(format!("votaciones-api-{nombre}"));
        std::fs::create_dir_all(&ruta).unwrap();
        Directorio(ruta)
    }

    fn sqlite(&self) -> Sqlite {
        Sqlite::abrir(&self.0.join("registro.sqlite"), &self.0.join("contenidos.sqlite")).unwrap()
    }
}

impl Drop for Directorio {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const ACTOS: &str = "/v1/organos/junta_de_prueba/asuntos/A-1/actos";
const EXPORTACION: &str = "/v1/organos/junta_de_prueba/asuntos/A-1/exportacion";

fn primer_voto(original: &Value) -> (usize, Value) {
    let entradas = original["entradas"].as_array().unwrap();
    let i = entradas.iter().position(|e| e["cabecera"]["tipo"] == "voto").unwrap();
    (i, entradas[i].clone())
}

/// El reloj de la API, parado en la fecha del primer voto de v1-a1.
fn reloj_del_primer_voto() -> Resultado<i64> {
    let (_, voto) = primer_voto(&comun::exportacion("v1-a1"));
    Ok(fecha_unix(voto["cabecera"]["fecha"].as_str().unwrap()).unwrap())
}

/// Un asunto con las entradas de v1-a1 hasta antes de su primer voto.
async fn preparado(dir: &Directorio) -> Arc<Estado<Sqlite>> {
    let almacen = dir.sqlite();
    let config = comun::config();
    let original = comun::exportacion("v1-a1");
    let (i, _) = primer_voto(&original);
    comun::reproducir(&almacen, &config, &original, 0, i).await;
    let mut estado = Estado::new(almacen, config, comun::clave());
    estado.reloj = Arc::new(reloj_del_primer_voto);
    Arc::new(estado)
}

/// La credencial de M1 en el censo del ejemplo.
fn credencial_de_m1() -> Credencial {
    let apertura = &comun::exportacion("v1-a1")["entradas"][0]["contenido"]["acto"];
    let m1 = apertura["censo"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["miembro"] == "M1")
        .unwrap();
    Credencial::de(&m1["credenciales"][0]).unwrap()
}

/// Con la sesión de M1 del ejemplo para escribir, y la de quien opera para leer.
async fn pedir(estado: &Arc<Estado<Sqlite>>, mut peticion: Request<Body>) -> (StatusCode, Value) {
    let credencial = if peticion.method() == "GET" {
        Credencial::de(&comun::passkey::Passkey::operador().credencial()).unwrap()
    } else {
        credencial_de_m1()
    };
    let token = estado
        .sesiones
        .abrir(Identidad::Passkey(credencial), (estado.reloj)().unwrap())
        .unwrap();
    peticion
        .headers_mut()
        .insert("cookie", format!("{COOKIE}={token}").parse().unwrap());
    let respuesta = rutas(Arc::clone(estado)).oneshot(peticion).await.unwrap();
    let codigo = respuesta.status();
    let bytes = respuesta.into_body().collect().await.unwrap().to_bytes();
    let cuerpo = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes)));
    (codigo, cuerpo)
}

fn post(ruta: &str, cuerpo: impl Into<Body>) -> Request<Body> {
    Request::post(ruta)
        .header("content-type", "application/json")
        .body(cuerpo.into())
        .unwrap()
}

fn get(ruta: &str) -> Request<Body> {
    Request::get(ruta).body(Body::empty()).unwrap()
}

#[tokio::test]
async fn un_voto_firmado_entra_y_uno_cambiado_no() {
    let dir = Directorio::nuevo();
    let estado = preparado(&dir).await;
    let (i, voto) = primer_voto(&comun::exportacion("v1-a1"));

    let mut cambiado = voto["contenido"].clone();
    cambiado["acto"]["opcion"] = json!("en_contra");
    let (codigo, cuerpo) = pedir(&estado, post(ACTOS, cambiado.to_string())).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{cuerpo}");
    let fallos = cuerpo["fallos"].as_array().unwrap();
    assert!(
        fallos
            .iter()
            .any(|f| f.as_str().unwrap().starts_with(&format!("entrada {i} (voto)"))),
        "{cuerpo}"
    );

    let (codigo, cuerpo) = pedir(&estado, post(ACTOS, voto["contenido"].to_string())).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    assert_eq!(cuerpo["cabecera"]["n"], json!(i));
    assert_eq!(cuerpo["cabecera"]["fecha"], voto["cabecera"]["fecha"]);
    // El nonce es nuevo: el compromiso no es el del ejemplo.
    assert_ne!(cuerpo["cabecera"]["contenido"], voto["cabecera"]["contenido"]);
}

#[tokio::test]
async fn la_exportacion_es_la_del_almacen() {
    let dir = Directorio::nuevo();
    let estado = preparado(&dir).await;
    let (codigo, cuerpo) = pedir(&estado, get(EXPORTACION)).await;
    assert_eq!(codigo, StatusCode::OK);
    use votaciones_servidor::Almacen;
    assert_eq!(
        cuerpo,
        estado.almacen.exportar("junta_de_prueba", Some("A-1")).await.unwrap()
    );
}

#[tokio::test]
async fn el_organo_da_la_instancia_y_las_reglas_de_la_apertura() {
    let dir = Directorio::nuevo();
    let estado = preparado(&dir).await;
    let (codigo, cuerpo) = pedir(&estado, get("/v1/organos/junta_de_prueba")).await;
    assert_eq!(codigo, StatusCode::OK, "{cuerpo}");
    // Lo que la página necesita para armar una apertura como la del ejemplo.
    let apertura = &comun::exportacion("v1-a1")["entradas"][0]["contenido"]["acto"];
    assert_eq!(cuerpo["organo"], "junta_de_prueba");
    assert_eq!(cuerpo["instancia"], apertura["instancia"]);
    assert_eq!(cuerpo["reglas"]["fichero"], apertura["reglas"]["fichero"]);
    assert_eq!(
        cuerpo["reglas"]["version_esquema"],
        apertura["reglas"]["version_esquema"]
    );
    let yaml = cuerpo["reglas"]["yaml"].as_str().unwrap();
    assert_eq!(
        json!(votaciones_registro::formato::sha256_hex(yaml.as_bytes())),
        apertura["reglas"]["sha256"]
    );
    assert_eq!(
        cuerpo["reglas"]["cargos"],
        json!(["presidencia", "secretaria", "tesoreria"])
    );
    assert_eq!(
        cuerpo["reglas"]["tipos_de_asunto"]["acuerdo"],
        json!({ "se_vota": true, "admite_procedimiento_escrito": true, "acuse": false })
    );
    assert_eq!(cuerpo["reglas"]["procedimiento_escrito"]["permitido"], true);
    assert_eq!(
        cuerpo["reglas"]["procedimiento_escrito"]["oposicion_hasta"],
        "hasta_abrir_votacion"
    );
    assert_eq!(cuerpo["reglas"]["procedimiento_escrito"]["oposicion_minimo"], 1);
    assert_eq!(
        cuerpo["reglas"]["procedimiento_escrito"]["oposicion_efecto"],
        "pasa_a_sesion"
    );
    assert!(cuerpo["reglas"]["procedimiento_escrito"]["plazos_minimos"]["deliberacion"].is_string());
    assert_eq!(cuerpo["reglas"]["credenciales"], json!({ "da_fe": "secretaria" }));
    assert_eq!(cuerpo["reglas"]["invitados"], Value::Null);
    assert_eq!(
        cuerpo["reglas"]["conflicto_de_intereses"],
        json!({ "excluye_de": ["deliberacion", "votacion"] })
    );
    assert_eq!(
        cuerpo["reglas"]["voto"],
        json!({ "opciones": ["a_favor", "en_contra", "abstencion"], "bloqueo_cuenta_como": null, "se_puede_cambiar_hasta_el_cierre": false, "fuera_de_la_plataforma": null })
    );
    assert_eq!(
        cuerpo["reglas"]["delegacion"],
        json!({ "permitida": false, "en": null, "maximo_por_persona": null })
    );
    assert_eq!(
        cuerpo["reglas"]["acta"],
        json!({ "levanta": "secretaria", "visa": "presidencia", "lectores": [] })
    );
    assert_eq!(
        cuerpo["reglas"]["convocatoria"],
        json!({
            "quien_convoca": ["presidencia"],
            "antelacion_minima": "PT72H",
            "segunda": null,
            "canales": ["plataforma", "correo_electronico"],
            "formas": ["telematica"],
        })
    );
    assert!(cuerpo["algoritmos"].as_array().unwrap().iter().any(|a| a == "ES256"));
}

#[tokio::test]
async fn lo_que_no_existe_da_404() {
    let dir = Directorio::nuevo();
    let estado = preparado(&dir).await;
    let (_, voto) = primer_voto(&comun::exportacion("v1-a1"));
    for peticion in [
        get("/v1/organos/junta_de_prueba/asuntos/A-9/exportacion"),
        get("/v1/organos/organo_x/asuntos/A-1/exportacion"),
        post("/v1/organos/organo_x/asuntos/A-1/actos", voto["contenido"].to_string()),
        post(
            "/v1/organos/junta_de_prueba/asuntos/A-9/actos",
            voto["contenido"].to_string(),
        ),
        get("/v1/organos/organo_x"),
        get("/v1/otra/cosa"),
    ] {
        let ruta = peticion.uri().to_string();
        let (codigo, cuerpo) = pedir(&estado, peticion).await;
        assert_eq!(codigo, StatusCode::NOT_FOUND, "{ruta}: {cuerpo}");
    }
}

#[tokio::test]
async fn peticiones_que_no_son_un_acto() {
    let dir = Directorio::nuevo();
    let estado = preparado(&dir).await;
    let apertura = comun::exportacion("v1-a1")["entradas"][0]["contenido"].clone();

    let (codigo, cuerpo) = pedir(&estado, post(ACTOS, "{no es json")).await;
    assert_eq!(codigo, StatusCode::BAD_REQUEST, "{cuerpo}");
    assert!(cuerpo["error"].is_string());

    let (codigo, _) = pedir(
        &estado,
        post(ACTOS, json!({"acto": {"tipo": "cierre"}, "firma": {}}).to_string()),
    )
    .await;
    assert_eq!(codigo, StatusCode::BAD_REQUEST);

    let sin_tipo = Request::post(ACTOS).body(Body::from(apertura.to_string())).unwrap();
    let (codigo, _) = pedir(&estado, sin_tipo).await;
    assert_eq!(codigo, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let enorme = format!("{{\"relleno\": \"{}\"}}", "x".repeat(CUERPO_MAXIMO));
    let (codigo, _) = pedir(&estado, post(ACTOS, enorme)).await;
    assert_eq!(codigo, StatusCode::PAYLOAD_TOO_LARGE);

    let (codigo, cuerpo) = pedir(&estado, post(ACTOS, apertura.to_string())).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "{cuerpo}");

    // Nada de lo anterior ha tocado la cadena.
    let (_, exportada) = pedir(&estado, get(EXPORTACION)).await;
    let (i, _) = primer_voto(&comun::exportacion("v1-a1"));
    assert_eq!(exportada["entradas"].as_array().unwrap().len(), i);
}
