//! La API HTTP del servidor (D26). HTTP/1.1 sin TLS, detrás de un proxy que
//! pone el TLS (D24). Sin autenticación todavía (R10): la configuración solo
//! deja escuchar en una dirección local.
//!
//! - `POST /v1/organos/{organo}/asuntos/{asunto}/actos`: un acto firmado por
//!   un miembro, `{"acto": …, "firma": …}`. Se comprueba con el verificador
//!   antes de guardarlo ([`aceptar_acto`]). Responde 201 con la cabecera.
//! - `GET /v1/organos/{organo}/asuntos/{asunto}/exportacion`: la exportación
//!   del asunto (R16).
//!
//! Los errores son `{"error": "…"}`, y un acto que el verificador rechazaría
//! lleva además `"fallos"`.

use std::sync::Arc;

use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, extract::FromRequest};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::aceptar::{Rechazo, aceptar_acto};
use crate::almacen::{self, Almacen, Error, fecha_de, nonce_nuevo};
use crate::config::Config;

/// El tamaño máximo del cuerpo de una petición. Un acto con una firma con
/// certificado ocupa unos pocos KiB.
pub const CUERPO_MAXIMO: usize = 256 * 1024;

/// Lo que comparten las peticiones.
pub struct Estado<A> {
    /// El almacenamiento de los registros.
    pub almacen: A,
    /// La configuración de la instancia.
    pub config: Config,
    /// Las escrituras van de una en una: entre la comprobación de un acto y su
    /// escritura no entra otra entrada. Por eso escribe un solo proceso (D26).
    pub escritura: Mutex<()>,
    /// Los segundos desde 1970 con los que se fecha cada entrada. Es el reloj
    /// del sistema; los tests ponen otro.
    pub reloj: fn() -> almacen::Resultado<i64>,
}

impl<A> Estado<A> {
    /// El estado con el reloj del sistema.
    pub fn new(almacen: A, config: Config) -> Self {
        Estado {
            almacen,
            config,
            escritura: Mutex::new(()),
            reloj: almacen::segundos_ahora,
        }
    }
}

/// Las rutas de la API.
pub fn rutas<A: Almacen + 'static>(estado: Arc<Estado<A>>) -> Router {
    Router::new()
        .route("/v1/organos/{organo}/asuntos/{asunto}/actos", post(actos::<A>))
        .route(
            "/v1/organos/{organo}/asuntos/{asunto}/exportacion",
            get(exportacion::<A>),
        )
        .layer(DefaultBodyLimit::max(CUERPO_MAXIMO))
        .with_state(estado)
}

/// El cuerpo JSON, con el error en el formato de la API.
struct Cuerpo(Value);

impl<S: Send + Sync> FromRequest<S> for Cuerpo {
    type Rejection = Response;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<Value>::from_request(req, state).await {
            Ok(Json(v)) => Ok(Cuerpo(v)),
            Err(r) => Err(rechazo_json(&r)),
        }
    }
}

fn rechazo_json(r: &JsonRejection) -> Response {
    error(r.status(), &format!("cuerpo no válido: {}", r.body_text()))
}

async fn actos<A: Almacen + 'static>(
    State(estado): State<Arc<Estado<A>>>,
    Path((organo, asunto)): Path<(String, String)>,
    Cuerpo(contenido): Cuerpo,
) -> Response {
    let _turno = estado.escritura.lock().await;
    let fecha_y_nonce = (estado.reloj)()
        .and_then(fecha_de)
        .and_then(|f| Ok((f, nonce_nuevo()?)));
    let (fecha, nonce) = match fecha_y_nonce {
        Ok(x) => x,
        Err(e) => return interno(&e.to_string()),
    };
    match aceptar_acto(
        &estado.almacen,
        &estado.config,
        &organo,
        &asunto,
        &contenido,
        &fecha,
        &nonce,
    )
    .await
    {
        Ok(cabecera) => (StatusCode::CREATED, Json(json!({ "cabecera": cabecera }))).into_response(),
        Err(r) => rechazo(&r),
    }
}

async fn exportacion<A: Almacen + 'static>(
    State(estado): State<Arc<Estado<A>>>,
    Path((organo, asunto)): Path<(String, String)>,
) -> Response {
    if !estado.config.organos.iter().any(|o| o.id == organo) {
        return error(StatusCode::NOT_FOUND, &format!("no existe: el órgano {organo}"));
    }
    match estado.almacen.exportar(&organo, Some(&asunto)).await {
        Ok(v) => Json(v).into_response(),
        Err(Error::NoExiste(m)) => error(StatusCode::NOT_FOUND, &format!("no existe: {m}")),
        Err(Error::Cadena(m)) => error(StatusCode::BAD_REQUEST, &m),
        Err(e) => interno(&e.to_string()),
    }
}

fn rechazo(r: &Rechazo) -> Response {
    match r {
        Rechazo::Peticion(_) => error(StatusCode::BAD_REQUEST, &r.to_string()),
        Rechazo::NoExiste(_) => error(StatusCode::NOT_FOUND, &r.to_string()),
        Rechazo::Conflicto(_) => error(StatusCode::CONFLICT, &r.to_string()),
        Rechazo::Acto(fallos) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": "el verificador rechazaría el registro con este acto", "fallos": fallos })),
        )
            .into_response(),
        Rechazo::Almacen(e) => interno(&e.to_string()),
    }
}

fn error(estado: StatusCode, mensaje: &str) -> Response {
    (estado, Json(json!({ "error": mensaje }))).into_response()
}

/// Un error del servidor: el detalle va al registro del proceso, no a quien
/// llama.
fn interno(detalle: &str) -> Response {
    eprintln!("votaciones-servidor: {detalle}");
    error(StatusCode::INTERNAL_SERVER_ERROR, "error interno del servidor")
}
