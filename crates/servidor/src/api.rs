//! La API HTTP del servidor (D26). HTTP/1.1 sin TLS, detrás de un proxy que
//! pone el TLS (D24). Cada ruta, salvo las de la sesión, pide una sesión
//! abierta con passkey y un permiso que sale del registro ([`crate::sesion`],
//! D34): sin sesión, 401; sin permiso, 403.
//!
//! - `POST /v1/sesion/reto`, `POST /v1/sesion`, `GET /v1/sesion` y
//!   `DELETE /v1/sesion`: entrar con passkey, quién ha entrado y salir.
//! - `GET /v1/sesion/metodos`, `POST /v1/sesion/oidc`,
//!   `GET /v1/sesion/oidc/vuelta` y `POST` y `DELETE /v1/sesion/oidc/enlace`:
//!   entrar con la cuenta de la organización y enlazarla a la passkey (D66,
//!   [`crate::oidc`]).
//!
//! - `POST /v1/organos/{organo}/asuntos/{asunto}/actos`: un acto firmado por
//!   un miembro, `{"acto": …, "firma": …}`. Se comprueba con el verificador
//!   antes de guardarlo ([`aceptar_acto`]). Responde 201 con la cabecera y
//!   el recibo firmado con la clave de la instancia (D17), que quien firma
//!   guarda fuera del servidor.
//! - `GET /v1/organos/{organo}/asuntos/{asunto}/exportacion`: la exportación
//!   del asunto (R16).
//! - `POST /v1/organos/{organo}/asuntos/{asunto}/propuesta`: una versión de la
//!   propuesta, `{"texto": …}`, con origen `manual` (D27). Es una entrada de la
//!   capa, y la pide quien opera la instancia.
//! - `GET /v1/organos/{organo}/asuntos/{asunto}/acta`: el borrador del acta
//!   que está en el registro, en texto. Es el que firman quien la levanta y
//!   quien la visa. Si el contenido del asunto ya está borrado por sus plazos,
//!   da la copia del libro de actas, si la hay (D47).
//! - `GET /v1/organos/{organo}/asuntos/{asunto}/reglas`: las reglas que citó
//!   el asunto al abrirse, con la forma de las de `GET /v1/organos/{organo}`
//!   (D48, D49, #41). La página que firma las usa dentro del asunto.
//!
//! - `GET /v1/organos/{organo}/libro`: el libro de actas del órgano en JSON
//!   (R15, R16, D47), cada acta visada con su texto, sus pruebas y sus sellos.
//!   `GET /v1/organos/{organo}/libro.html`: el mismo libro en una página sin
//!   scripts ni conexiones. Los leen quien opera, los miembros del órgano y
//!   los de los órganos de `acta.lectores` en sus reglas.
//!
//! - `POST /v1/organos/{organo}/asuntos/{asunto}/sesion/votacion`: abre la
//!   votación en sesión, `{"convocatoria": "primera" | "segunda"}` (D27). La
//!   ronda es la siguiente a la última del asunto, sobre la última versión.
//! - `POST /v1/organos/{organo}/asuntos/{asunto}/sesion/cierre`: cierra la
//!   ronda abierta en sesión con el cierre que calcula el núcleo (D27). En un
//!   asunto que no se vota, lo termina sin votación (D46), y el cuerpo dice en
//!   qué convocatoria se trata: `{"convocatoria": "primera" | "segunda"}`.
//!
//! Las dos rutas de la sesión las pide quien firmó la última convocatoria del
//! asunto: en sesión, quien convoca decide cuándo se vota (D27, D34). Son
//! entradas de la capa, como la propuesta.
//!
//! Después de cada escritura, y cada cierto tiempo ([`avanzar_todos`]), la capa
//! escribe lo que toca según el calendario ([`avanzar`]).
//!
//! - `GET /v1/organos/{organo}`: lo que necesita la página que firma para abrir
//!   un asunto (D31): la instancia (origen e identificador WebAuthn), los
//!   algoritmos que acepta y las reglas del órgano, con su YAML tal cual. Es
//!   de solo lectura y la leen los miembros y quien opera. La página
//!   calcula el SHA-256 del YAML: no se fía de uno que le diera el servidor.
//!
//! - `GET`, `PUT` y `DELETE /v1/organos/{organo}/avisos`: la dirección de
//!   correo a la que quiere los avisos quien ha entrado, y qué miembros no
//!   tienen ninguna ([`crate::avisos`], D65).
//!
//! Los errores son `{"error": "…"}`, y un acto que el verificador rechazaría
//! lleva además `"fallos"`.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};

use crate::sesion::{
    self, Lectura, Quien, Sesiones, asuntos_que_lee, exigir_convocante, exigir_lector_del_asunto,
    exigir_lector_del_libro, exigir_lector_del_organo, exigir_miembro, exigir_miembro_del_asunto, exigir_operador,
    lectura_del_organo,
};
use axum::{Json, extract::FromRequest};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::aceptar::{Rechazo, aceptar_acto, comprobar_sello};
use crate::almacen::{self, Almacen, Error, ReglasExportadas, fecha_de, nonce_nuevo};
use crate::avisos::{self, Cartero};
use crate::capa::{abrir_votacion_en_sesion, acta_escrita, avanzar, cerrar_votacion_en_sesion, proponer_version};
use crate::clave::{ClaveInstancia, Claves};
use crate::config::Config;
use crate::libro;
use crate::oidc;
use crate::registro_organo;
use crate::sellador::{Sellador, SinPrueba};
use votaciones_registro::formato::sha256_hex;
use votaciones_reglas::{Convocante, FormaDeSesion, Reglas};

/// El tamaño máximo del cuerpo de una petición. Un acto con una firma con
/// certificado ocupa unos pocos KiB.
pub const CUERPO_MAXIMO: usize = 256 * 1024;

/// Lo que comparten las peticiones.
pub struct Estado<A, S = SinPrueba> {
    /// El almacenamiento de los registros.
    pub almacen: A,
    /// La configuración de la instancia.
    pub config: Config,
    /// El servicio de sellado de cada fase (D13).
    pub sellador: S,
    /// Las claves de la instancia (D17, D43): la actual va en la constitución
    /// de cada órgano nuevo; los recibos de cada órgano se firman con la
    /// vigente en su registro.
    pub claves: Claves,
    /// Las escrituras van de una en una: entre la comprobación de un acto y su
    /// escritura no entra otra entrada. Por eso escribe un solo proceso (D26).
    pub escritura: Mutex<()>,
    /// Los segundos desde 1970 con los que se fecha cada entrada. Es el reloj
    /// del sistema; los tests ponen otro.
    pub reloj: Reloj,
    /// Los retos de entrada y las sesiones abiertas, en memoria (D34).
    pub sesiones: Sesiones,
    /// Quien entrega los avisos por correo (D65), si la instancia los envía.
    pub cartero: Option<Arc<dyn Cartero>>,
    /// El proveedor de identidad de la organización (D66), si lo hay.
    pub oidc: Option<Arc<oidc::Proveedor>>,
}

/// Un reloj: los segundos desde 1970.
pub type Reloj = Arc<dyn Fn() -> almacen::Resultado<i64> + Send + Sync>;

impl<A, S: Sellador> Estado<A, S> {
    /// El estado con el reloj del sistema y este sellador.
    pub fn con_sellador(almacen: A, config: Config, clave: ClaveInstancia, sellador: S) -> Self {
        Self::con_claves(almacen, config, Claves::solo(clave), sellador)
    }

    /// Con la clave actual y las anteriores que algún órgano todavía no ha
    /// rotado (D43).
    pub fn con_claves(almacen: A, config: Config, claves: Claves, sellador: S) -> Self {
        Estado {
            almacen,
            config,
            sellador,
            claves,
            escritura: Mutex::new(()),
            reloj: Arc::new(almacen::segundos_ahora),
            sesiones: Sesiones::default(),
            cartero: None,
            oidc: None,
        }
    }
}

impl<A> Estado<A> {
    /// El estado con el reloj del sistema y sin enviar nada a servicios de
    /// sellado.
    pub fn new(almacen: A, config: Config, clave: ClaveInstancia) -> Self {
        Estado::con_claves(almacen, config, Claves::solo(clave), SinPrueba)
    }
}

/// Las rutas de la API.
pub fn rutas<A: Almacen + 'static, S: Sellador + 'static>(estado: Arc<Estado<A, S>>) -> Router {
    Router::new()
        .route("/v1/sesion/reto", post(sesion::reto::<A, S>))
        .route(
            "/v1/sesion",
            post(sesion::entrar::<A, S>)
                .get(sesion::sesion::<A, S>)
                .delete(sesion::salir::<A, S>),
        )
        .route("/v1/sesion/metodos", get(oidc::metodos::<A, S>))
        .route("/v1/sesion/oidc", post(oidc::entrar::<A, S>))
        .route(oidc::RUTA_VUELTA, get(oidc::vuelta::<A, S>))
        .route(
            "/v1/sesion/oidc/enlace",
            post(oidc::enlazar::<A, S>).delete(oidc::desenlazar::<A, S>),
        )
        .route("/v1/organos/{organo}", get(organo::<A, S>))
        .route(
            "/v1/organos/{organo}/constitucion",
            get(constitucion::<A, S>).post(proponer_constitucion::<A, S>),
        )
        .route(
            "/v1/organos/{organo}/constitucion/firmas",
            post(firmar_constitucion::<A, S>),
        )
        .route(
            "/v1/organos/{organo}/registro",
            get(registro_del_organo::<A, S>).post(al_registro::<A, S>),
        )
        .route("/v1/organos/{organo}/credenciales", post(credenciales::<A, S>))
        .route("/v1/organos/{organo}/asuntos", get(asuntos::<A, S>))
        .route("/v1/organos/{organo}/asuntos/{asunto}/actos", post(actos::<A, S>))
        .route(
            "/v1/organos/{organo}/asuntos/{asunto}/exportacion",
            get(exportacion::<A, S>),
        )
        .route(
            "/v1/organos/{organo}/asuntos/{asunto}/propuesta",
            post(propuesta::<A, S>),
        )
        .route("/v1/organos/{organo}/asuntos/{asunto}/acta", get(acta::<A, S>))
        .route(
            "/v1/organos/{organo}/asuntos/{asunto}/reglas",
            get(reglas_del_asunto::<A, S>),
        )
        .route(
            "/v1/organos/{organo}/avisos",
            get(avisos::ver::<A, S>)
                .put(avisos::guardar::<A, S>)
                .delete(avisos::borrar::<A, S>),
        )
        .route("/v1/organos/{organo}/libro", get(libro_json::<A, S>))
        .route("/v1/organos/{organo}/libro.html", get(libro_html::<A, S>))
        .route(
            "/v1/organos/{organo}/asuntos/{asunto}/sesion/votacion",
            post(sesion_votacion::<A, S>),
        )
        .route(
            "/v1/organos/{organo}/asuntos/{asunto}/sesion/cierre",
            post(sesion_cierre::<A, S>),
        )
        .layer(DefaultBodyLimit::max(CUERPO_MAXIMO))
        .with_state(estado)
}

/// El cuerpo JSON, con el error en el formato de la API.
pub struct Cuerpo(pub Value);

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

async fn actos<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path((organo, asunto)): Path<(String, String)>,
    quien: Quien,
    Cuerpo(contenido): Cuerpo,
) -> Response {
    if let Err(r) = exigir_miembro_del_asunto(&estado, quien, &organo, &asunto).await {
        return r;
    }
    let _turno = estado.escritura.lock().await;
    let ahora_y_nonce = (estado.reloj)().and_then(|s| Ok((s, fecha_de(s)?, nonce_nuevo()?)));
    let (ahora, fecha, nonce) = match ahora_y_nonce {
        Ok(x) => x,
        Err(e) => return interno(&e.to_string()),
    };
    // La clave del recibo: la vigente en el registro del órgano (D43). Sin
    // ella, el acto no se escribe: no tendría recibo.
    let clave = match clave_del_organo(&estado, &organo).await {
        Ok(c) => c,
        Err(r) => return rechazo(&r),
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
        Ok(cabecera) => {
            // El recibo, con la entrada que se acaba de escribir: antes de que
            // la capa escriba otras (D17). El acto ya está escrito; si no se
            // pudiera firmar, no se deshace.
            let acto = contenido.get("acto").unwrap_or(&Value::Null);
            let cuerpo = match clave.recibo(&organo, &asunto, &cabecera, acto, &fecha) {
                Ok(recibo) => json!({ "cabecera": cabecera, "recibo": recibo }),
                Err(e) => {
                    eprintln!("votaciones-servidor: recibo de {organo}/{asunto}: {e}");
                    json!({ "cabecera": cabecera, "recibo": null, "error_recibo": e })
                }
            };
            avanzar_y_anotar(&estado, &organo, &asunto, ahora).await;
            (StatusCode::CREATED, Json(cuerpo)).into_response()
        }
        Err(r) => rechazo(&r),
    }
}

/// Cómo va la constitución del órgano (D33).
async fn constitucion<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path(organo): Path<String>,
    quien: Quien,
) -> Response {
    if let Err(r) = exigir_lector_del_organo(&estado, quien, &organo).await {
        return r;
    }
    match registro_organo::estado(&estado.almacen, &estado.config, &organo).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => rechazo(&r),
    }
}

/// Sube el borrador de la constitución (D33).
async fn proponer_constitucion<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path(organo): Path<String>,
    quien: Quien,
    Cuerpo(cuerpo): Cuerpo,
) -> Response {
    if let Err(r) = exigir_operador(&estado, quien) {
        return r;
    }
    let _turno = estado.escritura.lock().await;
    let ahora = match (estado.reloj)() {
        Ok(s) => s,
        Err(e) => return interno(&e.to_string()),
    };
    match registro_organo::proponer(
        &estado.almacen,
        &estado.config,
        estado.claves.actual(),
        &organo,
        &cuerpo,
        ahora,
    )
    .await
    {
        Ok(v) => Json(v).into_response(),
        Err(r) => rechazo(&r),
    }
}

/// La firma de un miembro sobre el borrador de la constitución (D33). Con la
/// última, el órgano queda constituido: 201.
async fn firmar_constitucion<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path(organo): Path<String>,
    quien: Quien,
    Cuerpo(cuerpo): Cuerpo,
) -> Response {
    if let Err(r) = exigir_miembro(&estado, quien, &organo).await {
        return r;
    }
    let _turno = estado.escritura.lock().await;
    let fecha_y_nonce = (estado.reloj)().and_then(|s| Ok((fecha_de(s)?, nonce_nuevo()?)));
    let (fecha, nonce) = match fecha_y_nonce {
        Ok(x) => x,
        Err(e) => return interno(&e.to_string()),
    };
    match registro_organo::firmar(
        &estado.almacen,
        &estado.config,
        &estado.sellador,
        &organo,
        &cuerpo,
        &fecha,
        &nonce,
    )
    .await
    {
        Ok(v) if v.get("constituido") == Some(&Value::Bool(true)) => (StatusCode::CREATED, Json(v)).into_response(),
        Ok(v) => Json(v).into_response(),
        Err(r) => rechazo(&r),
    }
}

/// La exportación del registro del órgano (`votaciones/v1/exportacion_organo`).
async fn registro_del_organo<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path(organo): Path<String>,
    quien: Quien,
) -> Response {
    if let Err(r) = exigir_lector_del_organo(&estado, quien, &organo).await {
        return r;
    }
    match registro_organo::registro(&estado.almacen, &organo).await {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => error(
            StatusCode::NOT_FOUND,
            &format!("no existe: el registro del órgano {organo}, que no está constituido"),
        ),
        Err(r) => rechazo(&r),
    }
}

/// La clave con la que se firman los recibos de un órgano: la vigente en su
/// registro (D43) o, sin registro, la actual. Un conflicto si la instancia no
/// la tiene.
async fn clave_del_organo<'e, A: Almacen, S>(
    estado: &'e Estado<A, S>,
    organo: &str,
) -> Result<&'e ClaveInstancia, Rechazo> {
    let vigente = registro_organo::registro(&estado.almacen, organo)
        .await?
        .as_ref()
        .and_then(registro_organo::clave_vigente);
    match vigente {
        None => Ok(estado.claves.actual()),
        Some(id) => estado.claves.por_id(&id).ok_or_else(|| {
            Rechazo::Conflicto(format!(
                "la clave de la instancia vigente en el registro del órgano {organo} (id {id}) no está en la \
                 configuración: quien opera la instancia tiene que añadirla a claves_anteriores"
            ))
        }),
    }
}

/// Un alta o una baja de credencial, con todas sus firmas (D37, D38). Es
/// [`al_registro`] con solo esos dos tipos: la ruta de la página publicada.
async fn credenciales<A: Almacen + 'static, S: Sellador + 'static>(
    estado: State<Arc<Estado<A, S>>>,
    organo: Path<String>,
    quien: Quien,
    cuerpo: Cuerpo,
) -> Response {
    con_firmas(estado, organo, quien, cuerpo, &registro_organo::TIPOS_DE_CREDENCIAL).await
}

/// Un acto firmado del registro del órgano, con todas sus firmas: un alta o
/// una baja de credencial (D37, D38), un cambio de composición (D42), la
/// rotación de la clave de la instancia (D43) o una invitación (D72).
async fn al_registro<A: Almacen + 'static, S: Sellador + 'static>(
    estado: State<Arc<Estado<A, S>>>,
    organo: Path<String>,
    quien: Quien,
    cuerpo: Cuerpo,
) -> Response {
    con_firmas(estado, organo, quien, cuerpo, &registro_organo::TIPOS_FIRMADOS).await
}

/// Lo envía un miembro: quien da fe, o el propio miembro con otra credencial.
/// Antes de escribirlo, la capa pone al día los asuntos del órgano; después,
/// copia un alta o una baja a cada asunto abierto en el que está el miembro o
/// el votante invitado. 201 con la cabecera y los asuntos con copia.
async fn con_firmas<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path(organo): Path<String>,
    quien: Quien,
    Cuerpo(cuerpo): Cuerpo,
    tipos: &[&str],
) -> Response {
    if let Err(r) = exigir_miembro(&estado, quien, &organo).await {
        return r;
    }
    let _turno = estado.escritura.lock().await;
    let ahora_y_nonce = (estado.reloj)().and_then(|s| Ok((s, fecha_de(s)?, nonce_nuevo()?)));
    let (ahora, fecha, nonce) = match ahora_y_nonce {
        Ok(x) => x,
        Err(e) => return interno(&e.to_string()),
    };
    let leido = registro_organo::leer_acto_del_registro(&estado.config, &estado.claves, &organo, &cuerpo, ahora, tipos);
    let (tipo, contenido) = match leido {
        Ok(x) => x,
        Err(r) => return rechazo(&r),
    };
    match registro_organo::registro(&estado.almacen, &organo).await {
        Ok(Some(_)) => {}
        Ok(None) => return rechazo(&registro_organo::no_constituido(&organo)),
        Err(r) => return rechazo(&r),
    }
    let asuntos = match estado.almacen.asuntos(&organo).await {
        Ok(a) => a,
        Err(e) => return rechazo(&Rechazo::from(e)),
    };
    // Los asuntos terminados se cierran antes en el registro del órgano: a uno
    // terminado ya no se le puede copiar el alta ni la baja.
    for asunto in &asuntos {
        avanzar_y_anotar(&estado, &organo, asunto, ahora).await;
    }
    match registro_organo::terminados_sin_cerrar(&estado.almacen, &organo, &asuntos).await {
        Ok(v) if v.is_empty() => {}
        Ok(v) => {
            return rechazo(&Rechazo::Conflicto(format!(
                "hay asuntos terminados que todavía no están cerrados en el registro del órgano ({}); \
                 vuelve a intentarlo dentro de un rato",
                v.join(", ")
            )));
        }
        Err(r) => return rechazo(&r),
    }
    let cabecera = match registro_organo::escribir_en_el_registro(
        &estado.almacen,
        &estado.config,
        &estado.sellador,
        &organo,
        &tipo,
        &contenido,
        &fecha,
        &nonce,
    )
    .await
    {
        Ok(c) => c,
        Err(r) => return rechazo(&r),
    };
    let mut copias = Vec::new();
    for asunto in &asuntos {
        match avanzar(
            &estado.almacen,
            &estado.config,
            &estado.sellador,
            &organo,
            asunto,
            ahora,
        )
        .await
        {
            Ok(avance) => {
                if avance.hecho.iter().any(|h| h.ends_with("(credencial)")) {
                    copias.push(asunto.clone());
                }
                for a in avance.avisos {
                    eprintln!("votaciones-servidor: {organo}/{asunto}: {a}");
                }
            }
            Err(r) => eprintln!("votaciones-servidor: {organo}/{asunto}: la capa no avanza: {r}"),
        }
    }
    (
        StatusCode::CREATED,
        Json(json!({ "cabecera": cabecera, "copias": copias })),
    )
        .into_response()
}

async fn propuesta<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path((organo, asunto)): Path<(String, String)>,
    quien: Quien,
    Cuerpo(cuerpo): Cuerpo,
) -> Response {
    if let Err(r) = exigir_operador(&estado, quien) {
        return r;
    }
    let Some(texto) = cuerpo.get("texto").and_then(Value::as_str).map(str::to_string) else {
        return error(StatusCode::BAD_REQUEST, "petición no válida: falta «texto»");
    };
    escribir_de_la_capa(&estado, &organo, &asunto, async |fecha: &str| {
        proponer_version(&estado.almacen, &estado.config, &organo, &asunto, &texto, fecha).await
    })
    .await
}

async fn sesion_votacion<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path((organo, asunto)): Path<(String, String)>,
    quien: Quien,
    Cuerpo(cuerpo): Cuerpo,
) -> Response {
    if let Err(r) = exigir_convocante(&estado, quien, &organo, &asunto).await {
        return r;
    }
    let Some(convocatoria) = cuerpo.get("convocatoria").and_then(Value::as_str).map(str::to_string) else {
        return error(StatusCode::BAD_REQUEST, "petición no válida: falta «convocatoria»");
    };
    escribir_de_la_capa(&estado, &organo, &asunto, async |fecha: &str| {
        abrir_votacion_en_sesion(
            &estado.almacen,
            &estado.config,
            &estado.sellador,
            &organo,
            &asunto,
            &convocatoria,
            fecha,
        )
        .await
    })
    .await
}

async fn sesion_cierre<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path((organo, asunto)): Path<(String, String)>,
    quien: Quien,
    Cuerpo(cuerpo): Cuerpo,
) -> Response {
    if let Err(r) = exigir_convocante(&estado, quien, &organo, &asunto).await {
        return r;
    }
    let convocatoria = cuerpo.get("convocatoria").and_then(Value::as_str).map(str::to_string);
    escribir_de_la_capa(&estado, &organo, &asunto, async |fecha: &str| {
        cerrar_votacion_en_sesion(
            &estado.almacen,
            &estado.config,
            &estado.sellador,
            &organo,
            &asunto,
            convocatoria.as_deref(),
            fecha,
        )
        .await
    })
    .await
}

/// Escribe una entrada de la capa que se pide por la API, con el cerrojo de
/// escritura y la fecha del reloj, y después deja avanzar a la capa. Responde
/// 201 con la cabecera.
async fn escribir_de_la_capa<A: Almacen, S: Sellador>(
    estado: &Estado<A, S>,
    organo: &str,
    asunto: &str,
    escribir: impl AsyncFnOnce(&str) -> Result<Value, Rechazo>,
) -> Response {
    let _turno = estado.escritura.lock().await;
    let ahora_y_fecha = (estado.reloj)().and_then(|s| Ok((s, fecha_de(s)?)));
    let (ahora, fecha) = match ahora_y_fecha {
        Ok(x) => x,
        Err(e) => return interno(&e.to_string()),
    };
    match escribir(&fecha).await {
        Ok(cabecera) => {
            avanzar_y_anotar(estado, organo, asunto, ahora).await;
            (StatusCode::CREATED, Json(json!({ "cabecera": cabecera }))).into_response()
        }
        Err(r) => rechazo(&r),
    }
}

/// Las reglas de un órgano tal como las necesita la página que firma: las de
/// la configuración para `GET /v1/organos/{organo}` y, dentro de un asunto, las
/// que citó al abrirse (D48, #41).
fn reglas_para_la_pagina(fichero: &str, yaml: &str, reglas: &Reglas) -> Value {
    let tipos: serde_json::Map<String, Value> = reglas
        .tipos_de_asunto
        .iter()
        .map(|(id, t)| {
            (
                id.clone(),
                json!({
                    "se_vota": t.se_vota,
                    "admite_procedimiento_escrito": t.admite_procedimiento_escrito.unwrap_or(true),
                    "acuse": t.acuse,
                }),
            )
        })
        .collect();
    let escrito = &reglas.modalidades.procedimiento_escrito;
    let plazos = escrito
        .plazos_minimos
        .as_ref()
        .map(|p| json!({ "deliberacion": p.deliberacion, "votacion": p.votacion }));
    json!({
        "fichero": fichero,
        "yaml": yaml,
        "version_esquema": reglas.version,
        "cargos": reglas.cargos,
        "tipos_de_asunto": tipos,
        // Hasta cuándo se puede oponer (R1): la página que firma deja la
        // oposición a la vista mientras se puede.
        "procedimiento_escrito": {
            "permitido": escrito.permitido,
            "plazos_minimos": plazos,
            "oposicion_hasta": escrito.oposicion.as_ref().map(|o| o.plazo),
            // Cuántas bastan y qué pasa entonces: se lo dice a quien ya ha
            // votado, antes de que firme la suya (#100).
            "oposicion_minimo": escrito.oposicion.as_ref().map(|o| o.minimo),
            "oposicion_efecto": escrito.oposicion.as_ref().map(|o| o.efecto),
            // Cuántas veces se repite una ronda sin quórum (D61): la página
            // que firma lo dice, y no lo confunde con un empate.
            "si_no_hay_quorum": escrito.si_no_hay_quorum.as_ref().map(|s| json!({
                "repetir": { "veces": s.repetir.veces },
            })),
        },
        // Quién da fe de las altas y bajas de credenciales (D37): la página
        // que firma lo necesita para saber qué firma falta.
        "credenciales": { "da_fe": reglas.credenciales.da_fe.cargo },
        // De qué queda fuera quien declara un conflicto de intereses (R5):
        // la página que firma lo dice antes de firmar la declaración.
        "conflicto_de_intereses": { "excluye_de": reglas.conflicto_de_intereses.excluye_de },
        // Las opciones de voto que acepta la instancia (R7): la página que
        // firma ofrece solo estas, y dice cómo cuenta el bloqueo (D57).
        "voto": {
            "opciones": crate::aceptar::opciones_admitidas(reglas),
            "bloqueo_cuenta_como": reglas.voto.bloqueo_cuenta_como,
            // Sin cambio de voto, la página no ofrece votar otra vez (D67).
            "se_puede_cambiar_hasta_el_cierre": reglas.voto.se_puede_cambiar_hasta_el_cierre,
            // Qué cargo registra y cuál confirma lo de quien no firma en una
            // sesión, y por qué medios se vota (D68); null si no se admite.
            "fuera_de_la_plataforma": reglas.voto.fuera_de_la_plataforma.as_ref().map(|f| json!({
                "medios": f.medios,
                "registra": f.registra.cargo,
                "confirma": f.confirma.cargo,
            })),
        },
        // Si se puede delegar el voto, en quién y cuántas puede recibir cada
        // uno (R8, D70, D71): sin permiso, la página no enseña nada de esto.
        "delegacion": {
            "permitida": reglas.delegacion.permitida,
            "en": reglas.delegacion.en,
            "maximo_por_persona": reglas.delegacion.maximo_por_persona,
        },
        // En qué tipos de asunto puede haber votantes invitados, qué cargo los
        // añade al abrir y cuántos como máximo (D72); null si no se admiten.
        "invitados": reglas.invitados.as_ref().map(|i| json!({
            "tipos_de_asunto": i.tipos_de_asunto,
            "anade": i.anade.cargo,
            "maximo": i.maximo,
        })),
        // Quién levanta y quién visa el acta (R9): la página que firma
        // ofrece la firma del acta a esos cargos.
        "acta": {
            "levanta": reglas.acta.levanta.cargo,
            "visa": reglas.acta.visa.as_ref().map(|v| &v.cargo),
            // Los órganos cuyos miembros también leen el libro (D47).
            "lectores": reglas.acta.lectores,
        },
        // La convocatoria de una sesión (R2): la página que firma la arma
        // para quien convoca. Solo los cargos: otro órgano o una petición
        // de miembros no convocan desde la página.
        "convocatoria": {
            "quien_convoca": reglas.convocatoria.quien_convoca.iter().filter_map(|q| match q {
                Convocante::Cargo(c) => Some(c),
                _ => None,
            }).collect::<Vec<_>>(),
            "antelacion_minima": reglas.convocatoria.antelacion_minima,
            "segunda": reglas.convocatoria.segunda_convocatoria.as_ref().map(|s| &s.separacion_minima),
            "canales": reglas.convocatoria.canales,
            "formas": reglas.modalidades.sesion.iter().map(|f| match f {
                FormaDeSesion::Presencial => "presencial",
                FormaDeSesion::Telematica => "telematica",
                FormaDeSesion::Mixta => "mixta",
            }).collect::<Vec<_>>(),
        },
    })
}

/// Las reglas que citó un asunto al abrirse, con la forma de las de
/// `GET /v1/organos/{organo}` (D48, #41). Las leen quienes leen el asunto.
async fn reglas_del_asunto<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path((organo, asunto)): Path<(String, String)>,
    quien: Quien,
) -> Response {
    if let Err(r) = exigir_lector_del_asunto(&estado, quien, &organo, &asunto).await {
        return r;
    }
    let exportacion = match estado.almacen.exportar(&organo, Some(&asunto)).await {
        Ok(v) => v,
        Err(e) => return rechazo(&Rechazo::from(e)),
    };
    let citadas = match ReglasExportadas::de(&exportacion) {
        Ok(r) => r,
        Err(e) => return rechazo(&Rechazo::from(e)),
    };
    match crate::aceptar::reglas_del_asunto(&exportacion) {
        Ok(reglas) => Json(json!({
            "reglas": reglas_para_la_pagina(&citadas.fichero, &citadas.yaml, &reglas)
        }))
        .into_response(),
        Err(r) => rechazo(&r),
    }
}

async fn organo<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path(organo): Path<String>,
    quien: Quien,
) -> Response {
    let lectura = match lectura_del_organo(&estado, quien, &organo).await {
        Ok(l) => l,
        Err(r) => return r,
    };
    let Some(o) = estado.config.organos.iter().find(|o| o.id == organo) else {
        return error(StatusCode::NOT_FOUND, &format!("no existe: el órgano {organo}"));
    };
    let reglas = &o.reglas;
    // La posición que cita la apertura de un asunto, con la composición (D15).
    let (posicion, clave_vigente, da_fe_vigente) = match registro_organo::registro(&estado.almacen, &organo).await {
        Ok(Some(r)) => match registro_organo::da_fe_vigente(&estado.almacen, &estado.config, &r, &organo).await {
            Ok(da_fe) => (registro_organo::posicion(&r), registro_organo::clave_vigente(&r), da_fe),
            Err(e) => return rechazo(&e),
        },
        Ok(None) => (None, None, estado.config.da_fe(&organo).map(str::to_string)),
        Err(r) => return rechazo(&r),
    };
    // Un votante invitado necesita las reglas, no quién está en el órgano (D72).
    let posicion = posicion.filter(|_| lectura == Lectura::Entera);
    Json(json!({
        "organo": o.id,
        "instancia": { "origen": estado.config.instancia.origen, "rp_id": estado.config.instancia.rp_id },
        "algoritmos": estado.config.algoritmos,
        "clave_instancia": estado.claves.actual().json(),
        // La clave con la que se firman hoy los recibos del órgano (D43): si no
        // es la actual, quien da fe tiene que firmar la rotación.
        "clave_vigente": clave_vigente,
        // El cargo que da fe de las passkeys según el registro del órgano (D51):
        // si no es el de las reglas, quien lo tiene registra el cambio.
        "da_fe_vigente": da_fe_vigente,
        "registro_organo": posicion,
        "reglas": reglas_para_la_pagina(&o.fichero_reglas, &o.yaml, reglas),
    }))
    .into_response()
}

/// `GET /v1/organos/{organo}/asuntos`: los asuntos del órgano, para la lista
/// de la página que firma (D64). De cada uno, lo que ya da su exportación: la
/// apertura, la última entrada y si ha terminado. Qué le toca a cada miembro
/// lo calcula la página, no la instancia.
async fn asuntos<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path(organo): Path<String>,
    quien: Quien,
) -> Response {
    let solo = match asuntos_que_lee(&estado, quien, &organo).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let ids = match solo {
        Some(ids) => ids,
        None => match estado.almacen.asuntos(&organo).await {
            Ok(ids) => ids,
            Err(e) => return rechazo(&Rechazo::from(e)),
        },
    };
    let mut lista = Vec::new();
    for asunto in &ids {
        let exportacion = match estado.almacen.exportar(&organo, Some(asunto)).await {
            Ok(e) => e,
            Err(Error::NoExiste(_)) => continue,
            Err(e) => return rechazo(&Rechazo::from(e)),
        };
        match resumen_del_asunto(&exportacion) {
            Ok(r) => lista.push(r),
            Err(r) => return rechazo(&r),
        }
    }
    ordenar_asuntos(&mut lista);
    Json(json!({ "organo": organo, "asuntos": lista })).into_response()
}

/// Lo que dice la lista de un asunto, sacado de su exportación.
pub(crate) fn resumen_del_asunto(exportacion: &Value) -> Result<Value, Rechazo> {
    let entradas = exportacion.get("entradas").and_then(Value::as_array);
    let apertura = entradas.and_then(|e| e.first());
    let acto = apertura.and_then(|a| a.pointer("/contenido/acto"));
    let ultima = entradas.and_then(|e| e.last()).and_then(|e| e.get("cabecera"));
    let de = |v: Option<&Value>, clave: &str| v.and_then(|v| v.pointer(clave)).cloned().unwrap_or(Value::Null);
    // Cómo ha terminado: `acta` (hay un acta visada) o `decae` (no la hay).
    let termino = crate::capa::termino(exportacion)?;
    Ok(json!({
        "asunto": exportacion.get("asunto").cloned().unwrap_or(Value::Null),
        "titulo": de(acto, "/asunto_detalle/titulo"),
        "tipo": de(acto, "/asunto_detalle/tipo_de_asunto"),
        "modalidad": de(acto, "/modalidad"),
        "abierto": de(apertura, "/cabecera/fecha"),
        "ultima": {
            "n": de(ultima, "/n"),
            "tipo": de(ultima, "/tipo"),
            "fecha": de(ultima, "/fecha"),
        },
        "terminado": termino.is_some(),
        "termino": termino,
    }))
}

/// Primero los asuntos sin terminar; en cada grupo, del abierto más tarde al
/// más pronto, y con la misma fecha, por su identificador.
pub(crate) fn ordenar_asuntos(lista: &mut [Value]) {
    let clave = |v: &Value| {
        (
            v["terminado"].as_bool().unwrap_or(false),
            std::cmp::Reverse(v["abierto"].as_str().unwrap_or("").to_string()),
            v["asunto"].as_str().unwrap_or("").to_string(),
        )
    };
    lista.sort_by_key(clave);
}

async fn exportacion<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path((organo, asunto)): Path<(String, String)>,
    quien: Quien,
) -> Response {
    if let Err(r) = exigir_lector_del_asunto(&estado, quien, &organo, &asunto).await {
        return r;
    }
    match estado.almacen.exportar(&organo, Some(&asunto)).await {
        Ok(v) => Json(v).into_response(),
        Err(Error::NoExiste(m)) => error(StatusCode::NOT_FOUND, &format!("no existe: {m}")),
        Err(Error::Cadena(m)) => error(StatusCode::BAD_REQUEST, &m),
        Err(e) => interno(&e.to_string()),
    }
}

async fn acta<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path((organo, asunto)): Path<(String, String)>,
    quien: Quien,
) -> Response {
    if let Err(r) = exigir_lector_del_asunto(&estado, quien, &organo, &asunto).await {
        return r;
    }
    let exportacion = match estado.almacen.exportar(&organo, Some(&asunto)).await {
        Ok(v) => v,
        Err(e) => return rechazo(&Rechazo::from(e)),
    };
    // El acta que está en el registro: la de su última entrada `acta`.
    let en_el_registro = exportacion
        .get("entradas")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .rfind(|e| e.pointer("/cabecera/tipo").and_then(Value::as_str) == Some("acta"))
        .and_then(|e| e.pointer("/contenido/sha256_acta"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let texto_plano = |t: String| ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], t).into_response();
    let Some(sha) = en_el_registro else {
        // El contenido de la entrada `acta` está borrado, o no hay acta: la
        // copia del libro, si la hay, cotejada con la cabecera (D47).
        return match del_libro(&estado.almacen, &organo, &asunto, &exportacion).await {
            Ok(Some(texto)) => texto_plano(texto),
            Ok(None) => error(StatusCode::NOT_FOUND, "no existe: el acta del asunto"),
            Err(r) => rechazo(&r),
        };
    };
    match acta_escrita(&exportacion, &estado.config, &sha) {
        Ok(Some(texto)) => texto_plano(texto),
        Ok(None) => interno("el acta generada no es la del registro"),
        Err(r) => rechazo(&r),
    }
}

/// El texto del acta de un asunto en el libro de actas, si su entrada `acta`
/// es la que está en la cadena: el compromiso de su contenido es el de la
/// cabecera, y el SHA-256 del texto es el de su contenido.
async fn del_libro<A: Almacen>(
    almacen: &A,
    organo: &str,
    asunto: &str,
    exportacion: &Value,
) -> Result<Option<String>, Rechazo> {
    let Some(copia) = almacen.en_el_libro(organo, asunto).await? else {
        return Ok(None);
    };
    let entrada = copia.pointer("/entradas/0");
    let n = entrada
        .and_then(|e| e.pointer("/cabecera/n"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok());
    let en_la_cadena = n.and_then(|n| exportacion.pointer(&format!("/entradas/{n}/cabecera")));
    let (Some(entrada), Some(cabecera)) = (entrada, en_la_cadena) else {
        return Err(Rechazo::Almacen(Error::Cadena(
            "el acta del libro no está en la cadena del asunto".into(),
        )));
    };
    let compromiso = match (entrada.get("contenido"), entrada.get("nonce").and_then(Value::as_str)) {
        (Some(c), Some(nonce)) => almacen::nonce_de_texto(nonce)
            .and_then(|nonce| votaciones_registro::formato::compromiso_contenido(&nonce, c).ok()),
        _ => None,
    };
    let texto = copia.get("acta").and_then(Value::as_str).unwrap_or_default();
    let sha = entrada.pointer("/contenido/sha256_acta").and_then(Value::as_str);
    if entrada.get("cabecera") != Some(cabecera)
        || compromiso.as_ref()
            != cabecera
                .get("contenido")
                .and_then(Value::as_str)
                .map(str::to_string)
                .as_ref()
        || sha != Some(sha256_hex(texto.as_bytes()).as_str())
    {
        return Err(Rechazo::Almacen(Error::Cadena(
            "el acta del libro no es la de la cadena del asunto".into(),
        )));
    }
    Ok(Some(texto.to_string()))
}

async fn libro_json<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path(organo): Path<String>,
    quien: Quien,
) -> Response {
    if let Err(r) = exigir_lector_del_libro(&estado, quien, &organo).await {
        return r;
    }
    match libro::libro(&estado.almacen, &organo).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => rechazo(&r),
    }
}

async fn libro_html<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path(organo): Path<String>,
    quien: Quien,
) -> Response {
    if let Err(r) = exigir_lector_del_libro(&estado, quien, &organo).await {
        return r;
    }
    match libro::libro(&estado.almacen, &organo).await {
        Ok(v) => (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
                (header::CONTENT_SECURITY_POLICY, libro::csp_html()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("inline; filename=\"libro-de-actas-{organo}.html\""),
                ),
            ],
            libro::html(&v),
        )
            .into_response(),
        Err(r) => rechazo(&r),
    }
}

/// Después de una escritura, la capa escribe lo que toque. Un fallo aquí no
/// deshace lo escrito: va al registro del proceso.
async fn avanzar_y_anotar<A: Almacen, S: Sellador>(estado: &Estado<A, S>, organo: &str, asunto: &str, ahora: i64) {
    match avanzar(&estado.almacen, &estado.config, &estado.sellador, organo, asunto, ahora).await {
        Ok(avance) => {
            for a in avance.avisos {
                eprintln!("votaciones-servidor: {organo}/{asunto}: {a}");
            }
        }
        Err(r) => eprintln!("votaciones-servidor: {organo}/{asunto}: la capa no avanza: {r}"),
    }
}

/// Hace avanzar todos los asuntos de la instancia a la hora del reloj, uno a
/// uno y con el cerrojo de escritura. Lo llama una tarea cada cierto tiempo
/// (`votaciones-servidor`). Devuelve cuántas entradas y sellos ha escrito.
pub async fn avanzar_todos<A: Almacen, S: Sellador>(estado: &Estado<A, S>) -> usize {
    let mut escritos = 0;
    for organo in estado.config.organos.iter().map(|o| o.id.clone()) {
        let asuntos = match estado.almacen.asuntos(&organo).await {
            Ok(a) => a,
            Err(e) => {
                eprintln!("votaciones-servidor: {organo}: {e}");
                continue;
            }
        };
        for asunto in asuntos {
            let _turno = estado.escritura.lock().await;
            let ahora = match (estado.reloj)() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("votaciones-servidor: {e}");
                    return escritos;
                }
            };
            match avanzar(
                &estado.almacen,
                &estado.config,
                &estado.sellador,
                &organo,
                &asunto,
                ahora,
            )
            .await
            {
                Ok(avance) => {
                    escritos += avance.hecho.len();
                    for a in avance.avisos {
                        eprintln!("votaciones-servidor: {organo}/{asunto}: {a}");
                    }
                }
                Err(r) => eprintln!("votaciones-servidor: {organo}/{asunto}: la capa no avanza: {r}"),
            }
        }
    }
    escritos
}

pub(crate) fn rechazo(r: &Rechazo) -> Response {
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

pub(crate) fn error(estado: StatusCode, mensaje: &str) -> Response {
    (estado, Json(json!({ "error": mensaje }))).into_response()
}

/// Un error del servidor: el detalle va al registro del proceso, no a quien
/// llama.
pub(crate) fn interno(detalle: &str) -> Response {
    eprintln!("votaciones-servidor: {detalle}");
    error(StatusCode::INTERNAL_SERVER_ERROR, "error interno del servidor")
}

/// Borra el contenido de lo que ha vencido su plazo de conservación (D19, R17)
/// en los asuntos cerrados de cada órgano (D39). Lo llama una tarea cada hora.
/// Devuelve cuántas entradas ha borrado.
pub async fn borrar_vencidos<A: Almacen, S: Sellador>(estado: &Estado<A, S>) -> usize {
    let mut cerrados = BTreeSet::new();
    for organo in estado.config.organos.iter().map(|o| o.id.clone()) {
        match registro_organo::cerrados(&estado.almacen, &organo).await {
            Ok(asuntos) => cerrados.extend(asuntos.into_iter().map(|a| (organo.clone(), a))),
            Err(e) => eprintln!("votaciones-servidor: {organo}: {e}"),
        }
    }
    let _turno = estado.escritura.lock().await;
    let ahora = match (estado.reloj)() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("votaciones-servidor: {e}");
            return 0;
        }
    };
    match almacen::borrar_vencidos(&estado.almacen, ahora, &estado.config.conservacion, &cerrados).await {
        Ok(n) => n,
        Err(e) => {
            eprintln!("votaciones-servidor: conservación: {e}");
            0
        }
    }
}

/// Completa las pruebas de los sellos de todos los asuntos (D29): las envía a
/// los calendarios si faltan y pregunta por su confirmación. Sale a la red
/// fuera del cerrojo de escritura; con el cerrojo, comprueba el sello nuevo
/// con el verificador y lo guarda. Lo llama la misma tarea que hace avanzar la
/// capa. Devuelve cuántos sellos ha cambiado.
pub async fn completar_sellos<A: Almacen, S: Sellador>(estado: &Estado<A, S>) -> usize {
    let mut cambiados = 0;
    let ahora = match (estado.reloj)() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("votaciones-servidor: {e}");
            return 0;
        }
    };
    for organo in estado.config.organos.iter().map(|o| o.id.clone()) {
        let asuntos = match estado.almacen.asuntos(&organo).await {
            Ok(a) => a,
            Err(e) => {
                eprintln!("votaciones-servidor: {organo}: {e}");
                continue;
            }
        };
        // Cada asunto y el registro del órgano (asunto vacío en la clave), si
        // está constituido.
        let cadenas = asuntos.into_iter().map(Some).chain(std::iter::once(None));
        for asunto in cadenas {
            let sellos = match estado.almacen.exportar(&organo, asunto.as_deref()).await {
                Ok(e) => e.get("sellos").and_then(Value::as_array).cloned().unwrap_or_default(),
                Err(Error::NoExiste(_)) if asunto.is_none() => continue,
                Err(e) => {
                    eprintln!("votaciones-servidor: {organo}/{}: {e}", asunto.as_deref().unwrap_or(""));
                    continue;
                }
            };
            for sello in sellos {
                let fase = sello.get("fase").and_then(Value::as_str).unwrap_or("?");
                let hasta_n = sello.get("hasta_n").and_then(Value::as_i64).unwrap_or(-1);
                let clave = format!("{organo}/{}/{fase}/{hasta_n}", asunto.as_deref().unwrap_or(""));
                let hecho = estado.sellador.completar(&clave, &sello, ahora).await;
                for a in &hecho.avisos {
                    eprintln!("votaciones-servidor: sello {clave}: {a}");
                }
                let Some(pruebas) = hecho.pruebas else { continue };
                let mut nuevo = sello.clone();
                nuevo["pruebas"] = Value::Array(pruebas);
                let _turno = estado.escritura.lock().await;
                let guardado = async {
                    let actual = estado.almacen.exportar(&organo, asunto.as_deref()).await?;
                    comprobar_sello(&estado.config, &actual, &nuevo)?;
                    estado.almacen.guardar_sello(&organo, asunto.as_deref(), &nuevo).await?;
                    Ok::<(), Rechazo>(())
                }
                .await;
                match guardado {
                    Ok(()) => cambiados += 1,
                    Err(r) => eprintln!("votaciones-servidor: sello {clave}: no se guarda: {r}"),
                }
            }
        }
    }
    cambiados
}
