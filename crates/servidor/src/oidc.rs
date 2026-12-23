//! Entrar con la cuenta de la organización, por OpenID Connect (R10, D66).
//!
//! **La cuenta se enlaza a una passkey.** Un miembro que ha entrado con su
//! passkey enlaza su cuenta, y desde entonces entra con cualquiera de las dos.
//! La instancia guarda, con los contenidos, el SHA-256 del emisor y del `sub`, y
//! la credencial enlazada: ni el nombre ni el correo, y nada en el registro.
//! Los permisos salen de esa credencial, como si hubiera entrado con ella; si
//! se da de baja, el enlace deja de valer.
//!
//! **Para enlazar hay que usar la passkey en ese momento**, con una aserción
//! nueva, y el proveedor tiene que volver a identificar a la persona: una
//! sesión que otro dejó abierta, en la instancia o en el proveedor, no basta.
//!
//! **Con la cuenta se lee y se envían actos firmados.** Lo que la instancia
//! hace sin una firma pide la passkey (`Quien::exigir_passkey`): quien
//! administra el proveedor puede entrar como un miembro enlazado, pero no
//! actuar en su nombre.
//!
//! **El flujo** es el del código, con PKCE (S256), `state` y `nonce`. Los tres
//! van en una cookie de 5 minutos con un HMAC de este proceso, junto a la
//! página a la que se vuelve y, al enlazar, la credencial: la instancia no
//! guarda nada hasta que alguien entra (como en D62). La cookie es
//! `SameSite=Lax`, porque la de la sesión, `Strict`, no llega en la vuelta desde
//! el proveedor.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::constant_time;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use jsonwebtoken::jwk::{Jwk, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Value, json};
use votaciones_registro::formato::{b64u, de_b64u, sha256, sha256_hex};

use crate::almacen::Almacen;
use crate::api::{Cuerpo, Estado, error, interno, rechazo};
use crate::config::{self, Oidc};
use crate::sellador::Sellador;
use crate::sesion::{self, Credencial, Identidad, Quien, aleatorio};

/// La ruta a la que vuelve el proveedor. Con el origen de la instancia, es la
/// `redirect_uri` que se da de alta en él.
pub const RUTA_VUELTA: &str = "/v1/sesion/oidc/vuelta";
/// La cookie del flujo. `__Host-` impide que la ponga otro subdominio.
pub const COOKIE_FLUJO: &str = "__Host-votaciones_oidc";
/// Cuánto se puede tardar en el proveedor: 5 minutos.
pub const FLUJO_SEGUNDOS: i64 = 5 * 60;
/// Los algoritmos de firma del token que se aceptan. Ninguno con HMAC: la clave
/// sería el secreto del cliente.
const ALGORITMOS: [Algorithm; 4] = [Algorithm::RS256, Algorithm::PS256, Algorithm::ES256, Algorithm::EdDSA];
/// Lo que se admite de diferencia entre los dos relojes.
const HOLGURA: i64 = 60;
/// El tamaño máximo de cada respuesta del proveedor.
const RESPUESTA_MAXIMA: usize = 256 * 1024;
/// El tiempo de espera de cada petición al proveedor.
const ESPERA: Duration = Duration::from_secs(10);
/// Cuánto se recuerda dónde están las rutas del proveedor.
const METADATOS: Duration = Duration::from_secs(3600);
/// Cuánto se recuerda que no se han podido leer: con el proveedor caído, cada
/// petición no espera otra vez a que se agote su tiempo.
const METADATOS_FALLO: Duration = Duration::from_secs(10);

/// Lo que se usa del documento de descubrimiento del proveedor.
#[derive(Debug, Clone)]
struct Metadatos {
    autorizacion: String,
    token: String,
    claves: String,
    /// Si el secreto va en el cuerpo, porque el proveedor no lo admite en la
    /// cabecera (`client_secret_basic`, lo normal).
    en_el_cuerpo: bool,
}

/// El proveedor de identidad de la organización.
pub struct Proveedor {
    config: Oidc,
    secreto: String,
    vuelta: String,
    http: reqwest::Client,
    metadatos: Mutex<Option<(Instant, Result<Metadatos, String>)>>,
}

impl std::fmt::Debug for Proveedor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proveedor")
            .field("emisor", &self.config.emisor)
            .finish_non_exhaustive()
    }
}

/// Lo que se recuerda mientras quien entra está en el proveedor.
struct Flujo {
    estado: String,
    nonce: String,
    verificador: String,
    caduca: i64,
    organo: Option<String>,
    asunto: Option<String>,
    /// La credencial a la que se enlaza la cuenta. `None` al entrar.
    enlaza: Option<Credencial>,
}

impl Flujo {
    fn nuevo(ahora: i64, cuerpo: &Value, enlaza: Option<Credencial>) -> Result<Flujo, &'static str> {
        // Los identificadores son cortos; uno que no lo es no cabe en la cookie.
        let texto = |k: &str| {
            cuerpo
                .get(k)
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty() && t.len() <= 200)
                .map(str::to_string)
        };
        Ok(Flujo {
            estado: b64u(&aleatorio()?),
            nonce: b64u(&aleatorio()?),
            verificador: b64u(&aleatorio()?),
            caduca: ahora + FLUJO_SEGUNDOS,
            organo: texto("organo"),
            asunto: texto("asunto"),
            enlaza,
        })
    }

    fn a_json(&self) -> Value {
        json!({
            "estado": self.estado, "nonce": self.nonce, "verificador": self.verificador,
            "caduca": self.caduca, "organo": self.organo, "asunto": self.asunto, "enlaza": self.enlaza.as_ref().map(Credencial::texto),
        })
    }

    fn de_json(v: &Value) -> Option<Flujo> {
        let texto = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        Some(Flujo {
            estado: texto("estado")?,
            nonce: texto("nonce")?,
            verificador: texto("verificador")?,
            caduca: v.get("caduca")?.as_i64()?,
            organo: texto("organo"),
            asunto: texto("asunto"),
            enlaza: match texto("enlaza") {
                Some(t) => Some(Credencial::de_texto(&t)?),
                None => None,
            },
        })
    }
}

/// Un texto para una consulta o un formulario: solo quedan tal cual las letras,
/// las cifras y `-._~`.
fn escapar(texto: &str) -> String {
    texto
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn consulta(pares: &[(&str, &str)]) -> String {
    pares
        .iter()
        .map(|(k, v)| format!("{k}={}", escapar(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Lo que la instancia guarda de una cuenta: el SHA-256 de `[emisor, sub]`.
fn cuenta(emisor: &str, sub: &str) -> String {
    sha256_hex(json!([emisor, sub]).to_string().as_bytes())
}

impl Proveedor {
    /// El proveedor de la configuración, con su secreto y el origen de la
    /// instancia. No sale a la red: eso, cuando alguien entra.
    pub fn nuevo(config: &Oidc, secreto: String, origen: &str) -> Result<Proveedor, String> {
        if secreto.is_empty() {
            return Err(format!("oidc: la variable de entorno {} está vacía", config.secreto_en));
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let http = reqwest::Client::builder()
            .timeout(ESPERA)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(concat!("votaciones-servidor/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("oidc: cliente HTTP: {e}"))?;
        Ok(Proveedor {
            config: config.clone(),
            secreto,
            vuelta: format!("{origen}{RUTA_VUELTA}"),
            http,
            metadatos: Mutex::default(),
        })
    }

    /// Una respuesta JSON del proveedor, con código 200 y el tamaño justo. El
    /// error no lleva nunca el cuerpo: podría traer un token.
    async fn pedir(peticion: reqwest::RequestBuilder, que: &str) -> Result<Value, String> {
        let mut respuesta = peticion
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| format!("{que}: {}", e.without_url()))?;
        if respuesta.status() != reqwest::StatusCode::OK {
            return Err(format!("{que}: respuesta {}", respuesta.status()));
        }
        let mut cuerpo = Vec::new();
        while let Some(trozo) = respuesta
            .chunk()
            .await
            .map_err(|e| format!("{que}: {}", e.without_url()))?
        {
            cuerpo.extend_from_slice(&trozo);
            if cuerpo.len() > RESPUESTA_MAXIMA {
                return Err(format!("{que}: respuesta de más de {RESPUESTA_MAXIMA} bytes"));
            }
        }
        serde_json::from_slice(&cuerpo).map_err(|_| format!("{que}: la respuesta no es JSON"))
    }

    /// Dónde están las rutas del proveedor, recordadas un rato.
    async fn metadatos(&self) -> Result<Metadatos, String> {
        if let Ok(guardados) = self.metadatos.lock()
            && let Some((cuando, m)) = guardados.as_ref()
            && cuando.elapsed() < if m.is_ok() { METADATOS } else { METADATOS_FALLO }
        {
            return m.clone();
        }
        let m = self.descubrir().await;
        if let Ok(mut guardados) = self.metadatos.lock() {
            *guardados = Some((Instant::now(), m.clone()));
        }
        m
    }

    /// Lee el documento de descubrimiento del proveedor.
    async fn descubrir(&self) -> Result<Metadatos, String> {
        let que = "descubrimiento";
        let ruta = format!(
            "{}/.well-known/openid-configuration",
            self.config.emisor.trim_end_matches('/')
        );
        let d = Proveedor::pedir(self.http.get(ruta), que).await?;
        if d.get("issuer").and_then(Value::as_str) != Some(self.config.emisor.as_str()) {
            return Err(format!("{que}: el emisor no es el de la configuración"));
        }
        let ruta = |k: &str| -> Result<String, String> {
            let texto = d
                .get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{que}: falta {k}"))?;
            config::comprobar_https(texto).map_err(|por| format!("{que}: {k} {por}"))?;
            // Un proveedor de fuera no manda peticiones a esta máquina.
            if self.config.emisor.starts_with("https:") && !texto.starts_with("https:") {
                return Err(format!("{que}: {k} tiene que ser https, como el emisor"));
            }
            Ok(texto.to_string())
        };
        // Sin la lista, vale `client_secret_basic`.
        let metodos = d
            .get("token_endpoint_auth_methods_supported")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_else(|| vec![json!("client_secret_basic")]);
        Ok(Metadatos {
            autorizacion: ruta("authorization_endpoint")?,
            token: ruta("token_endpoint")?,
            claves: ruta("jwks_uri")?,
            en_el_cuerpo: !metodos.contains(&json!("client_secret_basic"))
                && metodos.contains(&json!("client_secret_post")),
        })
    }

    /// La dirección del proveedor a la que va quien entra. Solo se pide
    /// `openid`: ni el nombre ni el correo.
    async fn ir(&self, flujo: &Flujo) -> Result<String, String> {
        let m = self.metadatos().await?;
        let reto = b64u(&sha256(flujo.verificador.as_bytes()));
        let mut pares = vec![
            ("response_type", "code"),
            ("scope", "openid"),
            ("client_id", self.config.cliente.as_str()),
            ("redirect_uri", self.vuelta.as_str()),
            ("state", flujo.estado.as_str()),
            ("nonce", flujo.nonce.as_str()),
            ("code_challenge", reto.as_str()),
            ("code_challenge_method", "S256"),
        ];
        if flujo.enlaza.is_some() {
            // Para no enlazar la sesión que otra persona dejó abierta en el
            // proveedor en este mismo navegador. Con `max_age`, el token tiene
            // que decir cuándo se identificó, y se comprueba.
            pares.push(("prompt", "login"));
            pares.push(("max_age", "0"));
        }
        let union = if m.autorizacion.contains('?') { '&' } else { '?' };
        Ok(format!("{}{union}{}", m.autorizacion, consulta(&pares)))
    }

    /// Cambia el código por el token de identidad, lo comprueba y da la cuenta.
    async fn cuenta_de(&self, codigo: &str, flujo: &Flujo, ahora: i64) -> Result<String, String> {
        let m = self.metadatos().await?;
        let mut pares = vec![
            ("grant_type", "authorization_code"),
            ("code", codigo),
            ("redirect_uri", self.vuelta.as_str()),
            ("code_verifier", flujo.verificador.as_str()),
        ];
        let mut peticion = self
            .http
            .post(&m.token)
            .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if m.en_el_cuerpo {
            pares.push(("client_id", self.config.cliente.as_str()));
            pares.push(("client_secret", self.secreto.as_str()));
        } else {
            peticion = peticion.basic_auth(escapar(&self.config.cliente), Some(escapar(&self.secreto)));
        }
        let respuesta = Proveedor::pedir(peticion.body(consulta(&pares)), "token").await?;
        let token = respuesta
            .get("id_token")
            .and_then(Value::as_str)
            .ok_or("token: falta id_token")?;
        // Las claves se piden cada vez: así una rotación no deja a nadie fuera.
        let claves = Proveedor::pedir(self.http.get(&m.claves), "claves").await?;
        let datos = comprobar_firma(token, &claves)?;
        let sub = comprobar_datos(&datos, &self.config, &flujo.nonce, ahora)?;
        if flujo.enlaza.is_some() {
            let empezo = (flujo.caduca - FLUJO_SEGUNDOS - HOLGURA) as f64;
            if !datos
                .get("auth_time")
                .and_then(Value::as_f64)
                .is_some_and(|t| t >= empezo)
            {
                return Err("id_token: al enlazar, el proveedor no ha vuelto a identificar a la persona".into());
            }
        }
        Ok(cuenta(&self.config.emisor, sub))
    }
}

/// Comprueba la firma del token con las claves del proveedor y da sus datos,
/// sin mirarlos.
fn comprobar_firma(token: &str, claves: &Value) -> Result<Value, String> {
    let cabecera = jsonwebtoken::decode_header(token).map_err(|_| "id_token: la cabecera no vale")?;
    if !ALGORITMOS.contains(&cabecera.alg) {
        return Err(format!("id_token: no se admite el algoritmo {:?}", cabecera.alg));
    }
    // De una en una: una clave de un tipo que no se conoce no estropea las demás.
    let mut posibles = claves
        .get("keys")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|k| serde_json::from_value::<Jwk>(k.clone()).ok())
        .filter(|k| !matches!(k.common.public_key_use, Some(PublicKeyUse::Encryption)))
        .filter(|k| {
            k.common
                .key_algorithm
                .is_none_or(|a| a.to_string() == format!("{:?}", cabecera.alg))
        })
        .filter(|k| cabecera.kid.is_none() || k.common.key_id == cabecera.kid)
        .filter_map(|k| DecodingKey::from_jwk(&k).ok())
        .filter(|k| k.family() == cabecera.alg.family())
        .peekable();
    if posibles.peek().is_none() {
        return Err("id_token: el proveedor no publica la clave de su firma".into());
    }
    // De los datos se encarga `comprobar_datos`, con el reloj de la instancia.
    let mut solo_firma = Validation::new(cabecera.alg);
    solo_firma.set_required_spec_claims::<&str>(&[]);
    solo_firma.validate_exp = false;
    solo_firma.validate_nbf = false;
    solo_firma.validate_aud = false;
    // Sin `kid` puede haber varias.
    posibles
        .find_map(|clave| jsonwebtoken::decode::<Value>(token, &clave, &solo_firma).ok())
        .map(|t| t.claims)
        .ok_or_else(|| "id_token: la firma no vale".into())
}

/// Comprueba los datos del token (OpenID Connect Core, 3.1.3.7) y da el `sub`.
fn comprobar_datos<'a>(datos: &'a Value, config: &Oidc, nonce: &str, ahora: i64) -> Result<&'a str, String> {
    let texto = |k: &str| datos.get(k).and_then(Value::as_str);
    let segundos = |k: &str| datos.get(k).and_then(Value::as_f64);
    if texto("iss") != Some(config.emisor.as_str()) {
        return Err("id_token: el emisor no es el de la configuración".into());
    }
    let cliente = json!(config.cliente);
    let (es_para_mi, varios) = match datos.get("aud") {
        Some(Value::Array(a)) => (a.contains(&cliente), a.len() > 1),
        Some(a) => (*a == cliente, false),
        None => (false, false),
    };
    if !es_para_mi {
        return Err("id_token: no es para esta instancia".into());
    }
    match datos.get("azp") {
        Some(a) if *a != cliente => return Err("id_token: se dio a otro cliente".into()),
        None if varios => return Err("id_token: es para varios y no dice a cuál se dio".into()),
        _ => {}
    }
    let (ahora, holgura) = (ahora as f64, HOLGURA as f64);
    if !segundos("exp").is_some_and(|exp| exp > ahora - holgura) {
        return Err("id_token: ha caducado".into());
    }
    if !segundos("iat").is_some_and(|iat| iat < ahora + holgura) {
        return Err("id_token: su fecha no vale".into());
    }
    if datos.get("nbf").is_some() && !segundos("nbf").is_some_and(|nbf| nbf < ahora + holgura) {
        return Err("id_token: todavía no vale".into());
    }
    if texto("nonce") != Some(nonce) {
        return Err("id_token: el nonce no es el de esta entrada".into());
    }
    texto("sub")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "id_token: falta sub".into())
}

// ---------------------------------------------------------------------------
// Las rutas.
// ---------------------------------------------------------------------------

fn sin_oidc() -> Response {
    error(
        StatusCode::NOT_FOUND,
        "esta instancia no tiene la entrada con la cuenta de la organización",
    )
}

/// `GET /v1/sesion/metodos`: con qué se puede entrar, además de la passkey. Es
/// pública: la página la necesita antes de que nadie entre.
pub async fn metodos<A: Almacen + 'static, S: Sellador + 'static>(State(estado): State<Arc<Estado<A, S>>>) -> Response {
    let oidc = estado.oidc.as_ref().map(|p| json!({ "nombre": p.config.nombre }));
    Json(json!({ "passkey": true, "oidc": oidc })).into_response()
}

/// Empieza el flujo: la dirección del proveedor, `{"ir": …}`, y la cookie.
async fn empezar<A, S>(estado: &Estado<A, S>, cuerpo: &Value, enlaza: Option<Credencial>) -> Response {
    let Some(proveedor) = &estado.oidc else {
        return sin_oidc();
    };
    let ahora = match (estado.reloj)() {
        Ok(s) => s,
        Err(e) => return interno(&e.to_string()),
    };
    let flujo = match Flujo::nuevo(ahora, cuerpo, enlaza) {
        Ok(f) => f,
        Err(m) => return interno(m),
    };
    let ir = match proveedor.ir(&flujo).await {
        Ok(u) => u,
        Err(m) => {
            eprintln!("votaciones-servidor: oidc: {m}");
            return error(
                StatusCode::BAD_GATEWAY,
                "no se ha podido hablar con el proveedor de identidad: entra con tu passkey o prueba más tarde",
            );
        }
    };
    let datos = flujo.a_json().to_string();
    let sello = match estado.sesiones.sellar_flujo(datos.as_bytes()) {
        Ok(s) => s,
        Err(m) => return interno(m),
    };
    let mut r = Json(json!({ "ir": ir })).into_response();
    poner_cookie(
        &mut r,
        &format!("{}.{}", b64u(datos.as_bytes()), b64u(&sello)),
        FLUJO_SEGUNDOS,
    );
    r
}

fn poner_cookie(r: &mut Response, valor: &str, segundos: i64) {
    let cookie = format!("{COOKIE_FLUJO}={valor}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={segundos}");
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        r.headers_mut().append(header::SET_COOKIE, v);
    }
}

/// El flujo de la cookie, si lo dio este proceso y no ha caducado.
fn flujo_de<A, S>(estado: &Estado<A, S>, cabeceras: &HeaderMap, ahora: i64) -> Option<Flujo> {
    let valor = sesion::cookie(cabeceras, COOKIE_FLUJO)?;
    let (datos, sello) = valor.split_once('.')?;
    let (datos, sello) = (de_b64u(datos)?, de_b64u(sello)?);
    let bueno = estado.sesiones.sellar_flujo(&datos).ok()?;
    constant_time::verify_slices_are_equal(&bueno, &sello).ok()?;
    let flujo = Flujo::de_json(&serde_json::from_slice(&datos).ok()?)?;
    (flujo.caduca > ahora).then_some(flujo)
}

/// `POST /v1/sesion/oidc`, `{"organo"?, "asunto"?}`: empieza a entrar con la
/// cuenta de la organización. Los dos dicen a qué página se vuelve.
pub async fn entrar<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    metodo: Method,
    cabeceras: HeaderMap,
    Cuerpo(cuerpo): Cuerpo,
) -> Response {
    if sesion::origen_ajeno(&metodo, &cabeceras, &estado.config.instancia.origen) {
        return sesion::prohibido("la petición viene de otro sitio");
    }
    empezar(&estado, &cuerpo, None).await
}

/// `POST /v1/sesion/oidc/enlace`: empieza a enlazar la cuenta con la passkey
/// con la que se ha entrado. El cuerpo lleva, con `organo` y `asunto`, una
/// aserción nueva de esa passkey, como la de `POST /v1/sesion`: quien encuentra
/// una sesión abierta no puede enlazar su propia cuenta y seguir entrando.
pub async fn enlazar<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    quien: Quien,
    Cuerpo(cuerpo): Cuerpo,
) -> Response {
    let id = match quien.exigir_passkey() {
        Ok(id) => id,
        Err(r) => return r,
    };
    if estado.oidc.is_none() {
        return sin_oidc();
    }
    let ahora = match (estado.reloj)() {
        Ok(s) => s,
        Err(e) => return interno(&e.to_string()),
    };
    match sesion::comprobar_passkey(&estado, &cuerpo, ahora).await {
        Ok(usada) if usada == *id.credencial() => {}
        Ok(_) => return sesion::prohibido("la cuenta se enlaza con la passkey con la que has entrado"),
        Err(r) => return r,
    }
    empezar(&estado, &cuerpo, Some(id.credencial().clone())).await
}

/// `DELETE /v1/sesion/oidc/enlace`: quita el enlace de la passkey con la que
/// se ha entrado. Las sesiones abiertas con esa cuenta dejan de valer. Vale
/// también si la instancia ya no tiene OIDC.
pub async fn desenlazar<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    quien: Quien,
) -> Response {
    let id = match quien.exigir_passkey() {
        Ok(id) => id,
        Err(r) => return r,
    };
    if let Err(e) = estado.almacen.desenlazar_cuenta(&id.credencial().texto()).await {
        return rechazo(&e.into());
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Cómo ha acabado la vuelta. La página lo lee en `?oidc=…` y lo explica.
enum Fin {
    Entra(String),
    Enlazada,
    SinEnlazar,
    Cancelada,
    Caducada,
    Fallo,
}

/// `GET /v1/sesion/oidc/vuelta`: a donde manda el proveedor. Responde siempre
/// con un 303 a la página que firma: es una navegación, no una llamada.
pub async fn vuelta<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    cabeceras: HeaderMap,
    uri: Uri,
) -> Response {
    if estado.oidc.is_none() {
        return sin_oidc();
    }
    let ahora = match (estado.reloj)() {
        Ok(s) => s,
        Err(e) => return interno(&e.to_string()),
    };
    let flujo = flujo_de(&estado, &cabeceras, ahora);
    let fin = match &flujo {
        None => Fin::Caducada,
        Some(f) => match terminar(&estado, f, &uri, ahora).await {
            Ok(fin) => fin,
            Err(m) => {
                eprintln!("votaciones-servidor: oidc: {m}");
                Fin::Fallo
            }
        },
    };
    let dice = match &fin {
        Fin::Entra(_) => "entra",
        Fin::Enlazada => "enlazada",
        Fin::SinEnlazar => "sin-enlazar",
        Fin::Cancelada => "cancelada",
        Fin::Caducada => "caducada",
        Fin::Fallo => "fallo",
    };
    // La dirección se arma aquí con dos identificadores: no hay forma de mandar
    // a nadie a otro sitio.
    let mut pares = Vec::new();
    if let Some(f) = &flujo {
        pares.extend(f.organo.as_deref().map(|o| ("organo", o)));
        pares.extend(f.asunto.as_deref().map(|a| ("asunto", a)));
    }
    pares.push(("oidc", dice));
    let destino = format!("{}?{}", crate::interfaz::RUTA_FIRMAR, consulta(&pares));
    let mut r = (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, destino),
            (header::CACHE_CONTROL, "no-store".to_string()),
            (header::REFERRER_POLICY, "no-referrer".to_string()),
        ],
    )
        .into_response();
    poner_cookie(&mut r, "", 0);
    if let Fin::Entra(token) = fin
        && let Ok(v) = HeaderValue::from_str(&sesion::cookie_de_sesion(&token))
    {
        r.headers_mut().append(header::SET_COOKIE, v);
    }
    r
}

async fn terminar<A: Almacen, S>(estado: &Estado<A, S>, flujo: &Flujo, uri: &Uri, ahora: i64) -> Result<Fin, String> {
    let proveedor = estado.oidc.as_ref().ok_or("sin proveedor")?;
    let url = reqwest::Url::parse(&format!("http://localhost/?{}", uri.query().unwrap_or("")))
        .map_err(|_| "la vuelta no se entiende")?;
    let dato = |k: &str| url.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned());
    let estado_vuelto = dato("state").unwrap_or_default();
    if constant_time::verify_slices_are_equal(estado_vuelto.as_bytes(), flujo.estado.as_bytes()).is_err() {
        return Err("el state no es el de esta entrada".into());
    }
    // RFC 9207: si el proveedor dice quién es en la vuelta, tiene que ser él.
    if dato("iss").is_some_and(|i| i != proveedor.config.emisor) {
        return Err("la vuelta es de otro emisor".into());
    }
    if let Some(e) = dato("error") {
        if e == "access_denied" {
            return Ok(Fin::Cancelada);
        }
        // El código de error lo escribe otro: solo se copia si es uno normal.
        let limpio = e.len() <= 60 && e.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
        return Err(format!(
            "el proveedor responde {}",
            if limpio { e.as_str() } else { "un error" }
        ));
    }
    let codigo = dato("code").ok_or("la vuelta no trae el código")?;
    let cuenta = proveedor.cuenta_de(&codigo, flujo, ahora).await?;
    if let Some(credencial) = &flujo.enlaza {
        if !conocida(estado, credencial).await? {
            return Err("la passkey que se enlazaba ya no vale".into());
        }
        estado
            .almacen
            .enlazar_cuenta(&cuenta, &credencial.texto())
            .await
            .map_err(|e| e.to_string())?;
        return Ok(Fin::Enlazada);
    }
    let enlazada = estado
        .almacen
        .credencial_de_cuenta(&cuenta)
        .await
        .map_err(|e| e.to_string())?;
    let Some(credencial) = enlazada.as_deref().and_then(Credencial::de_texto) else {
        return Ok(Fin::SinEnlazar);
    };
    if !conocida(estado, &credencial).await? {
        return Ok(Fin::SinEnlazar);
    }
    let token = estado.sesiones.abrir(Identidad::Oidc { credencial, cuenta }, ahora)?;
    Ok(Fin::Entra(token))
}

async fn conocida<A: Almacen, S>(estado: &Estado<A, S>, credencial: &Credencial) -> Result<bool, String> {
    sesion::conocida(estado, credencial).await.map_err(|r| r.to_string())
}

/// Borra los enlaces de las passkeys que la instancia ya no conoce: las dadas
/// de baja y las de quien ya no está. Lo llama una tarea cada hora. Devuelve
/// cuántos ha borrado.
pub async fn limpiar_cuentas<A: Almacen, S>(estado: &Estado<A, S>) -> usize {
    let enlazadas = match estado.almacen.credenciales_enlazadas().await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("votaciones-servidor: cuentas enlazadas: {e}");
            return 0;
        }
    };
    let mut borradas = 0;
    for credencial in enlazadas {
        let sigue = match Credencial::de_texto(&credencial) {
            Some(c) => conocida(estado, &c).await,
            None => Ok(false),
        };
        match sigue {
            Ok(true) => {}
            Ok(false) => match estado.almacen.desenlazar_cuenta(&credencial).await {
                Ok(true) => borradas += 1,
                Ok(false) => {}
                Err(e) => eprintln!("votaciones-servidor: cuentas enlazadas: {e}"),
            },
            Err(e) => eprintln!("votaciones-servidor: cuentas enlazadas: {e}"),
        }
    }
    borradas
}
