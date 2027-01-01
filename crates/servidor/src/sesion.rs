//! El inicio de sesión y los permisos de cada ruta (R10, D34).
//!
//! **Entrar con passkey.** `POST /v1/sesion/reto` da un nonce de 32 bytes, de
//! un solo uso, que caduca a los 5 minutos. El nonce lleva su caducidad y un
//! HMAC con una clave aleatoria que solo está en memoria (D62): pedirlo no
//! guarda nada, y nadie puede llenar la memoria ni dejar a los demás sin
//! entrar pidiendo retos. Se apunta como gastado solo cuando una passkey que
//! la instancia conoce entra con él. La página firma con la passkey el
//! reto `H("votaciones/v1/sesion", nonce)`, que no es nunca la huella de un
//! acto (A14), y lo envía a `POST /v1/sesion` con la aserción. Entra una
//! credencial que está en `operadores`, en la composición de un órgano o en el
//! borrador de la constitución de un órgano sin constituir. También, solo para
//! sus asuntos abiertos, la de quien salió del órgano y sigue en su censo (D42)
//! y la de un votante invitado (D72).
//!
//! **La sesión** es un token aleatorio de 32 bytes en una cookie `HttpOnly`,
//! `Secure` y `SameSite=Strict`. El servidor guarda en memoria su SHA-256, la
//! identidad y la caducidad, a las 8 horas: no deja en la base de datos un
//! registro de accesos (R17). Al reiniciar, hay que volver a entrar.
//! `GET /v1/sesion` dice quién es y de qué órganos; `DELETE /v1/sesion` sale.
//!
//! **Entrar con la cuenta de la organización** (D66), si la instancia lo tiene:
//! está en [`crate::oidc`]. La sesión lleva la passkey que el miembro enlazó, y
//! sus permisos son los de ella, menos lo que se hace sin una firma, que pide la
//! passkey ([`Quien::exigir_passkey`]).
//!
//! **Los permisos** se calculan en cada petición con el registro, no se guardan
//! en la sesión: quien opera no tiene los permisos de un miembro sin colar una
//! credencial, y eso se ve (A6).

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use aws_lc_rs::{constant_time, hmac};

use axum::Json;
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use p256::pkcs8::DecodePublicKey as _;
use serde_json::{Value, json};
use votaciones_registro::firmas::{Instancia, verificar_asercion};
use votaciones_registro::formato::{b64u, de_b64u, reto_de_sesion, sha256};

use crate::aceptar::Rechazo;
use crate::almacen::{Almacen, Error};
use crate::api::{Estado, error, rechazo};
use crate::registro_organo;
use crate::sellador::Sellador;

/// Cuánto vale un reto: 5 minutos.
pub const RETO_SEGUNDOS: i64 = 5 * 60;
/// Cuánto dura una sesión: 8 horas.
pub const SESION_SEGUNDOS: i64 = 8 * 60 * 60;
/// El nombre de la cookie de la sesión.
pub const COOKIE: &str = "votaciones_sesion";

/// Una credencial WebAuthn con la que se entra: su `id` y su clave pública. El
/// `id` solo no dice de quién es: lo escribe quien la da de alta, y puede haber
/// otra con el mismo `id` y otra clave, en el mismo órgano o en otro de la
/// instancia.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credencial {
    id: String,
    /// Los bytes de la clave, no el texto de `clave_publica`: una clave P-256
    /// tiene más de un SPKI válido (el punto, comprimido o sin comprimir), y
    /// escrita de otra forma sigue siendo la misma. En base64url, sin puntos.
    clave: String,
}

impl Credencial {
    /// La de una composición, un censo o la configuración. `None` si no es una
    /// passkey con una clave que se pueda leer: con ella no entra nadie.
    pub fn de(credencial: &Value) -> Option<Credencial> {
        let campo = |k: &str| credencial.get(k).and_then(Value::as_str);
        let id = campo("id")?.to_string();
        let spki = de_b64u(campo("clave_publica")?)?;
        let clave = if let Ok(k) = p256::ecdsa::VerifyingKey::from_public_key_der(&spki) {
            b64u(k.to_sec1_point(false).as_bytes())
        } else {
            b64u(ed25519_dalek::VerifyingKey::from_public_key_der(&spki).ok()?.as_bytes())
        };
        Some(Credencial { id, clave })
    }

    /// Si es la de este JSON.
    pub(crate) fn es(&self, credencial: &Value) -> bool {
        credencial.get("id").and_then(Value::as_str) == Some(&self.id)
            && Credencial::de(credencial).as_ref() == Some(self)
    }

    /// Si comparte el `id` o la clave con otra: en un mismo órgano, no se sabría
    /// de quién es.
    pub(crate) fn choca_con(&self, otra: &Credencial) -> bool {
        self.id == otra.id || self.clave == otra.clave
    }

    /// En un texto, para la base de datos y la cookie de OIDC (D66).
    pub(crate) fn texto(&self) -> String {
        format!("{}.{}", self.id, self.clave)
    }

    /// La de [`Credencial::texto`]. El `id` puede llevar puntos; la clave, no.
    pub(crate) fn de_texto(texto: &str) -> Option<Credencial> {
        let (id, clave) = texto.rsplit_once('.')?;
        Some(Credencial {
            id: id.to_string(),
            clave: clave.to_string(),
        })
    }
}

/// Quién ha entrado (D34, D66).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identidad {
    /// La credencial WebAuthn con la que entró.
    Passkey(Credencial),
    /// Con la cuenta de la organización, por OIDC (D66).
    Oidc {
        /// La credencial WebAuthn que el miembro enlazó a su cuenta: de ella
        /// salen sus permisos.
        credencial: Credencial,
        /// La cuenta, como la guarda el almacén.
        cuenta: String,
    },
}

impl Identidad {
    /// La credencial de la que salen los permisos.
    pub(crate) fn credencial(&self) -> &Credencial {
        match self {
            Identidad::Passkey(credencial) => credencial,
            Identidad::Oidc { credencial, .. } => credencial,
        }
    }
}

#[derive(Debug, Clone)]
struct Sesion {
    identidad: Identidad,
    caduca: i64,
}

/// Los retos gastados y las sesiones vivas, en memoria (D34, D62).
pub struct Sesiones {
    /// La clave del HMAC de los retos: aleatoria, de este proceso. Sin fuente
    /// de azar no hay clave, y nadie entra.
    clave_retos: Result<hmac::Key, &'static str>,
    /// Los retos con los que ya ha entrado alguien, hasta que caducan.
    gastados: Mutex<HashMap<[u8; 32], i64>>,
    sesiones: Mutex<HashMap<[u8; 32], Sesion>>,
}

impl Default for Sesiones {
    fn default() -> Sesiones {
        Sesiones {
            clave_retos: aleatorio().map(|azar| hmac::Key::new(hmac::HMAC_SHA256, &azar)),
            gastados: Mutex::default(),
            sesiones: Mutex::default(),
        }
    }
}

impl std::fmt::Debug for Sesiones {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sesiones").finish_non_exhaustive()
    }
}

/// Lo que va en un reto antes del HMAC: la caducidad (8 bytes) y 8 de azar.
const RETO_DATOS: usize = 16;

impl Sesiones {
    /// Un reto nuevo (D62): la caducidad en segundos Unix (big-endian), 8
    /// bytes de azar y los 16 primeros del HMAC-SHA256 de lo anterior. No se
    /// guarda nada.
    fn reto_nuevo(&self, ahora: i64) -> Result<[u8; 32], &'static str> {
        let clave = self.clave_retos.as_ref().map_err(|e| *e)?;
        let azar = aleatorio()?;
        let mut nonce = [0u8; 32];
        nonce[..8].copy_from_slice(&(ahora + RETO_SEGUNDOS).to_be_bytes());
        nonce[8..RETO_DATOS].copy_from_slice(&azar[..8]);
        let mac = hmac::sign(clave, &nonce[..RETO_DATOS]);
        nonce[RETO_DATOS..].copy_from_slice(&mac.as_ref()[..32 - RETO_DATOS]);
        Ok(nonce)
    }

    /// Si el reto lo dio esta instancia y no ha caducado. No dice si ya se
    /// ha usado: eso lo dice [`Sesiones::gastar_reto`], con la aserción
    /// comprobada.
    fn reto_vale(&self, nonce: &[u8], ahora: i64) -> bool {
        let (Ok(nonce), Ok(clave)) = (<[u8; 32]>::try_from(nonce), self.clave_retos.as_ref()) else {
            return false;
        };
        let mac = hmac::sign(clave, &nonce[..RETO_DATOS]);
        if constant_time::verify_slices_are_equal(&mac.as_ref()[..32 - RETO_DATOS], &nonce[RETO_DATOS..]).is_err() {
            return false;
        }
        let mut caduca = [0u8; 8];
        caduca.copy_from_slice(&nonce[..8]);
        let caduca = i64::from_be_bytes(caduca);
        caduca > ahora && caduca <= ahora + RETO_SEGUNDOS
    }

    /// Gasta un reto que vale, después de comprobar la aserción: vale una sola
    /// vez. Una aserción que no vale no lo gasta, y así solo una passkey que
    /// la instancia conoce apunta algo en memoria.
    fn gastar_reto(&self, nonce: &[u8], ahora: i64) -> bool {
        let Ok(clave) = <[u8; 32]>::try_from(nonce) else {
            return false;
        };
        let Ok(mut gastados) = self.gastados.lock() else {
            return false;
        };
        gastados.retain(|_, caduca| *caduca > ahora);
        if gastados.contains_key(&clave) {
            return false;
        }
        gastados.insert(clave, ahora + RETO_SEGUNDOS);
        true
    }

    /// Abre una sesión para una identidad ya comprobada y da su token, el
    /// valor de la cookie. Lo usan `POST /v1/sesion`, después de comprobar la
    /// aserción, y las pruebas que no prueban la entrada.
    pub fn abrir(&self, identidad: Identidad, ahora: i64) -> Result<String, &'static str> {
        let token = aleatorio()?;
        let mut sesiones = self.sesiones.lock().map_err(|_| "cerrojo envenenado")?;
        sesiones.retain(|_, s| s.caduca > ahora);
        sesiones.insert(
            sha256(&token),
            Sesion {
                identidad,
                caduca: ahora + SESION_SEGUNDOS,
            },
        );
        Ok(b64u(&token))
    }

    fn de(&self, token: &str, ahora: i64) -> Option<Identidad> {
        let token = de_b64u(token)?;
        let sesiones = self.sesiones.lock().ok()?;
        sesiones
            .get(&sha256(&token))
            .filter(|s| s.caduca > ahora)
            .map(|s| s.identidad.clone())
    }

    /// El HMAC de los datos del flujo de OIDC (D66). El prefijo lo separa del
    /// de los retos, que va con la misma clave.
    pub(crate) fn sellar_flujo(&self, datos: &[u8]) -> Result<[u8; 32], &'static str> {
        let clave = self.clave_retos.as_ref().map_err(|e| *e)?;
        let mac = hmac::sign(clave, &[b"votaciones/v1/oidc\0", datos].concat());
        <[u8; 32]>::try_from(mac.as_ref()).map_err(|_| "HMAC de otro tamaño")
    }

    fn cerrar(&self, token: &str) {
        if let (Some(token), Ok(mut sesiones)) = (de_b64u(token), self.sesiones.lock()) {
            sesiones.remove(&sha256(&token));
        }
    }
}

pub(crate) fn aleatorio() -> Result<[u8; 32], &'static str> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|_| "sin fuente de azar")?;
    Ok(b)
}

/// El token de la cookie de la sesión, si la petición la trae.
fn token_de(cabeceras: &HeaderMap) -> Option<String> {
    cookie(cabeceras, COOKIE)
}

/// La cookie que abre una sesión con este token.
pub(crate) fn cookie_de_sesion(token: &str) -> String {
    format!("{COOKIE}={token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={SESION_SEGUNDOS}")
}

/// El valor de una cookie de la petición.
pub(crate) fn cookie(cabeceras: &HeaderMap, cual: &str) -> Option<String> {
    cabeceras
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|par| par.trim().split_once('='))
        .find(|(nombre, _)| *nombre == cual)
        .map(|(_, valor)| valor.to_string())
}

/// Una petición que escribe y trae `Origin` tiene que traer el de la instancia:
/// otro sitio no envía peticiones con la cookie del miembro (D34).
pub(crate) fn origen_ajeno(metodo: &Method, cabeceras: &HeaderMap, origen: &str) -> bool {
    if matches!(*metodo, Method::GET | Method::HEAD) {
        return false;
    }
    cabeceras
        .get(header::ORIGIN)
        .is_some_and(|o| o.to_str().map_or(true, |o| o != origen))
}

/// Quién hace la petición: la identidad de su sesión, si tiene una viva.
/// Rechaza con 403 una petición que escribe desde otro origen.
pub struct Quien(pub Option<Identidad>);

impl<A: Almacen + 'static, S: Sellador + 'static> FromRequestParts<Arc<Estado<A, S>>> for Quien {
    type Rejection = Response;

    async fn from_request_parts(partes: &mut Parts, estado: &Arc<Estado<A, S>>) -> Result<Self, Self::Rejection> {
        if origen_ajeno(&partes.method, &partes.headers, &estado.config.instancia.origen) {
            return Err(error(
                StatusCode::FORBIDDEN,
                "sin permiso: la petición viene de otro sitio",
            ));
        }
        let Some(token) = token_de(&partes.headers) else {
            return Ok(Quien(None));
        };
        let ahora = (estado.reloj)().map_err(|e| crate::api::interno(&e.to_string()))?;
        let identidad = estado.sesiones.de(&token, ahora);
        // Con la cuenta (D66), el enlace tiene que seguir siendo el mismo en
        // cada petición: al quitarlo o cambiarlo, la sesión deja de valer.
        if let Some(Identidad::Oidc { credencial, cuenta }) = &identidad {
            let enlazada = estado
                .almacen
                .credencial_de_cuenta(cuenta)
                .await
                .map_err(|e| rechazo(&e.into()))?;
            if enlazada != Some(credencial.texto()) {
                return Ok(Quien(None));
            }
        }
        Ok(Quien(identidad))
    }
}

impl Quien {
    /// La identidad, o 401 si no hay sesión.
    pub fn exigir(self) -> Result<Identidad, Response> {
        self.0
            .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "sin sesión: entra con tu passkey"))
    }

    /// La identidad, si ha entrado con su passkey. Lo pide todo lo que la
    /// instancia hace sin un acto firmado (D66): con la cuenta de la
    /// organización, quien administra el proveedor podría hacerlo por otro.
    pub fn exigir_passkey(self) -> Result<Identidad, Response> {
        match self.exigir()? {
            id @ Identidad::Passkey(_) => Ok(id),
            Identidad::Oidc { .. } => Err(prohibido(
                "para esto hay que entrar con la passkey; con la cuenta de la organización se lee y se envían actos firmados",
            )),
        }
    }
}

pub(crate) fn prohibido(mensaje: &str) -> Response {
    error(StatusCode::FORBIDDEN, &format!("sin permiso: {mensaje}"))
}

/// El miembro con esta credencial en una composición o un censo.
fn miembro_con(lista: &Value, credencial: &Credencial) -> Option<String> {
    lista.as_array()?.iter().find_map(|m| {
        let suya = m.get("credenciales")?.as_array()?.iter().any(|c| credencial.es(c));
        suya.then(|| m.get("miembro")?.as_str().map(str::to_string)).flatten()
    })
}

/// Las credenciales con este `id` en una composición o un censo.
fn credenciales_con_id(lista: &Value, id: &str) -> Vec<Value> {
    lista
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m.get("credenciales").and_then(Value::as_array))
        .flatten()
        .filter(|c| c.get("id").and_then(Value::as_str) == Some(id))
        .cloned()
        .collect()
}

/// La composición del órgano: la del registro o, sin constituir, la del
/// borrador de la constitución. `None` si no hay ninguna.
async fn composicion<A: Almacen>(almacen: &A, organo: &str) -> Result<Option<(Value, bool)>, Rechazo> {
    if let Some(r) = registro_organo::registro(almacen, organo).await? {
        let c = registro_organo::posicion(&r).and_then(|p| p.get("composicion").cloned());
        return Ok(c.map(|c| (c, true)));
    }
    Ok(almacen
        .borrador(organo)
        .await?
        .and_then(|b| b.pointer("/acto/composicion").cloned())
        .map(|c| (c, false)))
}

/// Alguien que no es miembro del órgano y está en algún asunto abierto.
struct DeFuera {
    /// Su seudónimo en esos asuntos.
    miembro: String,
    /// Un votante invitado (D72). Si no, salió del órgano y sigue en el censo
    /// (D42).
    invitado: bool,
    /// Los asuntos abiertos en los que está.
    asuntos: Vec<String>,
}

/// Quién es esta credencial en los asuntos abiertos que citan el registro del
/// órgano, si no es la de un miembro: quien salió y sigue en un censo (D42), o
/// un votante invitado (D72). Ya no está en la composición vigente, o no estuvo
/// nunca, y su credencial no tiene ninguna baja. Una persona puede estar con
/// más de un seudónimo: uno por cada vez que la han invitado, y el que tuvo como
/// miembro.
async fn de_fuera<A: Almacen>(almacen: &A, organo: &str, credencial: &Credencial) -> Result<Vec<DeFuera>, Rechazo> {
    let Some(registro) = registro_organo::registro(almacen, organo).await? else {
        return Ok(vec![]);
    };
    let vigente = registro_organo::composicion_vigente(&registro).unwrap_or(Value::Null);
    if miembro_con(&vigente, credencial).is_some() || registro_organo::dada_de_baja(&registro, credencial) {
        return Ok(vec![]);
    }
    let sigue: Vec<&str> = vigente
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m.get("miembro").and_then(Value::as_str))
        .collect();
    let mut encontrados: Vec<DeFuera> = Vec::new();
    for asunto in registro_organo::asuntos_abiertos(&registro) {
        let exportacion = match almacen.exportar(organo, Some(&asunto)).await {
            Ok(e) => e,
            Err(Error::NoExiste(_)) => continue,
            Err(e) => return Err(e.into()),
        };
        if !registro_organo::cita_el_registro(&exportacion) {
            continue;
        }
        let censo = registro_organo::censo_del_asunto(&exportacion).unwrap_or(Value::Null);
        let salio = miembro_con(&censo, credencial).filter(|m| !sigue.contains(&m.as_str()));
        let invitado = miembro_con(&registro_organo::invitados_del_asunto(&exportacion), credencial);
        for (miembro, invitado) in [(salio, false), (invitado, true)] {
            let Some(miembro) = miembro else {
                continue;
            };
            match encontrados
                .iter_mut()
                .find(|d| d.miembro == miembro && d.invitado == invitado)
            {
                Some(d) => d.asuntos.push(asunto.clone()),
                None => encontrados.push(DeFuera {
                    miembro,
                    invitado,
                    asuntos: vec![asunto.clone()],
                }),
            }
        }
    }
    Ok(encontrados)
}

/// El miembro del órgano que entró con esta identidad, si lo es.
pub async fn miembro_del_organo<A: Almacen>(
    almacen: &A,
    organo: &str,
    identidad: &Identidad,
) -> Result<Option<String>, Rechazo> {
    Ok(composicion(almacen, organo)
        .await?
        .and_then(|(c, _)| miembro_con(&c, identidad.credencial())))
}

/// Si quien entró opera la instancia.
pub fn es_operador<A, S>(estado: &Estado<A, S>, identidad: &Identidad) -> bool {
    estado.config.operador(identidad.credencial()).is_some()
}

fn existe<A, S>(estado: &Estado<A, S>, organo: &str) -> Result<(), Response> {
    if estado.config.organos.iter().any(|o| o.id == organo) {
        Ok(())
    } else {
        Err(error(StatusCode::NOT_FOUND, &format!("no existe: el órgano {organo}")))
    }
}

/// Quien opera la instancia, con su passkey: sube el borrador de la
/// constitución y envía la propuesta, que no llevan firma.
pub fn exigir_operador<A, S>(estado: &Estado<A, S>, quien: Quien) -> Result<(), Response> {
    let id = quien.exigir_passkey()?;
    if es_operador(estado, &id) {
        Ok(())
    } else {
        Err(prohibido("solo quien opera la instancia"))
    }
}

/// Un miembro del órgano: de su composición o, sin constituir, del borrador.
pub async fn exigir_miembro<A: Almacen, S>(estado: &Estado<A, S>, quien: Quien, organo: &str) -> Result<(), Response> {
    let id = quien.exigir()?;
    existe(estado, organo)?;
    match miembro_del_organo(&estado.almacen, organo, &id).await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(prohibido(&format!("solo los miembros del órgano {organo}"))),
        Err(r) => Err(rechazo(&r)),
    }
}

/// Los seudónimos de quien ha entrado, si es miembro del órgano o si está en un
/// asunto abierto, porque salió y sigue en su censo (D42) o como votante
/// invitado (D72): los que reciben avisos (D65). Un miembro tiene uno; quien no
/// lo es puede estar con más de uno, en asuntos distintos.
pub async fn exigir_participante<A: Almacen, S>(
    estado: &Estado<A, S>,
    quien: Quien,
    organo: &str,
) -> Result<Vec<String>, Response> {
    let id = quien.exigir()?;
    existe(estado, organo)?;
    if let Some(m) = miembro_del_organo(&estado.almacen, organo, &id)
        .await
        .map_err(|r| rechazo(&r))?
    {
        return Ok(vec![m]);
    }
    let suyos: BTreeSet<String> = de_fuera(&estado.almacen, organo, id.credencial())
        .await
        .map_err(|r| rechazo(&r))?
        .into_iter()
        .map(|d| d.miembro)
        .collect();
    if suyos.is_empty() {
        return Err(prohibido(&format!("solo los miembros del órgano {organo}")));
    }
    Ok(suyos.into_iter().collect())
}

/// Como [`exigir_participante`], con su passkey: cambia algo sin firmarlo.
pub async fn exigir_participante_con_passkey<A: Almacen, S>(
    estado: &Estado<A, S>,
    quien: Quien,
    organo: &str,
) -> Result<Vec<String>, Response> {
    let id = quien.exigir_passkey()?;
    exigir_participante(estado, Quien(Some(id)), organo).await
}

/// Lo que lee del órgano quien ha entrado.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Lectura {
    /// Todo: quien opera, los miembros y quien salió y sigue en un asunto
    /// abierto (D42).
    Entera,
    /// Las reglas, sin su registro ni su composición: un votante invitado en un
    /// asunto abierto (D72).
    SinElRegistro,
}

/// Qué lee del órgano quien ha entrado, o 401 o 403 si no lee nada.
pub async fn lectura_del_organo<A: Almacen, S>(
    estado: &Estado<A, S>,
    quien: Quien,
    organo: &str,
) -> Result<Lectura, Response> {
    let id = quien.exigir()?;
    existe(estado, organo)?;
    if es_operador(estado, &id) {
        return Ok(Lectura::Entera);
    }
    let miembro = miembro_del_organo(&estado.almacen, organo, &id).await;
    if miembro.map_err(|r| rechazo(&r))?.is_some() {
        return Ok(Lectura::Entera);
    }
    let suyos = de_fuera(&estado.almacen, organo, id.credencial())
        .await
        .map_err(|r| rechazo(&r))?;
    // Quien salió y sigue en un asunto abierto lee el órgano, para sus reglas (D42).
    if suyos.iter().any(|d| !d.invitado) {
        Ok(Lectura::Entera)
    } else if suyos.is_empty() {
        Err(solo_miembros_y_quien_opera(organo))
    } else {
        Ok(Lectura::SinElRegistro)
    }
}

fn solo_miembros_y_quien_opera(organo: &str) -> Response {
    prohibido(&format!(
        "solo los miembros del órgano {organo} y quien opera la instancia"
    ))
}

/// Quien lee el registro del órgano: los de [`Lectura::Entera`].
pub async fn exigir_lector_del_organo<A: Almacen, S>(
    estado: &Estado<A, S>,
    quien: Quien,
    organo: &str,
) -> Result<(), Response> {
    match lectura_del_organo(estado, quien, organo).await? {
        Lectura::Entera => Ok(()),
        Lectura::SinElRegistro => Err(solo_miembros_y_quien_opera(organo)),
    }
}

/// Los asuntos del órgano que lista quien ha entrado (D64): `None` son todos,
/// para quien opera y los miembros; quien salió (D42) o es un votante invitado
/// (D72), solo los asuntos abiertos en los que está, los que ya puede leer. A
/// los demás, 403.
pub async fn asuntos_que_lee<A: Almacen, S>(
    estado: &Estado<A, S>,
    quien: Quien,
    organo: &str,
) -> Result<Option<Vec<String>>, Response> {
    let id = quien.exigir()?;
    existe(estado, organo)?;
    if es_operador(estado, &id) {
        return Ok(None);
    }
    match miembro_del_organo(&estado.almacen, organo, &id).await {
        Ok(Some(_)) => Ok(None),
        Ok(None) => match de_fuera(&estado.almacen, organo, id.credencial()).await {
            Ok(d) if d.is_empty() => Err(prohibido(&format!(
                "solo los miembros del órgano {organo} y quien opera la instancia"
            ))),
            Ok(d) => {
                let suyos: BTreeSet<String> = d.into_iter().flat_map(|d| d.asuntos).collect();
                Ok(Some(suyos.into_iter().collect()))
            }
            Err(r) => Err(rechazo(&r)),
        },
        Err(r) => Err(rechazo(&r)),
    }
}

/// Si `identidad` lee el libro de actas del órgano (R15, D47): quien opera,
/// un miembro del órgano o un miembro de un órgano de `acta.lectores` en sus
/// reglas. Un órgano lector cuenta solo si está constituido: su borrador no
/// da permiso.
async fn lee_el_libro<A: Almacen, S>(
    estado: &Estado<A, S>,
    identidad: &Identidad,
    organo: &str,
) -> Result<bool, Rechazo> {
    if es_operador(estado, identidad) {
        return Ok(true);
    }
    if miembro_del_organo(&estado.almacen, organo, identidad).await?.is_some() {
        return Ok(true);
    }
    let lectores = estado
        .config
        .organos
        .iter()
        .find(|o| o.id == organo)
        .map(|o| o.reglas.acta.lectores.clone())
        .unwrap_or_default();
    for lector in &lectores {
        if let Some((c, true)) = composicion(&estado.almacen, lector).await?
            && miembro_con(&c, identidad.credencial()).is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Quien lee el libro de actas del órgano (`lee_el_libro`), o 401 o 403.
pub async fn exigir_lector_del_libro<A: Almacen, S>(
    estado: &Estado<A, S>,
    quien: Quien,
    organo: &str,
) -> Result<(), Response> {
    let id = quien.exigir()?;
    existe(estado, organo)?;
    if lee_el_libro(estado, &id, organo).await.map_err(|r| rechazo(&r))? {
        return Ok(());
    }
    Err(prohibido(&format!(
        "solo los miembros del órgano {organo}, los de los órganos que leen su libro de actas y quien opera la instancia"
    )))
}

/// Un miembro del órgano o del censo del asunto: envía un acto.
pub async fn exigir_miembro_del_asunto<A: Almacen, S>(
    estado: &Estado<A, S>,
    quien: Quien,
    organo: &str,
    asunto: &str,
) -> Result<(), Response> {
    let id = quien.exigir()?;
    existe(estado, organo)?;
    if del_organo_o_del_asunto(estado, &id, organo, asunto).await? {
        Ok(())
    } else {
        Err(prohibido(&format!("solo los miembros del órgano {organo}")))
    }
}

/// Un miembro del órgano, del censo del asunto o quien opera: leen el asunto.
pub async fn exigir_lector_del_asunto<A: Almacen, S>(
    estado: &Estado<A, S>,
    quien: Quien,
    organo: &str,
    asunto: &str,
) -> Result<(), Response> {
    let id = quien.exigir()?;
    existe(estado, organo)?;
    if es_operador(estado, &id) || del_organo_o_del_asunto(estado, &id, organo, asunto).await? {
        Ok(())
    } else {
        Err(prohibido(&format!(
            "solo los miembros del órgano {organo} y quien opera la instancia"
        )))
    }
}

async fn del_organo_o_del_asunto<A: Almacen, S>(
    estado: &Estado<A, S>,
    id: &Identidad,
    organo: &str,
    asunto: &str,
) -> Result<bool, Response> {
    match miembro_del_organo(&estado.almacen, organo, id).await {
        Ok(Some(_)) => return Ok(true),
        Ok(None) => {}
        Err(r) => return Err(rechazo(&r)),
    }
    // El censo del asunto vale solo si el asunto no cita el registro del
    // órgano. Si lo cita, las credenciales son las de la composición vigente:
    // una dada de baja sigue en el censo, pero ya no entra (D37). Quien salió
    // del órgano sigue en los asuntos abiertos en cuyo censo está (D42), y un
    // votante invitado, en los que lo llevan (D72).
    let exportacion = match estado.almacen.exportar(organo, Some(asunto)).await {
        Ok(e) => e,
        Err(Error::NoExiste(_)) => return Ok(false),
        Err(e) => return Err(rechazo(&Rechazo::from(e))),
    };
    if registro_organo::cita_el_registro(&exportacion) {
        return match de_fuera(&estado.almacen, organo, id.credencial()).await {
            Ok(d) => Ok(d.iter().flat_map(|d| &d.asuntos).any(|a| a == asunto)),
            Err(r) => Err(rechazo(&r)),
        };
    }
    let censo = exportacion.pointer("/entradas/0/contenido/acto/censo");
    Ok(censo.is_some_and(|c| miembro_con(c, id.credencial()).is_some()))
}

/// Quien firmó la última convocatoria del asunto: abre y cierra la votación en
/// sesión (D34). Las reglas dicen qué cargo convoca; el producto no fija
/// ninguno. Con su passkey: abrir y cerrar no llevan firma.
pub async fn exigir_convocante<A: Almacen, S>(
    estado: &Estado<A, S>,
    quien: Quien,
    organo: &str,
    asunto: &str,
) -> Result<(), Response> {
    let id = quien.exigir_passkey()?;
    existe(estado, organo)?;
    let exportacion = match estado.almacen.exportar(organo, Some(asunto)).await {
        Ok(e) => e,
        Err(e) => return Err(rechazo(&Rechazo::from(e))),
    };
    let entradas = exportacion.get("entradas").and_then(Value::as_array);
    let convocante = entradas
        .into_iter()
        .flatten()
        .rfind(|e| e.pointer("/cabecera/tipo").and_then(Value::as_str) == Some("convocatoria"))
        .and_then(|e| e.pointer("/contenido/acto/miembro"))
        .and_then(Value::as_str);
    // Sin convocatoria no hay votación en sesión que abrir ni cerrar: a un
    // miembro, la capa le dice por qué (409).
    let Some(convocante) = convocante else {
        return if del_organo_o_del_asunto(estado, &id, organo, asunto).await? {
            Ok(())
        } else {
            Err(prohibido(&format!("solo los miembros del órgano {organo}")))
        };
    };
    let censo = exportacion.pointer("/entradas/0/contenido/acto/censo").cloned();
    let quien_es = censo.and_then(|c| miembro_con(&c, id.credencial()));
    if quien_es.as_deref() == Some(convocante) {
        Ok(())
    } else {
        Err(prohibido(&format!(
            "la votación en sesión la abre y la cierra quien convocó ({convocante})"
        )))
    }
}

// --- Las rutas de la sesión ------------------------------------------------

/// `POST /v1/sesion/reto`: un nonce para entrar.
pub async fn reto<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    metodo: Method,
    cabeceras: HeaderMap,
) -> Response {
    if origen_ajeno(&metodo, &cabeceras, &estado.config.instancia.origen) {
        return prohibido("la petición viene de otro sitio");
    }
    let ahora = match (estado.reloj)() {
        Ok(s) => s,
        Err(e) => return crate::api::interno(&e.to_string()),
    };
    match estado.sesiones.reto_nuevo(ahora) {
        Ok(nonce) => Json(json!({ "nonce": b64u(&nonce), "caduca_en": RETO_SEGUNDOS })).into_response(),
        Err(m) => crate::api::interno(m),
    }
}

/// Las credenciales vigentes con este `id`: de `operadores`, de la composición
/// de cada órgano o del borrador de su constitución.
async fn vigentes<A: Almacen, S>(estado: &Estado<A, S>, id: &str) -> Result<Vec<Value>, Rechazo> {
    let mut encontradas: Vec<Value> = estado
        .config
        .operadores
        .iter()
        .map(|o| &o.credencial)
        .filter(|c| c.get("id").and_then(Value::as_str) == Some(id))
        .cloned()
        .collect();
    for organo in &estado.config.organos {
        if let Some((c, _)) = composicion(&estado.almacen, &organo.id).await? {
            encontradas.extend(credenciales_con_id(&c, id));
        }
    }
    Ok(encontradas)
}

/// Las credenciales con este `id` de quien no es miembro y está en un asunto
/// abierto: salió y sigue en su censo (D42), o es un votante invitado (D72).
async fn de_los_asuntos<A: Almacen, S>(estado: &Estado<A, S>, id: &str) -> Result<Vec<Value>, Rechazo> {
    let mut encontradas: Vec<Value> = Vec::new();
    for organo in &estado.config.organos {
        let Some(registro) = registro_organo::registro(&estado.almacen, &organo.id).await? else {
            continue;
        };
        for asunto in registro_organo::asuntos_abiertos(&registro) {
            let exportacion = match estado.almacen.exportar(&organo.id, Some(&asunto)).await {
                Ok(e) => e,
                Err(Error::NoExiste(_)) => continue,
                Err(e) => return Err(e.into()),
            };
            let censo = registro_organo::censo_del_asunto(&exportacion).unwrap_or(Value::Null);
            let mut candidatas = credenciales_con_id(&censo, id);
            candidatas.extend(credenciales_con_id(
                &registro_organo::invitados_del_asunto(&exportacion),
                id,
            ));
            for c in candidatas {
                if !encontradas.contains(&c)
                    && let Some(credencial) = Credencial::de(&c)
                    && !de_fuera(&estado.almacen, &organo.id, &credencial).await?.is_empty()
                {
                    encontradas.push(c);
                }
            }
        }
    }
    Ok(encontradas)
}

/// Si la instancia conoce esta credencial: con ella todavía se puede entrar.
pub(crate) async fn conocida<A: Almacen, S>(estado: &Estado<A, S>, credencial: &Credencial) -> Result<bool, Rechazo> {
    if vigentes(estado, &credencial.id).await?.iter().any(|c| credencial.es(c)) {
        return Ok(true);
    }
    for organo in &estado.config.organos {
        if !de_fuera(&estado.almacen, &organo.id, credencial).await?.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Comprueba una aserción de passkey sobre un reto de la sesión, `{nonce,
/// credencial, client_data_json, authenticator_data, firma}`, y gasta el reto.
/// Da la credencial que la ha firmado: puede haber varias con el mismo `id`, y
/// solo es la que tiene la clave de la firma.
pub(crate) async fn comprobar_passkey<A: Almacen, S>(
    estado: &Estado<A, S>,
    cuerpo: &Value,
    ahora: i64,
) -> Result<Credencial, Response> {
    let texto = |k: &str| cuerpo.get(k).and_then(Value::as_str);
    let (Some(nonce), Some(id)) = (texto("nonce").and_then(de_b64u), texto("credencial")) else {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "petición no válida: faltan «nonce» o «credencial»",
        ));
    };
    let reto_no_vale = || {
        error(
            StatusCode::UNAUTHORIZED,
            "no se ha podido entrar: el reto no vale o ha caducado, vuelve a intentarlo",
        )
    };
    if !estado.sesiones.reto_vale(&nonce, ahora) {
        return Err(reto_no_vale());
    }
    let instancia = Instancia {
        origen: &estado.config.instancia.origen,
        rp_id: &estado.config.instancia.rp_id,
    };
    let reto = reto_de_sesion(&nonce);
    let mut fallo = None;
    let mut la_que_firma = |candidatas: Vec<Value>| {
        candidatas.iter().find_map(
            |c| match verificar_asercion(&reto, "el reto de la sesión", cuerpo, c, &instancia) {
                Ok(_) => Credencial::de(c),
                Err(f) => {
                    fallo.get_or_insert(f.0);
                    None
                }
            },
        )
    };
    let mut credencial = la_que_firma(vigentes(estado, id).await.map_err(|r| rechazo(&r))?);
    if credencial.is_none() {
        credencial = la_que_firma(de_los_asuntos(estado, id).await.map_err(|r| rechazo(&r))?);
    }
    let Some(credencial) = credencial else {
        let por = fallo.unwrap_or_else(|| "la instancia no conoce esta passkey".into());
        return Err(error(
            StatusCode::UNAUTHORIZED,
            &format!("no se ha podido entrar: {por}"),
        ));
    };
    if !estado.sesiones.gastar_reto(&nonce, ahora) {
        return Err(reto_no_vale());
    }
    Ok(credencial)
}

/// `POST /v1/sesion`: entrar con una aserción de passkey sobre el reto
/// ([`comprobar_passkey`]).
pub async fn entrar<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    metodo: Method,
    cabeceras: HeaderMap,
    cuerpo: crate::api::Cuerpo,
) -> Response {
    if origen_ajeno(&metodo, &cabeceras, &estado.config.instancia.origen) {
        return prohibido("la petición viene de otro sitio");
    }
    let ahora = match (estado.reloj)() {
        Ok(s) => s,
        Err(e) => return crate::api::interno(&e.to_string()),
    };
    let identidad = match comprobar_passkey(&estado, &cuerpo.0, ahora).await {
        Ok(id) => Identidad::Passkey(id),
        Err(r) => return r,
    };
    let token = match estado.sesiones.abrir(identidad.clone(), ahora) {
        Ok(t) => t,
        Err(m) => return crate::api::interno(m),
    };
    let cookie = cookie_de_sesion(&token);
    let mut respuesta = match quien_es(&estado, &identidad).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => return r,
    };
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        respuesta.headers_mut().insert(header::SET_COOKIE, v);
    }
    respuesta
}

/// Quién es, de qué órganos es miembro y qué libros de actas lee. A quien
/// opera, además, los órganos de la instancia (D64).
async fn quien_es<A: Almacen, S>(estado: &Estado<A, S>, identidad: &Identidad) -> Result<Value, Response> {
    let operador = es_operador(estado, identidad);
    let mut organos = Vec::new();
    // A quien opera, todos los órganos de la instancia, para llegar a ellos
    // desde el inicio de la página que firma (D64), también a los que están
    // sin constituir.
    let mut instancia = Vec::new();
    for o in &estado.config.organos {
        let comp = composicion(&estado.almacen, &o.id).await.map_err(|r| rechazo(&r))?;
        if operador {
            let constituido = matches!(comp, Some((_, true)));
            instancia.push(json!({ "organo": o.id, "constituido": constituido }));
        }
        if let Some((c, constituido)) = comp
            && let Some(m) = miembro_con(&c, identidad.credencial())
        {
            organos.push(json!({ "organo": o.id, "miembro": m, "constituido": constituido }));
        } else {
            // Quien salió (D42) sigue en los asuntos abiertos en cuyo censo
            // está, y un votante invitado (D72), en los que lo llevan: la página
            // que firma se los enseña.
            let suyos = de_fuera(&estado.almacen, &o.id, identidad.credencial())
                .await
                .map_err(|r| rechazo(&r))?;
            for d in suyos {
                let por = if d.invitado { "invitado" } else { "salio" };
                organos.push(json!({
                    "organo": o.id, "miembro": d.miembro, "constituido": true,
                    por: true, "asuntos": d.asuntos,
                }));
            }
        }
    }
    // Los libros de actas que lee (D47): la página los enlaza, también los
    // de otros órganos que la nombran entre sus lectores.
    let mut libros = Vec::new();
    for o in &estado.config.organos {
        if lee_el_libro(estado, identidad, &o.id).await.map_err(|r| rechazo(&r))? {
            libros.push(o.id.clone());
        }
    }
    let mut quien = json!({
        "credencial": identidad.credencial().id,
        "operador": operador,
        "organos": organos,
        "libros": libros,
    });
    if operador {
        quien["instancia"] = json!(instancia);
    }
    // Con qué ha entrado y si su passkey tiene una cuenta enlazada (D66).
    quien["metodo"] = json!(match identidad {
        Identidad::Passkey(_) => "passkey",
        Identidad::Oidc { .. } => "oidc",
    });
    if estado.oidc.is_some() {
        let enlazada = estado
            .almacen
            .credenciales_enlazadas()
            .await
            .map_err(|e| rechazo(&e.into()))?;
        quien["cuenta_enlazada"] = json!(enlazada.contains(&identidad.credencial().texto()));
    }
    Ok(quien)
}

/// `GET /v1/sesion`: quién ha entrado, o 401.
pub async fn sesion<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    quien: Quien,
) -> Response {
    let id = match quien.exigir() {
        Ok(id) => id,
        Err(r) => return r,
    };
    match quien_es(&estado, &id).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => r,
    }
}

/// `DELETE /v1/sesion`: salir.
pub async fn salir<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    _quien: Quien,
    cabeceras: HeaderMap,
) -> Response {
    if let Some(token) = token_de(&cabeceras) {
        estado.sesiones.cerrar(&token);
    }
    let borrar = format!("{COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0");
    let mut r = StatusCode::NO_CONTENT.into_response();
    if let Ok(v) = HeaderValue::from_str(&borrar) {
        r.headers_mut().insert(header::SET_COOKIE, v);
    }
    r
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// D62: pedir retos no guarda nada, así que no hay tope que llenar.
    #[test]
    fn pedir_retos_no_guarda_nada() {
        let s = Sesiones::default();
        for _ in 0..20_000 {
            s.reto_nuevo(1_000).unwrap();
        }
        assert!(s.gastados.lock().unwrap().is_empty());
        let n = s.reto_nuevo(1_000).unwrap();
        assert!(s.reto_vale(&n, 1_000));
    }

    /// Un reto vale solo si lo dio esta instancia, sin cambiar un byte, y
    /// hasta que caduca. Se gasta una sola vez.
    #[test]
    fn el_reto_y_su_hmac() {
        let s = Sesiones::default();
        let n = s.reto_nuevo(1_000).unwrap();
        assert!(s.reto_vale(&n, 1_000 + RETO_SEGUNDOS - 1));
        assert!(!s.reto_vale(&n, 1_000 + RETO_SEGUNDOS));
        for i in [0, 8, 16, 31] {
            let mut otro = n;
            otro[i] ^= 1;
            assert!(!s.reto_vale(&otro, 1_000), "byte {i}");
        }
        assert!(!s.reto_vale(&n[..31], 1_000));
        // El de otro proceso (otra clave) no vale: un reinicio los invalida.
        assert!(!Sesiones::default().reto_vale(&n, 1_000));
        // Una caducidad más lejos de lo que da la instancia no vale, aunque
        // el HMAC cuadre.
        assert!(!s.reto_vale(&n, 1_000 - 1));
        assert!(s.gastar_reto(&n, 1_000));
        assert!(!s.gastar_reto(&n, 1_000));
        // Los gastados se olvidan al caducar.
        s.gastar_reto(&s.reto_nuevo(2_000).unwrap(), 2_000);
        assert_eq!(s.gastados.lock().unwrap().len(), 1);
    }
}
