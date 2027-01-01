//! Lo que hace un miembro de la junta de prueba: firmar sus actos con passkey,
//! enviarlos a la API y leer la exportación y el acta. Llega a la API en
//! memoria, sin abrir un puerto, o por HTTP a un servidor que escucha en local
//! (`tests/instancia_local.rs`). Datos inventados.
//!
//! Cada petición va con la sesión de quien la hace (D34): el autor de un acto o
//! de una firma de la constitución, quien opera para el borrador, la propuesta
//! y las lecturas, y M1, que convoca en las pruebas, para la votación en
//! sesión. Entra con su passkey la primera vez y cuando la sesión caduca.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;
use votaciones_registro::formato::{hash_entrada, sha256_hex};
use votaciones_registro::{Aportado, Informe, verificar_con};
use votaciones_reglas::fecha_rfc3339;
use votaciones_servidor::Config;

use super::passkey::Passkey;

pub const ORGANO: &str = "junta_de_prueba";
/// Quien opera la instancia, como actor de una petición.
pub const OPERADOR: &str = "operador";
/// Quien convoca la sesión en las pruebas.
pub const CONVOCA: &str = "M1";
pub const ASUNTO: &str = "A-7";

/// Cómo llegan las peticiones a la API.
pub enum Transporte {
    /// Las rutas en memoria, sin abrir un puerto.
    Memoria(Router),
    /// Un servidor que escucha en esta dirección.
    Http(SocketAddr),
}

/// Los segundos desde 1970 con los que un miembro fecha sus actos.
pub type Reloj = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Los tres miembros de la junta de prueba y cómo llegan a la API.
pub struct Cliente {
    pub config: Config,
    transporte: Transporte,
    reloj: Reloj,
    miembros: Vec<(&'static str, &'static str, Arc<Passkey>)>,
    /// La passkey con la que firma y entra ahora un miembro, si ya no es la de
    /// la composición (D37): la de un alta.
    actuales: Mutex<HashMap<String, Arc<Passkey>>>,
    /// La passkey de quien opera, en `operadores` de la configuración.
    operador: Arc<Passkey>,
    /// La cookie de la sesión de cada actor.
    cookies: Mutex<HashMap<String, String>>,
    /// Los recibos que ha devuelto la API por cada acto aceptado (D17).
    recibos: Mutex<Vec<Value>>,
}

impl Cliente {
    pub fn nuevo(config: Config, transporte: Transporte, reloj: Reloj) -> Cliente {
        Cliente {
            config,
            transporte,
            reloj,
            miembros: vec![
                ("M1", "presidencia", Arc::new(Passkey::nueva())),
                ("M2", "secretaria", Arc::new(Passkey::nueva())),
                ("M3", "tesoreria", Arc::new(Passkey::nueva())),
            ],
            actuales: Mutex::new(HashMap::new()),
            operador: Arc::new(Passkey::operador()),
            cookies: Mutex::new(HashMap::new()),
            recibos: Mutex::new(Vec::new()),
        }
    }

    /// El mismo cliente hacia otra instancia (la misma, reiniciada): los
    /// mismos miembros con sus passkeys y los recibos que ya tienen, sin
    /// sesiones.
    pub fn hacia(&self, config: Config, transporte: Transporte, reloj: Reloj) -> Cliente {
        Cliente {
            config,
            transporte,
            reloj,
            miembros: self.miembros.clone(),
            actuales: Mutex::new(self.actuales.lock().unwrap().clone()),
            operador: Arc::clone(&self.operador),
            cookies: Mutex::new(HashMap::new()),
            recibos: Mutex::new(self.recibos.lock().unwrap().clone()),
        }
    }

    pub fn ahora(&self) -> i64 {
        (self.reloj)()
    }

    pub fn fecha(&self) -> String {
        fecha_rfc3339(self.ahora()).unwrap()
    }

    fn ruta(&self, final_: &str) -> String {
        format!("/v1/organos/{ORGANO}/asuntos/{ASUNTO}/{final_}")
    }

    /// Una petición tal cual, sin sesión.
    pub async fn pedir(&self, peticion: Request<Body>) -> (StatusCode, Vec<u8>) {
        let (codigo, _, cuerpo) = self.pedir_con_cabeceras(peticion).await;
        (codigo, cuerpo)
    }

    /// Una petición tal cual, con las cabeceras de la respuesta.
    pub async fn pedir_con_cabeceras(&self, peticion: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        match &self.transporte {
            Transporte::Memoria(rutas) => {
                let respuesta = rutas.clone().oneshot(peticion).await.unwrap();
                let codigo = respuesta.status();
                let cabeceras = respuesta.headers().clone();
                let bytes = respuesta.into_body().collect().await.unwrap().to_bytes();
                (codigo, cabeceras, bytes.to_vec())
            }
            Transporte::Http(direccion) => por_http(*direccion, peticion).await,
        }
    }

    /// La passkey de un actor: un miembro o quien opera.
    pub fn passkey_de(&self, actor: &str) -> Arc<Passkey> {
        if actor == OPERADOR {
            Arc::clone(&self.operador)
        } else {
            self.passkey(actor)
        }
    }

    /// Entra con la passkey del actor (D34) y guarda su cookie. `None` si la
    /// instancia no le deja entrar, por ejemplo porque no conoce su passkey.
    pub async fn entrar(&self, actor: &str) -> Option<String> {
        let (codigo, reto) = self.enviar(None, "POST", "/v1/sesion/reto", None).await;
        assert_eq!(codigo, StatusCode::OK, "{reto}");
        let instancia = &self.config.instancia;
        let cuerpo =
            self.passkey_de(actor)
                .entrar(reto["nonce"].as_str().unwrap(), &instancia.origen, &instancia.rp_id);
        let peticion = Request::post("/v1/sesion")
            .header("content-type", "application/json")
            .body(Body::from(cuerpo.to_string()))
            .unwrap();
        let (codigo, cabeceras, _) = self.pedir_con_cabeceras(peticion).await;
        if codigo != StatusCode::OK {
            return None;
        }
        let cookie = cookie_de(&cabeceras)?;
        self.cookies.lock().unwrap().insert(actor.to_string(), cookie.clone());
        Some(cookie)
    }

    /// Una petición como `actor`, con su sesión. Si no tiene, o si la API
    /// responde 401 porque ha caducado, entra con su passkey y la repite.
    pub async fn enviar(
        &self,
        actor: Option<&str>,
        metodo: &str,
        ruta: &str,
        cuerpo: Option<&Value>,
    ) -> (StatusCode, Value) {
        let (codigo, bytes) = self.enviar_bytes(actor, metodo, ruta, cuerpo).await;
        (codigo, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn enviar_bytes(
        &self,
        actor: Option<&str>,
        metodo: &str,
        ruta: &str,
        cuerpo: Option<&Value>,
    ) -> (StatusCode, Vec<u8>) {
        let guardada = actor.and_then(|a| self.cookies.lock().unwrap().get(a).cloned());
        let cookie = match (actor, guardada) {
            (_, Some(c)) => Some(c),
            (Some(a), None) => Box::pin(self.entrar(a)).await,
            (None, None) => None,
        };
        let (codigo, bytes) = self.una_vez(cookie.as_deref(), metodo, ruta, cuerpo).await;
        if codigo != StatusCode::UNAUTHORIZED || actor.is_none() || ruta.starts_with("/v1/sesion") {
            return (codigo, bytes);
        }
        let Some(cookie) = Box::pin(self.entrar(actor.unwrap())).await else {
            return (codigo, bytes);
        };
        self.una_vez(Some(&cookie), metodo, ruta, cuerpo).await
    }

    async fn una_vez(
        &self,
        cookie: Option<&str>,
        metodo: &str,
        ruta: &str,
        cuerpo: Option<&Value>,
    ) -> (StatusCode, Vec<u8>) {
        let mut peticion = Request::builder().method(metodo).uri(ruta);
        if let Some(c) = cookie {
            peticion = peticion.header(header::COOKIE, format!("{}={c}", votaciones_servidor::sesion::COOKIE));
        }
        let peticion = match cuerpo {
            Some(c) => peticion
                .header("content-type", "application/json")
                .body(Body::from(c.to_string()))
                .unwrap(),
            None => peticion.body(Body::empty()).unwrap(),
        };
        self.pedir(peticion).await
    }

    /// Una petición con esta cookie (o ninguna) y esta cabecera `Origin` (o
    /// ninguna), sin entrar ni repetir: para probar la sesión.
    pub async fn pedir_con(
        &self,
        cookie: Option<&str>,
        origen: Option<&str>,
        metodo: &str,
        ruta: &str,
        cuerpo: Option<&Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut peticion = Request::builder().method(metodo).uri(ruta);
        if let Some(c) = cookie {
            peticion = peticion.header(header::COOKIE, format!("{}={c}", votaciones_servidor::sesion::COOKIE));
        }
        if let Some(o) = origen {
            peticion = peticion.header(header::ORIGIN, o);
        }
        let peticion = match cuerpo {
            Some(c) => peticion
                .header("content-type", "application/json")
                .body(Body::from(c.to_string()))
                .unwrap(),
            None => peticion.body(Body::empty()).unwrap(),
        };
        let (codigo, cabeceras, bytes) = self.pedir_con_cabeceras(peticion).await;
        (codigo, cabeceras, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    /// Quién hace cada `POST` al asunto: el autor del acto, quien opera para la
    /// propuesta y quien convoca para la votación en sesión.
    fn actor_de(final_: &str, cuerpo: &Value) -> String {
        match final_ {
            "actos" => cuerpo["acto"]["miembro"].as_str().unwrap_or(OPERADOR).to_string(),
            "propuesta" => OPERADOR.into(),
            _ => CONVOCA.into(),
        }
    }

    pub async fn post(&self, final_: &str, cuerpo: &Value) -> (StatusCode, Value) {
        self.post_como(&Self::actor_de(final_, cuerpo), final_, cuerpo).await
    }

    /// Un `POST` al asunto como este actor.
    pub async fn post_como(&self, actor: &str, final_: &str, cuerpo: &Value) -> (StatusCode, Value) {
        let (codigo, cuerpo) = self.enviar(Some(actor), "POST", &self.ruta(final_), Some(cuerpo)).await;
        if final_ == "actos" && codigo == StatusCode::CREATED {
            assert!(cuerpo["recibo"].is_object(), "acto aceptado sin recibo: {cuerpo}");
            self.recibos.lock().unwrap().push(cuerpo["recibo"].clone());
        }
        (codigo, cuerpo)
    }

    /// El fichero de los recibos del asunto (`votaciones/v1/recibos`): los de
    /// todos los actos aceptados, en orden.
    pub fn recibos(&self) -> Value {
        json!({
            "formato": "votaciones/v1/recibos",
            "organo": ORGANO, "asunto": ASUNTO,
            "recibos": *self.recibos.lock().unwrap(),
        })
    }

    pub async fn exportacion(&self) -> Value {
        let (codigo, cuerpo) = self
            .enviar(Some(OPERADOR), "GET", &self.ruta("exportacion"), None)
            .await;
        assert_eq!(codigo, StatusCode::OK, "{cuerpo}");
        cuerpo
    }

    pub async fn acta(&self) -> (StatusCode, Vec<u8>) {
        self.enviar_bytes(Some(OPERADOR), "GET", &self.ruta("acta"), None).await
    }

    /// Las cabeceras de la exportación, por tipo.
    pub async fn tipos(&self) -> Vec<String> {
        tipos(&self.exportacion().await)
    }

    /// La passkey del miembro en la composición, antes de constituir el órgano.
    pub fn con_passkey_en_la_composicion(&mut self, miembro: &str, passkey: Arc<Passkey>) {
        self.miembros.iter_mut().find(|(m, _, _)| *m == miembro).unwrap().2 = passkey;
    }

    /// La passkey con la que firma y entra ahora un miembro.
    pub fn passkey(&self, miembro: &str) -> Arc<Passkey> {
        if let Some(p) = self.actuales.lock().unwrap().get(miembro) {
            return Arc::clone(p);
        }
        Arc::clone(&self.miembros.iter().find(|(m, _, _)| *m == miembro).unwrap().2)
    }

    /// Desde ahora, el miembro firma y entra con esta passkey, y su sesión de
    /// antes se olvida (D37).
    pub fn usar_passkey(&self, miembro: &str, passkey: Arc<Passkey>) {
        self.actuales.lock().unwrap().insert(miembro.to_string(), passkey);
        self.cookies.lock().unwrap().remove(miembro);
    }

    /// El acto de un alta o una baja de credencial del miembro, con la cabeza
    /// del registro del órgano que se ve ahora. La baja lleva su motivo.
    pub async fn acto_de_credencial(
        &self,
        tipo: &str,
        miembro: &str,
        credencial: Value,
        motivo: Option<&str>,
    ) -> Value {
        let registro = self.registro_del_organo().await.expect("el órgano está constituido");
        let ultima = registro["entradas"].as_array().unwrap().last().unwrap();
        let mut acto = json!({
            "formato": "votaciones/v1/acto",
            "organo": ORGANO, "asunto": null, "tipo": tipo,
            "cabeza": hash_entrada(&ultima["cabecera"]).unwrap(),
            "miembro": miembro, "credencial": credencial,
            "fecha": self.fecha(),
        });
        if let Some(m) = motivo {
            acto["motivo"] = json!(m);
        }
        acto
    }

    /// Un acto del registro del órgano de este tipo, con estos campos, la
    /// cabeza que se ve ahora y la fecha (D42, D43).
    pub async fn acto_del_registro(&self, tipo: &str, campos: Value) -> Value {
        let registro = self.registro_del_organo().await.expect("el órgano está constituido");
        let ultima = registro["entradas"].as_array().unwrap().last().unwrap();
        let mut acto = json!({
            "formato": "votaciones/v1/acto",
            "organo": ORGANO, "asunto": null, "tipo": tipo,
            "cabeza": hash_entrada(&ultima["cabecera"]).unwrap(),
        });
        for (k, v) in campos.as_object().unwrap() {
            acto[k] = v.clone();
        }
        acto["fecha"] = json!(self.fecha());
        acto
    }

    /// Envía un acto firmado del registro del órgano (`{acto, firmas}`) por
    /// `POST …/registro`, como este actor.
    pub async fn enviar_al_registro(&self, actor: &str, acto: &Value, firmas: &[Value]) -> (StatusCode, Value) {
        self.al_organo_como(
            actor,
            "POST",
            "registro",
            Some(&json!({ "acto": acto, "firmas": firmas })),
        )
        .await
    }

    /// La firma de un miembro sobre un acto, con esta passkey: `{miembro, firma}`.
    pub fn firma_con(&self, miembro: &str, passkey: &Passkey, acto: &Value) -> Value {
        let instancia = &self.config.instancia;
        json!({ "miembro": miembro, "firma": passkey.firmar(acto, &instancia.origen, &instancia.rp_id) })
    }

    /// Envía un alta o una baja de credencial (`{acto, firmas}`) como este actor.
    pub async fn enviar_credencial(&self, actor: &str, acto: &Value, firmas: &[Value]) -> (StatusCode, Value) {
        self.al_organo_como(
            actor,
            "POST",
            "credenciales",
            Some(&json!({ "acto": acto, "firmas": firmas })),
        )
        .await
    }

    /// El código con el que responde `POST /v1/sesion` a esta passkey.
    pub async fn entrar_con(&self, passkey: &Passkey) -> StatusCode {
        let (codigo, reto) = self.enviar(None, "POST", "/v1/sesion/reto", None).await;
        assert_eq!(codigo, StatusCode::OK, "{reto}");
        let instancia = &self.config.instancia;
        let cuerpo = passkey.entrar(reto["nonce"].as_str().unwrap(), &instancia.origen, &instancia.rp_id);
        let peticion = Request::post("/v1/sesion")
            .header("content-type", "application/json")
            .body(Body::from(cuerpo.to_string()))
            .unwrap();
        self.pedir(peticion).await.0
    }

    fn firmado(&self, acto: Value) -> Value {
        let miembro = acto["miembro"].as_str().unwrap();
        let instancia = &self.config.instancia;
        let firma = self.passkey(miembro).firmar(&acto, &instancia.origen, &instancia.rp_id);
        json!({ "acto": acto, "firma": firma })
    }

    /// Una petición a las rutas del órgano: `/v1/organos/{ORGANO}/{final_}`.
    /// La firma de la constitución la envía el miembro que firma; lo demás,
    /// quien opera.
    pub async fn al_organo(&self, metodo: &str, final_: &str, cuerpo: Option<&Value>) -> (StatusCode, Value) {
        let actor = match (final_, cuerpo) {
            // La envía quien firma; si no es de la junta de prueba, M1.
            ("constitucion/firmas", Some(c)) => c["miembro"]
                .as_str()
                .filter(|m| self.miembros.iter().any(|(x, _, _)| x == m))
                .unwrap_or("M1")
                .to_string(),
            _ => OPERADOR.to_string(),
        };
        self.al_organo_como(&actor, metodo, final_, cuerpo).await
    }

    /// Como [`Cliente::al_organo`], como este actor.
    pub async fn al_organo_como(
        &self,
        actor: &str,
        metodo: &str,
        final_: &str,
        cuerpo: Option<&Value>,
    ) -> (StatusCode, Value) {
        let ruta = if final_.is_empty() {
            format!("/v1/organos/{ORGANO}")
        } else {
            format!("/v1/organos/{ORGANO}/{final_}")
        };
        self.enviar(Some(actor), metodo, &ruta, cuerpo).await
    }

    /// La composición del órgano con las passkeys de los tres miembros.
    pub fn composicion(&self) -> Vec<Value> {
        self.miembros
            .iter()
            .map(
                |(m, cargo, p)| json!({ "miembro": m, "cargo": cargo, "voto": true, "credenciales": [p.credencial()] }),
            )
            .collect()
    }

    /// El acto de la constitución, con la instancia y su clave que da la API.
    pub async fn acto_de_constitucion(&self) -> Value {
        let (codigo, info) = self.al_organo("GET", "", None).await;
        assert_eq!(codigo, StatusCode::OK, "{info}");
        json!({
            "formato": "votaciones/v1/acto",
            "organo": ORGANO, "asunto": null, "tipo": "constitucion",
            "fecha": self.fecha(),
            "instancia": info["instancia"],
            "composicion": self.composicion(),
            "clave_instancia": info["clave_instancia"],
        })
    }

    /// Un miembro firma el borrador de la constitución que hay en el servidor.
    pub async fn firmar_constitucion(&self, miembro: &str) -> (StatusCode, Value) {
        let (codigo, estado) = self.al_organo("GET", "constitucion", None).await;
        assert_eq!(codigo, StatusCode::OK, "{estado}");
        let instancia = &self.config.instancia;
        let firma = self
            .passkey(miembro)
            .firmar(&estado["acto"], &instancia.origen, &instancia.rp_id);
        self.al_organo(
            "POST",
            "constitucion/firmas",
            Some(&json!({ "miembro": miembro, "firma": firma })),
        )
        .await
    }

    /// Una firma de M1 sobre un acto cualquiera, para cuando no hay borrador.
    pub async fn firmar_constitucion_sin_borrador(&self) -> (StatusCode, Value) {
        let instancia = &self.config.instancia;
        let firma = self
            .passkey("M1")
            .firmar(&json!({}), &instancia.origen, &instancia.rp_id);
        self.al_organo(
            "POST",
            "constitucion/firmas",
            Some(&json!({ "miembro": "M1", "firma": firma })),
        )
        .await
    }

    /// El registro del órgano, si está constituido.
    pub async fn registro_del_organo(&self) -> Option<Value> {
        let (codigo, registro) = self.al_organo("GET", "registro", None).await;
        (codigo == StatusCode::OK).then_some(registro)
    }

    /// Abre el asunto por escrito con este calendario: M1 firma la apertura.
    pub async fn abrir_con(&self, deliberacion_hasta: i64, votacion_hasta: i64) -> (StatusCode, Value) {
        self.abrir_citando(deliberacion_hasta, votacion_hasta, None).await
    }

    /// Como [`Cliente::abrir_con`], pero la apertura cita esta posición del
    /// registro del órgano (`{n, cabeza}`) aunque no sea la suya.
    pub async fn abrir_citando(
        &self,
        deliberacion_hasta: i64,
        votacion_hasta: i64,
        posicion: Option<Value>,
    ) -> (StatusCode, Value) {
        self.abrir_de_tipo("acuerdo", deliberacion_hasta, Some(votacion_hasta), posicion)
            .await
    }

    /// Como [`Cliente::abrir_citando`], con este tipo de asunto. Sin
    /// `votacion_hasta`, el calendario no lo lleva: es el de un asunto que no
    /// se vota (D46).
    pub async fn abrir_de_tipo(
        &self,
        tipo_de_asunto: &str,
        deliberacion_hasta: i64,
        votacion_hasta: Option<i64>,
        posicion: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut acto = self.apertura(tipo_de_asunto, posicion).await;
        acto["modalidad"] = json!("procedimiento_escrito");
        acto["calendario"] = json!({ "deliberacion_hasta": fecha_rfc3339(deliberacion_hasta).unwrap() });
        if let Some(v) = votacion_hasta {
            acto["calendario"]["votacion_hasta"] = json!(fecha_rfc3339(v).unwrap());
        }
        self.post("actos", &self.firmado(acto)).await
    }

    /// Abre un acuerdo en sesión: sin calendario, porque sus fechas las pone la
    /// convocatoria (D23). M1 firma la apertura.
    pub async fn abrir_en_sesion(&self) -> (StatusCode, Value) {
        let mut acto = self.apertura("acuerdo", None).await;
        acto["modalidad"] = json!("sesion");
        self.post("actos", &self.firmado(acto)).await
    }

    /// Intenta abrir un acuerdo en sesión con este identificador. `abre` firma la
    /// apertura, que lleva además `campos`: por ejemplo, sus votantes invitados
    /// (D72).
    pub async fn abrir_en_sesion_con(&self, abre: &str, asunto: &str, campos: Value) -> (StatusCode, Value) {
        let mut acto = self.apertura("acuerdo", None).await;
        acto["modalidad"] = json!("sesion");
        acto["miembro"] = json!(abre);
        acto["asunto"] = json!(asunto);
        for (k, v) in campos.as_object().unwrap() {
            acto[k] = v.clone();
        }
        let contenido = self.firmado(acto);
        if asunto == ASUNTO {
            return self.post("actos", &contenido).await;
        }
        let ruta = format!("/v1/organos/{ORGANO}/asuntos/{asunto}/actos");
        self.enviar(Some(abre), "POST", &ruta, Some(&contenido)).await
    }

    /// Lo que lleva cualquier apertura, sin su modalidad.
    async fn apertura(&self, tipo_de_asunto: &str, posicion: Option<Value>) -> Value {
        let org = self.config.organos.iter().find(|o| o.id == ORGANO).unwrap();
        let instancia = &self.config.instancia;
        // Si el órgano está constituido, la apertura cita su registro y el
        // censo es su composición (D15); si no, el censo son las passkeys.
        let (_, info) = self.al_organo("GET", "", None).await;
        let registro = &info["registro_organo"];
        let censo = if registro.is_null() {
            json!(self.composicion())
        } else {
            registro["composicion"].clone()
        };
        let mut acto = json!({
            "formato": "votaciones/v1/acto",
            "organo": ORGANO, "asunto": ASUNTO, "tipo": "apertura",
            "miembro": "M1", "fecha": self.fecha(),
            "asunto_detalle": { "tipo_de_asunto": tipo_de_asunto, "titulo": "Comprar sillas para la sala de reuniones (prueba)" },
            "reglas": { "fichero": org.fichero_reglas, "sha256": sha256_hex(org.yaml.as_bytes()), "version_esquema": 1 },
            "instancia": { "origen": instancia.origen, "rp_id": instancia.rp_id },
            "deliberacion": { "herramienta": "manual", "hilo": null },
            "censo": censo,
        });
        if let Some(posicion) = posicion {
            acto["registro_organo"] = posicion;
        } else if !registro.is_null() {
            acto["registro_organo"] = json!({ "n": registro["n"], "cabeza": registro["cabeza"] });
        }
        acto
    }

    /// Un acto de un miembro sobre el asunto, con la cabeza que ve ahora.
    pub async fn acto(&self, tipo: &str, miembro: &str, campos: Value) -> (StatusCode, Value) {
        let passkey = self.passkey(miembro);
        self.acto_con_passkey(tipo, miembro, campos, &passkey).await
    }

    /// Como [`Cliente::acto`], firmado con esta passkey, y enviado con la
    /// sesión del miembro.
    pub async fn acto_con_passkey(
        &self,
        tipo: &str,
        miembro: &str,
        campos: Value,
        passkey: &Passkey,
    ) -> (StatusCode, Value) {
        let contenido = self.acto_firmado(tipo, miembro, campos, passkey).await;
        self.post("actos", &contenido).await
    }

    /// Un acto firmado ahora con esta passkey, sin enviarlo.
    pub async fn acto_firmado(&self, tipo: &str, miembro: &str, campos: Value, passkey: &Passkey) -> Value {
        let exp = self.exportacion().await;
        let entradas = exp["entradas"].as_array().unwrap();
        let apertura = hash_entrada(&entradas[0]["cabecera"]).unwrap();
        let cabeza = hash_entrada(&entradas.last().unwrap()["cabecera"]).unwrap();
        let mut acto = json!({
            "formato": "votaciones/v1/acto",
            "organo": ORGANO, "asunto": ASUNTO, "tipo": tipo,
            "apertura": apertura, "cabeza": cabeza,
            "miembro": miembro, "fecha": self.fecha(),
        });
        for (k, v) in campos.as_object().unwrap() {
            acto[k] = v.clone();
        }
        let instancia = &self.config.instancia;
        let firma = passkey.firmar(&acto, &instancia.origen, &instancia.rp_id);
        json!({ "acto": acto, "firma": firma })
    }

    /// Lo que registran estos miembros por otros en la última sesión convocada
    /// (D68), con una firma de cada uno y sin enviarlo.
    pub async fn registrado(&self, firman: &[&str], campos: Value) -> Value {
        let exp = self.exportacion().await;
        let entradas = exp["entradas"].as_array().unwrap();
        let hash = |e: &Value| hash_entrada(&e["cabecera"]).unwrap();
        let convocatoria = entradas.iter().rfind(|e| e["cabecera"]["tipo"] == "convocatoria");
        let mut acto = json!({
            "formato": "votaciones/v1/acto",
            "organo": ORGANO, "asunto": ASUNTO, "tipo": "registrado_en_sesion",
            "apertura": hash(&entradas[0]), "cabeza": hash(entradas.last().unwrap()),
            "convocatoria": convocatoria.map(hash),
            "fecha": self.fecha(),
        });
        for (k, v) in campos.as_object().unwrap() {
            acto[k] = v.clone();
        }
        let firmas: Vec<Value> = firman
            .iter()
            .map(|m| self.firma_con(m, &self.passkey(m), &acto))
            .collect();
        json!({ "acto": acto, "firmas": firmas })
    }

    /// Los campos de unos votos registrados en la última ronda abierta (D68).
    pub async fn votos_en(&self, medio: &str, votos: &[(&str, &str)]) -> Value {
        let exp = self.exportacion().await;
        let votacion = exp["entradas"]
            .as_array()
            .unwrap()
            .iter()
            .rfind(|e| e["cabecera"]["tipo"] == "apertura_votacion")
            .unwrap()["contenido"]
            .clone();
        let votos: Vec<Value> = votos
            .iter()
            .map(|(m, o)| json!({ "miembro": m, "opcion": o }))
            .collect();
        json!({
            "que": "voto", "medio": medio, "votos": votos,
            "ronda": votacion["ronda"], "sha256_texto": votacion["sha256_texto"],
        })
    }

    /// El voto de un miembro en la última ronda abierta.
    pub async fn votar(&self, miembro: &str, opcion: &str) -> (StatusCode, Value) {
        let passkey = self.passkey(miembro);
        self.votar_con_passkey(miembro, opcion, &passkey).await
    }

    /// Como [`Cliente::votar`], firmado con esta passkey.
    pub async fn votar_con_passkey(&self, miembro: &str, opcion: &str, passkey: &Passkey) -> (StatusCode, Value) {
        let exp = self.exportacion().await;
        let votacion = exp["entradas"]
            .as_array()
            .unwrap()
            .iter()
            .rfind(|e| e["cabecera"]["tipo"] == "apertura_votacion")
            .unwrap()["contenido"]
            .clone();
        self.acto_con_passkey(
            "voto",
            miembro,
            json!({ "ronda": votacion["ronda"], "sha256_texto": votacion["sha256_texto"], "opcion": opcion }),
            passkey,
        )
        .await
    }

    /// Un miembro firma el acta con su papel: `levanta` o `visa`.
    pub async fn firmar_acta_como(&self, miembro: &str, papel: &str, acta: &[u8]) {
        let (codigo, cuerpo) = self
            .acto(
                "firma_acta",
                miembro,
                json!({ "sha256_acta": sha256_hex(acta), "papel": papel }),
            )
            .await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }

    /// El informe del verificador, con el registro del órgano si está
    /// constituido y, entonces, con los recibos de la API (paso 11). Sin el
    /// registro del órgano, el verificador no puede comprobar los recibos.
    pub async fn verificar(&self, exportacion: &Value, acta: Option<&[u8]>) -> Informe {
        let recibos = self.recibos();
        let hay = !recibos["recibos"].as_array().unwrap().is_empty();
        self.verificar_con_recibos(exportacion, acta, hay.then_some(&recibos))
            .await
    }

    /// El informe del verificador con estos recibos, si el órgano está constituido.
    pub async fn verificar_con_recibos(
        &self,
        exportacion: &Value,
        acta: Option<&[u8]>,
        recibos: Option<&Value>,
    ) -> Informe {
        let registro = self
            .registro_del_organo()
            .await
            .map(|r| serde_json::to_vec(&r).unwrap());
        let recibos = recibos
            .filter(|_| registro.is_some())
            .map(|r| serde_json::to_vec(r).unwrap());
        let aportado = Aportado {
            acta,
            organo: registro.as_deref(),
            recibos: recibos.as_deref(),
            libro: None,
        };
        verificar_con(
            &serde_json::to_vec(exportacion).unwrap(),
            &aportado,
            &self.config.confianza,
        )
    }

    /// Constituye el órgano: el borrador y la firma de cada miembro, por orden.
    pub async fn constituir(&self) {
        let acto = self.acto_de_constitucion().await;
        let (codigo, cuerpo) = self
            .al_organo("POST", "constitucion", Some(&json!({ "acto": acto })))
            .await;
        assert_eq!(codigo, StatusCode::OK, "{cuerpo}");
        for (i, m) in ["M1", "M2", "M3"].into_iter().enumerate() {
            let (codigo, cuerpo) = self.firmar_constitucion(m).await;
            let esperado = if i == 2 { StatusCode::CREATED } else { StatusCode::OK };
            assert_eq!(codigo, esperado, "{m}: {cuerpo}");
        }
    }
}

/// Los tipos de las entradas de una exportación, en orden.
pub fn tipos(exportacion: &Value) -> Vec<String> {
    exportacion["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["cabecera"]["tipo"].as_str().unwrap().to_string())
        .collect()
}

/// Las fases de los sellos de una exportación, en orden.
pub fn fases(exportacion: &Value) -> Vec<String> {
    exportacion["sellos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["fase"].as_str().unwrap().to_string())
        .collect()
}

/// El valor de la cookie de la sesión que pone la respuesta.
pub fn cookie_de(cabeceras: &HeaderMap) -> Option<String> {
    let nombre = format!("{}=", votaciones_servidor::sesion::COOKIE);
    cabeceras
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| v.strip_prefix(&nombre)?.split(';').next().map(str::to_string))
        .filter(|c| !c.is_empty())
}

/// Una petición por HTTP/1.0: el servidor responde sin `chunked` y cierra la
/// conexión al terminar, así que basta leer hasta el final.
async fn por_http(direccion: SocketAddr, peticion: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let (partes, cuerpo) = peticion.into_parts();
    let cuerpo = cuerpo.collect().await.unwrap().to_bytes();
    let mut texto = format!(
        "{} {} HTTP/1.0\r\nHost: {direccion}\r\nContent-Length: {}\r\n",
        partes.method,
        partes.uri,
        cuerpo.len()
    );
    for (nombre, valor) in &partes.headers {
        texto.push_str(&format!("{nombre}: {}\r\n", valor.to_str().unwrap()));
    }
    texto.push_str("\r\n");
    let mut conexion = tokio::net::TcpStream::connect(direccion).await.unwrap();
    conexion.write_all(texto.as_bytes()).await.unwrap();
    conexion.write_all(&cuerpo).await.unwrap();
    let mut respuesta = Vec::new();
    conexion.read_to_end(&mut respuesta).await.unwrap();
    let fin = respuesta
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("respuesta sin cabeceras: {}", String::from_utf8_lossy(&respuesta)));
    let cabeceras = String::from_utf8_lossy(&respuesta[..fin]);
    let codigo: u16 = cabeceras
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or_else(|| panic!("línea de estado no válida: {cabeceras}"));
    assert!(
        !cabeceras.to_ascii_lowercase().contains("transfer-encoding"),
        "{cabeceras}"
    );
    let mut mapa = HeaderMap::new();
    for linea in cabeceras.lines().skip(1) {
        if let Some((nombre, valor)) = linea.split_once(':')
            && let (Ok(n), Ok(v)) = (
                HeaderName::from_bytes(nombre.trim().as_bytes()),
                HeaderValue::from_str(valor.trim()),
            )
        {
            mapa.append(n, v);
        }
    }
    (
        StatusCode::from_u16(codigo).unwrap(),
        mapa,
        respuesta[fin + 4..].to_vec(),
    )
}
