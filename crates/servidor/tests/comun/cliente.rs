//! Lo que hace un miembro de la junta de prueba: firmar sus actos con passkey,
//! enviarlos a la API y leer la exportación y el acta. Llega a la API en
//! memoria, sin abrir un puerto, o por HTTP a un servidor que escucha en local
//! (`tests/instancia_local.rs`). Datos inventados.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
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
    miembros: Vec<(&'static str, &'static str, Passkey)>,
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
                ("M1", "presidencia", Passkey::nueva()),
                ("M2", "secretaria", Passkey::nueva()),
                ("M3", "tesoreria", Passkey::nueva()),
            ],
            recibos: Mutex::new(Vec::new()),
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

    pub async fn pedir(&self, peticion: Request<Body>) -> (StatusCode, Vec<u8>) {
        match &self.transporte {
            Transporte::Memoria(rutas) => {
                let respuesta = rutas.clone().oneshot(peticion).await.unwrap();
                let codigo = respuesta.status();
                let bytes = respuesta.into_body().collect().await.unwrap().to_bytes();
                (codigo, bytes.to_vec())
            }
            Transporte::Http(direccion) => por_http(*direccion, peticion).await,
        }
    }

    pub async fn post(&self, final_: &str, cuerpo: &Value) -> (StatusCode, Value) {
        let peticion = Request::post(self.ruta(final_))
            .header("content-type", "application/json")
            .body(Body::from(cuerpo.to_string()))
            .unwrap();
        let (codigo, bytes) = self.pedir(peticion).await;
        let cuerpo: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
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
        let (codigo, bytes) = self
            .pedir(Request::get(self.ruta("exportacion")).body(Body::empty()).unwrap())
            .await;
        assert_eq!(codigo, StatusCode::OK);
        serde_json::from_slice(&bytes).unwrap()
    }

    pub async fn acta(&self) -> (StatusCode, Vec<u8>) {
        self.pedir(Request::get(self.ruta("acta")).body(Body::empty()).unwrap())
            .await
    }

    /// Las cabeceras de la exportación, por tipo.
    pub async fn tipos(&self) -> Vec<String> {
        tipos(&self.exportacion().await)
    }

    pub fn passkey(&self, miembro: &str) -> &Passkey {
        &self.miembros.iter().find(|(m, _, _)| *m == miembro).unwrap().2
    }

    fn firmado(&self, acto: Value) -> Value {
        let miembro = acto["miembro"].as_str().unwrap();
        let instancia = &self.config.instancia;
        let firma = self.passkey(miembro).firmar(&acto, &instancia.origen, &instancia.rp_id);
        json!({ "acto": acto, "firma": firma })
    }

    /// Una petición a las rutas del órgano: `/v1/organos/{ORGANO}/{final_}`.
    pub async fn al_organo(&self, metodo: &str, final_: &str, cuerpo: Option<&Value>) -> (StatusCode, Value) {
        let ruta = if final_.is_empty() {
            format!("/v1/organos/{ORGANO}")
        } else {
            format!("/v1/organos/{ORGANO}/{final_}")
        };
        let peticion = match cuerpo {
            Some(c) => Request::builder()
                .method(metodo)
                .uri(ruta)
                .header("content-type", "application/json")
                .body(Body::from(c.to_string()))
                .unwrap(),
            None => Request::builder().method(metodo).uri(ruta).body(Body::empty()).unwrap(),
        };
        let (codigo, bytes) = self.pedir(peticion).await;
        (codigo, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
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
            "asunto_detalle": { "tipo_de_asunto": "acuerdo", "titulo": "Comprar sillas para la sala de reuniones (prueba)" },
            "modalidad": "procedimiento_escrito",
            "calendario": {
                "deliberacion_hasta": fecha_rfc3339(deliberacion_hasta).unwrap(),
                "votacion_hasta": fecha_rfc3339(votacion_hasta).unwrap(),
            },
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
        self.post("actos", &self.firmado(acto)).await
    }

    /// Un acto de un miembro sobre el asunto, con la cabeza que ve ahora.
    pub async fn acto(&self, tipo: &str, miembro: &str, campos: Value) -> (StatusCode, Value) {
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
        self.post("actos", &self.firmado(acto)).await
    }

    /// El voto de un miembro en la última ronda abierta.
    pub async fn votar(&self, miembro: &str, opcion: &str) -> (StatusCode, Value) {
        let exp = self.exportacion().await;
        let votacion = exp["entradas"]
            .as_array()
            .unwrap()
            .iter()
            .rfind(|e| e["cabecera"]["tipo"] == "apertura_votacion")
            .unwrap()["contenido"]
            .clone();
        self.acto(
            "voto",
            miembro,
            json!({ "ronda": votacion["ronda"], "sha256_texto": votacion["sha256_texto"], "opcion": opcion }),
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

/// Una petición por HTTP/1.0: el servidor responde sin `chunked` y cierra la
/// conexión al terminar, así que basta leer hasta el final.
async fn por_http(direccion: SocketAddr, peticion: Request<Body>) -> (StatusCode, Vec<u8>) {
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
    (StatusCode::from_u16(codigo).unwrap(), respuesta[fin + 4..].to_vec())
}
