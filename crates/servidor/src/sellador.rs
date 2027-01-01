//! El sellado de cada fase (D13, D27, D29).
//!
//! En cada cambio de fase, la capa calcula un compromiso de la cabeza del
//! registro, `c = H("votaciones/v1/sello", nonce ‖ cabeza)`, con un nonce de
//! 256 bits nuevo. A los servicios de sellado solo les llega `c`: nunca un dato
//! personal ni la cabeza en bruto (D6, R12). El sello, con su nonce y las
//! pruebas de cada servicio, va en la sección `sellos` de la exportación, no en
//! la cadena.
//!
//! La capa guarda el sello dentro del cerrojo de escritura, sin salir a la red
//! ([`sellar`]). Otra tarea, fuera del cerrojo, le pide al [`Sellador`] que
//! complete sus pruebas: enviar `c` y, después, preguntar por su confirmación.
//! Hay dos selladores:
//! - [`SinPrueba`] no envía nada fuera: el sello lleva el compromiso y una
//!   prueba vacía, y el verificador avisa de que falta. Es el de los tests y el
//!   de una instancia local (`sellado: ninguno`);
//! - [`OpenTimestamps`] envía `c` a los calendarios de la configuración y
//!   guarda la prueba en un `.ots`. El transporte es una interfaz: [`Http`] en
//!   el programa y un calendario falso en los tests, que no salen a la red.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use votaciones_registro::formato::{compromiso_sello, de_hex, hash_entrada, hex};
use votaciones_registro::ots::{self, Atestacion, Marca};

use crate::almacen::{Almacen, Error, Resultado, nonce_hex, nonce_nuevo};
use crate::config::ConfigOts;

/// El nombre del servicio en la exportación.
pub const SERVICIO_OTS: &str = "opentimestamps";

/// Lo que ha hecho un sellador con un sello.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Completado {
    /// Las pruebas nuevas del sello, o `None` si no cambian.
    pub pruebas: Option<Vec<Value>>,
    /// Lo que conviene anotar: calendarios que no responden, respuestas que no
    /// valen.
    pub avisos: Vec<String>,
}

/// Un servicio de sellado.
pub trait Sellador: Send + Sync {
    /// Las pruebas con las que nace un sello, tal como van en la exportación:
    /// `{"servicio": …, "prueba": …}`. No sale a la red.
    fn inicial(&self) -> Vec<Value>;

    /// Completa las pruebas de un sello ya guardado: lo envía si falta y
    /// pregunta por su confirmación. `clave` identifica el sello entre
    /// llamadas y `ahora` son los segundos desde 1970.
    fn completar(&self, clave: &str, sello: &Value, ahora: i64) -> impl Future<Output = Completado> + Send;
}

/// Un sellador que no envía nada a servicios públicos: el compromiso se
/// calcula y se guarda, sin prueba. Es el de los tests y el de una instancia
/// local.
#[derive(Debug, Clone, Copy, Default)]
pub struct SinPrueba;

impl Sellador for SinPrueba {
    fn inicial(&self) -> Vec<Value> {
        vec![json!({
            "servicio": SERVICIO_OTS,
            "prueba": null,
            "nota": "sin sellar: esta instancia no envía nada a servicios públicos",
        })]
    }

    async fn completar(&self, _clave: &str, _sello: &Value, _ahora: i64) -> Completado {
        Completado::default()
    }
}

/// Cómo se habla con un calendario de OpenTimestamps.
pub trait Transporte: Clone + Send + Sync + 'static {
    /// Envía el compromiso `c` al calendario (`POST {calendario}/digest`) y
    /// devuelve la marca que responde, sin leer.
    fn enviar(&self, calendario: &str, c: &[u8]) -> impl Future<Output = Result<Vec<u8>, String>> + Send;

    /// Pregunta por la confirmación de un mensaje pendiente
    /// (`GET {calendario}/timestamp/{hex}`). `None` si sigue pendiente.
    fn consultar(
        &self,
        calendario: &str,
        mensaje_hex: &str,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, String>> + Send;
}

/// El tamaño máximo de una respuesta de un calendario, como en la
/// herramienta de referencia.
pub const RESPUESTA_MAXIMA: usize = 10_000;
/// El tiempo de espera de cada petición a un calendario.
pub const ESPERA: Duration = Duration::from_secs(5);
/// Cada cuánto se reintenta enviar un sello que no llegó a `minimo`
/// calendarios, como mucho.
pub const REINTENTO_ENVIO: i64 = 300;

/// El transporte por HTTP (D29): reqwest sin HTTP/2, rustls con aws-lc-rs y los
/// certificados raíz del sistema, sin redirecciones ni proxy, con 5 s de
/// espera y respuestas de 10 000 bytes como máximo.
#[derive(Debug, Clone)]
pub struct Http {
    cliente: reqwest::Client,
}

impl Http {
    /// El cliente. Instala aws-lc-rs como proveedor de rustls del proceso, si
    /// no hay otro.
    pub fn nuevo() -> Result<Http, String> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cliente = reqwest::Client::builder()
            .timeout(ESPERA)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(concat!("votaciones-servidor/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("cliente HTTP: {e}"))?;
        Ok(Http { cliente })
    }

    async fn cuerpo(respuesta: reqwest::Response) -> Result<Vec<u8>, String> {
        if respuesta.content_length().is_some_and(|n| n > RESPUESTA_MAXIMA as u64) {
            return Err(format!("respuesta de más de {RESPUESTA_MAXIMA} bytes"));
        }
        let mut respuesta = respuesta;
        let mut cuerpo = Vec::new();
        while let Some(trozo) = respuesta.chunk().await.map_err(|e| e.to_string())? {
            cuerpo.extend_from_slice(&trozo);
            if cuerpo.len() > RESPUESTA_MAXIMA {
                return Err(format!("respuesta de más de {RESPUESTA_MAXIMA} bytes"));
            }
        }
        Ok(cuerpo)
    }
}

const ACEPTA: &str = "application/vnd.opentimestamps.v1";

impl Transporte for Http {
    async fn enviar(&self, calendario: &str, c: &[u8]) -> Result<Vec<u8>, String> {
        let respuesta = self
            .cliente
            .post(format!("{calendario}/digest"))
            .header(reqwest::header::ACCEPT, ACEPTA)
            .body(c.to_vec())
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if respuesta.status() != reqwest::StatusCode::OK {
            return Err(format!("respuesta {}", respuesta.status()));
        }
        Http::cuerpo(respuesta).await
    }

    async fn consultar(&self, calendario: &str, mensaje_hex: &str) -> Result<Option<Vec<u8>>, String> {
        let respuesta = self
            .cliente
            .get(format!("{calendario}/timestamp/{mensaje_hex}"))
            .header(reqwest::header::ACCEPT, ACEPTA)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        match respuesta.status() {
            reqwest::StatusCode::OK => Http::cuerpo(respuesta).await.map(Some),
            reqwest::StatusCode::NOT_FOUND => Ok(None),
            otro => Err(format!("respuesta {otro}")),
        }
    }
}

/// Si la URI de una atestación pendiente pasa la lista de confianza: https,
/// sin usuario, puerto, ruta, consulta ni fragmento, y con un servidor que es
/// el de un patrón `https://servidor` o acaba en el dominio de un patrón
/// `https://*.dominio`.
pub fn en_confianza(uri: &str, patrones: &[String]) -> bool {
    let Some(host) = uri.strip_prefix("https://") else {
        return false;
    };
    let host = host.strip_suffix('/').unwrap_or(host);
    let valido = !host.is_empty()
        && host
            .split('.')
            .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    if !valido {
        return false;
    }
    patrones.iter().any(|p| {
        let Some(patron) = p.strip_prefix("https://") else {
            return false;
        };
        match patron.strip_prefix("*.") {
            Some(dominio) => host
                .strip_suffix(dominio)
                .and_then(|resto| resto.strip_suffix('.'))
                .is_some_and(|resto| !resto.is_empty()),
            None => host == patron,
        }
    })
}

/// El sellador de OpenTimestamps (D29).
pub struct OpenTimestamps<T> {
    transporte: T,
    config: ConfigOts,
    /// El último intento de cada sello, en segundos desde 1970. Vive en
    /// memoria: tras reiniciar, se intenta otra vez.
    intentos: Mutex<HashMap<String, i64>>,
}

impl<T: Transporte> OpenTimestamps<T> {
    /// El sellador con los calendarios de la configuración.
    pub fn nuevo(transporte: T, config: ConfigOts) -> OpenTimestamps<T> {
        OpenTimestamps {
            transporte,
            config,
            intentos: Mutex::new(HashMap::new()),
        }
    }

    /// Si toca intentarlo con este sello, y lo apunta.
    fn toca(&self, clave: &str, ahora: i64, cada: i64) -> bool {
        let Ok(mut intentos) = self.intentos.lock() else {
            return false;
        };
        match intentos.get(clave) {
            Some(antes) if ahora - antes < cada => false,
            _ => {
                intentos.insert(clave.to_string(), ahora);
                true
            }
        }
    }

    /// Una respuesta de un calendario vale si es una marca de `mensaje` cuyas
    /// atestaciones pendientes pasan la lista de confianza, y que tiene alguna.
    fn leer_respuesta(&self, cuerpo: &[u8], mensaje: &[u8]) -> Result<Marca, String> {
        let marca = Marca::leer(cuerpo, mensaje).map_err(|e| e.to_string())?;
        let todas = marca.todas();
        if todas.is_empty() {
            return Err("respuesta sin atestaciones".into());
        }
        for (_, a) in todas {
            if let Atestacion::Pendiente(uri) = a
                && !en_confianza(uri, &self.config.confianza)
            {
                return Err(format!("atestación pendiente en {uri}, fuera de la lista de confianza"));
            }
        }
        Ok(marca)
    }

    async fn enviar(&self, c: &[u8]) -> Completado {
        let mut tareas = tokio::task::JoinSet::new();
        for calendario in &self.config.calendarios {
            let t = self.transporte.clone();
            let cal = calendario.clone();
            let c = c.to_vec();
            tareas.spawn(async move {
                let r = tokio::time::timeout(ESPERA * 2, t.enviar(&cal, &c))
                    .await
                    .unwrap_or_else(|_| Err("sin respuesta a tiempo".into()));
                (cal, r)
            });
        }
        let mut hecho = Completado::default();
        let mut respuestas = Vec::new();
        while let Some(r) = tareas.join_next().await {
            let Ok((cal, r)) = r else { continue };
            match r.and_then(|cuerpo| self.leer_respuesta(&cuerpo, c)) {
                Ok(marca) => respuestas.push((cal, marca)),
                Err(e) => hecho.avisos.push(format!("calendario {cal}: {e}")),
            }
        }
        if respuestas.len() < self.config.minimo {
            hecho.avisos.push(format!(
                "solo {} de {} calendarios han respondido (hacen falta {}): se reintenta",
                respuestas.len(),
                self.config.calendarios.len(),
                self.config.minimo
            ));
            return hecho;
        }
        // El orden de las respuestas no cambia el resultado: la marca ordena.
        let mut marca = Marca::nueva(c);
        for (cal, m) in respuestas {
            if let Err(e) = marca.fusionar(m) {
                hecho.avisos.push(format!("calendario {cal}: {e}"));
            }
        }
        match ots::escribir_fichero(&marca) {
            Ok(f) => hecho.pruebas = Some(vec![prueba_ots(&f)]),
            Err(e) => hecho.avisos.push(format!("la prueba no se puede escribir: {e}")),
        }
        hecho
    }

    /// Pregunta por cada atestación pendiente y une cada respuesta que vale,
    /// aunque llegue a un bloque que la prueba ya tiene: así el resultado no
    /// depende del orden en que respondan los calendarios. `ots upgrade` une
    /// solo las respuestas que traen una atestación nueva, y su prueba sale más
    /// corta. Las dos valen (`crates/registro/tests/datos/`, #19).
    async fn confirmar(&self, mut marca: Marca) -> Completado {
        let mut hecho = Completado::default();
        let pendientes: Vec<(Vec<u8>, String)> = marca
            .todas()
            .into_iter()
            .filter_map(|(m, a)| match a {
                Atestacion::Pendiente(uri) => Some((m.to_vec(), uri.clone())),
                _ => None,
            })
            .collect();
        let mut cambia = false;
        for (mensaje, uri) in pendientes {
            if !en_confianza(&uri, &self.config.confianza) {
                hecho
                    .avisos
                    .push(format!("no se pregunta a {uri}: no está en la lista de confianza"));
                continue;
            }
            let respuesta = tokio::time::timeout(ESPERA * 2, self.transporte.consultar(&uri, &hex(&mensaje)))
                .await
                .unwrap_or_else(|_| Err("sin respuesta a tiempo".into()));
            let mejora = match respuesta {
                Ok(None) => continue,
                Ok(Some(cuerpo)) => self.leer_respuesta(&cuerpo, &mensaje),
                Err(e) => Err(e),
            };
            match mejora.and_then(|m| marca.fusionar_en(&m).map_err(|e| e.to_string())) {
                Ok(n) => cambia |= n > 0,
                Err(e) => hecho.avisos.push(format!("calendario {uri}: {e}")),
            }
        }
        if cambia {
            match ots::escribir_fichero(&marca) {
                Ok(f) => hecho.pruebas = Some(vec![prueba_ots(&f)]),
                Err(e) => hecho.avisos.push(format!("la prueba no se puede escribir: {e}")),
            }
        }
        hecho
    }
}

fn prueba_ots(fichero: &[u8]) -> Value {
    json!({ "servicio": SERVICIO_OTS, "prueba": STANDARD.encode(fichero) })
}

impl<T: Transporte> Sellador for OpenTimestamps<T> {
    fn inicial(&self) -> Vec<Value> {
        vec![json!({
            "servicio": SERVICIO_OTS,
            "prueba": null,
            "nota": "pendiente de enviar a los calendarios",
        })]
    }

    async fn completar(&self, clave: &str, sello: &Value, ahora: i64) -> Completado {
        let Some(c) = sello.get("compromiso").and_then(Value::as_str).and_then(de_hex) else {
            return Completado {
                avisos: vec!["el sello no tiene un compromiso hexadecimal".into()],
                ..Completado::default()
            };
        };
        let prueba = sello
            .get("pruebas")
            .and_then(Value::as_array)
            .and_then(|ps| {
                ps.iter()
                    .find(|p| p.get("servicio").and_then(Value::as_str) == Some(SERVICIO_OTS))
            })
            .and_then(|p| p.get("prueba"))
            .and_then(Value::as_str);
        let Some(prueba) = prueba else {
            if !self.toca(clave, ahora, self.config.revisar_cada.min(REINTENTO_ENVIO)) {
                return Completado::default();
            }
            return self.enviar(&c).await;
        };
        let marca = match STANDARD
            .decode(prueba)
            .map_err(|e| e.to_string())
            .and_then(|b| ots::leer_fichero(&b).map_err(|e| e.to_string()))
        {
            Ok(m) if m.mensaje == c => m,
            Ok(_) => {
                return Completado {
                    avisos: vec!["la prueba guardada no es del compromiso del sello".into()],
                    ..Completado::default()
                };
            }
            Err(e) => {
                return Completado {
                    avisos: vec![format!("la prueba guardada no se puede leer: {e}")],
                    ..Completado::default()
                };
            }
        };
        let confirmada = marca.todas().iter().any(|(_, a)| matches!(a, Atestacion::Bitcoin(_)));
        if confirmada || !self.toca(clave, ahora, self.config.revisar_cada) {
            return Completado::default();
        }
        self.confirmar(marca).await
    }
}

/// Las fases que se sellan en un asunto (D13, D23, D46): la apertura, el fin
/// del procedimiento escrito, la apertura de cada votación, cada cierre, el fin
/// sin votación de un asunto que no se vota y el acta visada.
pub const FASES: &[&str] = &[
    "apertura",
    "fin_procedimiento_escrito",
    "apertura_votacion",
    "cierre",
    "fin_sin_votacion",
    "acta_visada",
];

/// Las fases que se sellan en el registro de un órgano (D15): cada entrada,
/// con su tipo como fase.
pub const FASES_DEL_ORGANO: &[&str] = &[
    "constitucion",
    "alta_credencial",
    "baja_credencial",
    "composicion",
    "invitados",
    "clave_instancia",
    "asunto_abierto",
    "asunto_cerrado",
];

/// Sella la cabeza actual de la cadena de un asunto, o del registro del órgano
/// si `asunto` es `None`, en la fase `fase`, con la fecha `fecha`, y guarda el
/// sello con las pruebas iniciales del sellador, sin salir a la red. Devuelve
/// el sello.
pub async fn sellar<A: Almacen, S: Sellador>(
    almacen: &A,
    sellador: &S,
    organo: &str,
    asunto: Option<&str>,
    fase: &str,
    fecha: &str,
) -> Resultado<Value> {
    let fases = if asunto.is_some() { FASES } else { FASES_DEL_ORGANO };
    if !fases.contains(&fase) {
        return Err(Error::Cadena(format!("«{fase}» no es una fase que se selle")));
    }
    let exportacion = almacen.exportar(organo, asunto).await?;
    let ultima = exportacion
        .get("entradas")
        .and_then(Value::as_array)
        .and_then(|e| e.last())
        .and_then(|e| e.get("cabecera"))
        .ok_or_else(|| Error::NoExiste(format!("el registro {organo}/{}", asunto.unwrap_or("(órgano)"))))?;
    let hasta_n = ultima.get("n").and_then(Value::as_i64).unwrap_or(-1);
    let cabeza = hash_entrada(ultima).map_err(|e| Error::Cadena(e.0))?;
    let cabeza_bytes = de_hex(&cabeza).ok_or_else(|| Error::Cadena("cabeza no hexadecimal".into()))?;
    let nonce = nonce_nuevo()?;
    let compromiso = compromiso_sello(&nonce, &cabeza_bytes);
    let sello = json!({
        "fase": fase,
        "fecha": fecha,
        "hasta_n": hasta_n,
        "cabeza": cabeza,
        "nonce": nonce_hex(&nonce),
        "compromiso": compromiso,
        "pruebas": sellador.inicial(),
    });
    almacen.guardar_sello(organo, asunto, &sello).await?;
    Ok(sello)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_lista_de_confianza() {
        let p = vec![
            "https://*.calendar.opentimestamps.org".to_string(),
            "https://calendario.example".to_string(),
        ];
        for bien in [
            "https://alice.btc.calendar.opentimestamps.org",
            "https://a.calendar.opentimestamps.org/",
            "https://calendario.example",
        ] {
            assert!(en_confianza(bien, &p), "{bien}");
        }
        for mal in [
            "http://alice.btc.calendar.opentimestamps.org",
            "https://calendar.opentimestamps.org",
            "https://alice.calendar.opentimestamps.org.mal.example",
            "https://malcalendar.opentimestamps.org",
            "https://alice.calendar.opentimestamps.org:8443",
            "https://alice.calendar.opentimestamps.org/ruta",
            "https://u:p@alice.calendar.opentimestamps.org",
            "https://x.calendario.example",
            "https://",
        ] {
            assert!(!en_confianza(mal, &p), "{mal}");
        }
    }
}
