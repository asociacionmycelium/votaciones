//! El sellado de cada fase (D13, D27).
//!
//! En cada cambio de fase, la capa calcula un compromiso de la cabeza del
//! registro, `c = H("votaciones/v1/sello", nonce ‖ cabeza)`, con un nonce de
//! 256 bits nuevo. A los servicios de sellado solo les llega `c`: nunca un dato
//! personal ni la cabeza en bruto (D6, R12). El sello, con su nonce y las
//! pruebas de cada servicio, va en la sección `sellos` de la exportación, no en
//! la cadena.
//!
//! Cada servicio es un [`Sellador`]. Por ahora solo está [`SinPrueba`], que no
//! envía nada fuera: el sello lleva el compromiso y una prueba vacía, y el
//! verificador avisa de que falta. OpenTimestamps viene después (#11).

use std::future::Future;

use serde_json::{Value, json};
use votaciones_registro::formato::{compromiso_sello, de_hex, hash_entrada};

use crate::almacen::{Almacen, Error, Resultado, nonce_hex, nonce_nuevo};

/// Un servicio de sellado.
pub trait Sellador: Send + Sync {
    /// Las pruebas de sello del compromiso `c`, una por servicio, tal como van
    /// en la exportación: `{"servicio": …, "prueba": …}`.
    fn pruebas(&self, compromiso: &str) -> impl Future<Output = Vec<Value>> + Send;
}

/// Un sellador que no envía nada a servicios públicos: el compromiso se
/// calcula y se guarda, sin prueba. Es el de los tests y el de una instancia
/// local.
#[derive(Debug, Clone, Copy, Default)]
pub struct SinPrueba;

impl Sellador for SinPrueba {
    async fn pruebas(&self, _compromiso: &str) -> Vec<Value> {
        vec![json!({
            "servicio": "opentimestamps",
            "prueba": null,
            "nota": "sin sellar: esta instancia no envía nada a servicios públicos",
        })]
    }
}

/// Las fases que se sellan en un asunto (D13, D23): la apertura, el fin del
/// procedimiento escrito, la apertura de cada votación, cada cierre y el acta
/// visada.
pub const FASES: &[&str] = &[
    "apertura",
    "fin_procedimiento_escrito",
    "apertura_votacion",
    "cierre",
    "acta_visada",
];

/// Sella la cabeza actual de la cadena de un asunto en la fase `fase`, con la
/// fecha `fecha`, y guarda el sello. Devuelve el sello.
pub async fn sellar<A: Almacen, S: Sellador>(
    almacen: &A,
    sellador: &S,
    organo: &str,
    asunto: &str,
    fase: &str,
    fecha: &str,
) -> Resultado<Value> {
    if !FASES.contains(&fase) {
        return Err(Error::Cadena(format!("«{fase}» no es una fase que se selle")));
    }
    let exportacion = almacen.exportar(organo, Some(asunto)).await?;
    let ultima = exportacion
        .get("entradas")
        .and_then(Value::as_array)
        .and_then(|e| e.last())
        .and_then(|e| e.get("cabecera"))
        .ok_or_else(|| Error::NoExiste(format!("el asunto {organo}/{asunto}")))?;
    let hasta_n = ultima.get("n").and_then(Value::as_i64).unwrap_or(-1);
    let cabeza = hash_entrada(ultima).map_err(|e| Error::Cadena(e.0))?;
    let cabeza_bytes = de_hex(&cabeza).ok_or_else(|| Error::Cadena("cabeza no hexadecimal".into()))?;
    let nonce = nonce_nuevo()?;
    let compromiso = compromiso_sello(&nonce, &cabeza_bytes);
    let pruebas = sellador.pruebas(&compromiso).await;
    let sello = json!({
        "fase": fase,
        "fecha": fecha,
        "hasta_n": hasta_n,
        "cabeza": cabeza,
        "nonce": nonce_hex(&nonce),
        "compromiso": compromiso,
        "pruebas": pruebas,
    });
    almacen.guardar_sello(organo, Some(asunto), &sello).await?;
    Ok(sello)
}
