//! Un calendario de OpenTimestamps falso, en memoria (D27, D29): los tests no
//! salen a la red. Responde a cada envío con una marca pendiente como la de un
//! calendario de verdad (prepend de la hora, append de un MAC, sha256 y la
//! atestación pendiente) y, cuando el test lo pide, confirma cada mensaje
//! pendiente con una atestación de Bitcoin inventada.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use votaciones_registro::formato::de_hex;
use votaciones_registro::ots::{Atestacion, Marca, Op};
use votaciones_servidor::config::ConfigOts;
use votaciones_servidor::sellador::Transporte;

/// Los cuatro calendarios de la configuración de prueba.
pub const CALENDARIOS: [&str; 4] = [
    "https://a.pool.example",
    "https://b.pool.example",
    "https://c.pool.example",
    "https://d.pool.example",
];

/// La altura del bloque inventado.
pub const BLOQUE: u32 = 812_345;

/// La configuración de OpenTimestamps de los tests: cuatro calendarios, dos
/// como mínimo, y la confianza en `*.calendario.example`.
pub fn config_ots() -> ConfigOts {
    ConfigOts {
        calendarios: CALENDARIOS.iter().map(ToString::to_string).collect(),
        minimo: 2,
        confianza: vec!["https://*.calendario.example".into()],
        revisar_cada: 3_600,
    }
}

/// Lo que hace el calendario falso. Se comparte entre clones.
#[derive(Default)]
pub struct Estado {
    /// Los calendarios que no responden.
    pub caidos: BTreeSet<String>,
    /// Los calendarios que responden con bytes que no son una marca.
    pub basura: BTreeSet<String>,
    /// Los calendarios cuya atestación pendiente apunta fuera de la lista de
    /// confianza.
    pub fuera: BTreeSet<String>,
    /// Si los mensajes pendientes ya están en un bloque.
    pub confirmado: bool,
    /// Cuántos envíos han llegado.
    pub envios: usize,
    /// Cuántas consultas han llegado.
    pub consultas: usize,
}

#[derive(Clone, Default)]
pub struct Calendario(pub Arc<Mutex<Estado>>);

impl Calendario {
    pub fn con<T>(&self, f: impl FnOnce(&mut Estado) -> T) -> T {
        f(&mut self.0.lock().unwrap())
    }
}

/// `https://a.pool.example` → `https://a.calendario.example`.
fn uri_de(calendario: &str) -> String {
    let letra = calendario.trim_start_matches("https://").chars().next().unwrap();
    format!("https://{letra}.calendario.example")
}

impl Transporte for Calendario {
    async fn enviar(&self, calendario: &str, c: &[u8]) -> Result<Vec<u8>, String> {
        let (caido, basura, fuera) = self.con(|e| {
            e.envios += 1;
            (
                e.caidos.contains(calendario),
                e.basura.contains(calendario),
                e.fuera.contains(calendario),
            )
        });
        if caido {
            return Err("conexión rechazada".into());
        }
        if basura {
            return Ok(b"<html>no es una marca</html>".to_vec());
        }
        let uri = if fuera {
            "https://otro.example".to_string()
        } else {
            uri_de(calendario)
        };
        let mut m = Marca::nueva(c);
        m.op(Op::Prepend(vec![0x65, 0x4a, 0x3b, 0x2c]))
            .unwrap()
            .op(Op::Append(calendario.as_bytes()[8..16].to_vec()))
            .unwrap()
            .op(Op::Sha256)
            .unwrap()
            .atestaciones
            .insert(Atestacion::Pendiente(uri));
        Ok(m.escribir().unwrap())
    }

    async fn consultar(&self, _calendario: &str, mensaje_hex: &str) -> Result<Option<Vec<u8>>, String> {
        let confirmado = self.con(|e| {
            e.consultas += 1;
            e.confirmado
        });
        if !confirmado {
            return Ok(None);
        }
        let mensaje = de_hex(mensaje_hex).ok_or("no es hexadecimal")?;
        let mut m = Marca::nueva(&mensaje);
        m.op(Op::Append(vec![7; 32]))
            .unwrap()
            .op(Op::Sha256)
            .unwrap()
            .op(Op::Sha256)
            .unwrap()
            .atestaciones
            .insert(Atestacion::Bitcoin(BLOQUE));
        Ok(Some(m.escribir().unwrap()))
    }
}
