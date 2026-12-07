//! El formato de las pruebas de OpenTimestamps (D13, D29).
//!
//! Una prueba es un árbol: cada nodo tiene un mensaje, las atestaciones de ese
//! mensaje y las operaciones que llevan a otros mensajes. La raíz es el
//! compromiso `c` del sello. Un calendario responde con un árbol que acaba en
//! una atestación pendiente; cuando su transacción entra en un bloque, el
//! árbol llega hasta una atestación de Bitcoin, cuyo mensaje es la raíz de
//! Merkle del bloque.
//!
//! Es una lectura y una escritura propias del formato de la implementación de
//! referencia (`python-opentimestamps`), con sus límites de la versión 0.5.0:
//! varint de 63 bits como máximo, alturas de 32 bits, argumentos y resultados
//! de 4096 bytes, atestaciones de 8192 bytes, URI de 1000 caracteres con un
//! juego de caracteres cerrado, profundidad de 256 y ninguna operación repetida
//! tras una bifurcación. Solo admite las operaciones sha256, append, prepend,
//! reverse y hexlify (D29): una prueba con otra no se lee.
//!
//! El fichero `.ots` lleva la cabecera, la versión 1, la operación de hash del
//! fichero (sha256) y el resumen, que aquí es `c`. Se comprueba también con
//! `ots verify -d <c> prueba.ots`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::formato::{hex, sha256};

/// La cabecera de un fichero `.ots`.
pub const CABECERA: &[u8; 31] = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94";
/// La versión del fichero.
pub const VERSION: u8 = 1;
/// La etiqueta de una atestación pendiente en un calendario.
pub const ETIQUETA_PENDIENTE: [u8; 8] = [0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e];
/// La etiqueta de una atestación en la cabecera de un bloque de Bitcoin.
pub const ETIQUETA_BITCOIN: [u8; 8] = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];

/// El tamaño máximo del mensaje de una operación y de su resultado.
pub const MAX_RESULTADO: usize = 4096;
/// El tamaño máximo de una atestación.
pub const MAX_ATESTACION: usize = 8192;
/// La longitud máxima de la URI de una atestación pendiente.
pub const MAX_URI: usize = 1000;
/// La profundidad máxima del árbol.
pub const MAX_PROFUNDIDAD: usize = 256;
/// Los bytes de un varint de 63 bits.
const MAX_BYTES_VARINT: usize = 9;
/// Los caracteres que admite la URI de una atestación pendiente.
const CARACTERES_URI: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._/:";

/// Por qué no se puede leer o escribir una prueba.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

fn error<T>(texto: impl Into<String>) -> Result<T, Error> {
    Err(Error(texto.into()))
}

/// Una operación del árbol. El orden de las variantes es el de sus etiquetas,
/// que es el orden en el que se escriben.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Op {
    /// SHA-256 del mensaje (`0x08`).
    Sha256,
    /// El mensaje seguido del argumento (`0xf0`).
    Append(Vec<u8>),
    /// El argumento seguido del mensaje (`0xf1`).
    Prepend(Vec<u8>),
    /// El mensaje al revés (`0xf2`).
    Reverse,
    /// El mensaje en hexadecimal (`0xf3`).
    Hexlify,
}

impl Op {
    fn etiqueta(&self) -> u8 {
        match self {
            Op::Sha256 => 0x08,
            Op::Append(_) => 0xf0,
            Op::Prepend(_) => 0xf1,
            Op::Reverse => 0xf2,
            Op::Hexlify => 0xf3,
        }
    }

    /// Aplica la operación a un mensaje.
    pub fn aplicar(&self, mensaje: &[u8]) -> Result<Vec<u8>, Error> {
        let max_mensaje = if *self == Op::Hexlify {
            MAX_RESULTADO / 2
        } else {
            MAX_RESULTADO
        };
        if mensaje.len() > max_mensaje {
            return error(format!("mensaje demasiado largo para {self}: {} bytes", mensaje.len()));
        }
        let resultado = match self {
            Op::Sha256 => sha256(mensaje).to_vec(),
            Op::Append(arg) => [mensaje, arg].concat(),
            Op::Prepend(arg) => [arg.as_slice(), mensaje].concat(),
            Op::Reverse | Op::Hexlify if mensaje.is_empty() => {
                return error(format!("{self} de un mensaje vacío"));
            }
            Op::Reverse => mensaje.iter().rev().copied().collect(),
            Op::Hexlify => hex(mensaje).into_bytes(),
        };
        if resultado.is_empty() || resultado.len() > MAX_RESULTADO {
            return error(format!("resultado de {self} de {} bytes", resultado.len()));
        }
        Ok(resultado)
    }
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Op::Sha256 => f.write_str("sha256"),
            Op::Append(a) => write!(f, "append {}", hex(a)),
            Op::Prepend(a) => write!(f, "prepend {}", hex(a)),
            Op::Reverse => f.write_str("reverse"),
            Op::Hexlify => f.write_str("hexlify"),
        }
    }
}

/// Una atestación: dónde consta el mensaje de su nodo.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Atestacion {
    /// Pendiente en el calendario de la URI.
    Pendiente(String),
    /// En la cabecera del bloque de Bitcoin de esa altura: el mensaje es su
    /// raíz de Merkle.
    Bitcoin(u32),
    /// Otra, que se conserva tal cual: su etiqueta y su contenido.
    Desconocida([u8; 8], Vec<u8>),
}

impl Atestacion {
    /// La etiqueta de la atestación.
    pub fn etiqueta(&self) -> [u8; 8] {
        match self {
            Atestacion::Pendiente(_) => ETIQUETA_PENDIENTE,
            Atestacion::Bitcoin(_) => ETIQUETA_BITCOIN,
            Atestacion::Desconocida(e, _) => *e,
        }
    }

    fn contenido(&self) -> Vec<u8> {
        match self {
            Atestacion::Pendiente(uri) => {
                let mut e = Escritor::default();
                e.varbytes(uri.as_bytes());
                e.0
            }
            Atestacion::Bitcoin(altura) => {
                let mut e = Escritor::default();
                e.varint(u64::from(*altura));
                e.0
            }
            Atestacion::Desconocida(_, c) => c.clone(),
        }
    }
}

/// El orden de la referencia: por etiqueta, y dentro de cada tipo por la URI,
/// la altura o el contenido.
impl Ord for Atestacion {
    fn cmp(&self, otra: &Self) -> Ordering {
        self.etiqueta().cmp(&otra.etiqueta()).then_with(|| match (self, otra) {
            (Atestacion::Pendiente(a), Atestacion::Pendiente(b)) => a.as_bytes().cmp(b.as_bytes()),
            (Atestacion::Bitcoin(a), Atestacion::Bitcoin(b)) => a.cmp(b),
            (Atestacion::Desconocida(_, a), Atestacion::Desconocida(_, b)) => a.cmp(b),
            // Misma etiqueta y tipos distintos: una `Desconocida` con la
            // etiqueta de un tipo conocido, que la lectura no produce.
            (a, b) => a.contenido().cmp(&b.contenido()),
        })
    }
}

impl PartialOrd for Atestacion {
    fn partial_cmp(&self, otra: &Self) -> Option<Ordering> {
        Some(self.cmp(otra))
    }
}

/// Un nodo del árbol: su mensaje, sus atestaciones y sus operaciones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marca {
    /// El mensaje del nodo.
    pub mensaje: Vec<u8>,
    /// Las atestaciones del mensaje.
    pub atestaciones: BTreeSet<Atestacion>,
    /// Las operaciones que salen del mensaje, con el nodo de su resultado.
    pub ops: BTreeMap<Op, Marca>,
}

impl Marca {
    /// Un nodo sin atestaciones ni operaciones.
    pub fn nueva(mensaje: &[u8]) -> Marca {
        Marca {
            mensaje: mensaje.to_vec(),
            atestaciones: BTreeSet::new(),
            ops: BTreeMap::new(),
        }
    }

    /// Añade una operación al nodo (o toma la que ya está) y devuelve el nodo
    /// de su resultado.
    pub fn op(&mut self, op: Op) -> Result<&mut Marca, Error> {
        let resultado = op.aplicar(&self.mensaje)?;
        Ok(self.ops.entry(op).or_insert_with(|| Marca::nueva(&resultado)))
    }

    /// Lee la marca de `mensaje` tal como la sirve un calendario. Tienen que
    /// leerse todos los bytes.
    pub fn leer(datos: &[u8], mensaje: &[u8]) -> Result<Marca, Error> {
        let mut l = Lector { datos, pos: 0 };
        let marca = leer_nodo(&mut l, mensaje.to_vec(), MAX_PROFUNDIDAD)?;
        l.fin()?;
        Ok(marca)
    }

    /// Escribe la marca. Un nodo sin atestaciones ni operaciones no se puede
    /// escribir.
    pub fn escribir(&self) -> Result<Vec<u8>, Error> {
        let mut e = Escritor::default();
        escribir_nodo(&mut e, self)?;
        Ok(e.0)
    }

    /// Une a esta marca otra del mismo mensaje: sus atestaciones y sus
    /// operaciones, en profundidad.
    pub fn fusionar(&mut self, otra: Marca) -> Result<(), Error> {
        if self.mensaje != otra.mensaje {
            return error("no se pueden fusionar marcas de mensajes distintos");
        }
        self.atestaciones.extend(otra.atestaciones);
        for (op, sub) in otra.ops {
            match self.ops.get_mut(&op) {
                Some(nuestra) => nuestra.fusionar(sub)?,
                None => {
                    self.ops.insert(op, sub);
                }
            }
        }
        Ok(())
    }

    /// Une `otra` en cada nodo cuyo mensaje es el suyo. Es como se completa
    /// una atestación pendiente con lo que responde el calendario. Devuelve
    /// cuántos nodos ha tocado.
    pub fn fusionar_en(&mut self, otra: &Marca) -> Result<usize, Error> {
        let mut tocados = 0;
        if self.mensaje == otra.mensaje {
            self.fusionar(otra.clone())?;
            tocados += 1;
        }
        for sub in self.ops.values_mut() {
            tocados += sub.fusionar_en(otra)?;
        }
        Ok(tocados)
    }

    /// Todas las atestaciones del árbol, con el mensaje al que llegan, en el
    /// orden en que se escriben.
    pub fn todas(&self) -> Vec<(&[u8], &Atestacion)> {
        let mut v: Vec<(&[u8], &Atestacion)> = self.atestaciones.iter().map(|a| (self.mensaje.as_slice(), a)).collect();
        for sub in self.ops.values() {
            v.extend(sub.todas());
        }
        v
    }
}

/// Lee un fichero `.ots`. La operación del fichero tiene que ser sha256, y el
/// resumen es el mensaje de la marca que devuelve.
pub fn leer_fichero(datos: &[u8]) -> Result<Marca, Error> {
    let mut l = Lector { datos, pos: 0 };
    if l.bytes(CABECERA.len()).ok() != Some(CABECERA.as_slice()) {
        return error("no es un fichero .ots: la cabecera no coincide");
    }
    let version = l.u8()?;
    if version != VERSION {
        return error(format!("versión {version} del fichero .ots no admitida"));
    }
    let op = l.u8()?;
    if op != Op::Sha256.etiqueta() {
        return error(format!("la operación del fichero tiene que ser sha256, no 0x{op:02x}"));
    }
    let resumen = l.bytes(32)?.to_vec();
    let marca = leer_nodo(&mut l, resumen, MAX_PROFUNDIDAD)?;
    l.fin()?;
    Ok(marca)
}

/// Escribe un fichero `.ots` con la marca, cuyo mensaje es el resumen SHA-256.
pub fn escribir_fichero(marca: &Marca) -> Result<Vec<u8>, Error> {
    if marca.mensaje.len() != 32 {
        return error("el resumen de un fichero .ots con sha256 tiene 32 bytes");
    }
    let mut e = Escritor::default();
    e.0.extend_from_slice(CABECERA);
    e.0.push(VERSION);
    e.0.push(Op::Sha256.etiqueta());
    e.0.extend_from_slice(&marca.mensaje);
    escribir_nodo(&mut e, marca)?;
    Ok(e.0)
}

/// La raíz de Merkle de una atestación de Bitcoin tal como la enseñan los
/// exploradores y `bitcoin-cli getblockheader`: los bytes al revés.
pub fn raiz_merkle_mostrada(mensaje: &[u8]) -> String {
    let al_reves: Vec<u8> = mensaje.iter().rev().copied().collect();
    hex(&al_reves)
}

struct Lector<'a> {
    datos: &'a [u8],
    pos: usize,
}

impl<'a> Lector<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let fin = self.pos.checked_add(n).filter(|f| *f <= self.datos.len());
        let Some(fin) = fin else {
            return error("la prueba se corta antes de tiempo");
        };
        let b = &self.datos[self.pos..fin];
        self.pos = fin;
        Ok(b)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.bytes(1)?[0])
    }

    fn varint(&mut self) -> Result<u64, Error> {
        let mut valor: u64 = 0;
        for i in 0..MAX_BYTES_VARINT {
            let b = self.u8()?;
            valor |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(valor);
            }
        }
        error("varint de más de 63 bits")
    }

    fn varbytes(&mut self, max: usize, min: usize) -> Result<&'a [u8], Error> {
        let n = self.varint()?;
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        if n > max {
            return error(format!("un campo de {n} bytes supera el máximo de {max}"));
        }
        if n < min {
            return error(format!("un campo de {n} bytes no llega al mínimo de {min}"));
        }
        self.bytes(n)
    }

    fn fin(&self) -> Result<(), Error> {
        if self.pos == self.datos.len() {
            Ok(())
        } else {
            error(format!("sobran {} bytes al final", self.datos.len() - self.pos))
        }
    }
}

#[derive(Default)]
struct Escritor(Vec<u8>);

impl Escritor {
    fn varint(&mut self, mut valor: u64) {
        loop {
            let b = (valor & 0x7f) as u8;
            valor >>= 7;
            if valor == 0 {
                self.0.push(b);
                return;
            }
            self.0.push(b | 0x80);
        }
    }

    fn varbytes(&mut self, datos: &[u8]) {
        self.varint(datos.len() as u64);
        self.0.extend_from_slice(datos);
    }
}

fn leer_nodo(l: &mut Lector<'_>, mensaje: Vec<u8>, profundidad: usize) -> Result<Marca, Error> {
    if profundidad == 0 {
        return error("la prueba supera la profundidad máxima");
    }
    let mut marca = Marca {
        mensaje,
        atestaciones: BTreeSet::new(),
        ops: BTreeMap::new(),
    };
    let mut etiqueta = l.u8()?;
    while etiqueta == 0xff {
        let rama = l.u8()?;
        leer_rama(l, &mut marca, rama, profundidad)?;
        etiqueta = l.u8()?;
    }
    leer_rama(l, &mut marca, etiqueta, profundidad)?;
    Ok(marca)
}

fn leer_rama(l: &mut Lector<'_>, marca: &mut Marca, etiqueta: u8, profundidad: usize) -> Result<(), Error> {
    if etiqueta == 0x00 {
        let a = leer_atestacion(l)?;
        marca.atestaciones.insert(a);
        return Ok(());
    }
    let op = match etiqueta {
        0x08 => Op::Sha256,
        0xf0 => Op::Append(l.varbytes(MAX_RESULTADO, 1)?.to_vec()),
        0xf1 => Op::Prepend(l.varbytes(MAX_RESULTADO, 1)?.to_vec()),
        0xf2 => Op::Reverse,
        0xf3 => Op::Hexlify,
        0x02 => return error("operación sha1 no admitida (D29)"),
        0x03 => return error("operación ripemd160 no admitida (D29)"),
        0x67 => return error("operación keccak256 no admitida (D29)"),
        otra => return error(format!("operación desconocida 0x{otra:02x}")),
    };
    if marca.ops.contains_key(&op) {
        return error(format!("operación {op} repetida en una bifurcación"));
    }
    let resultado = op.aplicar(&marca.mensaje)?;
    let sub = leer_nodo(l, resultado, profundidad - 1)?;
    marca.ops.insert(op, sub);
    Ok(())
}

fn leer_atestacion(l: &mut Lector<'_>) -> Result<Atestacion, Error> {
    let mut etiqueta = [0u8; 8];
    etiqueta.copy_from_slice(l.bytes(8)?);
    let contenido = l.varbytes(MAX_ATESTACION, 0)?;
    let mut c = Lector {
        datos: contenido,
        pos: 0,
    };
    let a = if etiqueta == ETIQUETA_PENDIENTE {
        let uri = c.varbytes(MAX_URI, 0)?;
        if let Some(b) = uri.iter().find(|b| !CARACTERES_URI.contains(b)) {
            return error(format!(
                "la URI de una atestación pendiente lleva el carácter 0x{b:02x}"
            ));
        }
        // Todos los caracteres admitidos son ASCII.
        Atestacion::Pendiente(uri.iter().map(|b| char::from(*b)).collect())
    } else if etiqueta == ETIQUETA_BITCOIN {
        let altura = c.varint()?;
        let Ok(altura) = u32::try_from(altura) else {
            return error(format!("altura de bloque {altura} demasiado grande"));
        };
        Atestacion::Bitcoin(altura)
    } else {
        return Ok(Atestacion::Desconocida(etiqueta, contenido.to_vec()));
    };
    c.fin()?;
    Ok(a)
}

fn escribir_atestacion(e: &mut Escritor, a: &Atestacion) {
    e.0.extend_from_slice(&a.etiqueta());
    e.varbytes(&a.contenido());
}

fn escribir_nodo(e: &mut Escritor, marca: &Marca) -> Result<(), Error> {
    // El orden de la referencia: todas las atestaciones menos la última con
    // `ff 00`; luego, si no hay operaciones, la última con `00`; si las hay, la
    // última con `ff 00`, todas las operaciones menos la última con `ff`, y la
    // última operación sin marca.
    let atestaciones: Vec<&Atestacion> = marca.atestaciones.iter().collect();
    let ops: Vec<(&Op, &Marca)> = marca.ops.iter().collect();
    let (resto_a, ultima_a) = match atestaciones.split_last() {
        Some((u, r)) => (r, Some(*u)),
        None => (&[][..], None),
    };
    for a in resto_a {
        e.0.extend_from_slice(&[0xff, 0x00]);
        escribir_atestacion(e, a);
    }
    match (ultima_a, ops.split_last()) {
        (Some(a), None) => {
            e.0.push(0x00);
            escribir_atestacion(e, a);
        }
        (ultima_a, Some(((op, sub), resto_ops))) => {
            if let Some(a) = ultima_a {
                e.0.extend_from_slice(&[0xff, 0x00]);
                escribir_atestacion(e, a);
            }
            for (o, s) in resto_ops {
                e.0.push(0xff);
                escribir_op(e, o);
                escribir_nodo(e, s)?;
            }
            escribir_op(e, op);
            escribir_nodo(e, sub)?;
        }
        (None, None) => return error("un nodo sin atestaciones ni operaciones no se puede escribir"),
    }
    Ok(())
}

fn escribir_op(e: &mut Escritor, op: &Op) {
    e.0.push(op.etiqueta());
    if let Op::Append(a) | Op::Prepend(a) = op {
        e.varbytes(a);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const URI_A: &str = "https://alice.calendario.example";
    const URI_B: &str = "https://bob.calendario.example";

    /// Lo que respondería un calendario: prepend de la hora, append de un MAC,
    /// sha256 y la atestación pendiente.
    fn respuesta(c: &[u8], uri: &str, mac: u8) -> Marca {
        let mut m = Marca::nueva(c);
        let hoja = m
            .op(Op::Prepend(vec![0x65, 0x4a, 0x3b, 0x2c]))
            .unwrap()
            .op(Op::Append(vec![mac; 8]))
            .unwrap()
            .op(Op::Sha256)
            .unwrap();
        hoja.atestaciones.insert(Atestacion::Pendiente(uri.into()));
        m
    }

    fn c() -> Vec<u8> {
        sha256(b"un compromiso inventado").to_vec()
    }

    #[test]
    fn fichero_pendiente_byte_a_byte() {
        let mut m = Marca::nueva(&c());
        m.atestaciones.insert(Atestacion::Pendiente("https://a.example".into()));
        let f = escribir_fichero(&m).unwrap();
        let mut esperado = CABECERA.to_vec();
        esperado.extend([0x01, 0x08]);
        esperado.extend(c());
        esperado.push(0x00);
        esperado.extend(ETIQUETA_PENDIENTE);
        esperado.extend([0x12, 0x11]);
        esperado.extend(b"https://a.example");
        assert_eq!(f, esperado);
        assert_eq!(leer_fichero(&f).unwrap(), m);
    }

    #[test]
    fn ida_y_vuelta_con_dos_calendarios_y_bitcoin() {
        let mut m = respuesta(&c(), URI_A, 1);
        m.fusionar(respuesta(&c(), URI_B, 2)).unwrap();
        // El calendario A confirma: su mensaje pendiente llega a un bloque.
        let (pendiente, _) = m.todas()[0];
        let mut mejora = Marca::nueva(pendiente);
        mejora
            .op(Op::Append(vec![7; 32]))
            .unwrap()
            .op(Op::Sha256)
            .unwrap()
            .op(Op::Sha256)
            .unwrap()
            .atestaciones
            .insert(Atestacion::Bitcoin(812_345));
        assert_eq!(m.fusionar_en(&mejora).unwrap(), 1);
        let f = escribir_fichero(&m).unwrap();
        let leida = leer_fichero(&f).unwrap();
        assert_eq!(leida, m);
        assert_eq!(escribir_fichero(&leida).unwrap(), f);
        let tipos: Vec<_> = leida.todas().into_iter().map(|(_, a)| a.clone()).collect();
        assert_eq!(tipos.len(), 3);
        assert!(tipos.contains(&Atestacion::Bitcoin(812_345)));
        assert!(tipos.contains(&Atestacion::Pendiente(URI_A.into())));
        assert!(tipos.contains(&Atestacion::Pendiente(URI_B.into())));
    }

    #[test]
    fn marca_de_calendario_sin_cabecera() {
        let m = respuesta(&c(), URI_A, 1);
        let b = m.escribir().unwrap();
        assert_eq!(Marca::leer(&b, &c()).unwrap(), m);
        // La misma respuesta no es una marca de otro mensaje: la hoja cambia,
        // pero se lee; quien la usa compara las atestaciones con su `c`.
        let otra = Marca::leer(&b, &[1; 32]).unwrap();
        assert_ne!(otra.todas()[0].0, m.todas()[0].0);
    }

    #[test]
    fn atestacion_desconocida_se_conserva() {
        let mut m = Marca::nueva(&c());
        m.atestaciones
            .insert(Atestacion::Desconocida([1, 2, 3, 4, 5, 6, 7, 8], vec![9, 9]));
        m.atestaciones.insert(Atestacion::Bitcoin(1));
        let f = escribir_fichero(&m).unwrap();
        assert_eq!(leer_fichero(&f).unwrap(), m);
    }

    fn con_cola(cola: &[u8]) -> Vec<u8> {
        let mut f = CABECERA.to_vec();
        f.extend([0x01, 0x08]);
        f.extend(c());
        f.extend(cola);
        f
    }

    fn bitcoin(altura_varint: &[u8]) -> Vec<u8> {
        let mut v = vec![0x00];
        v.extend(ETIQUETA_BITCOIN);
        v.push(altura_varint.len() as u8);
        v.extend(altura_varint);
        v
    }

    #[test]
    fn limites() {
        let falla = |datos: Vec<u8>, texto: &str| {
            let e = leer_fichero(&datos).unwrap_err();
            assert!(e.0.contains(texto), "«{}» no contiene «{texto}»", e.0);
        };
        // Altura de 32 bits: vale; de 33, no.
        assert!(leer_fichero(&con_cola(&bitcoin(&[0xff, 0xff, 0xff, 0xff, 0x0f]))).is_ok());
        falla(con_cola(&bitcoin(&[0x80, 0x80, 0x80, 0x80, 0x10])), "altura");
        // Un varint de diez bytes.
        falla(con_cola(&bitcoin(&[0xff; 10])), "63 bits");
        // URI con un carácter fuera del juego.
        let mut p = vec![0x00];
        p.extend(ETIQUETA_PENDIENTE);
        p.extend([0x0b, 0x0a]);
        p.extend(b"https://a?");
        falla(con_cola(&p), "carácter");
        // URI de 1001 caracteres.
        let mut p = vec![0x00];
        p.extend(ETIQUETA_PENDIENTE);
        let mut uri = Escritor::default();
        uri.varbytes(&[b'a'; MAX_URI + 1]);
        let mut cont = Escritor::default();
        cont.varbytes(&uri.0);
        p.extend(cont.0);
        falla(con_cola(&p), "máximo");
        // Contenido de una atestación conocida con bytes de más.
        let mut p = vec![0x00];
        p.extend(ETIQUETA_BITCOIN);
        p.extend([0x02, 0x01, 0x00]);
        falla(con_cola(&p), "sobran");
        // Operación repetida tras una bifurcación.
        let mut p = vec![0xff, 0x08];
        p.extend(bitcoin(&[1]));
        p.push(0x08);
        p.extend(bitcoin(&[2]));
        falla(con_cola(&p), "repetida");
        // Operaciones que no se admiten (D29) y una desconocida.
        falla(con_cola(&[0x02]), "sha1");
        falla(con_cola(&[0x03]), "ripemd160");
        falla(con_cola(&[0x67]), "keccak256");
        falla(con_cola(&[0x42]), "desconocida");
        // Argumento vacío y argumento que pasa del máximo.
        falla(con_cola(&[0xf0, 0x00]), "mínimo");
        let mut p = vec![0xf0];
        let mut arg = Escritor::default();
        arg.varbytes(&[1; MAX_RESULTADO]);
        p.extend(arg.0);
        p.extend(bitcoin(&[1]));
        falla(con_cola(&p), "resultado");
        // Bytes de más al final.
        let mut p = bitcoin(&[1]);
        p.push(0);
        falla(con_cola(&p), "sobran");
        // Cortado.
        falla(con_cola(&[0xff]), "se corta");
        // Demasiado profundo: 256 reverse seguidos y una atestación.
        let mut p = vec![0xf2; MAX_PROFUNDIDAD];
        p.extend(bitcoin(&[1]));
        falla(con_cola(&p), "profundidad");
        let mut p = vec![0xf2; MAX_PROFUNDIDAD - 1];
        p.extend(bitcoin(&[1]));
        assert!(leer_fichero(&con_cola(&p)).is_ok());
        // Cabecera, versión y operación del fichero.
        let mut f = con_cola(&bitcoin(&[1]));
        f[0] = 1;
        falla(f, "cabecera");
        let mut f = con_cola(&bitcoin(&[1]));
        f[31] = 2;
        falla(f, "versión");
        let mut f = con_cola(&bitcoin(&[1]));
        f[32] = 0x02;
        falla(f, "sha256");
    }

    #[test]
    fn operaciones() {
        assert_eq!(Op::Reverse.aplicar(&[1, 2, 3]).unwrap(), vec![3, 2, 1]);
        assert_eq!(Op::Hexlify.aplicar(&[0xab]).unwrap(), b"ab".to_vec());
        assert!(Op::Reverse.aplicar(&[]).is_err());
        assert!(Op::Hexlify.aplicar(&[]).is_err());
        assert!(Op::Hexlify.aplicar(&[0; MAX_RESULTADO / 2 + 1]).is_err());
        assert_eq!(raiz_merkle_mostrada(&[0x01, 0x02, 0xff]), "ff0201".to_string());
    }

    #[test]
    fn un_nodo_vacio_no_se_escribe() {
        assert!(Marca::nueva(&c()).escribir().is_err());
        assert!(escribir_fichero(&Marca::nueva(&[1; 31])).is_err());
    }

    #[test]
    fn fusionar_mensajes_distintos_falla() {
        let mut a = respuesta(&c(), URI_A, 1);
        assert!(a.fusionar(respuesta(&[1; 32], URI_B, 1)).is_err());
    }
}
