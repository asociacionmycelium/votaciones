//! El almacenamiento de los registros (D24): una interfaz y dos
//! implementaciones, SQLite y PostgreSQL, que pasan la misma batería de tests.
//!
//! Cada cadena es el registro de un asunto (D11) o el de un órgano (D15, con
//! `asunto` a `None`). Las cabeceras y los sellos se guardan aparte de los
//! contenidos y sus nonces (D19): borrar un contenido (R17) no toca la cadena.
//! La base de datos no deja cambiar ni borrar una cabecera.
//!
//! El almacenamiento no es de confianza (D14): lo que guarda se comprueba con
//! el verificador. Aun así, rechaza lo que rompería la cadena: un número que
//! no sigue, un `anterior` que no es el de la cabecera previa, un compromiso
//! que no corresponde a su contenido o una fecha anterior a la de la entrada
//! previa.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use serde_json::{Map, Value, json};
use votaciones_registro::formato::{compromiso_contenido, de_hex, hash_entrada, hex};
use votaciones_reglas::{fecha_rfc3339, fecha_unix};

use crate::config::{Categoria, Conservacion, Plazo};

pub mod postgres;
pub mod sqlite;

/// Un problema al guardar o leer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Lo que se pide rompería la cadena o no tiene la forma del registro.
    Cadena(String),
    /// La cadena no existe.
    NoExiste(String),
    /// Error de la base de datos.
    Base(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Cadena(m) => write!(f, "la cadena no lo admite: {m}"),
            Error::NoExiste(m) => write!(f, "no existe: {m}"),
            Error::Base(m) => write!(f, "base de datos: {m}"),
        }
    }
}

impl std::error::Error for Error {}

/// El resultado de una operación del almacenamiento.
pub type Resultado<T> = Result<T, Error>;

/// Las reglas que se aplican a un asunto, como van en la exportación.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReglasExportadas {
    /// Nombre del fichero.
    pub fichero: String,
    /// El YAML entero.
    pub yaml: String,
}

impl ReglasExportadas {
    /// Las reglas de la exportación de un asunto: las que citó su apertura
    /// (D9, D48).
    pub fn de(exportacion: &Value) -> Resultado<ReglasExportadas> {
        let r = exportacion
            .get("reglas")
            .ok_or_else(|| Error::Cadena("la exportación no tiene reglas".into()))?;
        Ok(ReglasExportadas {
            fichero: texto(r, "fichero")?.to_string(),
            yaml: texto(r, "yaml")?.to_string(),
        })
    }
}

/// Una entrada con su contenido todavía guardado: lo que mira el borrado por
/// plazos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConContenido {
    /// El órgano de la cadena.
    pub organo: String,
    /// El asunto, o `None` en el registro del órgano.
    pub asunto: Option<String>,
    /// Número de la entrada.
    pub n: i64,
    /// Tipo de la entrada.
    pub tipo: String,
    /// Fecha de la cabecera.
    pub fecha: String,
}

/// Un acta del libro de actas, para el borrado por plazos (D47).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnElLibro {
    /// El órgano del libro.
    pub organo: String,
    /// El asunto del acta.
    pub asunto: String,
    /// La fecha del sello `acta_visada`.
    pub fecha: String,
}

/// Un aviso en cola para un miembro (D65). No lleva la dirección: se lee al
/// enviarlo, para que borrarla valga desde ese momento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aviso {
    /// El órgano.
    pub organo: String,
    /// La cadena de la entrada: el asunto, o `None` en el registro del órgano.
    pub cadena: Option<String>,
    /// El número de la entrada, o -1 en el correo de prueba.
    pub n: i64,
    /// A quién se avisa, por su seudónimo.
    pub miembro: String,
    /// De qué se avisa: el tipo de la entrada, o `prueba`.
    pub motivo: String,
    /// El asunto al que lleva el enlace, si hay uno.
    pub asunto: Option<String>,
    /// La fecha que acompaña al aviso (hasta cuándo se vota, cuándo es la
    /// reunión), en RFC 3339.
    pub plazo: Option<String>,
    /// Cuántas veces ha fallado el envío.
    pub intentos: i64,
    /// Cuándo se vuelve a intentar, en segundos desde 1970.
    pub proximo: i64,
    /// Desde cuándo ya no se envía, en segundos desde 1970.
    pub caduca: i64,
}

/// La interfaz del almacenamiento. Cada operación es atómica.
pub trait Almacen: Send + Sync {
    /// Crea una cadena vacía. Un asunto lleva sus reglas; el registro de un
    /// órgano, no.
    fn crear_cadena(
        &self,
        organo: &str,
        asunto: Option<&str>,
        reglas: Option<&ReglasExportadas>,
    ) -> impl Future<Output = Resultado<()>> + Send;

    /// Añade una entrada al final de la cadena. El número y el `anterior` los
    /// calcula el almacenamiento dentro de la misma transacción, así que dos
    /// entradas a la vez no bifurcan la cadena. Devuelve la cabecera.
    fn anadir(
        &self,
        organo: &str,
        asunto: Option<&str>,
        tipo: &str,
        fecha: &str,
        contenido: &Value,
        nonce: &[u8; 32],
    ) -> impl Future<Output = Resultado<Value>> + Send;

    /// Añade una entrada ya hecha, tal cual: la usa [`importar`] para cargar
    /// una exportación. Su contenido puede estar borrado.
    fn anadir_hecha(
        &self,
        cabecera: &Value,
        contenido: Option<(&Value, &[u8; 32])>,
    ) -> impl Future<Output = Resultado<()>> + Send;

    /// Guarda un sello de la cadena, tal como va en la exportación. Si ya hay
    /// uno con la misma fase y la misma entrada, lo sustituye: es como se
    /// completan las pruebas de OpenTimestamps.
    fn guardar_sello(
        &self,
        organo: &str,
        asunto: Option<&str>,
        sello: &Value,
    ) -> impl Future<Output = Resultado<()>> + Send;

    /// La exportación de la cadena (R16). Un contenido borrado sale como
    /// `"contenido": null, "nonce": null`.
    fn exportar(&self, organo: &str, asunto: Option<&str>) -> impl Future<Output = Resultado<Value>> + Send;

    /// Los asuntos de un órgano que tienen cadena, en orden.
    fn asuntos(&self, organo: &str) -> impl Future<Output = Resultado<Vec<String>>> + Send;

    /// Las entradas que todavía tienen su contenido.
    fn con_contenido(&self) -> impl Future<Output = Resultado<Vec<ConContenido>>> + Send;

    /// Borra el contenido de una entrada y su nonce (R17, D19). La cabecera
    /// se queda. Devuelve si había algo que borrar.
    fn borrar_contenido(
        &self,
        organo: &str,
        asunto: Option<&str>,
        n: i64,
    ) -> impl Future<Output = Resultado<bool>> + Send;

    /// Guarda el borrador de la constitución de un órgano: el acto y las
    /// firmas que han llegado (D33). Va fuera del registro, con los
    /// contenidos, y se puede cambiar: sustituye al que hubiera.
    fn guardar_borrador(&self, organo: &str, borrador: &Value) -> impl Future<Output = Resultado<()>> + Send;

    /// El borrador de la constitución del órgano, si lo hay.
    fn borrador(&self, organo: &str) -> impl Future<Output = Resultado<Option<Value>>> + Send;

    /// Borra el borrador de la constitución del órgano, si lo hay.
    fn borrar_borrador(&self, organo: &str) -> impl Future<Output = Resultado<()>> + Send;

    /// Guarda en el libro de actas del órgano el acta visada de un asunto,
    /// con sus pruebas, tal como sale en el libro (D47). `fecha` es la del
    /// sello `acta_visada`, desde la que cuenta su plazo. Va con los
    /// contenidos. Si el asunto ya tiene su acta en el libro, no la cambia.
    /// Devuelve si la ha guardado.
    fn guardar_en_el_libro(
        &self,
        organo: &str,
        asunto: &str,
        fecha: &str,
        acta: &Value,
    ) -> impl Future<Output = Resultado<bool>> + Send;

    /// El libro de actas de un órgano, por fecha y asunto.
    fn libro(&self, organo: &str) -> impl Future<Output = Resultado<Vec<Value>>> + Send;

    /// El acta de un asunto en el libro de actas, si está.
    fn en_el_libro(&self, organo: &str, asunto: &str) -> impl Future<Output = Resultado<Option<Value>>> + Send;

    /// Lo que hay en los libros de actas de la instancia: órgano, asunto y
    /// fecha de cada acta. Lo mira el borrado por plazos.
    fn indice_del_libro(&self) -> impl Future<Output = Resultado<Vec<EnElLibro>>> + Send;

    /// Borra un acta del libro de actas (R17, D47). Devuelve si estaba.
    fn borrar_del_libro(&self, organo: &str, asunto: &str) -> impl Future<Output = Resultado<bool>> + Send;

    /// Guarda la dirección a la que un miembro quiere los avisos (D65). Va con
    /// los contenidos: es un dato personal que se borra de verdad.
    fn guardar_direccion(
        &self,
        organo: &str,
        miembro: &str,
        direccion: &str,
    ) -> impl Future<Output = Resultado<()>> + Send;

    /// La dirección de un miembro, si la ha puesto.
    fn direccion(&self, organo: &str, miembro: &str) -> impl Future<Output = Resultado<Option<String>>> + Send;

    /// Borra la dirección de un miembro y sus avisos sin enviar. Devuelve si
    /// tenía.
    fn borrar_direccion(&self, organo: &str, miembro: &str) -> impl Future<Output = Resultado<bool>> + Send;

    /// Los miembros de un órgano que tienen dirección, en orden.
    fn con_direccion(&self, organo: &str) -> impl Future<Output = Resultado<Vec<String>>> + Send;

    /// Enlaza una cuenta de la organización con una credencial, su `id` y su
    /// clave en un texto (D66). Cada cuenta tiene una credencial y cada
    /// credencial una cuenta: el enlace nuevo sustituye a los que hubiera. Va
    /// con los contenidos.
    fn enlazar_cuenta(&self, cuenta: &str, credencial: &str) -> impl Future<Output = Resultado<()>> + Send;

    /// La credencial enlazada a una cuenta.
    fn credencial_de_cuenta(&self, cuenta: &str) -> impl Future<Output = Resultado<Option<String>>> + Send;

    /// Quita el enlace de una credencial. Devuelve si tenía.
    fn desenlazar_cuenta(&self, credencial: &str) -> impl Future<Output = Resultado<bool>> + Send;

    /// Las credenciales que tienen una cuenta enlazada.
    fn credenciales_enlazadas(&self) -> impl Future<Output = Resultado<Vec<String>>> + Send;

    /// Hasta qué entrada se ha avisado en cada cadena de un órgano: el asunto,
    /// o vacío para el registro del órgano, y el número de la entrada.
    fn cursores_de_avisos(&self, organo: &str) -> impl Future<Output = Resultado<BTreeMap<String, i64>>> + Send;

    /// Mueve los cursores de un órgano y encola sus avisos, todo o nada. Un
    /// aviso de la misma entrada al mismo miembro sustituye al que hubiera.
    fn encolar_avisos(
        &self,
        organo: &str,
        cursores: &BTreeMap<String, i64>,
        avisos: &[Aviso],
    ) -> impl Future<Output = Resultado<()>> + Send;

    /// Los avisos en cola de toda la instancia, por la hora de su próximo
    /// intento.
    fn avisos_en_cola(&self) -> impl Future<Output = Resultado<Vec<Aviso>>> + Send;

    /// Cambia los intentos y el próximo intento de un aviso de la cola.
    fn aplazar_aviso(&self, aviso: &Aviso) -> impl Future<Output = Resultado<()>> + Send;

    /// Quita un aviso de la cola, si no lo ha sustituido otro.
    fn quitar_aviso(&self, aviso: &Aviso) -> impl Future<Output = Resultado<()>> + Send;
}

/// Un almacenamiento compartido es un almacenamiento: así la API y otras
/// tareas pueden usar el mismo.
impl<A: Almacen> Almacen for std::sync::Arc<A> {
    fn crear_cadena(
        &self,
        organo: &str,
        asunto: Option<&str>,
        reglas: Option<&ReglasExportadas>,
    ) -> impl Future<Output = Resultado<()>> + Send {
        (**self).crear_cadena(organo, asunto, reglas)
    }

    fn anadir(
        &self,
        organo: &str,
        asunto: Option<&str>,
        tipo: &str,
        fecha: &str,
        contenido: &Value,
        nonce: &[u8; 32],
    ) -> impl Future<Output = Resultado<Value>> + Send {
        (**self).anadir(organo, asunto, tipo, fecha, contenido, nonce)
    }

    fn anadir_hecha(
        &self,
        cabecera: &Value,
        contenido: Option<(&Value, &[u8; 32])>,
    ) -> impl Future<Output = Resultado<()>> + Send {
        (**self).anadir_hecha(cabecera, contenido)
    }

    fn guardar_sello(
        &self,
        organo: &str,
        asunto: Option<&str>,
        sello: &Value,
    ) -> impl Future<Output = Resultado<()>> + Send {
        (**self).guardar_sello(organo, asunto, sello)
    }

    fn exportar(&self, organo: &str, asunto: Option<&str>) -> impl Future<Output = Resultado<Value>> + Send {
        (**self).exportar(organo, asunto)
    }

    fn asuntos(&self, organo: &str) -> impl Future<Output = Resultado<Vec<String>>> + Send {
        (**self).asuntos(organo)
    }

    fn con_contenido(&self) -> impl Future<Output = Resultado<Vec<ConContenido>>> + Send {
        (**self).con_contenido()
    }

    fn borrar_contenido(
        &self,
        organo: &str,
        asunto: Option<&str>,
        n: i64,
    ) -> impl Future<Output = Resultado<bool>> + Send {
        (**self).borrar_contenido(organo, asunto, n)
    }

    fn guardar_borrador(&self, organo: &str, borrador: &Value) -> impl Future<Output = Resultado<()>> + Send {
        (**self).guardar_borrador(organo, borrador)
    }

    fn borrador(&self, organo: &str) -> impl Future<Output = Resultado<Option<Value>>> + Send {
        (**self).borrador(organo)
    }

    fn borrar_borrador(&self, organo: &str) -> impl Future<Output = Resultado<()>> + Send {
        (**self).borrar_borrador(organo)
    }

    fn guardar_en_el_libro(
        &self,
        organo: &str,
        asunto: &str,
        fecha: &str,
        acta: &Value,
    ) -> impl Future<Output = Resultado<bool>> + Send {
        (**self).guardar_en_el_libro(organo, asunto, fecha, acta)
    }

    fn libro(&self, organo: &str) -> impl Future<Output = Resultado<Vec<Value>>> + Send {
        (**self).libro(organo)
    }

    fn en_el_libro(&self, organo: &str, asunto: &str) -> impl Future<Output = Resultado<Option<Value>>> + Send {
        (**self).en_el_libro(organo, asunto)
    }

    fn indice_del_libro(&self) -> impl Future<Output = Resultado<Vec<EnElLibro>>> + Send {
        (**self).indice_del_libro()
    }

    fn borrar_del_libro(&self, organo: &str, asunto: &str) -> impl Future<Output = Resultado<bool>> + Send {
        (**self).borrar_del_libro(organo, asunto)
    }

    fn guardar_direccion(
        &self,
        organo: &str,
        miembro: &str,
        direccion: &str,
    ) -> impl Future<Output = Resultado<()>> + Send {
        (**self).guardar_direccion(organo, miembro, direccion)
    }

    fn direccion(&self, organo: &str, miembro: &str) -> impl Future<Output = Resultado<Option<String>>> + Send {
        (**self).direccion(organo, miembro)
    }

    fn borrar_direccion(&self, organo: &str, miembro: &str) -> impl Future<Output = Resultado<bool>> + Send {
        (**self).borrar_direccion(organo, miembro)
    }

    fn con_direccion(&self, organo: &str) -> impl Future<Output = Resultado<Vec<String>>> + Send {
        (**self).con_direccion(organo)
    }

    fn enlazar_cuenta(&self, cuenta: &str, credencial: &str) -> impl Future<Output = Resultado<()>> + Send {
        (**self).enlazar_cuenta(cuenta, credencial)
    }

    fn credencial_de_cuenta(&self, cuenta: &str) -> impl Future<Output = Resultado<Option<String>>> + Send {
        (**self).credencial_de_cuenta(cuenta)
    }

    fn desenlazar_cuenta(&self, credencial: &str) -> impl Future<Output = Resultado<bool>> + Send {
        (**self).desenlazar_cuenta(credencial)
    }

    fn credenciales_enlazadas(&self) -> impl Future<Output = Resultado<Vec<String>>> + Send {
        (**self).credenciales_enlazadas()
    }

    fn cursores_de_avisos(&self, organo: &str) -> impl Future<Output = Resultado<BTreeMap<String, i64>>> + Send {
        (**self).cursores_de_avisos(organo)
    }

    fn encolar_avisos(
        &self,
        organo: &str,
        cursores: &BTreeMap<String, i64>,
        avisos: &[Aviso],
    ) -> impl Future<Output = Resultado<()>> + Send {
        (**self).encolar_avisos(organo, cursores, avisos)
    }

    fn avisos_en_cola(&self) -> impl Future<Output = Resultado<Vec<Aviso>>> + Send {
        (**self).avisos_en_cola()
    }

    fn aplazar_aviso(&self, aviso: &Aviso) -> impl Future<Output = Resultado<()>> + Send {
        (**self).aplazar_aviso(aviso)
    }

    fn quitar_aviso(&self, aviso: &Aviso) -> impl Future<Output = Resultado<()>> + Send {
        (**self).quitar_aviso(aviso)
    }
}

/// Añade una entrada con la hora del sistema y un nonce de 256 bits del
/// generador del sistema operativo.
pub async fn anadir_ahora<A: Almacen>(
    almacen: &A,
    organo: &str,
    asunto: Option<&str>,
    tipo: &str,
    contenido: &Value,
) -> Resultado<Value> {
    let fecha = fecha_de(segundos_ahora()?)?;
    let nonce = nonce_nuevo()?;
    almacen.anadir(organo, asunto, tipo, &fecha, contenido, &nonce).await
}

/// Los segundos desde 1970 según el reloj del sistema.
pub fn segundos_ahora() -> Resultado<i64> {
    let segundos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| Error::Base(format!("reloj del sistema: {e}")))?
        .as_secs();
    i64::try_from(segundos).map_err(|_| Error::Base("reloj del sistema fuera de rango".into()))
}

/// La fecha de una cabecera (RFC 3339 en UTC) para unos segundos desde 1970.
pub fn fecha_de(segundos: i64) -> Resultado<String> {
    fecha_rfc3339(segundos).ok_or_else(|| Error::Base("fecha fuera de rango".into()))
}

/// Un nonce de 256 bits del generador del sistema operativo.
pub fn nonce_nuevo() -> Resultado<[u8; 32]> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|e| Error::Base(format!("generador aleatorio: {e}")))?;
    Ok(nonce)
}

/// Carga una exportación entera en una cadena nueva y comprueba que encaja.
/// No verifica las firmas ni las reglas: eso es del verificador.
pub async fn importar<A: Almacen>(almacen: &A, exportacion: &Value) -> Resultado<()> {
    let organo = texto(exportacion, "organo")?;
    let formato = texto(exportacion, "formato")?;
    let (asunto, reglas) = match formato {
        "votaciones/v1/exportacion" => {
            let reglas = ReglasExportadas::de(exportacion)?;
            (Some(texto(exportacion, "asunto")?), Some(reglas))
        }
        "votaciones/v1/exportacion_organo" => (None, None),
        otro => return Err(Error::Cadena(format!("formato de exportación desconocido: {otro}"))),
    };
    // Se comprueba entera antes de escribir nada: una exportación que no
    // encaja no deja media cadena.
    let mut leidas = Vec::new();
    let mut previa: Option<&Value> = None;
    for e in lista(exportacion, "entradas")? {
        let cabecera = e
            .get("cabecera")
            .ok_or_else(|| Error::Cadena("entrada sin cabecera".into()))?;
        let contenido = e.get("contenido").filter(|c| !c.is_null());
        let nonce = e.get("nonce").filter(|n| !n.is_null());
        let par = match (contenido, nonce) {
            (Some(c), Some(n)) => Some((c, nonce_de(n)?)),
            (None, None) => None,
            _ => return Err(Error::Cadena("contenido sin nonce, o nonce sin contenido".into())),
        };
        comprobar_hecha(organo, asunto, previa, cabecera, par.as_ref().map(|(c, n)| (*c, n)))?;
        previa = Some(cabecera);
        leidas.push((cabecera, par));
    }
    let sellos = lista(exportacion, "sellos")?;
    let ultima = leidas.len() as i64 - 1;
    for sello in sellos {
        let (_, hasta) = clave_sello(sello)?;
        if !(0..=ultima).contains(&hasta) {
            return Err(Error::Cadena(format!(
                "el sello llega a la entrada {hasta}, que no existe"
            )));
        }
    }
    almacen.crear_cadena(organo, asunto, reglas.as_ref()).await?;
    for (cabecera, par) in leidas {
        almacen
            .anadir_hecha(cabecera, par.as_ref().map(|(c, n)| (*c, n)))
            .await?;
    }
    for sello in sellos {
        almacen.guardar_sello(organo, asunto, sello).await?;
    }
    Ok(())
}

/// Borra el contenido de las entradas cuyo plazo de conservación ha vencido
/// en `ahora` (segundos desde 1970), y las actas del libro de actas cuyo plazo
/// ha vencido (D47). Devuelve cuántas cosas ha borrado.
///
/// Solo toca los asuntos de `cerrados`, cada uno con su órgano (D39): el
/// contenido de un asunto abierto lo necesita la capa, y el del registro del
/// órgano, la composición vigente. Nunca borra en el registro del órgano ni
/// la apertura de un asunto, sin la que el asunto no se puede verificar. El
/// libro de actas tiene su propio plazo, que cuenta desde el sello
/// `acta_visada`: borrar el asunto no lo toca.
pub async fn borrar_vencidos<A: Almacen>(
    almacen: &A,
    ahora: i64,
    conservacion: &Conservacion,
    cerrados: &BTreeSet<(String, String)>,
) -> Resultado<usize> {
    let mut borradas = 0;
    for e in almacen.con_contenido().await? {
        let Some(asunto) = &e.asunto else {
            continue;
        };
        // La apertura da el censo y las reglas con las que se verifica todo el
        // asunto: sin ella, el asunto no se puede verificar (D39).
        if e.tipo == "apertura" || !cerrados.contains(&(e.organo.clone(), asunto.clone())) {
            continue;
        }
        let categoria = Categoria::de_tipo(&e.tipo)
            .ok_or_else(|| Error::Cadena(format!("tipo de entrada desconocido: {}", e.tipo)))?;
        let Plazo::Segundos(plazo) = conservacion.plazo(categoria) else {
            continue;
        };
        let fecha = fecha_unix(&e.fecha).ok_or_else(|| Error::Cadena(format!("fecha no válida: {}", e.fecha)))?;
        if fecha.saturating_add(plazo) <= ahora && almacen.borrar_contenido(&e.organo, e.asunto.as_deref(), e.n).await?
        {
            borradas += 1;
        }
    }
    if let Plazo::Segundos(plazo) = conservacion.plazo(Categoria::LibroDeActas) {
        for a in almacen.indice_del_libro().await? {
            let fecha = fecha_unix(&a.fecha).ok_or_else(|| Error::Cadena(format!("fecha no válida: {}", a.fecha)))?;
            if fecha.saturating_add(plazo) <= ahora && almacen.borrar_del_libro(&a.organo, &a.asunto).await? {
                borradas += 1;
            }
        }
    }
    Ok(borradas)
}

// ---------------------------------------------------------------------------
// Lo que comparten las dos implementaciones.
// ---------------------------------------------------------------------------

/// La cabecera de la entrada que sigue a `previa` en la cadena.
pub(crate) fn nueva_cabecera(
    organo: &str,
    asunto: Option<&str>,
    previa: Option<&Value>,
    tipo: &str,
    fecha: &str,
    contenido: &Value,
    nonce: &[u8; 32],
) -> Resultado<Value> {
    comprobar_tipo(tipo)?;
    let (n, anterior) = match previa {
        None => (0, Value::Null),
        Some(p) => {
            comprobar_fecha_posterior(p, fecha)?;
            let n = p.get("n").and_then(Value::as_i64).unwrap_or(-1) + 1;
            (n, Value::String(hash(p)?))
        }
    };
    if fecha_unix(fecha).is_none() {
        return Err(Error::Cadena(format!("fecha no válida: {fecha}")));
    }
    let compromiso = compromiso_contenido(nonce, contenido).map_err(|e| Error::Cadena(e.0))?;
    Ok(json!({
        "organo": organo,
        "asunto": asunto,
        "n": n,
        "tipo": tipo,
        "fecha": fecha,
        "anterior": anterior,
        "contenido": compromiso,
    }))
}

/// Comprueba que una entrada ya hecha sigue a `previa` en la cadena
/// (`organo`, `asunto`), y que su contenido, si lo tiene, es el de su
/// compromiso.
pub(crate) fn comprobar_hecha(
    organo: &str,
    asunto: Option<&str>,
    previa: Option<&Value>,
    cabecera: &Value,
    contenido: Option<(&Value, &[u8; 32])>,
) -> Resultado<()> {
    let campos = cabecera
        .as_object()
        .ok_or_else(|| Error::Cadena("la cabecera no es un objeto".into()))?;
    let mut claves: Vec<&str> = campos.keys().map(String::as_str).collect();
    claves.sort_unstable();
    if claves != ["anterior", "asunto", "contenido", "fecha", "n", "organo", "tipo"] {
        return Err(Error::Cadena(format!("campos de la cabecera: {claves:?}")));
    }
    if cabecera.get("organo").and_then(Value::as_str) != Some(organo)
        || cabecera.get("asunto").and_then(Value::as_str) != asunto
    {
        return Err(Error::Cadena("la cabecera es de otra cadena".into()));
    }
    let tipo = texto(cabecera, "tipo")?;
    comprobar_tipo(tipo)?;
    let fecha = texto(cabecera, "fecha")?;
    if fecha_unix(fecha).is_none() {
        return Err(Error::Cadena(format!("fecha no válida: {fecha}")));
    }
    let n = cabecera.get("n").and_then(Value::as_i64);
    let anterior = cabecera.get("anterior").cloned().unwrap_or(Value::Null);
    match previa {
        None => {
            if n != Some(0) || !anterior.is_null() {
                return Err(Error::Cadena("la primera entrada tiene n = 0 y anterior = null".into()));
            }
        }
        Some(p) => {
            let esperado = p.get("n").and_then(Value::as_i64).map(|x| x + 1);
            if n != esperado {
                return Err(Error::Cadena(format!("número {n:?}; tocaba {esperado:?}")));
            }
            if anterior != Value::String(hash(p)?) {
                return Err(Error::Cadena(format!(
                    "entrada {n:?}: anterior no es el hash de la previa"
                )));
            }
            comprobar_fecha_posterior(p, fecha)?;
        }
    }
    let compromiso = texto(cabecera, "contenido")?;
    if de_hex(compromiso).is_none_or(|b| b.len() != 32) {
        return Err(Error::Cadena("el compromiso no es un SHA-256 en hexadecimal".into()));
    }
    if let Some((c, nonce)) = contenido
        && compromiso_contenido(nonce, c).map_err(|e| Error::Cadena(e.0))? != compromiso
    {
        return Err(Error::Cadena(format!(
            "entrada {n:?}: el contenido no es el de su compromiso"
        )));
    }
    Ok(())
}

/// Monta la exportación de una cadena a partir de sus partes.
pub(crate) fn montar_exportacion(
    organo: &str,
    asunto: Option<&str>,
    reglas: Option<ReglasExportadas>,
    entradas: Vec<(Value, Option<(Value, String)>)>,
    sellos: Vec<Value>,
) -> Value {
    let mut raiz = Map::new();
    let entradas: Vec<Value> = entradas
        .into_iter()
        .map(|(cabecera, contenido)| {
            let (c, n) = match contenido {
                Some((c, n)) => (c, Value::String(n)),
                None => (Value::Null, Value::Null),
            };
            json!({ "cabecera": cabecera, "contenido": c, "nonce": n })
        })
        .collect();
    match asunto {
        Some(a) => {
            raiz.insert("formato".into(), "votaciones/v1/exportacion".into());
            raiz.insert("organo".into(), organo.into());
            raiz.insert("asunto".into(), a.into());
            if let Some(r) = reglas {
                raiz.insert("reglas".into(), json!({ "fichero": r.fichero, "yaml": r.yaml }));
            }
        }
        None => {
            raiz.insert("formato".into(), "votaciones/v1/exportacion_organo".into());
            raiz.insert("organo".into(), organo.into());
        }
    }
    raiz.insert("entradas".into(), Value::Array(entradas));
    raiz.insert("sellos".into(), Value::Array(sellos));
    Value::Object(raiz)
}

/// La clave de un sello dentro de su cadena: su fase y la entrada hasta la
/// que llega.
pub(crate) fn clave_sello(sello: &Value) -> Resultado<(String, i64)> {
    let fase = texto(sello, "fase")?.to_string();
    let hasta = sello
        .get("hasta_n")
        .and_then(Value::as_i64)
        .ok_or_else(|| Error::Cadena("el sello no dice hasta_n".into()))?;
    Ok((fase, hasta))
}

/// El identificador de un asunto en la base de datos: el registro del órgano
/// usa la cadena vacía, que no puede ser el de un asunto.
pub(crate) fn clave_asunto(asunto: Option<&str>) -> Resultado<&str> {
    match asunto {
        Some("") => Err(Error::Cadena("el identificador del asunto está vacío".into())),
        Some(a) => Ok(a),
        None => Ok(""),
    }
}

/// Lo contrario de [`clave_asunto`].
pub(crate) fn asunto_de_clave(clave: &str) -> Option<String> {
    (!clave.is_empty()).then(|| clave.to_string())
}

/// Un nonce de 256 bits escrito en hexadecimal, como va en la exportación.
pub fn nonce_de_texto(texto: &str) -> Option<[u8; 32]> {
    de_hex(texto).and_then(|b| <[u8; 32]>::try_from(b).ok())
}

pub(crate) fn nonce_de(valor: &Value) -> Resultado<[u8; 32]> {
    valor
        .as_str()
        .and_then(de_hex)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| Error::Cadena("el nonce no son 256 bits en hexadecimal".into()))
}

/// Las entradas de una exportación como las pide [`montar_exportacion`]:
/// cada cabecera con su contenido y su nonce, o sin ellos si se borraron.
pub(crate) fn entradas_para_montar(exportacion: &Value) -> Vec<(Value, Option<(Value, String)>)> {
    exportacion
        .get("entradas")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|e| {
            let cabecera = e.get("cabecera").cloned().unwrap_or(Value::Null);
            let contenido = match (e.get("contenido"), e.get("nonce").and_then(Value::as_str)) {
                (Some(c), Some(n)) if !c.is_null() => Some((c.clone(), n.to_string())),
                _ => None,
            };
            (cabecera, contenido)
        })
        .collect()
}

pub(crate) fn nonce_hex(nonce: &[u8; 32]) -> String {
    hex(nonce)
}

/// Pasa un error de la base de datos al error del almacenamiento.
pub(crate) fn base<E: std::fmt::Display>(e: E) -> Error {
    Error::Base(e.to_string())
}

/// Lee un JSON guardado por el propio almacenamiento.
pub(crate) fn json_guardado(texto: &str) -> Resultado<Value> {
    serde_json::from_str(texto).map_err(|e| Error::Base(format!("JSON guardado no válido: {e}")))
}

fn hash(cabecera: &Value) -> Resultado<String> {
    hash_entrada(cabecera).map_err(|e| Error::Cadena(e.0))
}

fn comprobar_tipo(tipo: &str) -> Resultado<()> {
    if Categoria::de_tipo(tipo).is_none() {
        return Err(Error::Cadena(format!("tipo de entrada desconocido: {tipo}")));
    }
    Ok(())
}

fn comprobar_fecha_posterior(previa: &Value, fecha: &str) -> Resultado<()> {
    let antes = previa.get("fecha").and_then(Value::as_str).and_then(fecha_unix);
    match (antes, fecha_unix(fecha)) {
        (Some(a), Some(f)) if f >= a => Ok(()),
        _ => Err(Error::Cadena(format!(
            "la fecha {fecha} es anterior a la de la entrada previa"
        ))),
    }
}

fn texto<'a>(valor: &'a Value, clave: &str) -> Resultado<&'a str> {
    valor
        .get(clave)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Cadena(format!("falta «{clave}» o no es texto")))
}

fn lista<'a>(valor: &'a Value, clave: &str) -> Resultado<&'a Vec<Value>> {
    valor
        .get(clave)
        .and_then(Value::as_array)
        .ok_or_else(|| Error::Cadena(format!("falta la lista «{clave}»")))
}
