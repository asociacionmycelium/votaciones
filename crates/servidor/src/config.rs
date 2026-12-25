//! La configuración de una instancia (D24): dónde guarda los registros, qué
//! algoritmos de firma acepta (D21), cuánto conserva cada contenido (D19) y las
//! reglas de cada órgano (D9).
//!
//! Es un YAML con datos de la instancia, no de personas. La URL de PostgreSQL,
//! que lleva una contraseña, no va en el fichero: va en una variable de entorno
//! cuyo nombre dice el fichero.
//!
//! La API autentica a cada miembro y a quien opera la instancia (R10, D34).
//! Quien opera entra con una passkey de `operadores`. Fuera de una dirección
//! local, el origen tiene que ser `https` (D34).

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use votaciones_registro::{ALGORITMOS_EN_CUESTION, Confianza};
use votaciones_reglas::{Reglas, duracion_segundos};

use crate::sesion::Credencial;

/// Los algoritmos de firma que conoce el formato (D21). Que el verificador
/// los implemente ya o no es otra cosa (#14).
pub const ALGORITMOS_CONOCIDOS: &[&str] = &[
    "ES256",
    "EdDSA",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "RSA",
    "ECDSA-P384",
];

/// Un problema de la configuración. Los mensajes están en español.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// El fichero tal como se escribe.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fichero {
    instancia: Instancia,
    #[serde(default)]
    escucha: Option<String>,
    almacenamiento: Almacenamiento,
    clave_instancia: PathBuf,
    #[serde(default)]
    claves_anteriores: Vec<PathBuf>,
    #[serde(default)]
    confianza: Option<PathBuf>,
    algoritmos: Vec<String>,
    conservacion: BTreeMap<String, String>,
    sellado: SelladoFichero,
    organos: Vec<OrganoFichero>,
    #[serde(default)]
    interfaz: Option<InterfazFichero>,
    #[serde(default)]
    operadores: Vec<OperadorFichero>,
    #[serde(default)]
    avisos: Option<AvisosFichero>,
    #[serde(default)]
    oidc: Option<Oidc>,
}

/// El proveedor de identidad de la organización, para entrar con su cuenta
/// (D66). El secreto no va en el fichero: va en la variable de entorno que
/// nombra `secreto_en`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Oidc {
    /// El emisor, tal como lo escribe el proveedor en sus tokens (`iss`).
    pub emisor: String,
    /// El identificador de la instancia en el proveedor (`client_id`).
    pub cliente: String,
    /// Nombre de la variable de entorno que tiene el secreto del cliente.
    pub secreto_en: String,
    /// Cómo se llama la cuenta en la página: «Entrar con …».
    pub nombre: String,
}

impl Oidc {
    fn comprobar(self) -> Result<Oidc, Error> {
        let mal = |m: String| Error(format!("oidc.{m}"));
        comprobar_https(&self.emisor).map_err(|por| mal(format!("emisor: «{}» {por}", self.emisor)))?;
        if self.emisor.contains('?') {
            return Err(mal(format!("emisor: «{}» no puede llevar consulta", self.emisor)));
        }
        if self.cliente.is_empty() {
            return Err(mal("cliente: falta el identificador".into()));
        }
        if self.secreto_en.is_empty() {
            return Err(mal("secreto_en: falta el nombre de la variable".into()));
        }
        let nombre = self.nombre.trim();
        if nombre.is_empty() || nombre.chars().count() > 60 || nombre.chars().any(char::is_control) {
            return Err(mal("nombre: tiene que tener de 1 a 60 caracteres".into()));
        }
        Ok(self)
    }
}

/// Los avisos a los miembros (D65). Sin el campo, la instancia no envía nada.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AvisosFichero {
    correo: Correo,
}

/// El servidor de correo por el que salen los avisos (D65). La clave no va en
/// el fichero: va en la variable de entorno que nombra `clave_en`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Correo {
    /// Nombre del servidor SMTP. Es también el nombre que se exige en su
    /// certificado.
    pub servidor: String,
    /// Puerto: normalmente 465 con `tls` y 587 con `starttls`.
    pub puerto: u16,
    /// Cómo se cifra la conexión.
    pub cifrado: Cifrado,
    /// Con quién se entra en el servidor. Va con `clave_en`, o ninguno.
    #[serde(default)]
    pub usuario: Option<String>,
    /// Nombre de la variable de entorno que tiene la clave de `usuario`.
    #[serde(default)]
    pub clave_en: Option<String>,
    /// La dirección que sale en `From` y a la que vuelven los rechazos.
    pub remitente: String,
}

/// El cifrado de la conexión con el servidor de correo. No hay «si se puede»:
/// quien estuviera en medio lo quitaría.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Cifrado {
    /// TLS desde el principio.
    Tls,
    /// `STARTTLS` obligatorio: si el servidor no lo ofrece, no se envía nada.
    Starttls,
    /// Sin cifrar. Solo hacia una dirección local: los tests y un relé en la
    /// misma máquina.
    Ninguno,
}

impl Correo {
    fn comprobar(self) -> Result<Correo, Error> {
        let mal = |m: String| Error(format!("avisos.correo.{m}"));
        if self.servidor.is_empty()
            || self
                .servidor
                .contains(|c: char| c.is_whitespace() || c == '/' || c == '@')
        {
            return Err(mal(format!("servidor: «{}» no es un servidor", self.servidor)));
        }
        if self.puerto == 0 {
            return Err(mal("puerto: tiene que ser mayor que 0".into()));
        }
        if self.cifrado == Cifrado::Ninguno && !es_local(&self.servidor) {
            return Err(mal("cifrado: `ninguno` solo vale hacia una dirección local".into()));
        }
        if self.usuario.is_some() != self.clave_en.is_some() {
            return Err(mal("usuario: va con `clave_en`, o no va ninguno de los dos".into()));
        }
        if self.usuario.as_deref() == Some("") || self.clave_en.as_deref() == Some("") {
            return Err(mal("usuario: ni `usuario` ni `clave_en` pueden ir vacíos".into()));
        }
        if crate::avisos::leer_direccion(&self.remitente).is_none() {
            return Err(mal(format!(
                "remitente: «{}» no es una dirección de correo",
                self.remitente
            )));
        }
        Ok(self)
    }
}

/// Quien opera la instancia (D34): un nombre y la credencial que da «Crear mi
/// passkey» en la página que firma.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperadorFichero {
    nombre: String,
    credencial: serde_json::Value,
}

/// Las páginas que sirve la instancia (D31).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InterfazFichero {
    /// La página que firma con passkey, construida con `interfaz/construir.sh`.
    firmar: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
enum SelladoFichero {
    Ninguno,
    Opentimestamps(OtsFichero),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OtsFichero {
    calendarios: Vec<String>,
    minimo: usize,
    confianza: Vec<String>,
    revisar_cada: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OrganoFichero {
    id: String,
    reglas: PathBuf,
}

/// El origen web y el identificador WebAuthn de la instancia: los que lleva
/// la apertura de cada asunto y comprueba el verificador.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Instancia {
    /// Origen web, como `https://votaciones.example`.
    pub origen: String,
    /// Identificador de la parte que confía (WebAuthn `rp.id`).
    pub rp_id: String,
}

/// Dónde se guardan los registros (D24).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Almacenamiento {
    /// Dos ficheros: las cabeceras y los sellos, y los contenidos con sus nonces.
    Sqlite {
        /// Fichero de las cabeceras y los sellos. No se borra nunca.
        registro: PathBuf,
        /// Fichero de los contenidos y sus nonces. Es lo que se borra (R17).
        contenidos: PathBuf,
    },
    /// Una base de datos con dos esquemas, `registro` y `contenidos`.
    Postgres {
        /// Nombre de la variable de entorno que tiene la URL de conexión.
        url_en: String,
    },
}

/// A qué plazo de conservación va cada tipo de entrada (D19), y el del libro
/// de actas (D47).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Categoria {
    /// Lo que la capa lee de la herramienta de deliberación.
    Deliberacion,
    /// Las entradas con un acto firmado, o con la copia de uno.
    Actos,
    /// Las entradas que escribe la capa sin firma.
    Capa,
    /// La copia de cada acta visada en el libro de actas del órgano (D47).
    /// No es un tipo de entrada: su plazo cuenta desde el sello `acta_visada`.
    LibroDeActas,
}

impl Categoria {
    const TODAS: [(Categoria, &'static str); 4] = [
        (Categoria::Deliberacion, "deliberacion"),
        (Categoria::Actos, "actos"),
        (Categoria::Capa, "capa"),
        (Categoria::LibroDeActas, "libro_de_actas"),
    ];

    /// La categoría de un tipo de entrada, del registro de un asunto o del de
    /// un órgano (`docs/registro/README.md`). `None` si no es un tipo conocido.
    pub fn de_tipo(tipo: &str) -> Option<Categoria> {
        match tipo {
            "version_propuesta" | "lectura_deliberacion" => Some(Categoria::Deliberacion),
            "apertura" | "conflicto" | "oposicion" | "convocatoria" | "asistencia" | "retirada" | "delegacion"
            | "voto" | "enterado" | "firma_acta" | "credencial" | "constitucion" | "alta_credencial"
            | "baja_credencial" | "composicion" | "clave_instancia" => Some(Categoria::Actos),
            "fin_procedimiento_escrito"
            | "apertura_votacion"
            | "cierre"
            | "fin_sin_votacion"
            | "acta"
            | "asunto_abierto"
            | "asunto_cerrado" => Some(Categoria::Capa),
            _ => None,
        }
    }
}

/// El plazo de conservación de una categoría.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plazo {
    /// Se borra cuando pasan estos segundos desde la fecha de la entrada.
    Segundos(i64),
    /// No se borra. Se tiene que escribir a propósito: no hay valor por defecto.
    SinLimite,
}

/// Los plazos de conservación de la instancia: uno por categoría, sin valor
/// por defecto (D19).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conservacion(BTreeMap<Categoria, Plazo>);

impl Conservacion {
    /// Lee los plazos: las cuatro categorías, cada una con una duración ISO 8601
    /// o `sin_limite`.
    pub fn desde(plazos: &BTreeMap<String, String>) -> Result<Conservacion, Error> {
        let mut mapa = BTreeMap::new();
        for clave in plazos.keys() {
            if !Categoria::TODAS.iter().any(|(_, n)| n == clave) {
                return Err(Error(format!("conservacion: categoría desconocida «{clave}»")));
            }
        }
        for (categoria, nombre) in Categoria::TODAS {
            let Some(valor) = plazos.get(nombre) else {
                return Err(Error(format!(
                    "conservacion: falta «{nombre}». No hay valor por defecto: cada organización lo fija según su base jurídica (D19)"
                )));
            };
            let plazo = if valor == "sin_limite" {
                Plazo::SinLimite
            } else {
                Plazo::Segundos(duracion_segundos(valor).ok_or_else(|| {
                    Error(format!(
                        "conservacion.{nombre}: «{valor}» no es una duración ISO 8601 en semanas, días u horas, ni `sin_limite`"
                    ))
                })?)
            };
            mapa.insert(categoria, plazo);
        }
        Ok(Conservacion(mapa))
    }

    /// El plazo de una categoría.
    pub fn plazo(&self, categoria: Categoria) -> Plazo {
        self.0.get(&categoria).copied().unwrap_or(Plazo::SinLimite)
    }
}

/// Dónde se sella cada fase (D13, D29). No hay valor por defecto: cada
/// instancia escribe si envía algo a servicios de fuera.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sellado {
    /// No se envía nada: el sello lleva el compromiso, sin prueba. Es lo de los
    /// tests y de una instancia local (D27).
    Ninguno,
    /// Se envía el compromiso `c` a los calendarios de OpenTimestamps.
    OpenTimestamps(ConfigOts),
}

/// Los calendarios de OpenTimestamps de la instancia (D29).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigOts {
    /// Las URL de los calendarios a los que se envía `c`, sin la barra final.
    pub calendarios: Vec<String>,
    /// Cuántos calendarios tienen que responder para guardar la prueba.
    pub minimo: usize,
    /// Los patrones de las URI de las atestaciones pendientes a las que se
    /// pregunta por la confirmación: `https://host` o `https://*.dominio`.
    pub confianza: Vec<String>,
    /// Cada cuántos segundos se pregunta por una prueba pendiente.
    pub revisar_cada: i64,
}

impl ConfigOts {
    fn desde(f: OtsFichero) -> Result<ConfigOts, Error> {
        if f.calendarios.is_empty() {
            return Err(Error(
                "sellado.opentimestamps.calendarios: hace falta al menos uno".into(),
            ));
        }
        let mut calendarios = Vec::new();
        for c in &f.calendarios {
            comprobar_url_calendario(c)?;
            let c = c.trim_end_matches('/').to_string();
            if calendarios.contains(&c) {
                return Err(Error(format!(
                    "sellado.opentimestamps.calendarios: «{c}» está repetido"
                )));
            }
            calendarios.push(c);
        }
        if f.minimo == 0 || f.minimo > calendarios.len() {
            return Err(Error(format!(
                "sellado.opentimestamps.minimo: tiene que estar entre 1 y {} (los calendarios)",
                calendarios.len()
            )));
        }
        if f.confianza.is_empty() {
            return Err(Error(
                "sellado.opentimestamps.confianza: hace falta al menos un patrón".into(),
            ));
        }
        for patron in &f.confianza {
            comprobar_patron(patron)?;
        }
        let revisar_cada = duracion_segundos(&f.revisar_cada).filter(|s| *s > 0).ok_or_else(|| {
            Error(format!(
                "sellado.opentimestamps.revisar_cada: «{}» no es una duración ISO 8601 en semanas, días u horas",
                f.revisar_cada
            ))
        })?;
        Ok(ConfigOts {
            calendarios,
            minimo: f.minimo,
            confianza: f.confianza,
            revisar_cada,
        })
    }
}

/// Una URL de calendario: https, o http solo hacia una dirección local (para
/// los tests). Sin usuario, consulta ni fragmento (D29).
fn comprobar_url_calendario(texto: &str) -> Result<(), Error> {
    let mal = |por: &str| Error(format!("sellado.opentimestamps.calendarios: «{texto}» {por}"));
    let url = reqwest::Url::parse(texto).map_err(|_| mal("no es una URL"))?;
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        return Err(mal("no puede llevar usuario, consulta ni fragmento"));
    }
    let Some(host) = url.host_str() else {
        return Err(mal("no tiene servidor"));
    };
    match url.scheme() {
        "https" => Ok(()),
        "http" if es_local(host) => Ok(()),
        _ => Err(mal("tiene que ser https (http solo hacia una dirección local)")),
    }
}

/// Una dirección del proveedor de identidad: https, o http solo hacia una
/// dirección local, sin usuario ni fragmento. El error dice por qué no vale.
pub(crate) fn comprobar_https(texto: &str) -> Result<(), &'static str> {
    let url = reqwest::Url::parse(texto).map_err(|_| "no es una URL")?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err("no puede llevar usuario ni fragmento");
    }
    match (url.scheme(), url.host_str()) {
        ("https", Some(_)) => Ok(()),
        ("http", Some(host)) if es_local(host) => Ok(()),
        _ => Err("tiene que ser https (http solo hacia una dirección local)"),
    }
}

/// Si un servidor es esta misma máquina: `localhost` o una IP de bucle.
fn es_local(host: &str) -> bool {
    let ip = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>();
    host == "localhost" || ip.is_ok_and(|ip| ip.is_loopback())
}

/// Un patrón de confianza: `https://host` o `https://*.dominio`, sin puerto,
/// ruta ni nada más.
fn comprobar_patron(patron: &str) -> Result<(), Error> {
    let host = patron.strip_prefix("https://").unwrap_or("");
    let host = host.strip_prefix("*.").unwrap_or(host);
    let valido = !host.is_empty()
        && host.contains('.')
        && host
            .split('.')
            .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    if valido {
        Ok(())
    } else {
        Err(Error(format!(
            "sellado.opentimestamps.confianza: «{patron}» no es `https://servidor` ni `https://*.dominio`"
        )))
    }
}

/// Un órgano de la instancia, con sus reglas ya validadas.
#[derive(Debug, Clone)]
pub struct Organo {
    /// Identificador del órgano, el de las cabeceras del registro.
    pub id: String,
    /// Nombre del fichero de reglas, como va en la exportación.
    pub fichero_reglas: String,
    /// El YAML tal cual, como va en la exportación.
    pub yaml: String,
    /// Las reglas cargadas y comprobadas.
    pub reglas: Reglas,
}

/// Quien opera la instancia (D34): sube el borrador de la constitución y
/// envía la propuesta manual. No firma nada del registro.
#[derive(Debug, Clone, PartialEq)]
pub struct Operador {
    /// Un nombre para el registro del proceso. No va en ningún registro.
    pub nombre: String,
    /// La credencial WebAuthn, `{metodo, id, alg, clave_publica}`.
    pub credencial: serde_json::Value,
}

/// La configuración de la instancia, ya comprobada.
#[derive(Debug, Clone)]
pub struct Config {
    /// Origen web e identificador WebAuthn.
    pub instancia: Instancia,
    /// Dirección y puerto en los que escucha la API. Fuera de una dirección
    /// local, el origen es `https` (D34).
    pub escucha: SocketAddr,
    /// Dónde se guardan los registros.
    pub almacenamiento: Almacenamiento,
    /// Fichero de la clave de la instancia, aparte de las bases de datos (K3):
    /// la actual, con la que se constituye un órgano y a la que rota cada uno.
    pub clave_instancia: PathBuf,
    /// Ficheros de las claves anteriores que algún órgano todavía no ha
    /// rotado (D43): sus recibos se siguen firmando con ellas.
    pub claves_anteriores: Vec<PathBuf>,
    /// Las autoridades de certificación en las que confía la instancia para
    /// las firmas con certificado. Sin el fichero, ninguna vale.
    pub confianza: Confianza,
    /// Algoritmos de firma que acepta la instancia (D21).
    pub algoritmos: Vec<String>,
    /// Plazos de conservación (D19).
    pub conservacion: Conservacion,
    /// Dónde se sella cada fase (D29).
    pub sellado: Sellado,
    /// Los órganos, con sus reglas.
    pub organos: Vec<Organo>,
    /// La página que firma con passkey (D31), si la instancia la sirve. Se
    /// sirve solo si su hash es el publicado de esta versión.
    pub interfaz_firmar: Option<PathBuf>,
    /// Quienes operan la instancia, con su passkey (D34).
    pub operadores: Vec<Operador>,
    /// El servidor de correo de los avisos (D65), si la instancia los envía.
    pub correo: Option<Correo>,
    /// El proveedor de identidad de la organización (D66), si lo hay.
    pub oidc: Option<Oidc>,
}

impl Config {
    /// El cargo que da fe de las credenciales del órgano, de sus reglas
    /// (`credenciales.da_fe`, D16, D37). `None` si el órgano no es de la instancia.
    pub fn da_fe(&self, organo: &str) -> Option<&str> {
        self.organos
            .iter()
            .find(|o| o.id == organo)
            .map(|o| o.reglas.credenciales.da_fe.cargo.as_str())
    }

    /// Lee y comprueba la configuración. Las rutas relativas son relativas al
    /// directorio del fichero.
    pub fn cargar(ruta: &Path) -> Result<Config, Error> {
        let texto = std::fs::read_to_string(ruta).map_err(|e| Error(format!("{}: {e}", ruta.display())))?;
        Config::desde_yaml(&texto, ruta.parent().unwrap_or(Path::new(".")))
    }

    /// Lee y comprueba la configuración desde su texto. `base` es el directorio
    /// contra el que se resuelven las rutas relativas.
    pub fn desde_yaml(yaml: &str, base: &Path) -> Result<Config, Error> {
        let f: Fichero = serde_saphyr::from_str(yaml).map_err(|e| Error(format!("configuración no válida: {e}")))?;
        let resolver = |p: &Path| if p.is_absolute() { p.to_path_buf() } else { base.join(p) };

        if f.algoritmos.is_empty() {
            return Err(Error("algoritmos: la instancia tiene que aceptar al menos uno".into()));
        }
        for (i, alg) in f.algoritmos.iter().enumerate() {
            if !ALGORITMOS_CONOCIDOS.contains(&alg.as_str()) {
                return Err(Error(format!(
                    "algoritmos: «{alg}» no es un algoritmo conocido ({})",
                    ALGORITMOS_CONOCIDOS.join(", ")
                )));
            }
            if f.algoritmos[..i].contains(alg) {
                return Err(Error(format!("algoritmos: «{alg}» está repetido")));
            }
        }
        let conservacion = Conservacion::desde(&f.conservacion)?;
        let sellado = match f.sellado {
            SelladoFichero::Ninguno => Sellado::Ninguno,
            SelladoFichero::Opentimestamps(o) => Sellado::OpenTimestamps(ConfigOts::desde(o)?),
        };

        if f.organos.is_empty() {
            return Err(Error("organos: la instancia tiene que tener al menos uno".into()));
        }
        let ids: Vec<&str> = f.organos.iter().map(|o| o.id.as_str()).collect();
        let mut organos = Vec::new();
        for (i, o) in f.organos.iter().enumerate() {
            if o.id.is_empty() || ids[..i].contains(&o.id.as_str()) {
                return Err(Error(format!("organos: identificador vacío o repetido: «{}»", o.id)));
            }
            let ruta = resolver(&o.reglas);
            let yaml = std::fs::read_to_string(&ruta)
                .map_err(|e| Error(format!("organo {}: {}: {e}", o.id, ruta.display())))?;
            let reglas = votaciones_reglas::cargar(&yaml).map_err(|errores| {
                let lista: Vec<String> = errores.iter().map(ToString::to_string).collect();
                Error(format!("organo {}: reglas no válidas: {}", o.id, lista.join("; ")))
            })?;
            if reglas.organo.id != o.id {
                return Err(Error(format!(
                    "organo {}: sus reglas son de otro órgano ({})",
                    o.id, reglas.organo.id
                )));
            }
            let errores = reglas.comprobar_organos(&ids);
            if !errores.is_empty() {
                let lista: Vec<String> = errores.iter().map(ToString::to_string).collect();
                return Err(Error(format!("organo {}: {}", o.id, lista.join("; "))));
            }
            // Las reglas valen, pero la instancia todavía no aplica esta opción
            // (D68). Un campo que se admite y nada aplica es un fallo (D67).
            if reglas.voto.fuera_de_la_plataforma.is_some() {
                return Err(Error(format!(
                    "organo {}: voto.fuera_de_la_plataforma: esta versión todavía no admite votos fuera de la plataforma; quita el campo de sus reglas",
                    o.id
                )));
            }
            let fichero_reglas = o
                .reglas
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            organos.push(Organo {
                id: o.id.clone(),
                fichero_reglas,
                yaml,
                reglas,
            });
        }

        let almacenamiento = match f.almacenamiento {
            Almacenamiento::Sqlite { registro, contenidos } => {
                if registro == contenidos {
                    return Err(Error(
                        "almacenamiento.sqlite: el registro y los contenidos van en ficheros distintos (D24)".into(),
                    ));
                }
                Almacenamiento::Sqlite {
                    registro: resolver(&registro),
                    contenidos: resolver(&contenidos),
                }
            }
            Almacenamiento::Postgres { url_en } => {
                if url_en.is_empty() {
                    return Err(Error(
                        "almacenamiento.postgres.url_en: falta el nombre de la variable".into(),
                    ));
                }
                Almacenamiento::Postgres { url_en }
            }
        };

        let escucha = match &f.escucha {
            None => SocketAddr::from(([127, 0, 0, 1], 8080)),
            Some(texto) => texto
                .parse::<SocketAddr>()
                .map_err(|_| Error(format!("escucha: «{texto}» no es una dirección y un puerto")))?,
        };
        if !escucha.ip().is_loopback() && !f.instancia.origen.starts_with("https://") {
            return Err(Error(format!(
                "escucha: {escucha} no es una dirección local, y el origen no es https: la cookie de la sesión va solo por https (D34)"
            )));
        }
        let operadores = operadores_desde(f.operadores, &f.algoritmos)?;
        let confianza = match &f.confianza {
            None => Confianza::vacia(),
            Some(p) => {
                let ruta = resolver(p);
                let texto =
                    std::fs::read_to_string(&ruta).map_err(|e| Error(format!("confianza: {}: {e}", ruta.display())))?;
                Confianza::desde_json(&texto).map_err(|e| Error(format!("confianza: {}: {e}", ruta.display())))?
            }
        };

        Ok(Config {
            instancia: f.instancia,
            escucha,
            almacenamiento,
            clave_instancia: resolver(&f.clave_instancia),
            claves_anteriores: f.claves_anteriores.iter().map(|p| resolver(p)).collect(),
            confianza,
            algoritmos: f.algoritmos,
            conservacion,
            sellado,
            organos,
            interfaz_firmar: f.interfaz.map(|i| resolver(&i.firmar)),
            operadores,
            correo: f.avisos.map(|a| a.correo.comprobar()).transpose()?,
            oidc: f.oidc.map(Oidc::comprobar).transpose()?,
        })
    }

    /// Quien opera con esta credencial, si es de `operadores`.
    pub fn operador(&self, credencial: &Credencial) -> Option<&Operador> {
        self.operadores.iter().find(|o| credencial.es(&o.credencial))
    }

    /// Los algoritmos aceptados que están en cuestión (D21, K5): el verificador
    /// avisa de cada firma hecha con uno de ellos.
    pub fn algoritmos_en_cuestion(&self) -> Vec<&str> {
        self.algoritmos
            .iter()
            .map(String::as_str)
            .filter(|a| ALGORITMOS_EN_CUESTION.contains(a))
            .collect()
    }
}

/// Comprueba `operadores`: un nombre y una credencial WebAuthn por operador,
/// con un algoritmo que la instancia acepta, sin repetir nombre ni credencial.
fn operadores_desde(lista: Vec<OperadorFichero>, algoritmos: &[String]) -> Result<Vec<Operador>, Error> {
    let mut operadores: Vec<Operador> = Vec::new();
    for o in lista {
        let c = &o.credencial;
        let campo = |k: &str| c.get(k).and_then(serde_json::Value::as_str).unwrap_or("");
        let malo = |m: &str| Error(format!("operadores: {}: {m}", o.nombre));
        if o.nombre.is_empty() {
            return Err(Error("operadores: falta el nombre".into()));
        }
        if campo("metodo") != "webauthn" {
            return Err(malo("la credencial no es una passkey (metodo: webauthn)"));
        }
        if campo("id").is_empty() || votaciones_registro::formato::de_b64u(campo("clave_publica")).is_none() {
            return Err(malo("a la credencial le falta «id» o «clave_publica» en base64url"));
        }
        if !algoritmos.iter().any(|a| a == campo("alg")) {
            return Err(malo(&format!("la instancia no acepta el algoritmo «{}»", campo("alg"))));
        }
        let Some(credencial) = Credencial::de(c) else {
            return Err(malo("«clave_publica» no es una clave P-256 ni Ed25519 en SPKI"));
        };
        if operadores.iter().any(|p| {
            p.nombre == o.nombre || Credencial::de(&p.credencial).is_some_and(|otra| credencial.choca_con(&otra))
        }) {
            return Err(malo("nombre o credencial repetidos"));
        }
        operadores.push(Operador {
            nombre: o.nombre,
            credencial: o.credencial,
        });
    }
    Ok(operadores)
}
