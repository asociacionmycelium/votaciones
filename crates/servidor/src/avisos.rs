//! Los avisos por correo a los miembros (R10, A8, D65).
//!
//! **De qué se avisa.** De cada entrada del registro del órgano, salvo la
//! constitución, que la han firmado todos; y de los momentos de un asunto en
//! que alguien tiene que actuar: se abre la votación, el procedimiento escrito
//! termina por oposición, se convoca la reunión y el acta está lista. El aviso
//! es el mismo para todos: lo que le toca a cada uno lo calcula la página que
//! firma (D64).
//!
//! **Qué dice.** El nombre del órgano, qué ha pasado, el plazo y un enlace con
//! el identificador del asunto. Ni título, ni texto, ni votos, ni seudónimos: un
//! correo pasa por servidores de otros y la instancia no lo puede borrar.
//!
//! **Las direcciones** las pone cada miembro en la página que firma. Van con
//! los contenidos, nunca en el registro, en una exportación ni en el registro
//! del proceso. Se borran cuando el miembro quiere, y solas cuando ya no está
//! en el órgano ni en un asunto abierto ([`limpiar_direcciones`]). Un votante
//! invitado (D72) recibe los avisos de sus asuntos.
//!
//! **El envío no para a la capa.** Una tarea aparte mira las entradas nuevas de
//! cada cadena desde un cursor, encola un aviso por miembro
//! ([`encolar_avisos`]) y envía la cola ([`enviar_avisos`]). Las cadenas solo
//! crecen, y solo esa tarea mueve los cursores: no necesita el cerrojo de
//! escritura. Si el proceso cae entre enviar un correo y quitarlo de la cola,
//! sale dos veces.
//!
//! El aviso lo envía el servidor, que lo puede callar (A8): dificulta ocultar
//! algo, y no es una garantía.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use lettre::message::Mailbox;
use lettre::message::header::{ContentType, HeaderName, HeaderValue};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::{Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde_json::{Value, json};
use votaciones_registro::formato::hex;
use votaciones_reglas::fecha_unix;

use crate::aceptar::Rechazo;
use crate::almacen::{Almacen, Aviso, nonce_nuevo};
use crate::api::{Cuerpo, Estado, error, interno, rechazo};
use crate::config::{Cifrado, Config, Correo};
use crate::registro_organo;
use crate::sellador::Sellador;
use crate::sesion::{Quien, exigir_participante, exigir_participante_con_passkey};

/// Cuánto se intenta enviar un aviso, y lo antigua que puede ser una entrada
/// para avisar de ella: 3 días. Más tarde confunde más que ayuda.
pub const CADUCA: i64 = 3 * 86_400;
/// Lo que se espera al primer reintento. Cada fallo lo dobla.
pub const REINTENTO: i64 = 60;
/// Lo que se espera entre dos reintentos, como mucho: 6 horas.
pub const REINTENTO_MAXIMO: i64 = 6 * 3_600;
/// El tiempo de espera para conectar con el servidor de correo.
const ESPERA_CONEXION: Duration = Duration::from_secs(10);
/// El tiempo de un envío entero. El de lettre solo cuenta al conectar: este es
/// el que corta con un servidor que se queda callado.
pub const ESPERA: Duration = Duration::from_secs(20);

/// El motivo del correo de prueba, que sale al poner una dirección.
pub const PRUEBA: &str = "prueba";
/// El motivo del correo a la dirección que se deja de usar.
const DIRECCION_QUITADA: &str = "direccion_quitada";

/// Una dirección de correo que admite la instancia, sin espacios alrededor:
/// ASCII, sin comillas y con un dominio de al menos dos partes. `None` si no
/// lo es.
pub fn leer_direccion(texto: &str) -> Option<String> {
    let texto = texto.trim();
    let valida = texto.len() <= 254
        && texto.bytes().all(|b| b.is_ascii_graphic() && b != b'"')
        && texto.rsplit_once('@').is_some_and(|(_, d)| d.contains('.'))
        && texto.parse::<Address>().is_ok();
    valida.then(|| texto.to_string())
}

/// Un correo, sin destinatario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mensaje {
    /// La línea del asunto del correo.
    pub titulo: String,
    /// El texto.
    pub cuerpo: String,
}

/// Por qué no ha salido un correo. No lleva la respuesta del servidor, que
/// suele repetir la dirección.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fallo {
    /// El código SMTP, si el servidor respondió.
    pub codigo: Option<u16>,
    /// Qué ha fallado, para el registro del proceso.
    pub causa: &'static str,
}

impl Fallo {
    /// Si el servidor dice que ese buzón no existe o no lo admite: no se
    /// reintenta. Los demás 5xx (una clave mal puesta, por ejemplo) pueden ser
    /// de la configuración de la instancia, y se reintentan hasta que caducan.
    pub fn permanente(&self) -> bool {
        matches!(self.codigo, Some(550 | 551 | 553))
    }
}

impl std::fmt::Display for Fallo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.codigo {
            Some(c) => write!(f, "{} ({c})", self.causa),
            None => f.write_str(self.causa),
        }
    }
}

/// El resultado de un envío que está en marcha.
pub type Envio<'a> = Pin<Box<dyn Future<Output = Result<(), Fallo>> + Send + 'a>>;

/// Quien entrega los correos.
pub trait Cartero: Send + Sync {
    /// Envía un mensaje a una dirección.
    fn enviar<'a>(&'a self, para: &'a str, mensaje: &'a Mensaje) -> Envio<'a>;
}

/// El envío por SMTP (D65): lettre con rustls, aws-lc-rs y los certificados
/// raíz del sistema. Una conexión por correo.
pub struct Smtp {
    transporte: AsyncSmtpTransport<Tokio1Executor>,
    remitente: Address,
}

impl Smtp {
    /// El cartero de la configuración. Lee la clave de su variable de entorno.
    /// No se conecta.
    pub fn nuevo(correo: &Correo) -> Result<Smtp, String> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let remitente: Address = correo
            .remitente
            .parse()
            .map_err(|_| "avisos.correo.remitente: no es una dirección de correo".to_string())?;
        let tls = || TlsParameters::new(correo.servidor.clone()).map_err(|e| format!("avisos.correo: TLS: {e}"));
        let mut c = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&correo.servidor)
            .port(correo.puerto)
            .tls(match correo.cifrado {
                Cifrado::Tls => Tls::Wrapper(tls()?),
                Cifrado::Starttls => Tls::Required(tls()?),
                Cifrado::Ninguno => Tls::None,
            })
            .hello_name(ClientId::Domain(remitente.domain().to_string()))
            .timeout(Some(ESPERA_CONEXION));
        if let (Some(usuario), Some(variable)) = (&correo.usuario, &correo.clave_en) {
            let clave = std::env::var(variable).map_err(|_| format!("falta la variable de entorno {variable}"))?;
            c = c.credentials(Credentials::new(usuario.clone(), clave));
        }
        Ok(Smtp {
            transporte: c.build(),
            remitente,
        })
    }

    fn montar(&self, para: &str, mensaje: &Mensaje) -> Result<Message, Fallo> {
        let mal = |causa| Fallo { codigo: None, causa };
        let para: Address = para.parse().map_err(|_| mal("la dirección no se puede leer"))?;
        let azar = nonce_nuevo().map_err(|_| mal("sin generador aleatorio"))?;
        let id = format!("<{}@{}>", hex(&azar[..16]), self.remitente.domain());
        Message::builder()
            .from(Mailbox::new(None, self.remitente.clone()))
            .to(Mailbox::new(None, para))
            .subject(&mensaje.titulo)
            .message_id(Some(id))
            // Nadie contesta a un aviso de forma automática (RFC 3834).
            .raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("Auto-Submitted"),
                "auto-generated".to_string(),
            ))
            .header(ContentType::TEXT_PLAIN)
            .body(mensaje.cuerpo.clone())
            .map_err(|_| mal("el correo no se puede montar"))
    }
}

impl Cartero for Smtp {
    fn enviar<'a>(&'a self, para: &'a str, mensaje: &'a Mensaje) -> Envio<'a> {
        Box::pin(async move {
            let correo = self.montar(para, mensaje)?;
            match tokio::time::timeout(ESPERA, self.transporte.send(correo)).await {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(e)) => Err(Fallo {
                    codigo: e.status().map(u16::from),
                    causa: if e.status().is_some() {
                        "el servidor de correo lo rechaza"
                    } else if e.is_tls() {
                        "fallo de TLS con el servidor de correo"
                    } else if e.is_timeout() {
                        "el servidor de correo no responde a tiempo"
                    } else {
                        "sin conexión con el servidor de correo"
                    },
                }),
                Err(_) => Err(Fallo {
                    codigo: None,
                    causa: "el servidor de correo no responde a tiempo",
                }),
            }
        })
    }
}

/// De qué se avisa por una entrada: el motivo, el asunto del enlace y el
/// plazo. `None` si de esa entrada no se avisa o su contenido está borrado.
fn motivo_de(cadena: Option<&str>, entrada: &Value) -> Option<(String, Option<String>, Option<String>)> {
    let tipo = entrada.pointer("/cabecera/tipo")?.as_str()?;
    let contenido = entrada.get("contenido").filter(|c| !c.is_null())?;
    let texto = |ruta: &str| contenido.pointer(ruta).and_then(Value::as_str).map(str::to_string);
    let (motivo, asunto, plazo) = match (cadena, tipo) {
        (None, "alta_credencial" | "baja_credencial" | "composicion" | "invitados" | "clave_instancia") => {
            (tipo, None, None)
        }
        (None, "asunto_abierto" | "asunto_cerrado") => (tipo, texto("/asunto"), None),
        (Some(a), "apertura_votacion") => (tipo, Some(a.to_string()), texto("/hasta")),
        (Some(a), "convocatoria") => (tipo, Some(a.to_string()), texto("/acto/primera")),
        (Some(a), "fin_procedimiento_escrito") => {
            let decae = contenido.get("efecto").and_then(Value::as_str) == Some("decae");
            (if decae { "decae" } else { tipo }, Some(a.to_string()), None)
        }
        (Some(a), "acta") => (tipo, Some(a.to_string()), None),
        _ => return None,
    };
    Some((motivo.to_string(), asunto, plazo))
}

/// Los seudónimos de una composición o de un censo.
fn miembros_de(lista: Option<&Value>) -> BTreeSet<String> {
    lista
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| m.get("miembro").and_then(Value::as_str).map(str::to_string))
        .collect()
}

/// A quién se avisa de la entrada `n`: en un asunto, a su censo y a sus votantes
/// invitados (D72); en el registro del órgano, a quien está en él antes o
/// después de la entrada, para que también se entere quien sale. A un invitado,
/// de ese registro, solo lo de sus propias passkeys: no lo lee.
fn destinatarios(cadena: Option<&str>, exportacion: &Value, n: usize) -> BTreeSet<String> {
    if cadena.is_some() {
        return del_asunto(exportacion);
    }
    let mut todos = miembros_de(registro_organo::composicion_en(exportacion, n).as_ref());
    if let Some(antes) = n.checked_sub(1) {
        todos.extend(miembros_de(
            registro_organo::composicion_en(exportacion, antes).as_ref(),
        ));
    }
    let entrada = exportacion.get("entradas").and_then(|e| e.get(n));
    let tipo = entrada
        .and_then(|e| e.pointer("/cabecera/tipo"))
        .and_then(Value::as_str);
    if tipo.is_some_and(|t| registro_organo::TIPOS_DE_CREDENCIAL.contains(&t)) {
        let suya = entrada.and_then(|e| e.pointer("/contenido/acto/miembro"));
        todos.extend(suya.and_then(Value::as_str).map(str::to_string));
    }
    todos
}

/// Los seudónimos del censo de un asunto y de sus votantes invitados (D72).
fn del_asunto(exportacion: &Value) -> BTreeSet<String> {
    let mut todos = miembros_de(registro_organo::censo_del_asunto(exportacion).as_ref());
    todos.extend(miembros_de(Some(&registro_organo::invitados_del_asunto(exportacion))));
    todos
}

/// Una fecha RFC 3339 en UTC, para leerla: `2026-03-07 09:00 (UTC)`.
fn fecha_legible(fecha: &str) -> Option<String> {
    fecha_unix(fecha)?;
    let (dia, hora) = fecha.split_once('T')?;
    Some(format!("{dia} {} (UTC)", hora.get(..5)?))
}

/// El correo de un aviso. `nombre` es el del órgano en sus reglas.
pub fn redactar(origen: &str, nombre: &str, aviso: &Aviso) -> Mensaje {
    let nombre: String = nombre.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let (titulo, frase) = match aviso.motivo.as_str() {
        "alta_credencial" => (
            "passkey nueva",
            "Se ha dado de alta una passkey de un miembro del órgano o de un votante invitado. Si no la esperabas, míralo y avisa.",
        ),
        "baja_credencial" => (
            "passkey dada de baja",
            "Se ha dado de baja una passkey de un miembro del órgano o de un votante invitado.",
        ),
        "composicion" => ("cambio en el órgano", "Ha cambiado la composición del órgano."),
        "invitados" => (
            "votantes invitados",
            "Ha cambiado la lista de votantes invitados del órgano. Estar en ella no da voto en ningún asunto.",
        ),
        "clave_instancia" => (
            "clave nueva",
            "Ha cambiado la clave con la que la instancia firma los recibos.",
        ),
        "asunto_abierto" => ("asunto abierto", "Se ha abierto un asunto."),
        "asunto_cerrado" => ("asunto terminado", "Ha terminado un asunto."),
        "apertura_votacion" => ("votación abierta", "Se ha abierto la votación de un asunto."),
        "fin_procedimiento_escrito" => (
            "un asunto pasa a reunión",
            "El procedimiento escrito de un asunto ha terminado por oposición. El asunto sigue en una reunión, que se convoca aparte.",
        ),
        "decae" => ("un asunto decae", "Un asunto ha terminado por oposición, sin votarse."),
        "convocatoria" => (
            "reunión convocada",
            "Se ha convocado la reunión de un asunto. Este aviso no sustituye a la convocatoria por los canales que piden las reglas del órgano.",
        ),
        "acta" => (
            "acta lista",
            "El acta de un asunto está escrita. Falta que la firme quien la levanta y, si las reglas lo piden, quien la visa.",
        ),
        PRUEBA => (
            "avisos activados",
            "Los avisos del órgano llegan a esta dirección. Este es de prueba: no tienes que hacer nada.",
        ),
        DIRECCION_QUITADA => (
            "avisos desactivados",
            "Esta dirección ya no recibe los avisos del órgano. Si no lo has cambiado tú, otra persona puede estar usando tu passkey: avisa a quien da fe de las passkeys en tu órgano.",
        ),
        _ => ("novedad", "Hay una novedad en el órgano."),
    };
    let mut cuerpo = format!("{nombre}\n\n{frase}\n");
    if let Some(fecha) = aviso.plazo.as_deref().and_then(fecha_legible) {
        let que = match aviso.motivo.as_str() {
            "convocatoria" => "Primera convocatoria",
            _ => "Se vota hasta",
        };
        cuerpo.push_str(&format!("{que}: {fecha}.\n"));
    }
    if aviso.motivo != DIRECCION_QUITADA {
        if let Some(enlace) = enlace(origen, &aviso.organo, aviso.asunto.as_deref()) {
            cuerpo.push_str(&format!("\nPara verlo, entra con tu passkey:\n{enlace}\n"));
        }
        cuerpo.push_str(
            "\nSi dudas de este correo, no uses el enlace: entra por la dirección de siempre. \
             Un aviso no pide nunca una clave ni un dato.\n\
             Para cambiar o borrar tu dirección, busca «Avisos por correo» en la página del órgano.\n",
        );
    }
    Mensaje {
        titulo: format!("{nombre}: {titulo}"),
        cuerpo,
    }
}

/// La página del órgano, o la del asunto si lo hay.
fn enlace(origen: &str, organo: &str, asunto: Option<&str>) -> Option<String> {
    let mut url = reqwest::Url::parse(origen).ok()?.join("/firmar").ok()?;
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("organo", organo);
        if let Some(a) = asunto {
            q.append_pair("asunto", a);
        }
    }
    Some(url.into())
}

/// Encola los avisos de las entradas nuevas de cada órgano en el que alguien
/// ha puesto su dirección alguna vez. Devuelve cuántos encola.
pub async fn encolar_avisos<A: Almacen, S: Sellador>(estado: &Estado<A, S>) -> usize {
    let ahora = match (estado.reloj)() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("votaciones-servidor: avisos: {e}");
            return 0;
        }
    };
    let mut encolados = 0;
    for organo in &estado.config.organos {
        match encolar_del_organo(&estado.almacen, &organo.id, ahora).await {
            Ok(n) => encolados += n,
            Err(r) => eprintln!("votaciones-servidor: avisos de {}: {r}", organo.id),
        }
    }
    encolados
}

async fn encolar_del_organo<A: Almacen>(almacen: &A, organo: &str, ahora: i64) -> Result<usize, Rechazo> {
    let Some(registro) = registro_organo::registro(almacen, organo).await? else {
        return Ok(0);
    };
    let cursores = almacen.cursores_de_avisos(organo).await?;
    // Los pone la primera dirección del órgano (`empezar_desde_ahora`).
    if !cursores.contains_key("") {
        return Ok(0);
    }
    let con_direccion: BTreeSet<String> = almacen.con_direccion(organo).await?.into_iter().collect();
    let mut nuevos = BTreeMap::new();
    let mut avisos = Vec::new();
    let mut cadenas = vec![(None, registro)];
    for asunto in almacen.asuntos(organo).await? {
        let exportacion = almacen.exportar(organo, Some(&asunto)).await?;
        cadenas.push((Some(asunto), exportacion));
    }
    for (cadena, exportacion) in &cadenas {
        let entradas = exportacion
            .get("entradas")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let ultima = i64::try_from(entradas.len()).unwrap_or(i64::MAX) - 1;
        let clave = cadena.clone().unwrap_or_default();
        let cursor = cursores.get(&clave).copied();
        if cursor == Some(ultima) {
            continue;
        }
        nuevos.insert(clave, ultima);
        let desde = cursor.unwrap_or(-1);
        for (n, entrada) in (0_i64..).zip(entradas).filter(|(n, _)| *n > desde) {
            let Some((motivo, asunto, plazo)) = motivo_de(cadena.as_deref(), entrada) else {
                continue;
            };
            let reciente = entrada
                .pointer("/cabecera/fecha")
                .and_then(Value::as_str)
                .and_then(fecha_unix)
                .is_some_and(|f| f.saturating_add(CADUCA) > ahora);
            if !reciente {
                continue;
            }
            let posicion = usize::try_from(n).unwrap_or(usize::MAX);
            let mut avisados = destinatarios(cadena.as_deref(), exportacion, posicion);
            // Un asunto se abre en el registro del órgano, que no dice quién es
            // su votante invitado (D72).
            if motivo == "asunto_abierto"
                && let Some((_, del_que_se_abre)) = cadenas.iter().find(|(c, _)| c.is_some() && *c == asunto)
            {
                avisados.extend(miembros_de(Some(&registro_organo::invitados_del_asunto(
                    del_que_se_abre,
                ))));
            }
            for miembro in avisados.intersection(&con_direccion) {
                avisos.push(Aviso {
                    organo: organo.to_string(),
                    cadena: cadena.clone(),
                    n,
                    miembro: miembro.clone(),
                    motivo: motivo.clone(),
                    asunto: asunto.clone(),
                    plazo: plazo.clone(),
                    intentos: 0,
                    proximo: ahora,
                    caduca: ahora.saturating_add(CADUCA),
                });
            }
        }
    }
    if !nuevos.is_empty() {
        almacen.encolar_avisos(organo, &nuevos, &avisos).await?;
    }
    Ok(avisos.len())
}

/// Con la primera dirección de un órgano, pone los cursores al final de sus
/// cadenas: no se avisa de lo anterior, y sí de todo lo que llegue después.
/// Lo hace la petición, con el turno de escritura, y no la tarea: lo que
/// pasara antes de su siguiente vuelta se daría por antiguo.
async fn empezar_desde_ahora<A: Almacen>(almacen: &A, organo: &str) -> Result<(), Rechazo> {
    if almacen.cursores_de_avisos(organo).await?.contains_key("") {
        return Ok(());
    }
    let ultima = |exportacion: &Value| {
        let n = exportacion
            .get("entradas")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        i64::try_from(n).unwrap_or(i64::MAX) - 1
    };
    let mut cursores = BTreeMap::new();
    for asunto in almacen.asuntos(organo).await? {
        let n = ultima(&almacen.exportar(organo, Some(&asunto)).await?);
        cursores.insert(asunto, n);
    }
    if let Some(registro) = registro_organo::registro(almacen, organo).await? {
        cursores.insert(String::new(), ultima(&registro));
    }
    almacen.encolar_avisos(organo, &cursores, &[]).await?;
    Ok(())
}

/// Envía los avisos de la cola que tocan. Un fallo se reintenta cada vez más
/// tarde, y si el servidor de correo no responde, los demás esperan a la
/// siguiente vuelta. Devuelve cuántos han salido.
pub async fn enviar_avisos<A: Almacen, S: Sellador>(estado: &Estado<A, S>) -> usize {
    let Some(cartero) = &estado.cartero else {
        return 0;
    };
    let mut enviados = 0;
    let resultado = async {
        let ahora = (estado.reloj)()?;
        for aviso in estado.almacen.avisos_en_cola().await? {
            if aviso.proximo > ahora {
                continue;
            }
            let que = format!("aviso de {} ({})", aviso.organo, aviso.motivo);
            if aviso.caduca <= ahora {
                eprintln!("votaciones-servidor: {que}: caduca sin enviarse");
                estado.almacen.quitar_aviso(&aviso).await?;
                continue;
            }
            // La dirección se lee ahora: si el miembro la ha borrado, no sale.
            let direccion = estado.almacen.direccion(&aviso.organo, &aviso.miembro).await?;
            let (Some(direccion), Some(nombre)) = (direccion, nombre_del_organo(&estado.config, &aviso.organo)) else {
                estado.almacen.quitar_aviso(&aviso).await?;
                continue;
            };
            let mensaje = redactar(&estado.config.instancia.origen, nombre, &aviso);
            let Err(fallo) = cartero.enviar(&direccion, &mensaje).await else {
                estado.almacen.quitar_aviso(&aviso).await?;
                enviados += 1;
                continue;
            };
            eprintln!("votaciones-servidor: {que}: {fallo}");
            if fallo.permanente() {
                estado.almacen.quitar_aviso(&aviso).await?;
                continue;
            }
            let espera = REINTENTO
                .saturating_mul(1 << aviso.intentos.clamp(0, 20))
                .min(REINTENTO_MAXIMO);
            let aplazado = Aviso {
                intentos: aviso.intentos + 1,
                proximo: ahora.saturating_add(espera),
                ..aviso
            };
            estado.almacen.aplazar_aviso(&aplazado).await?;
            if fallo.codigo.is_none() {
                break;
            }
        }
        Ok::<(), crate::almacen::Error>(())
    }
    .await;
    if let Err(e) = resultado {
        eprintln!("votaciones-servidor: avisos: {e}");
    }
    enviados
}

fn nombre_del_organo<'a>(config: &'a Config, organo: &str) -> Option<&'a str> {
    config
        .organos
        .iter()
        .find(|o| o.id == organo)
        .map(|o| o.reglas.organo.nombre.as_str())
}

/// Borra la dirección de quien ya no está en el órgano ni en un asunto abierto,
/// en su censo o como votante invitado (D72), cuando no le queda ningún aviso por enviar (D65). Lo llama
/// la tarea del borrado por plazos, también en una instancia que ha dejado de
/// enviar avisos. Devuelve cuántas borra.
pub async fn limpiar_direcciones<A: Almacen, S: Sellador>(estado: &Estado<A, S>) -> usize {
    let mut borradas = 0;
    for organo in &estado.config.organos {
        match limpiar_del_organo(estado, &organo.id).await {
            Ok(n) => borradas += n,
            Err(r) => eprintln!("votaciones-servidor: direcciones de {}: {r}", organo.id),
        }
    }
    borradas
}

async fn limpiar_del_organo<A: Almacen, S: Sellador>(estado: &Estado<A, S>, organo: &str) -> Result<usize, Rechazo> {
    let almacen = &estado.almacen;
    let con_direccion = almacen.con_direccion(organo).await?;
    if con_direccion.is_empty() {
        return Ok(0);
    }
    let Some(registro) = registro_organo::registro(almacen, organo).await? else {
        return Ok(0);
    };
    // Si la composición no se puede leer, no se borra nada.
    let Some(vigente) = registro_organo::composicion_vigente(&registro) else {
        return Ok(0);
    };
    let mut siguen = miembros_de(Some(&vigente));
    for asunto in registro_organo::asuntos_abiertos(&registro) {
        let exportacion = almacen.exportar(organo, Some(&asunto)).await?;
        siguen.extend(del_asunto(&exportacion));
    }
    if estado.cartero.is_some() {
        let cola = almacen.avisos_en_cola().await?;
        siguen.extend(cola.into_iter().filter(|a| a.organo == organo).map(|a| a.miembro));
    }
    let mut borradas = 0;
    for miembro in con_direccion.iter().filter(|m| !siguen.contains(*m)) {
        if almacen.borrar_direccion(organo, miembro).await? {
            borradas += 1;
        }
    }
    Ok(borradas)
}

// ---------------------------------------------------------------------------
// La ruta de cada miembro: `/v1/organos/{organo}/avisos`.
// ---------------------------------------------------------------------------

/// Lo que ve un miembro: si la instancia envía avisos, su dirección y qué
/// miembros del órgano no tienen, para avisarles por otra vía. La dirección de
/// los demás no la ve nadie. A un votante invitado, esa lista va vacía: no lee
/// quién está en el órgano (D72). Quien está con varios seudónimos tiene
/// dirección si todos tienen la misma: si no, le faltan avisos y la tiene que
/// poner otra vez.
async fn estado_de_los_avisos<A: Almacen, S: Sellador>(
    estado: &Estado<A, S>,
    organo: &str,
    suyos: &[String],
) -> Result<Value, Rechazo> {
    let con: BTreeSet<String> = estado.almacen.con_direccion(organo).await?.into_iter().collect();
    let registro = registro_organo::registro(&estado.almacen, organo).await?;
    let composicion = registro
        .as_ref()
        .filter(|r| !suyos.iter().all(|m| registro_organo::fue_invitado(r, m)))
        .and_then(registro_organo::composicion_vigente);
    let sin: Vec<String> = miembros_de(composicion.as_ref()).difference(&con).cloned().collect();
    let mut direcciones = BTreeSet::new();
    for m in suyos {
        direcciones.insert(estado.almacen.direccion(organo, m).await?);
    }
    let direccion = direcciones.pop_first().filter(|_| direcciones.is_empty()).flatten();
    Ok(json!({
        "activos": estado.cartero.is_some(),
        "direccion": direccion,
        "sin_direccion": sin,
    }))
}

fn responder(resultado: Result<Value, Rechazo>) -> Response {
    match resultado {
        Ok(v) => Json(v).into_response(),
        Err(r) => rechazo(&r),
    }
}

/// `GET /v1/organos/{organo}/avisos`.
pub async fn ver<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path(organo): Path<String>,
    quien: Quien,
) -> Response {
    match exigir_participante(&estado, quien, &organo).await {
        Ok(suyos) => responder(estado_de_los_avisos(&estado, &organo, &suyos).await),
        Err(r) => r,
    }
}

/// `PUT /v1/organos/{organo}/avisos`, `{"direccion": …}`: pone o cambia la
/// dirección de quien ha entrado y le manda un correo de prueba.
pub async fn guardar<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path(organo): Path<String>,
    quien: Quien,
    Cuerpo(cuerpo): Cuerpo,
) -> Response {
    let suyos = match exigir_participante_con_passkey(&estado, quien, &organo).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    if estado.cartero.is_none() {
        return error(StatusCode::CONFLICT, "esta instancia no envía avisos por correo");
    }
    let Some(direccion) = cuerpo.get("direccion").and_then(Value::as_str).and_then(leer_direccion) else {
        return error(StatusCode::BAD_REQUEST, "«direccion» no es una dirección de correo");
    };
    let ahora = match (estado.reloj)() {
        Ok(s) => s,
        Err(e) => return interno(&e.to_string()),
    };
    let _turno = estado.escritura.lock().await;
    let hecho = async {
        if registro_organo::registro(&estado.almacen, &organo).await?.is_none() {
            return Err(registro_organo::no_constituido(&organo));
        }
        empezar_desde_ahora(&estado.almacen, &organo).await?;
        despedir(&estado, &organo, &suyos, Some(&direccion)).await?;
        for m in &suyos {
            estado.almacen.guardar_direccion(&organo, m, &direccion).await?;
        }
        // Un solo correo de prueba, también con varios seudónimos
        let prueba = Aviso {
            organo: organo.clone(),
            cadena: None,
            n: -1,
            miembro: suyos.first().cloned().unwrap_or_default(),
            motivo: PRUEBA.to_string(),
            asunto: None,
            plazo: None,
            intentos: 0,
            proximo: ahora,
            caduca: ahora.saturating_add(CADUCA),
        };
        estado
            .almacen
            .encolar_avisos(&organo, &BTreeMap::new(), &[prueba])
            .await?;
        estado_de_los_avisos(&estado, &organo, &suyos).await
    };
    responder(hecho.await)
}

/// `DELETE /v1/organos/{organo}/avisos`: borra la dirección de quien ha
/// entrado, y sus avisos sin enviar. Vale también si la instancia ya no envía
/// avisos.
pub async fn borrar<A: Almacen + 'static, S: Sellador + 'static>(
    State(estado): State<Arc<Estado<A, S>>>,
    Path(organo): Path<String>,
    quien: Quien,
) -> Response {
    let suyos = match exigir_participante_con_passkey(&estado, quien, &organo).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    let _turno = estado.escritura.lock().await;
    let hecho = async {
        despedir(&estado, &organo, &suyos, None).await?;
        for m in &suyos {
            estado.almacen.borrar_direccion(&organo, m).await?;
        }
        estado_de_los_avisos(&estado, &organo, &suyos).await
    };
    responder(hecho.await)
}

/// Avisa a la dirección que se deja de usar, una vez y sin guardarla: así se
/// nota si la cambia otra persona con una passkey robada. Si su correo de
/// prueba no ha salido todavía, no se le manda nada: nadie la ha usado, y nadie
/// manda correos sin parar cambiando de dirección.
async fn despedir<A: Almacen, S: Sellador>(
    estado: &Estado<A, S>,
    organo: &str,
    suyos: &[String],
    nueva: Option<&str>,
) -> Result<(), Rechazo> {
    let Some(cartero) = &estado.cartero else {
        return Ok(());
    };
    let mut anteriores = BTreeSet::new();
    for m in suyos {
        anteriores.extend(estado.almacen.direccion(organo, m).await?);
    }
    anteriores.retain(|a| nueva != Some(a.as_str()));
    let sin_probar = estado
        .almacen
        .avisos_en_cola()
        .await?
        .iter()
        .any(|a| a.organo == organo && suyos.contains(&a.miembro) && a.motivo == PRUEBA);
    if anteriores.is_empty() || sin_probar {
        return Ok(());
    }
    let Some(nombre) = nombre_del_organo(&estado.config, organo) else {
        return Ok(());
    };
    let aviso = Aviso {
        organo: organo.to_string(),
        cadena: None,
        n: -1,
        miembro: suyos.first().cloned().unwrap_or_default(),
        motivo: DIRECCION_QUITADA.to_string(),
        asunto: None,
        plazo: None,
        intentos: 0,
        proximo: 0,
        caduca: 0,
    };
    let mensaje = redactar(&estado.config.instancia.origen, nombre, &aviso);
    let (cartero, que) = (Arc::clone(cartero), format!("aviso de {organo} ({DIRECCION_QUITADA})"));
    tokio::spawn(async move {
        for anterior in anteriores {
            if let Err(fallo) = cartero.enviar(&anterior, &mensaje).await {
                eprintln!("votaciones-servidor: {que}: {fallo}");
            }
        }
    });
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn aviso(motivo: &str) -> Aviso {
        Aviso {
            organo: "junta_de_prueba".into(),
            cadena: Some("A 1&b".into()),
            n: 4,
            miembro: "M-secreto".into(),
            motivo: motivo.into(),
            asunto: Some("A 1&b".into()),
            plazo: Some("2026-03-07T09:00:00Z".into()),
            intentos: 0,
            proximo: 0,
            caduca: 0,
        }
    }

    #[test]
    fn las_direcciones() {
        for buena in ["m1@correo.example", " m1+votos@correo.example ", "a.b@c.d.example"] {
            assert_eq!(leer_direccion(buena).as_deref(), Some(buena.trim()), "{buena}");
        }
        let larga = format!("{}@correo.example", "a".repeat(250));
        for mala in [
            "",
            "m1",
            "m1@",
            "@correo.example",
            "m1@correo",
            "m1@correo.example\r\nBcc: otro@correo.example",
            "m1@correo.example, m2@correo.example",
            "M1 <m1@correo.example>",
            "\"m 1\"@correo.example",
            "ñ@correo.example",
            &larga,
        ] {
            assert_eq!(leer_direccion(mala), None, "{mala}");
        }
    }

    #[test]
    fn el_texto_dice_lo_minimo() {
        let m = redactar(
            "https://votos.example",
            "Junta\r\nde prueba",
            &aviso("apertura_votacion"),
        );
        assert_eq!(m.titulo, "Junta  de prueba: votación abierta");
        assert!(
            m.cuerpo.contains("Se vota hasta: 2026-03-07 09:00 (UTC)."),
            "{}",
            m.cuerpo
        );
        assert!(
            m.cuerpo
                .contains("https://votos.example/firmar?organo=junta_de_prueba&asunto=A+1%26b\n"),
            "{}",
            m.cuerpo
        );
        assert!(!m.cuerpo.contains("M-secreto"));
        let m = redactar("https://votos.example", "Junta", &aviso("convocatoria"));
        assert!(m.cuerpo.contains("Primera convocatoria: 2026-03-07 09:00 (UTC)."));
        assert!(m.cuerpo.contains("no sustituye a la convocatoria"));
        // Quien deja de recibir avisos no recibe un enlace.
        let m = redactar("https://votos.example", "Junta", &aviso(DIRECCION_QUITADA));
        assert!(!m.cuerpo.contains("https://"), "{}", m.cuerpo);
    }

    #[test]
    fn de_que_se_avisa() {
        let entrada = |tipo: &str, contenido: Value| json!({ "cabecera": { "tipo": tipo }, "contenido": contenido });
        let motivo = |cadena, e: &Value| motivo_de(cadena, e).map(|m| m.0);
        for tipo in registro_organo::TIPOS_FIRMADOS {
            assert_eq!(
                motivo(None, &entrada(tipo, json!({ "acto": {} }))).as_deref(),
                Some(tipo)
            );
        }
        assert_eq!(motivo(None, &entrada("constitucion", json!({ "acto": {} }))), None);
        for tipo in ["apertura", "voto", "oposicion", "cierre", "firma_acta", "credencial"] {
            assert_eq!(
                motivo(Some("A-1"), &entrada(tipo, json!({ "acto": {} }))),
                None,
                "{tipo}"
            );
        }
        assert_eq!(
            motivo_de(None, &entrada("asunto_abierto", json!({ "asunto": "A-1" }))),
            Some(("asunto_abierto".into(), Some("A-1".into()), None))
        );
        assert_eq!(
            motivo(
                Some("A-1"),
                &entrada("fin_procedimiento_escrito", json!({ "efecto": "decae" }))
            )
            .as_deref(),
            Some("decae")
        );
        // Con el contenido borrado por su plazo, no se avisa.
        assert_eq!(motivo(Some("A-1"), &entrada("acta", Value::Null)), None);
    }

    #[test]
    fn que_fallos_no_se_reintentan() {
        let con = |codigo| Fallo { codigo, causa: "" }.permanente();
        assert!(con(Some(550)) && con(Some(553)));
        // Una clave mal puesta no vacía la cola.
        assert!(!con(Some(535)) && !con(Some(450)) && !con(None));
    }
}
