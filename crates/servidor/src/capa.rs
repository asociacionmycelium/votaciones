//! Las entradas que escribe la capa, sin firma (D27).
//!
//! - La versión de la propuesta llega por una ruta local, con el origen
//!   `manual`, hasta que haya adaptador de deliberación (D10).
//! - En un procedimiento escrito, el servidor avanza solo con el calendario de
//!   la apertura ([`avanzar`]): abre la votación en `deliberacion_hasta`,
//!   cierra en su `hasta`, escribe el acta y sella cada fase. Quien administra
//!   no elige cuándo se abre ni cuándo se cierra.
//! - El cierre lo calcula el núcleo ([`votaciones_registro::cierre_propuesto`]),
//!   con el mismo código con el que lo comprueba el verificador.
//!
//! Cada entrada pasa por el verificador antes de guardarse
//! ([`anadir_de_la_capa`]), igual que un acto firmado. Quien llama garantiza
//! que entre la lectura y la escritura no entra otra entrada (la API, con su
//! cerrojo de escritura).

use std::collections::BTreeSet;

use serde_json::{Value, json};
use votaciones_registro::cierre_propuesto;
use votaciones_registro::formato::{hash_entrada, sha256_hex};
use votaciones_reglas::{PlazosMinimos, Reglas, duracion_segundos, fecha_unix};

use crate::aceptar::{Rechazo, anadir_de_la_capa, organo_de};
use crate::acta;
use crate::almacen::{self, Almacen, Error, fecha_de, nonce_nuevo};
use crate::config::Config;
use crate::sellador::{Sellador, sellar};

/// Lo que ha hecho [`avanzar`] y lo que no ha podido hacer.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Avance {
    /// Las entradas escritas (`entrada n (tipo)`) y los sellos (`sello fase`).
    pub hecho: Vec<String>,
    /// Lo que toca y la capa no hace sola, o lo que ha fallado.
    pub avisos: Vec<String>,
}

/// Añade una versión de la propuesta con el texto `texto`, leída a mano: su
/// origen es `{"herramienta": "manual", "leido": fecha}`. Las versiones se
/// numeran v1, v2… Devuelve la cabecera.
pub async fn proponer_version<A: Almacen>(
    almacen: &A,
    config: &Config,
    organo: &str,
    asunto: &str,
    texto: &str,
    fecha: &str,
) -> Result<Value, Rechazo> {
    if texto.trim().is_empty() {
        return Err(Rechazo::Peticion("el texto de la propuesta está vacío".into()));
    }
    let exportacion = almacen.exportar(organo, Some(asunto)).await?;
    let leidas = Leidas::de(&exportacion)?;
    if leidas.del_tipo("cierre").next().is_some() {
        return Err(Rechazo::Conflicto(format!(
            "el asunto {organo}/{asunto} ya tiene un cierre: la propuesta no cambia"
        )));
    }
    let version = format!("v{}", leidas.del_tipo("version_propuesta").count() + 1);
    let contenido = json!({
        "version": version,
        "texto": texto,
        "sha256_texto": sha256_hex(texto.as_bytes()),
        "origen": { "herramienta": "manual", "leido": fecha },
    });
    let nonce = nonce_nuevo()?;
    anadir_de_la_capa(
        almacen,
        config,
        organo,
        asunto,
        "version_propuesta",
        &contenido,
        None,
        fecha,
        &nonce,
    )
    .await
}

/// Escribe lo que toca en un asunto a la hora `ahora` (segundos desde 1970).
/// Se puede llamar las veces que se quiera: si no toca nada, no escribe nada.
///
/// Por escrito, en este orden y mientras haya algo que hacer:
/// 1. sella la apertura, si falta su sello;
/// 2. en `deliberacion_hasta`, abre la votación sobre la última versión y la
///    sella. Si el calendario da menos deliberación que el mínimo de las
///    reglas, desde la fecha de la apertura en el registro, espera a ese
///    mínimo. El plazo acaba en `votacion_hasta` o, si es más tarde, cuando se
///    cumple el plazo mínimo de votación de las reglas desde la apertura;
/// 3. cuando pasa el `hasta` de la ronda, escribe el cierre y lo sella. Si el
///    resultado es `repetir`, abre otra ronda con el plazo mínimo de votación
///    de las reglas;
/// 4. con un cierre que no manda repetir, genera el acta y escribe su entrada;
/// 5. cuando el acta tiene las firmas de quien la levanta y de quien la visa,
///    la sella (`acta_visada`).
///
/// En sesión, y si las oposiciones llegan al mínimo, la capa no avanza sola:
/// lo dice en un aviso.
pub async fn avanzar<A: Almacen, S: Sellador>(
    almacen: &A,
    config: &Config,
    sellador: &S,
    organo: &str,
    asunto: &str,
    ahora: i64,
) -> Result<Avance, Rechazo> {
    let mut avance = Avance::default();
    // Cada paso puede dejar listo el siguiente (el cierre, el acta): se repite
    // hasta que no queda nada que hacer. Cada vuelta escribe algo o termina.
    for _ in 0..8 {
        if !paso(almacen, config, sellador, organo, asunto, ahora, &mut avance).await? {
            break;
        }
    }
    Ok(avance)
}

/// Da un paso. Devuelve si ha escrito algo.
async fn paso<A: Almacen, S: Sellador>(
    almacen: &A,
    config: &Config,
    sellador: &S,
    organo: &str,
    asunto: &str,
    ahora: i64,
    avance: &mut Avance,
) -> Result<bool, Rechazo> {
    let org = organo_de(config, organo)?;
    let reglas = &org.reglas;
    let fecha = fecha_de(ahora)?;
    let exportacion = almacen.exportar(organo, Some(asunto)).await?;
    let leidas = Leidas::de(&exportacion)?;

    // 1. El sello de la apertura
    if !leidas.sellado("apertura") {
        sellar(almacen, sellador, organo, asunto, "apertura", &fecha).await?;
        avance.hecho.push("sello apertura".into());
        return Ok(true);
    }

    let apertura = leidas
        .entradas
        .first()
        .and_then(|e| e.contenido)
        .and_then(|c| c.get("acto"))
        .ok_or_else(|| Rechazo::Peticion("la apertura no se puede leer".into()))?;
    if apertura.get("modalidad").and_then(Value::as_str) != Some("procedimiento_escrito")
        || leidas.del_tipo("fin_procedimiento_escrito").next().is_some()
    {
        // En sesión abren y cierran la votación las rutas de quien preside (#11).
        return Ok(false);
    }
    let calendario = |k: &str| {
        apertura
            .get("calendario")
            .and_then(|c| c.get(k))
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let oposiciones = leidas.del_tipo("oposicion").count();
    let oposicion = reglas.modalidades.procedimiento_escrito.oposicion.as_ref();

    let votaciones: Vec<&Leida<'_>> = leidas.del_tipo("apertura_votacion").collect();
    let cierres: Vec<&Leida<'_>> = leidas.del_tipo("cierre").collect();

    // 2. Abrir la primera votación
    let Some(ultima_votacion) = votaciones.last() else {
        if oposicion.is_some_and(|o| o.minimo > 0 && oposiciones >= o.minimo as usize) {
            aviso(
                avance,
                "las oposiciones llegan al mínimo: el fin del procedimiento escrito todavía no lo escribe la capa sola",
            );
            return Ok(false);
        }
        let Some(desde) = calendario("deliberacion_hasta") else {
            aviso(avance, "la apertura no dice deliberacion_hasta");
            return Ok(false);
        };
        // La deliberación dura, como poco, el mínimo de las reglas desde la
        // fecha de la apertura en el registro, aunque el calendario diga menos.
        let minima = exportacion
            .pointer("/entradas/0/cabecera/fecha")
            .and_then(Value::as_str)
            .and_then(fecha_unix)
            .zip(plazo_minimo(reglas, |p| &p.deliberacion))
            .map(|(a, m)| a.saturating_add(m));
        let Some(desde) = fecha_unix(&desde) else {
            aviso(avance, "deliberacion_hasta no es una fecha RFC 3339");
            return Ok(false);
        };
        if ahora < desde.max(minima.unwrap_or(desde)) {
            return Ok(false);
        }
        let Some(hasta) = calendario("votacion_hasta") else {
            aviso(avance, "la apertura no dice votacion_hasta");
            return Ok(false);
        };
        let Some(version) = leidas.del_tipo("version_propuesta").last() else {
            aviso(
                avance,
                "termina la deliberación y no hay ninguna versión de la propuesta",
            );
            return Ok(false);
        };
        // La capa avanza cada cierto tiempo y abre la votación algo después de
        // deliberacion_hasta: el plazo no baja del mínimo de las reglas.
        let minimo = plazo_minimo_de_votacion(reglas).map(|m| ahora.saturating_add(m));
        let hasta = match (fecha_unix(&hasta), minimo) {
            (Some(h), Some(m)) if m > h => fecha_de(m)?,
            _ => hasta,
        };
        abrir_votacion(
            almacen,
            config,
            sellador,
            organo,
            asunto,
            &fecha,
            1,
            version,
            &hasta,
            oposiciones,
            avance,
        )
        .await?;
        return Ok(true);
    };

    let ronda = ultima_votacion
        .contenido
        .and_then(|c| c.get("ronda"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let cierre = cierres.iter().find(|c| {
        c.n > ultima_votacion.n && c.contenido.and_then(|c| c.get("ronda")).and_then(Value::as_i64) == Some(ronda)
    });

    // 3. Cerrar la ronda abierta
    let Some(cierre) = cierre else {
        let hasta = ultima_votacion
            .contenido
            .and_then(|c| c.get("hasta"))
            .and_then(Value::as_str)
            .and_then(fecha_unix);
        let Some(hasta) = hasta else {
            aviso(avance, &format!("la ronda {ronda} no dice hasta cuándo se vota"));
            return Ok(false);
        };
        if ahora < hasta {
            return Ok(false);
        }
        let bytes = serde_json::to_vec(&exportacion).map_err(|e| Rechazo::Almacen(almacen::base(e)))?;
        let contenido = cierre_propuesto(&bytes, &config.confianza, ronda).map_err(|m| Rechazo::Acto(vec![m]))?;
        let cabecera = escribir(almacen, config, organo, asunto, "cierre", &contenido, None, &fecha).await?;
        avance.hecho.push(descripcion(&cabecera));
        sellar(almacen, sellador, organo, asunto, "cierre", &fecha).await?;
        avance.hecho.push("sello cierre".into());
        if contenido.get("resultado").and_then(Value::as_str) == Some("repetir") {
            let Some(plazo) = plazo_minimo_de_votacion(reglas) else {
                aviso(
                    avance,
                    "las reglas no dan el plazo mínimo de votación para repetir la ronda",
                );
                return Ok(true);
            };
            let hasta = fecha_de(ahora.saturating_add(plazo))?;
            let Some(version) = leidas.del_tipo("version_propuesta").last() else {
                return Ok(true);
            };
            abrir_votacion(
                almacen,
                config,
                sellador,
                organo,
                asunto,
                &fecha,
                ronda + 1,
                version,
                &hasta,
                oposiciones,
                avance,
            )
            .await?;
        }
        return Ok(true);
    };
    if cierre
        .contenido
        .and_then(|c| c.get("resultado"))
        .and_then(Value::as_str)
        == Some("repetir")
    {
        // La ronda siguiente no se abrió (las reglas no la admitían): ya está avisado.
        return Ok(false);
    }

    // 4. El acta
    let Some(acta_e) = leidas.del_tipo("acta").last() else {
        let texto = acta_del_registro(&exportacion, config, organo)?;
        let cierre_cabeza = leidas.hashes.get(cierre.n).cloned().unwrap_or_default();
        let contenido = json!({
            "sha256_acta": sha256_hex(texto.as_bytes()),
            "cierre_cabeza": cierre_cabeza,
        });
        let cabecera = escribir(
            almacen,
            config,
            organo,
            asunto,
            "acta",
            &contenido,
            Some(texto.as_bytes()),
            &fecha,
        )
        .await?;
        avance.hecho.push(descripcion(&cabecera));
        return Ok(true);
    };

    // 5. El acta visada
    if !leidas.sellado("acta_visada") {
        let sha_acta = acta_e
            .contenido
            .and_then(|c| c.get("sha256_acta"))
            .and_then(Value::as_str);
        let papeles: BTreeSet<&str> = leidas
            .del_tipo("firma_acta")
            .filter_map(|e| e.contenido?.get("acto"))
            .filter(|a| a.get("sha256_acta").and_then(Value::as_str) == sha_acta)
            .filter_map(|a| a.get("papel").and_then(Value::as_str))
            .collect();
        let firmada = papeles.contains("levanta") && (reglas.acta.visa.is_none() || papeles.contains("visa"));
        if firmada {
            sellar(almacen, sellador, organo, asunto, "acta_visada", &fecha).await?;
            avance.hecho.push("sello acta_visada".into());
            return Ok(true);
        }
    }
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
async fn abrir_votacion<A: Almacen, S: Sellador>(
    almacen: &A,
    config: &Config,
    sellador: &S,
    organo: &str,
    asunto: &str,
    fecha: &str,
    ronda: i64,
    version: &Leida<'_>,
    hasta: &str,
    oposiciones: usize,
    avance: &mut Avance,
) -> Result<(), Rechazo> {
    let v = version
        .contenido
        .ok_or_else(|| Rechazo::Peticion("el contenido de la versión está borrado".into()))?;
    let contenido = json!({
        "ronda": ronda,
        "version": v.get("version").cloned().unwrap_or(Value::Null),
        "entrada_version": version.hash,
        "sha256_texto": v.get("sha256_texto").cloned().unwrap_or(Value::Null),
        "hasta": hasta,
        "oposiciones_en_plazo": oposiciones,
    });
    let cabecera = escribir(
        almacen,
        config,
        organo,
        asunto,
        "apertura_votacion",
        &contenido,
        None,
        fecha,
    )
    .await?;
    avance.hecho.push(descripcion(&cabecera));
    sellar(almacen, sellador, organo, asunto, "apertura_votacion", fecha).await?;
    avance.hecho.push("sello apertura_votacion".into());
    Ok(())
}

/// El acta del último cierre de la exportación: la genera con el registro
/// hasta ese cierre y con el sello del cierre. La misma exportación da
/// siempre la misma acta.
pub fn acta_del_registro(exportacion: &Value, config: &Config, organo: &str) -> Result<String, Rechazo> {
    let org = organo_de(config, organo)?;
    let leidas = Leidas::de(exportacion)?;
    let cierre = leidas
        .del_tipo("cierre")
        .last()
        .ok_or_else(|| Rechazo::NoExiste("el cierre del asunto".into()))?;
    let n = cierre.n;
    let sello = exportacion
        .get("sellos")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|s| {
            s.get("fase").and_then(Value::as_str) == Some("cierre")
                && s.get("hasta_n").and_then(Value::as_u64) == u64::try_from(n).ok()
        })
        .ok_or_else(|| Rechazo::NoExiste("el sello del cierre".into()))?;
    let mut hasta_el_cierre = exportacion.clone();
    if let Some(e) = hasta_el_cierre.get_mut("entradas").and_then(Value::as_array_mut) {
        e.truncate(n + 1);
    }
    acta::generar(&hasta_el_cierre, &org.reglas, sello).map_err(|m| Rechazo::Acto(vec![m]))
}

#[allow(clippy::too_many_arguments)]
async fn escribir<A: Almacen>(
    almacen: &A,
    config: &Config,
    organo: &str,
    asunto: &str,
    tipo: &str,
    contenido: &Value,
    acta: Option<&[u8]>,
    fecha: &str,
) -> Result<Value, Rechazo> {
    let nonce = nonce_nuevo()?;
    anadir_de_la_capa(almacen, config, organo, asunto, tipo, contenido, acta, fecha, &nonce).await
}

/// Un plazo mínimo del procedimiento escrito, en segundos.
fn plazo_minimo(reglas: &Reglas, cual: impl Fn(&PlazosMinimos) -> &String) -> Option<i64> {
    reglas
        .modalidades
        .procedimiento_escrito
        .plazos_minimos
        .as_ref()
        .and_then(|p| duracion_segundos(cual(p)))
}

/// El plazo mínimo de votación por escrito, en segundos.
fn plazo_minimo_de_votacion(reglas: &Reglas) -> Option<i64> {
    plazo_minimo(reglas, |p| &p.votacion)
}

fn descripcion(cabecera: &Value) -> String {
    format!(
        "entrada {} ({})",
        cabecera.get("n").and_then(Value::as_i64).unwrap_or(-1),
        cabecera.get("tipo").and_then(Value::as_str).unwrap_or("?")
    )
}

fn aviso(avance: &mut Avance, texto: &str) {
    if !avance.avisos.iter().any(|a| a == texto) {
        avance.avisos.push(texto.to_string());
    }
}

/// Una entrada de la exportación, con el hash de su cabecera.
struct Leida<'a> {
    n: usize,
    tipo: &'a str,
    hash: String,
    contenido: Option<&'a Value>,
}

/// Las entradas y los sellos de una exportación.
struct Leidas<'a> {
    entradas: Vec<Leida<'a>>,
    hashes: Vec<String>,
    fases: BTreeSet<&'a str>,
}

impl<'a> Leidas<'a> {
    fn de(exportacion: &'a Value) -> Result<Leidas<'a>, Rechazo> {
        let mut entradas = Vec::new();
        let lista = exportacion
            .get("entradas")
            .and_then(Value::as_array)
            .ok_or_else(|| Rechazo::Almacen(Error::Cadena("la exportación no tiene entradas".into())))?;
        for (n, e) in lista.iter().enumerate() {
            let cabecera = e.get("cabecera").unwrap_or(&Value::Null);
            entradas.push(Leida {
                n,
                tipo: cabecera.get("tipo").and_then(Value::as_str).unwrap_or("?"),
                hash: hash_entrada(cabecera).map_err(|x| Rechazo::Almacen(Error::Cadena(x.0)))?,
                contenido: e.get("contenido").filter(|c| !c.is_null()),
            });
        }
        let fases = exportacion
            .get("sellos")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|s| s.get("fase").and_then(Value::as_str))
            .collect();
        let hashes = entradas.iter().map(|e| e.hash.clone()).collect();
        Ok(Leidas {
            entradas,
            hashes,
            fases,
        })
    }

    fn del_tipo<'s>(&'s self, tipo: &'s str) -> impl DoubleEndedIterator<Item = &'s Leida<'a>> + 's {
        self.entradas.iter().filter(move |e| e.tipo == tipo)
    }

    fn sellado(&self, fase: &str) -> bool {
        self.fases.contains(fase)
    }
}
