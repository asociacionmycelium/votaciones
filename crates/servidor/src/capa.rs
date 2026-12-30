//! Las entradas que escribe la capa, sin firma (D27).
//!
//! - La versión de la propuesta llega por una ruta local, con el origen
//!   `manual`, hasta que haya adaptador de deliberación (D10).
//! - En un procedimiento escrito, el servidor avanza solo con el calendario de
//!   la apertura ([`avanzar`]): abre la votación en `deliberacion_hasta`,
//!   cierra en su `hasta`, escribe el acta y sella cada fase. Quien administra
//!   no elige cuándo se abre ni cuándo se cierra.
//! - Si las oposiciones llegan al mínimo, escribe el fin del procedimiento
//!   escrito (D23). En sesión, abren y cierran la votación unas rutas locales
//!   que pide quien preside ([`abrir_votacion_en_sesion`],
//!   [`cerrar_votacion_en_sesion`]).
//! - El cierre lo calcula el núcleo ([`votaciones_registro::cierre_propuesto`]),
//!   con el mismo código con el que lo comprueba el verificador.
//! - Un asunto de un tipo que no se vota no tiene votación (D46): por escrito,
//!   la capa escribe su fin en `deliberacion_hasta`; en sesión, lo pide quien
//!   preside con la ruta del cierre. Después vienen el acta y su sello, igual.
//!
//! Cada entrada pasa por el verificador antes de guardarse
//! ([`anadir_de_la_capa`]), igual que un acto firmado. Quien llama garantiza
//! que entre la lectura y la escritura no entra otra entrada (la API, con su
//! cerrojo de escritura).

use std::collections::BTreeSet;

use serde_json::{Value, json};
use votaciones_registro::formato::{hash_entrada, sha256_hex};
use votaciones_registro::{cierre_propuesto, representados};
use votaciones_reglas::{EfectoOposicion, PlazosMinimos, Reglas, duracion_segundos, fecha_unix};

use crate::aceptar::{Rechazo, anadir_de_la_capa, organo_de, reglas_del_asunto, se_vota};
use crate::acta;
use crate::almacen::{self, Almacen, Error, fecha_de, nonce_nuevo};
use crate::config::Config;
use crate::libro;
use crate::registro_organo;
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
    if leidas.del_tipo("cierre").next().is_some() || leidas.del_tipo("fin_sin_votacion").next().is_some() {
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
/// En este orden y mientras haya algo que hacer:
/// 1. sella la apertura, si falta su sello;
///
/// por escrito:
/// 2. si las oposiciones llegan al mínimo de las reglas, escribe el fin del
///    procedimiento escrito, con su efecto y las oposiciones que lo causan, y
///    lo sella (D23). Con el plazo `hasta_cerrar_votacion`, la ronda abierta se
///    queda sin cierre;
/// 3. en `deliberacion_hasta`, abre la votación sobre la última versión y la
///    sella. Si el calendario da menos deliberación que el mínimo de las
///    reglas, desde la fecha de la apertura en el registro, espera a ese
///    mínimo. El plazo acaba en `votacion_hasta` o, si es más tarde, cuando se
///    cumple el plazo mínimo de votación de las reglas desde la apertura;
/// 4. cuando pasa el `hasta` de la ronda, escribe el cierre y lo sella. Si el
///    resultado es `repetir`, abre otra ronda con el plazo mínimo de votación
///    de las reglas;
///
/// en lugar de 3 y 4, si el tipo de asunto no se vota (D46), en
/// `deliberacion_hasta` (y no antes de la deliberación mínima) escribe el fin
/// sin votación con la última versión y lo sella;
///
/// por escrito y en sesión:
/// 5. con un cierre que no manda repetir, o con el fin sin votación, genera el
///    acta y escribe su entrada;
/// 6. cuando el acta tiene las firmas de quien la levanta y de quien la visa,
///    la sella (`acta_visada`);
/// 7. con el acta visada, guarda su copia en el libro de actas del órgano
///    (D47). Como la capa pasa también por los asuntos terminados, las actas
///    visadas antes del libro entran en él la primera vez que arranca.
///
/// En sesión, la votación la abren y la cierran las rutas de quien preside
/// ([`abrir_votacion_en_sesion`], [`cerrar_votacion_en_sesion`]). Si el asunto
/// decae por oposición, no hay nada más que hacer.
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
    organo_de(config, organo)?;
    let fecha = fecha_de(ahora)?;
    let exportacion = almacen.exportar(organo, Some(asunto)).await?;
    let leidas = Leidas::de(&exportacion)?;
    // Las reglas que citó el asunto al abrirse, no las de la configuración (D48).
    let reglas = &reglas_del_asunto(&exportacion)?;

    // 1. El sello de la apertura
    if !leidas.sellado("apertura") {
        sellar(almacen, sellador, organo, Some(asunto), "apertura", &fecha).await?;
        avance.hecho.push("sello apertura".into());
        return Ok(true);
    }

    // El asunto en el registro del órgano, si su apertura lo cita (D15, D33)
    if let Some(hecho) =
        registro_organo::poner_al_dia(almacen, config, sellador, organo, asunto, &exportacion, false, &fecha).await?
    {
        avance.hecho.push(hecho);
        return Ok(true);
    }

    // Las altas y bajas de credenciales del registro del órgano, copiadas al
    // asunto mientras no ha terminado (D25, D37, D38): una por vuelta.
    if !leidas.terminado()?
        && let Some(contenido) = registro_organo::copia_pendiente(almacen, organo, asunto, &exportacion).await?
    {
        let cabecera = escribir(almacen, config, organo, asunto, "credencial", &contenido, None, &fecha).await?;
        avance.hecho.push(descripcion(&cabecera));
        return Ok(true);
    }

    match leidas.fase()? {
        Fase::Escrito => {
            // 2. El fin del procedimiento escrito por oposición (D23)
            if let Some(o) = reglas.modalidades.procedimiento_escrito.oposicion.as_ref()
                && o.minimo > 0
                && leidas.del_tipo("oposicion").count() >= o.minimo as usize
            {
                let contenido = json!({
                    "efecto": nombre_efecto(o.efecto),
                    "oposiciones": leidas.del_tipo("oposicion").map(|e| e.hash.as_str()).collect::<Vec<_>>(),
                });
                let cabecera = escribir(
                    almacen,
                    config,
                    organo,
                    asunto,
                    "fin_procedimiento_escrito",
                    &contenido,
                    None,
                    &fecha,
                )
                .await?;
                avance.hecho.push(descripcion(&cabecera));
                sellar(
                    almacen,
                    sellador,
                    organo,
                    Some(asunto),
                    "fin_procedimiento_escrito",
                    &fecha,
                )
                .await?;
                avance.hecho.push("sello fin_procedimiento_escrito".into());
                return Ok(true);
            }
            // 3 y 4. Abrir y cerrar las rondas según el calendario, o el fin
            // sin votación de un asunto que no se vota (D46)
            let escrito = if se_vota(reglas, leidas.apertura()?) {
                paso_por_escrito(
                    almacen,
                    config,
                    sellador,
                    organo,
                    asunto,
                    ahora,
                    &exportacion,
                    &leidas,
                    avance,
                )
                .await?
            } else {
                paso_sin_votacion_por_escrito(
                    almacen,
                    config,
                    sellador,
                    organo,
                    asunto,
                    ahora,
                    &exportacion,
                    &leidas,
                    avance,
                )
                .await?
            };
            if let Some(escrito) = escrito {
                return Ok(escrito);
            }
        }
        // El asunto decae: no hay votación ni acta. Termina en el registro del órgano.
        Fase::Decae => return terminar(almacen, config, sellador, organo, asunto, &exportacion, &fecha, avance).await,
        // En sesión abren y cierran la votación las rutas de quien preside
        // (abrir_votacion_en_sesion, cerrar_votacion_en_sesion).
        Fase::Sesion => {}
    }

    // 5 y 6. El acta y el acta visada
    if paso_del_acta(
        almacen,
        config,
        sellador,
        organo,
        asunto,
        &fecha,
        &exportacion,
        &leidas,
        avance,
    )
    .await?
    {
        return Ok(true);
    }
    // 7. Con el acta visada, el acta va al libro de actas del órgano (D47) y
    // el asunto termina en el registro del órgano.
    if leidas.sellado("acta_visada") {
        if libro::al_libro(almacen, config, organo, asunto, &exportacion, ahora).await? {
            avance.hecho.push("acta al libro de actas".into());
            return Ok(true);
        }
        return terminar(almacen, config, sellador, organo, asunto, &exportacion, &fecha, avance).await;
    }
    Ok(false)
}

/// El asunto ha terminado: su `asunto_cerrado` en el registro del órgano, si
/// lo cita y no está ya.
#[allow(clippy::too_many_arguments)]
async fn terminar<A: Almacen, S: Sellador>(
    almacen: &A,
    config: &Config,
    sellador: &S,
    organo: &str,
    asunto: &str,
    exportacion: &Value,
    fecha: &str,
    avance: &mut Avance,
) -> Result<bool, Rechazo> {
    match registro_organo::poner_al_dia(almacen, config, sellador, organo, asunto, exportacion, true, fecha).await? {
        Some(hecho) => {
            avance.hecho.push(hecho);
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Los pasos del calendario por escrito: abrir la primera ronda y cerrar la
/// ronda abierta. Devuelve `None` si la última ronda tiene un cierre que no
/// manda repetir: toca el acta.
#[allow(clippy::too_many_arguments)]
async fn paso_por_escrito<A: Almacen, S: Sellador>(
    almacen: &A,
    config: &Config,
    sellador: &S,
    organo: &str,
    asunto: &str,
    ahora: i64,
    exportacion: &Value,
    leidas: &Leidas<'_>,
    avance: &mut Avance,
) -> Result<Option<bool>, Rechazo> {
    let reglas = &reglas_del_asunto(exportacion)?;
    let fecha = fecha_de(ahora)?;
    let apertura = leidas.apertura()?;
    let calendario = |k: &str| {
        apertura
            .get("calendario")
            .and_then(|c| c.get(k))
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let oposiciones = leidas.del_tipo("oposicion").count();

    // 3. Abrir la primera votación
    let Some(ultima_votacion) = leidas.del_tipo("apertura_votacion").last() else {
        if fin_de_la_deliberacion(reglas, exportacion, apertura, avance).is_none_or(|fin| ahora < fin) {
            return Ok(Some(false));
        }
        let Some(hasta) = calendario("votacion_hasta") else {
            aviso(avance, "la apertura no dice votacion_hasta");
            return Ok(Some(false));
        };
        let Some(version) = leidas.del_tipo("version_propuesta").last() else {
            aviso(
                avance,
                "termina la deliberación y no hay ninguna versión de la propuesta",
            );
            return Ok(Some(false));
        };
        // La capa avanza cada cierto tiempo y abre la votación algo después de
        // deliberacion_hasta: el plazo no baja del mínimo de las reglas.
        let minimo = plazo_minimo_de_votacion(reglas).map(|m| ahora.saturating_add(m));
        let hasta = match (fecha_unix(&hasta), minimo) {
            (Some(h), Some(m)) if m > h => fecha_de(m)?,
            _ => hasta,
        };
        let plazo = Plazo::PorEscrito { hasta, oposiciones };
        abrir_votacion(
            almacen, config, sellador, organo, asunto, &fecha, 1, version, &plazo, avance,
        )
        .await?;
        return Ok(Some(true));
    };

    // 4. Cerrar la ronda abierta
    let ronda = ronda_de(ultima_votacion);
    let Some(cierre) = leidas.cierre_de(ultima_votacion) else {
        let hasta = ultima_votacion
            .contenido
            .and_then(|c| c.get("hasta"))
            .and_then(Value::as_str)
            .and_then(fecha_unix);
        let Some(hasta) = hasta else {
            aviso(avance, &format!("la ronda {ronda} no dice hasta cuándo se vota"));
            return Ok(Some(false));
        };
        if ahora < hasta {
            return Ok(Some(false));
        }
        let (_, contenido) = cerrar(
            almacen,
            config,
            sellador,
            organo,
            asunto,
            &fecha,
            exportacion,
            ronda,
            avance,
        )
        .await?;
        if resultado(Some(&contenido)) == Some("repetir") {
            let Some(plazo) = plazo_minimo_de_votacion(reglas) else {
                aviso(
                    avance,
                    "las reglas no dan el plazo mínimo de votación para repetir la ronda",
                );
                return Ok(Some(true));
            };
            let hasta = fecha_de(ahora.saturating_add(plazo))?;
            let Some(version) = leidas.del_tipo("version_propuesta").last() else {
                return Ok(Some(true));
            };
            let plazo = Plazo::PorEscrito { hasta, oposiciones };
            abrir_votacion(
                almacen,
                config,
                sellador,
                organo,
                asunto,
                &fecha,
                ronda + 1,
                version,
                &plazo,
                avance,
            )
            .await?;
        }
        return Ok(Some(true));
    };
    if resultado(cierre.contenido) == Some("repetir") {
        // La ronda siguiente no se abrió (las reglas no la admitían): ya está avisado.
        return Ok(Some(false));
    }
    Ok(None)
}

/// Cuándo termina la deliberación por escrito: en `deliberacion_hasta` y, como
/// poco, el mínimo de las reglas desde la fecha de la apertura en el registro,
/// aunque el calendario diga menos. `None`, con un aviso, si la apertura no lo
/// dice bien.
fn fin_de_la_deliberacion(reglas: &Reglas, exportacion: &Value, apertura: &Value, avance: &mut Avance) -> Option<i64> {
    let Some(desde) = apertura
        .pointer("/calendario/deliberacion_hasta")
        .and_then(Value::as_str)
    else {
        aviso(avance, "la apertura no dice deliberacion_hasta");
        return None;
    };
    let Some(desde) = fecha_unix(desde) else {
        aviso(avance, "deliberacion_hasta no es una fecha RFC 3339");
        return None;
    };
    let minima = exportacion
        .pointer("/entradas/0/cabecera/fecha")
        .and_then(Value::as_str)
        .and_then(fecha_unix)
        .zip(plazo_minimo(reglas, |p| &p.deliberacion))
        .map(|(a, m)| a.saturating_add(m));
    Some(desde.max(minima.unwrap_or(desde)))
}

/// El paso por escrito de un asunto que no se vota (D46): cuando termina la
/// deliberación, el fin sin votación sobre la última versión. Devuelve `None`
/// si ya está: toca el acta.
#[allow(clippy::too_many_arguments)]
async fn paso_sin_votacion_por_escrito<A: Almacen, S: Sellador>(
    almacen: &A,
    config: &Config,
    sellador: &S,
    organo: &str,
    asunto: &str,
    ahora: i64,
    exportacion: &Value,
    leidas: &Leidas<'_>,
    avance: &mut Avance,
) -> Result<Option<bool>, Rechazo> {
    if leidas.del_tipo("fin_sin_votacion").next().is_some() {
        return Ok(None);
    }
    let reglas = &reglas_del_asunto(exportacion)?;
    let apertura = leidas.apertura()?;
    if fin_de_la_deliberacion(reglas, exportacion, apertura, avance).is_none_or(|fin| ahora < fin) {
        return Ok(Some(false));
    }
    let Some(version) = leidas.del_tipo("version_propuesta").last() else {
        aviso(
            avance,
            "termina la deliberación y no hay ninguna versión de la propuesta",
        );
        return Ok(Some(false));
    };
    let fecha = fecha_de(ahora)?;
    terminar_sin_votacion(almacen, config, sellador, organo, asunto, &fecha, version, None, avance).await?;
    Ok(Some(true))
}

/// Escribe el fin sin votación de un asunto que no se vota (D46), con la
/// versión de la que se da cuenta y, en sesión, la convocatoria. Lo sella.
/// Devuelve la cabecera.
#[allow(clippy::too_many_arguments)]
async fn terminar_sin_votacion<A: Almacen, S: Sellador>(
    almacen: &A,
    config: &Config,
    sellador: &S,
    organo: &str,
    asunto: &str,
    fecha: &str,
    version: &Leida<'_>,
    convocatoria: Option<&str>,
    avance: &mut Avance,
) -> Result<Value, Rechazo> {
    let mut contenido = de_la_version(version)?;
    if let Some(c) = convocatoria {
        contenido["convocatoria"] = json!(c);
    }
    let cabecera = escribir(
        almacen,
        config,
        organo,
        asunto,
        "fin_sin_votacion",
        &contenido,
        None,
        fecha,
    )
    .await?;
    avance.hecho.push(descripcion(&cabecera));
    sellar(almacen, sellador, organo, Some(asunto), "fin_sin_votacion", fecha).await?;
    avance.hecho.push("sello fin_sin_votacion".into());
    Ok(cabecera)
}

/// La versión de la que se vota o se da cuenta: `version`, `entrada_version`
/// y `sha256_texto`.
fn de_la_version(version: &Leida<'_>) -> Result<Value, Rechazo> {
    let v = version
        .contenido
        .ok_or_else(|| Rechazo::Peticion("el contenido de la versión está borrado".into()))?;
    Ok(json!({
        "version": v.get("version").cloned().unwrap_or(Value::Null),
        "entrada_version": version.hash,
        "sha256_texto": v.get("sha256_texto").cloned().unwrap_or(Value::Null),
    }))
}

/// La entrada con la que termina la votación o el asunto: el último cierre, si
/// no manda repetir, o el fin sin votación (D46).
fn fin_del_asunto<'l, 'a>(leidas: &'l Leidas<'a>) -> Option<&'l Leida<'a>> {
    if let Some(fin) = leidas.del_tipo("fin_sin_votacion").next() {
        return Some(fin);
    }
    leidas
        .del_tipo("apertura_votacion")
        .last()
        .and_then(|v| leidas.cierre_de(v))
        .filter(|c| resultado(c.contenido) != Some("repetir"))
}

/// El acta del último cierre, si no manda repetir, o del fin sin votación, y
/// su sello cuando la han firmado quien la levanta y quien la visa. Igual por
/// escrito y en sesión.
#[allow(clippy::too_many_arguments)]
async fn paso_del_acta<A: Almacen, S: Sellador>(
    almacen: &A,
    config: &Config,
    sellador: &S,
    organo: &str,
    asunto: &str,
    fecha: &str,
    exportacion: &Value,
    leidas: &Leidas<'_>,
    avance: &mut Avance,
) -> Result<bool, Rechazo> {
    let reglas = &reglas_del_asunto(exportacion)?;
    let Some(fin) = fin_del_asunto(leidas) else {
        return Ok(false);
    };

    // 5. El acta
    let Some(acta_e) = leidas.del_tipo("acta").last() else {
        let texto = acta_del_registro(exportacion, config)?;
        let cierre_cabeza = leidas.hashes.get(fin.n).cloned().unwrap_or_default();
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
            fecha,
        )
        .await?;
        avance.hecho.push(descripcion(&cabecera));
        return Ok(true);
    };

    // 6. El acta visada: firmada con cada papel por el cargo que piden las
    // reglas (R9), en el censo de la apertura o en la posición del registro
    // del órgano que cita la firma (D50). El verificador ya comprobó la
    // posición al aceptarla.
    if !leidas.sellado("acta_visada") {
        let sha_acta = acta_e
            .contenido
            .and_then(|c| c.get("sha256_acta"))
            .and_then(Value::as_str);
        let censo = leidas.apertura()?.get("censo").and_then(Value::as_array);
        let cargo_en = |lista: Option<&Vec<Value>>, miembro: &str| -> Option<String> {
            lista?
                .iter()
                .find(|m| m.get("miembro").and_then(Value::as_str) == Some(miembro))?
                .get("cargo")?
                .as_str()
                .map(str::to_string)
        };
        let firmas: Vec<&Value> = leidas
            .del_tipo("firma_acta")
            .filter_map(|e| e.contenido?.get("acto"))
            .filter(|a| a.get("sha256_acta").and_then(Value::as_str) == sha_acta)
            .collect();
        let cita_de = |a: &Value| {
            a.pointer("/registro_organo/n")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
        };
        let registro = if firmas.iter().any(|a| cita_de(a).is_some()) {
            registro_organo::registro(almacen, organo).await?
        } else {
            None
        };
        let papeles: BTreeSet<&str> = firmas
            .iter()
            .filter_map(|a| {
                let papel = a.get("papel").and_then(Value::as_str)?;
                let miembro = a.get("miembro").and_then(Value::as_str)?;
                let pedido = reglas.acta.cargo_del_papel(papel)?;
                let en_el_registro = || {
                    let composicion = registro_organo::composicion_en(registro.as_ref()?, cita_de(a)?)?;
                    cargo_en(composicion.as_array(), miembro)
                };
                (cargo_en(censo, miembro).as_deref() == Some(pedido) || en_el_registro().as_deref() == Some(pedido))
                    .then_some(papel)
            })
            .collect();
        let firmada = papeles.contains("levanta") && (reglas.acta.visa.is_none() || papeles.contains("visa"));
        if firmada {
            sellar(almacen, sellador, organo, Some(asunto), "acta_visada", fecha).await?;
            avance.hecho.push("sello acta_visada".into());
            return Ok(true);
        }
    }
    Ok(false)
}

/// Abre la votación en sesión, a petición de quien preside (D27): la ronda
/// siguiente a la última del asunto, sobre la última versión de la propuesta,
/// en la convocatoria `convocatoria` (`primera` o `segunda`). La sella.
/// Devuelve la cabecera.
///
/// La ronda nunca repite el número de otra, tampoco el de una ronda por
/// escrito que la oposición dejó sin cerrar: el verificador cuenta los votos
/// por el número de su ronda.
pub async fn abrir_votacion_en_sesion<A: Almacen, S: Sellador>(
    almacen: &A,
    config: &Config,
    sellador: &S,
    organo: &str,
    asunto: &str,
    convocatoria: &str,
    fecha: &str,
) -> Result<Value, Rechazo> {
    if !matches!(convocatoria, "primera" | "segunda") {
        return Err(Rechazo::Peticion(format!(
            "la convocatoria es «primera» o «segunda», no «{convocatoria}»"
        )));
    }
    let exportacion = almacen.exportar(organo, Some(asunto)).await?;
    let leidas = Leidas::de(&exportacion)?;
    en_sesion(&leidas, organo, asunto)?;
    if !se_vota(&reglas_del_asunto(&exportacion)?, leidas.apertura()?) {
        return Err(Rechazo::Conflicto(format!(
            "el asunto {organo}/{asunto} no se vota: termina con el cierre de la sesión, sin votación"
        )));
    }
    if leidas.del_tipo("convocatoria").next().is_none() {
        return Err(Rechazo::Conflicto(format!(
            "el asunto {organo}/{asunto} no tiene convocatoria"
        )));
    }
    let ultima = leidas.del_tipo("apertura_votacion").last();
    if let Some(v) = ultima {
        match leidas.cierre_de(v) {
            None if leidas.en_sesion(v) => {
                return Err(Rechazo::Conflicto(format!("la ronda {} está abierta", ronda_de(v))));
            }
            Some(c) if resultado(c.contenido) != Some("repetir") => {
                return Err(Rechazo::Conflicto(format!(
                    "el asunto {organo}/{asunto} ya tiene un cierre con resultado"
                )));
            }
            _ => {}
        }
    }
    let ronda = leidas.del_tipo("apertura_votacion").map(ronda_de).max().unwrap_or(0) + 1;
    let version = leidas
        .del_tipo("version_propuesta")
        .last()
        .ok_or_else(|| Rechazo::Conflicto("no hay ninguna versión de la propuesta".into()))?;
    let mut avance = Avance::default();
    let plazo = Plazo::EnSesion {
        convocatoria: convocatoria.to_string(),
    };
    abrir_votacion(
        almacen,
        config,
        sellador,
        organo,
        asunto,
        fecha,
        ronda,
        version,
        &plazo,
        &mut avance,
    )
    .await
}

/// Cierra la ronda abierta en sesión, a petición de quien preside (D27), con
/// el cierre que calcula el núcleo, y lo sella. Si el resultado es `repetir`,
/// la ronda siguiente la abre quien preside. Devuelve la cabecera.
///
/// Si el asunto no se vota (D46), escribe en su lugar el fin sin votación
/// sobre la última versión, en la convocatoria `convocatoria` (`primera` o
/// `segunda`), y lo sella. El verificador rechaza un fin antes de la hora
/// convocada. En un asunto que se vota, `convocatoria` no se usa.
pub async fn cerrar_votacion_en_sesion<A: Almacen, S: Sellador>(
    almacen: &A,
    config: &Config,
    sellador: &S,
    organo: &str,
    asunto: &str,
    convocatoria: Option<&str>,
    fecha: &str,
) -> Result<Value, Rechazo> {
    let exportacion = almacen.exportar(organo, Some(asunto)).await?;
    let leidas = Leidas::de(&exportacion)?;
    en_sesion(&leidas, organo, asunto)?;
    if !se_vota(&reglas_del_asunto(&exportacion)?, leidas.apertura()?) {
        let convocatoria = match convocatoria {
            Some(c @ ("primera" | "segunda")) => c,
            Some(otra) => {
                return Err(Rechazo::Peticion(format!(
                    "la convocatoria es «primera» o «segunda», no «{otra}»"
                )));
            }
            None => {
                return Err(Rechazo::Peticion(
                    "el asunto no se vota: di en qué convocatoria se trata («primera» o «segunda»)".into(),
                ));
            }
        };
        if leidas.del_tipo("convocatoria").next().is_none() {
            return Err(Rechazo::Conflicto(format!(
                "el asunto {organo}/{asunto} no tiene convocatoria"
            )));
        }
        if leidas.del_tipo("fin_sin_votacion").next().is_some() {
            return Err(Rechazo::Conflicto(format!(
                "el asunto {organo}/{asunto} ya terminó sin votación"
            )));
        }
        let version = leidas
            .del_tipo("version_propuesta")
            .last()
            .ok_or_else(|| Rechazo::Conflicto("no hay ninguna versión de la propuesta".into()))?;
        let mut avance = Avance::default();
        return terminar_sin_votacion(
            almacen,
            config,
            sellador,
            organo,
            asunto,
            fecha,
            version,
            Some(convocatoria),
            &mut avance,
        )
        .await;
    }
    let abierta = leidas
        .del_tipo("apertura_votacion")
        .last()
        .filter(|v| leidas.en_sesion(v) && leidas.cierre_de(v).is_none())
        .ok_or_else(|| Rechazo::Conflicto(format!("el asunto {organo}/{asunto} no tiene ninguna ronda abierta")))?;
    let mut avance = Avance::default();
    let (cabecera, _) = cerrar(
        almacen,
        config,
        sellador,
        organo,
        asunto,
        fecha,
        &exportacion,
        ronda_de(abierta),
        &mut avance,
    )
    .await?;
    Ok(cabecera)
}

/// Rechaza si el asunto no está en sesión: abierto por escrito y sin un fin
/// que lo lleve a sesión.
fn en_sesion(leidas: &Leidas<'_>, organo: &str, asunto: &str) -> Result<(), Rechazo> {
    match leidas.fase()? {
        Fase::Sesion => Ok(()),
        Fase::Escrito => Err(Rechazo::Conflicto(format!(
            "el asunto {organo}/{asunto} sigue por procedimiento escrito"
        ))),
        Fase::Decae => Err(Rechazo::Conflicto(format!(
            "el asunto {organo}/{asunto} decayó por oposición"
        ))),
    }
}

/// Calcula el cierre de `ronda` con el núcleo, lo escribe y lo sella. Devuelve
/// su cabecera y su contenido.
#[allow(clippy::too_many_arguments)]
async fn cerrar<A: Almacen, S: Sellador>(
    almacen: &A,
    config: &Config,
    sellador: &S,
    organo: &str,
    asunto: &str,
    fecha: &str,
    exportacion: &Value,
    ronda: i64,
    avance: &mut Avance,
) -> Result<(Value, Value), Rechazo> {
    let bytes = serde_json::to_vec(exportacion).map_err(|e| Rechazo::Almacen(almacen::base(e)))?;
    let contenido = cierre_propuesto(&bytes, &config.confianza, ronda).map_err(|m| Rechazo::Acto(vec![m]))?;
    let cabecera = escribir(almacen, config, organo, asunto, "cierre", &contenido, None, fecha).await?;
    avance.hecho.push(descripcion(&cabecera));
    sellar(almacen, sellador, organo, Some(asunto), "cierre", fecha).await?;
    avance.hecho.push("sello cierre".into());
    Ok((cabecera, contenido))
}

/// Lo que lleva la apertura de una votación según la fase.
enum Plazo {
    /// Por escrito: hasta cuándo se vota y las oposiciones en plazo.
    PorEscrito { hasta: String, oposiciones: usize },
    /// En sesión: en qué convocatoria se vota.
    EnSesion { convocatoria: String },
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
    plazo: &Plazo,
    avance: &mut Avance,
) -> Result<Value, Rechazo> {
    let mut contenido = de_la_version(version)?;
    contenido["ronda"] = json!(ronda);
    match plazo {
        Plazo::PorEscrito { hasta, oposiciones } => {
            contenido["hasta"] = json!(hasta);
            contenido["oposiciones_en_plazo"] = json!(oposiciones);
        }
        Plazo::EnSesion { convocatoria } => contenido["convocatoria"] = json!(convocatoria),
    }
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
    sellar(almacen, sellador, organo, Some(asunto), "apertura_votacion", fecha).await?;
    avance.hecho.push("sello apertura_votacion".into());
    Ok(cabecera)
}

/// El acta del último cierre de la exportación, o de su fin sin votación
/// (D46): la genera con el registro hasta esa entrada y con su sello. La misma
/// exportación da siempre la misma acta.
/// Con las reglas del asunto (D48).
pub fn acta_del_registro(exportacion: &Value, config: &Config) -> Result<String, Rechazo> {
    acta_con(exportacion, config, true)
}

/// El acta que ya está en el registro, la que tiene este SHA-256, o `None` si
/// la que se genera es otra. Hasta D71 un acta no decía quién estaba
/// representado: la de entonces se genera sin decirlo.
pub fn acta_escrita(exportacion: &Value, config: &Config, sha: &str) -> Result<Option<String>, Rechazo> {
    let es_esa = |t: &String| sha256_hex(t.as_bytes()) == sha;
    let texto = Some(acta_con(exportacion, config, true)?).filter(es_esa);
    if texto.is_some() {
        return Ok(texto);
    }
    Ok(Some(acta_con(exportacion, config, false)?).filter(es_esa))
}

fn acta_con(exportacion: &Value, config: &Config, con_representados: bool) -> Result<String, Rechazo> {
    let reglas = reglas_del_asunto(exportacion)?;
    let leidas = Leidas::de(exportacion)?;
    let fin = leidas
        .entradas
        .iter()
        .rfind(|e| matches!(e.tipo, "cierre" | "fin_sin_votacion"))
        .ok_or_else(|| Rechazo::NoExiste("el cierre del asunto".into()))?;
    let n = fin.n;
    let sello = exportacion
        .get("sellos")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|s| {
            s.get("fase").and_then(Value::as_str) == Some(fin.tipo)
                && s.get("hasta_n").and_then(Value::as_u64) == u64::try_from(n).ok()
        })
        .ok_or_else(|| Rechazo::NoExiste(format!("el sello de {}", fin.tipo)))?;
    let mut hasta_el_cierre = exportacion.clone();
    if let Some(e) = hasta_el_cierre.get_mut("entradas").and_then(Value::as_array_mut) {
        e.truncate(n + 1);
    }
    // Los representados en la ronda del cierre (D70, D71), si las reglas admiten
    // delegar: salen de la misma cuenta que el quórum.
    let ronda = fin.contenido.and_then(|c| c.get("ronda")).and_then(Value::as_i64);
    let de_la_ronda = match ronda.filter(|_| con_representados && reglas.delegacion.permitida) {
        Some(ronda) => {
            let bytes = serde_json::to_vec(&hasta_el_cierre).map_err(|e| Rechazo::Almacen(almacen::base(e)))?;
            Some(representados(&bytes, &config.confianza, ronda).map_err(|m| Rechazo::Acto(vec![m]))?)
        }
        None => None,
    };
    acta::generar(&hasta_el_cierre, &reglas, sello, de_la_ronda.as_deref()).map_err(|m| Rechazo::Acto(vec![m]))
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

/// El número de ronda de una apertura de votación.
fn ronda_de(v: &Leida<'_>) -> i64 {
    v.contenido
        .and_then(|c| c.get("ronda"))
        .and_then(Value::as_i64)
        .unwrap_or(0)
}

/// El resultado de un cierre.
fn resultado(cierre: Option<&Value>) -> Option<&str> {
    cierre.and_then(|c| c.get("resultado")).and_then(Value::as_str)
}

fn nombre_efecto(e: EfectoOposicion) -> &'static str {
    match e {
        EfectoOposicion::PasaASesion => "pasa_a_sesion",
        EfectoOposicion::Decae => "decae",
    }
}

/// La fase de un asunto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fase {
    /// Por procedimiento escrito, sin fin.
    Escrito,
    /// En sesión: abierto así, o el fin del procedimiento escrito lo llevó a sesión.
    Sesion,
    /// El fin del procedimiento escrito lo hizo decaer.
    Decae,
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

    /// El acto de apertura del asunto.
    fn apertura(&self) -> Result<&'a Value, Rechazo> {
        self.entradas
            .first()
            .and_then(|e| e.contenido)
            .and_then(|c| c.get("acto"))
            .ok_or_else(|| Rechazo::Peticion("la apertura no se puede leer".into()))
    }

    /// La fase del asunto, según su apertura y el fin del procedimiento escrito.
    fn fase(&self) -> Result<Fase, Rechazo> {
        let escrito = self.apertura()?.get("modalidad").and_then(Value::as_str) == Some("procedimiento_escrito");
        let efecto = self
            .del_tipo("fin_procedimiento_escrito")
            .next()
            .map(|f| f.contenido.and_then(|c| c.get("efecto")).and_then(Value::as_str));
        Ok(match (escrito, efecto) {
            (false, _) => Fase::Sesion,
            (true, None) => Fase::Escrito,
            (true, Some(Some("decae"))) => Fase::Decae,
            // El plazo ha borrado su contenido (D39): solo pasa en un asunto
            // cerrado, y uno cerrado sin el acta visada es uno que decayó.
            (true, Some(None)) if !self.sellado("acta_visada") => Fase::Decae,
            (true, Some(_)) => Fase::Sesion,
        })
    }

    /// Si una apertura de votación es de la sesión: el asunto se abrió en
    /// sesión, o va después del fin del procedimiento escrito.
    fn en_sesion(&self, v: &Leida<'_>) -> bool {
        let escrito = self
            .apertura()
            .is_ok_and(|a| a.get("modalidad").and_then(Value::as_str) == Some("procedimiento_escrito"));
        !escrito
            || self
                .del_tipo("fin_procedimiento_escrito")
                .next()
                .is_some_and(|f| v.n > f.n)
    }

    /// El cierre de la ronda de una apertura de votación, si lo tiene.
    fn cierre_de(&self, v: &Leida<'_>) -> Option<&Leida<'a>> {
        let ronda = ronda_de(v);
        self.del_tipo("cierre")
            .find(|c| c.n > v.n && c.contenido.and_then(|c| c.get("ronda")).and_then(Value::as_i64) == Some(ronda))
    }

    fn sellado(&self, fase: &str) -> bool {
        self.fases.contains(fase)
    }

    /// Cómo ha terminado el asunto: con el acta visada (`acta`), o porque
    /// decae (`decae`). `None` si sigue en marcha.
    fn termino(&self) -> Result<Option<&'static str>, Rechazo> {
        Ok(if self.sellado("acta_visada") {
            Some("acta")
        } else if self.fase()? == Fase::Decae {
            Some("decae")
        } else {
            None
        })
    }

    /// Si el asunto ha terminado, de una forma o de otra.
    fn terminado(&self) -> Result<bool, Rechazo> {
        Ok(self.termino()?.is_some())
    }
}

/// Los asuntos sin terminar que siguen con otras reglas que las de la
/// configuración (D48), cada uno en una línea para el arranque. No es un fallo:
/// cada asunto sigue con las que citó al abrirse, y la configuración vale
/// para los que se abran.
pub async fn con_otras_reglas<A: Almacen>(almacen: &A, config: &Config) -> Vec<String> {
    let mut lineas = Vec::new();
    for org in &config.organos {
        let de_la_config = sha256_hex(org.yaml.as_bytes());
        let asuntos = match almacen.asuntos(&org.id).await {
            Ok(a) => a,
            Err(e) => {
                lineas.push(format!("{}: no se pueden leer sus asuntos: {e}", org.id));
                continue;
            }
        };
        for asunto in asuntos {
            let Ok(exportacion) = almacen.exportar(&org.id, Some(&asunto)).await else {
                continue;
            };
            let Ok(reglas) = almacen::ReglasExportadas::de(&exportacion) else {
                continue;
            };
            let del_asunto = sha256_hex(reglas.yaml.as_bytes());
            if del_asunto != de_la_config && !terminado(&exportacion).unwrap_or(false) {
                lineas.push(format!(
                    "el asunto {}/{asunto} sigue con sus reglas ({}, SHA-256 {del_asunto}); \
                     las de la configuración ({}, SHA-256 {de_la_config}) valen para los asuntos que se abran (D48)",
                    org.id, reglas.fichero, org.fichero_reglas
                ));
            }
        }
    }
    lineas
}

/// Si el asunto de esta exportación ha terminado: con el acta visada, o porque
/// decae. Ya no se le añade nada; solo falta su `asunto_cerrado` en el
/// registro del órgano.
pub(crate) fn terminado(exportacion: &Value) -> Result<bool, Rechazo> {
    Leidas::de(exportacion)?.terminado()
}

/// Cómo ha terminado el asunto de esta exportación: `acta`, `decae` o nada.
pub(crate) fn termino(exportacion: &Value) -> Result<Option<&'static str>, Rechazo> {
    Leidas::de(exportacion)?.termino()
}
