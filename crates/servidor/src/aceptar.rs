//! Aceptar un acto firmado por un miembro (D26).
//!
//! El servidor no es de confianza para la integridad (D14), pero no guarda lo
//! que el verificador rechazaría. Antes de escribir un acto, monta la
//! exportación que quedaría con él y la pasa por el verificador entero, el
//! mismo que usa cualquiera sin el servidor: la cadena, la firma, el censo, los
//! plazos y la sesión (niveles 1 y 2). El acto se acepta si su firma vale y no
//! aparece ningún fallo que no estuviera ya. No hay una segunda implementación
//! de las comprobaciones que se pueda separar de la del verificador.
//!
//! Solo hay una comprobación más, porque el verificador la hace en el cierre:
//! un voto entra si su ronda está abierta. El nivel 2 mira la fecha de los
//! votos que cuenta el cierre, y el cierre tiene que contar todos los votos
//! válidos de la ronda que lo preceden. Un voto fuera de plazo guardado antes
//! del cierre dejaría el asunto sin un cierre válido.
//!
//! Entre la comprobación y la escritura no puede entrar otra entrada en la
//! misma cadena: quien llama lo garantiza (la API, con un cerrojo de escritura).

use std::collections::BTreeMap;

use serde_json::Value;
use votaciones_registro::{Informe, verificar};
use votaciones_reglas::fecha_unix;

use crate::almacen::{self, Almacen, Error, ReglasExportadas, montar_exportacion, nonce_hex, nueva_cabecera};
use crate::config::{Config, Organo};

/// Los tipos de entrada que firma un miembro y llegan por la API. Las
/// entradas de la capa (versiones, lecturas, apertura de votación, cierre,
/// acta) las escribe el servidor, no quien llama.
pub const TIPOS_FIRMADOS: &[&str] = &[
    "apertura",
    "conflicto",
    "oposicion",
    "convocatoria",
    "asistencia",
    "retirada",
    "delegacion",
    "voto",
    "firma_acta",
];

/// Por qué no se acepta un acto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rechazo {
    /// La petición no tiene la forma de un acto firmado.
    Peticion(String),
    /// El órgano o el asunto no existen.
    NoExiste(String),
    /// El asunto ya existe y se pide abrirlo otra vez.
    Conflicto(String),
    /// El verificador rechazaría el registro con este acto: sus fallos nuevos.
    Acto(Vec<String>),
    /// Error del almacenamiento.
    Almacen(Error),
}

impl std::fmt::Display for Rechazo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Rechazo::Peticion(m) => write!(f, "petición no válida: {m}"),
            Rechazo::NoExiste(m) => write!(f, "no existe: {m}"),
            Rechazo::Conflicto(m) => write!(f, "conflicto: {m}"),
            Rechazo::Acto(fallos) => write!(f, "el verificador lo rechazaría: {}", fallos.join("; ")),
            Rechazo::Almacen(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Rechazo {}

impl From<Error> for Rechazo {
    fn from(e: Error) -> Self {
        match e {
            Error::NoExiste(m) => Rechazo::NoExiste(m),
            otro => Rechazo::Almacen(otro),
        }
    }
}

/// Comprueba un acto firmado con el verificador y, si vale, lo añade a la
/// cadena del asunto con esta fecha y este nonce. Una `apertura` crea la
/// cadena con las reglas del órgano en la configuración. Devuelve la cabecera.
#[allow(clippy::too_many_arguments)]
pub async fn aceptar_acto<A: Almacen>(
    almacen: &A,
    config: &Config,
    organo: &str,
    asunto: &str,
    contenido: &Value,
    fecha: &str,
    nonce: &[u8; 32],
) -> Result<Value, Rechazo> {
    let tipo = forma(contenido)?;
    let org = organo_de(config, organo)?;
    if asunto.is_empty() {
        return Err(Rechazo::Peticion("el identificador del asunto está vacío".into()));
    }
    let reglas = ReglasExportadas {
        fichero: org.fichero_reglas.clone(),
        yaml: org.yaml.clone(),
    };

    let actual = match almacen.exportar(organo, Some(asunto)).await {
        Ok(e) => Some(e),
        Err(Error::NoExiste(_)) => None,
        Err(e) => return Err(Rechazo::Almacen(e)),
    };
    let entradas_actuales = actual
        .as_ref()
        .and_then(|e| e.get("entradas"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if tipo == "apertura" {
        if !entradas_actuales.is_empty() {
            return Err(Rechazo::Conflicto(format!(
                "el asunto {organo}/{asunto} ya está abierto"
            )));
        }
        comprobar_apertura(config, org, contenido)?;
    } else if entradas_actuales.is_empty() {
        return Err(Rechazo::NoExiste(format!("el asunto {organo}/{asunto}")));
    }
    if tipo == "voto" {
        ronda_abierta(&entradas_actuales, contenido, fecha)?;
    }

    let exigido = format!("entrada {} ({tipo}): firma de ", entradas_actuales.len());
    let cabecera = escribir_comprobado(
        almacen,
        config,
        Destino {
            organo,
            asunto,
            reglas: &reglas,
            actual: actual.as_ref(),
        },
        tipo,
        contenido,
        fecha,
        nonce,
        Exigencia {
            acta: None,
            linea: Some(&exigido),
            si_falta: "el verificador no da su firma por válida",
        },
    )
    .await?;
    Ok(cabecera)
}

/// Los tipos de entrada que escribe la capa, sin firma (D27).
pub const TIPOS_DE_LA_CAPA: &[&str] = &[
    "version_propuesta",
    "lectura_deliberacion",
    "fin_procedimiento_escrito",
    "apertura_votacion",
    "cierre",
    "acta",
];

/// Comprueba una entrada de la capa con el verificador y, si no le añade
/// ningún fallo, la escribe al final de la cadena del asunto, que ya existe.
/// Si es una entrada `acta`, el verificador comprueba también el acta: que su
/// SHA-256 es el de la entrada y que su línea «Integridad» es la de un sello
/// del registro. Devuelve la cabecera.
///
/// Igual que con un acto, entre la comprobación y la escritura no puede
/// entrar otra entrada: quien llama lo garantiza.
#[allow(clippy::too_many_arguments)]
pub async fn anadir_de_la_capa<A: Almacen>(
    almacen: &A,
    config: &Config,
    organo: &str,
    asunto: &str,
    tipo: &str,
    contenido: &Value,
    acta: Option<&[u8]>,
    fecha: &str,
    nonce: &[u8; 32],
) -> Result<Value, Rechazo> {
    if !TIPOS_DE_LA_CAPA.contains(&tipo) {
        return Err(Rechazo::Peticion(format!("«{tipo}» no es una entrada de la capa")));
    }
    if (tipo == "acta") != acta.is_some() {
        return Err(Rechazo::Peticion(
            "una entrada «acta» se comprueba con su acta, y solo ella".into(),
        ));
    }
    let org = organo_de(config, organo)?;
    let reglas = ReglasExportadas {
        fichero: org.fichero_reglas.clone(),
        yaml: org.yaml.clone(),
    };
    let actual = almacen.exportar(organo, Some(asunto)).await?;
    escribir_comprobado(
        almacen,
        config,
        Destino {
            organo,
            asunto,
            reglas: &reglas,
            actual: Some(&actual),
        },
        tipo,
        contenido,
        fecha,
        nonce,
        Exigencia {
            acta,
            linea: acta.map(|_| "acta: coincide con el registro y con el sello del cierre"),
            si_falta: "el acta no coincide con el registro o con el sello del cierre",
        },
    )
    .await
}

/// La cadena en la que se escribe.
struct Destino<'a> {
    organo: &'a str,
    asunto: &'a str,
    reglas: &'a ReglasExportadas,
    /// La exportación actual, o `None` si la cadena no existe todavía.
    actual: Option<&'a Value>,
}

/// Lo que el verificador tiene que dar por bueno, además de no encontrar
/// fallos nuevos.
struct Exigencia<'a> {
    /// El acta con la que se verifica.
    acta: Option<&'a [u8]>,
    /// El principio de una línea que tiene que estar entre lo que va bien.
    linea: Option<&'a str>,
    /// El fallo que se da si falta esa línea.
    si_falta: &'a str,
}

/// Monta la exportación que quedaría con la entrada, la pasa por el
/// verificador entero y, si no aparece ningún fallo nuevo y está lo exigido,
/// la escribe. Si la cadena no existe, la crea.
#[allow(clippy::too_many_arguments)]
async fn escribir_comprobado<A: Almacen>(
    almacen: &A,
    config: &Config,
    destino: Destino<'_>,
    tipo: &str,
    contenido: &Value,
    fecha: &str,
    nonce: &[u8; 32],
    exigencia: Exigencia<'_>,
) -> Result<Value, Rechazo> {
    let Destino {
        organo,
        asunto,
        reglas,
        actual,
    } = destino;
    let entradas_actuales = actual
        .and_then(|e| e.get("entradas"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let previa = entradas_actuales.last().and_then(|e| e.get("cabecera"));
    let cabecera = nueva_cabecera(organo, Some(asunto), previa, tipo, fecha, contenido, nonce)
        .map_err(|e| Rechazo::Peticion(e.to_string()))?;
    let i = entradas_actuales.len();
    let mut entradas: Vec<(Value, Option<(Value, String)>)> = entradas_actuales
        .iter()
        .map(|e| {
            let cabecera = e.get("cabecera").cloned().unwrap_or(Value::Null);
            let contenido = match (e.get("contenido"), e.get("nonce").and_then(Value::as_str)) {
                (Some(c), Some(n)) if !c.is_null() => Some((c.clone(), n.to_string())),
                _ => None,
            };
            (cabecera, contenido)
        })
        .collect();
    let sellos = actual
        .and_then(|e| e.get("sellos"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let antes = match actual {
        Some(e) if i > 0 => Some(informe(e, None, config)?),
        _ => None,
    };
    entradas.push((cabecera.clone(), Some((contenido.clone(), nonce_hex(nonce)))));
    let candidata = montar_exportacion(organo, Some(asunto), Some(reglas.clone()), entradas, sellos);
    let despues = informe(&candidata, exigencia.acta, config)?;
    let nuevos = fallos_nuevos(antes.as_ref(), &despues);
    let falta = exigencia
        .linea
        .is_some_and(|l| !despues.ok.iter().any(|ok| ok.starts_with(l)));
    if !nuevos.is_empty() || falta {
        let mut fallos = nuevos;
        if fallos.is_empty() {
            fallos.push(format!("entrada {i} ({tipo}): {}", exigencia.si_falta));
        }
        return Err(Rechazo::Acto(fallos));
    }

    if actual.is_none() {
        almacen.crear_cadena(organo, Some(asunto), Some(reglas)).await?;
    }
    let guardada = almacen
        .anadir(organo, Some(asunto), tipo, fecha, contenido, nonce)
        .await
        .map_err(|e| match e {
            Error::Cadena(m) => Rechazo::Conflicto(m),
            otro => Rechazo::from(otro),
        })?;
    if guardada != cabecera {
        // Solo pasa si otra escritura entró a la vez, que quien llama tiene
        // que impedir. La entrada ya está guardada: se avisa.
        return Err(Rechazo::Almacen(Error::Base(format!(
            "la cadena {organo}/{asunto} cambió durante la comprobación; la entrada {} se guardó sin comprobar",
            guardada.get("n").and_then(Value::as_i64).unwrap_or(-1)
        ))));
    }
    Ok(guardada)
}

/// El órgano de la configuración.
pub(crate) fn organo_de<'c>(config: &'c Config, organo: &str) -> Result<&'c Organo, Rechazo> {
    config
        .organos
        .iter()
        .find(|o| o.id == organo)
        .ok_or_else(|| Rechazo::NoExiste(format!("el órgano {organo}")))
}

/// Comprueba la forma `{acto, firma}` y devuelve el tipo del acto.
fn forma(contenido: &Value) -> Result<&str, Rechazo> {
    let campos = contenido
        .as_object()
        .ok_or_else(|| Rechazo::Peticion("el cuerpo no es un objeto JSON".into()))?;
    let mut claves: Vec<&str> = campos.keys().map(String::as_str).collect();
    claves.sort_unstable();
    if claves != ["acto", "firma"] {
        return Err(Rechazo::Peticion(format!(
            "el cuerpo lleva «acto» y «firma», y nada más; lleva {claves:?}"
        )));
    }
    let tipo = contenido
        .get("acto")
        .and_then(|a| a.get("tipo"))
        .and_then(Value::as_str)
        .ok_or_else(|| Rechazo::Peticion("el acto no dice su tipo".into()))?;
    if !TIPOS_FIRMADOS.contains(&tipo) {
        return Err(Rechazo::Peticion(format!(
            "«{tipo}» no es un acto que firme un miembro ({})",
            TIPOS_FIRMADOS.join(", ")
        )));
    }
    Ok(tipo)
}

/// Lo que el verificador no puede saber de la apertura y la instancia sí: que
/// es para esta instancia y que sus credenciales usan algoritmos que acepta
/// (D21).
fn comprobar_apertura(config: &Config, organo: &Organo, contenido: &Value) -> Result<(), Rechazo> {
    let acto = contenido.get("acto").unwrap_or(&Value::Null);
    let instancia = acto.get("instancia");
    let origen = instancia.and_then(|i| i.get("origen")).and_then(Value::as_str);
    let rp_id = instancia.and_then(|i| i.get("rp_id")).and_then(Value::as_str);
    if origen != Some(config.instancia.origen.as_str()) || rp_id != Some(config.instancia.rp_id.as_str()) {
        return Err(Rechazo::Acto(vec![format!(
            "la apertura es para otra instancia; la de esta es {} ({})",
            config.instancia.origen, config.instancia.rp_id
        )]));
    }
    let fichero = acto
        .get("reglas")
        .and_then(|r| r.get("fichero"))
        .and_then(Value::as_str);
    if fichero != Some(organo.fichero_reglas.as_str()) {
        return Err(Rechazo::Acto(vec![format!(
            "la apertura no cita las reglas del órgano en esta instancia ({})",
            organo.fichero_reglas
        )]));
    }
    let censo = acto.get("censo").and_then(Value::as_array).cloned().unwrap_or_default();
    for miembro in &censo {
        let credenciales = miembro.get("credenciales").and_then(Value::as_array);
        for c in credenciales.into_iter().flatten() {
            if c.get("metodo").and_then(Value::as_str) != Some("webauthn") {
                continue;
            }
            let alg = c.get("alg").and_then(Value::as_str).unwrap_or("?");
            if !config.algoritmos.iter().any(|a| a == alg) {
                let quien = miembro.get("miembro").and_then(Value::as_str).unwrap_or("?");
                return Err(Rechazo::Acto(vec![format!(
                    "una credencial de {quien} usa {alg}, que esta instancia no acepta ({})",
                    config.algoritmos.join(", ")
                )]));
            }
        }
    }
    Ok(())
}

/// Un voto entra si su ronda está abierta: no tiene cierre y, por escrito, no
/// ha pasado su `hasta`. Si el voto no dice su ronda o la ronda no existe, lo
/// rechaza el verificador.
fn ronda_abierta(entradas: &[Value], contenido: &Value, fecha: &str) -> Result<(), Rechazo> {
    let Some(ronda) = contenido
        .get("acto")
        .and_then(|a| a.get("ronda"))
        .and_then(Value::as_i64)
    else {
        return Ok(());
    };
    if de_la_ronda(entradas, "cierre", ronda).next().is_some() {
        return Err(Rechazo::Acto(vec![format!("la ronda {ronda} ya está cerrada")]));
    }
    let hasta = de_la_ronda(entradas, "apertura_votacion", ronda)
        .last()
        .and_then(|a| a.get("hasta"))
        .and_then(Value::as_str);
    if let Some(hasta) = hasta
        && fecha_unix(fecha).zip(fecha_unix(hasta)).is_none_or(|(f, h)| f > h)
    {
        return Err(Rechazo::Acto(vec![format!(
            "la votación de la ronda {ronda} terminó el {hasta}: el voto llega fuera de plazo"
        )]));
    }
    Ok(())
}

/// Los contenidos de las entradas de un tipo que son de una ronda.
fn de_la_ronda<'a>(entradas: &'a [Value], tipo: &'a str, ronda: i64) -> impl Iterator<Item = &'a Value> + 'a {
    entradas
        .iter()
        .filter(move |e| e.get("cabecera").and_then(|c| c.get("tipo")).and_then(Value::as_str) == Some(tipo))
        .filter_map(|e| e.get("contenido").filter(|c| !c.is_null()))
        .filter(move |c| c.get("ronda").and_then(Value::as_i64) == Some(ronda))
}

/// Comprueba con el verificador que sustituir un sello de la exportación
/// `actual` por `nuevo` no añade ningún fallo (D29). Solo pueden cambiar sus
/// pruebas: la fase, la entrada, la cabeza, el nonce y el compromiso son los
/// del sello guardado.
pub fn comprobar_sello(config: &Config, actual: &Value, nuevo: &Value) -> Result<(), Rechazo> {
    let mut candidata = actual.clone();
    let sellos = candidata
        .get_mut("sellos")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| Rechazo::Peticion("la exportación no tiene sellos".into()))?;
    let mismo = |s: &Value| s.get("fase") == nuevo.get("fase") && s.get("hasta_n") == nuevo.get("hasta_n");
    let guardado = sellos
        .iter_mut()
        .find(|s| mismo(s))
        .ok_or_else(|| Rechazo::NoExiste("el sello".into()))?;
    for clave in ["fecha", "cabeza", "nonce", "compromiso"] {
        if guardado.get(clave) != nuevo.get(clave) {
            return Err(Rechazo::Peticion(format!("el sello nuevo cambia «{clave}»")));
        }
    }
    *guardado = nuevo.clone();
    let antes = informe(actual, None, config)?;
    let despues = informe(&candidata, None, config)?;
    let nuevos = fallos_nuevos(Some(&antes), &despues);
    if nuevos.is_empty() {
        Ok(())
    } else {
        Err(Rechazo::Acto(nuevos))
    }
}

fn informe(exportacion: &Value, acta: Option<&[u8]>, config: &Config) -> Result<Informe, Rechazo> {
    let bytes = serde_json::to_vec(exportacion).map_err(|e| Rechazo::Almacen(almacen::base(e)))?;
    Ok(verificar(&bytes, acta, &config.confianza))
}

/// Los fallos de `despues` que no estaban en `antes`, contando repeticiones.
fn fallos_nuevos(antes: Option<&Informe>, despues: &Informe) -> Vec<String> {
    let mut previos: BTreeMap<&str, usize> = BTreeMap::new();
    for f in antes.map(|a| a.fallos.as_slice()).unwrap_or_default() {
        *previos.entry(f.as_str()).or_default() += 1;
    }
    let mut nuevos = Vec::new();
    for f in &despues.fallos {
        match previos.get_mut(f.as_str()) {
            Some(n) if *n > 0 => *n -= 1,
            _ => nuevos.push(f.clone()),
        }
    }
    nuevos
}
