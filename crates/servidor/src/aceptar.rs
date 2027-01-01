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
//! Hay tres comprobaciones más de un voto, porque el verificador las hace en el
//! cierre, y un voto que no las pasa dejaría el asunto sin un cierre válido:
//! - entra si su ronda está abierta. El nivel 2 mira la fecha de los votos que
//!   cuenta el cierre, y el cierre tiene que contar todos los votos válidos de
//!   la ronda que lo preceden;
//! - su opción es una de las que la instancia sabe contar en el cierre
//!   ([`opciones_admitidas`]);
//! - la ronda se puede cerrar con él. El motor de reglas rechaza en el cierre,
//!   por ejemplo, el voto de quien no asiste a la sesión.
//!
//! Valen igual para los votos que registran dos cargos por quien no firma (D68).
//!
//! Otra de una delegación (R8, D70): el verificador no da por fallo la que no
//! vale, solo avisa de que no cuenta. La instancia no la escribe si ya se sabe
//! al llegar.
//!
//! Y una de la apertura: su tipo de asunto se vota (D45). La capa todavía no
//! sabe terminar un asunto sin votación (#33), y abrirlo lo dejaría sin cierre.
//!
//! Entre la comprobación y la escritura no puede entrar otra entrada en la
//! misma cadena: quien llama lo garantiza (la API, con un cerrojo de escritura).

use std::collections::BTreeMap;

use serde_json::Value;
use votaciones_registro::formato::hash_entrada;
use votaciones_registro::{
    Aportado, DelegacionSinEfecto, Informe, cierre_propuesto, delegacion_sin_efecto, verificar_con, verificar_organo,
    voto_delegado_sin_efecto,
};
use votaciones_reglas::{OpcionDeVoto, Reglas, fecha_unix};

use crate::almacen::{self, Almacen, Error, ReglasExportadas, montar_exportacion, nonce_hex, nueva_cabecera};
use crate::capa;
use crate::config::{Config, Organo};
use crate::registro_organo;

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
    VOTO_DELEGADO,
    "enterado",
    "firma_acta",
    REGISTRADO,
];

/// Lo que dos cargos registran en una sesión por quien no firma (D68). Es el
/// único acto de un asunto que llega con dos firmas: `{acto, firmas}`.
pub const REGISTRADO: &str = "registrado_en_sesion";

/// El voto que firma un representante en nombre de quien delegó en él (D71).
pub const VOTO_DELEGADO: &str = "voto_delegado";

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

    let actual = match almacen.exportar(organo, Some(asunto)).await {
        Ok(e) => Some(e),
        Err(Error::NoExiste(_)) => None,
        Err(e) => return Err(Rechazo::Almacen(e)),
    };
    // Una apertura cita las reglas de la configuración; el resto del asunto
    // sigue con las que citó al abrirse (D48).
    let reglas = match &actual {
        Some(e) => ReglasExportadas::de(e)?,
        None => ReglasExportadas {
            fichero: org.fichero_reglas.clone(),
            yaml: org.yaml.clone(),
        },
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
    let votos = VotosDelActo::leer(tipo, contenido);
    if let Some(votos) = &votos {
        // D46: un asunto que no se vota no tiene votación ni votos.
        let apertura = entradas_actuales
            .first()
            .and_then(|e| e.pointer("/contenido/acto"))
            .unwrap_or(&Value::Null);
        let del_asunto = reglas_del_asunto(actual.as_ref().unwrap_or(&Value::Null))?;
        if !se_vota(&del_asunto, apertura) {
            return Err(Rechazo::Acto(vec![format!(
                "el asunto {organo}/{asunto} no se vota: no admite votos"
            )]));
        }
        opciones_del_acto(&del_asunto, votos)?;
        ronda_abierta(&entradas_actuales, contenido, fecha)?;
        voto_sin_conflicto(&del_asunto, &entradas_actuales, votos)?;
        voto_sin_repetir(&del_asunto, &entradas_actuales, votos)?;
    }

    // D59: un acuse de lectura cita la última versión del texto, y cada
    // miembro firma una vez el de cada versión. Que el tipo de asunto lo pida
    // y que el asunto no haya terminado lo comprueba el verificador.
    if tipo == "enterado" {
        acuse_de_la_ultima_version(&entradas_actuales, contenido)?;
    }

    // Cada miembro firma el acta una vez con cada papel, y un acta visada no
    // admite más firmas (R9, #116).
    if tipo == "firma_acta" {
        firma_del_acta_sin_repetir(actual.as_ref(), &entradas_actuales, contenido)?;
    }

    // D50: una firma del acta que cita el registro del órgano cita su última
    // posición, en un asunto que lo cita, y lo registrado en la sesión, también
    // (D68). El verificador comprueba después que en ella quien firma tiene el
    // cargo que hace falta (paso 9).
    if matches!(tipo, "firma_acta" | REGISTRADO)
        && let Some(cita) = contenido.pointer("/acto/registro_organo").filter(|c| !c.is_null())
    {
        let que = if tipo == "firma_acta" {
            "una firma del acta"
        } else {
            "lo registrado en la sesión"
        };
        let registro = registro_organo::registro(almacen, organo).await?;
        let ultima = match &registro {
            Some(r) if actual.as_ref().is_some_and(registro_organo::cita_el_registro) => registro_organo::posicion(r),
            _ => {
                return Err(Rechazo::Acto(vec![format!(
                    "el asunto {organo}/{asunto} no cita el registro del órgano: {que} no puede citarlo"
                )]));
            }
        };
        let es_la_ultima = ultima
            .as_ref()
            .is_some_and(|u| cita.get("n") == u.get("n") && cita.get("cabeza") == u.get("cabeza"));
        if !es_la_ultima {
            return Err(Rechazo::Conflicto(format!(
                "{que} cita una posición del registro del órgano {organo} que no es la última: \
                 vuelve a leerlo y firma otra vez"
            )));
        }
    }

    // El registro del órgano (D15, D33): un asunto solo se abre en un órgano
    // constituido. La apertura lo cita, y se verifica con el asunto_abierto
    // que escribirá la capa. Los actos siguientes de un asunto que lo cita se
    // verifican con él.
    let registro = registro_organo::registro(almacen, organo).await?;
    let con_registro = if tipo == "apertura" {
        match &registro {
            Some(r) => {
                // D51: el cargo que da fe de la configuración, con el que se
                // abre el asunto, tiene que ser el del registro del órgano.
                if let Some((del_registro, de_la_config)) =
                    registro_organo::otro_da_fe(almacen, config, r, organo).await?
                {
                    return Err(Rechazo::Conflicto(registro_organo::conflicto_de_da_fe(
                        organo,
                        &del_registro,
                        &de_la_config,
                    )));
                }
                // D72, D74: con invitados, la apertura cita a quienes están hoy
                // en el registro. Con una posición de antes entraría alguien con
                // la invitación retirada, o de quien dio fe después quien abre.
                if contenido.pointer("/acto/invitados").is_some()
                    && let Some(n) = contenido.pointer("/acto/registro_organo/n").and_then(Value::as_u64)
                    && registro_organo::cambian_las_personas_desde(r, n)
                {
                    return Err(Rechazo::Conflicto(format!(
                        "la apertura lleva votantes invitados y cita una posición del registro del órgano {organo} \
                         anterior a un cambio en sus personas o en sus passkeys: vuelve a leerlo y firma otra vez"
                    )));
                }
                ConRegistro::ConApertura(r)
            }
            None => {
                return Err(Rechazo::Conflicto(format!(
                    "el órgano {organo} no está constituido: antes de abrir un asunto, sus miembros firman la constitución"
                )));
            }
        }
    } else {
        con_registro(actual.as_ref(), registro.as_ref())
    };

    let n = entradas_actuales.len();
    let exigido = if tipo == REGISTRADO {
        let que = contenido.pointer("/acto/que").and_then(Value::as_str).unwrap_or("?");
        format!("entrada {n} ({tipo}): {que} de ")
    } else {
        format!("entrada {n} ({tipo}): firma de ")
    };
    let cabecera = escribir_comprobado(
        almacen,
        config,
        Destino {
            organo,
            asunto,
            reglas: &reglas,
            actual: actual.as_ref(),
            registro: con_registro,
        },
        tipo,
        contenido,
        fecha,
        nonce,
        Exigencia {
            acta: None,
            linea: Some(&exigido),
            si_falta: "el verificador no da su firma por válida",
            ronda: votos.as_ref().and_then(|v| v.ronda),
        },
    )
    .await?;
    Ok(cabecera)
}

/// Un acuse de lectura (D59) cita la última versión del texto, y quien lo
/// firma no ha firmado ya el de esa versión. Si no, 409: se vuelve a leer el
/// asunto y, si hace falta, se firma otra vez.
fn acuse_de_la_ultima_version(entradas: &[Value], contenido: &Value) -> Result<(), Rechazo> {
    let tipo_de = |e: &Value| e.pointer("/cabecera/tipo").and_then(Value::as_str).map(str::to_string);
    let ultima = entradas
        .iter()
        .rev()
        .find(|e| tipo_de(e).as_deref() == Some("version_propuesta"))
        .and_then(|e| e.get("cabecera"))
        .map(hash_entrada)
        .transpose()
        .map_err(|e| Rechazo::Peticion(e.0))?;
    let cita = contenido.pointer("/acto/entrada_version").and_then(Value::as_str);
    if ultima.is_none() || cita != ultima.as_deref() {
        return Err(Rechazo::Conflicto(
            "el acuse de lectura no cita la última versión del texto: vuelve a leer el asunto y firma otra vez".into(),
        ));
    }
    let miembro = contenido.pointer("/acto/miembro");
    let repetido = entradas.iter().any(|e| {
        tipo_de(e).as_deref() == Some("enterado")
            && e.pointer("/contenido/acto/miembro") == miembro
            && e.pointer("/contenido/acto/entrada_version").and_then(Value::as_str) == cita
    });
    if repetido {
        return Err(Rechazo::Conflicto(
            "ya está firmado el acuse de lectura de esta versión del texto".into(),
        ));
    }
    Ok(())
}

/// Los tipos de entrada que escribe la capa, sin firma propia (D27). La
/// entrada `credencial` copia un alta o una baja firmada del registro del
/// órgano (D25).
pub const TIPOS_DE_LA_CAPA: &[&str] = &[
    "version_propuesta",
    "lectura_deliberacion",
    "fin_procedimiento_escrito",
    "apertura_votacion",
    "cierre",
    "fin_sin_votacion",
    "acta",
    "credencial",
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
    organo_de(config, organo)?;
    let actual = almacen.exportar(organo, Some(asunto)).await?;
    let reglas = ReglasExportadas::de(&actual)?;
    let registro = registro_organo::registro(almacen, organo).await?;
    escribir_comprobado(
        almacen,
        config,
        Destino {
            organo,
            asunto,
            reglas: &reglas,
            actual: Some(&actual),
            registro: con_registro(Some(&actual), registro.as_ref()),
        },
        tipo,
        contenido,
        fecha,
        nonce,
        Exigencia {
            acta,
            linea: acta.map(|_| "acta: coincide con el registro y con el sello del cierre"),
            si_falta: "el acta no coincide con el registro o con el sello del cierre",
            ronda: None,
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
    /// Con qué registro del órgano se verifica.
    registro: ConRegistro<'a>,
}

/// Con qué registro del órgano se verifica una entrada de un asunto.
#[derive(Clone, Copy)]
enum ConRegistro<'a> {
    /// Sin él: un asunto que no lo cita, abierto antes de que se exigiera la
    /// constitución (D33), o importado así.
    No,
    /// Con el registro actual: el asunto lo cita.
    Actual(&'a Value),
    /// Con el registro actual más el `asunto_abierto` de la apertura que se
    /// va a escribir: así se comprueban los pasos 9 y 10 antes de escribirla.
    ConApertura(&'a Value),
}

/// Si el asunto cita el registro del órgano y el registro existe, se verifica
/// con él.
fn con_registro<'a>(actual: Option<&Value>, registro: Option<&'a Value>) -> ConRegistro<'a> {
    match registro {
        Some(r) if actual.is_some_and(registro_organo::cita_el_registro) => ConRegistro::Actual(r),
        _ => ConRegistro::No,
    }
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
    /// La ronda que se tiene que poder cerrar con la entrada, si es un voto y
    /// sin él se podía.
    ronda: Option<i64>,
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
        registro,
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
    let mut entradas = actual.map(almacen::entradas_para_montar).unwrap_or_default();
    let sellos = actual
        .and_then(|e| e.get("sellos"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let registro_antes = match registro {
        ConRegistro::No => None,
        ConRegistro::Actual(r) | ConRegistro::ConApertura(r) => Some(r),
    };
    let registro_despues = match registro {
        ConRegistro::No => None,
        ConRegistro::Actual(r) => Some(r.clone()),
        ConRegistro::ConApertura(r) => {
            let h_apertura = hash_entrada(&cabecera).map_err(|e| Rechazo::Peticion(e.0))?;
            let abierto = registro_organo::contenido_asunto_abierto(r, asunto, &h_apertura);
            Some(registro_organo::con_entrada(r, organo, "asunto_abierto", &abierto, fecha, &[0u8; 32])?.1)
        }
    };
    let antes = match actual {
        Some(e) if i > 0 => Some(informe(e, None, config, registro_antes)?),
        _ => None,
    };
    entradas.push((cabecera.clone(), Some((contenido.clone(), nonce_hex(nonce)))));
    let candidata = montar_exportacion(organo, Some(asunto), Some(reglas.clone()), entradas, sellos);
    let despues = informe(&candidata, exigencia.acta, config, registro_despues.as_ref())?;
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

    // Lo que el verificador solo dice al llegar el cierre: un voto que el motor
    // de reglas no admite, como el de quien no asiste, no dejaría cerrar la
    // ronda, y la cadena no se puede deshacer.
    if let Some(ronda) = exigencia.ronda
        && let Err(m) = cierre_de(&candidata, config, ronda)?
        && actual
            .map(|e| cierre_de(e, config, ronda))
            .transpose()?
            .is_some_and(|c| c.is_ok())
    {
        return Err(Rechazo::Acto(vec![format!(
            "con este voto no se podría cerrar la ronda {ronda}: {m}"
        )]));
    }

    // Una delegación que no vale no se cuenta en el cierre (D70). Si ya se sabe,
    // no entra: quien delega creería que está representado.
    if tipo == "delegacion" {
        let bytes = serde_json::to_vec(&candidata).map_err(|e| Rechazo::Almacen(almacen::base(e)))?;
        match delegacion_sin_efecto(&bytes, &config.confianza).map_err(|m| Rechazo::Acto(vec![m]))? {
            None => {}
            Some(DelegacionSinEfecto::PorLasReglas(m)) => return Err(Rechazo::Acto(vec![m])),
            Some(DelegacionSinEfecto::PorLaSesion(m)) => {
                return Err(Rechazo::Conflicto(format!("la delegación no vale: {m}")));
            }
        }
    }

    // Igual con un voto delegado que no cuenta (D71): quien lo firma creería que
    // ha votado por otro.
    if tipo == VOTO_DELEGADO {
        let bytes = serde_json::to_vec(&candidata).map_err(|e| Rechazo::Almacen(almacen::base(e)))?;
        if let Some(m) = voto_delegado_sin_efecto(&bytes, &config.confianza).map_err(|m| Rechazo::Acto(vec![m]))? {
            return Err(Rechazo::Conflicto(format!("el voto en nombre de otro no cuenta: {m}")));
        }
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

/// El cierre que propondría el núcleo para la ronda, o por qué no hay ninguno.
fn cierre_de(exportacion: &Value, config: &Config, ronda: i64) -> Result<Result<Value, String>, Rechazo> {
    let bytes = serde_json::to_vec(exportacion).map_err(|e| Rechazo::Almacen(almacen::base(e)))?;
    Ok(cierre_propuesto(&bytes, &config.confianza, ronda))
}

/// El órgano de la configuración.
pub(crate) fn organo_de<'c>(config: &'c Config, organo: &str) -> Result<&'c Organo, Rechazo> {
    config
        .organos
        .iter()
        .find(|o| o.id == organo)
        .ok_or_else(|| Rechazo::NoExiste(format!("el órgano {organo}")))
}

/// Las reglas de un asunto: las que citó su apertura y guarda el almacén con
/// él, no las de la configuración de hoy (D9, D48). La configuración solo vale
/// para los asuntos que se abren.
pub(crate) fn reglas_del_asunto(exportacion: &Value) -> Result<Reglas, Rechazo> {
    let r = ReglasExportadas::de(exportacion)?;
    votaciones_reglas::cargar(&r.yaml).map_err(|errores| {
        Rechazo::Acto(
            errores
                .iter()
                .map(|e| format!("las reglas del asunto ({}): {e}", r.fichero))
                .collect(),
        )
    })
}

/// Comprueba la forma `{acto, firma}`, o `{acto, firmas}` si el acto lo firman
/// dos cargos (D68), y devuelve el tipo del acto.
fn forma(contenido: &Value) -> Result<&str, Rechazo> {
    let campos = contenido
        .as_object()
        .ok_or_else(|| Rechazo::Peticion("el cuerpo no es un objeto JSON".into()))?;
    let tipo = contenido.pointer("/acto/tipo").and_then(Value::as_str);
    let firma = if tipo == Some(REGISTRADO) { "firmas" } else { "firma" };
    let mut claves: Vec<&str> = campos.keys().map(String::as_str).collect();
    claves.sort_unstable();
    if claves != ["acto", firma] {
        return Err(Rechazo::Peticion(format!(
            "el cuerpo lleva «acto» y «{firma}», y nada más; lleva {claves:?}"
        )));
    }
    let tipo = tipo.ok_or_else(|| Rechazo::Peticion("el acto no dice su tipo".into()))?;
    if !TIPOS_FIRMADOS.contains(&tipo) {
        return Err(Rechazo::Peticion(format!(
            "«{tipo}» no es un acto que firme un miembro ({})",
            TIPOS_FIRMADOS.join(", ")
        )));
    }
    Ok(tipo)
}

/// Quién responde de los votos de un acto. Lo que firma el titular prevalece
/// sobre lo que firma su representante, y eso, sobre lo registrado (D68, D71).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Responde {
    Titular,
    Representante,
    Cargos,
}

/// Los votos que lleva un acto: el de quien lo firma, el de quien delegó en él
/// (D71), o los que registran dos cargos por quienes no firman (D68). Lo que no
/// se pueda leer lo rechaza el verificador.
struct VotosDelActo<'a> {
    ronda: Option<i64>,
    /// Cada titular y su opción.
    votos: Vec<(&'a str, &'a Value)>,
    responde: Responde,
}

impl<'a> VotosDelActo<'a> {
    /// `None` si el acto no lleva votos.
    fn leer(tipo: &str, contenido: &'a Value) -> Option<Self> {
        let acto = contenido.get("acto")?;
        let de = |v: &'a Value, titular: &str| Some((v.get(titular)?.as_str()?, v.get("opcion")?));
        let voto = |v: &'a Value| de(v, "miembro");
        let (responde, votos) = match tipo {
            "voto" => (Responde::Titular, voto(acto).into_iter().collect()),
            VOTO_DELEGADO => (Responde::Representante, de(acto, "en_nombre_de").into_iter().collect()),
            REGISTRADO if acto.get("que").and_then(Value::as_str) == Some("voto") => {
                let lista = acto.get("votos").and_then(Value::as_array);
                let votos = lista.into_iter().flatten().filter_map(voto).collect();
                (Responde::Cargos, votos)
            }
            _ => return None,
        };
        Some(VotosDelActo {
            ronda: acto.get("ronda").and_then(Value::as_i64),
            votos,
            responde,
        })
    }
}

/// Si una entrada registra `que` (un voto, un conflicto…) de este miembro (D68).
fn registra(entrada: &Value, que: &str, miembro: &str) -> bool {
    let Some(acto) = entrada
        .pointer("/contenido/acto")
        .filter(|_| entrada.pointer("/cabecera/tipo").and_then(Value::as_str) == Some(REGISTRADO))
        .filter(|a| a.get("que").and_then(Value::as_str) == Some(que))
    else {
        return false;
    };
    let lista = |clave: &str| acto.get(clave).and_then(Value::as_array).into_iter().flatten();
    lista("miembros").any(|m| m.as_str() == Some(miembro))
        || lista("votos").any(|v| v.get("miembro").and_then(Value::as_str) == Some(miembro))
}

/// Lo que el verificador no puede saber de la apertura y la instancia sí: que
/// es para esta instancia y que sus credenciales usan algoritmos que acepta
/// (D21). Y lo que el verificador no mira hasta que hay algo más: que no se abre
/// por escrito con miembros sin credencial (D68).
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
    // D46: el calendario de un asunto que no se vota lleva solo
    // deliberacion_hasta; termina entonces, sin votación.
    if !se_vota(&organo.reglas, acto) && acto.pointer("/calendario/votacion_hasta").is_some() {
        let t = acto
            .pointer("/asunto_detalle/tipo_de_asunto")
            .and_then(Value::as_str)
            .unwrap_or("?");
        return Err(Rechazo::Acto(vec![format!(
            "un asunto de tipo «{t}» no se vota: su calendario no lleva votacion_hasta"
        )]));
    }
    let censo = acto.get("censo").and_then(Value::as_array).cloned().unwrap_or_default();
    // D68: por escrito, quien no tiene credencial no podría oponerse ni votar.
    // El nivel 2 lo dice, pero no con la apertura sola: el asunto se abriría y
    // se quedaría parado en su siguiente entrada.
    if organo.reglas.voto.fuera_de_la_plataforma.is_some()
        && acto.get("modalidad").and_then(Value::as_str) == Some("procedimiento_escrito")
    {
        let sin: Vec<&str> = censo
            .iter()
            .filter(|m| !registro_organo::con_credencial(m))
            .filter_map(|m| m.get("miembro").and_then(Value::as_str))
            .collect();
        if !sin.is_empty() {
            return Err(Rechazo::Acto(vec![format!(
                "el asunto no se puede abrir por escrito: en su censo hay miembros sin credencial ({}), que no podrían \
                 oponerse ni votar",
                sin.join(", ")
            )]));
        }
    }
    let invitados = acto.get("invitados").and_then(Value::as_array);
    for miembro in censo.iter().chain(invitados.into_iter().flatten()) {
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

/// Si se vota un asunto con esta apertura: su tipo de asunto tiene
/// `se_vota: true` en las reglas, o no está en ellas (eso lo rechaza el
/// verificador con su propio mensaje).
pub(crate) fn se_vota(reglas: &Reglas, apertura: &Value) -> bool {
    apertura
        .pointer("/asunto_detalle/tipo_de_asunto")
        .and_then(Value::as_str)
        .and_then(|t| reglas.tipos_de_asunto.get(t))
        .is_none_or(|t| t.se_vota)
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

/// Quien ha declarado un conflicto de intereses no vota si las reglas lo
/// excluyen de la votación (R5, D69). El voto que ya había emitido se queda en
/// el registro y no cuenta: lo descarta el cierre. El conflicto que registraron
/// otros (D68) no impide que firme su voto, que prevalece, pero sí que otros se
/// lo registren o voten en su nombre. El del representante lo mira
/// [`voto_delegado_sin_efecto`] (D71).
fn voto_sin_conflicto(reglas: &Reglas, entradas: &[Value], acto: &VotosDelActo<'_>) -> Result<(), Rechazo> {
    if !reglas.conflicto_de_intereses.excluye_de.iter().any(|x| x == "votacion") {
        return Ok(());
    }
    for (miembro, _) in &acto.votos {
        let declarado = entradas.iter().any(|e| {
            e.pointer("/cabecera/tipo").and_then(Value::as_str) == Some("conflicto")
                && e.pointer("/contenido/acto/miembro").and_then(Value::as_str) == Some(miembro)
        });
        if declarado {
            return Err(Rechazo::Conflicto(format!(
                "{miembro} declaró un conflicto de intereses, y las reglas lo excluyen de la votación"
            )));
        }
        if acto.responde != Responde::Titular && entradas.iter().any(|e| registra(e, "conflicto", miembro)) {
            return Err(Rechazo::Conflicto(format!(
                "{miembro} tiene un conflicto de intereses registrado, y las reglas lo excluyen de la votación"
            )));
        }
    }
    Ok(())
}

/// Si a un miembro lo excluye de la ronda un conflicto de intereses (D69): el
/// que declaró, o el que registraron otros, si no ha firmado su voto (D68).
fn excluido(reglas: &Reglas, entradas: &[Value], miembro: &str, ronda: i64) -> bool {
    let firma = |tipo: &str, de_la_ronda: bool| {
        entradas.iter().any(|e| {
            e.pointer("/cabecera/tipo").and_then(Value::as_str) == Some(tipo)
                && e.pointer("/contenido/acto/miembro").and_then(Value::as_str) == Some(miembro)
                && (!de_la_ronda || e.pointer("/contenido/acto/ronda").and_then(Value::as_i64) == Some(ronda))
        })
    };
    reglas.conflicto_de_intereses.excluye_de.iter().any(|x| x == "votacion")
        && (firma("conflicto", false)
            || (entradas.iter().any(|e| registra(e, "conflicto", miembro)) && !firma("voto", true)))
}

/// Un miembro vota una vez en cada ronda, salvo que las reglas permitan
/// cambiar el voto hasta el cierre (R7, D67). El que firma él entra aunque otros
/// le hayan registrado uno; al revés, no: a quien ya firmó el suyo no se le
/// registra otro, tampoco si las reglas permiten cambiarlo (D68). Con el que
/// firma un representante es igual: entra aunque haya uno registrado, y no si el
/// titular ya firmó el suyo (D71). Si el acto no dice su ronda, lo rechaza el
/// verificador.
fn voto_sin_repetir(reglas: &Reglas, entradas: &[Value], acto: &VotosDelActo<'_>) -> Result<(), Rechazo> {
    let Some(ronda) = acto.ronda else {
        return Ok(());
    };
    let se_puede_cambiar = reglas.voto.se_puede_cambiar_hasta_el_cierre;
    let de_la_ronda = |e: &&Value| e.pointer("/contenido/acto/ronda").and_then(Value::as_i64) == Some(ronda);
    for (miembro, _) in &acto.votos {
        let firmo = entradas.iter().filter(de_la_ronda).any(|e| {
            e.pointer("/cabecera/tipo").and_then(Value::as_str) == Some("voto")
                && e.pointer("/contenido/acto/miembro").and_then(Value::as_str) == Some(miembro)
        });
        if firmo && acto.responde == Responde::Representante {
            return Err(Rechazo::Conflicto(format!(
                "{miembro} ya ha firmado su voto en la ronda {ronda}: vale ese, y no se vota en su nombre"
            )));
        }
        if firmo && acto.responde == Responde::Cargos {
            return Err(Rechazo::Conflicto(format!(
                "{miembro} ya ha firmado su voto en la ronda {ronda}: vale ese, y no se registra otro"
            )));
        }
        if firmo && !se_puede_cambiar {
            return Err(Rechazo::Conflicto(format!(
                "{miembro} ya ha votado en la ronda {ronda}, y las reglas no permiten cambiar el voto"
            )));
        }
        let representante = entradas.iter().filter(de_la_ronda).find_map(|e| {
            (e.pointer("/cabecera/tipo").and_then(Value::as_str) == Some(VOTO_DELEGADO)
                && e.pointer("/contenido/acto/en_nombre_de").and_then(Value::as_str) == Some(miembro))
            .then(|| e.pointer("/contenido/acto/miembro")?.as_str())?
        });
        if let Some(por) = representante {
            if acto.responde == Responde::Representante && !se_puede_cambiar {
                return Err(Rechazo::Conflicto(format!(
                    "{por} ya ha votado en nombre de {miembro} en la ronda {ronda}, y las reglas no permiten cambiar \
                     el voto"
                )));
            }
            // Si a quien lo representa lo excluye un conflicto, lo que votó por
            // otros no cuenta, y se puede registrar el voto.
            if acto.responde == Responde::Cargos && !excluido(reglas, entradas, por, ronda) {
                return Err(Rechazo::Conflicto(format!(
                    "{por} ya ha votado en nombre de {miembro} en la ronda {ronda}: vale ese, y no se registra otro"
                )));
            }
        }
        let registrado = || {
            entradas
                .iter()
                .filter(de_la_ronda)
                .any(|e| registra(e, "voto", miembro))
        };
        if acto.responde == Responde::Cargos && !se_puede_cambiar && registrado() {
            return Err(Rechazo::Conflicto(format!(
                "el voto de {miembro} ya está registrado en la ronda {ronda}, y las reglas no permiten cambiarlo"
            )));
        }
    }
    Ok(())
}

/// Un miembro firma cada acta una vez con cada papel, y el acta visada no
/// admite más firmas, tampoco si su plazo ya ha borrado el contenido de las que
/// tiene (D39). Quien tiene los dos papeles, por una sustitución (D50), firma
/// una vez con cada uno. Si no, 409. Si el acto no dice su miembro, su papel o
/// su acta, lo rechaza el verificador.
fn firma_del_acta_sin_repetir(actual: Option<&Value>, entradas: &[Value], contenido: &Value) -> Result<(), Rechazo> {
    let datos = |c: &Value| -> Option<[String; 3]> {
        let dato = |clave: &str| c.pointer(&format!("/acto/{clave}"))?.as_str().map(str::to_string);
        Some([dato("miembro")?, dato("papel")?, dato("sha256_acta")?])
    };
    let Some(firma) = datos(contenido) else {
        return Ok(());
    };
    let repetida = entradas.iter().any(|e| {
        e.pointer("/cabecera/tipo").and_then(Value::as_str) == Some("firma_acta")
            && e.get("contenido").and_then(datos).as_ref() == Some(&firma)
    });
    if repetida {
        let [miembro, papel, _] = firma;
        return Err(Rechazo::Conflicto(format!(
            "{miembro} ya ha firmado esta acta como quien la {papel}"
        )));
    }
    if let Some(exportacion) = actual
        && capa::termino(exportacion)? == Some("acta")
    {
        return Err(Rechazo::Conflicto(
            "el acta ya tiene todas las firmas que piden las reglas: no admite más".into(),
        ));
    }
    Ok(())
}

/// Las opciones de voto que acepta la instancia: las de las reglas. El
/// cierre las sabe contar todas; el bloqueo, aparte (D57, que sustituye lo
/// que D41 decía de él). La página que firma ofrece estas
/// (`GET /v1/organos/{organo}`).
pub fn opciones_admitidas(reglas: &Reglas) -> Vec<OpcionDeVoto> {
    reglas.voto.opciones.clone()
}

/// Un acto con votos entra si la opción de cada uno es de [`opciones_admitidas`].
fn opciones_del_acto(reglas: &Reglas, acto: &VotosDelActo<'_>) -> Result<(), Rechazo> {
    acto.votos
        .iter()
        .try_for_each(|(_, opcion)| opcion_admitida(reglas, opcion))
}

fn opcion_admitida(reglas: &Reglas, opcion: &Value) -> Result<(), Rechazo> {
    let admitidas = opciones_admitidas(reglas);
    if serde_json::from_value::<OpcionDeVoto>(opcion.clone()).is_ok_and(|o| admitidas.contains(&o)) {
        return Ok(());
    }
    let nombres: Vec<String> = admitidas
        .iter()
        .filter_map(|o| serde_json::to_value(o).ok())
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    Err(Rechazo::Acto(vec![format!(
        "la opción de voto {opcion} no es una de las que acepta esta instancia para este órgano ({})",
        nombres.join(", ")
    )]))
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
    let (antes, despues) = if actual.get("formato").and_then(Value::as_str) == Some("votaciones/v1/exportacion_organo")
    {
        let da_fe = actual
            .get("organo")
            .and_then(Value::as_str)
            .and_then(|o| config.da_fe(o));
        let organo = |e: &Value| -> Result<Informe, Rechazo> {
            let bytes = serde_json::to_vec(e).map_err(|e| Rechazo::Almacen(almacen::base(e)))?;
            Ok(verificar_organo(&bytes, &config.confianza, da_fe))
        };
        (organo(actual)?, organo(&candidata)?)
    } else {
        (
            informe(actual, None, config, None)?,
            informe(&candidata, None, config, None)?,
        )
    };
    let nuevos = fallos_nuevos(Some(&antes), &despues);
    if nuevos.is_empty() {
        Ok(())
    } else {
        Err(Rechazo::Acto(nuevos))
    }
}

/// El informe del verificador de una exportación de un asunto, con su acta y
/// su registro del órgano si se dan.
pub(crate) fn informe(
    exportacion: &Value,
    acta: Option<&[u8]>,
    config: &Config,
    registro: Option<&Value>,
) -> Result<Informe, Rechazo> {
    let bytes = serde_json::to_vec(exportacion).map_err(|e| Rechazo::Almacen(almacen::base(e)))?;
    let registro = registro
        .map(serde_json::to_vec)
        .transpose()
        .map_err(|e| Rechazo::Almacen(almacen::base(e)))?;
    let aportado = Aportado {
        acta,
        organo: registro.as_deref(),
        recibos: None,
        libro: None,
    };
    Ok(verificar_con(&bytes, &aportado, &config.confianza))
}

/// Los fallos de `despues` que no estaban en `antes`, contando repeticiones.
pub(crate) fn fallos_nuevos(antes: Option<&Informe>, despues: &Informe) -> Vec<String> {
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn reglas(fichero: &str) -> Reglas {
        let ruta = format!(
            "{}/../../docs/modelo-de-reglas/ejemplos/{fichero}",
            env!("CARGO_MANIFEST_DIR")
        );
        votaciones_reglas::cargar(&std::fs::read_to_string(ruta).unwrap()).unwrap()
    }

    /// El bloqueo entra si las reglas lo tienen (D57), y no si no lo tienen.
    #[test]
    fn el_bloqueo_se_admite_si_las_reglas_lo_tienen() {
        let voto = |o: &str| serde_json::json!(o);
        let asamblea = reglas("asamblea-de-prueba.yaml");
        assert_eq!(
            opciones_admitidas(&asamblea),
            [
                OpcionDeVoto::AFavor,
                OpcionDeVoto::EnContra,
                OpcionDeVoto::Abstencion,
                OpcionDeVoto::Bloqueo
            ]
        );
        assert!(opcion_admitida(&asamblea, &voto("bloqueo")).is_ok());
        let junta = reglas("junta-de-prueba-a.yaml");
        assert!(!junta.voto.opciones.contains(&OpcionDeVoto::Bloqueo));
        assert!(opcion_admitida(&junta, &voto("abstencion")).is_ok());
        assert!(matches!(
            opcion_admitida(&junta, &voto("bloqueo")),
            Err(Rechazo::Acto(_))
        ));
    }
}
