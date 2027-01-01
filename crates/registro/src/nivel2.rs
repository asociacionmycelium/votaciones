//! Nivel 2: los plazos y el resultado de cada cierre, con el motor de reglas
//! (`docs/registro/README.md`, «Verificación», D14, D23).
//!
//! Con las reglas de la apertura y lo que el nivel 1 da por bueno (los actos
//! con firma válida y los votos que cuenta cada cierre), el motor comprueba:
//! - los plazos del procedimiento escrito y de cada sesión;
//! - el quórum, la mayoría y el resultado de cada cierre. En sesión, con quienes
//!   firmaron su asistencia y las delegaciones;
//! - que quien firma el acta tiene el cargo que piden las reglas para su papel
//!   (R9), en el censo de la apertura.
//!
//! Las fechas son las de las cabeceras del registro.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use votaciones_reglas::{
    ActoFechado, AcusesLeidos, Calculo, Comprobacion, ConvocatoriaLeida, DelegacionDeVoto, Entrada, FinPorOposicion,
    FinSinVotacionEnSesion, FormaDeSesion, MedioDeVoto, MiembroDelCenso, Modalidad, NumeroDeConvocatoria, OpcionDeVoto,
    ProcedimientoEscritoLeido, Reglas, SesionLeida, VotacionEnSesion, VotacionEscrita, calcular, comprobar_acuses,
    comprobar_procedimiento_escrito, comprobar_sesion,
};

use crate::verificar::Informe;

/// Un acto firmado válido: número de entrada, quién y cuándo.
pub(crate) struct Fechado {
    pub i: usize,
    pub miembro: String,
    pub fecha: String,
}

/// Una asistencia, una retirada o una delegación válida.
pub(crate) struct ActoDeSesion {
    pub i: usize,
    pub miembro: String,
    /// El hash de la entrada de su convocatoria.
    pub convocatoria: String,
    /// En quién delega (solo en una delegación).
    pub en: Option<String>,
    pub fecha: String,
    /// Si lo registraron otros en la sesión, y no lo firmó el miembro (D68).
    pub registrado: bool,
}

/// Un acto `registrado_en_sesion` válido (D68): lo que comprueban las reglas.
pub(crate) struct ActoRegistrado<'a> {
    pub i: usize,
    /// El hash de la entrada de su convocatoria.
    pub convocatoria: &'a str,
    /// Con votos, por qué medio se emitieron.
    pub medio: Option<&'a str>,
    /// Quien registra y quien confirma.
    pub firmantes: [&'a str; 2],
    /// Si cita una posición del registro del órgano (D50): sus cargos pueden
    /// venir de ella, y los comprueba el paso 9.
    pub cita_el_registro: bool,
}

/// Una convocatoria con firma válida.
pub(crate) struct ConvocatoriaDelRegistro<'a> {
    pub i: usize,
    /// El hash de su entrada.
    pub hash: String,
    pub acto: &'a Value,
    pub fecha: String,
}

/// El fin del procedimiento escrito por la oposición.
pub(crate) struct FinLeido {
    pub i: usize,
    pub efecto: String,
    pub fecha: String,
}

/// Una apertura de votación.
pub(crate) struct AperturaLeida<'a> {
    pub i: usize,
    pub contenido: &'a Value,
    pub fecha: String,
}

/// Un cierre del registro, con los votos que cuenta según el nivel 1.
pub(crate) struct CierreLeido<'a> {
    /// Número de la entrada.
    pub i: usize,
    /// Ronda que cierra.
    pub ronda: i64,
    /// El contenido del cierre.
    pub cierre: &'a Value,
    /// El último voto válido de cada miembro: miembro y opción.
    pub votos: BTreeMap<String, String>,
    /// Quiénes firmaron su voto en la ronda: para ellos no valen la retirada ni
    /// el conflicto que registraron otros (D68).
    pub firmaron: BTreeSet<String>,
    /// Cuándo se cierra.
    pub fecha: String,
    /// La fecha de cada voto que cuenta.
    pub fechas_votos: BTreeMap<String, String>,
}

/// Una firma del acta válida (R9): número de entrada, quién y con qué papel.
pub(crate) struct FirmaDelActa {
    pub i: usize,
    pub miembro: String,
    /// `levanta` o `visa`, tal como lo dice el acto.
    pub papel: String,
    /// Si cita una posición del registro del órgano (D50): el cargo puede
    /// venir de ella, y lo comprueba el paso 9.
    pub cita_el_registro: bool,
}

/// Lo que pasó en el asunto, según el nivel 1.
pub(crate) struct Hechos<'a> {
    /// El acto de apertura.
    pub apertura: &'a Value,
    pub fecha_apertura: String,
    /// Los votantes invitados de la apertura (D72).
    pub invitados: BTreeSet<String>,
    pub conflictos: Vec<Fechado>,
    /// Los conflictos que registraron otros en la sesión (D68).
    pub conflictos_registrados: Vec<Fechado>,
    /// Los actos `registrado_en_sesion` válidos (D68).
    pub registrados: Vec<ActoRegistrado<'a>>,
    pub oposiciones: Vec<Fechado>,
    pub fines: Vec<FinLeido>,
    pub convocatorias: Vec<ConvocatoriaDelRegistro<'a>>,
    pub asistencias: Vec<ActoDeSesion>,
    pub retiradas: Vec<ActoDeSesion>,
    pub delegaciones: Vec<ActoDeSesion>,
    pub votaciones: Vec<AperturaLeida<'a>>,
    pub cierres: Vec<CierreLeido<'a>>,
    /// Los fines sin votación de un asunto que no se vota (D46).
    pub fines_sin_votacion: Vec<AperturaLeida<'a>>,
    /// Los acuses de lectura válidos (D59).
    pub acuses: Vec<Fechado>,
    /// Las firmas del acta (R9).
    pub firmas_acta: Vec<FirmaDelActa>,
    /// Si se verifica con el registro del órgano: el paso 9 comprueba el
    /// cargo de una firma del acta que lo cita (D50).
    pub con_registro_organo: bool,
}

impl<'a> Hechos<'a> {
    pub fn new(apertura: &'a Value, fecha_apertura: String) -> Self {
        Hechos {
            apertura,
            fecha_apertura,
            invitados: BTreeSet::new(),
            conflictos: Vec::new(),
            conflictos_registrados: Vec::new(),
            registrados: Vec::new(),
            oposiciones: Vec::new(),
            fines: Vec::new(),
            convocatorias: Vec::new(),
            asistencias: Vec::new(),
            retiradas: Vec::new(),
            delegaciones: Vec::new(),
            votaciones: Vec::new(),
            cierres: Vec::new(),
            fines_sin_votacion: Vec::new(),
            acuses: Vec::new(),
            firmas_acta: Vec::new(),
            con_registro_organo: false,
        }
    }

    fn hay_algo(&self) -> bool {
        !(self.invitados.is_empty()
            && self.cierres.is_empty()
            && self.votaciones.is_empty()
            && self.fines.is_empty()
            && self.fines_sin_votacion.is_empty()
            && self.acuses.is_empty()
            && self.convocatorias.is_empty()
            && self.oposiciones.is_empty()
            && self.firmas_acta.is_empty())
    }
}

fn leer<T: serde::de::DeserializeOwned>(v: Option<&Value>) -> Option<T> {
    serde_json::from_value(v?.clone()).ok()
}

fn ronda_de(v: &AperturaLeida<'_>) -> Option<i64> {
    v.contenido.get("ronda").and_then(Value::as_i64)
}

fn fechados(l: &[Fechado], antes_de: usize) -> Vec<ActoFechado> {
    l.iter()
        .filter(|x| x.i < antes_de)
        .map(|x| ActoFechado {
            miembro: x.miembro.clone(),
            fecha: x.fecha.clone(),
        })
        .collect()
}

/// Anota lo que da la comprobación de plazos.
fn anotar(inf: &mut Informe, que: &str, c: Comprobacion) {
    if c.errores.is_empty() {
        inf.ok.push(format!("nivel 2: plazos {que}"));
    }
    inf.fallos
        .extend(c.errores.into_iter().map(|e| format!("nivel 2: plazos: {e}")));
    inf.avisos
        .extend(c.avisos.into_iter().map(|a| format!("nivel 2: plazos: {a}")));
}

/// Lo que la apertura dice para todo el asunto.
pub(crate) struct Base<'h> {
    tipo_de_asunto: String,
    censo: Vec<MiembroDelCenso>,
    /// Si el asunto se abrió por procedimiento escrito.
    escrito: bool,
    /// El fin del procedimiento escrito, si lo hay.
    fin: Option<&'h FinLeido>,
}

impl Base<'_> {
    /// Si una votación es de la sesión: el asunto se abrió en sesión o la
    /// votación es posterior al fin del procedimiento escrito.
    fn en_sesion(&self, v: &AperturaLeida<'_>) -> bool {
        !self.escrito || self.fin.is_some_and(|f| v.i > f.i)
    }
}

/// Lee de la apertura el tipo de asunto, el censo y la modalidad. Si no se
/// puede, lo anota y devuelve `None`.
pub(crate) fn base<'h>(inf: &mut Informe, h: &'h Hechos<'_>) -> Option<Base<'h>> {
    let Some(tipo_de_asunto) = h
        .apertura
        .get("asunto_detalle")
        .and_then(|d| d.get("tipo_de_asunto"))
        .and_then(Value::as_str)
    else {
        inf.fallos.push("nivel 2: la apertura no dice el tipo de asunto".into());
        return None;
    };
    let censo: Option<Vec<MiembroDelCenso>> = h
        .apertura
        .get("censo")
        .and_then(Value::as_array)
        .and_then(|c| c.iter().map(|m| serde_json::from_value(m.clone()).ok()).collect());
    let Some(censo) = censo else {
        inf.fallos
            .push("nivel 2: el censo de la apertura no se puede leer".into());
        return None;
    };
    let escrito = match h.apertura.get("modalidad").and_then(Value::as_str) {
        Some("procedimiento_escrito") => true,
        Some("sesion") => false,
        otra => {
            inf.avisos.push(format!(
                "nivel 2: la modalidad «{}» no se conoce; no se comprueba",
                otra.unwrap_or("?")
            ));
            return None;
        }
    };
    Some(Base {
        tipo_de_asunto: tipo_de_asunto.to_string(),
        censo,
        escrito,
        fin: h.fines.first(),
    })
}

/// Por qué no se calcula el resultado de un cierre.
pub(crate) enum NoCalculado {
    /// Lo que falla, sin el prefijo del cierre.
    Fallo(String),
    /// Lo que falla ya está anotado en otra comprobación.
    YaAnotado,
}

/// Quiénes asisten a una sesión justo antes de la entrada `antes_de`: quienes
/// firmaron su asistencia a esa convocatoria, menos quienes firmaron después su
/// retirada. Lo mismo con lo que registraron otros, salvo la retirada de quien
/// firmó su voto en la ronda, y la asistencia de quien firmó su retirada (D68).
fn presentes_en(
    h: &Hechos<'_>,
    convocatoria: &str,
    antes_de: usize,
    firmaron_su_voto: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut eventos: Vec<(&ActoDeSesion, bool)> = h
        .asistencias
        .iter()
        .map(|a| (a, true))
        .chain(h.retiradas.iter().map(|r| (r, false)))
        .filter(|(a, _)| a.convocatoria == convocatoria && a.i < antes_de)
        .collect();
    eventos.sort_by_key(|(a, _)| a.i);
    let mut presentes: BTreeSet<String> = BTreeSet::new();
    let mut firmo_su_retirada: BTreeSet<&str> = BTreeSet::new();
    for (a, entra) in eventos {
        let m = a.miembro.as_str();
        if a.registrado {
            let sin_efecto = if entra {
                firmo_su_retirada.contains(m)
            } else {
                firmaron_su_voto.contains(m)
            };
            if sin_efecto {
                continue;
            }
        } else if entra {
            firmo_su_retirada.remove(m);
        } else {
            firmo_su_retirada.insert(m);
        }
        if entra {
            presentes.insert(m.to_string());
        } else {
            presentes.remove(m);
        }
    }
    presentes
}

/// Por qué no cuenta una delegación (R8, D70).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegacionSinEfecto {
    /// Las reglas no la admiten, pase lo que pase después.
    PorLasReglas(String),
    /// No vale tal como está ahora la sesión.
    PorLaSesion(String),
}

impl std::fmt::Display for DelegacionSinEfecto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (DelegacionSinEfecto::PorLasReglas(m) | DelegacionSinEfecto::PorLaSesion(m)) = self;
        f.write_str(m)
    }
}

/// Las delegaciones de una convocatoria anteriores a la entrada `antes_de`, en
/// el orden de la cadena, y por qué no cuenta cada una de las que no cuentan
/// (R8, D70). De cada miembro manda la última. El motor de reglas rechaza una
/// entrada con una que no cumple: aquí se apartan antes, porque el registro no
/// se deshace y la ronda no se podría cerrar.
///
/// Con `puede_llegar`, no se descarta la que recibe quien todavía no asiste.
fn delegaciones_en<'h>(
    reglas: &Reglas,
    censo: &[MiembroDelCenso],
    h: &'h Hechos<'_>,
    convocatoria: &str,
    antes_de: usize,
    presentes: &BTreeSet<String>,
    puede_llegar: bool,
) -> Vec<(&'h ActoDeSesion, Option<DelegacionSinEfecto>)> {
    use DelegacionSinEfecto::{PorLaSesion, PorLasReglas};
    let r8 = &reglas.delegacion;
    let mut todas: Vec<&ActoDeSesion> = h
        .delegaciones
        .iter()
        .filter(|d| d.convocatoria == convocatoria && d.i < antes_de)
        .collect();
    todas.sort_by_key(|d| d.i);
    let ultimas: BTreeMap<&str, usize> = todas.iter().map(|d| (d.miembro.as_str(), d.i)).collect();
    let mut recibidas: BTreeMap<&str, u32> = BTreeMap::new();
    todas
        .into_iter()
        .map(|d| {
            let de = d.miembro.as_str();
            let en = d.en.as_deref().unwrap_or_default();
            let quien_recibe = censo.iter().find(|m| m.miembro == en);
            let puede_recibir = match r8.en.as_deref() {
                Some("miembros_con_voto") => quien_recibe.is_some_and(|m| m.voto),
                Some("cualquier_miembro") => quien_recibe.is_some(),
                _ => false,
            };
            let sin_efecto = if !r8.permitida {
                Some(PorLasReglas("las reglas no admiten la delegación de voto".into()))
            } else if de == en {
                Some(PorLasReglas("nadie delega en sí mismo".into()))
            } else if !puede_recibir {
                Some(PorLasReglas(format!("{en} no puede recibir la delegación")))
            } else if ultimas.get(de).is_some_and(|ultima| *ultima != d.i) {
                Some(PorLaSesion(format!("{de} delegó después otra vez")))
            } else if presentes.contains(de) {
                Some(PorLaSesion(format!("{de} asiste")))
            } else if !puede_llegar && !presentes.contains(en) {
                Some(PorLaSesion(format!("{en} no asiste")))
            } else {
                let n = recibidas.entry(en).or_default();
                if r8.maximo_por_persona.is_some_and(|max| *n >= max) {
                    Some(PorLaSesion(format!("{en} ya recibe el máximo de delegaciones")))
                } else {
                    *n += 1;
                    None
                }
            };
            (d, sin_efecto)
        })
        .collect()
}

/// Por qué no vale la delegación de la entrada `i`, la última de la cadena, tal
/// como está la sesión al llegar. `None` si vale, o si puede valer cuando llegue
/// quien la recibe.
pub(crate) fn delegacion_que_llega(
    reglas: &Reglas,
    h: &Hechos<'_>,
    b: &Base<'_>,
    i: usize,
) -> Option<DelegacionSinEfecto> {
    let d = h.delegaciones.iter().find(|d| d.i == i)?;
    let presentes = presentes_en(h, &d.convocatoria, i, &BTreeSet::new());
    delegaciones_en(reglas, &b.censo, h, &d.convocatoria, i + 1, &presentes, true)
        .pop()
        .and_then(|(_, sin_efecto)| sin_efecto)
}

/// Por qué no cuenta, en la ronda del cierre `c`, un voto que cita la delegación
/// de la entrada `delegacion` (D71). `None` si cuenta: es una de las que reparte
/// [`delegaciones_en`] para calcular ese cierre.
pub(crate) fn delegacion_que_no_autoriza(
    reglas: &Reglas,
    h: &Hechos<'_>,
    b: &Base<'_>,
    (i, ronda): (usize, i64),
    firmaron: &BTreeSet<String>,
    delegacion: usize,
) -> Option<String> {
    let Some(v) = apertura_de(h, i, ronda).filter(|v| b.en_sesion(v)) else {
        return Some("la ronda no es de una sesión".into());
    };
    let Some(conv) = h.convocatorias.iter().rev().find(|x| x.i < v.i) else {
        return Some("la ronda no tiene convocatoria".into());
    };
    let Some(d) = h.delegaciones.iter().find(|d| d.i == delegacion) else {
        return Some("la delegación no vale".into());
    };
    if d.i > v.i {
        return Some("la delegación es posterior a la apertura de la votación".into());
    }
    if d.convocatoria != conv.hash {
        return Some("la delegación es para otra convocatoria".into());
    }
    let presentes = presentes_en(h, &conv.hash, v.i, firmaron);
    delegaciones_en(reglas, &b.censo, h, &conv.hash, v.i, &presentes, false)
        .into_iter()
        .find(|(d, _)| d.i == delegacion)
        .and_then(|(_, sin_efecto)| sin_efecto)
        .map(|motivo| motivo.to_string())
}

/// Las delegaciones que cuentan en la ronda del cierre `i` (D70), en el orden
/// de la cadena. Ninguna si la ronda no es de una sesión.
pub(crate) fn delegaciones_que_cuentan<'h>(
    reglas: &Reglas,
    h: &'h Hechos<'_>,
    b: &Base<'_>,
    (i, ronda): (usize, i64),
    firmaron: &BTreeSet<String>,
) -> Vec<&'h ActoDeSesion> {
    let Some(v) = apertura_de(h, i, ronda).filter(|v| b.en_sesion(v)) else {
        return Vec::new();
    };
    let Some(conv) = h.convocatorias.iter().rev().find(|x| x.i < v.i) else {
        return Vec::new();
    };
    let presentes = presentes_en(h, &conv.hash, v.i, firmaron);
    delegaciones_en(reglas, &b.censo, h, &conv.hash, v.i, &presentes, false)
        .into_iter()
        .filter(|(_, sin_efecto)| sin_efecto.is_none())
        .map(|(d, _)| d)
        .collect()
}

/// Avisa de las delegaciones que no cuentan en la ronda de un cierre (D70).
fn avisar_de_las_delegaciones(inf: &mut Informe, reglas: &Reglas, h: &Hechos<'_>, b: &Base<'_>, c: &CierreLeido<'_>) {
    let Some(v) = apertura_de(h, c.i, c.ronda).filter(|v| b.en_sesion(v)) else {
        return;
    };
    let Some(conv) = h.convocatorias.iter().rev().find(|x| x.i < v.i) else {
        return;
    };
    let presentes = presentes_en(h, &conv.hash, v.i, &c.firmaron);
    for (d, sin_efecto) in delegaciones_en(reglas, &b.censo, h, &conv.hash, v.i, &presentes, false) {
        if let Some(motivo) = sin_efecto {
            inf.avisos.push(format!(
                "entrada {} (delegacion): la delegación de {} en {} no cuenta en la ronda {}: {motivo}",
                d.i,
                d.miembro,
                d.en.as_deref().unwrap_or("?"),
                c.ronda
            ));
        }
    }
}

/// La apertura de la votación que termina el cierre `i` de una ronda.
fn apertura_de<'h, 'a>(h: &'h Hechos<'a>, i: usize, ronda: i64) -> Option<&'h AperturaLeida<'a>> {
    h.votaciones
        .iter()
        .rev()
        .find(|v| v.i < i && ronda_de(v) == Some(ronda))
}

/// El resultado que dan las reglas para un cierre `c`, con los hechos
/// anteriores a él. Es el mismo cálculo para comprobar un cierre del registro
/// y para proponer uno nuevo ([`crate::cierre_propuesto`]).
pub(crate) fn calcular_cierre(
    reglas: &Reglas,
    h: &Hechos<'_>,
    b: &Base<'_>,
    c: &CierreLeido<'_>,
) -> Result<Calculo, NoCalculado> {
    let i = c.i;
    let votos: Option<BTreeMap<String, OpcionDeVoto>> = c
        .votos
        .iter()
        .map(|(m, o)| Some((m.clone(), leer(Some(&Value::String(o.clone())))?)))
        .collect();
    let Some(votos) = votos else {
        return Err(NoCalculado::Fallo("una opción de voto que no existe".into()));
    };
    let excluidos: BTreeSet<String> = h
        .conflictos
        .iter()
        .chain(
            h.conflictos_registrados
                .iter()
                .filter(|x| !c.firmaron.contains(&x.miembro)),
        )
        .filter(|x| x.i < i)
        .map(|x| x.miembro.clone())
        .collect();
    let modalidad = match apertura_de(h, c.i, c.ronda) {
        Some(v) if b.en_sesion(v) => {
            // La convocatoria de una ronda en sesión: la última anterior a su apertura.
            let Some(conv) = h.convocatorias.iter().rev().find(|x| x.i < v.i) else {
                return Err(NoCalculado::YaAnotado); // sin convocatoria
            };
            let Some(numero) = leer::<NumeroDeConvocatoria>(v.contenido.get("convocatoria")) else {
                return Err(NoCalculado::YaAnotado);
            };
            let presentes = presentes_en(h, &conv.hash, v.i, &c.firmaron);
            let delegaciones = delegaciones_que_cuentan(reglas, h, b, (c.i, c.ronda), &c.firmaron)
                .into_iter()
                .map(|d| DelegacionDeVoto {
                    de: d.miembro.clone(),
                    en: d.en.clone().unwrap_or_default(),
                })
                .collect();
            Modalidad::Sesion {
                convocatoria: numero,
                presentes,
                delegaciones,
            }
        }
        None if !b.escrito => {
            return Err(NoCalculado::Fallo(format!(
                "la ronda {} no tiene apertura de votación",
                c.ronda
            )));
        }
        _ => Modalidad::ProcedimientoEscrito,
    };
    // Las repeticiones se cuentan por los cierres anteriores que mandan
    // repetir: con el quórum cumplido, por empate; sin él, por falta de quórum
    // (D61). No por el número de la ronda: una ronda por escrito que deja
    // abierta la oposición (D28) no es una repetición.
    let (mut por_empate, mut sin_quorum) = (0u32, 0u32);
    for anterior in h.cierres.iter().filter(|x| x.i < c.i) {
        if anterior.cierre.get("resultado").and_then(Value::as_str) != Some("repetir") {
            continue;
        }
        if anterior.cierre.pointer("/quorum/cumple").and_then(Value::as_bool) == Some(false) {
            sin_quorum = sin_quorum.saturating_add(1);
        } else {
            por_empate = por_empate.saturating_add(1);
        }
    }
    let entrada = Entrada {
        tipo_de_asunto: b.tipo_de_asunto.clone(),
        censo: b.censo.clone(),
        invitados: h.invitados.clone(),
        excluidos,
        modalidad,
        repeticiones_hechas: por_empate,
        repeticiones_sin_quorum: sin_quorum,
        votos,
    };
    calcular(reglas, &entrada).map_err(|e| NoCalculado::Fallo(e.to_string()))
}

/// Un acto `registrado_en_sesion` (D68): las reglas lo admiten, la sesión es en
/// persona al menos en parte, y quienes firman tienen sus cargos en el censo de
/// la apertura o, si el acto cita el registro del órgano, en esa posición. Eso
/// último lo comprueba el paso 9; sin el registro del órgano, se avisa.
fn de_lo_registrado(
    inf: &mut Informe,
    reglas: &Reglas,
    h: &Hechos<'_>,
    censo: &[MiembroDelCenso],
    r: &ActoRegistrado<'_>,
) {
    let entrada = format!("entrada {} (registrado_en_sesion)", r.i);
    let Some(fuera) = &reglas.voto.fuera_de_la_plataforma else {
        inf.fallos.push(format!(
            "{entrada}: nivel 2: las reglas no admiten votos fuera de la plataforma"
        ));
        return;
    };
    let mut bien = true;
    if let Some(medio) = r.medio
        && !leer::<MedioDeVoto>(Some(&Value::String(medio.to_string()))).is_some_and(|m| fuera.medios.contains(&m))
    {
        bien = false;
        inf.fallos.push(format!(
            "{entrada}: nivel 2: las reglas no admiten votos por el medio «{medio}»"
        ));
    }
    let forma: Option<FormaDeSesion> = h
        .convocatorias
        .iter()
        .find(|c| c.hash == r.convocatoria)
        .and_then(|c| leer(c.acto.get("forma")));
    if !matches!(forma, Some(FormaDeSesion::Presencial | FormaDeSesion::Mixta)) {
        bien = false;
        inf.fallos
            .push(format!("{entrada}: nivel 2: la sesión no es presencial ni mixta"));
    }
    let [registra, confirma] = r.firmantes;
    for (m, hace, pedido) in [
        (registra, "registra", &fuera.registra.cargo),
        (confirma, "confirma", &fuera.confirma.cargo),
    ] {
        let cargo = censo.iter().find(|x| x.miembro == m).and_then(|x| x.cargo.as_deref());
        if cargo == Some(pedido.as_str()) || (r.cita_el_registro && h.con_registro_organo) {
            continue;
        }
        if r.cita_el_registro {
            inf.avisos.push(format!(
                "{entrada}: {m} {hace} con el cargo «{pedido}» del registro del órgano; sin el registro del órgano \
                 no se comprueba (D50)"
            ));
        } else {
            bien = false;
            inf.fallos.push(format!(
                "{entrada}: nivel 2: {m} {hace} sin el cargo que piden las reglas («{pedido}»)"
            ));
        }
    }
    if bien {
        inf.ok
            .push(format!("{entrada}: nivel 2: las reglas admiten lo que registra"));
    }
}

/// Los votantes invitados de la apertura (D72): las reglas los admiten en ese
/// tipo de asunto, no pasan del máximo, y quien abre tiene el cargo que los
/// añade. El motor lo comprueba también en cada cierre, salvo el cargo.
fn de_los_invitados(inf: &mut Informe, reglas: &Reglas, h: &Hechos<'_>, b: &Base<'_>) {
    if h.invitados.is_empty() {
        return;
    }
    let entrada = "entrada 0 (apertura): nivel 2";
    let Some(r20) = &reglas.invitados else {
        inf.fallos
            .push(format!("{entrada}: las reglas no admiten votantes invitados"));
        return;
    };
    let antes = inf.fallos.len();
    if !r20.tipos_de_asunto.contains(&b.tipo_de_asunto) {
        inf.fallos.push(format!(
            "{entrada}: las reglas no admiten votantes invitados en un asunto de tipo «{}»",
            b.tipo_de_asunto
        ));
    }
    if u32::try_from(h.invitados.len()).map_or(true, |n| n > r20.maximo) {
        inf.fallos.push(format!(
            "{entrada}: el asunto tiene {} votantes invitados, y las reglas permiten {}",
            h.invitados.len(),
            r20.maximo
        ));
    }
    let abre = h.apertura.get("miembro").and_then(Value::as_str).unwrap_or_default();
    let cargo = b
        .censo
        .iter()
        .find(|m| m.miembro == abre)
        .and_then(|m| m.cargo.as_deref());
    if cargo != Some(r20.anade.cargo.as_str()) {
        inf.fallos.push(format!(
            "{entrada}: {abre} abre un asunto con votantes invitados sin el cargo que piden las reglas («{}»)",
            r20.anade.cargo
        ));
    }
    if inf.fallos.len() == antes {
        inf.ok
            .push(format!("{entrada}: las reglas admiten sus votantes invitados"));
    }
}

/// Comprueba los plazos y recalcula cada cierre.
pub(crate) fn comprobar(inf: &mut Informe, reglas: Option<&Reglas>, h: &Hechos<'_>) {
    if !h.hay_algo() {
        return;
    }
    let Some(reglas) = reglas else {
        inf.avisos.push(
            "nivel 2: las reglas de la apertura no valen; no se comprueban los plazos ni se recalcula el resultado"
                .into(),
        );
        return;
    };
    let Some(b) = base(inf, h) else {
        return;
    };
    let tipo_de_asunto = b.tipo_de_asunto.as_str();
    let censo = &b.censo;
    let escrito = b.escrito;
    de_los_invitados(inf, reglas, h, &b);

    // Las fases: el procedimiento escrito termina con su fin; después, la sesión.
    let fin = b.fin;
    if h.fines.len() > 1 {
        inf.fallos
            .push("nivel 2: el procedimiento escrito termina más de una vez".into());
    }
    if !escrito && fin.is_some() {
        inf.fallos
            .push("nivel 2: termina un procedimiento escrito, y el asunto se abrió en sesión".into());
    }
    if let Some(f) = fin
        && f.efecto == "decae"
        && h.votaciones.iter().any(|v| v.i > f.i)
    {
        inf.fallos
            .push("nivel 2: se abre una votación después de que el asunto decae".into());
    }
    let en_sesion = |v: &AperturaLeida<'_>| !escrito || fin.is_some_and(|f| v.i > f.i);
    // La convocatoria de una ronda en sesión: la última anterior a su apertura.
    let convocatoria_de = |v: &AperturaLeida<'_>| h.convocatorias.iter().rev().find(|c| c.i < v.i);

    // Con votos fuera de la plataforma, un asunto con un miembro sin credencial
    // en el censo de su apertura no se abre por escrito (D68).
    if escrito && reglas.voto.fuera_de_la_plataforma.is_some() {
        let sin_credencial: Vec<&str> = h
            .apertura
            .get("censo")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|m| crate::organo::sin_credencial(m))
            .filter_map(|m| m.get("miembro").and_then(Value::as_str))
            .collect();
        if !sin_credencial.is_empty() {
            inf.fallos.push(format!(
                "nivel 2: el asunto se abre por escrito con miembros sin credencial en su censo ({}), que no pueden \
                 oponerse ni votar",
                sin_credencial.join(", ")
            ));
        }
    }

    // Los plazos del procedimiento escrito
    if escrito {
        let limite = fin.map_or(usize::MAX, |f| f.i);
        let mut votaciones = Vec::new();
        for v in h.votaciones.iter().filter(|v| v.i < limite) {
            let ronda = ronda_de(v);
            let Some(hasta) = v.contenido.get("hasta").and_then(Value::as_str) else {
                inf.fallos.push(format!(
                    "nivel 2: la ronda {} por escrito no dice hasta cuándo se vota",
                    ronda.unwrap_or(0)
                ));
                continue;
            };
            let cierre = h.cierres.iter().find(|c| c.i > v.i && Some(c.ronda) == ronda);
            votaciones.push(VotacionEscrita {
                apertura: v.fecha.clone(),
                hasta: hasta.to_string(),
                votos: cierre
                    .map(|c| {
                        c.fechas_votos
                            .iter()
                            .map(|(m, f)| ActoFechado {
                                miembro: m.clone(),
                                fecha: f.clone(),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                cierre: cierre.map(|c| c.fecha.clone()),
            });
        }
        let fin_motor = match fin {
            None => None,
            Some(f) => match leer(Some(&Value::String(f.efecto.clone()))) {
                Some(efecto) => Some(FinPorOposicion {
                    fecha: f.fecha.clone(),
                    efecto,
                }),
                None => {
                    inf.fallos.push(format!(
                        "nivel 2: el fin del procedimiento escrito tiene un efecto que no existe: «{}»",
                        f.efecto
                    ));
                    None
                }
            },
        };
        let leido = ProcedimientoEscritoLeido {
            tipo_de_asunto: tipo_de_asunto.to_string(),
            censo: censo.clone(),
            apertura: h.fecha_apertura.clone(),
            conflictos: fechados(&h.conflictos, usize::MAX),
            oposiciones: fechados(&h.oposiciones, limite),
            votaciones,
            fin: fin_motor,
            fin_sin_votacion: h
                .fines_sin_votacion
                .iter()
                .find(|x| x.i < limite)
                .map(|x| x.fecha.clone()),
        };
        anotar(
            inf,
            "del procedimiento escrito",
            comprobar_procedimiento_escrito(reglas, &leido),
        );
    }

    // Los plazos de cada sesión
    for v in h.votaciones.iter().filter(|v| en_sesion(v)) {
        if convocatoria_de(v).is_none() {
            inf.fallos.push(format!(
                "nivel 2: la ronda {} se vota en sesión sin convocatoria",
                ronda_de(v).unwrap_or(0)
            ));
        }
    }
    if h.fines_sin_votacion
        .iter()
        .any(|x| en_sesion(x) && convocatoria_de(x).is_none())
    {
        inf.fallos
            .push("nivel 2: el asunto termina sin votación en sesión sin convocatoria".into());
    }
    for c in &h.convocatorias {
        let mut votaciones = Vec::new();
        for v in h
            .votaciones
            .iter()
            .filter(|v| en_sesion(v) && convocatoria_de(v).is_some_and(|x| x.i == c.i))
        {
            let Some(convocatoria) = leer::<NumeroDeConvocatoria>(v.contenido.get("convocatoria")) else {
                inf.fallos.push(format!(
                    "nivel 2: la ronda {} en sesión no dice en qué convocatoria se vota",
                    ronda_de(v).unwrap_or(0)
                ));
                continue;
            };
            votaciones.push(VotacionEnSesion {
                ronda: ronda_de(v).and_then(|r| u32::try_from(r).ok()),
                convocatoria,
                apertura: v.fecha.clone(),
            });
        }
        let mut fin_sin_votacion = None;
        if let Some(x) = h
            .fines_sin_votacion
            .iter()
            .find(|x| en_sesion(x) && convocatoria_de(x).is_some_and(|y| y.i == c.i))
        {
            match leer::<NumeroDeConvocatoria>(x.contenido.get("convocatoria")) {
                Some(convocatoria) => {
                    fin_sin_votacion = Some(FinSinVotacionEnSesion {
                        convocatoria,
                        fecha: x.fecha.clone(),
                    });
                }
                None => inf.fallos.push(
                    "nivel 2: el fin sin votación en sesión no dice en qué convocatoria se trata el asunto".into(),
                ),
            }
        }
        let forma: Option<FormaDeSesion> = leer(c.acto.get("forma"));
        let primera = c.acto.get("primera").and_then(Value::as_str);
        let (Some(forma), Some(primera)) = (forma, primera) else {
            inf.fallos.push(format!(
                "nivel 2: la convocatoria de la entrada {} no dice su forma o su fecha",
                c.i
            ));
            continue;
        };
        let quien = c.acto.get("miembro").and_then(Value::as_str);
        let sesion = SesionLeida {
            tipo_de_asunto: tipo_de_asunto.to_string(),
            convocatoria: ConvocatoriaLeida {
                fecha: c.fecha.clone(),
                cargo: censo
                    .iter()
                    .find(|m| Some(m.miembro.as_str()) == quien)
                    .and_then(|m| m.cargo.clone()),
                forma,
                primera: primera.to_string(),
                segunda: c.acto.get("segunda").and_then(Value::as_str).map(str::to_string),
            },
            asistencias: h
                .asistencias
                .iter()
                .filter(|a| a.convocatoria == c.hash)
                .map(|a| ActoFechado {
                    miembro: a.miembro.clone(),
                    fecha: a.fecha.clone(),
                })
                .collect(),
            votaciones,
            fin_sin_votacion,
        };
        anotar(
            inf,
            &format!("de la sesión convocada en la entrada {}", c.i),
            comprobar_sesion(reglas, &sesion),
        );
    }

    // Lo que registraron otros en la sesión (D68)
    for r in &h.registrados {
        de_lo_registrado(inf, reglas, h, censo, r);
    }

    // Los acuses de lectura (D59), por escrito o en sesión: hasta el fin sin votación
    if !h.acuses.is_empty() {
        let acuses = AcusesLeidos {
            tipo_de_asunto: tipo_de_asunto.to_string(),
            acuses: fechados(&h.acuses, usize::MAX),
            fin_sin_votacion: h.fines_sin_votacion.first().map(|x| x.fecha.clone()),
        };
        anotar(inf, "de los acuses de lectura", comprobar_acuses(reglas, &acuses));
    }

    // Las rondas van seguidas en todo el asunto (D28). La primera ronda que se
    // cierra después del fin del procedimiento escrito es la siguiente a la
    // última que se abrió por escrito, aunque esa se quedara sin cierre.
    let primera_tras_el_fin = fin.map(|f| {
        h.votaciones
            .iter()
            .filter(|v| v.i < f.i)
            .filter_map(ronda_de)
            .max()
            .unwrap_or(0)
            + 1
    });

    // El resultado de cada cierre. (entrada, ronda, resultado) del cierre anterior:
    let mut anterior: Option<(usize, i64, &str)> = None;
    for c in &h.cierres {
        let i = c.i;
        let dice = c.cierre.get("resultado").and_then(Value::as_str).unwrap_or("?");
        let primero_tras_el_fin = fin.is_some_and(|f| c.i > f.i && anterior.is_none_or(|(j, _, _)| j < f.i));
        let fallo = match (primero_tras_el_fin, primera_tras_el_fin, anterior) {
            (true, Some(primera), _) => (c.ronda != primera).then(|| {
                format!(
                    "la ronda {} no es la siguiente a las del procedimiento escrito ({primera})",
                    c.ronda
                )
            }),
            (_, _, None) => (c.ronda != 1).then(|| "la primera ronda no es la 1".to_string()),
            (_, _, Some((_, ronda, resultado))) => (c.ronda != ronda + 1 || resultado != "repetir").then(|| {
                format!(
                    "la ronda {} no sigue a un cierre que mande repetir la votación",
                    c.ronda
                )
            }),
        };
        anterior = Some((i, c.ronda, dice));
        if let Some(m) = fallo {
            inf.fallos.push(format!("cierre {i}: nivel 2: {m}"));
            continue;
        }
        avisar_de_las_delegaciones(inf, reglas, h, &b, c);
        let calculo = match calcular_cierre(reglas, h, &b, c) {
            Ok(calculo) => calculo,
            Err(NoCalculado::YaAnotado) => continue,
            Err(NoCalculado::Fallo(m)) => {
                inf.fallos.push(format!("cierre {i}: nivel 2: {m}"));
                continue;
            }
        };
        let mut distinto = Vec::new();
        if let Some(q) = calculo.quorum {
            let cierre_q = c.cierre.get("quorum");
            let leer_q = |k: &str| cierre_q.and_then(|q| q.get(k));
            if leer_q("base").and_then(Value::as_u64) != Some(q.base)
                || leer_q("asistentes").and_then(Value::as_u64) != Some(q.asistentes)
                || leer_q("cumple").and_then(Value::as_bool) != Some(q.cumple)
            {
                distinto.push(format!(
                    "el quórum es {} de {} y {}se cumple",
                    q.asistentes,
                    q.base,
                    if q.cumple { "" } else { "no " }
                ));
            }
        }
        if let Some(m) = calculo.mayoria {
            let cumple = c
                .cierre
                .get("mayoria")
                .and_then(|m| m.get("cumple"))
                .and_then(Value::as_bool);
            if cumple != Some(m.cumple) {
                distinto.push(format!(
                    "la mayoría {}se alcanza ({} a favor sobre una base de {})",
                    if m.cumple { "" } else { "no " },
                    m.a_favor,
                    m.base
                ));
            }
        }
        let resultado = calculo.resultado.nombre();
        if dice != resultado {
            distinto.push(format!("el resultado es «{resultado}», no «{dice}»"));
        }
        if distinto.is_empty() {
            inf.ok.push(format!(
                "cierre {i}: nivel 2: el resultado «{resultado}» es el que dan las reglas"
            ));
        } else {
            inf.fallos.push(format!(
                "cierre {i}: nivel 2: según las reglas, {}",
                distinto.join("; ")
            ));
        }
    }

    // Quien firma el acta tiene el cargo que piden las reglas para su papel
    // (R9): en el censo de la apertura o, si cita el registro del órgano, en
    // esa posición (D50). Lo segundo lo comprueba el paso 9, con el registro
    // del órgano; sin él, se avisa.
    for f in &h.firmas_acta {
        let m = &f.miembro;
        let i = f.i;
        match reglas.acta.cargo_del_papel(&f.papel) {
            None => {
                let texto = if f.papel == "visa" {
                    format!("{m} firma el acta como quien la visa, y las reglas no piden visto bueno")
                } else {
                    format!("el papel «{}» del acta no existe", f.papel)
                };
                inf.fallos.push(format!("entrada {i} (firma_acta): nivel 2: {texto}"));
            }
            Some(pedido) => {
                let cargo = censo.iter().find(|x| &x.miembro == m).and_then(|x| x.cargo.as_deref());
                if cargo == Some(pedido) {
                    inf.ok.push(format!(
                        "entrada {i} (firma_acta): nivel 2: {m} tiene el cargo que piden las reglas para su papel"
                    ));
                } else if f.cita_el_registro && h.con_registro_organo {
                    inf.ok.push(format!(
                        "entrada {i} (firma_acta): nivel 2: {m} firma como quien la {} con el cargo que tiene en \
                         el registro del órgano (paso 9)",
                        f.papel
                    ));
                } else if f.cita_el_registro {
                    inf.avisos.push(format!(
                        "entrada {i} (firma_acta): {m} firma el acta como quien la {} con el cargo «{pedido}» \
                         del registro del órgano; sin el registro del órgano no se comprueba (D50)",
                        f.papel
                    ));
                } else {
                    inf.fallos.push(format!(
                        "entrada {i} (firma_acta): nivel 2: {m} firma el acta como quien la {} sin el cargo que \
                         piden las reglas («{pedido}»)",
                        f.papel
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use serde_json::json;

    use super::*;

    const JUNTA_A: &str = include_str!("../../../docs/modelo-de-reglas/ejemplos/junta-de-prueba-a.yaml");
    const ASAMBLEA: &str = include_str!("../../../docs/modelo-de-reglas/ejemplos/asamblea-de-prueba.yaml");

    fn apertura(modalidad: &str) -> Value {
        json!({
            "modalidad": modalidad,
            "asunto_detalle": { "tipo_de_asunto": "acuerdo" },
            "censo": [
                { "miembro": "M1", "cargo": "presidencia", "voto": true, "credenciales": [] },
                { "miembro": "M2", "cargo": "secretaria", "voto": true, "credenciales": [] },
                { "miembro": "M3", "cargo": "tesoreria", "voto": true, "credenciales": [] }
            ]
        })
    }

    fn votos(v: &[(&str, &str)]) -> BTreeMap<String, String> {
        v.iter().map(|(m, o)| ((*m).to_string(), (*o).to_string())).collect()
    }

    fn cierre(base: u64, asistentes: u64, cumple_q: bool, cumple_m: bool, resultado: &str) -> Value {
        json!({
            "quorum": { "base": base, "asistentes": asistentes, "cumple": cumple_q },
            "mayoria": { "cumple": cumple_m },
            "resultado": resultado
        })
    }

    fn leido<'a>(i: usize, ronda: i64, c: &'a Value, v: &[(&str, &str)]) -> CierreLeido<'a> {
        CierreLeido {
            i,
            ronda,
            cierre: c,
            votos: votos(v),
            firmaron: v.iter().map(|(m, _)| (*m).to_string()).collect(),
            fecha: "2026-03-07T09:00:00Z".into(),
            fechas_votos: v
                .iter()
                .map(|(m, _)| ((*m).to_string(), "2026-03-06T10:00:00Z".to_string()))
                .collect(),
        }
    }

    fn fechado(i: usize, miembro: &str, fecha: &str) -> Fechado {
        Fechado {
            i,
            miembro: miembro.into(),
            fecha: fecha.into(),
        }
    }

    /// Por escrito: la apertura de cada ronda (entrada 4, 4 + 4, …) con sus plazos de la Junta.
    fn votaciones_escritas<'a>(contenidos: &'a [Value]) -> Vec<AperturaLeida<'a>> {
        contenidos
            .iter()
            .enumerate()
            .map(|(k, contenido)| AperturaLeida {
                i: 4 + 4 * k,
                contenido,
                fecha: contenido["abre"].as_str().unwrap().to_string(),
            })
            .collect()
    }

    fn ronda_escrita(ronda: i64, abre: &str, hasta: &str) -> Value {
        json!({ "ronda": ronda, "abre": abre, "hasta": hasta })
    }

    fn informe(yaml: &str, h: &Hechos<'_>) -> Informe {
        let reglas = votaciones_reglas::cargar(yaml).unwrap();
        let mut inf = Informe::default();
        comprobar(&mut inf, Some(&reglas), h);
        inf
    }

    const V1: &[(&str, &str)] = &[("M1", "a_favor"), ("M2", "a_favor"), ("M3", "en_contra")];

    /// V1 por escrito, con su apertura de votación y el cierre `c` en la entrada 8.
    fn escrito_v1<'a>(a: &'a Value, rondas: &'a [Value], cierres: Vec<CierreLeido<'a>>) -> Hechos<'a> {
        let mut h = Hechos::new(a, "2026-03-02T09:00:00Z".into());
        h.votaciones = votaciones_escritas(rondas);
        h.cierres = cierres;
        h
    }

    #[test]
    fn el_cierre_correcto_pasa() {
        let a = apertura("procedimiento_escrito");
        let rondas = [ronda_escrita(1, "2026-03-05T09:00:00Z", "2026-03-07T09:00:00Z")];
        let c = cierre(3, 3, true, true, "adoptado");
        let inf = informe(JUNTA_A, &escrito_v1(&a, &rondas, vec![leido(8, 1, &c, V1)]));
        assert!(inf.fallos.is_empty(), "{:?}", inf.fallos);
        assert_eq!(
            inf.ok,
            [
                "nivel 2: plazos del procedimiento escrito",
                "cierre 8: nivel 2: el resultado «adoptado» es el que dan las reglas"
            ]
        );
    }

    #[test]
    fn un_resultado_cambiado_se_detecta() {
        let a = apertura("procedimiento_escrito");
        let rondas = [ronda_escrita(1, "2026-03-05T09:00:00Z", "2026-03-07T09:00:00Z")];
        let c = cierre(3, 3, true, false, "rechazado");
        let inf = informe(JUNTA_A, &escrito_v1(&a, &rondas, vec![leido(8, 1, &c, V1)]));
        assert_eq!(
            inf.fallos,
            [
                "cierre 8: nivel 2: según las reglas, la mayoría se alcanza (2 a favor sobre una base de 3); \
                 el resultado es «adoptado», no «rechazado»"
            ]
        );
    }

    #[test]
    fn un_quorum_cambiado_se_detecta() {
        let a = apertura("procedimiento_escrito");
        let rondas = [ronda_escrita(1, "2026-03-05T09:00:00Z", "2026-03-07T09:00:00Z")];
        let c = cierre(3, 3, false, true, "adoptado");
        let inf = informe(JUNTA_A, &escrito_v1(&a, &rondas, vec![leido(8, 1, &c, V1)]));
        assert_eq!(
            inf.fallos,
            ["cierre 8: nivel 2: según las reglas, el quórum es 3 de 3 y se cumple"]
        );
    }

    #[test]
    fn no_se_repite_una_votacion_que_no_empato() {
        let a = apertura("procedimiento_escrito");
        let rondas = [
            ronda_escrita(1, "2026-03-05T09:00:00Z", "2026-03-07T09:00:00Z"),
            ronda_escrita(2, "2026-03-07T10:00:00Z", "2026-03-09T10:00:00Z"),
        ];
        let primera = cierre(3, 3, true, true, "adoptado");
        let segunda = cierre(3, 3, true, false, "rechazado");
        let mut h = escrito_v1(
            &a,
            &rondas,
            vec![
                leido(8, 1, &primera, V1),
                leido(
                    12,
                    2,
                    &segunda,
                    &[("M1", "en_contra"), ("M2", "en_contra"), ("M3", "en_contra")],
                ),
            ],
        );
        h.cierres[1].fecha = "2026-03-09T10:00:00Z".into();
        h.cierres[1].fechas_votos = votos(&[
            ("M1", "2026-03-08T10:00:00Z"),
            ("M2", "2026-03-08T10:00:00Z"),
            ("M3", "2026-03-08T10:00:00Z"),
        ]);
        let inf = informe(JUNTA_A, &h);
        assert_eq!(
            inf.fallos,
            ["cierre 12: nivel 2: la ronda 2 no sigue a un cierre que mande repetir la votación"]
        );
    }

    #[test]
    fn empate_repetido_y_elevado_con_un_conflicto() {
        // V4, configuración A: M3 declara un conflicto en la entrada 1.
        let a = apertura("procedimiento_escrito");
        let rondas = [
            ronda_escrita(1, "2026-03-05T09:00:00Z", "2026-03-07T09:00:00Z"),
            ronda_escrita(2, "2026-03-07T10:00:00Z", "2026-03-09T10:00:00Z"),
        ];
        let empate = [("M1", "a_favor"), ("M2", "en_contra")];
        let primera = cierre(2, 2, true, false, "repetir");
        let segunda = cierre(2, 2, true, false, "elevado");
        let mut h = escrito_v1(
            &a,
            &rondas,
            vec![leido(8, 1, &primera, &empate), leido(12, 2, &segunda, &empate)],
        );
        h.cierres[1].fecha = "2026-03-09T10:00:00Z".into();
        h.cierres[1].fechas_votos = votos(&[("M1", "2026-03-08T10:00:00Z"), ("M2", "2026-03-08T11:00:00Z")]);
        h.conflictos.push(fechado(1, "M3", "2026-03-02T10:00:00Z"));
        let inf = informe(JUNTA_A, &h);
        assert!(inf.fallos.is_empty(), "{:?}", inf.fallos);
        assert_eq!(inf.ok.len(), 3);
    }

    /// La Junta A con `si_no_hay_quorum`: repite una vez la ronda sin quórum (D61).
    fn junta_que_repite_sin_quorum() -> String {
        let de = "      votacion: P2D\n";
        assert_eq!(JUNTA_A.matches(de).count(), 1);
        JUNTA_A.replace(
            de,
            "      votacion: P2D\n    si_no_hay_quorum: { repetir: { veces: 1 } }\n",
        )
    }

    /// Dos rondas por escrito: en la primera vota solo M1, y la segunda cierra con `segunda`.
    fn sin_quorum_y_otra_ronda<'a>(
        a: &'a Value,
        rondas: &'a [Value],
        primera: &'a Value,
        segunda: &'a Value,
        votos_segunda: &[(&str, &str)],
    ) -> Hechos<'a> {
        let mut h = escrito_v1(
            a,
            rondas,
            vec![
                leido(8, 1, primera, &[("M1", "a_favor")]),
                leido(12, 2, segunda, votos_segunda),
            ],
        );
        h.cierres[1].fecha = "2026-03-09T10:00:00Z".into();
        h.cierres[1].fechas_votos = votos_segunda
            .iter()
            .map(|(m, _)| ((*m).to_string(), "2026-03-08T10:00:00Z".to_string()))
            .collect();
        h
    }

    fn dos_rondas_escritas() -> [Value; 2] {
        [
            ronda_escrita(1, "2026-03-05T09:00:00Z", "2026-03-07T09:00:00Z"),
            ronda_escrita(2, "2026-03-07T10:00:00Z", "2026-03-09T10:00:00Z"),
        ]
    }

    #[test]
    fn sin_quorum_se_repite_si_las_reglas_lo_piden() {
        let (a, rondas) = (apertura("procedimiento_escrito"), dos_rondas_escritas());
        let primera = json!({ "quorum": { "base": 3, "asistentes": 1, "cumple": false }, "resultado": "repetir" });
        let segunda = cierre(3, 3, true, true, "adoptado");
        let inf = informe(
            &junta_que_repite_sin_quorum(),
            &sin_quorum_y_otra_ronda(&a, &rondas, &primera, &segunda, V1),
        );
        assert!(inf.fallos.is_empty(), "{:?}", inf.fallos);
        assert!(
            inf.ok
                .iter()
                .any(|m| m == "cierre 8: nivel 2: el resultado «repetir» es el que dan las reglas")
        );
    }

    #[test]
    fn sin_quorum_otra_vez_termina_el_asunto() {
        let (a, rondas) = (apertura("procedimiento_escrito"), dos_rondas_escritas());
        let primera = json!({ "quorum": { "base": 3, "asistentes": 1, "cumple": false }, "resultado": "repetir" });
        let segunda = json!({ "quorum": { "base": 3, "asistentes": 1, "cumple": false }, "resultado": "repetir" });
        let inf = informe(
            &junta_que_repite_sin_quorum(),
            &sin_quorum_y_otra_ronda(&a, &rondas, &primera, &segunda, &[("M2", "a_favor")]),
        );
        assert_eq!(
            inf.fallos,
            ["cierre 12: nivel 2: según las reglas, el resultado es «sin_quorum», no «repetir»"]
        );
    }

    #[test]
    fn sin_la_opcion_no_se_repite_sin_quorum() {
        let (a, rondas) = (apertura("procedimiento_escrito"), dos_rondas_escritas());
        let primera = json!({ "quorum": { "base": 3, "asistentes": 1, "cumple": false }, "resultado": "repetir" });
        let segunda = cierre(3, 3, true, true, "adoptado");
        let inf = informe(JUNTA_A, &sin_quorum_y_otra_ronda(&a, &rondas, &primera, &segunda, V1));
        assert!(
            inf.fallos
                .iter()
                .any(|m| m == "cierre 8: nivel 2: según las reglas, el resultado es «sin_quorum», no «repetir»"),
            "{:?}",
            inf.fallos
        );
    }

    #[test]
    fn la_repeticion_sin_quorum_no_gasta_la_del_empate() {
        // La Junta A repite una vez por empate: la ronda 2 empata tras una
        // repetición por falta de quórum, y se repite otra vez (D61).
        let (a, rondas) = (apertura("procedimiento_escrito"), dos_rondas_escritas());
        let primera = json!({ "quorum": { "base": 3, "asistentes": 1, "cumple": false }, "resultado": "repetir" });
        let segunda = cierre(3, 2, true, false, "repetir");
        let inf = informe(
            &junta_que_repite_sin_quorum(),
            &sin_quorum_y_otra_ronda(
                &a,
                &rondas,
                &primera,
                &segunda,
                &[("M1", "a_favor"), ("M2", "en_contra")],
            ),
        );
        assert!(inf.fallos.is_empty(), "{:?}", inf.fallos);
    }

    #[test]
    fn el_voto_de_un_excluido_se_detecta() {
        let a = apertura("procedimiento_escrito");
        let rondas = [ronda_escrita(1, "2026-03-05T09:00:00Z", "2026-03-07T09:00:00Z")];
        let c = cierre(2, 2, true, true, "adoptado");
        let mut h = escrito_v1(&a, &rondas, vec![leido(8, 1, &c, V1)]);
        h.conflictos.push(fechado(1, "M3", "2026-03-02T10:00:00Z"));
        let inf = informe(JUNTA_A, &h);
        assert_eq!(
            inf.fallos,
            ["cierre 8: nivel 2: vota M3, que está excluido por un conflicto de intereses"]
        );
    }

    #[test]
    fn un_voto_fuera_de_plazo_se_detecta() {
        let a = apertura("procedimiento_escrito");
        let rondas = [ronda_escrita(1, "2026-03-05T09:00:00Z", "2026-03-07T09:00:00Z")];
        let c = cierre(3, 3, true, true, "adoptado");
        let mut h = escrito_v1(&a, &rondas, vec![leido(8, 1, &c, V1)]);
        h.cierres[0].fecha = "2026-03-07T12:00:00Z".into();
        h.cierres[0]
            .fechas_votos
            .insert("M3".into(), "2026-03-07T10:00:00Z".into());
        let inf = informe(JUNTA_A, &h);
        assert_eq!(inf.fallos, ["nivel 2: plazos: M3 vota fuera de plazo en la ronda 1"]);
    }

    // --- La sesión (D23) ---

    const CONVOCATORIA: &str = "c0nv";

    fn de_sesion(i: usize, miembro: &str, fecha: &str) -> ActoDeSesion {
        ActoDeSesion {
            i,
            miembro: miembro.into(),
            convocatoria: CONVOCATORIA.into(),
            en: None,
            fecha: fecha.into(),
            registrado: false,
        }
    }

    /// V2: M2 se opone (2), el procedimiento pasa a sesión (3), M1 convoca (4),
    /// asisten M1 (5) y M2 (6), se abre la votación (7) y se cierra (10).
    fn sesion_v2<'a>(
        a: &'a Value,
        convocatoria: &'a Value,
        apertura_votacion: &'a Value,
        c: &'a Value,
        v: &[(&str, &str)],
    ) -> Hechos<'a> {
        let mut h = Hechos::new(a, "2026-03-02T09:00:00Z".into());
        h.oposiciones.push(fechado(2, "M2", "2026-03-03T10:00:00Z"));
        h.fines.push(FinLeido {
            i: 3,
            efecto: "pasa_a_sesion".into(),
            fecha: "2026-03-03T10:05:00Z".into(),
        });
        h.convocatorias.push(ConvocatoriaDelRegistro {
            i: 4,
            hash: CONVOCATORIA.into(),
            acto: convocatoria,
            fecha: "2026-03-03T11:00:00Z".into(),
        });
        h.asistencias.push(de_sesion(5, "M1", "2026-03-06T18:00:00Z"));
        h.asistencias.push(de_sesion(6, "M2", "2026-03-06T18:01:00Z"));
        h.votaciones.push(AperturaLeida {
            i: 7,
            contenido: apertura_votacion,
            fecha: "2026-03-06T18:10:00Z".into(),
        });
        let mut cierre = leido(10, 1, c, v);
        cierre.fecha = "2026-03-06T18:30:00Z".into();
        h.cierres.push(cierre);
        h
    }

    fn convocatoria(forma: &str) -> Value {
        json!({ "miembro": "M1", "forma": forma, "primera": "2026-03-06T18:00:00Z" })
    }

    fn apertura_en_sesion() -> Value {
        json!({ "ronda": 1, "convocatoria": "primera" })
    }

    const V2: &[(&str, &str)] = &[("M1", "a_favor"), ("M2", "a_favor")];

    #[test]
    fn la_sesion_correcta_pasa() {
        let (a, conv, av) = (
            apertura("procedimiento_escrito"),
            convocatoria("telematica"),
            apertura_en_sesion(),
        );
        let c = cierre(3, 2, true, true, "adoptado");
        let inf = informe(JUNTA_A, &sesion_v2(&a, &conv, &av, &c, V2));
        assert!(inf.fallos.is_empty(), "{:?}", inf.fallos);
        assert_eq!(
            inf.ok,
            [
                "nivel 2: plazos del procedimiento escrito",
                "nivel 2: plazos de la sesión convocada en la entrada 4",
                "cierre 10: nivel 2: el resultado «adoptado» es el que dan las reglas"
            ]
        );
        assert!(inf.avisos.is_empty(), "{:?}", inf.avisos);
    }

    #[test]
    fn vota_quien_no_firmo_su_asistencia() {
        let (a, conv, av) = (
            apertura("procedimiento_escrito"),
            convocatoria("telematica"),
            apertura_en_sesion(),
        );
        let c = cierre(3, 3, true, true, "adoptado");
        let inf = informe(JUNTA_A, &sesion_v2(&a, &conv, &av, &c, V1));
        assert_eq!(
            inf.fallos,
            ["cierre 10: nivel 2: vota M3, que no asiste ni está representado"]
        );
    }

    #[test]
    fn quien_se_retira_antes_de_la_ronda_no_cuenta() {
        let (a, conv, av) = (
            apertura("procedimiento_escrito"),
            convocatoria("telematica"),
            apertura_en_sesion(),
        );
        // M2 se retira antes de abrir la votación: solo queda M1, y 1 de 3 no es quórum.
        let c = cierre(3, 1, false, false, "sin_quorum");
        let mut h = sesion_v2(&a, &conv, &av, &c, &[("M1", "a_favor")]);
        h.asistencias[1].i = 5;
        h.asistencias[0].i = 4;
        h.retiradas.push(de_sesion(6, "M2", "2026-03-06T18:05:00Z"));
        let inf = informe(JUNTA_A, &h);
        assert!(inf.fallos.is_empty(), "{:?}", inf.fallos);
        assert!(
            inf.ok
                .iter()
                .any(|m| m.contains("«sin_quorum» es el que dan las reglas"))
        );
    }

    #[test]
    fn la_asistencia_registrada_no_devuelve_a_quien_firmo_su_retirada() {
        // M3 firma su retirada, y otros registran después su asistencia (D68): no
        // vuelve. La retirada que registran otros sí la deshace otra asistencia.
        let (a, conv, av) = (
            apertura("procedimiento_escrito"),
            convocatoria("presencial"),
            apertura_en_sesion(),
        );
        let registrado = |i, m| ActoDeSesion {
            registrado: true,
            ..de_sesion(i, m, "2026-03-06T18:05:00Z")
        };
        let c = cierre(3, 2, true, true, "adoptado");
        let mut h = sesion_v2(&a, &conv, &av, &c, &[("M1", "a_favor"), ("M2", "a_favor")]);
        h.votaciones[0].i = 9;
        h.asistencias.push(de_sesion(6, "M3", "2026-03-06T18:01:00Z"));
        h.retiradas.push(de_sesion(7, "M3", "2026-03-06T18:02:00Z"));
        h.asistencias.push(registrado(8, "M3"));
        let quorum = |h: &Hechos<'_>| {
            let fallos = informe(JUNTA_A, h).fallos;
            fallos.into_iter().filter(|f| f.contains("quórum")).collect::<Vec<_>>()
        };
        assert!(quorum(&h).is_empty(), "{:?}", quorum(&h));
        h.retiradas[0] = registrado(7, "M3");
        assert_eq!(
            quorum(&h),
            ["cierre 10: nivel 2: según las reglas, el quórum es 3 de 3 y se cumple"]
        );
    }

    #[test]
    fn la_junta_no_admite_la_delegacion() {
        let (a, conv, av) = (
            apertura("procedimiento_escrito"),
            convocatoria("telematica"),
            apertura_en_sesion(),
        );
        let c = cierre(3, 3, true, true, "adoptado");
        let mut h = sesion_v2(&a, &conv, &av, &c, &[("M1", "a_favor"), ("M2", "a_favor")]);
        let mut d = de_sesion(6, "M3", "2026-03-06T17:00:00Z");
        d.en = Some("M1".into());
        h.delegaciones.push(d);
        // La sesión la abren M1 y M2: la delegación de M3 no lo suma al quórum (D70).
        let inf = informe(JUNTA_A, &h);
        assert_eq!(
            inf.fallos,
            ["cierre 10: nivel 2: según las reglas, el quórum es 2 de 3 y se cumple"]
        );
        assert!(
            inf.avisos.contains(
                &"entrada 6 (delegacion): la delegación de M3 en M1 no cuenta en la ronda 1: las reglas no admiten la \
              delegación de voto"
                    .to_string()
            )
        );
    }

    #[test]
    fn una_forma_de_sesion_que_el_organo_no_tiene() {
        let (a, conv, av) = (
            apertura("procedimiento_escrito"),
            convocatoria("presencial"),
            apertura_en_sesion(),
        );
        let c = cierre(3, 2, true, true, "adoptado");
        let inf = informe(JUNTA_A, &sesion_v2(&a, &conv, &av, &c, V2));
        assert_eq!(
            inf.fallos,
            ["nivel 2: plazos: el órgano no se reúne en sesión presencial"]
        );
    }

    #[test]
    fn una_votacion_en_sesion_sin_convocatoria() {
        let (a, conv, av) = (
            apertura("procedimiento_escrito"),
            convocatoria("telematica"),
            apertura_en_sesion(),
        );
        let c = cierre(3, 2, true, true, "adoptado");
        let mut h = sesion_v2(&a, &conv, &av, &c, V2);
        h.convocatorias.clear();
        let inf = informe(JUNTA_A, &h);
        assert_eq!(inf.fallos, ["nivel 2: la ronda 1 se vota en sesión sin convocatoria"]);
    }

    /// Con la oposición hasta cerrar la votación: la ronda 1 por escrito se abre
    /// (1), M2 se opone con la votación abierta (2) y el procedimiento pasa a
    /// sesión (3). La ronda 1 se queda sin cierre, y en sesión se vota la
    /// ronda `ronda_en_sesion`.
    fn sesion_tras_una_ronda_escrita<'a>(
        a: &'a Value,
        conv: &'a Value,
        escrita: &'a Value,
        av: &'a Value,
        c: &'a Value,
        ronda_en_sesion: i64,
    ) -> Hechos<'a> {
        let mut h = sesion_v2(a, conv, av, c, V2);
        h.votaciones.insert(
            0,
            AperturaLeida {
                i: 1,
                contenido: escrita,
                fecha: "2026-03-05T09:00:00Z".into(),
            },
        );
        h.oposiciones[0].fecha = "2026-03-05T10:00:00Z".into();
        h.fines[0].fecha = "2026-03-05T10:05:00Z".into();
        h.cierres[0].ronda = ronda_en_sesion;
        h
    }

    #[test]
    fn la_sesion_sigue_a_una_ronda_escrita_sin_cierre() {
        let yaml = JUNTA_A.replace("plazo: hasta_abrir_votacion", "plazo: hasta_cerrar_votacion");
        let (a, conv) = (apertura("procedimiento_escrito"), convocatoria("telematica"));
        let escrita = ronda_escrita(1, "2026-03-05T09:00:00Z", "2026-03-07T09:00:00Z");
        let av = json!({ "ronda": 2, "convocatoria": "primera" });
        let c = cierre(3, 2, true, true, "adoptado");
        let inf = informe(&yaml, &sesion_tras_una_ronda_escrita(&a, &conv, &escrita, &av, &c, 2));
        assert!(inf.fallos.is_empty(), "{:?}", inf.fallos);
        assert!(
            inf.ok
                .iter()
                .any(|m| m == "cierre 10: nivel 2: el resultado «adoptado» es el que dan las reglas"),
            "{:?}",
            inf.ok
        );
    }

    #[test]
    fn un_empate_en_la_sesion_tras_una_ronda_escrita_se_repite() {
        // La ronda por escrito que deja abierta la oposición (D28) no es una
        // repetición: el empate de la primera ronda en sesión se repite, como
        // dicen las reglas de la Junta A, y no se eleva (D61).
        let yaml = JUNTA_A.replace("plazo: hasta_abrir_votacion", "plazo: hasta_cerrar_votacion");
        let (a, conv) = (apertura("procedimiento_escrito"), convocatoria("telematica"));
        let escrita = ronda_escrita(1, "2026-03-05T09:00:00Z", "2026-03-07T09:00:00Z");
        let av = json!({ "ronda": 2, "convocatoria": "primera" });
        let c = cierre(3, 2, true, false, "repetir");
        let mut h = sesion_tras_una_ronda_escrita(&a, &conv, &escrita, &av, &c, 2);
        h.cierres[0].votos = votos(&[("M1", "a_favor"), ("M2", "en_contra")]);
        let inf = informe(&yaml, &h);
        assert!(inf.fallos.is_empty(), "{:?}", inf.fallos);
    }

    #[test]
    fn la_sesion_no_repite_el_numero_de_una_ronda_escrita() {
        let yaml = JUNTA_A.replace("plazo: hasta_abrir_votacion", "plazo: hasta_cerrar_votacion");
        let (a, conv) = (apertura("procedimiento_escrito"), convocatoria("telematica"));
        let escrita = ronda_escrita(1, "2026-03-05T09:00:00Z", "2026-03-07T09:00:00Z");
        let av = json!({ "ronda": 1, "convocatoria": "primera" });
        let c = cierre(3, 2, true, true, "adoptado");
        let inf = informe(&yaml, &sesion_tras_una_ronda_escrita(&a, &conv, &escrita, &av, &c, 1));
        assert!(
            inf.fallos
                .iter()
                .any(|m| m == "cierre 10: nivel 2: la ronda 1 no es la siguiente a las del procedimiento escrito (2)"),
            "{:?}",
            inf.fallos
        );
    }

    #[test]
    fn la_asamblea_con_delegaciones_en_segunda_convocatoria() {
        // Un asunto que se abre en sesión: S2 delega en S1, y se vota en segunda convocatoria.
        let a = json!({
            "modalidad": "sesion",
            "asunto_detalle": { "tipo_de_asunto": "acuerdo" },
            "censo": [
                { "miembro": "S1", "cargo": "presidencia", "voto": true },
                { "miembro": "S2", "cargo": "secretaria", "voto": true },
                { "miembro": "S3", "voto": true },
                { "miembro": "S4", "voto": true }
            ]
        });
        let conv = json!({
            "miembro": "S1", "forma": "mixta",
            "primera": "2026-06-20T10:00:00Z", "segunda": "2026-06-20T11:00:00Z"
        });
        let av = json!({ "ronda": 1, "convocatoria": "segunda" });
        let c = cierre(4, 2, true, true, "adoptado");
        let mut h = Hechos::new(&a, "2026-05-29T10:00:00Z".into());
        h.convocatorias.push(ConvocatoriaDelRegistro {
            i: 1,
            hash: CONVOCATORIA.into(),
            acto: &conv,
            fecha: "2026-05-30T10:00:00Z".into(),
        });
        let mut d = de_sesion(2, "S2", "2026-06-19T10:00:00Z");
        d.en = Some("S1".into());
        h.delegaciones.push(d);
        h.asistencias.push(de_sesion(3, "S1", "2026-06-20T11:00:00Z"));
        h.votaciones.push(AperturaLeida {
            i: 4,
            contenido: &av,
            fecha: "2026-06-20T11:05:00Z".into(),
        });
        let mut cierre = leido(7, 1, &c, &[("S1", "a_favor"), ("S2", "a_favor")]);
        cierre.fecha = "2026-06-20T11:30:00Z".into();
        h.cierres.push(cierre);
        let inf = informe(ASAMBLEA, &h);
        assert!(inf.fallos.is_empty(), "{:?}", inf.fallos);
        assert!(inf.ok.iter().any(|m| m.contains("«adoptado» es el que dan las reglas")));
    }

    /// Un asunto `dar_cuenta` por escrito, con la oposición de M2: pasa a sesión,
    /// se convoca y quien convocó lo termina sin votación (D46).
    fn dar_cuenta_en_sesion<'a>(a: &'a Value, convocatoria: &'a Value, fin: &'a Value, fecha: &str) -> Hechos<'a> {
        let mut h = Hechos::new(a, "2026-03-02T09:00:00Z".into());
        h.oposiciones.push(fechado(2, "M2", "2026-03-03T10:00:00Z"));
        h.fines.push(FinLeido {
            i: 3,
            efecto: "pasa_a_sesion".into(),
            fecha: "2026-03-03T10:05:00Z".into(),
        });
        h.convocatorias.push(ConvocatoriaDelRegistro {
            i: 4,
            hash: CONVOCATORIA.into(),
            acto: convocatoria,
            fecha: "2026-03-03T11:00:00Z".into(),
        });
        h.asistencias.push(de_sesion(5, "M1", "2026-03-06T18:00:00Z"));
        h.fines_sin_votacion.push(AperturaLeida {
            i: 6,
            contenido: fin,
            fecha: fecha.into(),
        });
        h
    }

    fn apertura_dar_cuenta() -> Value {
        let mut a = apertura("procedimiento_escrito");
        a["asunto_detalle"]["tipo_de_asunto"] = json!("dar_cuenta");
        a
    }

    #[test]
    fn se_da_cuenta_en_sesion_sin_votacion() {
        let (a, conv) = (apertura_dar_cuenta(), convocatoria("telematica"));
        let fin = json!({ "version": "v1", "convocatoria": "primera" });
        let inf = informe(JUNTA_A, &dar_cuenta_en_sesion(&a, &conv, &fin, "2026-03-06T18:20:00Z"));
        assert!(inf.fallos.is_empty(), "{:?}", inf.fallos);
        assert_eq!(
            inf.ok,
            [
                "nivel 2: plazos del procedimiento escrito",
                "nivel 2: plazos de la sesión convocada en la entrada 4"
            ]
        );
    }

    #[test]
    fn se_da_cuenta_antes_de_la_hora_convocada() {
        let (a, conv) = (apertura_dar_cuenta(), convocatoria("telematica"));
        let fin = json!({ "version": "v1", "convocatoria": "primera" });
        let inf = informe(JUNTA_A, &dar_cuenta_en_sesion(&a, &conv, &fin, "2026-03-06T17:50:00Z"));
        assert_eq!(
            inf.fallos,
            ["nivel 2: plazos: el asunto termina sin votación antes de la hora convocada"]
        );
    }

    #[test]
    fn el_fin_en_sesion_dice_su_convocatoria() {
        let (a, conv) = (apertura_dar_cuenta(), convocatoria("telematica"));
        let fin = json!({ "version": "v1" });
        let inf = informe(JUNTA_A, &dar_cuenta_en_sesion(&a, &conv, &fin, "2026-03-06T18:20:00Z"));
        assert_eq!(
            inf.fallos,
            ["nivel 2: el fin sin votación en sesión no dice en qué convocatoria se trata el asunto"]
        );
    }

    #[test]
    fn un_acuerdo_no_termina_sin_votacion_en_sesion() {
        let (a, conv) = (apertura("procedimiento_escrito"), convocatoria("telematica"));
        let fin = json!({ "version": "v1", "convocatoria": "primera" });
        let inf = informe(JUNTA_A, &dar_cuenta_en_sesion(&a, &conv, &fin, "2026-03-06T18:20:00Z"));
        assert_eq!(
            inf.fallos,
            ["nivel 2: plazos: el tipo de asunto «acuerdo» se vota: no puede terminar sin votación"]
        );
    }

    #[test]
    fn sin_convocatoria_no_se_termina_en_sesion() {
        let a = json!({
            "modalidad": "sesion",
            "asunto_detalle": { "tipo_de_asunto": "dar_cuenta" },
            "censo": apertura("sesion")["censo"].clone()
        });
        let fin = json!({ "version": "v1", "convocatoria": "primera" });
        let mut h = Hechos::new(&a, "2026-03-02T09:00:00Z".into());
        h.fines_sin_votacion.push(AperturaLeida {
            i: 2,
            contenido: &fin,
            fecha: "2026-03-06T18:20:00Z".into(),
        });
        let inf = informe(JUNTA_A, &h);
        assert_eq!(
            inf.fallos,
            ["nivel 2: el asunto termina sin votación en sesión sin convocatoria"]
        );
    }

    /// V1 con su cierre en la entrada 8 y estas firmas del acta, desde la 10.
    fn acta_firmada(yaml: &str, firmas: &[(&str, &str)]) -> Informe {
        let a = apertura("procedimiento_escrito");
        let rondas = [ronda_escrita(1, "2026-03-05T09:00:00Z", "2026-03-07T09:00:00Z")];
        let c = cierre(3, 3, true, true, "adoptado");
        let mut h = escrito_v1(&a, &rondas, vec![leido(8, 1, &c, V1)]);
        h.firmas_acta = firmas
            .iter()
            .enumerate()
            .map(|(k, (miembro, papel))| FirmaDelActa {
                i: 10 + k,
                miembro: (*miembro).into(),
                papel: (*papel).into(),
                cita_el_registro: false,
            })
            .collect();
        informe(yaml, &h)
    }

    #[test]
    fn el_acta_la_firman_los_cargos_de_las_reglas() {
        let inf = acta_firmada(JUNTA_A, &[("M2", "levanta"), ("M1", "visa")]);
        assert!(inf.fallos.is_empty(), "{:?}", inf.fallos);
        assert!(inf.ok.contains(
            &"entrada 10 (firma_acta): nivel 2: M2 tiene el cargo que piden las reglas para su papel".to_string()
        ));
    }

    #[test]
    fn otro_cargo_no_levanta_el_acta() {
        let inf = acta_firmada(JUNTA_A, &[("M3", "levanta"), ("M1", "visa")]);
        assert_eq!(
            inf.fallos,
            [
                "entrada 10 (firma_acta): nivel 2: M3 firma el acta como quien la levanta sin el cargo que piden las reglas («secretaria»)"
            ]
        );
    }

    #[test]
    fn quien_levanta_no_visa() {
        let inf = acta_firmada(JUNTA_A, &[("M2", "levanta"), ("M2", "visa")]);
        assert_eq!(
            inf.fallos,
            [
                "entrada 11 (firma_acta): nivel 2: M2 firma el acta como quien la visa sin el cargo que piden las reglas («presidencia»)"
            ]
        );
    }

    /// V1 con el visto bueno de M3, que cita el registro del órgano (D50).
    fn visa_quien_sustituye(con_registro_organo: bool, cita_el_registro: bool) -> Informe {
        let a = apertura("procedimiento_escrito");
        let rondas = [ronda_escrita(1, "2026-03-05T09:00:00Z", "2026-03-07T09:00:00Z")];
        let c = cierre(3, 3, true, true, "adoptado");
        let mut h = escrito_v1(&a, &rondas, vec![leido(8, 1, &c, V1)]);
        h.con_registro_organo = con_registro_organo;
        h.firmas_acta = vec![
            FirmaDelActa {
                i: 10,
                miembro: "M2".into(),
                papel: "levanta".into(),
                cita_el_registro: false,
            },
            FirmaDelActa {
                i: 11,
                miembro: "M3".into(),
                papel: "visa".into(),
                cita_el_registro,
            },
        ];
        informe(JUNTA_A, &h)
    }

    #[test]
    fn quien_sustituye_visa_con_el_registro_del_organo() {
        let inf = visa_quien_sustituye(true, true);
        assert!(inf.fallos.is_empty(), "{:?}", inf.fallos);
        assert!(inf.avisos.iter().all(|a| !a.contains("D50")), "{:?}", inf.avisos);
        assert!(inf.ok.contains(
            &"entrada 11 (firma_acta): nivel 2: M3 firma como quien la visa con el cargo que tiene en el registro del órgano (paso 9)"
                .to_string()
        ));
    }

    #[test]
    fn sin_el_registro_del_organo_la_sustitucion_se_avisa() {
        let inf = visa_quien_sustituye(false, true);
        assert!(inf.fallos.is_empty(), "{:?}", inf.fallos);
        assert!(inf.avisos.contains(
            &"entrada 11 (firma_acta): M3 firma el acta como quien la visa con el cargo «presidencia» del registro del órgano; sin el registro del órgano no se comprueba (D50)"
                .to_string()
        ));
    }

    #[test]
    fn sin_citar_el_registro_no_hay_sustitucion() {
        let inf = visa_quien_sustituye(true, false);
        assert_eq!(
            inf.fallos,
            [
                "entrada 11 (firma_acta): nivel 2: M3 firma el acta como quien la visa sin el cargo que piden las reglas («presidencia»)"
            ]
        );
    }

    #[test]
    fn sin_visto_bueno_en_las_reglas_nadie_visa() {
        let sin_visa = JUNTA_A.replace("  visa: { cargo: presidencia }\n", "");
        assert_ne!(sin_visa, JUNTA_A);
        let inf = acta_firmada(&sin_visa, &[("M2", "levanta"), ("M1", "visa")]);
        assert_eq!(
            inf.fallos,
            [
                "entrada 11 (firma_acta): nivel 2: M1 firma el acta como quien la visa, y las reglas no piden visto bueno"
            ]
        );
    }

    #[test]
    fn un_papel_que_no_existe() {
        let inf = acta_firmada(JUNTA_A, &[("M2", "redacta")]);
        assert_eq!(
            inf.fallos,
            ["entrada 10 (firma_acta): nivel 2: el papel «redacta» del acta no existe"]
        );
    }
}
