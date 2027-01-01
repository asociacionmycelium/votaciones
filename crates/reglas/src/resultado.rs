//! El resultado de una votación según las reglas del órgano: quórum, mayoría y
//! empate (nivel 2 del verificador, D14).
//!
//! El cálculo recibe datos abstractos: el censo, las exclusiones, quién asiste
//! y quién vota qué (D22). No sabe de dónde vienen: si un voto lo firmó quien
//! vota o lo registró un cargo es cosa del registro, no del cálculo. Tampoco
//! supone un tamaño de órgano. El orden y los criterios están en
//! `docs/modelo-de-reglas/README.md`, «Cómo se aplican».

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{
    AsistentesEnProcedimientoEscrito, BaseMayoria, BaseQuorum, CuandoRepetir, OpcionDeVoto, ReglaEmpate, Reglas,
    Terminal, Umbral, UmbralOSinMinimo,
};

// ---------------------------------------------------------------------------
// Entrada
// ---------------------------------------------------------------------------

/// Todo lo que hace falta para calcular el resultado de una ronda de votación.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entrada {
    /// El tipo de asunto, uno de `tipos_de_asunto`.
    pub tipo_de_asunto: String,
    /// Los miembros del órgano en este asunto.
    pub censo: Vec<MiembroDelCenso>,
    /// Los votantes invitados en este asunto, por su seudónimo: no son miembros
    /// del órgano (D72). Van aparte del censo, así que no pueden traer un cargo.
    #[serde(default)]
    pub invitados: BTreeSet<String>,
    /// Quienes han declarado un conflicto de intereses en el asunto.
    #[serde(default)]
    pub excluidos: BTreeSet<String>,
    /// Sesión o procedimiento escrito.
    pub modalidad: Modalidad,
    /// Cuántas veces se ha repetido ya la votación por empate.
    #[serde(default)]
    pub repeticiones_hechas: u32,
    /// Cuántas veces se ha repetido ya la votación por falta de quórum en el
    /// procedimiento escrito (D61). Se cuentan aparte de las del empate.
    #[serde(default)]
    pub repeticiones_sin_quorum: u32,
    /// El voto que cuenta de cada miembro.
    pub votos: BTreeMap<String, OpcionDeVoto>,
}

/// Un miembro del censo, por su seudónimo.
#[derive(Debug, Clone, Deserialize)]
pub struct MiembroDelCenso {
    /// Seudónimo en la instancia.
    pub miembro: String,
    /// Su cargo, si tiene.
    #[serde(default)]
    pub cargo: Option<String>,
    /// Si tiene voto.
    pub voto: bool,
}

/// Cómo se decide.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
pub enum Modalidad {
    /// Por escrito y sin sesión: asiste quien vota, según las reglas.
    ProcedimientoEscrito,
    /// En sesión.
    Sesion {
        /// Primera o segunda convocatoria.
        convocatoria: NumeroDeConvocatoria,
        /// Quienes asisten.
        presentes: BTreeSet<String>,
        /// Las delegaciones de voto.
        #[serde(default)]
        delegaciones: Vec<DelegacionDeVoto>,
    },
}

/// Primera o segunda convocatoria.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumeroDeConvocatoria {
    /// Primera.
    Primera,
    /// Segunda.
    Segunda,
}

/// Un miembro que no asiste delega su voto en otro que sí asiste.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegacionDeVoto {
    /// Quien delega.
    pub de: String,
    /// En quién.
    pub en: String,
}

// ---------------------------------------------------------------------------
// Salida
// ---------------------------------------------------------------------------

/// El quórum calculado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CalculoQuorum {
    /// Cuántos forman la base.
    pub base: u64,
    /// Cuántos de la base asisten.
    pub asistentes: u64,
    /// Si se cumple.
    pub cumple: bool,
}

/// La mayoría calculada, con el recuento ya convertido (el bloqueo cuenta como
/// dicen las reglas).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CalculoMayoria {
    /// Cuántos forman la base.
    pub base: u64,
    /// Votos a favor.
    pub a_favor: u64,
    /// Votos en contra.
    pub en_contra: u64,
    /// Abstenciones.
    pub abstencion: u64,
    /// Si los votos a favor superan el umbral.
    pub cumple: bool,
}

/// Por qué se llega a un resultado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Motivo {
    /// Por la mayoría.
    Mayoria,
    /// Por el voto de calidad de un cargo.
    VotoDeCalidad,
    /// Por la cadena de empate.
    Empate,
    /// Todos los miembros del órgano con voto declararon un conflicto.
    TodosAfectados,
    /// No hubo quórum en una ronda por escrito (D61).
    SinQuorum,
}

/// El resultado de la ronda.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "resultado", rename_all = "snake_case")]
pub enum Resultado {
    /// Se adopta el acuerdo.
    Adoptado {
        /// Por qué.
        motivo: Motivo,
    },
    /// Se rechaza la propuesta.
    Rechazado {
        /// Por qué.
        motivo: Motivo,
    },
    /// No hay quórum: no hay acuerdo.
    SinQuorum,
    /// Se vota otra vez: por empate o por falta de quórum (D61).
    Repetir {
        /// Cuándo.
        cuando: CuandoRepetir,
        /// Por qué: `empate` o `sin_quorum`.
        motivo: Motivo,
    },
    /// El asunto pasa al órgano superior.
    Elevado {
        /// Por qué.
        motivo: Motivo,
    },
}

impl Resultado {
    /// El valor de `resultado` en el cierre del registro.
    pub fn nombre(&self) -> &'static str {
        match self {
            Resultado::Adoptado { .. } => "adoptado",
            Resultado::Rechazado { .. } => "rechazado",
            Resultado::SinQuorum => "sin_quorum",
            Resultado::Repetir { .. } => "repetir",
            Resultado::Elevado { .. } => "elevado",
        }
    }
}

/// Lo que da el cálculo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Calculo {
    /// El quórum. No hay si todos están afectados.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quorum: Option<CalculoQuorum>,
    /// La mayoría. No hay sin quórum.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mayoria: Option<CalculoMayoria>,
    /// El resultado.
    #[serde(flatten)]
    pub resultado: Resultado,
}

/// Una entrada que las reglas no admiten: no hay resultado que calcular.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorCalculo(pub String);

impl fmt::Display for ErrorCalculo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ErrorCalculo {}

fn error<T>(mensaje: impl Into<String>) -> Result<T, ErrorCalculo> {
    Err(ErrorCalculo(mensaje.into()))
}

// ---------------------------------------------------------------------------
// Cálculo
// ---------------------------------------------------------------------------

fn cuenta(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Si `parte` de `total` alcanza el umbral. Con `total` cero, nunca.
fn alcanza(umbral: &Umbral, parte: u64, total: u64) -> bool {
    let comparacion = umbral.fraccion().comparar_proporcion(parte, total);
    match umbral {
        Umbral::MasDe(_) => comparacion == Some(Ordering::Greater),
        Umbral::AlMenos(_) => matches!(comparacion, Some(Ordering::Greater | Ordering::Equal)),
    }
}

fn terminal(t: Terminal, motivo: Motivo) -> Resultado {
    match t {
        Terminal::Elevar => Resultado::Elevado { motivo },
        Terminal::Rechazar => Resultado::Rechazado { motivo },
    }
}

/// Calcula el quórum, la mayoría y el resultado de una ronda.
///
/// Devuelve un error si la entrada no la admiten las reglas: un voto de quien
/// no puede votar, una delegación no permitida, una modalidad que el órgano
/// no tiene… Son los casos en que alguien intenta colar algo.
pub fn calcular(reglas: &Reglas, e: &Entrada) -> Result<Calculo, ErrorCalculo> {
    let Some(tipo) = reglas.tipos_de_asunto.get(&e.tipo_de_asunto) else {
        return error(format!(
            "el tipo de asunto «{}» no está en las reglas",
            e.tipo_de_asunto
        ));
    };
    if !tipo.se_vota {
        return error(format!("el tipo de asunto «{}» no se vota", e.tipo_de_asunto));
    }

    // El censo
    let mut censo: BTreeMap<&str, &MiembroDelCenso> = BTreeMap::new();
    for m in &e.censo {
        if censo.insert(m.miembro.as_str(), m).is_some() {
            return error(format!("{} está dos veces en el censo", m.miembro));
        }
    }
    let con_voto: BTreeSet<&str> = censo.values().filter(|m| m.voto).map(|m| m.miembro.as_str()).collect();
    if con_voto.is_empty() {
        return error("el censo no tiene miembros con voto");
    }

    // Los invitados cuentan como un miembro con voto y sin cargo (D72). El censo
    // del órgano se queda aparte: lo usan las delegaciones y «todos afectados».
    comprobar_invitados(reglas, &censo, e)?;
    let invitados: Vec<MiembroDelCenso> = e
        .invitados
        .iter()
        .map(|i| MiembroDelCenso {
            miembro: i.clone(),
            cargo: None,
            voto: true,
        })
        .collect();
    let del_organo = censo;
    let del_organo_con_voto = con_voto;
    let mut censo = del_organo.clone();
    censo.extend(invitados.iter().map(|m| (m.miembro.as_str(), m)));
    let mut con_voto = del_organo_con_voto.clone();
    con_voto.extend(e.invitados.iter().map(String::as_str));

    if let Some(x) = e.excluidos.iter().find(|x| !censo.contains_key(x.as_str())) {
        return error(format!("{x} declara un conflicto y no está en el censo"));
    }
    let conflicto = &reglas.conflicto_de_intereses;
    let excluido_de_votar = |m: &str| conflicto.excluye_de.iter().any(|x| x == "votacion") && e.excluidos.contains(m);

    // La modalidad. En sesión asisten los presentes y los representados.
    let asistentes_en_sesion: Option<BTreeSet<&str>> = match &e.modalidad {
        Modalidad::ProcedimientoEscrito => {
            if !reglas.modalidades.procedimiento_escrito.permitido {
                return error("el órgano no admite el procedimiento escrito");
            }
            if tipo.admite_procedimiento_escrito == Some(false) {
                return error(format!(
                    "el tipo de asunto «{}» no admite el procedimiento escrito",
                    e.tipo_de_asunto
                ));
            }
            None
        }
        Modalidad::Sesion {
            convocatoria,
            presentes,
            delegaciones,
        } => {
            if reglas.modalidades.sesion.is_empty() {
                return error("el órgano no se reúne en sesión");
            }
            if *convocatoria == NumeroDeConvocatoria::Segunda && reglas.quorum.en_segunda_convocatoria.is_none() {
                return error("el órgano no tiene segunda convocatoria");
            }
            if let Some(p) = presentes.iter().find(|p| !censo.contains_key(p.as_str())) {
                return error(format!("{p} asiste y no está en el censo"));
            }
            let mut asistentes: BTreeSet<&str> = presentes.iter().map(String::as_str).collect();
            comprobar_delegaciones(reglas, &del_organo, presentes, delegaciones)?;
            asistentes.extend(delegaciones.iter().map(|d| d.de.as_str()));
            Some(asistentes)
        }
    };

    // Los votos
    for (m, opcion) in &e.votos {
        let Some(miembro) = censo.get(m.as_str()) else {
            return error(format!("vota {m}, que no está en el censo"));
        };
        if !miembro.voto {
            return error(format!("vota {m}, que no tiene voto"));
        }
        if excluido_de_votar(m) {
            return error(format!("vota {m}, que está excluido por un conflicto de intereses"));
        }
        if !reglas.voto.opciones.contains(opcion) {
            return error(format!("{m} vota una opción que las reglas no tienen"));
        }
        if asistentes_en_sesion.as_ref().is_some_and(|a| !a.contains(m.as_str())) {
            return error(format!("vota {m}, que no asiste ni está representado"));
        }
    }

    // Las repeticiones por empate
    let cadena: &[ReglaEmpate] = tipo.empate.as_deref().unwrap_or(&reglas.empate);
    let repeticiones_posibles: u32 = cadena
        .iter()
        .map(|r| match r {
            ReglaEmpate::Repetir { veces, .. } => *veces,
            _ => 0,
        })
        .fold(0, u32::saturating_add);
    if e.repeticiones_hechas > repeticiones_posibles {
        return error(format!(
            "{} repeticiones por empate, y las reglas permiten {repeticiones_posibles}",
            e.repeticiones_hechas
        ));
    }
    // Las repeticiones por falta de quórum (D61). Se cuentan en todo el asunto:
    // también en una sesión que sigue a un procedimiento escrito.
    let repeticiones_sin_quorum_posibles = reglas
        .modalidades
        .procedimiento_escrito
        .si_no_hay_quorum
        .as_ref()
        .map_or(0, |s| s.repetir.veces);
    if e.repeticiones_sin_quorum > repeticiones_sin_quorum_posibles {
        return error(format!(
            "{} repeticiones por falta de quórum, y las reglas permiten {repeticiones_sin_quorum_posibles}",
            e.repeticiones_sin_quorum
        ));
    }

    // Todos afectados: no hay votación. Solo cuentan los miembros del órgano: un
    // invitado decide con ellos, no en su lugar (D73).
    if del_organo_con_voto.iter().all(|m| e.excluidos.contains(*m)) {
        return Ok(Calculo {
            quorum: None,
            mayoria: None,
            resultado: terminal(conflicto.si_todos_afectados, Motivo::TodosAfectados),
        });
    }

    // El bloqueo cuenta como dicen las reglas
    let mut votos: BTreeMap<&str, OpcionDeVoto> = BTreeMap::new();
    for (m, opcion) in &e.votos {
        let opcion = match (opcion, reglas.voto.bloqueo_cuenta_como) {
            (OpcionDeVoto::Bloqueo, Some(como @ (OpcionDeVoto::EnContra | OpcionDeVoto::Abstencion))) => como,
            (OpcionDeVoto::Bloqueo, _) => return error("las reglas no dicen cómo cuenta el bloqueo"),
            (otra, _) => *otra,
        };
        votos.insert(m.as_str(), opcion);
    }

    // Quórum
    let fuera_del_quorum = |m: &str| !conflicto.cuenta_para_quorum && e.excluidos.contains(m);
    let base_quorum: BTreeSet<&str> = match reglas.quorum.base {
        BaseQuorum::Miembros => censo.keys().copied().collect(),
        BaseQuorum::MiembrosConVoto => con_voto.clone(),
    }
    .into_iter()
    .filter(|m| !fuera_del_quorum(m))
    .collect();
    let asistentes: BTreeSet<&str> = match asistentes_en_sesion {
        Some(a) => a,
        None => {
            let Some(quien) = reglas.quorum.asistentes_en_procedimiento_escrito else {
                return error("las reglas no dicen quién asiste en el procedimiento escrito");
            };
            votos
                .iter()
                .filter(|(_, o)| {
                    quien == AsistentesEnProcedimientoEscrito::EmitenVotoIncluidaAbstencion
                        || matches!(o, OpcionDeVoto::AFavor | OpcionDeVoto::EnContra)
                })
                .map(|(m, _)| *m)
                .collect()
        }
    };
    let asistentes_quorum = cuenta(asistentes.intersection(&base_quorum).count());
    let umbral_quorum = match (&e.modalidad, &reglas.quorum.en_segunda_convocatoria) {
        (
            Modalidad::Sesion {
                convocatoria: NumeroDeConvocatoria::Segunda,
                ..
            },
            Some(segunda),
        ) => segunda,
        _ => &reglas.quorum.minimo,
    };
    let base_q = cuenta(base_quorum.len());
    let cumple_quorum = match umbral_quorum {
        UmbralOSinMinimo::SinMinimo(_) => true,
        UmbralOSinMinimo::Umbral(u) => {
            alcanza(u, asistentes_quorum, base_q)
                && asistentes_quorum >= u64::from(reglas.quorum.minimo_de_personas.unwrap_or(0))
        }
    };
    let quorum = CalculoQuorum {
        base: base_q,
        asistentes: asistentes_quorum,
        cumple: cumple_quorum,
    };
    if !cumple_quorum {
        // Por escrito, se repite si las reglas lo piden y quedan repeticiones (D61).
        let repite = matches!(e.modalidad, Modalidad::ProcedimientoEscrito)
            && e.repeticiones_sin_quorum < repeticiones_sin_quorum_posibles;
        return Ok(Calculo {
            quorum: Some(quorum),
            mayoria: None,
            resultado: if repite {
                Resultado::Repetir {
                    cuando: CuandoRepetir::MismoProcedimiento,
                    motivo: Motivo::SinQuorum,
                }
            } else {
                Resultado::SinQuorum
            },
        });
    }

    // Mayoría
    let mayoria = tipo.mayoria.as_ref().unwrap_or(&reglas.mayoria);
    let fuera_de_la_mayoria = |m: &str| !conflicto.cuenta_para_mayoria && e.excluidos.contains(m);
    let votos: BTreeMap<&str, OpcionDeVoto> = votos.into_iter().filter(|(m, _)| !fuera_de_la_mayoria(m)).collect();
    let contar = |o: OpcionDeVoto| cuenta(votos.values().filter(|v| **v == o).count());
    let (a_favor, en_contra, abstencion) = (
        contar(OpcionDeVoto::AFavor),
        contar(OpcionDeVoto::EnContra),
        contar(OpcionDeVoto::Abstencion),
    );
    let con_voto_en_la_mayoria = |m: &str| con_voto.contains(m) && !fuera_de_la_mayoria(m);
    let base_mayoria = match mayoria.base {
        BaseMayoria::VotosAFavorYEnContra => a_favor + en_contra,
        BaseMayoria::VotosEmitidos => a_favor + en_contra + abstencion,
        BaseMayoria::Asistentes => cuenta(asistentes.iter().filter(|m| con_voto_en_la_mayoria(m)).count()),
        BaseMayoria::MiembrosConVoto => cuenta(con_voto.iter().filter(|m| con_voto_en_la_mayoria(m)).count()),
    };
    let cumple_mayoria = alcanza(&mayoria.minimo, a_favor, base_mayoria);
    let calculo_mayoria = Some(CalculoMayoria {
        base: base_mayoria,
        a_favor,
        en_contra,
        abstencion,
        cumple: cumple_mayoria,
    });
    let con = |resultado| {
        Ok(Calculo {
            quorum: Some(quorum),
            mayoria: calculo_mayoria,
            resultado,
        })
    };
    if cumple_mayoria {
        return con(Resultado::Adoptado {
            motivo: Motivo::Mayoria,
        });
    }
    if a_favor != en_contra || a_favor == 0 {
        return con(Resultado::Rechazado {
            motivo: Motivo::Mayoria,
        });
    }

    // Empate
    let mut restantes = e.repeticiones_hechas;
    for regla in cadena {
        match regla {
            ReglaEmpate::Repetir { veces, cuando } => {
                if restantes < *veces {
                    return con(Resultado::Repetir {
                        cuando: *cuando,
                        motivo: Motivo::Empate,
                    });
                }
                restantes -= veces;
            }
            ReglaEmpate::VotoDeCalidad(cargo) => {
                let voto_del_cargo = censo
                    .values()
                    .filter(|m| m.cargo.as_deref() == Some(cargo.cargo.as_str()))
                    .find_map(|m| votos.get(m.miembro.as_str()));
                match voto_del_cargo {
                    Some(OpcionDeVoto::AFavor) => {
                        return con(Resultado::Adoptado {
                            motivo: Motivo::VotoDeCalidad,
                        });
                    }
                    Some(OpcionDeVoto::EnContra) => {
                        return con(Resultado::Rechazado {
                            motivo: Motivo::VotoDeCalidad,
                        });
                    }
                    // Se abstuvo, no votó o está excluido: no se puede aplicar.
                    _ => {}
                }
            }
            ReglaEmpate::Elevar => return con(terminal(Terminal::Elevar, Motivo::Empate)),
            ReglaEmpate::Rechazar => return con(terminal(Terminal::Rechazar, Motivo::Empate)),
        }
    }
    error("la cadena de empate no termina con una decisión")
}

/// Las reglas admiten a los invitados del asunto (R20, D72).
fn comprobar_invitados(
    reglas: &Reglas,
    censo: &BTreeMap<&str, &MiembroDelCenso>,
    e: &Entrada,
) -> Result<(), ErrorCalculo> {
    if e.invitados.is_empty() {
        return Ok(());
    }
    let Some(r20) = &reglas.invitados else {
        return error("el órgano no admite votantes invitados");
    };
    if !r20.tipos_de_asunto.contains(&e.tipo_de_asunto) {
        return error(format!(
            "el tipo de asunto «{}» no admite votantes invitados",
            e.tipo_de_asunto
        ));
    }
    if cuenta(e.invitados.len()) > u64::from(r20.maximo) {
        return error(format!(
            "{} votantes invitados, y las reglas permiten {}",
            e.invitados.len(),
            r20.maximo
        ));
    }
    if let Some(i) = e.invitados.iter().find(|i| censo.contains_key(i.as_str())) {
        return error(format!("{i} es votante invitado y está en el censo"));
    }
    Ok(())
}

/// Las delegaciones tienen que cumplir R8. El censo es el del órgano: un
/// invitado ni delega ni recibe delegaciones (D72).
fn comprobar_delegaciones(
    reglas: &Reglas,
    censo: &BTreeMap<&str, &MiembroDelCenso>,
    presentes: &BTreeSet<String>,
    delegaciones: &[DelegacionDeVoto],
) -> Result<(), ErrorCalculo> {
    if delegaciones.is_empty() {
        return Ok(());
    }
    let r8 = &reglas.delegacion;
    if !r8.permitida {
        return error("el órgano no admite la delegación de voto");
    }
    let mut delegan: BTreeSet<&str> = BTreeSet::new();
    let mut recibidas: BTreeMap<&str, u32> = BTreeMap::new();
    for d in delegaciones {
        if !censo.get(d.de.as_str()).is_some_and(|m| m.voto) {
            return error(format!("delega {}, que no tiene voto en el censo", d.de));
        }
        if presentes.contains(&d.de) {
            return error(format!("delega {}, que asiste", d.de));
        }
        if !delegan.insert(d.de.as_str()) {
            return error(format!("{} delega dos veces", d.de));
        }
        if !presentes.contains(&d.en) {
            return error(format!("{} delega en {}, que no asiste", d.de, d.en));
        }
        let puede_recibir = match r8.en.as_deref() {
            Some("miembros_con_voto") => censo.get(d.en.as_str()).is_some_and(|m| m.voto),
            Some("cualquier_miembro") => censo.contains_key(d.en.as_str()),
            _ => false,
        };
        if !puede_recibir {
            return error(format!(
                "{} delega en {}, que no puede recibir la delegación",
                d.de, d.en
            ));
        }
        let n = recibidas.entry(d.en.as_str()).or_default();
        *n += 1;
        if r8.maximo_por_persona.is_some_and(|max| *n > max) {
            return error(format!("{} recibe más delegaciones de las permitidas", d.en));
        }
    }
    Ok(())
}
