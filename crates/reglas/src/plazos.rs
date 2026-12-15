//! Los plazos de un asunto según las reglas del órgano (nivel 2 del
//! verificador, D14): la deliberación y la votación mínimas del procedimiento
//! escrito, la oposición y su efecto, y la convocatoria de una sesión.
//!
//! Como el cálculo del resultado (D22), recibe datos abstractos: quién hace
//! cada cosa y cuándo. No sabe de dónde vienen. El orden y los criterios están
//! en `docs/modelo-de-reglas/README.md`, «Plazos».

use serde::{Deserialize, Serialize};

use crate::{
    Convocante, EfectoOposicion, FormaDeSesion, MiembroDelCenso, NumeroDeConvocatoria, PlazoOposicion, QuienSeOpone,
    Reglas, TipoDeAsunto, duracion_segundos, fecha_unix,
};

// ---------------------------------------------------------------------------
// Entrada
// ---------------------------------------------------------------------------

/// Quién hace algo y cuándo.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActoFechado {
    /// Seudónimo en la instancia.
    pub miembro: String,
    /// Fecha RFC 3339 en UTC.
    pub fecha: String,
}

/// Una ronda de votación del procedimiento escrito.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VotacionEscrita {
    /// Cuándo se abre.
    pub apertura: String,
    /// Hasta cuándo se puede votar.
    pub hasta: String,
    /// Los votos que se cuentan.
    #[serde(default)]
    pub votos: Vec<ActoFechado>,
    /// Cuándo se cierra, si ya se cerró.
    #[serde(default)]
    pub cierre: Option<String>,
}

/// El fin del procedimiento escrito por la oposición.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinPorOposicion {
    /// Cuándo.
    pub fecha: String,
    /// Qué pasa con el asunto.
    pub efecto: EfectoOposicion,
}

/// Un asunto por procedimiento escrito, con lo que ha pasado hasta ahora.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcedimientoEscritoLeido {
    /// El tipo de asunto, uno de `tipos_de_asunto`.
    pub tipo_de_asunto: String,
    /// Los miembros del órgano en este asunto.
    pub censo: Vec<MiembroDelCenso>,
    /// Cuándo se abre el asunto: empieza la deliberación.
    pub apertura: String,
    /// Las declaraciones de conflicto de intereses.
    #[serde(default)]
    pub conflictos: Vec<ActoFechado>,
    /// Las oposiciones al procedimiento escrito.
    #[serde(default)]
    pub oposiciones: Vec<ActoFechado>,
    /// Las rondas de votación, en orden.
    #[serde(default)]
    pub votaciones: Vec<VotacionEscrita>,
    /// El fin por oposición, si lo hay.
    #[serde(default)]
    pub fin: Option<FinPorOposicion>,
    /// Cuándo termina sin votación un asunto que no se vota (D46), si termina
    /// así por escrito.
    #[serde(default)]
    pub fin_sin_votacion: Option<String>,
}

/// La convocatoria de una sesión.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConvocatoriaLeida {
    /// Cuándo se convoca.
    pub fecha: String,
    /// El cargo de quien convoca, si tiene.
    #[serde(default)]
    pub cargo: Option<String>,
    /// La forma de la sesión.
    pub forma: FormaDeSesion,
    /// La fecha de la primera convocatoria.
    pub primera: String,
    /// La de la segunda, si la hay.
    #[serde(default)]
    pub segunda: Option<String>,
}

/// Una ronda de votación en sesión.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VotacionEnSesion {
    /// El número de la ronda en el asunto. Si no se da, el orden en la sesión.
    #[serde(default)]
    pub ronda: Option<u32>,
    /// En qué convocatoria se vota.
    pub convocatoria: NumeroDeConvocatoria,
    /// Cuándo se abre.
    pub apertura: String,
}

/// El fin sin votación de un asunto en sesión (D46).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinSinVotacionEnSesion {
    /// En qué convocatoria se trata el asunto.
    pub convocatoria: NumeroDeConvocatoria,
    /// Cuándo termina.
    pub fecha: String,
}

/// Un asunto en sesión.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SesionLeida {
    /// El tipo de asunto, uno de `tipos_de_asunto`.
    pub tipo_de_asunto: String,
    /// La convocatoria.
    pub convocatoria: ConvocatoriaLeida,
    /// Las asistencias.
    #[serde(default)]
    pub asistencias: Vec<ActoFechado>,
    /// Las rondas de votación, en orden.
    #[serde(default)]
    pub votaciones: Vec<VotacionEnSesion>,
    /// El fin sin votación, si el asunto no se vota (D46).
    #[serde(default)]
    pub fin_sin_votacion: Option<FinSinVotacionEnSesion>,
}

/// Los acuses de lectura de un asunto que no se vota (D59).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcusesLeidos {
    /// El tipo de asunto, uno de `tipos_de_asunto`.
    pub tipo_de_asunto: String,
    /// Los acuses válidos según el nivel 1.
    #[serde(default)]
    pub acuses: Vec<ActoFechado>,
    /// Cuándo termina sin votación, si ya terminó, por escrito o en sesión.
    #[serde(default)]
    pub fin_sin_votacion: Option<String>,
}

// ---------------------------------------------------------------------------
// Salida
// ---------------------------------------------------------------------------

/// Lo que no cumple los plazos de las reglas (errores) y lo que no se puede
/// comprobar (avisos).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Comprobacion {
    /// Lo que las reglas no admiten.
    pub errores: Vec<String>,
    /// Lo que no se comprueba.
    pub avisos: Vec<String>,
}

// ---------------------------------------------------------------------------
// Comprobación
// ---------------------------------------------------------------------------

/// Lee una fecha y anota el error si no vale.
fn leer_fecha(c: &mut Comprobacion, texto: &str) -> Option<i64> {
    let f = fecha_unix(texto);
    if f.is_none() {
        c.errores.push(format!("la fecha «{texto}» no es RFC 3339 en UTC"));
    }
    f
}

/// Lee una duración de las reglas y anota el error si no vale.
fn leer_duracion(c: &mut Comprobacion, texto: &str) -> Option<i64> {
    let d = duracion_segundos(texto);
    if d.is_none() {
        c.errores
            .push(format!("la duración «{texto}» de las reglas no se puede leer"));
    }
    d
}

fn tipo<'r>(reglas: &'r Reglas, id: &str, c: &mut Comprobacion) -> Option<&'r TipoDeAsunto> {
    let t = reglas.tipos_de_asunto.get(id);
    if t.is_none() {
        c.errores
            .push(format!("el tipo de asunto «{id}» no está en las reglas"));
    }
    t
}

/// Un tipo de asunto que no se vota no abre votaciones, y uno que se vota no
/// termina sin votación (D46).
fn se_vota_o_no(c: &mut Comprobacion, t: &TipoDeAsunto, id: &str, votaciones: bool, fin_sin_votacion: bool) {
    if !t.se_vota && votaciones {
        c.errores.push(format!(
            "el tipo de asunto «{id}» no se vota: no se abre ninguna votación"
        ));
    }
    if t.se_vota && fin_sin_votacion {
        c.errores.push(format!(
            "el tipo de asunto «{id}» se vota: no puede terminar sin votación"
        ));
    }
}

fn nombre_forma(f: FormaDeSesion) -> &'static str {
    match f {
        FormaDeSesion::Presencial => "presencial",
        FormaDeSesion::Telematica => "telematica",
        FormaDeSesion::Mixta => "mixta",
    }
}

fn nombre_efecto(e: EfectoOposicion) -> &'static str {
    match e {
        EfectoOposicion::PasaASesion => "pasa_a_sesion",
        EfectoOposicion::Decae => "decae",
    }
}

/// Comprueba los plazos de un asunto por procedimiento escrito.
pub fn comprobar_procedimiento_escrito(reglas: &Reglas, e: &ProcedimientoEscritoLeido) -> Comprobacion {
    let mut c = Comprobacion::default();
    let Some(t) = tipo(reglas, &e.tipo_de_asunto, &mut c) else {
        return c;
    };
    let escrito = &reglas.modalidades.procedimiento_escrito;
    if !escrito.permitido {
        c.errores.push("el órgano no admite el procedimiento escrito".into());
        return c;
    }
    if t.admite_procedimiento_escrito == Some(false) {
        c.errores.push(format!(
            "el tipo de asunto «{}» no admite el procedimiento escrito",
            e.tipo_de_asunto
        ));
        return c;
    }
    let Some(apertura) = leer_fecha(&mut c, &e.apertura) else {
        return c;
    };

    // Las rondas, con sus fechas leídas: (apertura, hasta, cierre).
    let mut rondas: Vec<(i64, i64, Option<i64>)> = Vec::new();
    for v in &e.votaciones {
        let (Some(a), Some(h)) = (leer_fecha(&mut c, &v.apertura), leer_fecha(&mut c, &v.hasta)) else {
            return c;
        };
        let cierre = match &v.cierre {
            Some(x) => match leer_fecha(&mut c, x) {
                Some(f) => Some(f),
                None => return c,
            },
            None => None,
        };
        rondas.push((a, h, cierre));
    }
    let fin = match &e.fin {
        Some(f) => match leer_fecha(&mut c, &f.fecha) {
            Some(x) => Some((x, f.efecto)),
            None => return c,
        },
        None => None,
    };
    let fin_sin_votacion = match &e.fin_sin_votacion {
        Some(f) => match leer_fecha(&mut c, f) {
            Some(x) => Some(x),
            None => return c,
        },
        None => None,
    };
    se_vota_o_no(
        &mut c,
        t,
        &e.tipo_de_asunto,
        !rondas.is_empty(),
        fin_sin_votacion.is_some(),
    );
    if fin.is_some() && fin_sin_votacion.is_some() {
        c.errores
            .push("el procedimiento escrito termina sin votación y por oposición".into());
    }

    // La deliberación mínima y la duración de cada ronda
    if let Some(minimos) = &escrito.plazos_minimos {
        let (Some(deliberacion), Some(votacion)) = (
            leer_duracion(&mut c, &minimos.deliberacion),
            leer_duracion(&mut c, &minimos.votacion),
        ) else {
            return c;
        };
        if let Some((a, _, _)) = rondas.first()
            && *a - apertura < deliberacion
        {
            c.errores.push(format!(
                "la votación se abre antes de que acabe la deliberación mínima ({})",
                minimos.deliberacion
            ));
        }
        if fin_sin_votacion.is_some_and(|f| f - apertura < deliberacion) {
            c.errores.push(format!(
                "el asunto termina sin votación antes de que acabe la deliberación mínima ({})",
                minimos.deliberacion
            ));
        }
        for (n, (a, h, _)) in rondas.iter().enumerate() {
            if *h - *a < votacion {
                c.errores.push(format!(
                    "la votación de la ronda {} dura menos que el mínimo ({})",
                    n + 1,
                    minimos.votacion
                ));
            }
        }
    }
    for (n, (a, h, cierre)) in rondas.iter().enumerate() {
        let ronda = n + 1;
        if n > 0 && rondas[n - 1].2.is_none_or(|anterior| *a < anterior) {
            c.errores
                .push(format!("la ronda {ronda} se abre antes de cerrar la anterior"));
        }
        if cierre.is_some_and(|x| x < *h) {
            c.errores.push(format!("la ronda {ronda} se cierra antes de su plazo"));
        }
        for v in &e.votaciones[n].votos {
            if let Some(f) = leer_fecha(&mut c, &v.fecha)
                && (f < *a || f > *h)
            {
                c.errores
                    .push(format!("{} vota fuera de plazo en la ronda {ronda}", v.miembro));
            }
        }
    }

    // La oposición
    let Some(oposicion) = &escrito.oposicion else {
        if let Some(o) = e.oposiciones.first() {
            c.errores
                .push(format!("se opone {}, y las reglas no prevén la oposición", o.miembro));
        }
        if fin.is_some() {
            c.errores
                .push("el procedimiento escrito termina por oposición, y las reglas no la prevén".into());
        }
        return c;
    };
    // Hasta cuándo se puede oponer: abrir la primera ronda o cerrar la última.
    // Sin votación, con los dos plazos, hasta el fin (D46).
    let limite = match (fin_sin_votacion, oposicion.plazo) {
        (Some(f), _) => Some(f),
        (None, PlazoOposicion::HastaAbrirVotacion) => rondas.first().map(|(a, _, _)| *a),
        (None, PlazoOposicion::HastaCerrarVotacion) => rondas.last().and_then(|(_, _, x)| *x),
    };
    let mut en_plazo = 0u32;
    for o in &e.oposiciones {
        let Some(f) = leer_fecha(&mut c, &o.fecha) else {
            continue;
        };
        let miembro = e.censo.iter().find(|m| m.miembro == o.miembro);
        let con_conflicto = e
            .conflictos
            .iter()
            .any(|x| x.miembro == o.miembro && fecha_unix(&x.fecha).is_some_and(|fx| fx <= f));
        let puede = match (miembro, oposicion.quien) {
            (None, _) => false,
            (Some(_), QuienSeOpone::CualquierMiembro) => true,
            (Some(m), QuienSeOpone::MiembrosConVoto) => m.voto,
            (Some(m), QuienSeOpone::MiembrosConVotoEnElAsunto) => m.voto && !con_conflicto,
        };
        if !puede {
            c.errores.push(format!("se opone {}, que no puede oponerse", o.miembro));
        } else if f < apertura || limite.is_some_and(|x| f > x) {
            c.errores.push(format!("{} se opone fuera de plazo", o.miembro));
        } else {
            en_plazo += 1;
        }
    }
    let basta = en_plazo >= oposicion.minimo;
    let efecto = nombre_efecto(oposicion.efecto);
    if basta {
        match oposicion.plazo {
            PlazoOposicion::HastaAbrirVotacion if !rondas.is_empty() => c.errores.push(format!(
                "las oposiciones en plazo ({en_plazo}) llegan al mínimo ({}): no se puede abrir la votación",
                oposicion.minimo
            )),
            PlazoOposicion::HastaCerrarVotacion if rondas.iter().any(|(_, _, x)| x.is_some()) => {
                c.errores.push(format!(
                    "las oposiciones en plazo ({en_plazo}) llegan al mínimo ({}): la votación no puede cerrarse con un resultado",
                    oposicion.minimo
                ));
            }
            _ => {}
        }
        if fin_sin_votacion.is_some() {
            c.errores.push(format!(
                "las oposiciones en plazo ({en_plazo}) llegan al mínimo ({}): el procedimiento escrito no puede terminar sin votación",
                oposicion.minimo
            ));
        }
        if let Some((_, dice)) = fin
            && dice != oposicion.efecto
        {
            c.errores.push(format!(
                "con la oposición, el procedimiento escrito termina con «{efecto}», no con «{}»",
                nombre_efecto(dice)
            ));
        }
    } else if fin.is_some() {
        c.errores.push(format!(
            "el procedimiento escrito termina por oposición, y las oposiciones en plazo ({en_plazo}) no llegan al mínimo ({})",
            oposicion.minimo
        ));
    }
    c
}

/// Comprueba los acuses de lectura (D59): el tipo de asunto los pide, y
/// ninguno es posterior al fin sin votación.
pub fn comprobar_acuses(reglas: &Reglas, a: &AcusesLeidos) -> Comprobacion {
    let mut c = Comprobacion::default();
    if a.acuses.is_empty() {
        return c;
    }
    let Some(t) = tipo(reglas, &a.tipo_de_asunto, &mut c) else {
        return c;
    };
    if !t.acuse {
        c.errores.push(format!(
            "el tipo de asunto «{}» no pide acuse de lectura",
            a.tipo_de_asunto
        ));
        return c;
    }
    let fin = match &a.fin_sin_votacion {
        Some(f) => match leer_fecha(&mut c, f) {
            Some(x) => Some(x),
            None => return c,
        },
        None => None,
    };
    for acuse in &a.acuses {
        let Some(fecha) = leer_fecha(&mut c, &acuse.fecha) else {
            return c;
        };
        if fin.is_some_and(|f| fecha > f) {
            c.errores.push(format!(
                "el acuse de lectura de {} es posterior al fin sin votación",
                acuse.miembro
            ));
        }
    }
    c
}

/// Comprueba la convocatoria de una sesión y sus plazos.
pub fn comprobar_sesion(reglas: &Reglas, s: &SesionLeida) -> Comprobacion {
    let mut c = Comprobacion::default();
    let Some(t) = tipo(reglas, &s.tipo_de_asunto, &mut c) else {
        return c;
    };
    let conv = &s.convocatoria;
    if !reglas.modalidades.sesion.contains(&conv.forma) {
        c.errores
            .push(format!("el órgano no se reúne en sesión {}", nombre_forma(conv.forma)));
    }
    if t.requiere_convocatoria_especifica == Some(true) {
        c.avisos.push(format!(
            "el tipo de asunto «{}» pide una convocatoria específica, que el registro todavía no recoge",
            s.tipo_de_asunto
        ));
    }

    // Quién convoca
    let puede = conv.cargo.as_ref().is_some_and(|cargo| {
        reglas
            .convocatoria
            .quien_convoca
            .iter()
            .any(|q| matches!(q, Convocante::Cargo(x) if x == cargo))
    });
    if !puede {
        let otros = reglas
            .convocatoria
            .quien_convoca
            .iter()
            .any(|q| !matches!(q, Convocante::Cargo(_)));
        if otros {
            c.avisos.push(
                "convoca quien no tiene un cargo de «quien_convoca»; las reglas admiten otros convocantes \
                 (un órgano o una petición de miembros), que el registro todavía no recoge"
                    .into(),
            );
        } else {
            c.errores
                .push("convoca quien no tiene un cargo que pueda convocar".into());
        }
    }

    // La antelación y la segunda convocatoria
    let (Some(fecha), Some(primera), Some(antelacion)) = (
        leer_fecha(&mut c, &conv.fecha),
        leer_fecha(&mut c, &conv.primera),
        leer_duracion(&mut c, &reglas.convocatoria.antelacion_minima),
    ) else {
        return c;
    };
    if primera - fecha < antelacion {
        c.errores.push(format!(
            "la sesión se convoca con menos antelación que la mínima ({})",
            reglas.convocatoria.antelacion_minima
        ));
    }
    let mut segunda = None;
    if let Some(texto) = &conv.segunda {
        let Some(f) = leer_fecha(&mut c, texto) else { return c };
        segunda = Some(f);
        match &reglas.convocatoria.segunda_convocatoria {
            None => c
                .errores
                .push("la convocatoria tiene segunda, y el órgano no tiene segunda convocatoria".into()),
            Some(sc) => {
                let Some(separacion) = leer_duracion(&mut c, &sc.separacion_minima) else {
                    return c;
                };
                if f - primera < separacion {
                    c.errores.push(format!(
                        "la segunda convocatoria está a menos de {} de la primera",
                        sc.separacion_minima
                    ));
                }
            }
        }
    }

    // Las asistencias y las rondas, no antes de la hora convocada
    for a in &s.asistencias {
        if leer_fecha(&mut c, &a.fecha).is_some_and(|f| f < primera) {
            c.errores.push(format!(
                "{} firma su asistencia antes de la hora de la sesión",
                a.miembro
            ));
        }
    }
    // La hora de una convocatoria; sin segunda, anota el error con `que`.
    let hora_de = |c: &mut Comprobacion, n: NumeroDeConvocatoria, que: &str| match n {
        NumeroDeConvocatoria::Primera => Some(primera),
        NumeroDeConvocatoria::Segunda => {
            if segunda.is_none() {
                c.errores.push(format!(
                    "{que} en segunda convocatoria, y la convocatoria no tiene segunda"
                ));
            }
            segunda
        }
    };
    for (n, v) in s.votaciones.iter().enumerate() {
        let ronda = v.ronda.map_or(n + 1, |r| usize::try_from(r).unwrap_or(usize::MAX));
        let Some(apertura) = leer_fecha(&mut c, &v.apertura) else {
            continue;
        };
        let hora = hora_de(&mut c, v.convocatoria, &format!("la ronda {ronda} se vota"));
        if hora.is_some_and(|h| apertura < h) {
            c.errores
                .push(format!("la ronda {ronda} se abre antes de la hora convocada"));
        }
    }

    // Sin votación (D46)
    se_vota_o_no(
        &mut c,
        t,
        &s.tipo_de_asunto,
        !s.votaciones.is_empty(),
        s.fin_sin_votacion.is_some(),
    );
    if let Some(f) = &s.fin_sin_votacion
        && let Some(fecha) = leer_fecha(&mut c, &f.fecha)
    {
        let hora = hora_de(&mut c, f.convocatoria, "el asunto se trata");
        if hora.is_some_and(|h| fecha < h) {
            c.errores
                .push("el asunto termina sin votación antes de la hora convocada".into());
        }
    }
    c
}
