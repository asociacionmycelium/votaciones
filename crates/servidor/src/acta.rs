//! El borrador del acta (R9, R13, D27).
//!
//! La capa genera el acta a partir del registro y de las reglas del órgano,
//! sin nada más. El texto lleva, en el orden en que los pide, los puntos de
//! `acta.contenido_minimo` de las reglas, y acaba con quién la levanta y quién
//! la visa. La misma exportación da siempre la misma acta, así que el acta se
//! puede volver a generar para comprobarla.
//!
//! Los miembros salen con su seudónimo y su cargo del censo. El nombre de cada
//! persona es un dato de la instancia, fuera del registro, y no entra aquí.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde_json::Value;
use votaciones_registro::Representado;
use votaciones_registro::formato::hash_entrada;
use votaciones_reglas::{OpcionDeVoto, Reglas, TipoDeVoto};

use crate::aceptar::{REGISTRADO, VOTO_DELEGADO};

/// Un voto que cuenta: la opción, la fecha de su entrada y, si no lo firmó su
/// titular, quien lo firmó en su nombre (D71) o, si lo registraron otros (D68),
/// el acto con sus dos firmas.
struct Voto<'a> {
    opcion: &'a str,
    fecha: &'a str,
    por: Option<&'a str>,
    registrado: Option<&'a Value>,
}

impl Voto<'_> {
    fn del_titular(&self) -> bool {
        self.por.is_none() && self.registrado.is_none()
    }
}

/// Una entrada leída de la exportación.
struct Leida<'a> {
    n: usize,
    tipo: &'a str,
    fecha: &'a str,
    contenido: Option<&'a Value>,
}

/// Genera el acta del último cierre de la exportación de un asunto, o de su
/// fin sin votación si el asunto no se vota (D46). `sello` es el sello de esa
/// entrada: su cabeza y su compromiso van en la línea «Integridad».
/// `representados` son los de la ronda de ese cierre: `None` si las reglas no
/// admiten delegar, y entonces el acta no habla de ellos.
pub fn generar(
    exportacion: &Value,
    reglas: &Reglas,
    sello: &Value,
    representados: Option<&[Representado]>,
) -> Result<String, String> {
    let asunto = exportacion.get("asunto").and_then(Value::as_str).unwrap_or("?");
    let entradas: Vec<Leida<'_>> = exportacion
        .get("entradas")
        .and_then(Value::as_array)
        .ok_or("la exportación no tiene entradas")?
        .iter()
        .enumerate()
        .map(|(n, e)| Leida {
            n,
            tipo: e.pointer("/cabecera/tipo").and_then(Value::as_str).unwrap_or("?"),
            fecha: e.pointer("/cabecera/fecha").and_then(Value::as_str).unwrap_or("?"),
            contenido: e.get("contenido").filter(|c| !c.is_null()),
        })
        .collect();
    let hashes: Vec<String> = exportacion
        .get("entradas")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|e| e.get("cabecera").map_or(Ok(String::new()), hash_entrada))
        .collect::<Result<_, _>>()
        .map_err(|e| e.0)?;
    let por_hash: BTreeMap<&str, &Leida<'_>> = hashes.iter().map(String::as_str).zip(entradas.iter()).collect();

    let apertura = entradas
        .first()
        .and_then(|e| e.contenido)
        .and_then(|c| c.get("acto"))
        .ok_or("la apertura no se puede leer")?;
    let censo: Vec<&Value> = apertura
        .get("censo")
        .and_then(Value::as_array)
        .map(|c| c.iter().collect())
        .unwrap_or_default();
    // Los votantes invitados (D72): no son miembros, y el acta los distingue
    // siempre que los nombra.
    let invitados: Vec<&str> = apertura
        .get("invitados")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|x| x.get("miembro").and_then(Value::as_str))
        .collect();
    let cargo_de = |m: &str| -> String {
        if invitados.contains(&m) {
            return format!("{m}, votante invitado");
        }
        censo
            .iter()
            .find(|x| x.get("miembro").and_then(Value::as_str) == Some(m))
            .and_then(|x| x.get("cargo").and_then(Value::as_str))
            .map_or_else(|| m.to_string(), |c| format!("{m}, {c}"))
    };
    let actos_de = |tipo: &str| -> Vec<&Value> {
        entradas
            .iter()
            .filter(|e| e.tipo == tipo)
            .filter_map(|e| e.contenido?.get("acto"))
            .collect()
    };
    let quienes_de = |tipo: &str| -> BTreeSet<&str> {
        actos_de(tipo)
            .iter()
            .filter_map(|a| a.get("miembro").and_then(Value::as_str))
            .collect()
    };
    let nombrar = |quienes: BTreeSet<&str>| -> String {
        let quienes: BTreeSet<String> = quienes.into_iter().map(cargo_de).collect();
        if quienes.is_empty() {
            "ninguna".into()
        } else {
            quienes.into_iter().collect::<Vec<_>>().join("; ")
        }
    };
    // Lo que registraron otros en la sesión por quien no firma (D68): de una
    // asistencia, una retirada o un conflicto, la entrada y su acto.
    let registran = |que: &str| -> Vec<(usize, &Value)> {
        entradas
            .iter()
            .filter(|e| e.tipo == REGISTRADO)
            .filter_map(|e| Some((e.n, e.contenido?.get("acto")?)))
            .filter(|(_, a)| a.get("que").and_then(Value::as_str) == Some(que))
            .collect()
    };

    // Sin votación (D46), los puntos de la votación no aplican, y el texto del
    // que se da cuenta es el del fin.
    let fin_e = entradas.iter().find(|e| e.tipo == "fin_sin_votacion");
    let sin_votacion = fin_e
        .map(|e| e.contenido.ok_or("el contenido del fin sin votación está borrado"))
        .transpose()?;
    // La entrada que abre la última ronda, o el fin sin votación: en sesión,
    // su convocatoria es la última anterior a ella, como en el nivel 2.
    let n_votacion = match fin_e {
        Some(e) => e.n,
        None => entradas
            .iter()
            .rfind(|e| e.tipo == "apertura_votacion")
            .map_or(entradas.len(), |e| e.n),
    };
    let convocatoria = entradas
        .iter()
        .rfind(|e| e.tipo == "convocatoria" && e.n < n_votacion)
        .map(|e| (hashes[e.n].as_str(), e.contenido.and_then(|c| c.get("acto"))));
    // Quienes firmaron su asistencia a esa convocatoria: la de una anterior
    // no vale para la siguiente (#34). Y aquellos de quienes la registraron
    // otros, salvo que hubieran firmado antes su retirada (D68).
    let asistentes_de_la_sesion = || -> String {
        let Some((hash, _)) = convocatoria else {
            return "ninguna".into();
        };
        let de_esta = |a: &Value| a.get("convocatoria").and_then(Value::as_str) == Some(hash);
        let mut quienes: BTreeSet<&str> = actos_de("asistencia")
            .into_iter()
            .filter(|a| de_esta(a))
            .filter_map(|a| a.get("miembro").and_then(Value::as_str))
            .collect();
        let se_retiro = |m: &str, n: usize| {
            entradas[..n]
                .iter()
                .filter(|e| e.tipo == "retirada")
                .filter_map(|e| e.contenido?.get("acto"))
                .any(|a| de_esta(a) && a.get("miembro").and_then(Value::as_str) == Some(m))
        };
        for (n, acto) in registran("asistencia").into_iter().filter(|(_, a)| de_esta(a)) {
            quienes.extend(miembros_en(acto).filter(|m| !se_retiro(m, n)));
        }
        nombrar(quienes)
    };
    let (cierre, ronda, votacion) = match sin_votacion {
        Some(fin) => (&Value::Null, 0, fin),
        None => {
            let cierre_e = entradas
                .iter()
                .rfind(|e| e.tipo == "cierre")
                .ok_or("el asunto no tiene cierre")?;
            let cierre = cierre_e.contenido.ok_or("el contenido del cierre está borrado")?;
            let votacion = entradas
                .iter()
                .rfind(|e| e.tipo == "apertura_votacion" && e.n < cierre_e.n)
                .and_then(|e| e.contenido)
                .ok_or("la ronda del cierre no tiene apertura de votación")?;
            (
                cierre,
                cierre.get("ronda").and_then(Value::as_i64).unwrap_or(0),
                votacion,
            )
        }
    };
    const NO_APLICA: &str = "no aplica, porque el asunto no se vota";
    // Los votos que cuenta el cierre, que los cita en el orden de la cadena: el
    // último de cada miembro si las reglas permiten cambiarlo y, si no, el
    // primero (D67). No los de quien declaró antes del cierre un conflicto que
    // lo excluye de la votación (D69).
    let n_cierre = entradas.iter().rfind(|e| e.tipo == "cierre").map(|e| e.n);
    let excluye = reglas.conflicto_de_intereses.excluye_de.iter().any(|x| x == "votacion");
    let antes_del_cierre = |n: usize| n_cierre.is_some_and(|c| n < c);
    let mut citados: Vec<(&str, Voto<'_>)> = Vec::new();
    for hv in cierre.get("votos").and_then(Value::as_array).into_iter().flatten() {
        let Some(e) = hv.as_str().and_then(|h| por_hash.get(h)) else {
            continue;
        };
        let Some(acto) = e.contenido.and_then(|c| c.get("acto")) else {
            continue;
        };
        let registrado = e.contenido.filter(|_| e.tipo == REGISTRADO);
        // El de un representante cuenta a nombre de quien delegó, si vale la
        // delegación que cita (D71).
        let delegado = e.tipo == VOTO_DELEGADO;
        let por = acto.get("miembro").and_then(Value::as_str).filter(|_| delegado);
        if delegado {
            let cita = acto.get("delegacion").and_then(Value::as_str);
            let vale = |r: &Representado| hashes.get(r.entrada).map(String::as_str) == cita;
            if !representados.unwrap_or_default().iter().any(vale) {
                continue;
            }
        }
        let titular = if delegado { "en_nombre_de" } else { "miembro" };
        let suyos: Vec<&Value> = match registrado {
            Some(_) => acto
                .get("votos")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .collect(),
            None => vec![acto],
        };
        for v in suyos {
            if let (Some(m), Some(opcion)) = (
                v.get(titular).and_then(Value::as_str),
                v.get("opcion").and_then(Value::as_str),
            ) {
                let fecha = e.fecha;
                citados.push((
                    m,
                    Voto {
                        opcion,
                        fecha,
                        por,
                        registrado,
                    },
                ));
            }
        }
    }
    // Lo que firma el titular prevalece (D68, D71): su voto, sobre el de su
    // representante, el registrado y el conflicto que registraron otros.
    let firmaron: BTreeSet<&str> = citados
        .iter()
        .filter(|(_, v)| v.del_titular())
        .map(|(m, _)| *m)
        .collect();
    let conflictos_registrados: BTreeSet<&str> = registran("conflicto")
        .into_iter()
        .filter(|(n, _)| sin_votacion.is_some() || antes_del_cierre(*n))
        .flat_map(|(_, a)| miembros_en(a))
        .filter(|m| !firmaron.contains(m))
        .collect();
    let mut excluidos: BTreeSet<&str> = entradas
        .iter()
        .filter(|e| e.tipo == "conflicto" && antes_del_cierre(e.n))
        .filter_map(|e| e.contenido?.pointer("/acto/miembro")?.as_str())
        .collect();
    excluidos.extend(&conflictos_registrados);
    let mut votos: BTreeMap<&str, Voto<'_>> = BTreeMap::new();
    // Al que excluye un conflicto no vota tampoco en nombre de otros (D71).
    citados.retain(|(m, v)| !excluye || !(excluidos.contains(m) || v.por.is_some_and(|p| excluidos.contains(p))));
    // El de un representante prevalece sobre el registrado (D71).
    let con_representante: BTreeSet<&str> = citados
        .iter()
        .filter(|(_, v)| v.por.is_some())
        .map(|(m, _)| *m)
        .collect();
    for (m, v) in citados {
        let otro_prevalece =
            (!v.del_titular() && firmaron.contains(m)) || (v.registrado.is_some() && con_representante.contains(m));
        if otro_prevalece {
            continue;
        }
        if reglas.voto.se_puede_cambiar_hasta_el_cierre || !votos.contains_key(m) {
            votos.insert(m, v);
        }
    }

    let escrito = apertura.get("modalidad").and_then(Value::as_str) == Some("procedimiento_escrito");
    let fin = entradas.iter().find(|e| e.tipo == "fin_procedimiento_escrito");
    let nombre = &reglas.organo.nombre;
    let titulo = apertura
        .pointer("/asunto_detalle/titulo")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let recuento = cierre.get("recuento");
    let cuenta = |k: &str| recuento.and_then(|r| r.get(k)).and_then(Value::as_u64).unwrap_or(0);
    // El bloqueo va aparte en el recuento y cuenta como dicen las reglas
    // (D57): el resultado se da con las cifras que deciden.
    let bloqueos = cuenta("bloqueo");
    let como = reglas.voto.bloqueo_cuenta_como;
    let convertida = |k: &str, o: OpcionDeVoto| cuenta(k) + if como == Some(o) { bloqueos } else { 0 };

    // El acuse de lectura (D59): si el tipo de asunto lo pide, el acta dice
    // siempre quién firmó el de la versión del fin, quién solo el de una
    // anterior y quién ninguno. Va detrás del texto del que se da cuenta.
    let tipo_de_asunto = apertura
        .pointer("/asunto_detalle/tipo_de_asunto")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let pide_acuse = reglas.tipos_de_asunto.get(tipo_de_asunto).is_some_and(|t| t.acuse);
    let linea_de_acuses = || -> Option<String> {
        let fin = sin_votacion?;
        if !pide_acuse {
            return None;
        }
        let de_la_version = fin.get("entrada_version").and_then(Value::as_str);
        let mut del_fin = BTreeSet::new();
        let mut de_otra = BTreeSet::new();
        for acto in actos_de("enterado") {
            let Some(m) = acto.get("miembro").and_then(Value::as_str) else {
                continue;
            };
            if acto.get("entrada_version").and_then(Value::as_str) == de_la_version {
                del_fin.insert(m);
            } else {
                de_otra.insert(m);
            }
        }
        let miembros = censo.iter().filter_map(|m| m.get("miembro").and_then(Value::as_str));
        let solo_de_otra: Vec<&str> = miembros
            .clone()
            .filter(|m| !del_fin.contains(m) && de_otra.contains(m))
            .collect();
        let sin: Vec<&str> = miembros
            .filter(|m| !del_fin.contains(m) && !de_otra.contains(m))
            .collect();
        let version = fin.get("version").and_then(Value::as_str).unwrap_or("?");
        let mut l = format!(
            "Acuse de lectura de la versión {version}: {}.",
            lista_de(
                censo
                    .iter()
                    .filter_map(|m| m.get("miembro").and_then(Value::as_str))
                    .filter(|m| del_fin.contains(m))
                    .map(cargo_de)
            )
        );
        if !solo_de_otra.is_empty() {
            let _ = write!(
                l,
                " Solo de una versión anterior: {}.",
                lista_de(solo_de_otra.into_iter().map(cargo_de))
            );
        }
        let _ = write!(l, " Sin acuse: {}.", lista_de(sin.into_iter().map(cargo_de)));
        Some(l)
    };
    let mut acuses_escritos = false;

    // Los votos registrados que cuentan (D68): si las reglas los admiten, el
    // acta de una sesión dice siempre cuántos hay, por qué medio, y quién los
    // registró y los confirmó, con los cargos que piden las reglas.
    let linea_de_registrados = || -> Option<String> {
        let fuera = reglas.voto.fuera_de_la_plataforma.as_ref()?;
        if sin_votacion.is_some() || (escrito && fin.is_none()) {
            return None;
        }
        let mut grupos: BTreeMap<(&str, &str, &str), usize> = BTreeMap::new();
        for c in votos.values().filter_map(|v| v.registrado) {
            let firma = |i: usize| c.pointer(&format!("/firmas/{i}/miembro")).and_then(Value::as_str);
            let grupo = (medio_de(c), firma(0).unwrap_or("?"), firma(1).unwrap_or("?"));
            *grupos.entry(grupo).or_default() += 1;
        }
        let total: usize = grupos.values().sum();
        if total == 0 {
            return Some("Votos registrados: ninguno.".into());
        }
        let mut l = format!("Votos registrados: {total}.");
        for ((medio, registra, confirma), n) in &grupos {
            let mut resto = medio.chars();
            let inicial: String = resto.next().into_iter().flat_map(char::to_uppercase).collect();
            let _ = write!(
                l,
                " {inicial}{}, {n} (registra {registra}, {}; confirma {confirma}, {}).",
                resto.as_str(),
                fuera.registra.cargo,
                fuera.confirma.cargo
            );
        }
        Some(l)
    };
    let mut registrados_escritos = false;

    // Los representados en la sesión (D70) y los votos que cuentan firmados en
    // su nombre (D71): si las reglas admiten delegar, el acta de una sesión dice
    // siempre quién representó a quién y qué votos firmó un representante.
    let de_la_sesion = representados.filter(|_| sin_votacion.is_none() && !(escrito && fin.is_none()));
    let linea_de_representados = || -> Option<String> {
        let quienes: Vec<String> = de_la_sesion?
            .iter()
            .map(|r| {
                format!(
                    "{}, por {} (delegación en la entrada {} del registro)",
                    cargo_de(&r.miembro),
                    cargo_de(&r.por),
                    r.entrada
                )
            })
            .collect();
        let quienes = if quienes.is_empty() {
            "ninguno".into()
        } else {
            quienes.join("; ")
        };
        Some(format!("Representados: {quienes}."))
    };
    let mut representados_escritos = false;
    let linea_de_delegados = || -> Option<String> {
        de_la_sesion?;
        let firmados: Vec<String> = votos
            .iter()
            .filter_map(|(m, v)| Some(format!("{}, en nombre de {}", cargo_de(v.por?), cargo_de(m))))
            .collect();
        Some(if firmados.is_empty() {
            "Votos firmados por un representante: ninguno.".into()
        } else {
            format!(
                "Votos firmados por un representante: {} ({}).",
                firmados.len(),
                firmados.join("; ")
            )
        })
    };
    let mut delegados_escritos = false;

    // Los votantes invitados (D72): si las reglas los admiten, el acta dice
    // siempre quiénes son o que no hay ninguno. Va antes de quién asiste o vota.
    let linea_de_invitados = || -> Option<String> {
        reglas.invitados.as_ref()?;
        let quienes = if invitados.is_empty() {
            "ninguno".into()
        } else {
            invitados.join("; ")
        };
        Some(format!(
            "Votantes invitados, que no son miembros del órgano: {quienes}."
        ))
    };
    let mut invitados_escritos = false;

    let mut t = String::new();
    let _ = writeln!(t, "Acta del asunto {asunto} · {nombre}");
    let _ = writeln!(t, "(Borrador generado por la plataforma a partir del registro.)");
    let _ = writeln!(t);
    for punto in &reglas.acta.contenido_minimo {
        if !invitados_escritos
            && matches!(punto.as_str(), "asistentes" | "voto_de_cada_miembro")
            && let Some(l) = linea_de_invitados()
        {
            let _ = writeln!(t, "{l}");
            invitados_escritos = true;
        }
        match punto.as_str() {
            "sistema_seguido" => {
                let sistema = match (escrito, fin) {
                    (true, None) => "procedimiento escrito y sin sesión".to_string(),
                    (true, Some(_)) => {
                        "sesión; el asunto se abrió por procedimiento escrito y la oposición lo llevó a sesión".into()
                    }
                    (false, _) => "sesión".into(),
                };
                let forma = convocatoria
                    .and_then(|(_, c)| c?.get("forma").and_then(Value::as_str))
                    .map(|f| format!(" ({f})"))
                    .unwrap_or_default();
                let _ = writeln!(t, "Sistema seguido: {sistema}{forma}.");
            }
            "orden_del_dia" => {
                let _ = writeln!(t, "Asunto: {titulo}.");
            }
            "asistentes" => {
                let asistentes = if escrito && fin.is_none() && sin_votacion.is_some() {
                    NO_APLICA.to_string()
                } else if escrito && fin.is_none() {
                    format!(
                        "en procedimiento escrito, quienes votan: {}",
                        lista_de(votos.keys().copied().map(cargo_de))
                    )
                } else {
                    asistentes_de_la_sesion()
                };
                let _ = writeln!(t, "Asistentes: {asistentes}.");
                if let Some(l) = linea_de_representados() {
                    let _ = writeln!(t, "{l}");
                    representados_escritos = true;
                }
            }
            "propuesta_votada" if sin_votacion.is_some() => {
                let version = votacion.get("version").and_then(Value::as_str).unwrap_or("?");
                let n = votacion
                    .get("entrada_version")
                    .and_then(Value::as_str)
                    .and_then(|h| por_hash.get(h))
                    .map_or_else(|| "?".to_string(), |e| e.n.to_string());
                let sha = votacion.get("sha256_texto").and_then(Value::as_str).unwrap_or("?");
                let _ = writeln!(
                    t,
                    "Texto del que se da cuenta: versión {version} (entrada {n} del registro), SHA-256 {sha}."
                );
                if let Some(l) = linea_de_acuses() {
                    let _ = writeln!(t, "{l}");
                    acuses_escritos = true;
                }
            }
            "voto_de_cada_miembro" if sin_votacion.is_some() => {
                let _ = writeln!(t, "Votos: {NO_APLICA}.");
            }
            "recuento" if sin_votacion.is_some() => {
                let _ = writeln!(t, "Recuento: {NO_APLICA}.");
            }
            "quorum" if sin_votacion.is_some() => {
                let _ = writeln!(t, "Quórum: {NO_APLICA}.");
            }
            "resultado" if sin_votacion.is_some() => {
                let _ = writeln!(t, "Resultado: se da cuenta; el asunto no se vota.");
            }
            "fecha_del_ultimo_voto" if sin_votacion.is_some() => {
                let _ = writeln!(t, "Fecha del último voto: {NO_APLICA}.");
            }
            "propuesta_votada" => {
                let version = votacion.get("version").and_then(Value::as_str).unwrap_or("?");
                let n = votacion
                    .get("entrada_version")
                    .and_then(Value::as_str)
                    .and_then(|h| por_hash.get(h))
                    .map_or_else(|| "?".to_string(), |e| e.n.to_string());
                let sha = votacion.get("sha256_texto").and_then(Value::as_str).unwrap_or("?");
                let _ = writeln!(
                    t,
                    "Propuesta votada: versión {version} (entrada {n} del registro), SHA-256 {sha}. Ronda {ronda}."
                );
            }
            "voto_de_cada_miembro" => {
                if reglas.voto.tipo == TipoDeVoto::Nominal {
                    let _ = writeln!(t, "Votos (nominal):");
                    for m in censo
                        .iter()
                        .filter(|m| m.get("voto").and_then(Value::as_bool) == Some(true))
                        .filter_map(|m| m.get("miembro").and_then(Value::as_str))
                        .chain(invitados.iter().copied())
                    {
                        let opcion = votos.get(m).map_or("no vota", |v| nombre_opcion(v.opcion));
                        let marca = votos
                            .get(m)
                            .and_then(|v| match (v.por, v.registrado) {
                                (Some(por), _) => Some(format!(" (lo firma {}, en su nombre)", cargo_de(por))),
                                (None, Some(c)) => Some(format!(" ({}, registrado)", medio_de(c))),
                                (None, None) => None,
                            })
                            .unwrap_or_default();
                        let _ = writeln!(t, "  {}: {opcion}{marca}", cargo_de(m));
                    }
                }
                if let Some(l) = linea_de_delegados() {
                    let _ = writeln!(t, "{l}");
                    delegados_escritos = true;
                }
                if let Some(l) = linea_de_registrados() {
                    let _ = writeln!(t, "{l}");
                    registrados_escritos = true;
                }
            }
            "recuento" if bloqueos > 0 => {
                let (n, cuenta_como) = if bloqueos == 1 {
                    ("bloqueo", "que cuenta")
                } else {
                    ("bloqueos", "que cuentan")
                };
                let efecto = match como {
                    Some(o) => format!(", {cuenta_como} como {}", nombre_opcion(&nombre_de(o))),
                    None => String::new(),
                };
                let _ = writeln!(
                    t,
                    "Recuento: {} a favor, {} en contra, {} abstenciones y {bloqueos} {n}{efecto}.",
                    cuenta("a_favor"),
                    cuenta("en_contra"),
                    cuenta("abstencion")
                );
            }
            "recuento" => {
                let _ = writeln!(
                    t,
                    "Recuento: {} a favor, {} en contra, {} abstenciones.",
                    cuenta("a_favor"),
                    cuenta("en_contra"),
                    cuenta("abstencion")
                );
            }
            "exclusiones_por_conflicto" => {
                let _ = writeln!(
                    t,
                    "Exclusiones por conflicto de intereses: {}.",
                    nombrar(&quienes_de("conflicto") | &conflictos_registrados)
                );
            }
            "oposiciones_al_procedimiento_escrito" => {
                if escrito {
                    let _ = writeln!(
                        t,
                        "Oposiciones al procedimiento escrito: {}.",
                        nombrar(quienes_de("oposicion"))
                    );
                }
            }
            "quorum" => {
                let q = cierre.get("quorum");
                let leer = |k: &str| q.and_then(|q| q.get(k)).and_then(Value::as_u64).unwrap_or(0);
                let cumple = q.and_then(|q| q.get("cumple")).and_then(Value::as_bool) == Some(true);
                let _ = writeln!(
                    t,
                    "Quórum: {} de {} {} de la base; {}.",
                    leer("asistentes"),
                    leer("base"),
                    // Los invitados cuentan en ella, y no son miembros
                    if invitados.is_empty() { "miembros" } else { "personas" },
                    if cumple { "se cumple" } else { "no se cumple" }
                );
            }
            "resultado" => {
                let resultado = cierre.get("resultado").and_then(Value::as_str).unwrap_or("?");
                let _ = writeln!(
                    t,
                    "Resultado: {} ({} a favor, {} en contra).",
                    nombre_resultado(resultado),
                    convertida("a_favor", OpcionDeVoto::AFavor),
                    convertida("en_contra", OpcionDeVoto::EnContra)
                );
            }
            "fecha_del_ultimo_voto" => {
                let ultima = votos.values().map(|v| v.fecha).max().unwrap_or("sin votos");
                let _ = writeln!(t, "Fecha del último voto: {ultima}.");
            }
            // La línea «Integridad» va siempre al final.
            "referencia_de_integridad" => {}
            otro => return Err(format!("contenido mínimo del acta desconocido: {otro}")),
        }
    }
    if !invitados_escritos && let Some(l) = linea_de_invitados() {
        let _ = writeln!(t, "{l}");
    }
    if !acuses_escritos && let Some(l) = linea_de_acuses() {
        let _ = writeln!(t, "{l}");
    }
    if !representados_escritos && let Some(l) = linea_de_representados() {
        let _ = writeln!(t, "{l}");
    }
    if !delegados_escritos && let Some(l) = linea_de_delegados() {
        let _ = writeln!(t, "{l}");
    }
    if !registrados_escritos && let Some(l) = linea_de_registrados() {
        let _ = writeln!(t, "{l}");
    }
    let visa = reglas
        .acta
        .visa
        .as_ref()
        .map(|v| format!(" Visto bueno: {}.", v.cargo))
        .unwrap_or_default();
    let _ = writeln!(t, "Levanta el acta: {}.{visa}", reglas.acta.levanta.cargo);
    let cabeza = sello
        .get("cabeza")
        .and_then(Value::as_str)
        .ok_or("el sello no dice su cabeza")?;
    let compromiso = sello
        .get("compromiso")
        .and_then(Value::as_str)
        .ok_or("el sello no dice su compromiso")?;
    let _ = writeln!(t, "Integridad: registro {cabeza} · sello {compromiso}");
    Ok(t)
}

fn lista_de(quienes: impl Iterator<Item = String>) -> String {
    let v: Vec<String> = quienes.collect();
    if v.is_empty() { "nadie".into() } else { v.join("; ") }
}

/// De quiénes es lo que registra un acto que no lleva votos (D68).
fn miembros_en(acto: &Value) -> impl Iterator<Item = &str> {
    acto.get("miembros")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

/// Por qué medio se dieron los votos que registra una entrada (D68).
fn medio_de(contenido: &Value) -> &str {
    match contenido.pointer("/acto/medio").and_then(Value::as_str) {
        Some("papel") => "en papel",
        Some("mano_alzada") => "a mano alzada",
        otro => otro.unwrap_or("?"),
    }
}

/// El nombre de una opción como va en el registro (`en_contra`).
fn nombre_de(o: OpcionDeVoto) -> String {
    serde_json::to_value(o)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn nombre_opcion(o: &str) -> &str {
    match o {
        "a_favor" => "a favor",
        "en_contra" => "en contra",
        "abstencion" => "abstención",
        otra => otra,
    }
}

fn nombre_resultado(r: &str) -> &str {
    match r {
        "adoptado" => "acuerdo adoptado",
        "rechazado" => "propuesta rechazada",
        "sin_quorum" => "sin quórum, no hay acuerdo",
        "elevado" => "el asunto se eleva al órgano superior",
        "repetir" => "empate: se repite la votación",
        otro => otro,
    }
}
