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
use votaciones_registro::formato::hash_entrada;
use votaciones_reglas::{OpcionDeVoto, Reglas, TipoDeVoto};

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
pub fn generar(exportacion: &Value, reglas: &Reglas, sello: &Value) -> Result<String, String> {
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
    let cargo_de = |m: &str| -> String {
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
    let miembros_de = |tipo: &str| -> String {
        let quienes: BTreeSet<String> = actos_de(tipo)
            .iter()
            .filter_map(|a| a.get("miembro").and_then(Value::as_str))
            .map(cargo_de)
            .collect();
        if quienes.is_empty() {
            "ninguna".into()
        } else {
            quienes.into_iter().collect::<Vec<_>>().join("; ")
        }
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
    // no vale para la siguiente (#34).
    let asistentes_de_la_sesion = || -> String {
        let Some((hash, _)) = convocatoria else {
            return "ninguna".into();
        };
        let quienes: BTreeSet<String> = actos_de("asistencia")
            .iter()
            .filter(|a| a.get("convocatoria").and_then(Value::as_str) == Some(hash))
            .filter_map(|a| a.get("miembro").and_then(Value::as_str))
            .map(cargo_de)
            .collect();
        if quienes.is_empty() {
            "ninguna".into()
        } else {
            quienes.into_iter().collect::<Vec<_>>().join("; ")
        }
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
    let excluidos: BTreeSet<&str> = entradas
        .iter()
        .filter(|e| excluye && e.tipo == "conflicto" && n_cierre.is_some_and(|n| e.n < n))
        .filter_map(|e| e.contenido?.pointer("/acto/miembro")?.as_str())
        .collect();
    let mut votos: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    for hv in cierre.get("votos").and_then(Value::as_array).into_iter().flatten() {
        let Some(e) = hv.as_str().and_then(|h| por_hash.get(h)) else {
            continue;
        };
        let Some(acto) = e.contenido.and_then(|c| c.get("acto")) else {
            continue;
        };
        if let (Some(m), Some(o)) = (
            acto.get("miembro").and_then(Value::as_str),
            acto.get("opcion").and_then(Value::as_str),
        ) && !excluidos.contains(m)
            && (reglas.voto.se_puede_cambiar_hasta_el_cierre || !votos.contains_key(m))
        {
            votos.insert(m, (o, e.fecha));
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

    let mut t = String::new();
    let _ = writeln!(t, "Acta del asunto {asunto} · {nombre}");
    let _ = writeln!(t, "(Borrador generado por la plataforma a partir del registro.)");
    let _ = writeln!(t);
    for punto in &reglas.acta.contenido_minimo {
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
                    {
                        let opcion = votos.get(m).map_or("no vota", |(o, _)| nombre_opcion(o));
                        let _ = writeln!(t, "  {}: {opcion}", cargo_de(m));
                    }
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
                    miembros_de("conflicto")
                );
            }
            "oposiciones_al_procedimiento_escrito" => {
                if escrito {
                    let _ = writeln!(t, "Oposiciones al procedimiento escrito: {}.", miembros_de("oposicion"));
                }
            }
            "quorum" => {
                let q = cierre.get("quorum");
                let leer = |k: &str| q.and_then(|q| q.get(k)).and_then(Value::as_u64).unwrap_or(0);
                let cumple = q.and_then(|q| q.get("cumple")).and_then(Value::as_bool) == Some(true);
                let _ = writeln!(
                    t,
                    "Quórum: {} de {} miembros de la base; {}.",
                    leer("asistentes"),
                    leer("base"),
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
                let ultima = votos.values().map(|(_, f)| *f).max().unwrap_or("sin votos");
                let _ = writeln!(t, "Fecha del último voto: {ultima}.");
            }
            // La línea «Integridad» va siempre al final.
            "referencia_de_integridad" => {}
            otro => return Err(format!("contenido mínimo del acta desconocido: {otro}")),
        }
    }
    if !acuses_escritos && let Some(l) = linea_de_acuses() {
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
