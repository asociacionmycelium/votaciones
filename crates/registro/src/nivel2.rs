//! Nivel 2: el resultado de cada cierre, recalculado con el motor de reglas
//! (`docs/registro/README.md`, «Verificación», D14).
//!
//! Con las reglas de la apertura, el censo, las exclusiones por conflicto y
//! los votos que cuenta el nivel 1, el motor recalcula el quórum, la mayoría y
//! el resultado. Si no coinciden con lo que dice el cierre, es un fallo.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use votaciones_reglas::{Entrada, MiembroDelCenso, Modalidad, OpcionDeVoto, Reglas, calcular};

use crate::verificar::Informe;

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
}

/// Recalcula cada cierre y lo compara. `conflictos` son las declaraciones de
/// conflicto con firma válida: número de entrada y miembro.
pub(crate) fn comprobar(
    inf: &mut Informe,
    reglas: Option<&Reglas>,
    apertura: &Value,
    cierres: &[CierreLeido<'_>],
    conflictos: &[(usize, String)],
) {
    if cierres.is_empty() {
        return;
    }
    let Some(reglas) = reglas else {
        inf.avisos
            .push("nivel 2: las reglas de la apertura no valen; no se recalcula el resultado".into());
        return;
    };
    let modalidad = apertura.get("modalidad").and_then(Value::as_str).unwrap_or("?");
    if modalidad != "procedimiento_escrito" {
        inf.avisos.push(format!(
            "nivel 2: la modalidad «{modalidad}» todavía no está en el registro; no se recalcula el resultado"
        ));
        return;
    }
    let Some(tipo_de_asunto) = apertura
        .get("asunto_detalle")
        .and_then(|d| d.get("tipo_de_asunto"))
        .and_then(Value::as_str)
    else {
        inf.fallos.push("nivel 2: la apertura no dice el tipo de asunto".into());
        return;
    };
    let censo: Option<Vec<MiembroDelCenso>> = apertura
        .get("censo")
        .and_then(Value::as_array)
        .and_then(|c| c.iter().map(|m| serde_json::from_value(m.clone()).ok()).collect());
    let Some(censo) = censo else {
        inf.fallos
            .push("nivel 2: el censo de la apertura no se puede leer".into());
        return;
    };

    // (ronda, resultado) del cierre anterior
    let mut anterior: Option<(i64, &str)> = None;
    for c in cierres {
        let i = c.i;
        let dice = c.cierre.get("resultado").and_then(Value::as_str).unwrap_or("?");
        let sigue = match anterior {
            None => c.ronda == 1,
            Some((ronda, resultado)) => c.ronda == ronda + 1 && resultado == "repetir",
        };
        anterior = Some((c.ronda, dice));
        if !sigue {
            inf.fallos.push(format!(
                "cierre {i}: nivel 2: la ronda {} no sigue a un cierre que mande repetir la votación",
                c.ronda
            ));
            continue;
        }
        let votos: Option<BTreeMap<String, OpcionDeVoto>> = c
            .votos
            .iter()
            .map(|(m, o)| Some((m.clone(), serde_json::from_value(Value::String(o.clone())).ok()?)))
            .collect();
        let Some(votos) = votos else {
            inf.fallos
                .push(format!("cierre {i}: nivel 2: una opción de voto que no existe"));
            continue;
        };
        let excluidos: BTreeSet<String> = conflictos
            .iter()
            .filter(|(j, _)| *j < i)
            .map(|(_, m)| m.clone())
            .collect();
        let entrada = Entrada {
            tipo_de_asunto: tipo_de_asunto.to_string(),
            censo: censo.clone(),
            excluidos,
            modalidad: Modalidad::ProcedimientoEscrito,
            repeticiones_hechas: u32::try_from(c.ronda - 1).unwrap_or(u32::MAX),
            votos,
        };
        let calculo = match calcular(reglas, &entrada) {
            Ok(calculo) => calculo,
            Err(e) => {
                inf.fallos.push(format!("cierre {i}: nivel 2: {e}"));
                continue;
            }
        };
        let mut distinto = Vec::new();
        if let Some(q) = calculo.quorum {
            let cierre_q = c.cierre.get("quorum");
            let leer = |k: &str| cierre_q.and_then(|q| q.get(k));
            if leer("base").and_then(Value::as_u64) != Some(q.base)
                || leer("asistentes").and_then(Value::as_u64) != Some(q.asistentes)
                || leer("cumple").and_then(Value::as_bool) != Some(q.cumple)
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
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use serde_json::json;

    use super::*;

    const JUNTA_A: &str = include_str!("../../../docs/modelo-de-reglas/ejemplos/junta-de-prueba-a.yaml");

    fn apertura() -> Value {
        json!({
            "modalidad": "procedimiento_escrito",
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

    fn informe(apertura: &Value, cierres: &[CierreLeido<'_>], conflictos: &[(usize, String)]) -> Informe {
        let reglas = votaciones_reglas::cargar(JUNTA_A).unwrap();
        let mut inf = Informe::default();
        comprobar(&mut inf, Some(&reglas), apertura, cierres, conflictos);
        inf
    }

    const V1: &[(&str, &str)] = &[("M1", "a_favor"), ("M2", "a_favor"), ("M3", "en_contra")];

    #[test]
    fn el_cierre_correcto_pasa() {
        let c = cierre(3, 3, true, true, "adoptado");
        let inf = informe(
            &apertura(),
            &[CierreLeido {
                i: 8,
                ronda: 1,
                cierre: &c,
                votos: votos(V1),
            }],
            &[],
        );
        assert!(inf.fallos.is_empty(), "{:?}", inf.fallos);
        assert_eq!(
            inf.ok,
            ["cierre 8: nivel 2: el resultado «adoptado» es el que dan las reglas"]
        );
    }

    #[test]
    fn un_resultado_cambiado_se_detecta() {
        let c = cierre(3, 3, true, false, "rechazado");
        let inf = informe(
            &apertura(),
            &[CierreLeido {
                i: 8,
                ronda: 1,
                cierre: &c,
                votos: votos(V1),
            }],
            &[],
        );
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
        let c = cierre(3, 3, false, true, "adoptado");
        let inf = informe(
            &apertura(),
            &[CierreLeido {
                i: 8,
                ronda: 1,
                cierre: &c,
                votos: votos(V1),
            }],
            &[],
        );
        assert_eq!(
            inf.fallos,
            ["cierre 8: nivel 2: según las reglas, el quórum es 3 de 3 y se cumple"]
        );
    }

    #[test]
    fn no_se_repite_una_votacion_que_no_empato() {
        let primera = cierre(3, 3, true, true, "adoptado");
        let segunda = cierre(3, 3, true, false, "rechazado");
        let inf = informe(
            &apertura(),
            &[
                CierreLeido {
                    i: 8,
                    ronda: 1,
                    cierre: &primera,
                    votos: votos(V1),
                },
                CierreLeido {
                    i: 12,
                    ronda: 2,
                    cierre: &segunda,
                    votos: votos(&[("M1", "en_contra"), ("M2", "en_contra"), ("M3", "en_contra")]),
                },
            ],
            &[],
        );
        assert_eq!(
            inf.fallos,
            ["cierre 12: nivel 2: la ronda 2 no sigue a un cierre que mande repetir la votación"]
        );
    }

    #[test]
    fn empate_repetido_y_elevado_con_un_conflicto() {
        // V4, configuración A: M3 declara un conflicto en la entrada 1.
        let empate = [("M1", "a_favor"), ("M2", "en_contra")];
        let primera = cierre(2, 2, true, false, "repetir");
        let segunda = cierre(2, 2, true, false, "elevado");
        let inf = informe(
            &apertura(),
            &[
                CierreLeido {
                    i: 8,
                    ronda: 1,
                    cierre: &primera,
                    votos: votos(&empate),
                },
                CierreLeido {
                    i: 12,
                    ronda: 2,
                    cierre: &segunda,
                    votos: votos(&empate),
                },
            ],
            &[(1, "M3".to_string())],
        );
        assert!(inf.fallos.is_empty(), "{:?}", inf.fallos);
        assert_eq!(inf.ok.len(), 2);
    }

    #[test]
    fn el_voto_de_un_excluido_se_detecta() {
        let c = cierre(2, 2, true, true, "adoptado");
        let inf = informe(
            &apertura(),
            &[CierreLeido {
                i: 8,
                ronda: 1,
                cierre: &c,
                votos: votos(V1),
            }],
            &[(1, "M3".to_string())],
        );
        assert_eq!(
            inf.fallos,
            ["cierre 8: nivel 2: vota M3, que está excluido por un conflicto de intereses"]
        );
    }

    #[test]
    fn una_sesion_se_avisa_y_no_se_calcula() {
        let mut a = apertura();
        a["modalidad"] = json!("sesion");
        let c = cierre(3, 3, true, true, "adoptado");
        let inf = informe(
            &a,
            &[CierreLeido {
                i: 8,
                ronda: 1,
                cierre: &c,
                votos: votos(V1),
            }],
            &[],
        );
        assert!(inf.fallos.is_empty() && inf.ok.is_empty());
        assert!(inf.avisos[0].contains("todavía no está en el registro"));
    }
}
