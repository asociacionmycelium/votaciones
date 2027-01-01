//! El cálculo del resultado (nivel 2) da lo que dicen los casos de
//! `docs/modelo-de-reglas/casos/resultado.json`, y no depende del tamaño del
//! órgano. Todos los datos son inventados.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde_json::Value;
use votaciones_reglas::{
    DelegacionDeVoto, Entrada, MiembroDelCenso, Modalidad, Motivo, NumeroDeConvocatoria, OpcionDeVoto, Resultado,
    calcular, cargar,
};

fn modelo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/modelo-de-reglas")
}

fn leer(ruta: PathBuf) -> String {
    std::fs::read_to_string(&ruta).unwrap_or_else(|e| panic!("{}: {e}", ruta.display()))
}

#[test]
fn los_casos_dan_lo_esperado() {
    let casos: Value = serde_json::from_str(&leer(modelo().join("casos/resultado.json"))).unwrap();
    assert_eq!(casos["formato"], "votaciones/v1/casos-resultado");
    let censos = &casos["censos"];
    let lista = casos["casos"].as_array().unwrap();
    assert!(lista.len() >= 25);
    for caso in lista {
        let nombre = caso["nombre"].as_str().unwrap();
        let yaml = leer(modelo().join("ejemplos").join(caso["reglas"].as_str().unwrap()));
        let reglas = cargar(&yaml).unwrap_or_else(|e| panic!("{nombre}: {e:?}"));
        let mut entrada = caso["entrada"].clone();
        if let Some(censo) = entrada["censo"].as_str() {
            entrada["censo"] = censos[censo].clone();
        }
        let entrada: Entrada = serde_json::from_value(entrada).unwrap_or_else(|e| panic!("{nombre}: {e}"));
        match (calcular(&reglas, &entrada), caso.get("esperado"), caso.get("error")) {
            (Ok(calculo), Some(esperado), None) => {
                assert_eq!(&serde_json::to_value(calculo).unwrap(), esperado, "{nombre}");
            }
            (Err(e), None, Some(error)) => assert_eq!(e.0, error.as_str().unwrap(), "{nombre}"),
            (obtenido, _, _) => panic!("{nombre}: no se esperaba {obtenido:?}"),
        }
    }
}

/// La Junta de prueba A, con una mayoría cualificada sobre los miembros con voto.
fn reglas_dos_tercios() -> votaciones_reglas::Reglas {
    let yaml = leer(modelo().join("ejemplos/junta-de-prueba-a.yaml"));
    let de = "mayoria:\n  minimo: { mas_de: \"1/2\" }\n  base: votos_a_favor_y_en_contra";
    assert_eq!(yaml.matches(de).count(), 1);
    let yaml = yaml.replace(
        de,
        "mayoria:\n  minimo: { al_menos: \"2/3\" }\n  base: miembros_con_voto",
    );
    cargar(&yaml).unwrap()
}

/// Un órgano de `n` miembros con voto, por escrito: votan `a_favor` a favor y
/// `en_contra` en contra.
fn organo(n: usize, a_favor: usize, en_contra: usize) -> Entrada {
    let censo: Vec<MiembroDelCenso> = (1..=n)
        .map(|i| MiembroDelCenso {
            miembro: format!("M{i}"),
            cargo: None,
            voto: true,
        })
        .collect();
    let votos: BTreeMap<String, OpcionDeVoto> = censo
        .iter()
        .take(a_favor + en_contra)
        .enumerate()
        .map(|(i, m)| {
            let o = if i < a_favor {
                OpcionDeVoto::AFavor
            } else {
                OpcionDeVoto::EnContra
            };
            (m.miembro.clone(), o)
        })
        .collect();
    Entrada {
        tipo_de_asunto: "acuerdo".into(),
        censo,
        invitados: Default::default(),
        excluidos: Default::default(),
        modalidad: Modalidad::ProcedimientoEscrito,
        repeticiones_hechas: 0,
        repeticiones_sin_quorum: 0,
        votos,
    }
}

#[test]
fn el_calculo_no_depende_del_tamano_del_organo() {
    let reglas = reglas_dos_tercios();
    let adoptado = Resultado::Adoptado {
        motivo: Motivo::Mayoria,
    };
    let rechazado = Resultado::Rechazado {
        motivo: Motivo::Mayoria,
    };
    // (miembros, a favor, en contra, resultado): los límites exactos de 2/3.
    for (n, a, c, esperado) in [
        (1, 1, 0, adoptado),
        (5, 4, 1, adoptado),
        (5, 3, 2, rechazado),
        (999, 666, 333, adoptado),
        (999, 665, 334, rechazado),
        (1000, 667, 333, adoptado),
        (1000, 666, 334, rechazado),
    ] {
        let calculo = calcular(&reglas, &organo(n, a, c)).unwrap();
        assert_eq!(calculo.resultado, esperado, "{n} miembros, {a} a favor");
        let mayoria = calculo.mayoria.unwrap();
        assert_eq!((mayoria.base, mayoria.a_favor), (n as u64, a as u64));
    }
    // Quórum de más de la mitad: con 1000 miembros, 500 no bastan y 501 sí.
    let sin = calcular(&reglas, &organo(1000, 500, 0)).unwrap();
    assert_eq!(sin.resultado, Resultado::SinQuorum);
    let con = calcular(&reglas, &organo(1000, 501, 0)).unwrap();
    assert!(con.quorum.unwrap().cumple);
}

/// La Junta de prueba con votantes invitados, con un trozo cambiado.
fn reglas_con_invitados(de: &str, a: &str) -> votaciones_reglas::Reglas {
    let yaml = leer(modelo().join("ejemplos/junta-de-prueba-con-invitados.yaml"));
    assert_eq!(yaml.matches(de).count(), 1);
    cargar(&yaml.replace(de, a)).unwrap()
}

#[test]
fn un_tipo_de_asunto_que_no_admite_invitados() {
    let acuerdo = "  acuerdo: { se_vota: true }\n";
    let reglas = reglas_con_invitados(acuerdo, &format!("{acuerdo}  cuentas: {{ se_vota: true }}\n"));
    let mut entrada = organo(3, 3, 0);
    entrada.invitados = BTreeSet::from(["I1".to_string()]);
    assert!(calcular(&reglas, &entrada).is_ok());
    entrada.tipo_de_asunto = "cuentas".into();
    assert_eq!(
        calcular(&reglas, &entrada).unwrap_err().0,
        "el tipo de asunto «cuentas» no admite votantes invitados"
    );
    // Sin invitados, el mismo asunto se vota como siempre.
    entrada.invitados.clear();
    assert!(calcular(&reglas, &entrada).is_ok());
}

#[test]
fn un_invitado_asiste_pero_ni_delega_ni_recibe_delegaciones() {
    // Ni siquiera con el valor más abierto de `delegacion.en`.
    let reglas = reglas_con_invitados(
        "delegacion:\n  permitida: false\n",
        "delegacion:\n  permitida: true\n  en: cualquier_miembro\n  maximo_por_persona: 1\n  \
         constancia: firma_electronica\n  alcance: por_asunto\n",
    );
    let con = |presentes: &[&str], delegacion: Option<(&str, &str)>| {
        let mut entrada = organo(3, 1, 0);
        entrada.invitados = BTreeSet::from(["I1".to_string()]);
        entrada.modalidad = Modalidad::Sesion {
            convocatoria: NumeroDeConvocatoria::Primera,
            presentes: presentes.iter().map(ToString::to_string).collect(),
            delegaciones: delegacion
                .map(|(de, en)| DelegacionDeVoto {
                    de: de.into(),
                    en: en.into(),
                })
                .into_iter()
                .collect(),
        };
        calcular(&reglas, &entrada)
    };
    let quorum = con(&["M1", "M2", "I1"], None).unwrap().quorum.unwrap();
    assert_eq!((quorum.base, quorum.asistentes, quorum.cumple), (4, 3, true));
    assert_eq!(
        con(&["M1", "I1"], Some(("M2", "I1"))).unwrap_err().0,
        "M2 delega en I1, que no puede recibir la delegación"
    );
    assert_eq!(
        con(&["M1", "M2"], Some(("I1", "M1"))).unwrap_err().0,
        "delega I1, que no tiene voto en el censo"
    );
    assert!(con(&["M1"], Some(("M2", "M1"))).is_ok());
}
