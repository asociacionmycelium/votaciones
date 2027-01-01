//! Los votantes invitados (D72; `docs/registro/README.md`, «Votantes
//! invitados»): personas que no son miembros del órgano y votan solo en los
//! asuntos que las llevan en su apertura.
//!
//! Van siempre en una lista aparte, en el registro del órgano y en el asunto:
//! la composición y el censo no cambian. Así una delegación en un invitado, o
//! algo registrado en su nombre (D68), falla porque no está en el censo.
//!
//! Sigue a `comprobar_invitados` y `leer_invitados` del verificador de
//! referencia en Python (`docs/registro/ejemplos/registro_ejemplo.py`), con los
//! mismos mensajes y en el mismo orden, para que el primer fallo sea el mismo.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use crate::cambios::{cabeza_anterior, canonica, es_acto, firma_de_quien_da_fe};
use crate::credenciales::{Comprobada, Contexto, Estado};
use crate::firmas::{Fallo, verificar_firma_de_miembro};

/// El tipo del acto en el registro del órgano.
pub(crate) const TIPO: &str = "invitados";

/// Lo que puede firmar un invitado en un asunto: no dirige el procedimiento.
pub(crate) const ACTOS: [&str; 4] = ["voto", "asistencia", "retirada", "conflicto"];

/// Los votantes invitados de una apertura, en su orden: cada uno con su
/// seudónimo y sus credenciales. Sin el campo, ninguno.
pub(crate) fn leer(apertura: &Value, censo: &[Value]) -> Result<Vec<(String, Value)>, Fallo> {
    let Some(campo) = apertura.get("invitados") else {
        return Ok(Vec::new());
    };
    let lista = campo
        .as_array()
        .filter(|l| !l.is_empty())
        .ok_or_else(|| Fallo::new("«invitados» no es una lista con algún votante invitado"))?;
    let mut usadas = BTreeSet::new();
    for c in censo
        .iter()
        .filter_map(|m| m.get("credenciales").and_then(Value::as_array))
        .flatten()
    {
        usadas.insert(canonica(c)?);
    }
    let mut invitados: Vec<(String, Value)> = Vec::new();
    for x in lista {
        let ilegible = || Fallo::new("un votante invitado no lleva justo su seudónimo y sus credenciales");
        let o = x.as_object().filter(|o| o.len() == 2).ok_or_else(ilegible)?;
        let m = o.get("miembro").and_then(Value::as_str).ok_or_else(ilegible)?;
        let credenciales = o
            .get("credenciales")
            .and_then(Value::as_array)
            .filter(|c| !c.is_empty() && c.iter().all(Value::is_object))
            .ok_or_else(ilegible)?;
        if invitados.iter().any(|(i, _)| i == m) {
            return Err(Fallo::new(format!("{m} está más de una vez entre los invitados")));
        }
        if censo
            .iter()
            .any(|c| c.get("miembro").and_then(Value::as_str) == Some(m))
        {
            return Err(Fallo::new(format!(
                "{m} está en el censo y también entre los invitados"
            )));
        }
        for c in credenciales {
            if !usadas.insert(canonica(c)?) {
                return Err(Fallo::new(format!(
                    "una credencial de {m}, votante invitado, está dos veces en la apertura"
                )));
            }
        }
        invitados.push((m.to_string(), x.clone()));
    }
    Ok(invitados)
}

/// Comprueba un acto `invitados` del registro del órgano con el estado anterior
/// y, si vale, lo aplica a `estado`. `estuvieron` son los seudónimos que han
/// estado alguna vez en la composición o entre los invitados.
pub(crate) fn comprobar(
    estado: &mut Estado,
    estuvieron: &mut BTreeSet<String>,
    acto: Option<&Value>,
    firmas: Option<&Value>,
    cabezas: &[String],
    ctx: &Contexto<'_>,
) -> Result<Comprobada, Fallo> {
    let Some(acto) = es_acto(acto, TIPO, ctx.organo) else {
        return Err(Fallo::new("el acto no es de los invitados de este órgano"));
    };
    cabeza_anterior(acto, cabezas)?;
    let cambios = acto
        .get("cambios")
        .and_then(Value::as_array)
        .filter(|c| !c.is_empty())
        .ok_or_else(|| Fallo::new("«cambios» no es una lista con algún cambio"))?;

    let mut nuevo = estado.clone();
    let mut vistos: BTreeSet<&str> = BTreeSet::new();
    let mut entran: Vec<(&str, &Value)> = Vec::new();
    let mut resumen: Vec<String> = Vec::new();
    let vacio = Map::new();
    for c in cambios {
        let c = c.as_object().unwrap_or(&vacio);
        let m = ["invita", "retira"]
            .iter()
            .find_map(|k| c.get(*k))
            .and_then(Value::as_str)
            .ok_or_else(|| Fallo::new("un cambio no es invita ni retira"))?;
        if !vistos.insert(m) {
            return Err(Fallo::new(format!("{m} está más de una vez en el cambio")));
        }
        if c.contains_key("invita") {
            let cred = c
                .get("credencial")
                .filter(|_| c.len() == 2)
                .ok_or_else(|| Fallo::new(format!("la invitación de {m} no lleva justo su credencial")))?;
            if estuvieron.contains(m) {
                return Err(Fallo::new(format!(
                    "{m} ya está o estuvo en el órgano o entre sus invitados"
                )));
            }
            if !cred.is_object() {
                return Err(Fallo::new(format!("la credencial de {m} no se puede leer")));
            }
            let cred_jcs = canonica(cred)?;
            for x in nuevo.activas.values().flatten() {
                if canonica(x)? == cred_jcs {
                    return Err(Fallo::new(format!("la credencial de {m} ya está activa")));
                }
            }
            nuevo.invitados.push((m.to_string(), json!({ "miembro": m })));
            nuevo.activas.insert(m.to_string(), vec![cred.clone()]);
            entran.push((m, cred));
            resumen.push(format!("invita a {m}"));
        } else {
            if c.len() != 1 {
                return Err(Fallo::new(format!(
                    "la retirada de la invitación de {m} lleva algo más"
                )));
            }
            if !nuevo.es_invitado(m) {
                return Err(Fallo::new(format!("{m} no está entre los invitados")));
            }
            nuevo.invitados.retain(|(i, _)| i != m);
            nuevo.activas.remove(m);
            nuevo.fe.remove(m);
            resumen.push(format!("retira la invitación de {m}"));
        }
    }

    // Las firmas: cada invitado, con su credencial nueva, y al final quien da fe
    let firmas = firmas
        .and_then(Value::as_array)
        .filter(|f| f.len() == entran.len() + 1)
        .ok_or_else(|| Fallo::new("el acto lleva la firma de cada persona a la que invita y la de quien da fe"))?;
    let mut algoritmos = Vec::new();
    for (f, (m, cred)) in firmas.iter().zip(&entran) {
        if f.get("miembro").and_then(Value::as_str) != Some(*m) {
            return Err(Fallo::new(format!(
                "falta la firma de {m}, a quien invita, en su sitio"
            )));
        }
        let persona = json!({ "miembro": m, "credenciales": [cred] });
        let alg = f
            .get("firma")
            .ok_or_else(|| Fallo::new("falta «firma»"))
            .and_then(|firma| verificar_firma_de_miembro(acto, firma, &persona, ctx.instancia, ctx.confianza))
            .map_err(|x| Fallo::new(format!("firma de {m} con la credencial nueva: {}", x.0)))?;
        algoritmos.extend(alg.map(|a| (m.to_string(), a)));
    }
    let (s, alg) = firma_de_quien_da_fe(estado, acto, firmas.last().unwrap_or(&Value::Null), ctx)?;
    algoritmos.extend(alg.map(|a| (s.clone(), a)));
    let mut avisos = Vec::new();
    if ctx.da_fe.is_none() {
        avisos.push(format!(
            "sin las reglas no se comprueba que {s} tenga el cargo que da fe"
        ));
    }

    for (m, cred) in &entran {
        nuevo.da_fe_de(m, canonica(cred)?, &s);
        estuvieron.insert(m.to_string());
    }
    let mut quienes: Vec<&str> = entran.iter().map(|(m, _)| *m).collect();
    quienes.push(&s);
    let texto = format!("{}; firmado por {}", resumen.join(", "), quienes.join(" y "));
    *estado = nuevo;
    Ok(Comprobada {
        texto,
        algoritmos,
        avisos,
        fuera_del_censo: None,
        otro_cargo: None,
        da_fe_nuevo: None,
    })
}
