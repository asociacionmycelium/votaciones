//! Los cambios de composición (D42) y la rotación de la clave de la instancia
//! (D43) en el registro del órgano (`docs/registro/README.md`, «Los
//! contenidos» del registro del órgano).
//!
//! Sigue a `comprobar_composicion` y `comprobar_rotacion` del verificador de
//! referencia en Python (`docs/registro/ejemplos/registro_ejemplo.py`), con
//! los mismos mensajes y en el mismo orden, para que el primer fallo sea el
//! mismo.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use crate::credenciales::{Comprobada, Contexto, Estado, con_credenciales};
use crate::firmas::{Fallo, verificar_firma_de_miembro};
use crate::formato::{ETIQUETA_ACTO, jcs};
use crate::recibos::{self, ClaveInstancia};

/// Los motivos de una rotación de la clave: una lista cerrada (D43).
const MOTIVOS_CLAVE: [&str; 2] = ["rotacion", "compromiso"];

pub(crate) fn canonica(v: &Value) -> Result<Vec<u8>, Fallo> {
    jcs(v).map_err(|x| Fallo::new(x.0))
}

/// Un identificador de cargo: minúsculas, cifras y guiones bajos, empezando
/// por una letra (`$defs/id` del esquema de reglas).
fn es_id(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|p| p.is_ascii_lowercase())
        && c.all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == '_')
}

/// Es un acto de este tipo del registro de este órgano, con `"asunto": null`.
pub(crate) fn es_acto<'a>(acto: Option<&'a Value>, tipo: &str, organo: &str) -> Option<&'a Value> {
    acto.filter(|a| {
        a.get("formato").and_then(Value::as_str) == Some(ETIQUETA_ACTO)
            && a.get("tipo").and_then(Value::as_str) == Some(tipo)
            && a.get("organo").and_then(Value::as_str) == Some(organo)
            && a.get("asunto").is_some_and(Value::is_null)
    })
}

pub(crate) fn cabeza_anterior(acto: &Value, cabezas: &[String]) -> Result<(), Fallo> {
    let cabeza = acto.get("cabeza").and_then(Value::as_str);
    if cabezas.iter().any(|c| Some(c.as_str()) == cabeza) {
        Ok(())
    } else {
        Err(Fallo::new(
            "la cabeza que vio quien firma no es la de una entrada anterior del registro",
        ))
    }
}

/// El cargo y el voto de un cambio, si se pueden leer.
fn cargo_y_voto<'v>(c: &'v Map<String, Value>, m: &str) -> Result<(&'v str, bool), Fallo> {
    match (
        c.get("cargo").and_then(Value::as_str).filter(|x| es_id(x)),
        c.get("voto").and_then(Value::as_bool),
    ) {
        (Some(cargo), Some(voto)) => Ok((cargo, voto)),
        _ => Err(Fallo::new(format!("el cargo o el voto de {m} no se pueden leer"))),
    }
}

/// La firma de quien da fe, la última: un miembro del estado anterior, con el
/// cargo de `credenciales.da_fe` y una credencial activa. Devuelve su seudónimo
/// y el algoritmo de su firma, si es una passkey.
pub(crate) fn firma_de_quien_da_fe(
    estado: &Estado,
    acto: &Value,
    f: &Value,
    ctx: &Contexto<'_>,
) -> Result<(String, Option<String>), Fallo> {
    let s = f.get("miembro").and_then(Value::as_str);
    let Some(s) = s.filter(|s| estado.es_miembro(s)) else {
        return Err(Fallo::new(format!(
            "firma de {}: no está en la composición",
            s.unwrap_or("None")
        )));
    };
    if let Some(da_fe) = ctx.da_fe
        && estado.cargo(s) != Some(da_fe)
    {
        return Err(Fallo::new(format!(
            "firma de {s}: no tiene el cargo que da fe ({da_fe})"
        )));
    }
    let miembro = estado
        .miembro(s)
        .ok_or_else(|| Fallo::new(format!("firma de {s}: no está en la composición")))?;
    let alg = (|| {
        let firma = f.get("firma").ok_or_else(|| Fallo::new("falta «firma»"))?;
        verificar_firma_de_miembro(acto, firma, &miembro, ctx.instancia, ctx.confianza)
    })()
    .map_err(|x| Fallo::new(format!("firma de {s}: {}", x.0)))?;
    Ok((s.to_string(), alg))
}

/// Comprueba un cambio de composición (D42) con el estado anterior y, si vale,
/// lo aplica a `estado`. `ctx.da_fe` es el cargo que da fe antes del cambio; si
/// el acto lo cambia (D51), el nuevo va en `da_fe_nuevo`, y lo aplica quien llama. `estuvieron` son los seudónimos que han estado alguna
/// vez en el órgano. `cabezas` son las de las entradas anteriores del
/// registro del órgano.
pub(crate) fn composicion(
    estado: &mut Estado,
    estuvieron: &mut BTreeSet<String>,
    acto: Option<&Value>,
    firmas: Option<&Value>,
    cabezas: &[String],
    ctx: &Contexto<'_>,
) -> Result<Comprobada, Fallo> {
    let Some(acto) = es_acto(acto, "composicion", ctx.organo) else {
        return Err(Fallo::new("el acto no es un cambio de composición de este órgano"));
    };
    cabeza_anterior(acto, cabezas)?;
    let cambios = acto
        .get("cambios")
        .and_then(Value::as_array)
        .filter(|c| !c.is_empty())
        .ok_or_else(|| Fallo::new("«cambios» no es una lista con algún cambio"))?;

    // El estado después del cambio, aplicado en orden
    let mut nuevo = estado.clone();
    let mut vistos: BTreeSet<&str> = BTreeSet::new();
    let mut entran: Vec<(&str, Value)> = Vec::new();
    // Quienes entran sin credencial: no firman, y los respalda quien da fe (D68)
    let mut sin_credencial: Vec<&str> = Vec::new();
    let mut resumen: Vec<String> = Vec::new();
    let mut da_fe_nuevo: Option<&str> = None;
    let vacio = Map::new();
    for c in cambios {
        let c = c.as_object().unwrap_or(&vacio);
        let claves: BTreeSet<&str> = c.keys().map(String::as_str).collect();
        // El cambio del cargo que da fe (D51)
        if claves.contains("da_fe") {
            if claves != BTreeSet::from(["da_fe", "antes"]) {
                return Err(Fallo::new("el cambio del cargo que da fe no lleva justo da_fe y antes"));
            }
            let leer = |k: &str| c.get(k).and_then(Value::as_str).filter(|x| es_id(x));
            let (Some(nuevo_cargo), Some(antes)) = (leer("da_fe"), leer("antes")) else {
                return Err(Fallo::new("el cargo que da fe no se puede leer"));
            };
            if da_fe_nuevo.is_some() {
                return Err(Fallo::new("el cargo que da fe cambia más de una vez en el cambio"));
            }
            if let Some(da_fe) = ctx.da_fe
                && antes != da_fe
            {
                return Err(Fallo::new(format!(
                    "el cargo que da fe antes del cambio es {da_fe}, no {antes}"
                )));
            }
            if nuevo_cargo == antes {
                return Err(Fallo::new("el cambio del cargo que da fe no cambia nada"));
            }
            da_fe_nuevo = Some(nuevo_cargo);
            resumen.push(format!("el cargo que da fe pasa de {antes} a {nuevo_cargo}"));
            continue;
        }
        let m = ["entra", "sale", "cambia"]
            .iter()
            .find_map(|k| c.get(*k))
            .and_then(Value::as_str)
            .ok_or_else(|| Fallo::new("un cambio no es entra, sale ni cambia"))?;
        if !vistos.insert(m) {
            return Err(Fallo::new(format!("{m} está más de una vez en el cambio")));
        }
        if claves.contains("entra") {
            let con_credencial = claves.contains("credencial");
            if claves != BTreeSet::from(["entra", "cargo", "voto", "credencial"])
                && claves != BTreeSet::from(["entra", "cargo", "voto"])
            {
                return Err(Fallo::new(format!(
                    "la entrada de {m} no lleva justo cargo, voto y credencial"
                )));
            }
            if estuvieron.contains(m) {
                return Err(Fallo::new(format!("{m} ya está o estuvo en el órgano")));
            }
            let (cargo, voto) = cargo_y_voto(c, m)?;
            if !con_credencial {
                let miembro = json!({"miembro": m, "cargo": cargo, "voto": voto, "credenciales": []});
                nuevo.miembros.push((m.to_string(), miembro));
                nuevo.activas.insert(m.to_string(), vec![]);
                sin_credencial.push(m);
                resumen.push(format!("entra {m} ({cargo}), sin credencial"));
                continue;
            }
            let cred = c
                .get("credencial")
                .filter(|x| x.is_object())
                .ok_or_else(|| Fallo::new(format!("la credencial de {m} no se puede leer")))?;
            let cred_jcs = canonica(cred)?;
            for x in nuevo.activas.values().flatten() {
                if canonica(x)? == cred_jcs {
                    return Err(Fallo::new(format!("la credencial de {m} ya está activa")));
                }
            }
            let miembro = json!({"miembro": m, "cargo": cargo, "voto": voto, "credenciales": [cred]});
            nuevo.miembros.push((m.to_string(), miembro));
            nuevo.activas.insert(m.to_string(), vec![cred.clone()]);
            entran.push((m, cred.clone()));
            resumen.push(format!("entra {m} ({cargo})"));
        } else if claves.contains("sale") {
            if claves != BTreeSet::from(["sale"]) {
                return Err(Fallo::new(format!("la salida de {m} lleva algo más")));
            }
            if !nuevo.es_miembro(m) {
                return Err(Fallo::new(format!("{m} no está en la composición")));
            }
            nuevo.miembros.retain(|(i, _)| i != m);
            nuevo.activas.remove(m);
            resumen.push(format!("sale {m}"));
        } else {
            if claves != BTreeSet::from(["cambia", "cargo", "voto"]) {
                return Err(Fallo::new(format!("el cambio de {m} no lleva justo cargo y voto")));
            }
            let Some((_, actual)) = nuevo.miembros.iter_mut().find(|(i, _)| i == m) else {
                return Err(Fallo::new(format!("{m} no está en la composición")));
            };
            let (cargo, voto) = cargo_y_voto(c, m)?;
            if actual.get("cargo").and_then(Value::as_str) == Some(cargo)
                && actual.get("voto").and_then(Value::as_bool) == Some(voto)
            {
                return Err(Fallo::new(format!("el cambio de {m} no cambia nada")));
            }
            if let Some(o) = actual.as_object_mut() {
                o.insert("cargo".into(), cargo.into());
                o.insert("voto".into(), voto.into());
            }
            let con_voto = if voto { "con" } else { "sin" };
            resumen.push(format!("cambia {m} ({cargo}, {con_voto} voto)"));
        }
    }

    // Las firmas: cada miembro que entra, con su credencial nueva, y al final quien da fe
    let firmas = firmas
        .and_then(Value::as_array)
        .filter(|f| f.len() == entran.len() + 1)
        .ok_or_else(|| {
            Fallo::new("un cambio de composición lleva la firma de cada miembro que entra y la de quien da fe")
        })?;
    let mut algoritmos = Vec::new();
    for (f, (m, cred)) in firmas.iter().zip(&entran) {
        if f.get("miembro").and_then(Value::as_str) != Some(*m) {
            return Err(Fallo::new(format!("falta la firma de {m}, que entra, en su sitio")));
        }
        let miembro = nuevo
            .miembros
            .iter()
            .find(|(i, _)| i == m)
            .map(|(_, v)| con_credenciales(v, vec![cred.clone()]))
            .ok_or_else(|| Fallo::new(format!("{m} no está en la composición")))?;
        let alg = (|| {
            let firma = f.get("firma").ok_or_else(|| Fallo::new("falta «firma»"))?;
            verificar_firma_de_miembro(acto, firma, &miembro, ctx.instancia, ctx.confianza)
        })()
        .map_err(|x| Fallo::new(format!("firma de {m} con la credencial nueva: {}", x.0)))?;
        algoritmos.extend(alg.map(|a| (m.to_string(), a)));
    }
    let ultima = firmas.last().unwrap_or(&Value::Null);
    let (s, alg) = firma_de_quien_da_fe(estado, acto, ultima, ctx)?;
    algoritmos.extend(alg.map(|a| (s.clone(), a)));
    let mut avisos = Vec::new();
    if !sin_credencial.is_empty() {
        avisos.push(format!(
            "{} miembro(s) sin credencial ({}): los respalda solo la firma de quien da fe",
            sin_credencial.len(),
            sin_credencial.join(", ")
        ));
    }
    match ctx.da_fe {
        None => avisos.push(format!(
            "sin las reglas no se comprueba que {s} tenga el cargo que da fe, ni que quede alguien con él"
        )),
        Some(da_fe) => {
            let despues = da_fe_nuevo.unwrap_or(da_fe);
            if !nuevo.miembros.iter().any(|(m, v)| {
                // Quien entra ahora sin credencial no puede dar fe de nada (D68)
                v.get("cargo").and_then(Value::as_str) == Some(despues) && !sin_credencial.contains(&m.as_str())
            }) {
                return Err(Fallo::new(format!(
                    "después del cambio no queda ningún miembro con el cargo que da fe ({despues})"
                )));
            }
        }
    }

    let mut quienes: Vec<&str> = entran.iter().map(|(m, _)| *m).collect();
    quienes.push(&s);
    let texto = format!("{}; firmado por {}", resumen.join(", "), quienes.join(" y "));
    estuvieron.extend(entran.iter().map(|(m, _)| m.to_string()));
    estuvieron.extend(sin_credencial.iter().map(|m| m.to_string()));
    *estado = nuevo;
    Ok(Comprobada {
        texto,
        algoritmos,
        avisos,
        fuera_del_censo: None,
        otro_cargo: None,
        da_fe_nuevo: da_fe_nuevo.map(String::from),
    })
}

/// Comprueba una rotación de la clave de la instancia (D43) con el estado del
/// registro. `ids` son los de las claves que ya han estado en el registro.
/// Devuelve la clave nueva con lo que se ha comprobado.
pub(crate) fn rotacion(
    estado: &Estado,
    ids: &[&str],
    acto: Option<&Value>,
    firmas: Option<&Value>,
    cabezas: &[String],
    ctx: &Contexto<'_>,
) -> Result<(ClaveInstancia, String, Comprobada), Fallo> {
    let Some(acto) = es_acto(acto, "clave_instancia", ctx.organo) else {
        return Err(Fallo::new(
            "el acto no es una rotación de la clave de la instancia de este órgano",
        ));
    };
    cabeza_anterior(acto, cabezas)?;
    let clave = recibos::leer_clave_instancia(acto)?;
    if ids.contains(&clave.id.as_str()) {
        return Err(Fallo::new("la clave ya estuvo en el registro del órgano"));
    }
    let motivo = acto
        .get("motivo")
        .and_then(Value::as_str)
        .filter(|m| MOTIVOS_CLAVE.contains(m))
        .ok_or_else(|| Fallo::new("el motivo no es rotacion ni compromiso"))?;
    let [f] = firmas.and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default() else {
        return Err(Fallo::new(
            "una rotación de la clave lleva una firma: la de quien da fe",
        ));
    };
    let (s, alg) = firma_de_quien_da_fe(estado, acto, f, ctx)?;
    let mut avisos = Vec::new();
    if ctx.da_fe.is_none() {
        avisos.push(format!(
            "sin las reglas no se comprueba que {s} tenga el cargo que da fe"
        ));
    }
    Ok((
        clave,
        motivo.to_string(),
        Comprobada {
            texto: format!("clave de la instancia nueva ({motivo}), firmada por {s}"),
            algoritmos: alg.map(|a| (s, a)).into_iter().collect(),
            avisos,
            fuera_del_censo: None,
            otro_cargo: None,
            da_fe_nuevo: None,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::es_id;

    #[test]
    fn un_cargo_es_un_identificador() {
        assert!(es_id("secretaria"));
        assert!(es_id("vocal_2"));
        assert!(!es_id(""));
        assert!(!es_id("Secretaria"));
        assert!(!es_id("2vocal"));
        assert!(!es_id("vocal-2"));
    }
}
