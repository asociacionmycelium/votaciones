//! El registro del órgano en el servidor (D15, D16, D33).
//!
//! **La constitución** la firman todos los miembros sobre el mismo acto, cada
//! uno cuando quiere y desde donde quiere: las firmas son asíncronas. Quien la
//! prepara sube un borrador; cada miembro lo firma, y el servidor guarda su
//! firma con el borrador, fuera del registro. Cuando llega la última, la
//! pasa por el verificador, la escribe como la entrada 0 del registro del
//! órgano y la sella. Si se cambia el acto, las firmas que había dejan de
//! valer y se descartan.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};
use votaciones_registro::firmas::{Instancia, verificar_firma_de_miembro};
use votaciones_registro::formato::{ETIQUETA_ACTO, hash_entrada};
use votaciones_registro::verificar_organo;
use votaciones_reglas::fecha_unix;

use crate::aceptar::{Rechazo, organo_de};
use crate::almacen::{Almacen, Error, montar_exportacion, nonce_hex, nueva_cabecera};
use crate::clave::ClaveInstancia;
use crate::config::{Config, Organo};
use crate::sellador::{Sellador, sellar};

/// Los campos del acto de la constitución.
const CAMPOS_DEL_ACTO: &[&str] = &[
    "asunto",
    "clave_instancia",
    "composicion",
    "fecha",
    "formato",
    "instancia",
    "organo",
    "tipo",
];

/// La exportación del registro del órgano, o `None` si no está constituido.
pub async fn registro<A: Almacen>(almacen: &A, organo: &str) -> Result<Option<Value>, Rechazo> {
    match almacen.exportar(organo, None).await {
        Ok(v) => Ok(Some(v)),
        Err(Error::NoExiste(_)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// La posición actual del registro del órgano (`{n, cabeza}`), la que cita la
/// apertura de un asunto, con la composición en esa posición. Hasta que haya
/// altas, bajas y cambios de composición (D25), es la de la constitución.
pub fn posicion(registro: &Value) -> Option<Value> {
    let entradas = registro.get("entradas")?.as_array()?;
    let ultima = entradas.last()?.get("cabecera")?;
    let composicion = entradas.first()?.get("contenido")?.get("acto")?.get("composicion")?;
    Some(json!({
        "n": ultima.get("n")?,
        "cabeza": hash_entrada(ultima).ok()?,
        "composicion": composicion,
    }))
}

/// Cómo va la constitución del órgano: constituido, con un borrador y quién lo
/// ha firmado, o sin nada.
pub async fn estado<A: Almacen>(almacen: &A, config: &Config, organo: &str) -> Result<Value, Rechazo> {
    organo_de(config, organo)?;
    if let Some(r) = registro(almacen, organo).await? {
        return Ok(json!({ "constituido": true, "registro_organo": posicion(&r) }));
    }
    Ok(match almacen.borrador(organo).await? {
        None => json!({ "constituido": false, "acto": null }),
        Some(b) => estado_del_borrador(&b, &[]),
    })
}

fn estado_del_borrador(borrador: &Value, descartadas: &[String]) -> Value {
    let firmas = borrador.get("firmas").and_then(Value::as_object);
    let miembros = miembros_de(borrador.get("acto").unwrap_or(&Value::Null));
    let (firmado, faltan): (Vec<&str>, Vec<&str>) = miembros
        .iter()
        .copied()
        .partition(|m| firmas.is_some_and(|f| f.contains_key(*m)));
    json!({
        "constituido": false,
        "acto": borrador.get("acto"),
        "firmado_por": firmado,
        "faltan": faltan,
        "descartadas": descartadas,
    })
}

/// Los miembros de la composición del acto, en su orden.
fn miembros_de(acto: &Value) -> Vec<&str> {
    acto.get("composicion")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| m.get("miembro").and_then(Value::as_str))
        .collect()
}

/// Guarda el borrador de la constitución (`{"acto": …}`), después de comprobar
/// lo que el verificador no puede saber: que es para esta instancia, con su
/// clave, los cargos de sus reglas y algoritmos que acepta. Si el acto es el
/// mismo que el del borrador guardado, conserva sus firmas; si no, las
/// descarta y lo dice.
pub async fn proponer<A: Almacen>(
    almacen: &A,
    config: &Config,
    clave: &ClaveInstancia,
    organo: &str,
    cuerpo: &Value,
    ahora: i64,
) -> Result<Value, Rechazo> {
    let org = organo_de(config, organo)?;
    if registro(almacen, organo).await?.is_some() {
        return Err(Rechazo::Conflicto(format!("el órgano {organo} ya está constituido")));
    }
    let acto = match cuerpo.as_object() {
        Some(o) if o.len() == 1 => o.get("acto").ok_or_else(|| Rechazo::Peticion("falta «acto»".into()))?,
        _ => return Err(Rechazo::Peticion("el cuerpo es {\"acto\": …}".into())),
    };
    comprobar_acto(config, org, clave, organo, acto, ahora)?;
    let previo = almacen.borrador(organo).await?;
    let (firmas, descartadas) = match &previo {
        Some(b) if b.get("acto") == Some(acto) => (b.get("firmas").cloned().unwrap_or_else(|| json!({})), vec![]),
        Some(b) => (
            json!({}),
            b.get("firmas")
                .and_then(Value::as_object)
                .map(|f| f.keys().cloned().collect())
                .unwrap_or_default(),
        ),
        None => (json!({}), vec![]),
    };
    let borrador = json!({ "acto": acto, "firmas": firmas });
    almacen.guardar_borrador(organo, &borrador).await?;
    Ok(estado_del_borrador(&borrador, &descartadas))
}

fn comprobar_acto(
    config: &Config,
    org: &Organo,
    clave: &ClaveInstancia,
    organo: &str,
    acto: &Value,
    ahora: i64,
) -> Result<(), Rechazo> {
    let peticion = |m: &str| Rechazo::Peticion(format!("constitución: {m}"));
    let campos = acto.as_object().ok_or_else(|| peticion("el acto no es un objeto"))?;
    let claves: Vec<&str> = campos.keys().map(String::as_str).collect();
    if claves != CAMPOS_DEL_ACTO {
        return Err(peticion(&format!(
            "el acto lleva exactamente estos campos: {}",
            CAMPOS_DEL_ACTO.join(", ")
        )));
    }
    if acto.get("formato").and_then(Value::as_str) != Some(ETIQUETA_ACTO)
        || acto.get("tipo").and_then(Value::as_str) != Some("constitucion")
        || acto.get("organo").and_then(Value::as_str) != Some(organo)
        || !acto.get("asunto").is_some_and(Value::is_null)
    {
        return Err(peticion(&format!(
            "el acto no es una constitución del órgano {organo} (formato, tipo, órgano y \"asunto\": null)"
        )));
    }
    let instancia = acto.get("instancia");
    if instancia.and_then(|i| i.get("origen")).and_then(Value::as_str) != Some(config.instancia.origen.as_str())
        || instancia.and_then(|i| i.get("rp_id")).and_then(Value::as_str) != Some(config.instancia.rp_id.as_str())
        || instancia.and_then(Value::as_object).map(Map::len) != Some(2)
    {
        return Err(Rechazo::Acto(vec![format!(
            "la constitución es para otra instancia; la de esta es {} ({})",
            config.instancia.origen, config.instancia.rp_id
        )]));
    }
    if acto.get("clave_instancia") != Some(&clave.json()) {
        return Err(Rechazo::Acto(vec![format!(
            "la clave de la instancia no es la de esta instancia (id {})",
            clave.id()
        )]));
    }
    match acto.get("fecha").and_then(Value::as_str).and_then(fecha_unix) {
        Some(f) if f <= ahora => {}
        Some(_) => return Err(peticion("la fecha del acto está en el futuro")),
        None => return Err(peticion("la fecha del acto no es RFC 3339 en UTC")),
    }
    let composicion = acto
        .get("composicion")
        .and_then(Value::as_array)
        .filter(|c| !c.is_empty())
        .ok_or_else(|| peticion("la composición es una lista con algún miembro"))?;
    let mut vistos = BTreeSet::new();
    for m in composicion {
        let miembro = m
            .get("miembro")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| peticion("cada miembro tiene su seudónimo en «miembro»"))?;
        if !vistos.insert(miembro) {
            return Err(peticion(&format!("{miembro} está dos veces en la composición")));
        }
        match m.get("cargo") {
            Some(Value::Null) => {}
            Some(Value::String(c)) if org.reglas.cargos.contains(c) => {}
            _ => {
                return Err(peticion(&format!(
                    "el cargo de {miembro} no es de las reglas del órgano ({}) ni null",
                    org.reglas.cargos.join(", ")
                )));
            }
        }
        if !m.get("voto").is_some_and(Value::is_boolean) {
            return Err(peticion(&format!("«voto» de {miembro} es true o false")));
        }
        let credenciales = m
            .get("credenciales")
            .and_then(Value::as_array)
            .filter(|c| !c.is_empty())
            .ok_or_else(|| peticion(&format!("{miembro} no tiene credenciales")))?;
        for c in credenciales {
            if c.get("metodo").and_then(Value::as_str) != Some("webauthn") {
                continue;
            }
            let alg = c.get("alg").and_then(Value::as_str).unwrap_or("?");
            if !config.algoritmos.iter().any(|a| a == alg) {
                return Err(Rechazo::Acto(vec![format!(
                    "una credencial de {miembro} usa {alg}, que esta instancia no acepta ({})",
                    config.algoritmos.join(", ")
                )]));
            }
        }
    }
    Ok(())
}

/// Añade la firma de un miembro (`{"miembro", "firma"}`) al borrador de la
/// constitución. Con la última, escribe la constitución, la sella y borra el
/// borrador. Devuelve cómo queda.
#[allow(clippy::too_many_arguments)]
pub async fn firmar<A: Almacen, S: Sellador>(
    almacen: &A,
    config: &Config,
    sellador: &S,
    organo: &str,
    cuerpo: &Value,
    fecha: &str,
    nonce: &[u8; 32],
) -> Result<Value, Rechazo> {
    organo_de(config, organo)?;
    if registro(almacen, organo).await?.is_some() {
        return Err(Rechazo::Conflicto(format!("el órgano {organo} ya está constituido")));
    }
    let (miembro, firma) = match cuerpo.as_object() {
        Some(o) if o.len() == 2 => (
            o.get("miembro")
                .and_then(Value::as_str)
                .ok_or_else(|| Rechazo::Peticion("falta «miembro»".into()))?,
            o.get("firma")
                .ok_or_else(|| Rechazo::Peticion("falta «firma»".into()))?,
        ),
        _ => return Err(Rechazo::Peticion("el cuerpo es {\"miembro\": …, \"firma\": …}".into())),
    };
    let mut borrador = almacen
        .borrador(organo)
        .await?
        .ok_or_else(|| Rechazo::NoExiste(format!("el borrador de la constitución de {organo}")))?;
    let acto = borrador.get("acto").cloned().unwrap_or(Value::Null);
    let composicion = acto
        .get("composicion")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let datos = composicion
        .iter()
        .find(|m| m.get("miembro").and_then(Value::as_str) == Some(miembro))
        .ok_or_else(|| Rechazo::Acto(vec![format!("{miembro} no está en la composición")]))?;
    let firmas = borrador
        .get_mut("firmas")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| Rechazo::Peticion("el borrador guardado no tiene firmas".into()))?;
    if firmas.contains_key(miembro) {
        return Err(Rechazo::Conflicto(format!("{miembro} ya ha firmado la constitución")));
    }
    let instancia = Instancia {
        origen: &config.instancia.origen,
        rp_id: &config.instancia.rp_id,
    };
    verificar_firma_de_miembro(&acto, firma, datos, &instancia, &config.confianza)
        .map_err(|f| Rechazo::Acto(vec![format!("la firma de {miembro} no vale: {}", f.0)]))?;
    firmas.insert(miembro.to_string(), firma.clone());

    let miembros = miembros_de(&acto);
    if !miembros.iter().all(|m| firmas.contains_key(*m)) {
        almacen.guardar_borrador(organo, &borrador).await?;
        return Ok(estado_del_borrador(&borrador, &[]));
    }

    // La última firma: la constitución, con las firmas en el orden de la composición.
    let lista: Vec<Value> = miembros
        .iter()
        .map(|m| json!({ "miembro": m, "firma": firmas[*m] }))
        .collect();
    let contenido = json!({ "acto": acto, "firmas": lista });
    let cabecera = nueva_cabecera(organo, None, None, "constitucion", fecha, &contenido, nonce)
        .map_err(|e| Rechazo::Peticion(e.to_string()))?;
    let candidata = montar_exportacion(
        organo,
        None,
        None,
        vec![(cabecera.clone(), Some((contenido.clone(), nonce_hex(nonce))))],
        vec![],
    );
    let bytes = serde_json::to_vec(&candidata).map_err(|e| Rechazo::Almacen(crate::almacen::base(e)))?;
    let informe = verificar_organo(&bytes, &config.confianza);
    if !informe.fallos.is_empty() {
        return Err(Rechazo::Acto(informe.fallos));
    }
    almacen.crear_cadena(organo, None, None).await?;
    let guardada = almacen
        .anadir(organo, None, "constitucion", fecha, &contenido, nonce)
        .await?;
    if guardada != cabecera {
        return Err(Rechazo::Almacen(Error::Base(format!(
            "el registro del órgano {organo} cambió durante la comprobación"
        ))));
    }
    almacen.borrar_borrador(organo).await?;
    sellar(almacen, sellador, organo, None, "constitucion", fecha).await?;
    Ok(json!({ "constituido": true, "cabecera": guardada }))
}
