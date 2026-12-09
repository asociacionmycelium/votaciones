//! El registro del órgano en el servidor (D15, D16, D33).
//!
//! **La constitución** la firman todos los miembros sobre el mismo acto, cada
//! uno cuando quiere y desde donde quiere: las firmas son asíncronas. Quien la
//! prepara sube un borrador; cada miembro lo firma, y el servidor guarda su
//! firma con el borrador, fuera del registro. Cuando llega la última, la
//! pasa por el verificador, la escribe como la entrada 0 del registro del
//! órgano y la sella. Si se cambia el acto, las firmas que había dejan de
//! valer y se descartan.
//!
//! **El alta y la baja de una credencial** (D37, D38) llegan con todas sus
//! firmas, en un solo envío: el servidor no guarda borradores de ellas. Se
//! verifican con el registro del órgano, se escriben y se sellan, y la capa
//! las copia a cada asunto abierto en una entrada `credencial`.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};
use votaciones_registro::firmas::{Instancia, verificar_firma_de_miembro};
use votaciones_registro::formato::{ETIQUETA_ACTO, hash_entrada, jcs};
use votaciones_registro::verificar_organo;
use votaciones_reglas::fecha_unix;

use crate::aceptar::{Rechazo, fallos_nuevos, informe, organo_de};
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
/// apertura de un asunto, con la composición en esa posición: la vigente,
/// con las altas y bajas de credenciales (D37).
pub fn posicion(registro: &Value) -> Option<Value> {
    let entradas = registro.get("entradas")?.as_array()?;
    let ultima = entradas.last()?.get("cabecera")?;
    Some(json!({
        "n": ultima.get("n")?,
        "cabeza": hash_entrada(ultima).ok()?,
        "composicion": composicion_vigente(registro)?,
    }))
}

/// La composición del órgano al final de su registro: la de la constitución
/// con las altas y bajas de credenciales aplicadas en orden (D37). El alta
/// añade la credencial al final de las del miembro, y la baja quita la que es
/// igual en JCS. No comprueba las firmas: cada entrada pasó por el verificador
/// antes de escribirse. `None` si no se puede leer.
pub fn composicion_vigente(registro: &Value) -> Option<Value> {
    let entradas = registro.get("entradas")?.as_array()?;
    let mut composicion = entradas
        .first()?
        .pointer("/contenido/acto/composicion")?
        .as_array()?
        .clone();
    for e in entradas.iter().skip(1) {
        let tipo = e.pointer("/cabecera/tipo").and_then(Value::as_str);
        if !tipo.is_some_and(|t| TIPOS_DE_CREDENCIAL.contains(&t)) {
            continue;
        }
        let acto = e.pointer("/contenido/acto")?;
        let miembro = acto.get("miembro")?.as_str()?;
        let credencial = acto.get("credencial")?;
        let suyas = composicion
            .iter_mut()
            .find(|m| m.get("miembro").and_then(Value::as_str) == Some(miembro))?
            .get_mut("credenciales")?
            .as_array_mut()?;
        if tipo == Some("alta_credencial") {
            suyas.push(credencial.clone());
        } else {
            let quitar = jcs(credencial).ok()?;
            suyas.retain(|c| jcs(c).ok().as_ref() != Some(&quitar));
        }
    }
    Some(Value::Array(composicion))
}

/// Los tipos de entrada del registro del órgano que cambian las credenciales
/// y se copian a cada asunto abierto (D25, D37).
pub const TIPOS_DE_CREDENCIAL: [&str; 2] = ["alta_credencial", "baja_credencial"];

/// Los campos del acto de un alta de credencial (D37).
const CAMPOS_DEL_ALTA: &[&str] = &[
    "asunto",
    "cabeza",
    "credencial",
    "fecha",
    "formato",
    "miembro",
    "organo",
    "tipo",
];

/// Los campos del acto de una baja de credencial: los del alta y el motivo.
const CAMPOS_DE_LA_BAJA: &[&str] = &[
    "asunto",
    "cabeza",
    "credencial",
    "fecha",
    "formato",
    "miembro",
    "motivo",
    "organo",
    "tipo",
];

/// Los motivos de una baja: una lista cerrada, sin texto libre (D37).
const MOTIVOS: [&str; 3] = ["perdida", "robo", "sustitucion"];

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
    let informe = verificar_organo(&bytes, &config.confianza, config.da_fe(organo));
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

/// Si la apertura de la exportación de un asunto cita el registro del órgano.
pub fn cita_el_registro(exportacion: &Value) -> bool {
    exportacion
        .get("entradas")
        .and_then(Value::as_array)
        .and_then(|e| e.first())
        .and_then(|e| e.get("contenido"))
        .and_then(|c| c.get("acto"))
        .and_then(|a| a.get("registro_organo"))
        .is_some_and(Value::is_object)
}

/// El contenido de la entrada `asunto_abierto`: el asunto, el número
/// siguiente del registro y el hash de su entrada de apertura.
pub fn contenido_asunto_abierto(registro: &Value, asunto: &str, h_apertura: &str) -> Value {
    let abiertos = entradas_del_tipo(registro, "asunto_abierto").count();
    json!({ "asunto": asunto, "numero": abiertos + 1, "apertura": h_apertura })
}

/// Las entradas de un tipo del registro del órgano, con su contenido.
fn entradas_del_tipo<'a>(registro: &'a Value, tipo: &'a str) -> impl Iterator<Item = &'a Value> + 'a {
    registro
        .get("entradas")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(move |e| e.get("cabecera").and_then(|c| c.get("tipo")).and_then(Value::as_str) == Some(tipo))
        .filter_map(|e| e.get("contenido").filter(|c| !c.is_null()))
}

/// La cabecera de una entrada nueva al final del registro del órgano y la
/// exportación que quedaría con ella.
pub fn con_entrada(
    registro: &Value,
    organo: &str,
    tipo: &str,
    contenido: &Value,
    fecha: &str,
    nonce: &[u8; 32],
) -> Result<(Value, Value), Rechazo> {
    let mut entradas = crate::almacen::entradas_para_montar(registro);
    let previa = entradas.last().map(|(c, _)| c.clone());
    let cabecera = nueva_cabecera(organo, None, previa.as_ref(), tipo, fecha, contenido, nonce)
        .map_err(|e| Rechazo::Peticion(e.to_string()))?;
    entradas.push((cabecera.clone(), Some((contenido.clone(), nonce_hex(nonce)))));
    let sellos = registro
        .get("sellos")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    Ok((
        cabecera.clone(),
        montar_exportacion(organo, None, None, entradas, sellos),
    ))
}

/// Pone al día el registro del órgano con un asunto que lo cita (D15, D33):
/// escribe su `asunto_abierto` si falta y, si el asunto ha terminado, su
/// `asunto_cerrado`, con la cabeza de su último sello. Cada entrada se
/// verifica antes de escribirla, sola y con el asunto, y se sella. Devuelve
/// lo que ha escrito.
#[allow(clippy::too_many_arguments)]
pub async fn poner_al_dia<A: Almacen, S: Sellador>(
    almacen: &A,
    config: &Config,
    sellador: &S,
    organo: &str,
    asunto: &str,
    exportacion: &Value,
    terminado: bool,
    fecha: &str,
) -> Result<Option<String>, Rechazo> {
    if !cita_el_registro(exportacion) {
        return Ok(None);
    }
    let Some(registro) = registro(almacen, organo).await? else {
        return Ok(None);
    };
    let del_asunto =
        |tipo| entradas_del_tipo(&registro, tipo).any(|c| c.get("asunto").and_then(Value::as_str) == Some(asunto));
    let (tipo, contenido) = if !del_asunto("asunto_abierto") {
        let h_apertura = exportacion
            .get("entradas")
            .and_then(Value::as_array)
            .and_then(|e| e.first())
            .and_then(|e| e.get("cabecera"))
            .map(hash_entrada)
            .transpose()
            .map_err(|e| Rechazo::Peticion(e.0))?
            .ok_or_else(|| Rechazo::NoExiste(format!("la apertura de {organo}/{asunto}")))?;
        (
            "asunto_abierto",
            contenido_asunto_abierto(&registro, asunto, &h_apertura),
        )
    } else if terminado && !del_asunto("asunto_cerrado") {
        let Some(cabeza) = exportacion
            .get("sellos")
            .and_then(Value::as_array)
            .and_then(|s| s.last())
            .and_then(|s| s.get("cabeza"))
        else {
            return Ok(None);
        };
        ("asunto_cerrado", json!({ "asunto": asunto, "cabeza": cabeza }))
    } else {
        return Ok(None);
    };
    let nonce = crate::almacen::nonce_nuevo()?;
    let (cabecera, candidata) = con_entrada(&registro, organo, tipo, &contenido, fecha, &nonce)?;
    // Solo, y con el asunto: sin fallos nuevos en ninguno de los dos.
    let solo = |r: &Value| -> Result<votaciones_registro::Informe, Rechazo> {
        let bytes = serde_json::to_vec(r).map_err(|e| Rechazo::Almacen(crate::almacen::base(e)))?;
        Ok(verificar_organo(&bytes, &config.confianza, config.da_fe(organo)))
    };
    let mut nuevos = fallos_nuevos(Some(&solo(&registro)?), &solo(&candidata)?);
    nuevos.extend(fallos_nuevos(
        Some(&informe(exportacion, None, config, Some(&registro))?),
        &informe(exportacion, None, config, Some(&candidata))?,
    ));
    if !nuevos.is_empty() {
        return Err(Rechazo::Acto(nuevos));
    }
    let guardada = almacen.anadir(organo, None, tipo, fecha, &contenido, &nonce).await?;
    if guardada != cabecera {
        return Err(Rechazo::Almacen(Error::Base(format!(
            "el registro del órgano {organo} cambió durante la comprobación"
        ))));
    }
    sellar(almacen, sellador, organo, None, tipo, fecha).await?;
    Ok(Some(format!("registro del órgano: {tipo} de {asunto}")))
}

/// Lee un alta o una baja de credencial (`{"acto", "firmas"}`, D37, D38) y
/// comprueba lo que el verificador no puede saber: que es de este órgano, con
/// los campos de su tipo, una fecha que no está en el futuro, un motivo de la
/// lista y, en el alta, un algoritmo que la instancia acepta. Devuelve el tipo
/// de la entrada y su contenido.
pub fn leer_credencial(config: &Config, organo: &str, cuerpo: &Value, ahora: i64) -> Result<(String, Value), Rechazo> {
    organo_de(config, organo)?;
    let peticion = |m: &str| Rechazo::Peticion(format!("credencial: {m}"));
    let (acto, firmas) = match cuerpo.as_object() {
        Some(o) if o.len() == 2 => (
            o.get("acto").ok_or_else(|| peticion("falta «acto»"))?,
            o.get("firmas").ok_or_else(|| peticion("falta «firmas»"))?,
        ),
        _ => return Err(peticion("el cuerpo es {\"acto\": …, \"firmas\": […]}")),
    };
    let tipo = acto
        .get("tipo")
        .and_then(Value::as_str)
        .filter(|t| TIPOS_DE_CREDENCIAL.contains(t))
        .ok_or_else(|| peticion("el acto no es un alta_credencial ni una baja_credencial"))?;
    let alta = tipo == "alta_credencial";
    let campos = if alta { CAMPOS_DEL_ALTA } else { CAMPOS_DE_LA_BAJA };
    let claves: Vec<&str> = acto
        .as_object()
        .map(|o| o.keys().map(String::as_str).collect())
        .unwrap_or_default();
    if claves != campos {
        return Err(peticion(&format!(
            "el acto de {tipo} lleva exactamente estos campos: {}",
            campos.join(", ")
        )));
    }
    if acto.get("formato").and_then(Value::as_str) != Some(ETIQUETA_ACTO)
        || acto.get("organo").and_then(Value::as_str) != Some(organo)
        || !acto.get("asunto").is_some_and(Value::is_null)
    {
        return Err(peticion(&format!(
            "el acto no es del registro del órgano {organo} (formato, órgano y \"asunto\": null)"
        )));
    }
    match acto.get("fecha").and_then(Value::as_str).and_then(fecha_unix) {
        Some(f) if f <= ahora => {}
        Some(_) => return Err(peticion("la fecha del acto está en el futuro")),
        None => return Err(peticion("la fecha del acto no es RFC 3339 en UTC")),
    }
    if !alta
        && !acto
            .get("motivo")
            .and_then(Value::as_str)
            .is_some_and(|m| MOTIVOS.contains(&m))
    {
        return Err(peticion(&format!("el motivo es uno de estos: {}", MOTIVOS.join(", "))));
    }
    if !firmas.as_array().is_some_and(|f| !f.is_empty()) {
        return Err(peticion("«firmas» es una lista con alguna firma"));
    }
    let credencial = acto.get("credencial").filter(|c| c.is_object());
    if alta && credencial.and_then(|c| c.get("metodo")).and_then(Value::as_str) == Some("webauthn") {
        let alg = credencial
            .and_then(|c| c.get("alg"))
            .and_then(Value::as_str)
            .unwrap_or("?");
        if !config.algoritmos.iter().any(|a| a == alg) {
            return Err(Rechazo::Acto(vec![format!(
                "la credencial nueva usa {alg}, que esta instancia no acepta ({})",
                config.algoritmos.join(", ")
            )]));
        }
    }
    Ok((tipo.to_string(), json!({ "acto": acto, "firmas": firmas })))
}

/// Escribe un alta o una baja de credencial, leída con [`leer_credencial`], al
/// final del registro del órgano, si el verificador no le encuentra ningún
/// fallo nuevo (el cargo que da fe, de la configuración), y la sella. La copia
/// a cada asunto abierto la hace la capa. Devuelve la cabecera.
#[allow(clippy::too_many_arguments)]
pub async fn escribir_credencial<A: Almacen, S: Sellador>(
    almacen: &A,
    config: &Config,
    sellador: &S,
    organo: &str,
    tipo: &str,
    contenido: &Value,
    fecha: &str,
    nonce: &[u8; 32],
) -> Result<Value, Rechazo> {
    let registro = registro(almacen, organo).await?.ok_or_else(|| no_constituido(organo))?;
    let (cabecera, candidata) = con_entrada(&registro, organo, tipo, contenido, fecha, nonce)?;
    let solo = |r: &Value| -> Result<votaciones_registro::Informe, Rechazo> {
        let bytes = serde_json::to_vec(r).map_err(|e| Rechazo::Almacen(crate::almacen::base(e)))?;
        Ok(verificar_organo(&bytes, &config.confianza, config.da_fe(organo)))
    };
    let nuevos = fallos_nuevos(Some(&solo(&registro)?), &solo(&candidata)?);
    if !nuevos.is_empty() {
        return Err(Rechazo::Acto(nuevos));
    }
    let guardada = almacen.anadir(organo, None, tipo, fecha, contenido, nonce).await?;
    if guardada != cabecera {
        return Err(Rechazo::Almacen(Error::Base(format!(
            "el registro del órgano {organo} cambió durante la comprobación"
        ))));
    }
    sellar(almacen, sellador, organo, None, tipo, fecha).await?;
    Ok(guardada)
}

/// El rechazo de lo que pide un órgano constituido.
pub fn no_constituido(organo: &str) -> Rechazo {
    Rechazo::Conflicto(format!(
        "el órgano {organo} no está constituido: antes, sus miembros firman la constitución"
    ))
}

/// La siguiente entrada `credencial` que le falta a un asunto abierto (D25,
/// D37): la copia de la primera alta o baja del registro del órgano posterior
/// a la posición que cita la apertura y a la última copia. `None` si no le
/// falta ninguna, si el asunto no cita el registro del órgano o si ya está
/// cerrado en él. Quien llama comprueba que el asunto no ha terminado.
pub async fn copia_pendiente<A: Almacen>(
    almacen: &A,
    organo: &str,
    asunto: &str,
    exportacion: &Value,
) -> Result<Option<Value>, Rechazo> {
    if !cita_el_registro(exportacion) {
        return Ok(None);
    }
    let Some(registro) = registro(almacen, organo).await? else {
        return Ok(None);
    };
    Ok(siguiente_copia(&registro, asunto, exportacion))
}

fn siguiente_copia(registro: &Value, asunto: &str, exportacion: &Value) -> Option<Value> {
    let del_asunto =
        |tipo| entradas_del_tipo(registro, tipo).any(|c| c.get("asunto").and_then(Value::as_str) == Some(asunto));
    if !del_asunto("asunto_abierto") || del_asunto("asunto_cerrado") {
        return None;
    }
    let entradas = exportacion.get("entradas")?.as_array()?;
    let citada = entradas
        .first()?
        .pointer("/contenido/acto/registro_organo/n")?
        .as_u64()?;
    let desde = entradas
        .iter()
        .filter(|e| e.pointer("/cabecera/tipo").and_then(Value::as_str) == Some("credencial"))
        .filter_map(|e| e.pointer("/contenido/registro_organo/n").and_then(Value::as_u64))
        .fold(citada, u64::max);
    registro.get("entradas")?.as_array()?.iter().find_map(|e| {
        let cabecera = e.get("cabecera")?;
        let n = cabecera.get("n")?.as_u64()?;
        let tipo = cabecera.get("tipo")?.as_str()?;
        if n <= desde || !TIPOS_DE_CREDENCIAL.contains(&tipo) {
            return None;
        }
        let contenido = e.get("contenido").filter(|c| !c.is_null())?;
        Some(json!({
            "registro_organo": { "n": n, "cabeza": hash_entrada(cabecera).ok()? },
            "acto": contenido.get("acto")?,
            "firmas": contenido.get("firmas")?,
        }))
    })
}

/// Los asuntos que el registro del órgano da por cerrados: los de sus
/// entradas `asunto_cerrado` (D15). Sin registro, ninguno.
pub async fn cerrados<A: Almacen>(almacen: &A, organo: &str) -> Result<Vec<String>, Rechazo> {
    let Some(registro) = registro(almacen, organo).await? else {
        return Ok(vec![]);
    };
    Ok(entradas_del_tipo(&registro, "asunto_cerrado")
        .filter_map(|c| c.get("asunto").and_then(Value::as_str).map(str::to_string))
        .collect())
}

/// Los asuntos del órgano que han terminado y no tienen todavía su
/// `asunto_cerrado` en el registro del órgano. Un alta o una baja no se
/// escribe mientras haya alguno: les faltaría la copia, y ya no se puede
/// añadir después del acta (D38).
pub async fn terminados_sin_cerrar<A: Almacen>(
    almacen: &A,
    organo: &str,
    asuntos: &[String],
) -> Result<Vec<String>, Rechazo> {
    let Some(registro) = registro(almacen, organo).await? else {
        return Ok(vec![]);
    };
    let mut sin_cerrar = Vec::new();
    for asunto in asuntos {
        let exportacion = almacen.exportar(organo, Some(asunto)).await?;
        let cerrado = entradas_del_tipo(&registro, "asunto_cerrado")
            .any(|c| c.get("asunto").and_then(Value::as_str) == Some(asunto.as_str()));
        if cita_el_registro(&exportacion) && !cerrado && crate::capa::terminado(&exportacion)? {
            sin_cerrar.push(asunto.clone());
        }
    }
    Ok(sin_cerrar)
}
