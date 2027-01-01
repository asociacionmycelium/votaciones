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
//! **El alta y la baja de una credencial** (D37, D38), **los cambios de
//! composición** (D42), **la rotación de la clave de la instancia** (D43) y
//! **las invitaciones** a votantes que no son miembros (D72) llegan con todas sus firmas, en un solo envío: el servidor no guarda
//! borradores de ellos. Se verifican con el registro del órgano, se escriben y
//! se sellan. La capa copia las altas y bajas de los miembros del censo a cada
//! asunto abierto en una entrada `credencial`; los cambios de composición no
//! se copian: cada asunto sigue con su censo.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};
use votaciones_registro::firmas::{Instancia, verificar_firma_de_miembro};
use votaciones_registro::formato::{ETIQUETA_ACTO, hash_entrada, jcs};
use votaciones_registro::verificar_organo;
use votaciones_reglas::fecha_unix;

use crate::aceptar::{Rechazo, fallos_nuevos, informe, organo_de, reglas_del_asunto};
use crate::almacen::{Almacen, Error, montar_exportacion, nonce_hex, nueva_cabecera};
use crate::clave::{ClaveInstancia, Claves};
use crate::config::{Config, Organo};
use crate::sellador::{Sellador, sellar};
use crate::sesion::Credencial;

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
/// con las altas y bajas de credenciales (D37). Si hay votantes invitados (D72),
/// también ellos, aparte y como van en la apertura que los lleva. Y si alguien se
/// fue con credenciales sin dar de baja, en `salieron`, para poder hacerlo (D75).
pub fn posicion(registro: &Value) -> Option<Value> {
    let entradas = registro.get("entradas")?.as_array()?;
    let ultima = entradas.last()?.get("cabecera")?;
    let listas = listas_en(registro, entradas.len().checked_sub(1)?)?;
    let mut posicion = json!({
        "n": ultima.get("n")?,
        "cabeza": hash_entrada(ultima).ok()?,
        "composicion": listas.composicion,
    });
    if !listas.invitados.is_empty() {
        posicion["invitados"] = Value::Array(listas.invitados);
    }
    let mut salieron = listas.salieron;
    salieron.retain(|x| {
        x.get("credenciales")
            .and_then(Value::as_array)
            .is_some_and(|c| !c.is_empty())
    });
    if !salieron.is_empty() {
        posicion["salieron"] = Value::Array(salieron);
    }
    Some(posicion)
}

/// La composición del órgano al final de su registro: la de la constitución
/// con las altas y bajas de credenciales (D37) y los cambios de composición
/// (D42) aplicados en orden. El alta añade la credencial al final de las del
/// miembro, y la baja quita la que es igual en JCS. Quien entra va al final, y
/// quien sale se quita con sus credenciales. No comprueba las firmas: cada
/// entrada pasó por el verificador antes de escribirse. `None` si no se puede
/// leer.
pub fn composicion_vigente(registro: &Value) -> Option<Value> {
    let ultima = registro.get("entradas")?.as_array()?.len().checked_sub(1)?;
    composicion_en(registro, ultima)
}

/// La composición del órgano en la posición `n` de su registro, como
/// `composicion_vigente` pero solo hasta esa entrada, incluida: la que cita una
/// firma del acta de quien sustituye a un cargo (D50). `None` si no se puede
/// leer o si la posición no existe.
pub fn composicion_en(registro: &Value, n: usize) -> Option<Value> {
    Some(Value::Array(listas_en(registro, n)?.composicion))
}

/// Los votantes invitados al final del registro del órgano (D72), cada uno con
/// su seudónimo y sus credenciales activas: la lista que va aparte de la
/// composición. Vacía si no hay ninguno o si no se puede leer.
pub fn invitados_vigentes(registro: &Value) -> Vec<Value> {
    let ultima = registro
        .get("entradas")
        .and_then(Value::as_array)
        .and_then(|e| e.len().checked_sub(1));
    ultima
        .and_then(|n| listas_en(registro, n))
        .map(|l| l.invitados)
        .unwrap_or_default()
}

/// Si este seudónimo es el de un votante invitado, aunque ya se haya retirado
/// su invitación (D72). Un seudónimo no pasa nunca de una lista a la otra.
pub fn fue_invitado(registro: &Value, quien: &str) -> bool {
    entradas_del_tipo(registro, INVITADOS)
        .filter_map(|c| c.pointer("/acto/cambios").and_then(Value::as_array))
        .flatten()
        .any(|c| c.get("invita").and_then(Value::as_str) == Some(quien))
}

/// Las dos listas del registro del órgano en una posición.
struct Listas {
    composicion: Vec<Value>,
    /// Los votantes invitados (D72): no son miembros.
    invitados: Vec<Value>,
    /// Quien ya no está en ninguna de las dos, con las credenciales que tenía al
    /// irse y que no se le han dado de baja (D75).
    salieron: Vec<Value>,
}

/// Las dos listas en la posición `n`, con esa entrada incluida. Un alta es de
/// quien esté en cualquiera de las dos, y una baja, también de quien ya no está.
fn listas_en(registro: &Value, n: usize) -> Option<Listas> {
    let entradas = registro.get("entradas")?.as_array()?;
    if n >= entradas.len() {
        return None;
    }
    let mut composicion = entradas
        .first()?
        .pointer("/contenido/acto/composicion")?
        .as_array()?
        .clone();
    let mut invitados: Vec<Value> = Vec::new();
    let mut salieron: Vec<Value> = Vec::new();
    for e in entradas.iter().take(n + 1).skip(1) {
        let tipo = e.pointer("/cabecera/tipo").and_then(Value::as_str);
        if tipo == Some("composicion") {
            for cambio in e.pointer("/contenido/acto/cambios")?.as_array()? {
                salieron.extend(quien_se_va(&composicion, cambio.get("sale")));
                aplicar_cambio(&mut composicion, cambio)?;
            }
            continue;
        }
        if tipo == Some(INVITADOS) {
            for cambio in e.pointer("/contenido/acto/cambios")?.as_array()? {
                salieron.extend(quien_se_va(&invitados, cambio.get("retira")));
                aplicar_invitacion(&mut invitados, cambio)?;
            }
            continue;
        }
        if !tipo.is_some_and(|t| TIPOS_DE_CREDENCIAL.contains(&t)) {
            continue;
        }
        let acto = e.pointer("/contenido/acto")?;
        let miembro = acto.get("miembro")?.as_str()?;
        let credencial = acto.get("credencial")?;
        let suyas = composicion
            .iter_mut()
            .chain(&mut invitados)
            .chain(&mut salieron)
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
    Some(Listas {
        composicion,
        invitados,
        salieron,
    })
}

/// Quien sale de una lista con un cambio, con su seudónimo y sus credenciales.
fn quien_se_va(lista: &[Value], id: Option<&Value>) -> Option<Value> {
    let id = id?;
    let x = lista.iter().find(|x| x.get("miembro") == Some(id))?;
    Some(json!({ "miembro": id, "credenciales": x.get("credenciales")? }))
}

/// Una invitación o su retirada (D72), aplicada a la lista de invitados.
fn aplicar_invitacion(invitados: &mut Vec<Value>, cambio: &Value) -> Option<()> {
    if let Some(m) = cambio.get("invita").and_then(Value::as_str) {
        invitados.push(json!({ "miembro": m, "credenciales": [cambio.get("credencial")?] }));
    } else {
        let m = cambio.get("retira")?.as_str()?;
        invitados.retain(|x| x.get("miembro").and_then(Value::as_str) != Some(m));
    }
    Some(())
}

/// Un cambio de composición (D42), aplicado a la lista de miembros. El cambio
/// del cargo que da fe (D51) no cambia a nadie.
fn aplicar_cambio(composicion: &mut Vec<Value>, cambio: &Value) -> Option<()> {
    let es = |m: &Value, id: &str| m.get("miembro").and_then(Value::as_str) == Some(id);
    if cambio.get("da_fe").is_some() {
        return Some(());
    }
    if let Some(m) = cambio.get("entra").and_then(Value::as_str) {
        composicion.push(json!({
            "miembro": m,
            "cargo": cambio.get("cargo")?,
            "voto": cambio.get("voto")?,
            // Quien entra sin credencial no lleva el campo (D68)
            "credenciales": cambio.get("credencial").into_iter().collect::<Vec<_>>(),
        }));
    } else if let Some(m) = cambio.get("sale").and_then(Value::as_str) {
        composicion.retain(|x| !es(x, m));
    } else {
        let m = cambio.get("cambia")?.as_str()?;
        let miembro = composicion.iter_mut().find(|x| es(x, m))?.as_object_mut()?;
        miembro.insert("cargo".into(), cambio.get("cargo")?.clone());
        miembro.insert("voto".into(), cambio.get("voto")?.clone());
    }
    Some(())
}

/// El `id` de la clave de la instancia vigente en el registro del órgano: la
/// de la última rotación (D43) o, si no hay ninguna, la de la constitución.
pub fn clave_vigente(registro: &Value) -> Option<String> {
    registro
        .get("entradas")?
        .as_array()?
        .iter()
        .rev()
        .filter(|e| {
            matches!(
                e.pointer("/cabecera/tipo").and_then(Value::as_str),
                Some("constitucion" | "clave_instancia")
            )
        })
        .find_map(|e| e.pointer("/contenido/acto/clave_instancia/id").and_then(Value::as_str))
        .map(str::to_string)
}

/// El cargo que da fe según el último cambio de ese cargo en el registro del
/// órgano (D51), o `None` si no hay ninguno.
pub fn ultimo_da_fe(registro: &Value) -> Option<String> {
    entradas_del_tipo(registro, "composicion")
        .filter_map(|c| c.pointer("/acto/cambios")?.as_array())
        .flatten()
        .filter_map(|c| c.get("da_fe").and_then(Value::as_str))
        .last()
        .map(str::to_string)
}

/// El cargo que da fe vigente según el registro del órgano (D51): el del
/// último cambio de ese cargo; sin ninguno, el de las reglas con las que se
/// abrió el primer asunto que cita el registro (las guardadas con él, D48),
/// que es el ancla más antigua. `None` si el registro no lo dice: entonces
/// vale el de la configuración.
pub async fn da_fe_del_registro<A: Almacen>(
    almacen: &A,
    registro: &Value,
    organo: &str,
) -> Result<Option<String>, Rechazo> {
    if let Some(cargo) = ultimo_da_fe(registro) {
        return Ok(Some(cargo));
    }
    let Some(primero) =
        entradas_del_tipo(registro, "asunto_abierto").find_map(|c| c.get("asunto").and_then(Value::as_str))
    else {
        return Ok(None);
    };
    let exportacion = match almacen.exportar(organo, Some(primero)).await {
        Ok(e) => e,
        Err(Error::NoExiste(_)) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    Ok(Some(reglas_del_asunto(&exportacion)?.credenciales.da_fe.cargo))
}

/// El cargo que da fe con el que la instancia comprueba el registro del
/// órgano: el del registro (D51) o, si no lo dice, el de la configuración.
pub async fn da_fe_vigente<A: Almacen>(
    almacen: &A,
    config: &Config,
    registro: &Value,
    organo: &str,
) -> Result<Option<String>, Rechazo> {
    Ok(da_fe_del_registro(almacen, registro, organo)
        .await?
        .or_else(|| config.da_fe(organo).map(str::to_string)))
}

/// Si el cargo que da fe del registro del órgano no es el de la
/// configuración: `Some((del_registro, de_la_configuracion))`.
pub async fn otro_da_fe<A: Almacen>(
    almacen: &A,
    config: &Config,
    registro: &Value,
    organo: &str,
) -> Result<Option<(String, String)>, Rechazo> {
    let Some(del_registro) = da_fe_del_registro(almacen, registro, organo).await? else {
        return Ok(None);
    };
    let de_la_config = config.da_fe(organo).unwrap_or_default();
    Ok((del_registro != de_la_config).then(|| (del_registro, de_la_config.to_string())))
}

/// Los órganos constituidos cuyo cargo que da fe en el registro no es el de la
/// configuración (D51), para avisar al arrancar: no se abre ningún asunto en
/// ellos hasta que se registre el cambio.
pub async fn con_otro_da_fe<A: Almacen>(almacen: &A, config: &Config) -> Vec<String> {
    let mut lineas = Vec::new();
    for org in &config.organos {
        let otro = match registro(almacen, &org.id).await {
            Ok(Some(r)) => otro_da_fe(almacen, config, &r, &org.id).await,
            Ok(None) => continue,
            Err(e) => Err(e),
        };
        match otro {
            Ok(None) => {}
            Ok(Some((del_registro, de_la_config))) => {
                lineas.push(conflicto_de_da_fe(&org.id, &del_registro, &de_la_config))
            }
            Err(e) => lineas.push(format!(
                "{}: no se puede leer el cargo que da fe de su registro: {e}",
                org.id
            )),
        }
    }
    lineas
}

/// El mensaje de un órgano cuyo cargo que da fe en el registro no es el de la
/// configuración (D51).
pub fn conflicto_de_da_fe(organo: &str, del_registro: &str, de_la_config: &str) -> String {
    format!(
        "el cargo que da fe en el registro del órgano {organo} es {del_registro}, y en la configuración es \
         {de_la_config}: no se abre ningún asunto hasta que quien tiene el cargo {del_registro} registre el cambio (D51)"
    )
}

/// Comprueba, en un cambio de composición que cambia el cargo que da fe (D51),
/// lo que el verificador no puede saber: que el cargo nuevo es el de la
/// configuración, con el que la instancia comprobará lo que venga, y que el
/// anterior es el vigente en el registro.
fn comprobar_cambio_de_da_fe(
    contenido: &Value,
    vigente: Option<&str>,
    de_la_config: Option<&str>,
) -> Result<(), Rechazo> {
    let Some(cambio) = contenido
        .pointer("/acto/cambios")
        .and_then(Value::as_array)
        .and_then(|c| c.iter().find(|c| c.get("da_fe").is_some()))
    else {
        return Ok(());
    };
    let nuevo = cambio.get("da_fe").and_then(Value::as_str);
    if nuevo != de_la_config {
        return Err(Rechazo::Acto(vec![format!(
            "el cargo nuevo que da fe ({}) no es el de la configuración de esta instancia ({}): la instancia no \
             podría comprobar lo que firme",
            nuevo.unwrap_or("?"),
            de_la_config.unwrap_or("ninguno")
        )]));
    }
    let antes = cambio.get("antes").and_then(Value::as_str);
    if vigente.is_some() && antes != vigente {
        return Err(Rechazo::Acto(vec![format!(
            "el cargo que da fe en el registro del órgano es {}, no {}",
            vigente.unwrap_or("?"),
            antes.unwrap_or("?")
        )]));
    }
    Ok(())
}

/// El censo de un asunto con las copias de las altas y bajas aplicadas (D25):
/// con quién se firma en él. `None` si no se puede leer.
pub fn censo_del_asunto(exportacion: &Value) -> Option<Value> {
    let censo = exportacion.pointer("/entradas/0/contenido/acto/censo")?.as_array()?;
    Some(Value::Array(con_las_copias(exportacion, censo.clone())))
}

/// Los votantes invitados de un asunto (D72), con las copias de sus altas y
/// bajas aplicadas. Vacía si no lleva ninguno.
pub fn invitados_del_asunto(exportacion: &Value) -> Value {
    let invitados = exportacion
        .pointer("/entradas/0/contenido/acto/invitados")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    Value::Array(con_las_copias(exportacion, invitados))
}

/// Una lista de la apertura de un asunto con las copias `credencial` aplicadas
/// a quienes están en ella.
fn con_las_copias(exportacion: &Value, mut lista: Vec<Value>) -> Vec<Value> {
    let entradas = exportacion.get("entradas").and_then(Value::as_array);
    for e in entradas.into_iter().flatten().skip(1) {
        if e.pointer("/cabecera/tipo").and_then(Value::as_str) != Some("credencial") {
            continue;
        }
        let Some(acto) = e.pointer("/contenido/acto") else {
            continue;
        };
        let (Some(miembro), Some(credencial)) = (acto.get("miembro").and_then(Value::as_str), acto.get("credencial"))
        else {
            continue;
        };
        let Some(suyas) = lista
            .iter_mut()
            .find(|m| m.get("miembro").and_then(Value::as_str) == Some(miembro))
            .and_then(|m| m.get_mut("credenciales"))
            .and_then(Value::as_array_mut)
        else {
            continue;
        };
        if acto.get("tipo").and_then(Value::as_str) == Some("alta_credencial") {
            suyas.push(credencial.clone());
        } else {
            let quitar = jcs(credencial).ok();
            suyas.retain(|c| jcs(c).ok() != quitar);
        }
    }
    lista
}

/// Los tipos de entrada del registro del órgano que cambian las credenciales
/// y se copian a cada asunto abierto (D25, D37).
pub const TIPOS_DE_CREDENCIAL: [&str; 2] = ["alta_credencial", "baja_credencial"];

/// Los tipos de entrada del registro del órgano que llegan firmados por sus
/// miembros, sin borrador (D38, D42, D43, D72).
pub const TIPOS_FIRMADOS: [&str; 5] = [
    "alta_credencial",
    "baja_credencial",
    "composicion",
    "clave_instancia",
    INVITADOS,
];

/// El acto que invita a un votante que no es miembro, o retira su invitación
/// (D72).
pub const INVITADOS: &str = "invitados";

/// Los campos del acto de un cambio de composición (D42), que son también los
/// de un acto de invitados (D72).
const CAMPOS_DE_LA_COMPOSICION: &[&str] = &["asunto", "cabeza", "cambios", "fecha", "formato", "organo", "tipo"];

/// Los campos del acto de una rotación de la clave de la instancia (D43).
const CAMPOS_DE_LA_ROTACION: &[&str] = &[
    "asunto",
    "cabeza",
    "clave_instancia",
    "fecha",
    "formato",
    "motivo",
    "organo",
    "tipo",
];

/// Los motivos de una rotación de la clave: una lista cerrada (D43).
const MOTIVOS_DE_ROTACION: [&str; 2] = ["rotacion", "compromiso"];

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
    let miembros = firmantes_de(borrador.get("acto").unwrap_or(&Value::Null));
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

/// Los miembros que firman la constitución, en el orden de su composición: los
/// que tienen alguna credencial. A quien no tiene ninguna lo respaldan las
/// firmas de los demás (D68).
fn firmantes_de(acto: &Value) -> Vec<&str> {
    acto.get("composicion")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|m| con_credencial(m))
        .filter_map(|m| m.get("miembro").and_then(Value::as_str))
        .collect()
}

/// Si un miembro de una composición tiene alguna credencial (D68).
pub(crate) fn con_credencial(miembro: &Value) -> bool {
    miembro
        .get("credenciales")
        .and_then(Value::as_array)
        .is_some_and(|c| !c.is_empty())
}

/// Si en la composición hay alguien con este cargo y una credencial con la que
/// firmar (D68).
fn puede_dar_fe(composicion: &[Value], cargo: &str) -> bool {
    composicion
        .iter()
        .any(|m| con_credencial(m) && m.get("cargo").and_then(Value::as_str) == Some(cargo))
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
            // Sin ninguna, solo si las reglas admiten votos fuera de la plataforma (D68)
            .filter(|c| !c.is_empty() || org.reglas.voto.fuera_de_la_plataforma.is_some())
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
    // El verificador también lo mira, pero solo con la última firma.
    let da_fe = &org.reglas.credenciales.da_fe.cargo;
    if !composicion.iter().all(con_credencial) && !puede_dar_fe(composicion, da_fe) {
        return Err(Rechazo::Acto(vec![format!(
            "ningún miembro con credencial tiene el cargo que da fe ({da_fe})"
        )]));
    }
    sin_repetir(composicion)
}

/// Las passkeys de una composición, con el seudónimo de quien las tiene.
fn passkeys_de(composicion: &[Value]) -> Vec<(&str, Credencial)> {
    let mut todas = Vec::new();
    for m in composicion {
        let miembro = m.get("miembro").and_then(Value::as_str).unwrap_or("?");
        let suyas = m.get("credenciales").and_then(Value::as_array);
        todas.extend(
            suyas
                .into_iter()
                .flatten()
                .filter_map(|c| Some((miembro, Credencial::de(c)?))),
        );
    }
    todas
}

/// Comprueba que dos passkeys de la composición no comparten el `id` ni la
/// clave, y que la clave de cada una se puede leer. Lo mira la instancia y no
/// el verificador: con una repetida, la sesión y las bajas no sabrían de quién
/// es cada una.
fn sin_repetir(composicion: &[Value]) -> Result<(), Rechazo> {
    for m in composicion {
        let miembro = m.get("miembro").and_then(Value::as_str).unwrap_or("?");
        let suyas = m.get("credenciales").and_then(Value::as_array);
        for c in suyas.into_iter().flatten() {
            if c.get("metodo").and_then(Value::as_str) == Some("webauthn") && Credencial::de(c).is_none() {
                return Err(Rechazo::Acto(vec![format!(
                    "una credencial de {miembro} no tiene «id» o su clave no es P-256 ni Ed25519 en SPKI"
                )]));
            }
        }
    }
    let todas = passkeys_de(composicion);
    for (i, (miembro, c)) in todas.iter().enumerate() {
        if let Some((otro, _)) = todas.iter().take(i).find(|(_, otra)| c.choca_con(otra)) {
            return Err(Rechazo::Acto(vec![format!(
                "una credencial de {miembro} tiene el id o la clave de otra de {otro}: cada una es de un solo miembro y va una vez"
            )]));
        }
    }
    Ok(())
}

/// Comprueba que las passkeys que añade un alta, un cambio de composición o una
/// invitación (D72) no comparten el `id` ni la clave con otra activa después de
/// él, de un miembro o de un invitado. Solo las que
/// añade: un órgano que ya tuviera una repetida puede darla de baja.
fn nuevas_sin_repetir(contenido: &Value, candidata: &Value) -> Result<(), Rechazo> {
    let acto = contenido.get("acto");
    let campo = |k: &str| acto.and_then(|a| a.get(k));
    let mut nuevas: Vec<&Value> = campo("cambios")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| c.get("credencial"))
        .collect();
    if campo("tipo").and_then(Value::as_str) == Some("alta_credencial") {
        nuevas.extend(campo("credencial"));
    }
    if nuevas.is_empty() {
        return Ok(());
    }
    let mut todos = invitados_vigentes(candidata);
    if let Some(Value::Array(composicion)) = composicion_vigente(candidata) {
        todos.extend(composicion);
    }
    let activas = passkeys_de(&todos);
    for nueva in nuevas.into_iter().filter_map(Credencial::de) {
        // Ella misma ya está en su lista: tiene que ser la única.
        let suyas: Vec<&str> = activas
            .iter()
            .filter(|(_, c)| nueva.choca_con(c))
            .map(|(m, _)| *m)
            .collect();
        if suyas.len() > 1 {
            return Err(Rechazo::Acto(vec![format!(
                "la credencial ya está activa en el órgano, o tiene el id o la clave de otra que lo está ({})",
                suyas.join(", ")
            )]));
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

    let miembros = firmantes_de(&acto);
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

/// Los asuntos abiertos según el registro del órgano: con su `asunto_abierto`
/// y sin su `asunto_cerrado` (D15).
pub fn asuntos_abiertos(registro: &Value) -> Vec<String> {
    let cerrados: BTreeSet<&str> = entradas_del_tipo(registro, "asunto_cerrado")
        .filter_map(|c| c.get("asunto").and_then(Value::as_str))
        .collect();
    entradas_del_tipo(registro, "asunto_abierto")
        .filter_map(|c| c.get("asunto").and_then(Value::as_str))
        .filter(|a| !cerrados.contains(a))
        .map(str::to_string)
        .collect()
}

/// Si el registro del órgano tiene una baja de esta credencial.
pub(crate) fn dada_de_baja(registro: &Value, credencial: &Credencial) -> bool {
    entradas_del_tipo(registro, "baja_credencial")
        .any(|c| c.pointer("/acto/credencial").is_some_and(|c| credencial.es(c)))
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
    let da_fe = da_fe_vigente(almacen, config, &registro, organo).await?;
    let mut nuevos = fallos_nuevos(
        Some(&solo(config, &registro, da_fe.as_deref())?),
        &solo(config, &candidata, da_fe.as_deref())?,
    );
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

/// Lee un acto firmado del registro del órgano (`{"acto", "firmas"}`): un alta
/// o una baja de credencial (D37, D38), un cambio de composición (D42) o una
/// rotación de la clave de la instancia (D43), de los `tipos` que se admiten.
/// Comprueba lo que el verificador no puede saber: que es de este órgano, con
/// los campos de su tipo, una fecha que no está en el futuro, un motivo de la
/// lista, que la instancia acepta el algoritmo de cada credencial nueva y, en
/// una rotación, que la clave nueva es la actual de esta instancia. Devuelve el
/// tipo de la entrada y su contenido.
pub fn leer_acto_del_registro(
    config: &Config,
    claves_instancia: &Claves,
    organo: &str,
    cuerpo: &Value,
    ahora: i64,
    tipos: &[&str],
) -> Result<(String, Value), Rechazo> {
    let org = organo_de(config, organo)?;
    let peticion = |m: &str| Rechazo::Peticion(format!("registro del órgano: {m}"));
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
        .filter(|t| tipos.contains(t))
        .ok_or_else(|| peticion(&format!("el acto es uno de estos tipos: {}", tipos.join(", "))))?;
    let campos = match tipo {
        "alta_credencial" => CAMPOS_DEL_ALTA,
        "baja_credencial" => CAMPOS_DE_LA_BAJA,
        "composicion" | INVITADOS => CAMPOS_DE_LA_COMPOSICION,
        _ => CAMPOS_DE_LA_ROTACION,
    };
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
    let motivos: &[&str] = match tipo {
        "baja_credencial" => &MOTIVOS,
        "clave_instancia" => &MOTIVOS_DE_ROTACION,
        _ => &[],
    };
    if !motivos.is_empty()
        && !acto
            .get("motivo")
            .and_then(Value::as_str)
            .is_some_and(|m| motivos.contains(&m))
    {
        return Err(peticion(&format!("el motivo es uno de estos: {}", motivos.join(", "))));
    }
    if !firmas.as_array().is_some_and(|f| !f.is_empty()) {
        return Err(peticion("«firmas» es una lista con alguna firma"));
    }
    // Las credenciales nuevas: la del alta y la de cada persona que entra o a
    // la que se invita
    let nuevas: Vec<&Value> = match tipo {
        "alta_credencial" => acto.get("credencial").into_iter().collect(),
        "composicion" => {
            let cambios = acto
                .get("cambios")
                .and_then(Value::as_array)
                .filter(|c| !c.is_empty())
                .ok_or_else(|| peticion("«cambios» es una lista con algún cambio"))?;
            // Alguien entra sin credencial solo si las reglas admiten votos
            // fuera de la plataforma (D68). El verificador no lo sabe: el
            // registro del órgano no lleva las reglas.
            if org.reglas.voto.fuera_de_la_plataforma.is_none()
                && let Some(m) = cambios
                    .iter()
                    .filter(|c| c.get("credencial").is_none())
                    .find_map(|c| c.get("entra").and_then(Value::as_str))
            {
                return Err(Rechazo::Acto(vec![format!(
                    "{m} entra sin credencial, y las reglas del órgano no admiten votos fuera de la plataforma"
                )]));
            }
            cambios.iter().filter_map(|c| c.get("credencial")).collect()
        }
        INVITADOS => {
            let cambios = acto
                .get("cambios")
                .and_then(Value::as_array)
                .filter(|c| !c.is_empty())
                .ok_or_else(|| peticion("«cambios» es una lista con algún cambio"))?;
            // Se invita a alguien solo si las reglas admiten invitados (D72).
            // El verificador no lo sabe: el registro del órgano no lleva las
            // reglas. Retirar una invitación vale siempre: las reglas pueden
            // haber dejado de admitirlos.
            if org.reglas.invitados.is_none()
                && let Some(m) = cambios.iter().find_map(|c| c.get("invita").and_then(Value::as_str))
            {
                return Err(Rechazo::Acto(vec![format!(
                    "no se puede invitar a {m}: las reglas del órgano no admiten votantes invitados"
                )]));
            }
            cambios.iter().filter_map(|c| c.get("credencial")).collect()
        }
        _ => vec![],
    };
    for credencial in nuevas {
        if credencial.get("metodo").and_then(Value::as_str) != Some("webauthn") {
            continue;
        }
        let alg = credencial.get("alg").and_then(Value::as_str).unwrap_or("?");
        if !config.algoritmos.iter().any(|a| a == alg) {
            return Err(Rechazo::Acto(vec![format!(
                "la credencial nueva usa {alg}, que esta instancia no acepta ({})",
                config.algoritmos.join(", ")
            )]));
        }
    }
    let actual = claves_instancia.actual();
    if tipo == "clave_instancia" && acto.get("clave_instancia") != Some(&actual.json()) {
        return Err(Rechazo::Acto(vec![format!(
            "la clave nueva no es la clave actual de esta instancia (id {}): la instancia no podría firmar con ella",
            actual.id()
        )]));
    }
    Ok((tipo.to_string(), json!({ "acto": acto, "firmas": firmas })))
}

/// Escribe un acto firmado del registro del órgano, leído con
/// [`leer_acto_del_registro`], al final del registro, si el verificador no le
/// encuentra ningún fallo nuevo (el cargo que da fe, el del registro: D51), y
/// lo sella. Un cambio del cargo que da fe va al de la configuración, desde el
/// vigente. Después de un cambio de composición queda alguien que puede dar fe,
/// con una credencial activa (D68). Una credencial nueva no comparte el `id` ni la clave con otra
/// activa del órgano, y se puede copiar a los asuntos abiertos con votantes
/// invitados (D72, D74). La copia de un alta o una baja a cada asunto abierto la hace la
/// capa. Devuelve la cabecera.
#[allow(clippy::too_many_arguments)]
pub async fn escribir_en_el_registro<A: Almacen, S: Sellador>(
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
    // El cargo que da fe es el del registro (D51): con él se comprueba el
    // registro de antes, y el candidato con el de su último cambio.
    let da_fe = da_fe_vigente(almacen, config, &registro, organo).await?;
    let da_fe_despues = ultimo_da_fe(&candidata).or_else(|| da_fe.clone());
    if tipo == "composicion" {
        let del_registro = da_fe_del_registro(almacen, &registro, organo).await?;
        comprobar_cambio_de_da_fe(contenido, del_registro.as_deref(), config.da_fe(organo))?;
    }
    let nuevos = fallos_nuevos(
        Some(&solo(config, &registro, da_fe.as_deref())?),
        &solo(config, &candidata, da_fe_despues.as_deref())?,
    );
    if !nuevos.is_empty() {
        return Err(Rechazo::Acto(nuevos));
    }
    if tipo == "composicion"
        && let Some(cargo) = &da_fe_despues
    {
        // El verificador solo descarta a quien entra sin credencial en este
        // cambio. Si el cargo queda en alguien que ya estaba y no tiene
        // ninguna, nadie podría dar fe de nada más (D68).
        let queda = composicion_vigente(&candidata).unwrap_or(Value::Null);
        if !puede_dar_fe(queda.as_array().map_or(&[], Vec::as_slice), cargo) {
            return Err(Rechazo::Acto(vec![format!(
                "después del cambio no queda ningún miembro con credencial y con el cargo que da fe ({cargo})"
            )]));
        }
    }
    nuevas_sin_repetir(contenido, &candidata)?;
    se_puede_copiar(almacen, organo, &registro, contenido).await?;
    let guardada = almacen.anadir(organo, None, tipo, fecha, contenido, nonce).await?;
    if guardada != cabecera {
        return Err(Rechazo::Almacen(Error::Base(format!(
            "el registro del órgano {organo} cambió durante la comprobación"
        ))));
    }
    sellar(almacen, sellador, organo, None, tipo, fecha).await?;
    Ok(guardada)
}

/// Si después de la posición `n` cambia quién está en el órgano, quién está
/// invitado o con qué credenciales.
pub fn cambian_las_personas_desde(registro: &Value, n: u64) -> bool {
    let entradas = registro.get("entradas").and_then(Value::as_array);
    entradas
        .into_iter()
        .flatten()
        .filter_map(|e| e.get("cabecera"))
        .filter(|c| c.get("n").and_then(Value::as_u64).is_some_and(|k| k > n))
        .filter_map(|c| c.get("tipo").and_then(Value::as_str))
        .any(|t| matches!(t, "composicion" | INVITADOS) || TIPOS_DE_CREDENCIAL.contains(&t))
}

/// Comprueba que un alta que va a entrar en el registro del órgano se puede
/// copiar a los asuntos abiertos con votantes invitados (D72, D74). En el
/// registro el acto vale, pero su copia en el asunto sería un fallo: no se
/// podría escribir, y el asunto se quedaría parado. Son dos casos:
/// - da fe de la credencial de un invitado quien abrió el asunto (D74);
/// - la credencial es ya la de otra persona del asunto, y una de las dos es un
///   invitado: el asunto sigue con quien salió del órgano o se retiró.
async fn se_puede_copiar<A: Almacen>(
    almacen: &A,
    organo: &str,
    registro: &Value,
    contenido: &Value,
) -> Result<(), Rechazo> {
    let de = |ruta: &str| contenido.pointer(ruta).and_then(Value::as_str);
    if de("/acto/tipo") != Some("alta_credencial") {
        return Ok(());
    }
    // Las firmas de un alta: la de la credencial nueva y la de quien da fe (D37)
    let (Some(miembro), Some(da_fe)) = (de("/acto/miembro"), de("/firmas/1/miembro")) else {
        return Ok(());
    };
    let nueva = contenido.pointer("/acto/credencial").and_then(|c| jcs(c).ok());
    let cerrados: BTreeSet<&str> = entradas_del_tipo(registro, "asunto_cerrado")
        .filter_map(|c| c.get("asunto").and_then(Value::as_str))
        .collect();
    for asunto in almacen.asuntos(organo).await? {
        if cerrados.contains(asunto.as_str()) {
            continue;
        }
        let exportacion = almacen.exportar(organo, Some(&asunto)).await?;
        let invitados = invitados_del_asunto(&exportacion);
        let censo = censo_del_asunto(&exportacion).unwrap_or(Value::Null);
        let quien = |x: &Value| x.get("miembro").and_then(Value::as_str).map(str::to_string);
        let en = |lista: &Value| -> Vec<Value> { lista.as_array().cloned().unwrap_or_default() };
        let es_invitado = en(&invitados).iter().any(|x| quien(x).as_deref() == Some(miembro));
        if !es_invitado && !en(&censo).iter().any(|x| quien(x).as_deref() == Some(miembro)) {
            continue;
        }
        let abre = exportacion
            .pointer("/entradas/0/contenido/acto/miembro")
            .and_then(Value::as_str);
        if es_invitado && abre == Some(da_fe) {
            return Err(Rechazo::Acto(vec![format!(
                "{da_fe} abrió el asunto {asunto}, que lleva a {miembro} como votante invitado, y no puede dar fe de \
                 otra credencial suya mientras esté abierto: da fe otro miembro con el cargo, o se espera al cierre"
            )]));
        }
        // Dos miembros sí pueden compartirla para el verificador: solo se mira
        // si una de las dos personas es un invitado.
        let mut otros = en(&invitados);
        if es_invitado {
            otros.extend(en(&censo));
        }
        for otro in otros.iter().filter(|x| quien(x).as_deref() != Some(miembro)) {
            let suyas = otro.get("credenciales").and_then(Value::as_array);
            if suyas.into_iter().flatten().any(|c| jcs(c).ok() == nueva) {
                return Err(Rechazo::Acto(vec![format!(
                    "la credencial es la de {} en el asunto {asunto}, que sigue abierto, y {miembro} también está en él: \
                     usa otra, o espera al cierre",
                    quien(otro).unwrap_or_default()
                )]));
            }
        }
    }
    Ok(())
}

/// El informe del verificador del registro del órgano solo, con el cargo que
/// da fe en su última posición.
fn solo(config: &Config, registro: &Value, da_fe: Option<&str>) -> Result<votaciones_registro::Informe, Rechazo> {
    let bytes = serde_json::to_vec(registro).map_err(|e| Rechazo::Almacen(crate::almacen::base(e)))?;
    Ok(verificar_organo(&bytes, &config.confianza, da_fe))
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
    // Solo las altas y bajas de un miembro del censo del asunto (D42) o de uno
    // de sus votantes invitados (D72)
    let apertura = entradas.first()?.pointer("/contenido/acto")?;
    let invitados = apertura.get("invitados").and_then(Value::as_array);
    let del_asunto: BTreeSet<&str> = apertura
        .get("censo")?
        .as_array()?
        .iter()
        .chain(invitados.into_iter().flatten())
        .filter_map(|m| m.get("miembro").and_then(Value::as_str))
        .collect();
    registro.get("entradas")?.as_array()?.iter().find_map(|e| {
        let cabecera = e.get("cabecera")?;
        let n = cabecera.get("n")?.as_u64()?;
        let tipo = cabecera.get("tipo")?.as_str()?;
        if n <= desde || !TIPOS_DE_CREDENCIAL.contains(&tipo) {
            return None;
        }
        let contenido = e.get("contenido").filter(|c| !c.is_null())?;
        let miembro = contenido.pointer("/acto/miembro").and_then(Value::as_str)?;
        if !del_asunto.contains(miembro) {
            return None;
        }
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
