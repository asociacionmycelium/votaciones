//! La clave de la instancia y los recibos (D17, D21, D32): el paso 11 de la
//! verificación (`docs/registro/README.md`, «Recibos» y «Verificación»).
//!
//! Sigue el orden y los mensajes del verificador de referencia en Python
//! (`leer_clave_instancia` y `comprobar_recibos` en
//! `docs/registro/ejemplos/registro_ejemplo.py`), para que el primer fallo sea
//! el mismo. La firma es ML-DSA-87 pura, con el contexto vacío, sobre
//! `JCS(recibo)`, y la verifica `ml-dsa` de RustCrypto.

use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
use serde_json::Value;

use crate::firmas::Fallo;
use crate::formato::{de_b64u, fecha_unix, hex, huella_acto, jcs, sha256_hex};
use crate::verificar::{Informe, lista};

/// La clave con la que la instancia firma los recibos, tal como está en la
/// constitución del registro del órgano.
pub(crate) struct ClaveInstancia {
    id: String,
    clave: VerifyingKey<MlDsa87>,
}

/// Lee `clave_instancia` del acto de la constitución: ML-DSA-87, que se pueda
/// decodificar, y con el SHA-256 de la clave como `id`.
pub(crate) fn leer_clave_instancia(acto: &Value) -> Result<ClaveInstancia, Fallo> {
    let c = acto
        .get("clave_instancia")
        .filter(|c| c.is_object())
        .ok_or_else(|| Fallo::new("falta la clave de la instancia"))?;
    if c.get("alg").and_then(Value::as_str) != Some("ML-DSA-87") {
        return Err(Fallo::new("la clave de la instancia no es ML-DSA-87"));
    }
    let publica = c
        .get("clave_publica")
        .and_then(Value::as_str)
        .and_then(de_b64u)
        .ok_or_else(|| Fallo::new("la clave de la instancia no se puede leer"))?;
    let codificada = EncodedVerifyingKey::<MlDsa87>::try_from(publica.as_slice())
        .map_err(|_| Fallo::new("la clave de la instancia no se puede leer"))?;
    let id = sha256_hex(&publica);
    if c.get("id").and_then(Value::as_str) != Some(id.as_str()) {
        return Err(Fallo::new("el id de la clave de la instancia no es su SHA-256"));
    }
    Ok(ClaveInstancia {
        id,
        clave: VerifyingKey::decode(&codificada),
    })
}

/// Lo que el paso 11 necesita del asunto, ya verificado hasta el paso 10.
pub(crate) struct AsuntoConRecibos<'a> {
    pub organo: &'a str,
    pub asunto: &'a str,
    /// Las entradas de la exportación del asunto.
    pub entradas: &'a [Value],
    /// El hash de la cabecera de cada entrada.
    pub cabezas: &'a [String],
}

/// El paso 11: cada recibo que se aporte está firmado con la clave de la
/// instancia, válida en su fecha, y coincide con el registro: su entrada `n`,
/// su cabeza y la huella de su acto. `desde` es la fecha de la constitución,
/// desde la que vale la clave. Lo que está mal va a `inf.fallos`.
pub(crate) fn comprobar(
    inf: &mut Informe,
    bytes: &[u8],
    asunto: &AsuntoConRecibos,
    clave: Option<&ClaveInstancia>,
    desde: Option<&str>,
) -> Result<(), Fallo> {
    let recibos: Value = serde_json::from_slice(bytes).map_err(|_| Fallo::new("los recibos no son JSON"))?;
    if recibos.get("formato").and_then(Value::as_str) != Some("votaciones/v1/recibos") {
        inf.fallos.push("recibos: formato desconocido".into());
        return Ok(());
    }
    if recibos.get("organo").and_then(Value::as_str) != Some(asunto.organo)
        || recibos.get("asunto").and_then(Value::as_str) != Some(asunto.asunto)
    {
        inf.fallos.push("recibos: son de otro asunto".into());
        return Ok(());
    }
    let Some(clave) = clave else {
        inf.fallos
            .push("paso 11: el registro del órgano no tiene una clave de la instancia que se pueda leer".into());
        return Ok(());
    };
    for (k, firmado) in lista(&recibos, "recibos")?.iter().enumerate() {
        match recibo(inf, k, firmado, asunto, clave, desde) {
            Ok(Some(m)) => inf.ok.push(format!("paso 11, recibo {k}: {m}")),
            Ok(None) => {}
            Err(f) => inf.fallos.push(format!("paso 11, recibo {k}: {}", f.0)),
        }
    }
    Ok(())
}

/// Un recibo. Da el mensaje de lo que está bien, o nada si solo se ha podido
/// comprobar en parte (y entonces avisa).
fn recibo(
    inf: &mut Informe,
    k: usize,
    firmado: &Value,
    asunto: &AsuntoConRecibos,
    clave: &ClaveInstancia,
    desde: Option<&str>,
) -> Result<Option<String>, Fallo> {
    let r = firmado
        .get("recibo")
        .filter(|r| r.is_object())
        .filter(|r| r.get("formato").and_then(Value::as_str) == Some("votaciones/v1/recibo"))
        .filter(|r| r.get("organo").and_then(Value::as_str) == Some(asunto.organo))
        .filter(|r| r.get("asunto").and_then(Value::as_str) == Some(asunto.asunto))
        .ok_or_else(|| Fallo::new("no es un recibo de este asunto"))?;
    if r.get("clave").and_then(Value::as_str) != Some(clave.id.as_str()) {
        return Err(Fallo::new(
            "su clave no es la de la instancia en el registro del órgano",
        ));
    }
    let fecha = r.get("fecha").and_then(Value::as_str).and_then(fecha_unix);
    let (Some(fecha), Some(desde)) = (fecha, desde.and_then(fecha_unix)) else {
        return Err(Fallo::new("su fecha no se puede leer"));
    };
    if fecha < desde {
        return Err(Fallo::new("su fecha es anterior a la de la clave de la instancia"));
    }
    let firma = firmado
        .get("firma")
        .and_then(Value::as_str)
        .and_then(de_b64u)
        .and_then(|b| Signature::<MlDsa87>::try_from(b.as_slice()).ok());
    let mensaje = jcs(r).map_err(|x| Fallo::new(x.0))?;
    if !firma.is_some_and(|f| clave.clave.verify_with_context(&mensaje, &[], &f)) {
        return Err(Fallo::new("la firma no vale"));
    }
    let n = r.get("n");
    let Some(i) = n
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .filter(|i| *i < asunto.cabezas.len())
    else {
        let n = n.map_or_else(|| "None".to_string(), Value::to_string);
        return Err(Fallo::new(format!("el registro no llega a la entrada {n}")));
    };
    if r.get("cabeza").and_then(Value::as_str) != Some(asunto.cabezas[i].as_str()) {
        return Err(Fallo::new(format!("la cabeza de la entrada {i} no es la del recibo")));
    }
    let e = &asunto.entradas[i];
    let tipo = e
        .get("cabecera")
        .and_then(|c| c.get("tipo"))
        .and_then(Value::as_str)
        .unwrap_or("?");
    let Some(contenido) = e.get("contenido").filter(|c| !c.is_null()) else {
        inf.avisos.push(format!(
            "paso 11, recibo {k}: la entrada {i} ({tipo}) tiene el contenido borrado; \
             solo se comprueban su número y su cabeza"
        ));
        return Ok(None);
    };
    let acto = contenido
        .get("acto")
        .ok_or_else(|| Fallo::new(format!("la entrada {i} ({tipo}) no es un acto firmado")))?;
    let huella = hex(&huella_acto(acto).map_err(|x| Fallo::new(x.0))?);
    if r.get("huella_acto").and_then(Value::as_str) != Some(huella.as_str()) {
        return Err(Fallo::new(format!("el acto de la entrada {i} no es el del recibo")));
    }
    Ok(Some(format!(
        "entrada {i} ({tipo}), firmado con la clave de la instancia"
    )))
}
