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
/// constitución del registro del órgano o en una rotación (D43).
pub(crate) struct ClaveInstancia {
    pub(crate) id: String,
    /// En el montón: expandida ocupa unos 56 KB, y cada copia por valor llenaba
    /// la pila de un hilo del servidor (2 MB) sin optimizar.
    clave: Box<VerifyingKey<MlDsa87>>,
}

/// Una clave de la instancia con su vigencia en el registro del órgano (D43):
/// desde la constitución o desde la entrada que la trae, y hasta la entrada
/// que la rota. `retirada` es el motivo de esa rotación.
pub(crate) struct ClaveVigente {
    pub clave: ClaveInstancia,
    pub desde: Option<String>,
    pub hasta: Option<String>,
    pub retirada: Option<String>,
}

/// Lee `clave_instancia` del acto de la constitución o de una rotación:
/// ML-DSA-87, que se pueda decodificar, y con el SHA-256 de la clave como `id`.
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
        clave: Box::new(VerifyingKey::decode(&codificada)),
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

/// El paso 11: cada recibo que se aporte está firmado con una clave de la
/// instancia, vigente en su fecha, y coincide con el registro: su entrada `n`,
/// su cabeza y la huella de su acto. `claves` son las del registro del órgano,
/// con su vigencia (D43). Lo que está mal va a `inf.fallos`.
pub(crate) fn comprobar(
    inf: &mut Informe,
    bytes: &[u8],
    asunto: &AsuntoConRecibos,
    claves: &[ClaveVigente],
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
    if claves.is_empty() {
        inf.fallos
            .push("paso 11: el registro del órgano no tiene una clave de la instancia que se pueda leer".into());
        return Ok(());
    }
    for (k, firmado) in lista(&recibos, "recibos")?.iter().enumerate() {
        match recibo(inf, k, firmado, asunto, claves) {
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
    claves: &[ClaveVigente],
) -> Result<Option<String>, Fallo> {
    let r = firmado
        .get("recibo")
        .filter(|r| r.is_object())
        .filter(|r| r.get("formato").and_then(Value::as_str) == Some("votaciones/v1/recibo"))
        .filter(|r| r.get("organo").and_then(Value::as_str) == Some(asunto.organo))
        .filter(|r| r.get("asunto").and_then(Value::as_str) == Some(asunto.asunto))
        .ok_or_else(|| Fallo::new("no es un recibo de este asunto"))?;
    let id = r.get("clave").and_then(Value::as_str);
    let Some(vigente) = claves.iter().find(|c| Some(c.clave.id.as_str()) == id) else {
        return Err(Fallo::new(
            "su clave no es la de la instancia en el registro del órgano",
        ));
    };
    let fecha = r.get("fecha").and_then(Value::as_str).and_then(fecha_unix);
    let desde = vigente.desde.as_deref().and_then(fecha_unix);
    let hasta = vigente.hasta.as_deref().map(fecha_unix);
    let (Some(fecha), Some(desde), None | Some(Some(_))) = (fecha, desde, hasta) else {
        return Err(Fallo::new("su fecha no se puede leer"));
    };
    if fecha < desde {
        return Err(Fallo::new("su fecha es anterior a la de la clave de la instancia"));
    }
    if hasta.flatten().is_some_and(|hasta| fecha >= hasta) {
        return Err(Fallo::new("su fecha es posterior a la rotación de su clave"));
    }
    let clave = &vigente.clave;
    let firma = firmado
        .get("firma")
        .and_then(Value::as_str)
        .and_then(de_b64u)
        .and_then(|b| Signature::<MlDsa87>::try_from(b.as_slice()).ok());
    let mensaje = jcs(r).map_err(|x| Fallo::new(x.0))?;
    if !firma.is_some_and(|f| clave.clave.verify_with_context(&mensaje, &[], &f)) {
        return Err(Fallo::new("la firma no vale"));
    }
    if vigente.retirada.as_deref() == Some("compromiso") {
        inf.avisos.push(format!(
            "paso 11, recibo {k}: su clave se rotó por compromiso; quien la tenía pudo firmarlo"
        ));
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::Value;

    use super::{AsuntoConRecibos, ClaveVigente, comprobar, leer_clave_instancia};
    use crate::formato::hash_entrada;
    use crate::verificar::Informe;

    fn ejemplo(nombre: &str) -> Value {
        let ruta = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/registro/ejemplos")
            .join(nombre);
        serde_json::from_slice(&std::fs::read(ruta).unwrap()).unwrap()
    }

    /// Los recibos de V4 con sus dos claves. La primera se retira con `motivo`.
    fn con_la_primera_retirada_por(motivo: &str) -> Informe {
        let organo = ejemplo("v4-organo.json");
        let entradas = organo["entradas"].as_array().unwrap();
        let rotacion = entradas
            .iter()
            .find(|e| e["cabecera"]["tipo"] == "clave_instancia")
            .unwrap();
        let fecha = |v: &Value| v.as_str().map(String::from);
        let claves = [
            ClaveVigente {
                clave: leer_clave_instancia(&entradas[0]["contenido"]["acto"]).unwrap(),
                desde: fecha(&entradas[0]["contenido"]["acto"]["fecha"]),
                hasta: fecha(&rotacion["cabecera"]["fecha"]),
                retirada: Some(motivo.to_string()),
            },
            ClaveVigente {
                clave: leer_clave_instancia(&rotacion["contenido"]["acto"]).unwrap(),
                desde: fecha(&rotacion["cabecera"]["fecha"]),
                hasta: None,
                retirada: None,
            },
        ];
        let asunto = ejemplo("v4-a1.json");
        let entradas = asunto["entradas"].as_array().unwrap();
        let cabezas: Vec<String> = entradas.iter().map(|e| hash_entrada(&e["cabecera"]).unwrap()).collect();
        let con_recibos = AsuntoConRecibos {
            organo: "junta_de_prueba",
            asunto: "A-1",
            entradas,
            cabezas: &cabezas,
        };
        let recibos = serde_json::to_vec(&ejemplo("v4-a1-recibos.json")).unwrap();
        let mut inf = Informe::default();
        comprobar(&mut inf, &recibos, &con_recibos, &claves).unwrap();
        inf
    }

    #[test]
    fn un_recibo_con_una_clave_rotada_por_compromiso_vale_y_se_avisa() {
        let inf = con_la_primera_retirada_por("compromiso");
        assert!(inf.fallos.is_empty(), "{:#?}", inf.fallos);
        // Solo el recibo de la apertura es de la clave anterior.
        assert_eq!(
            inf.avisos,
            ["paso 11, recibo 0: su clave se rotó por compromiso; quien la tenía pudo firmarlo"]
        );
        assert!(con_la_primera_retirada_por("rotacion").avisos.is_empty());
    }
}
