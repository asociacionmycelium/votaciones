//! El registro del órgano (D15, D16) y los pasos 9 y 10 de la verificación
//! (`docs/registro/README.md`, «El registro del órgano» y «Verificación»).
//!
//! Sigue el orden del verificador de referencia en Python
//! (`comprobar_con_organo` en `docs/registro/ejemplos/registro_ejemplo.py`),
//! con los mismos mensajes, para que el primer fallo sea el mismo:
//! - el registro del órgano: compromisos, cadena, la constitución firmada por
//!   todos los miembros de su composición, la numeración de los asuntos y los
//!   sellos;
//! - el paso 9: el censo de la apertura es la composición en la posición del
//!   registro del órgano que cita;
//! - el paso 10: el asunto está en el registro del órgano una vez, con el hash
//!   de su apertura, y, si está cerrado, en la cabeza de su último sello;
//! - el paso 11, con los recibos que se aporten y la clave de la instancia de
//!   la constitución (`recibos.rs`).
//!
//! Las altas y bajas de credenciales, los cambios de composición y la rotación
//! de la clave de la instancia todavía no se verifican: una entrada de esos
//! tipos da un fallo, no se ignora.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::firmas::{ALGORITMOS_EN_CUESTION, Confianza, Fallo, Instancia, verificar_firma_de_miembro};
use crate::formato::{ETIQUETA_ACTO, compromiso_contenido, compromiso_sello, hash_entrada, jcs};
use crate::recibos::{self, AsuntoConRecibos, ClaveInstancia};
use crate::verificar::{Informe, campo, entero, hex_bytes, lista, prueba_ots, texto};

/// Lo que los pasos 9 a 11 necesitan del asunto, ya verificado hasta el paso 8.
pub(crate) struct AsuntoLeido<'a> {
    pub organo: &'a str,
    pub asunto: &'a str,
    /// Las entradas de la exportación del asunto.
    pub entradas: &'a [Value],
    /// El hash de la cabecera de cada entrada.
    pub cabezas: &'a [String],
    /// El acto de la apertura.
    pub apertura: &'a Value,
    /// El hash de la entrada de apertura.
    pub h_apertura: &'a str,
    /// La cabeza del último sello de la exportación del asunto.
    pub ultimo_sello: Option<&'a str>,
}

/// Verifica el registro del órgano y los pasos 9 y 10 con el asunto, y el 11
/// con los recibos, si se dan. Lo que está mal va a `inf.fallos`; un `Err` es
/// un registro que no se puede leer.
pub(crate) fn comprobar(
    inf: &mut Informe,
    bytes: &[u8],
    asunto: &AsuntoLeido,
    confianza: &Confianza,
    bytes_recibos: Option<&[u8]>,
) -> Result<(), Fallo> {
    let org: Value = serde_json::from_slice(bytes).map_err(|_| Fallo::new("no es JSON"))?;
    if org.get("formato").and_then(Value::as_str) != Some("votaciones/v1/exportacion_organo") {
        inf.fallos.push("registro del órgano: formato desconocido".into());
        return Ok(());
    }
    let id_organo = texto(&org, "organo")?;
    if id_organo != asunto.organo {
        inf.fallos.push("registro del órgano: es de otro órgano".into());
        return Ok(());
    }
    let Some(Leido {
        entradas,
        cabezas,
        tipos,
        acto,
        clave,
    }) = comprobar_propio(inf, &org, confianza)?
    else {
        return Ok(());
    };

    // 9. El censo de la apertura es la composición en la posición que cita (D16)
    let mut posicion_citada: Option<usize> = None;
    match asunto.apertura.get("registro_organo").filter(|p| p.is_object()) {
        None => inf
            .fallos
            .push("paso 9: la apertura no cita el registro del órgano".into()),
        Some(p) => {
            let n = p
                .get("n")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| *n < entradas.len());
            match n {
                None => inf
                    .fallos
                    .push("paso 9: la apertura cita una posición que no está en el registro del órgano".into()),
                Some(n) if p.get("cabeza").and_then(Value::as_str) != Some(cabezas[n].as_str()) => inf.fallos.push(
                    "paso 9: la cabeza que cita la apertura no es la de esa posición del registro del órgano".into(),
                ),
                Some(n) => {
                    posicion_citada = Some(n);
                    // Hasta que haya altas, bajas y cambios de composición, es la de la constitución.
                    let censo = jcs(campo(asunto.apertura, "censo")?).map_err(|x| Fallo::new(x.0))?;
                    let composicion = jcs(campo(acto, "composicion")?).map_err(|x| Fallo::new(x.0))?;
                    if censo != composicion {
                        inf.fallos.push(
                            "paso 9: el censo de la apertura no es la composición del registro del órgano en esa posición"
                                .into(),
                        );
                    } else {
                        inf.ok.push(format!(
                            "paso 9: el censo es la composición del registro del órgano en su entrada {n}"
                        ));
                    }
                }
            }
        }
    }

    // 10. El asunto está en el registro del órgano, con el hash de su apertura (D15)
    let del_asunto = |tipo: &str| -> Vec<(usize, &Value)> {
        entradas
            .iter()
            .enumerate()
            .filter(|(i, _)| tipos[*i] == tipo)
            .filter_map(|(i, e)| Some((i, e.get("contenido").filter(|c| !c.is_null())?)))
            .filter(|(_, c)| c.get("asunto").and_then(Value::as_str) == Some(asunto.asunto))
            .collect()
    };
    match del_asunto("asunto_abierto").as_slice() {
        [] => inf
            .fallos
            .push("paso 10: el asunto no está en el registro del órgano".into()),
        [(i, abierto)] => {
            if abierto.get("apertura").and_then(Value::as_str) != Some(asunto.h_apertura) {
                inf.fallos
                    .push("paso 10: el registro del órgano abre el asunto con otra apertura".into());
            } else if posicion_citada.is_some_and(|n| *i <= n) {
                inf.fallos.push(
                    "paso 10: el registro del órgano abre el asunto antes de la posición que cita su apertura".into(),
                );
            } else {
                inf.ok.push(format!(
                    "paso 10: asunto número {} del registro del órgano, en su entrada {i}",
                    entero(abierto, "numero")?
                ));
            }
        }
        _ => inf
            .fallos
            .push("paso 10: el asunto está más de una vez en el registro del órgano".into()),
    }
    match del_asunto("asunto_cerrado").as_slice() {
        [] => {}
        [(_, cerrado)] => {
            if asunto.ultimo_sello.is_none() || cerrado.get("cabeza").and_then(Value::as_str) != asunto.ultimo_sello {
                inf.fallos.push(
                    "paso 10: el registro del órgano cierra el asunto en una cabeza que no es la de su último sello"
                        .into(),
                );
            } else {
                inf.ok
                    .push("paso 10: el registro del órgano cierra el asunto en su último sello".into());
            }
        }
        _ => inf
            .fallos
            .push("paso 10: el registro del órgano cierra el asunto más de una vez".into()),
    }

    // 11. Los recibos que se aporten
    if let Some(bytes_recibos) = bytes_recibos {
        let con_recibos = AsuntoConRecibos {
            organo: asunto.organo,
            asunto: asunto.asunto,
            entradas: asunto.entradas,
            cabezas: asunto.cabezas,
        };
        let desde = acto.get("fecha").and_then(Value::as_str);
        if let Err(f) = recibos::comprobar(inf, bytes_recibos, &con_recibos, clave.as_ref(), desde) {
            inf.fallos.push(format!("recibos: {}", f.0));
        }
    }
    Ok(())
}

/// Lo leído de un registro del órgano que se ha podido comprobar hasta su
/// constitución.
struct Leido<'a> {
    entradas: &'a [Value],
    cabezas: Vec<String>,
    tipos: Vec<&'a str>,
    /// El acto de la constitución.
    acto: &'a Value,
    /// La clave de la instancia de la constitución, si se puede leer.
    clave: Option<ClaveInstancia>,
}

/// El propio registro del órgano: compromisos, cadena, la constitución firmada
/// por todos con su clave de la instancia, la numeración de los asuntos y los
/// sellos. `None` si no hay una constitución que se pueda leer (y entonces ya
/// hay un fallo).
fn comprobar_propio<'a>(inf: &mut Informe, org: &'a Value, confianza: &Confianza) -> Result<Option<Leido<'a>>, Fallo> {
    let id_organo = texto(org, "organo")?;
    let entradas = lista(org, "entradas")?;

    // Compromisos y cadena, como en un asunto, con "asunto": null
    let mut cabezas: Vec<String> = Vec::with_capacity(entradas.len());
    let mut tipos: Vec<&str> = Vec::with_capacity(entradas.len());
    for (i, e) in entradas.iter().enumerate() {
        let c = campo(e, "cabecera")?;
        let tipo = texto(c, "tipo")?;
        tipos.push(tipo);
        if usize::try_from(entero(c, "n")?).ok() != Some(i)
            || !campo(c, "asunto")?.is_null()
            || texto(c, "organo")? != id_organo
        {
            inf.fallos.push(format!(
                "registro del órgano, entrada {i}: número, asunto u órgano no cuadran"
            ));
        }
        let anterior = campo(c, "anterior")?;
        let esperado = cabezas.last();
        if anterior.as_str() != esperado.map(String::as_str) || (esperado.is_none() && !anterior.is_null()) {
            inf.fallos.push(format!(
                "registro del órgano, entrada {i}: no se encadena con la anterior"
            ));
        }
        match e.get("contenido").filter(|c| !c.is_null()) {
            None => inf.avisos.push(format!(
                "registro del órgano, entrada {i} ({tipo}): contenido borrado; solo se comprueba la cadena"
            )),
            Some(contenido) => {
                let nonce = hex_bytes(e, "nonce")?;
                let compromiso = compromiso_contenido(&nonce, contenido).map_err(|x| Fallo::new(x.0))?;
                if compromiso != texto(c, "contenido")? {
                    inf.fallos.push(format!(
                        "registro del órgano, entrada {i} ({tipo}): el contenido no coincide con su compromiso"
                    ));
                }
            }
        }
        cabezas.push(hash_entrada(c).map_err(|x| Fallo::new(x.0))?);
    }
    inf.ok.push(format!(
        "registro del órgano: cadena y compromisos de {} entradas",
        entradas.len()
    ));

    // La constitución, firmada por todos los miembros de su composición (D16)
    let constitucion = entradas
        .first()
        .filter(|_| tipos.first() == Some(&"constitucion"))
        .and_then(|e| e.get("contenido"))
        .filter(|c| !c.is_null());
    let Some(constitucion) = constitucion else {
        inf.fallos
            .push("registro del órgano: la primera entrada no es una constitución legible".into());
        return Ok(None);
    };
    let acto = campo(constitucion, "acto")?;
    let composicion_lista = lista(acto, "composicion")?;
    let composicion: BTreeMap<&str, &Value> = composicion_lista
        .iter()
        .filter_map(|m| Some((m.get("miembro")?.as_str()?, m)))
        .collect();
    let mut clave: Option<ClaveInstancia> = None;
    let es_constitucion = acto.get("formato").and_then(Value::as_str) == Some(ETIQUETA_ACTO)
        && acto.get("tipo").and_then(Value::as_str) == Some("constitucion")
        && acto.get("organo").and_then(Value::as_str) == Some(id_organo)
        && acto.get("asunto").is_some_and(Value::is_null);
    if !es_constitucion {
        inf.fallos
            .push("registro del órgano, entrada 0 (constitucion): el acto no es la constitución de este órgano".into());
    } else {
        let instancia_v = campo(acto, "instancia")?;
        let instancia = Instancia {
            origen: texto(instancia_v, "origen")?,
            rp_id: texto(instancia_v, "rp_id")?,
        };
        let mut firmantes: BTreeSet<&str> = BTreeSet::new();
        for f in lista(constitucion, "firmas")? {
            let m = texto(f, "miembro")?;
            let resultado = (|| -> Result<String, Fallo> {
                let miembro = composicion
                    .get(m)
                    .ok_or_else(|| Fallo::new("no está en la composición"))?;
                if firmantes.contains(m) {
                    return Err(Fallo::new("firma dos veces"));
                }
                let firma = campo(f, "firma")?;
                let metodo = texto(firma, "metodo")?;
                if let Some(alg) = verificar_firma_de_miembro(acto, firma, miembro, &instancia, confianza)?
                    && ALGORITMOS_EN_CUESTION.contains(&alg.as_str())
                {
                    inf.avisos.push(format!(
                        "registro del órgano: 1 firma(s) de {m} con {alg}: algoritmo en cuestión (D21); \
                         su prueba de fecha es el sello"
                    ));
                }
                Ok(metodo.to_string())
            })();
            match resultado {
                Ok(metodo) => {
                    firmantes.insert(m);
                    inf.ok.push(format!(
                        "registro del órgano, entrada 0 (constitucion): firma de {m} con {metodo}"
                    ));
                }
                Err(x) => inf.fallos.push(format!(
                    "registro del órgano, entrada 0 (constitucion): firma de {m}: {}",
                    x.0
                )),
            }
        }
        for m in composicion_lista
            .iter()
            .filter_map(|m| m.get("miembro").and_then(Value::as_str))
        {
            if !firmantes.contains(m) {
                inf.fallos.push(format!(
                    "registro del órgano, entrada 0 (constitucion): falta la firma de {m}"
                ));
            }
        }
        match recibos::leer_clave_instancia(acto) {
            Ok(c) => {
                clave = Some(c);
                inf.ok
                    .push("registro del órgano, entrada 0 (constitucion): clave de la instancia ML-DSA-87".into());
            }
            Err(x) => inf
                .fallos
                .push(format!("registro del órgano, entrada 0 (constitucion): {}", x.0)),
        }
    }

    // Los asuntos, con número correlativo. Lo demás todavía no se verifica.
    let mut abiertos: i64 = 0;
    for (i, e) in entradas.iter().enumerate().skip(1) {
        let Some(contenido) = e.get("contenido").filter(|c| !c.is_null()) else {
            continue;
        };
        match tipos[i] {
            "asunto_abierto" => {
                abiertos += 1;
                if entero(contenido, "numero")? != abiertos {
                    inf.fallos.push(format!(
                        "registro del órgano, entrada {i} (asunto_abierto): el número no es el siguiente"
                    ));
                }
            }
            "asunto_cerrado" => {}
            otro => inf.fallos.push(format!(
                "registro del órgano, entrada {i} ({otro}): este tipo de entrada todavía no se verifica"
            )),
        }
    }

    // Sellos del registro del órgano
    for s in lista(org, "sellos")? {
        let fase = texto(s, "fase")?;
        let n = usize::try_from(entero(s, "hasta_n")?).unwrap_or(usize::MAX);
        let cabeza = texto(s, "cabeza")?;
        if cabezas.get(n).map(String::as_str) != Some(cabeza) {
            inf.fallos.push(format!(
                "registro del órgano, sello {fase}: la cabeza no es la de la entrada {n}"
            ));
        } else if compromiso_sello(&hex_bytes(s, "nonce")?, &hex_bytes(s, "cabeza")?) != texto(s, "compromiso")? {
            inf.fallos.push(format!(
                "registro del órgano, sello {fase}: el compromiso no corresponde a la cabeza"
            ));
        } else {
            inf.ok.push(format!(
                "registro del órgano, sello {fase}: compromiso de la cabeza en la entrada {n}"
            ));
        }
        for p in lista(s, "pruebas")? {
            let servicio = p.get("servicio").and_then(Value::as_str).unwrap_or("?");
            match p.get("prueba") {
                None | Some(Value::Null) => {
                    let nota = p.get("nota").and_then(Value::as_str).unwrap_or("");
                    inf.avisos.push(format!(
                        "registro del órgano, sello {fase}: sin prueba de {servicio} ({nota})"
                    ));
                }
                Some(prueba) if servicio == "opentimestamps" => {
                    prueba_ots(
                        inf,
                        &format!("registro del órgano, sello {fase}"),
                        texto(s, "compromiso")?,
                        prueba,
                    );
                }
                Some(_) => inf.avisos.push(format!(
                    "registro del órgano, sello {fase}: la prueba de {servicio} no se comprueba aquí"
                )),
            }
        }
    }
    Ok(Some(Leido {
        entradas,
        cabezas,
        tipos,
        acto,
        clave,
    }))
}

/// Verifica solo la exportación de un registro del órgano
/// (`votaciones/v1/exportacion_organo`), sin un asunto: compromisos, cadena,
/// la constitución con su clave de la instancia, la numeración de los asuntos
/// y los sellos. Es lo que comprueba quien escribe en él (el servidor) antes
/// de guardar una entrada; los pasos 9 a 11 necesitan un asunto.
pub fn verificar_organo(bytes: &[u8], confianza: &Confianza) -> Informe {
    let mut inf = Informe::default();
    let resultado = (|| -> Result<(), Fallo> {
        let org: Value = serde_json::from_slice(bytes).map_err(|_| Fallo::new("no es JSON"))?;
        if org.get("formato").and_then(Value::as_str) != Some("votaciones/v1/exportacion_organo") {
            inf.fallos.push("registro del órgano: formato desconocido".into());
            return Ok(());
        }
        comprobar_propio(&mut inf, &org, confianza).map(|_| ())
    })();
    if let Err(f) = resultado {
        inf.fallos.push(format!("registro del órgano: {}", f.0));
    }
    inf
}
