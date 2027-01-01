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
//!   registro del órgano que cita; cada copia de un alta o una baja está en
//!   su posición, y una firma del acta que cita el registro del órgano tiene
//!   en esa posición el cargo de su papel (D50);
//! - el paso 10: el asunto está en el registro del órgano una vez, con el hash
//!   de su apertura, y, si está cerrado, en la cabeza de su último sello;
//! - el paso 11, con los recibos que se aporten y las claves de la instancia
//!   del registro del órgano, cada una con su vigencia (`recibos.rs`).
//!
//! Las altas y bajas de credenciales (D37) se comprueban con
//! `credenciales.rs`, en el registro del órgano y en sus copias del asunto. Los
//! cambios de composición (D42) y la rotación de la clave de la instancia (D43),
//! con `cambios.rs`, y los votantes invitados (D72), con `invitados.rs`. Una entrada de un tipo desconocido da un fallo, no se
//! ignora.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::cambios;
use crate::credenciales::{self, Contexto, Estado, InvitadoEn};
use crate::firmas::{ALGORITMOS_EN_CUESTION, Confianza, Fallo, Instancia, verificar_firma_de_miembro};
use crate::formato::{ETIQUETA_ACTO, compromiso_contenido, compromiso_sello, hash_entrada, jcs};
use crate::invitados;
use crate::recibos::{self, AsuntoConRecibos, ClaveVigente};
use crate::registrado;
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
    /// Los votantes invitados de la apertura (D72), cada uno con sus credenciales.
    pub invitados: &'a [(String, Value)],
    /// El hash de la entrada de apertura.
    pub h_apertura: &'a str,
    /// La cabeza del último sello de la exportación del asunto.
    pub ultimo_sello: Option<&'a str>,
    /// El cargo que da fe de las credenciales, de las reglas del asunto (D37):
    /// el de la posición que cita la apertura, el ancla de sus cambios (D51).
    pub da_fe: Option<&'a str>,
    /// Quién levanta y quién visa el acta, de las reglas del asunto (R9, D50).
    pub acta: Option<&'a votaciones_reglas::Acta>,
    /// Quién registra y quién confirma los votos fuera de la plataforma, si las
    /// reglas del asunto los admiten (D68).
    pub fuera: Option<&'a votaciones_reglas::FueraDeLaPlataforma>,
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
    // El ancla del cargo que da fe (D51): la posición que cita la apertura
    let ancla = asunto
        .apertura
        .get("registro_organo")
        .and_then(|p| p.get("n"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok());
    let Some(Leido {
        entradas,
        cabezas,
        tipos,
        claves,
        estados,
        invitados,
    }) = comprobar_propio(inf, &org, confianza, asunto.da_fe, ancla)?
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
                    // El estado del registro en esa posición: la composición con sus altas y bajas (D37)
                    let censo = jcs(campo(asunto.apertura, "censo")?).map_err(|x| Fallo::new(x.0))?;
                    if censo != estados[n] {
                        inf.fallos.push(
                            "paso 9: el censo de la apertura no es la composición del registro del órgano en esa posición"
                                .into(),
                        );
                    } else {
                        inf.ok.push(format!(
                            "paso 9: el censo es la composición del registro del órgano en su entrada {n}"
                        ));
                    }
                    de_los_invitados(inf, asunto, &invitados[n], n)?;
                }
            }
        }
    }

    let del_asunto = |tipo: &str| -> Vec<(usize, &Value)> {
        entradas
            .iter()
            .enumerate()
            .filter(|(i, _)| tipos[*i] == tipo)
            .filter_map(|(i, e)| Some((i, e.get("contenido").filter(|c| !c.is_null())?)))
            .filter(|(_, c)| c.get("asunto").and_then(Value::as_str) == Some(asunto.asunto))
            .collect()
    };

    // 9. Cada entrada `credencial` copia el acto y las firmas de su posición (D25), y no falta ninguna (D37)
    let mut copiadas: BTreeSet<usize> = BTreeSet::new();
    for (i, e) in asunto.entradas.iter().enumerate() {
        let es_copia = e.get("cabecera").and_then(|c| c.get("tipo")).and_then(Value::as_str) == Some("credencial");
        let Some(c) = e.get("contenido").filter(|c| es_copia && !c.is_null()) else {
            continue;
        };
        let p = c.get("registro_organo").filter(|p| p.is_object());
        let k = p
            .and_then(|p| p.get("n"))
            .and_then(Value::as_u64)
            .and_then(|k| usize::try_from(k).ok())
            .filter(|k| *k < entradas.len());
        let copia = serde_json::json!({ "acto": c.get("acto"), "firmas": c.get("firmas") });
        let coincide = match k {
            Some(k) => {
                p.and_then(|p| p.get("cabeza")).and_then(Value::as_str) == Some(cabezas[k].as_str())
                    && credenciales::TIPOS.contains(&tipos[k])
                    && match entradas[k].get("contenido").filter(|c| !c.is_null()) {
                        Some(original) => {
                            jcs(&copia).map_err(|x| Fallo::new(x.0))? == jcs(original).map_err(|x| Fallo::new(x.0))?
                        }
                        None => false,
                    }
            }
            None => false,
        };
        match k.filter(|_| coincide) {
            Some(k) => {
                copiadas.insert(k);
                inf.ok.push(format!(
                    "paso 9: la entrada {i} (credencial) copia la entrada {k} del registro del órgano"
                ));
            }
            None => inf.fallos.push(format!(
                "paso 9: la entrada {i} (credencial) copia un acto que no está en el registro del órgano en la posición que cita"
            )),
        }
    }
    let cerrado = del_asunto("asunto_cerrado");
    if let Some(n) = posicion_citada {
        let hasta = match cerrado.as_slice() {
            [(j, _)] => *j,
            _ => entradas.len(),
        };
        // Solo se copian las altas y bajas de un miembro del censo del asunto (D42)
        // o de un votante invitado suyo (D72)
        let del_censo: BTreeSet<&str> = asunto
            .apertura
            .get("censo")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|m| m.get("miembro").and_then(Value::as_str))
            .chain(asunto.invitados.iter().map(|(m, _)| m.as_str()))
            .collect();
        for (j, &tipo) in tipos.iter().enumerate().take(hasta).skip(n + 1) {
            if !credenciales::TIPOS.contains(&tipo) || copiadas.contains(&j) {
                continue;
            }
            let acto_j = entradas[j]
                .get("contenido")
                .and_then(|c| c.get("acto"))
                .filter(|a| a.is_object());
            if let Some(acto_j) = acto_j
                && !acto_j
                    .get("miembro")
                    .and_then(Value::as_str)
                    .is_some_and(|m| del_censo.contains(m))
            {
                continue;
            }
            if cerrado.len() == 1 {
                inf.fallos.push(format!(
                    "paso 9: al asunto le falta la copia de la entrada {j} ({tipo}) del registro del órgano"
                ));
            } else {
                inf.avisos.push(format!(
                    "paso 9: el asunto no tiene la copia de la entrada {j} ({tipo}) del registro del órgano; \
                     su exportación puede ser anterior"
                ));
            }
        }
    }

    // 9. Una firma del acta que cita el registro del órgano tiene en esa posición
    // el cargo de su papel (D50), y las dos de lo registrado en la sesión, el suyo (D68)
    let cierre_en = match cerrado.as_slice() {
        [(j, _)] => Some(*j),
        _ => None,
    };
    for (i, e) in asunto.entradas.iter().enumerate() {
        let Some(tipo) = e
            .pointer("/cabecera/tipo")
            .and_then(Value::as_str)
            .filter(|t| ["firma_acta", registrado::TIPO].contains(t))
        else {
            continue;
        };
        let Some(acto) = e.get("contenido").and_then(|c| c.get("acto")) else {
            continue;
        };
        let Some(p) = acto.get("registro_organo").filter(|p| !p.is_null()) else {
            continue;
        };
        let k = p
            .get("n")
            .and_then(Value::as_u64)
            .and_then(|k| usize::try_from(k).ok())
            .filter(|k| *k < entradas.len());
        let Some(k) = k else {
            inf.fallos.push(format!(
                "paso 9: la entrada {i} ({tipo}) cita una posición que no está en el registro del órgano"
            ));
            continue;
        };
        if p.get("cabeza").and_then(Value::as_str) != Some(cabezas[k].as_str()) {
            inf.fallos.push(format!(
                "paso 9: la cabeza que cita la entrada {i} ({tipo}) no es la de esa posición del registro del órgano"
            ));
            continue;
        }
        if posicion_citada.is_some_and(|n| k < n) {
            inf.fallos.push(format!(
                "paso 9: la entrada {i} ({tipo}) cita una posición del registro del órgano anterior a la que cita la apertura"
            ));
            continue;
        }
        if cierre_en.is_some_and(|j| k >= j) {
            inf.fallos.push(format!(
                "paso 9: la entrada {i} ({tipo}) cita una posición del registro del órgano en la que el asunto ya está cerrado"
            ));
            continue;
        }
        let Some(acta) = asunto.acta else {
            inf.avisos.push(format!(
                "paso 9: sin las reglas no se comprueba el cargo con el que firma la entrada {i} ({tipo}) \
                 en la posición {k} del registro del órgano"
            ));
            continue;
        };
        // Quién firma y con qué cargo. Un papel que las reglas no tienen, o unas
        // reglas sin votos fuera de la plataforma, lo dice el nivel 2 (paso 16)
        let texto_de = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
        let pares: Vec<(String, &str)> = if tipo == "firma_acta" {
            acta.cargo_del_papel(&texto_de(acto, "papel"))
                .map(|pedido| (texto_de(acto, "miembro"), pedido))
                .into_iter()
                .collect()
        } else {
            let firmas = e.pointer("/contenido/firmas").and_then(Value::as_array);
            asunto
                .fuera
                .map(|f| [f.registra.cargo.as_str(), f.confirma.cargo.as_str()])
                .into_iter()
                .flatten()
                .zip(firmas.into_iter().flatten())
                .map(|(pedido, f)| (texto_de(f, "miembro"), pedido))
                .collect()
        };
        let estado: Vec<Value> = serde_json::from_slice(&estados[k]).map_err(|_| Fallo::new("estado ilegible"))?;
        let estado = Estado::desde(&estado);
        for (miembro, pedido) in pares {
            if estado.cargo(&miembro) == Some(pedido) {
                inf.ok.push(format!(
                    "paso 9: en la posición {k} del registro del órgano, {miembro} tiene el cargo con el que firma la entrada {i} ({tipo})"
                ));
            } else {
                inf.fallos.push(format!(
                    "paso 9: en la posición {k} del registro del órgano, {miembro} no tiene el cargo «{pedido}» con el que firma la entrada {i} ({tipo})"
                ));
            }
        }
    }

    // 10. El asunto está en el registro del órgano, con el hash de su apertura (D15)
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
    match cerrado.as_slice() {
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
        if let Err(f) = recibos::comprobar(inf, bytes_recibos, &con_recibos, &claves) {
            inf.fallos.push(format!("recibos: {}", f.0));
        }
    }
    Ok(())
}

/// El paso 9 de los votantes invitados (D72): cada uno está en la posición `n`
/// que cita la apertura, tal como va en ella, y quien abre no dio fe de ninguna
/// de sus credenciales.
fn de_los_invitados(
    inf: &mut Informe,
    asunto: &AsuntoLeido,
    en_el_registro: &BTreeMap<String, InvitadoEn>,
    n: usize,
) -> Result<(), Fallo> {
    let abre = asunto.apertura.get("miembro").and_then(Value::as_str).unwrap_or("None");
    for (m, x) in asunto.invitados {
        let Some(en) = en_el_registro.get(m) else {
            inf.fallos.push(format!(
                "paso 9: {m} no está entre los invitados del registro del órgano en esa posición"
            ));
            continue;
        };
        if jcs(campo(x, "credenciales")?).map_err(|x| Fallo::new(x.0))? != en.credenciales {
            inf.fallos.push(format!(
                "paso 9: las credenciales de {m}, votante invitado, no son las del registro del órgano en esa posición"
            ));
        } else if en.dieron_fe.contains(abre) {
            inf.fallos.push(format!(
                "paso 9: {abre} abre el asunto y dio fe de una credencial de {m}, votante invitado"
            ));
        } else {
            inf.ok.push(format!(
                "paso 9: {m}, votante invitado, está en el registro del órgano en su entrada {n}, y quien abre no dio \
                 fe de sus credenciales"
            ));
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
    /// Las claves de la instancia, con su vigencia: la de la constitución, si se
    /// puede leer, y la de cada rotación (D43).
    claves: Vec<ClaveVigente>,
    /// El estado del registro en cada entrada: la composición con las
    /// credenciales activas, en JCS (D37).
    estados: Vec<Vec<u8>>,
    /// Los votantes invitados en cada entrada (D72), aparte de la composición.
    invitados: Vec<BTreeMap<String, InvitadoEn>>,
}

/// El propio registro del órgano: compromisos, cadena, la constitución firmada
/// por todos con su clave de la instancia, la numeración de los asuntos y los
/// sellos. `None` si no hay una constitución que se pueda leer (y entonces ya
/// hay un fallo).
///
/// `da_fe` es el cargo de `credenciales.da_fe` de las reglas en la posición
/// `ancla` (la última si es `None` o no está en el registro). Con los cambios
/// de ese cargo en el registro, da el cargo que da fe en cada posición (D51).
fn comprobar_propio<'a>(
    inf: &mut Informe,
    org: &'a Value,
    confianza: &Confianza,
    da_fe: Option<&str>,
    ancla: Option<usize>,
) -> Result<Option<Leido<'a>>, Fallo> {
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
    let mut claves: Vec<ClaveVigente> = Vec::new();
    // Las firmas con un algoritmo en cuestión (D21), por miembro y algoritmo
    let mut en_cuestion: BTreeMap<(String, String), usize> = BTreeMap::new();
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
                    *en_cuestion.entry((m.to_string(), alg)).or_default() += 1;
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
        for (m, datos) in composicion_lista
            .iter()
            .filter_map(|x| Some((x.get("miembro")?.as_str()?, x)))
        {
            if !firmantes.contains(m) && !sin_credencial(datos) {
                inf.fallos.push(format!(
                    "registro del órgano, entrada 0 (constitucion): falta la firma de {m}"
                ));
            }
        }
        match recibos::leer_clave_instancia(acto) {
            Ok(c) => {
                claves.push(ClaveVigente {
                    clave: c,
                    desde: acto.get("fecha").and_then(Value::as_str).map(String::from),
                    hasta: None,
                    retirada: None,
                });
                inf.ok
                    .push("registro del órgano, entrada 0 (constitucion): clave de la instancia ML-DSA-87".into());
            }
            Err(x) => inf
                .fallos
                .push(format!("registro del órgano, entrada 0 (constitucion): {}", x.0)),
        }
    }

    // Las altas y bajas de credenciales (D37), los cambios de composición (D42),
    // la rotación de la clave (D43) y los asuntos, con número correlativo. Un
    // tipo desconocido es un fallo. `estados[i]` es el estado del registro en la
    // entrada i: la composición con las credenciales activas.
    let instancia = acto.get("instancia").and_then(|v| {
        Some(Instancia {
            origen: v.get("origen")?.as_str()?,
            rp_id: v.get("rp_id")?.as_str()?,
        })
    });
    let mut estado = Estado::desde(composicion_lista);
    let mut estuvieron: BTreeSet<String> = composicion.keys().map(|m| m.to_string()).collect();
    let mut estados: Vec<Vec<u8>> = vec![estado.jcs()?];
    let mut invitados_en = vec![estado.los_invitados()?];
    // El cargo que da fe en cada posición (D51): al principio, el de antes del
    // primer cambio, o el de las reglas si no hay ninguno; sin reglas, no se comprueba.
    let mut vigente: Option<String> = da_fe.map(|d| {
        entradas
            .iter()
            .zip(&tipos)
            .skip(1)
            .filter(|(_, t)| **t == "composicion")
            .filter_map(|(e, _)| e.get("contenido")?.get("acto")?.get("cambios")?.as_array())
            .find_map(|cambios| {
                cambios
                    .iter()
                    .find(|c| c.get("da_fe").is_some())
                    .and_then(|c| c.get("antes"))
                    .and_then(Value::as_str)
            })
            .unwrap_or(d)
            .to_string()
    });
    // Un miembro sin credencial no firma la constitución: lo respaldan las
    // firmas de los demás, y entre ellos tiene que haber quien dé fe (D68). Las
    // reglas de ese momento no están en el registro, así que se avisa.
    let sin_firmar: Vec<&str> = composicion_lista
        .iter()
        .filter(|x| sin_credencial(x))
        .filter_map(|x| x.get("miembro").and_then(Value::as_str))
        .collect();
    if !sin_firmar.is_empty() {
        let prefijo = "registro del órgano, entrada 0 (constitucion)";
        inf.avisos.push(format!(
            "{prefijo}: {} miembro(s) sin credencial ({}): los respaldan las firmas de los demás",
            sin_firmar.len(),
            sin_firmar.join(", ")
        ));
        let mut con_credencial = composicion_lista.iter().filter(|x| !sin_credencial(x)).peekable();
        if con_credencial.peek().is_none() {
            inf.fallos.push(format!(
                "{prefijo}: ningún miembro tiene una credencial con la que firmar"
            ));
        } else if let Some(cargo) = &vigente
            && !con_credencial.any(|x| x.get("cargo").and_then(Value::as_str) == Some(cargo.as_str()))
        {
            inf.fallos.push(format!(
                "{prefijo}: ningún miembro con credencial tiene el cargo que da fe ({cargo})"
            ));
        }
    }
    let mut da_fe_en: Vec<Option<String>> = vec![vigente.clone()];
    let mut abiertos: i64 = 0;
    for (i, e) in entradas.iter().enumerate().skip(1) {
        let Some(contenido) = e.get("contenido").filter(|c| !c.is_null()) else {
            estados.push(estados[i - 1].clone());
            invitados_en.push(invitados_en[i - 1].clone());
            da_fe_en.push(vigente.clone());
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
            tipo if credenciales::TIPOS.contains(&tipo) => {
                let prefijo = format!("registro del órgano, entrada {i} ({tipo})");
                let resultado = match &instancia {
                    None => Err(Fallo::new("la constitución no tiene una instancia que se pueda leer")),
                    Some(instancia) => credenciales::comprobar(
                        &mut estado,
                        contenido.get("acto"),
                        contenido.get("firmas"),
                        Some(tipo),
                        Some(&cabezas[..i]),
                        &Contexto {
                            organo: id_organo,
                            instancia,
                            da_fe: vigente.as_deref(),
                            abre: None,
                            confianza,
                        },
                    ),
                };
                anotar(inf, &mut en_cuestion, &prefijo, resultado);
            }
            "composicion" => {
                let prefijo = format!("registro del órgano, entrada {i} (composicion)");
                let resultado = match &instancia {
                    None => Err(Fallo::new("la constitución no tiene una instancia que se pueda leer")),
                    Some(instancia) => cambios::composicion(
                        &mut estado,
                        &mut estuvieron,
                        contenido.get("acto"),
                        contenido.get("firmas"),
                        &cabezas[..i],
                        &Contexto {
                            organo: id_organo,
                            instancia,
                            da_fe: vigente.as_deref(),
                            abre: None,
                            confianza,
                        },
                    ),
                };
                // El cargo que da fe cambia desde esta entrada (D51)
                if let Ok(hecho) = &resultado
                    && let Some(nuevo) = &hecho.da_fe_nuevo
                    && vigente.is_some()
                {
                    vigente = Some(nuevo.clone());
                }
                anotar(inf, &mut en_cuestion, &prefijo, resultado);
            }
            invitados::TIPO => {
                let prefijo = format!("registro del órgano, entrada {i} (invitados)");
                let resultado = match &instancia {
                    None => Err(Fallo::new("la constitución no tiene una instancia que se pueda leer")),
                    Some(instancia) => invitados::comprobar(
                        &mut estado,
                        &mut estuvieron,
                        contenido.get("acto"),
                        contenido.get("firmas"),
                        &cabezas[..i],
                        &Contexto {
                            organo: id_organo,
                            instancia,
                            da_fe: vigente.as_deref(),
                            abre: None,
                            confianza,
                        },
                    ),
                };
                anotar(inf, &mut en_cuestion, &prefijo, resultado);
            }
            "clave_instancia" => {
                let prefijo = format!("registro del órgano, entrada {i} (clave_instancia)");
                let ids: Vec<&str> = claves.iter().map(|c| c.clave.id.as_str()).collect();
                let resultado = match &instancia {
                    None => Err(Fallo::new("la constitución no tiene una instancia que se pueda leer")),
                    Some(instancia) => cambios::rotacion(
                        &estado,
                        &ids,
                        contenido.get("acto"),
                        contenido.get("firmas"),
                        &cabezas[..i],
                        &Contexto {
                            organo: id_organo,
                            instancia,
                            da_fe: vigente.as_deref(),
                            abre: None,
                            confianza,
                        },
                    ),
                };
                let resultado = resultado.map(|(clave, motivo, hecho)| {
                    // La clave nueva vale desde la fecha de su entrada, y la anterior hasta ella
                    let desde = e
                        .get("cabecera")
                        .and_then(|c| c.get("fecha"))
                        .and_then(Value::as_str)
                        .map(String::from);
                    if let Some(anterior) = claves.last_mut() {
                        anterior.hasta.clone_from(&desde);
                        anterior.retirada = Some(motivo);
                    }
                    claves.push(ClaveVigente {
                        clave,
                        desde,
                        hasta: None,
                        retirada: None,
                    });
                    hecho
                });
                anotar(inf, &mut en_cuestion, &prefijo, resultado);
            }
            otro => inf.fallos.push(format!(
                "registro del órgano, entrada {i} ({otro}): este tipo de entrada no se conoce"
            )),
        }
        estados.push(estado.jcs()?);
        invitados_en.push(estado.los_invitados()?);
        da_fe_en.push(vigente.clone());
    }
    // El ancla (D51): en esa posición, el cargo que da fe es el de las reglas
    let ancla = ancla
        .filter(|n| *n < entradas.len())
        .unwrap_or(entradas.len().saturating_sub(1));
    if let Some(da_fe) = da_fe
        && let Some(Some(en_el_registro)) = da_fe_en.get(ancla)
        && en_el_registro != da_fe
    {
        inf.fallos.push(format!(
            "registro del órgano, entrada {ancla}: el cargo que da fe es {en_el_registro}, y en las reglas es {da_fe}"
        ));
    }
    for ((m, alg), n) in en_cuestion {
        inf.avisos.push(format!(
            "registro del órgano: {n} firma(s) de {m} con {alg}: algoritmo en cuestión (D21); \
             su prueba de fecha es el sello"
        ));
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
        claves,
        estados,
        invitados: invitados_en,
    }))
}

/// Si un miembro está en la composición sin ninguna credencial (D68).
pub(crate) fn sin_credencial(miembro: &Value) -> bool {
    miembro
        .get("credenciales")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty)
}

/// Lo que da una entrada del registro del órgano que cambia su estado: lo que
/// está bien, los avisos, las firmas con un algoritmo en cuestión, o el fallo.
fn anotar(
    inf: &mut Informe,
    en_cuestion: &mut BTreeMap<(String, String), usize>,
    prefijo: &str,
    resultado: Result<credenciales::Comprobada, Fallo>,
) {
    match resultado {
        Ok(hecho) => {
            for aviso in hecho.avisos {
                inf.avisos.push(format!("{prefijo}: {aviso}"));
            }
            for (m, alg) in hecho.algoritmos {
                if ALGORITMOS_EN_CUESTION.contains(&alg.as_str()) {
                    *en_cuestion.entry((m, alg)).or_default() += 1;
                }
            }
            inf.ok.push(format!("{prefijo}: {}", hecho.texto));
        }
        Err(x) => inf.fallos.push(format!("{prefijo}: {}", x.0)),
    }
}

/// Verifica solo la exportación de un registro del órgano
/// (`votaciones/v1/exportacion_organo`), sin un asunto: compromisos, cadena,
/// la constitución con su clave de la instancia, las altas y bajas de
/// credenciales, la numeración de los asuntos y los sellos. Es lo que comprueba
/// quien escribe en él (el servidor) antes de guardar una entrada; los pasos 9
/// a 11 necesitan un asunto.
///
/// `da_fe` es el cargo de `credenciales.da_fe` de las reglas del órgano (D37),
/// el de su última posición: el ancla de los cambios de ese cargo (D51). Sin
/// él, las firmas de las altas y bajas se comprueban, y se avisa de que no se
/// comprueba el cargo de quien da fe.
pub fn verificar_organo(bytes: &[u8], confianza: &Confianza, da_fe: Option<&str>) -> Informe {
    let mut inf = Informe::default();
    let resultado = (|| -> Result<(), Fallo> {
        let org: Value = serde_json::from_slice(bytes).map_err(|_| Fallo::new("no es JSON"))?;
        if org.get("formato").and_then(Value::as_str) != Some("votaciones/v1/exportacion_organo") {
            inf.fallos.push("registro del órgano: formato desconocido".into());
            return Ok(());
        }
        comprobar_propio(&mut inf, &org, confianza, da_fe, None).map(|_| ())
    })();
    if let Err(f) = resultado {
        inf.fallos.push(format!("registro del órgano: {}", f.0));
    }
    inf
}
