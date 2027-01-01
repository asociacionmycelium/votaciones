//! Las altas y bajas de credenciales (D16, D25, D37; `docs/registro/README.md`,
//! «Los contenidos» del registro del órgano).
//!
//! Lo usan el registro del órgano, que las tiene como entradas
//! `alta_credencial` y `baja_credencial`, y el asunto, que las copia en
//! entradas `credencial` mientras está abierto. Sigue a
//! `comprobar_credencial` del verificador de referencia en Python
//! (`docs/registro/ejemplos/registro_ejemplo.py`), con los mismos mensajes,
//! para que el primer fallo sea el mismo.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::firmas::{Confianza, Fallo, Instancia, verificar_firma_de_miembro};
use crate::formato::{ETIQUETA_ACTO, jcs};

/// Los tipos de entrada del registro del órgano que cambian las credenciales.
pub(crate) const TIPOS: [&str; 2] = ["alta_credencial", "baja_credencial"];

/// Los motivos de una baja: una lista cerrada, sin texto libre (D37).
const MOTIVOS: [&str; 3] = ["perdida", "robo", "sustitucion"];

/// Los miembros de una composición o un censo, con sus credenciales activas.
/// En un asunto, los miembros, su cargo y su voto no cambian; sus
/// credenciales, sí. En el registro del órgano cambian también los miembros
/// (D42, `cambios.rs`).
#[derive(Debug, Clone)]
pub(crate) struct Estado {
    /// Cada miembro, en el orden de la composición: los que entran van al final.
    pub(crate) miembros: Vec<(String, Value)>,
    /// Los votantes invitados (D72), aparte de los miembros: sin cargo.
    pub(crate) invitados: Vec<(String, Value)>,
    /// Las credenciales activas de cada miembro y de cada invitado, en orden.
    pub(crate) activas: BTreeMap<String, Vec<Value>>,
    /// Quién dio fe de cada credencial de un invitado, por su JCS.
    pub(crate) fe: BTreeMap<String, BTreeMap<Vec<u8>, String>>,
    /// Las credenciales que tenía activas quien ya no está en ninguna de las dos
    /// listas, sin las que se le han dado de baja después (D75). Solo en el
    /// registro del órgano: de un asunto abierto no se va nadie.
    pub(crate) salieron: BTreeMap<String, Vec<Value>>,
}

/// Un votante invitado en una posición del registro del órgano.
#[derive(Debug, Clone)]
pub(crate) struct InvitadoEn {
    /// Sus credenciales activas, en JCS.
    pub credenciales: Vec<u8>,
    /// Quiénes dieron fe de ellas.
    pub dieron_fe: BTreeSet<String>,
}

impl Estado {
    /// El estado de partida: la composición de la constitución o el censo de la
    /// apertura. Un miembro sin seudónimo o sin lista de credenciales no entra.
    pub(crate) fn desde(lista: &[Value]) -> Self {
        let mut miembros = Vec::new();
        let mut activas = BTreeMap::new();
        for m in lista {
            let (Some(id), Some(creds)) = (
                m.get("miembro").and_then(Value::as_str),
                m.get("credenciales").and_then(Value::as_array),
            ) else {
                continue;
            };
            miembros.push((id.to_string(), m.clone()));
            activas.insert(id.to_string(), creds.clone());
        }
        Estado {
            miembros,
            invitados: Vec::new(),
            activas,
            fe: BTreeMap::new(),
            salieron: BTreeMap::new(),
        }
    }

    /// El mismo estado, con los votantes invitados de la apertura (D72).
    pub(crate) fn con_invitados(mut self, invitados: &[(String, Value)]) -> Self {
        for (id, x) in invitados {
            let suyas = x.get("credenciales").and_then(Value::as_array);
            self.activas.insert(id.clone(), suyas.cloned().unwrap_or_default());
            self.invitados.push((id.clone(), x.clone()));
        }
        self
    }

    pub(crate) fn es_miembro(&self, id: &str) -> bool {
        self.miembros.iter().any(|(i, _)| i == id)
    }

    pub(crate) fn es_invitado(&self, id: &str) -> bool {
        self.invitados.iter().any(|(i, _)| i == id)
    }

    /// Quita las credenciales de quien sale del órgano o deja de estar invitado, y
    /// las recuerda para poder darlas de baja (D75).
    pub(crate) fn se_va(&mut self, id: &str) {
        if let Some(suyas) = self.activas.remove(id) {
            self.salieron.insert(id.to_string(), suyas);
        }
    }

    /// Las credenciales a las que se puede dar de baja: las activas o, de quien ya
    /// no está, las que tenía al irse (D75).
    fn para_la_baja(&self, id: &str) -> Option<&Vec<Value>> {
        self.activas.get(id).or_else(|| self.salieron.get(id))
    }

    /// Quita una credencial, por su JCS, de donde la da `para_la_baja`.
    fn da_de_baja(&mut self, id: &str, cred: &[u8]) -> Result<(), Fallo> {
        let suyas = match self.activas.get_mut(id) {
            Some(suyas) => Some(suyas),
            None => self.salieron.get_mut(id),
        };
        if let Some(suyas) = suyas {
            *suyas = sin(suyas, cred)?;
        }
        Ok(())
    }

    /// Anota quién dio fe de una credencial de un invitado, por su JCS.
    pub(crate) fn da_fe_de(&mut self, invitado: &str, cred: Vec<u8>, quien: &str) {
        self.fe
            .entry(invitado.to_string())
            .or_default()
            .insert(cred, quien.to_string());
    }

    /// Los invitados, con sus credenciales activas y quién dio fe de ellas.
    pub(crate) fn los_invitados(&self) -> Result<BTreeMap<String, InvitadoEn>, Fallo> {
        let mut lista = BTreeMap::new();
        for (id, _) in &self.invitados {
            let suyas = self.activas.get(id).cloned().unwrap_or_default();
            let mut dieron_fe = BTreeSet::new();
            for c in &suyas {
                let quien = self.fe.get(id).and_then(|f| canonica(c).ok().and_then(|c| f.get(&c)));
                dieron_fe.extend(quien.cloned());
            }
            let credenciales = canonica(&Value::Array(suyas))?;
            lista.insert(
                id.clone(),
                InvitadoEn {
                    credenciales,
                    dieron_fe,
                },
            );
        }
        Ok(lista)
    }

    /// El miembro, con sus credenciales activas, como va en el censo.
    pub(crate) fn miembro(&self, id: &str) -> Option<Value> {
        let (_, m) = self.miembros.iter().find(|(i, _)| i == id)?;
        Some(con_credenciales(m, self.activas.get(id).cloned().unwrap_or_default()))
    }

    /// El invitado, con sus credenciales activas (D72).
    pub(crate) fn invitado(&self, id: &str) -> Option<Value> {
        let (_, x) = self.invitados.iter().find(|(i, _)| i == id)?;
        Some(con_credenciales(x, self.activas.get(id).cloned().unwrap_or_default()))
    }

    /// La composición con las credenciales activas, en JCS: el estado del
    /// registro del órgano en una posición.
    pub(crate) fn jcs(&self) -> Result<Vec<u8>, Fallo> {
        let lista: Vec<Value> = self
            .miembros
            .iter()
            .map(|(id, m)| con_credenciales(m, self.activas.get(id).cloned().unwrap_or_default()))
            .collect();
        jcs(&Value::Array(lista)).map_err(|x| Fallo::new(x.0))
    }

    pub(crate) fn cargo(&self, id: &str) -> Option<&str> {
        let (_, m) = self.miembros.iter().find(|(i, _)| i == id)?;
        m.get("cargo").and_then(Value::as_str)
    }
}

pub(crate) fn con_credenciales(miembro: &Value, credenciales: Vec<Value>) -> Value {
    let mut v = miembro.clone();
    if let Some(o) = v.as_object_mut() {
        o.insert("credenciales".into(), Value::Array(credenciales));
    }
    v
}

/// Lo que se ha comprobado de un alta o una baja que vale.
#[derive(Debug, Clone)]
pub(crate) struct Comprobada {
    /// Qué es, para el informe.
    pub texto: String,
    /// El miembro y el algoritmo de cada firma con passkey (D21).
    pub algoritmos: Vec<(String, String)>,
    /// Lo que no se ha podido comprobar, sin prefijo.
    pub avisos: Vec<String>,
    /// En la copia de un asunto, quien da fe si no está en su censo (D42): su
    /// firma no se ha comprobado, y solo la comprueba el registro del órgano.
    pub fuera_del_censo: Option<String>,
    /// En la copia de un asunto, quien da fe si su cargo en el censo no es el
    /// de las reglas del asunto (D51): su firma se ha comprobado, y su cargo solo
    /// lo comprueba el registro del órgano.
    pub otro_cargo: Option<String>,
    /// En un cambio de composición, el cargo nuevo que da fe, si lo cambia (D51).
    pub da_fe_nuevo: Option<String>,
}

/// Lo que hay que saber para comprobar un alta o una baja.
pub(crate) struct Contexto<'c> {
    /// El órgano del registro.
    pub organo: &'c str,
    /// El origen y el `rp_id` con los que se comprueban las passkeys.
    pub instancia: &'c Instancia<'c>,
    /// El cargo de `credenciales.da_fe` de las reglas. Sin él, no se
    /// comprueba el cargo y se avisa.
    pub da_fe: Option<&'c str>,
    /// En la copia de un asunto, quien lo abrió: no da fe de la credencial de
    /// un votante invitado (D74).
    pub abre: Option<&'c str>,
    pub confianza: &'c Confianza,
}

/// Comprueba un alta o una baja de credencial (D37) con las credenciales
/// activas de `estado` y, si vale, la aplica.
///
/// `tipo` es el de la entrada del registro del órgano, o `None` en la copia de
/// un asunto. `cabezas` son las de las entradas anteriores del registro del
/// órgano, si se tienen.
///
/// En la copia de un asunto, quien da fe puede no estar en su censo, porque
/// entró en el órgano después de la apertura (D42). Su firma no se comprueba
/// aquí: lo dice `fuera_del_censo`, y la comprueba el registro del órgano
/// (paso 9).
///
/// En la copia de un asunto, quien da fe puede tener en el censo otro cargo
/// que el de las reglas del asunto, porque el cargo que da fe cambió en el
/// registro del órgano después de la apertura (D51). Su firma se comprueba,
/// pero su cargo no: lo dice `otro_cargo`, y lo comprueba el registro del
/// órgano (paso 9).
pub(crate) fn comprobar(
    estado: &mut Estado,
    acto: Option<&Value>,
    firmas: Option<&Value>,
    tipo: Option<&str>,
    cabezas: Option<&[String]>,
    ctx: &Contexto<'_>,
) -> Result<Comprobada, Fallo> {
    let tipo_acto = acto.and_then(|a| a.get("tipo")).and_then(Value::as_str);
    let Some(acto) = acto.filter(|a| {
        a.get("formato").and_then(Value::as_str) == Some(ETIQUETA_ACTO)
            && tipo_acto.is_some_and(|t| TIPOS.contains(&t))
            && tipo.is_none_or(|t| Some(t) == tipo_acto)
            && a.get("organo").and_then(Value::as_str) == Some(ctx.organo)
            && a.get("asunto").is_some_and(Value::is_null)
    }) else {
        return Err(Fallo::new("el acto no es un alta ni una baja de este órgano"));
    };
    let alta = tipo_acto == Some("alta_credencial");
    if let Some(cabezas) = cabezas
        && !cabezas
            .iter()
            .any(|c| Some(c.as_str()) == acto.get("cabeza").and_then(Value::as_str))
    {
        return Err(Fallo::new(
            "la cabeza que vio quien firma no es la de una entrada anterior del registro",
        ));
    }
    let m = acto
        .get("miembro")
        .and_then(Value::as_str)
        .filter(|m| estado.activas.contains_key(*m) || (!alta && estado.salieron.contains_key(*m)))
        .ok_or_else(|| Fallo::new("el miembro no está en la composición"))?;
    let ya_no_esta = if estado.activas.contains_key(m) {
        ""
    } else {
        ", que ya no está en el órgano ni entre sus invitados"
    };
    let cred = acto
        .get("credencial")
        .filter(|c| c.is_object())
        .ok_or_else(|| Fallo::new("la credencial no se puede leer"))?;
    let cred_jcs = canonica(cred)?;
    let activa = estado
        .para_la_baja(m)
        .into_iter()
        .flatten()
        .map(canonica)
        .collect::<Result<Vec<_>, _>>()?
        .contains(&cred_jcs);
    // Un invitado no comparte credencial con nadie (D72)
    let mut de_otro = false;
    for (x, suyas) in &estado.activas {
        if x == m || !(estado.es_invitado(x) || estado.es_invitado(m)) {
            continue;
        }
        for c in suyas {
            de_otro |= canonica(c)? == cred_jcs;
        }
    }
    let firmas = firmas
        .and_then(Value::as_array)
        .ok_or_else(|| Fallo::new("«firmas» no es una lista"))?;

    let mut algoritmos = Vec::new();
    let mut avisos = Vec::new();
    // Quien da fe en la copia de un asunto, si no está en su censo (D42)
    let fuera = |f: &Value| -> Option<String> {
        let s = f.get("miembro").and_then(Value::as_str)?;
        (tipo.is_none() && !estado.activas.contains_key(s)).then(|| s.to_string())
    };
    // Un miembro o, si es `propia`, también el invitado de la credencial (D72)
    let firmante = |f: &Value, propia: bool| -> Result<String, Fallo> {
        let s = f.get("miembro").and_then(Value::as_str);
        match s.filter(|s| estado.es_miembro(s) || (propia && *s == m)) {
            Some(s) => Ok(s.to_string()),
            None => Err(Fallo::new(format!(
                "firma de {}: no está en la composición",
                s.unwrap_or("None")
            ))),
        }
    };
    let mut firma_de = |s: &str, f: &Value, credenciales: Vec<Value>, que: &str| -> Result<(), Fallo> {
        let r = (|| {
            let firma = f.get("firma").ok_or_else(|| Fallo::new("falta «firma»"))?;
            let miembro = estado
                .miembros
                .iter()
                .chain(&estado.invitados)
                .find(|(i, _)| i == s)
                .map(|(_, v)| v.clone())
                // Quien ya no está firma la baja de una credencial suya (D75)
                .or_else(|| estado.salieron.contains_key(s).then(|| json!({ "miembro": s })))
                .map(|v| con_credenciales(&v, credenciales))
                .ok_or_else(|| Fallo::new("no está en la composición"))?;
            verificar_firma_de_miembro(acto, firma, &miembro, ctx.instancia, ctx.confianza)
        })();
        match r {
            Ok(alg) => {
                algoritmos.extend(alg.map(|a| (s.to_string(), a)));
                Ok(())
            }
            Err(x) => Err(Fallo::new(format!("firma de {s}{que}: {}", x.0))),
        }
    };

    if alta {
        if activa || de_otro {
            return Err(Fallo::new("la credencial ya está activa"));
        }
        let [nueva, fe] = firmas.as_slice() else {
            return Err(Fallo::new(
                "un alta lleva dos firmas: la de la credencial nueva y la de quien da fe",
            ));
        };
        if nueva.get("miembro").and_then(Value::as_str) != Some(m) {
            return Err(Fallo::new(
                "la primera firma no es la del miembro con la credencial nueva",
            ));
        }
        firma_de(m, nueva, vec![cred.clone()], " con la credencial nueva")?;
        if let Some(abre) = ctx.abre
            && estado.es_invitado(m)
            && fe.get("miembro").and_then(Value::as_str) == Some(abre)
        {
            return Err(Fallo::new(format!(
                "{abre} abrió el asunto y da fe de una credencial de {m}, votante invitado"
            )));
        }
        if let Some(s) = fuera(fe) {
            let texto = format!("alta de una credencial de {m}, firmada con ella y por {s}, que no está en el censo");
            if let Some(suyas) = estado.activas.get_mut(m) {
                suyas.push(cred.clone());
            }
            return Ok(Comprobada {
                texto,
                algoritmos,
                avisos,
                fuera_del_censo: Some(s),
                otro_cargo: None,
                da_fe_nuevo: None,
            });
        }
        let s = firmante(fe, false)?;
        if let Some(da_fe) = ctx.da_fe
            && estado.cargo(&s) != Some(da_fe)
        {
            if tipo.is_some() {
                return Err(Fallo::new(format!(
                    "firma de {s}: no tiene el cargo que da fe ({da_fe})"
                )));
            }
            firma_de(&s, fe, estado.activas[s.as_str()].clone(), "")?;
            let texto = format!(
                "alta de una credencial de {m}, firmada con ella y por {s}, con otro cargo que el de las reglas"
            );
            if let Some(suyas) = estado.activas.get_mut(m) {
                suyas.push(cred.clone());
            }
            return Ok(Comprobada {
                texto,
                algoritmos,
                avisos,
                fuera_del_censo: None,
                otro_cargo: Some(s),
                da_fe_nuevo: None,
            });
        }
        firma_de(&s, fe, estado.activas[s.as_str()].clone(), "")?;
        if ctx.da_fe.is_none() {
            avisos.push(format!(
                "sin las reglas no se comprueba que {s} tenga el cargo que da fe"
            ));
        }
        let texto = format!("alta de una credencial de {m}, firmada con ella y por {s}");
        if estado.es_invitado(m) {
            estado.da_fe_de(m, cred_jcs, &s);
        }
        if let Some(suyas) = estado.activas.get_mut(m) {
            suyas.push(cred.clone());
        }
        return Ok(Comprobada {
            texto,
            algoritmos,
            avisos,
            fuera_del_censo: None,
            otro_cargo: None,
            da_fe_nuevo: None,
        });
    }

    if !activa {
        return Err(Fallo::new("la credencial no está activa"));
    }
    let motivo = acto
        .get("motivo")
        .and_then(Value::as_str)
        .filter(|m| MOTIVOS.contains(m))
        .ok_or_else(|| Fallo::new("el motivo no es perdida, robo ni sustitucion"))?;
    let [f] = firmas.as_slice() else {
        return Err(Fallo::new("una baja lleva una firma"));
    };
    if let Some(s) = fuera(f) {
        let texto = format!("baja de una credencial de {m} ({motivo}), firmada por {s}, que no está en el censo");
        estado.da_de_baja(m, &cred_jcs)?;
        return Ok(Comprobada {
            texto,
            algoritmos,
            avisos,
            fuera_del_censo: Some(s),
            otro_cargo: None,
            da_fe_nuevo: None,
        });
    }
    let s = firmante(f, true)?;
    let con_otro_cargo = s != m && ctx.da_fe.is_some_and(|da_fe| estado.cargo(&s) != Some(da_fe));
    if con_otro_cargo && tipo.is_some() {
        return Err(Fallo::new(format!(
            "firma de {s}: no es el miembro ni tiene el cargo que da fe ({})",
            ctx.da_fe.unwrap_or_default()
        )));
    }
    let otras = sin(estado.para_la_baja(&s).map_or(&[], Vec::as_slice), &cred_jcs)?;
    firma_de(&s, f, otras, "")?;
    if con_otro_cargo {
        let texto =
            format!("baja de una credencial de {m} ({motivo}), firmada por {s}, con otro cargo que el de las reglas");
        estado.da_de_baja(m, &cred_jcs)?;
        return Ok(Comprobada {
            texto,
            algoritmos,
            avisos,
            fuera_del_censo: None,
            otro_cargo: Some(s),
            da_fe_nuevo: None,
        });
    }
    if s != m && ctx.da_fe.is_none() {
        avisos.push(format!(
            "sin las reglas no se comprueba que {s} tenga el cargo que da fe"
        ));
    }
    let texto = format!("baja de una credencial de {m}{ya_no_esta} ({motivo}), firmada por {s}");
    estado.da_de_baja(m, &cred_jcs)?;
    Ok(Comprobada {
        texto,
        algoritmos,
        avisos,
        fuera_del_censo: None,
        otro_cargo: None,
        da_fe_nuevo: None,
    })
}

fn canonica(v: &Value) -> Result<Vec<u8>, Fallo> {
    jcs(v).map_err(|x| Fallo::new(x.0))
}

/// Las credenciales sin la que tiene ese JCS.
fn sin(credenciales: &[Value], quitar: &[u8]) -> Result<Vec<Value>, Fallo> {
    let mut quedan = Vec::with_capacity(credenciales.len());
    for c in credenciales {
        if canonica(c)? != quitar {
            quedan.push(c.clone());
        }
    }
    Ok(quedan)
}
