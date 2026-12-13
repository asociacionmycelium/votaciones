//! El libro de actas en la verificación (D47, D52).
//!
//! El libro de un órgano (`votaciones/v1/libro`) guarda una copia de cada acta
//! visada: el texto y sus pruebas, que son la entrada `acta` y las firmas del
//! acta, con su contenido y su nonce. Las cabeceras de un asunto no se borran
//! nunca (D19), así que la copia se coteja con ellas aunque el contenido del
//! asunto se haya borrado por su plazo (D39).
//!
//! Este paso va antes del paso 1: coteja la copia del acta del asunto con las
//! cabeceras de la exportación y, si cuadra, devuelve a la exportación el
//! contenido borrado de sus entradas. Así los pasos de siempre (1, 4, 7 y el
//! nivel 2) comprueban el acta y sus firmas como si no se hubieran borrado. El
//! mismo orden de fallos que el script de referencia
//! (`docs/registro/ejemplos/registro_ejemplo.py`, `aplicar_libro`).

use serde_json::Value;

use crate::formato::{compromiso_contenido, de_hex, sha256_hex};
use crate::verificar::Informe;

/// El formato del libro de actas.
pub const FORMATO_LIBRO: &str = "votaciones/v1/libro";

/// Coteja el libro de actas con la exportación `exp` y le devuelve el
/// contenido borrado de las entradas que cuadran. Devuelve el texto del acta
/// del libro si se puede usar en el paso 7. `acta` es el acta que se da
/// aparte, si se da.
pub(crate) fn aplicar(inf: &mut Informe, exp: &mut Value, libro: &[u8], acta: Option<&[u8]>) -> Option<Vec<u8>> {
    let libro: Value = serde_json::from_slice(libro).unwrap_or(Value::Null);
    if libro.get("formato").and_then(Value::as_str) != Some(FORMATO_LIBRO) {
        inf.fallos.push("libro de actas: formato desconocido".into());
        return None;
    }
    let organo = exp.get("organo").cloned().unwrap_or(Value::Null);
    if libro.get("organo") != Some(&organo) {
        inf.fallos.push("libro de actas: es de otro órgano".into());
        return None;
    }
    let asunto = exp
        .get("asunto")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let Some(copia) = libro.get("actas").and_then(Value::as_array).and_then(|a| {
        a.iter()
            .find(|c| c.get("asunto").and_then(Value::as_str) == Some(&asunto))
    }) else {
        inf.fallos
            .push(format!("libro de actas: no tiene el acta del asunto {asunto}"));
        return None;
    };
    let antes = inf.fallos.len();
    let entradas = exp
        .get("entradas")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let cabecera_de = |n: usize| entradas.get(n).and_then(|e| e.get("cabecera"));

    // Cada entrada de la copia: la misma cabecera que en la exportación, y un
    // contenido que da su compromiso.
    let mut validas: Vec<(usize, &Value)> = Vec::new();
    let mut presentes: Vec<usize> = Vec::new();
    for e in copia
        .get("entradas")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let c = e.get("cabecera");
        let n = c
            .and_then(|c| c.get("n"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok());
        let Some(n) = n.filter(|n| c.is_some() && cabecera_de(*n) == c) else {
            let numero = c
                .and_then(|c| c.get("n"))
                .and_then(Value::as_u64)
                .map_or_else(|| "?".to_string(), |n| n.to_string());
            inf.fallos.push(format!(
                "libro de actas: la entrada {numero} no es la de la exportación"
            ));
            continue;
        };
        presentes.push(n);
        let c = c.unwrap_or(&Value::Null);
        let compromete = match (
            e.get("contenido"),
            e.get("nonce").and_then(Value::as_str).and_then(de_hex),
        ) {
            (Some(contenido), Some(nonce)) if !contenido.is_null() => compromiso_contenido(&nonce, contenido)
                .ok()
                .is_some_and(|k| Some(k.as_str()) == c.get("contenido").and_then(Value::as_str)),
            _ => false,
        };
        if !compromete {
            let tipo = c.get("tipo").and_then(Value::as_str).unwrap_or("?");
            inf.fallos.push(format!(
                "libro de actas, entrada {n} ({tipo}): el contenido no coincide con su compromiso"
            ));
            continue;
        }
        validas.push((n, e));
    }

    // Lo que tiene que traer: la última entrada `acta` y las firmas del acta
    // hasta el sello `acta_visada`.
    let tipos: Vec<&str> = entradas
        .iter()
        .map(|e| e.pointer("/cabecera/tipo").and_then(Value::as_str).unwrap_or(""))
        .collect();
    let n_acta = tipos.iter().rposition(|t| *t == "acta");
    let hasta_visada = exp
        .get("sellos")
        .and_then(Value::as_array)
        .and_then(|s| {
            s.iter()
                .rfind(|s| s.get("fase").and_then(Value::as_str) == Some("acta_visada"))
        })
        .and_then(|s| s.get("hasta_n"))
        .and_then(Value::as_u64)
        .and_then(|h| usize::try_from(h).ok());
    let (Some(n_acta), Some(hasta)) = (n_acta, hasta_visada.filter(|h| n_acta.is_some_and(|a| *h > a))) else {
        inf.fallos
            .push("libro de actas: el asunto no tiene el acta visada".into());
        return None;
    };
    let hasta = hasta.min(entradas.len() - 1);
    let hace_falta: Vec<usize> = std::iter::once(n_acta)
        .chain((n_acta + 1..=hasta).filter(|j| tipos[*j] == "firma_acta"))
        .collect();
    for j in &hace_falta {
        if !presentes.contains(j) {
            inf.fallos
                .push(format!("libro de actas: falta la entrada {j} ({})", tipos[*j]));
        }
    }

    // El texto: el de su entrada `acta`, y el del acta que se da aparte.
    let mut usable = None;
    if let Some((_, e_acta)) = validas.iter().find(|(n, _)| *n == n_acta) {
        let texto = copia.get("acta").and_then(Value::as_str);
        let sha = texto.map(|t| sha256_hex(t.as_bytes()));
        let de_la_entrada = e_acta.pointer("/contenido/sha256_acta").and_then(Value::as_str);
        match (texto, sha) {
            (Some(t), Some(sha))
                if Some(sha.as_str()) == copia.get("sha256_acta").and_then(Value::as_str)
                    && Some(sha.as_str()) == de_la_entrada =>
            {
                if acta.is_some_and(|a| a != t.as_bytes()) {
                    inf.fallos
                        .push("libro de actas: el texto no es el del acta dada".into());
                }
                usable = Some(t.as_bytes().to_vec());
            }
            _ => inf
                .fallos
                .push("libro de actas: el texto del acta no es el de su entrada acta".into()),
        }
    }

    // Lo que cuadra vuelve a la exportación, si estaba borrado.
    let restaurar: Vec<(usize, Value, Value)> = validas
        .iter()
        .map(|(n, e)| {
            (
                *n,
                e.get("contenido").cloned().unwrap_or(Value::Null),
                e.get("nonce").cloned().unwrap_or(Value::Null),
            )
        })
        .collect();
    if let Some(lista) = exp.get_mut("entradas").and_then(Value::as_array_mut) {
        for (n, contenido, nonce) in restaurar {
            if let Some(e) = lista.get_mut(n).and_then(Value::as_object_mut)
                && e.get("contenido").is_none_or(Value::is_null)
            {
                e.insert("contenido".into(), contenido);
                e.insert("nonce".into(), nonce);
            }
        }
    }
    if inf.fallos.len() == antes {
        inf.ok.push(format!(
            "libro de actas: el acta de {asunto} y sus {} firmas coinciden con la exportación",
            hace_falta.len() - 1
        ));
    }
    usable
}
