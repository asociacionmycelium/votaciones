//! El libro de actas de cada órgano (R15, R16, D47).
//!
//! Cuando un acta queda visada, la capa guarda en el libro de su órgano una
//! copia: el texto del acta y sus pruebas, que son la entrada `acta` y las
//! firmas del acta, con su contenido y su nonce. La copia tiene su propio plazo
//! de conservación (`conservacion.libro_de_actas`): borrar el asunto por sus
//! plazos (D39) no la toca. Como las cabeceras no se borran nunca (D19), la
//! copia se puede cotejar con el registro del asunto aunque su contenido ya no
//! esté.
//!
//! Los sellos no se copian: siguen en el asunto, donde no se borran y donde se
//! completan las pruebas de OpenTimestamps. El libro los añade al servirse.

use std::fmt::Write as _;

use base64::Engine as _;
use serde_json::{Value, json};
use votaciones_registro::formato::{de_hex, sha256_hex};
use votaciones_reglas::fecha_unix;

use crate::aceptar::Rechazo;
use crate::almacen::{Almacen, Error};
use crate::capa::acta_del_registro;
use crate::config::{Categoria, Config, Plazo};

/// El formato del libro de actas en JSON.
pub const FORMATO: &str = "votaciones/v1/libro";

/// La copia del acta visada de un asunto para el libro, y la fecha de su sello
/// `acta_visada`. `None` si el asunto no tiene el acta visada, o si el
/// contenido de su entrada `acta` ya está borrado y el acta no se puede
/// cotejar.
pub fn copia(exportacion: &Value) -> Result<Option<(String, Value)>, Rechazo> {
    let Some(visada) = sellos(exportacion)
        .into_iter()
        .rfind(|s| s.get("fase").and_then(Value::as_str) == Some("acta_visada"))
    else {
        return Ok(None);
    };
    let fecha = visada
        .get("fecha")
        .and_then(Value::as_str)
        .ok_or_else(|| cadena("el sello acta_visada no tiene fecha"))?
        .to_string();
    let entradas = entradas(exportacion);
    let Some((n_acta, acta_e)) = entradas.iter().enumerate().rfind(|(_, e)| tipo(e) == Some("acta")) else {
        return Ok(None);
    };
    let Some(sha) = acta_e.pointer("/contenido/sha256_acta").and_then(Value::as_str) else {
        return Ok(None);
    };
    // Si se ha borrado algo que el acta necesita (el cierre, el fin), ya no
    // se puede generar: no se coteja, y no entra.
    let texto = match acta_del_registro(exportacion) {
        Ok(t) => t,
        Err(_) if entradas.iter().any(|e| e.get("contenido").is_none_or(Value::is_null)) => return Ok(None),
        Err(r) => return Err(r),
    };
    if sha256_hex(texto.as_bytes()) != sha {
        return Err(cadena("el acta generada no es la del registro"));
    }
    // La entrada `acta` y las firmas de esa acta que conservan su contenido.
    let mut pruebas = vec![(*acta_e).clone()];
    pruebas.extend(
        entradas
            .iter()
            .skip(n_acta + 1)
            .filter(|e| tipo(e) == Some("firma_acta"))
            .filter(|e| e.pointer("/contenido/acto/sha256_acta").and_then(Value::as_str) == Some(sha))
            .map(|e| (*e).clone()),
    );
    let detalle = entradas
        .first()
        .and_then(|e| e.pointer("/contenido/acto/asunto_detalle"));
    let asunto = exportacion.get("asunto").and_then(Value::as_str).unwrap_or_default();
    Ok(Some((
        fecha.clone(),
        json!({
            "asunto": asunto,
            "titulo": detalle.and_then(|d| d.get("titulo")).cloned().unwrap_or(Value::Null),
            "tipo_de_asunto": detalle.and_then(|d| d.get("tipo_de_asunto")).cloned().unwrap_or(Value::Null),
            "fecha": fecha,
            "sha256_acta": sha,
            "acta": texto,
            "entradas": pruebas,
        }),
    )))
}

/// Guarda en el libro el acta visada del asunto, si no está ya, se puede
/// cotejar y su plazo en el libro no ha vencido en `ahora`: un acta que el
/// borrado ya sacó del libro no vuelve a entrar. Devuelve si la ha guardado.
pub async fn al_libro<A: Almacen>(
    almacen: &A,
    config: &Config,
    organo: &str,
    asunto: &str,
    exportacion: &Value,
    ahora: i64,
) -> Result<bool, Rechazo> {
    if almacen.en_el_libro(organo, asunto).await?.is_some() {
        return Ok(false);
    }
    let Some((fecha, acta)) = copia(exportacion)? else {
        return Ok(false);
    };
    if let Plazo::Segundos(plazo) = config.conservacion.plazo(Categoria::LibroDeActas)
        && fecha_unix(&fecha).is_none_or(|f| f.saturating_add(plazo) <= ahora)
    {
        return Ok(false);
    }
    Ok(almacen.guardar_en_el_libro(organo, asunto, &fecha, &acta).await?)
}

/// Un acta del libro, con los sellos de su asunto: el del cierre o del fin
/// sin votación que cita su línea «Integridad», y el de `acta_visada`.
pub async fn con_sellos<A: Almacen>(almacen: &A, organo: &str, mut acta: Value) -> Result<Value, Rechazo> {
    let asunto = acta
        .get("asunto")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let exportacion = almacen.exportar(organo, Some(&asunto)).await?;
    let entradas = entradas(&exportacion);
    let n_acta = acta
        .pointer("/entradas/0/cabecera/n")
        .and_then(Value::as_u64)
        .ok_or_else(|| cadena("el acta del libro no tiene su entrada"))?;
    let n_fin = entradas
        .iter()
        .enumerate()
        .take(usize::try_from(n_acta).unwrap_or(usize::MAX))
        .rfind(|(_, e)| matches!(tipo(e), Some("cierre" | "fin_sin_votacion")))
        .map(|(n, _)| n as u64);
    let suyos: Vec<Value> = sellos(&exportacion)
        .into_iter()
        .filter(|s| {
            let hasta = s.get("hasta_n").and_then(Value::as_u64);
            match s.get("fase").and_then(Value::as_str) {
                Some("acta_visada") => hasta.is_some_and(|h| h > n_acta),
                Some("cierre" | "fin_sin_votacion") => hasta.is_some() && hasta == n_fin,
                _ => false,
            }
        })
        .cloned()
        .collect();
    if let Some(o) = acta.as_object_mut() {
        o.insert("sellos".into(), Value::Array(suyos));
    }
    Ok(acta)
}

/// El libro de actas de un órgano en JSON (R16): cada acta con sus pruebas y
/// sus sellos.
pub async fn libro<A: Almacen>(almacen: &A, organo: &str) -> Result<Value, Rechazo> {
    let mut actas = Vec::new();
    for a in almacen.libro(organo).await? {
        actas.push(con_sellos(almacen, organo, a).await?);
    }
    Ok(json!({ "formato": FORMATO, "organo": organo, "actas": actas }))
}

/// El estilo de la página del libro: el común de las páginas (D64) y lo suyo.
/// La CSP lo admite por su hash.
const ESTILO: &str = concat!(
    include_str!("../../../interfaz/estilo.css"),
    "
/* Lo propio del libro de actas. */
.cabecera-dentro, main { max-width: 52rem; }
.acta { white-space: pre-wrap; font: inherit; margin: 0; }
article .dato { border-bottom: 1px solid var(--raya); padding-bottom: .8rem; }
@media print {
  html, .cabecera, .panel { background: none; }
  .panel { border: 0; padding: 0; }
}
"
);

/// La cabecera `Content-Security-Policy` de la página del libro: nada de
/// fuera, ningún script, y solo su estilo.
pub fn csp_html() -> String {
    let hash = de_hex(&sha256_hex(ESTILO.as_bytes())).unwrap_or_default();
    format!(
        "default-src 'none'; style-src 'sha256-{}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        base64::engine::general_purpose::STANDARD.encode(hash)
    )
}

/// El libro de actas de un órgano en HTML (R16): una página sin scripts ni
/// conexiones, con el texto de cada acta y su SHA-256.
pub fn html(libro: &Value) -> String {
    let organo = libro.get("organo").and_then(Value::as_str).unwrap_or_default();
    let actas = libro
        .get("actas")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut h = String::new();
    let _ = write!(
        h,
        "<!DOCTYPE html>\n<html lang=\"es\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>Libro de actas: {o}</title>\n<style>{ESTILO}</style>\n</head>\n<body>\n\
         <header class=\"cabecera\"><div class=\"cabecera-dentro\"><span class=\"marca\">Votaciones</span>\
         <span class=\"migas\">Libro de actas</span></div></header>\n<main>\n\
         <h1>Libro de actas: {o}</h1>\n",
        o = escapar(organo)
    );
    if actas.is_empty() {
        h.push_str("<p class=\"entrada\">Todavía no hay ninguna acta visada.</p>\n");
    } else {
        let _ = writeln!(
            h,
            "<p class=\"entrada\">{}. Cada una lleva su SHA-256: es el de su entrada <code>acta</code> en el registro del asunto, y el del fichero del acta.</p>",
            match actas.len() {
                1 => "1 acta visada".to_string(),
                n => format!("{n} actas visadas"),
            }
        );
    }
    for a in actas {
        let campo = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or_default();
        let _ = write!(
            h,
            "<article class=\"panel\">\n<h2>{asunto}{titulo}</h2>\n<p class=\"dato\">Visada el {fecha}. SHA-256: <span class=\"huella\">{sha}</span></p>\n<pre class=\"acta\">{acta}</pre>\n</article>\n",
            asunto = escapar(campo("asunto")),
            titulo = match campo("titulo") {
                "" => String::new(),
                t => format!(": {}", escapar(t)),
            },
            fecha = escapar(campo("fecha")),
            sha = escapar(campo("sha256_acta")),
            acta = escapar(campo("acta")),
        );
    }
    h.push_str("</main>\n</body>\n</html>\n");
    h
}

/// Escapa un texto para ponerlo en HTML.
fn escapar(t: &str) -> String {
    let mut s = String::with_capacity(t.len());
    for c in t.chars() {
        match c {
            '&' => s.push_str("&amp;"),
            '<' => s.push_str("&lt;"),
            '>' => s.push_str("&gt;"),
            '"' => s.push_str("&quot;"),
            '\'' => s.push_str("&#39;"),
            _ => s.push(c),
        }
    }
    s
}

fn entradas(exportacion: &Value) -> Vec<&Value> {
    exportacion
        .get("entradas")
        .and_then(Value::as_array)
        .map(|e| e.iter().collect())
        .unwrap_or_default()
}

fn sellos(exportacion: &Value) -> Vec<&Value> {
    exportacion
        .get("sellos")
        .and_then(Value::as_array)
        .map(|e| e.iter().collect())
        .unwrap_or_default()
}

fn tipo(e: &Value) -> Option<&str> {
    e.pointer("/cabecera/tipo").and_then(Value::as_str)
}

fn cadena(m: &str) -> Rechazo {
    Rechazo::Almacen(Error::Cadena(m.into()))
}
