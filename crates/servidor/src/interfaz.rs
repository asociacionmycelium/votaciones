//! La página que firma con passkey (D31), servida por la instancia.
//!
//! WebAuthn ata la firma al origen de la apertura, así que esta página no
//! puede ser un fichero local, como la de verificación (D30): la sirve la
//! instancia. El servidor solo la sirve si su SHA-256 es el de
//! `interfaz/SHA256SUMS` de su misma versión, que lleva dentro al compilarse;
//! si no, no arranca. Con ella van su CSP, también en la cabecera, y su hash
//! en `Repr-Digest` (RFC 9530), para compararlo con `curl -sI`, y
//! `Cache-Control: no-transform`, para que el proxy de delante no la cambie.
//!
//! El servidor no compone la página ni mete datos en ella: los datos llegan
//! por la API. Es la misma para todas las instancias de una versión.

use std::path::Path;
use std::sync::Arc;

use axum::Router;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use votaciones_registro::formato::{hex, sha256};

/// Los hashes de lo publicado de esta versión (D30, D31).
pub const SHA256SUMS: &str = include_str!("../../../interfaz/SHA256SUMS");

/// El nombre de la página que firma en `SHA256SUMS`.
pub const FIRMAR: &str = "firmar.html";

/// La ruta en la que se sirve.
pub const RUTA_FIRMAR: &str = "/firmar";

/// El SHA-256 publicado de un fichero de `interfaz/SHA256SUMS` de esta versión.
pub fn publicado(nombre: &str) -> Option<&'static str> {
    publicado_en(SHA256SUMS, nombre)
}

fn publicado_en<'a>(sumas: &'a str, nombre: &str) -> Option<&'a str> {
    sumas
        .lines()
        .filter_map(|l| l.split_once("  "))
        .find(|(_, n)| *n == nombre)
        .map(|(h, _)| h)
}

/// Una página lista para servir: sus bytes, su hash y su CSP.
#[derive(Debug, Clone)]
pub struct Pagina {
    html: Arc<[u8]>,
    sha256: [u8; 32],
    csp: HeaderValue,
    digest: HeaderValue,
}

impl Pagina {
    /// La página de unos bytes, si su SHA-256 es `esperado` (en hexadecimal).
    pub fn desde_bytes(html: Vec<u8>, esperado: &str) -> Result<Pagina, String> {
        let sha = sha256(&html);
        if hex(&sha) != esperado {
            return Err(format!(
                "su SHA-256 es {} y el publicado de esta versión es {esperado}: construye la página con interfaz/construir.sh desde el mismo código",
                hex(&sha)
            ));
        }
        let texto = std::str::from_utf8(&html).map_err(|_| "no es UTF-8".to_string())?;
        let csp = csp_de(texto).ok_or("no tiene su CSP")?;
        let csp = HeaderValue::from_str(&format!("{csp}; frame-ancestors 'none'"))
            .map_err(|_| "su CSP no vale como cabecera".to_string())?;
        let digest = HeaderValue::from_str(&format!("sha-256=:{}:", STANDARD.encode(sha)))
            .map_err(|_| "su hash no vale como cabecera".to_string())?;
        Ok(Pagina {
            html: html.into(),
            sha256: sha,
            csp,
            digest,
        })
    }

    /// Lee la página que firma de `ruta`, con el hash publicado de esta versión.
    pub fn cargar_firmar(ruta: &Path) -> Result<Pagina, String> {
        let esperado = publicado(FIRMAR).ok_or("interfaz/SHA256SUMS no tiene la página que firma")?;
        let html = std::fs::read(ruta).map_err(|e| format!("interfaz.firmar: {}: {e}", ruta.display()))?;
        Pagina::desde_bytes(html, esperado).map_err(|e| format!("interfaz.firmar: {}: {e}", ruta.display()))
    }

    /// El SHA-256 de la página, en hexadecimal.
    pub fn sha256_hex(&self) -> String {
        hex(&self.sha256)
    }
}

/// La CSP de la etiqueta `<meta>` de la página.
fn csp_de(html: &str) -> Option<&str> {
    const INICIO: &str = r#"<meta http-equiv="Content-Security-Policy" content=""#;
    let resto = &html[html.find(INICIO)? + INICIO.len()..];
    Some(&resto[..resto.find('"')?])
}

/// La ruta de la página que firma, para juntarla con las de la API.
pub fn rutas(pagina: Pagina) -> Router {
    Router::new().route(
        RUTA_FIRMAR,
        get(move || {
            let p = pagina.clone();
            async move { servir(&p) }
        }),
    )
}

fn servir(p: &Pagina) -> Response {
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (header::CONTENT_SECURITY_POLICY, p.csp.clone()),
            (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
            // `no-transform`: un proxy o una CDN no reescribe la página (scripts
            // inyectados, correos ofuscados), que dejaría de dar su hash (D35).
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-cache, no-transform"),
            ),
            (header::REFERRER_POLICY, HeaderValue::from_static("no-referrer")),
            (header::HeaderName::from_static("repr-digest"), p.digest.clone()),
        ],
        p.html.to_vec(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn el_hash_publicado_sale_de_sha256sums() {
        let sumas = "aa  votaciones_wasm_bg.wasm\nbb  verificar.html\ncc  firmar.html\n";
        assert_eq!(publicado_en(sumas, "firmar.html"), Some("cc"));
        assert_eq!(publicado_en(sumas, "otra.html"), None);
        // Los de esta versión tienen las tres líneas.
        for nombre in ["votaciones_wasm_bg.wasm", "verificar.html", FIRMAR] {
            assert_eq!(publicado(nombre).map(str::len), Some(64), "{nombre}");
        }
    }

    #[test]
    fn la_csp_sale_de_la_pagina() {
        let html = r#"<meta http-equiv="Content-Security-Policy" content="default-src 'none'; connect-src 'self'">"#;
        assert_eq!(csp_de(html), Some("default-src 'none'; connect-src 'self'"));
        assert_eq!(csp_de("<html></html>"), None);
    }
}
