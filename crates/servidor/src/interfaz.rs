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
//! La comprime una vez al arrancar, en brotli y gzip, y la sirve con la
//! codificación que pide `Accept-Encoding` (D56). Sin `Accept-Encoding`, como
//! `curl` sin `--compressed`, la sirve sin codificar, con el hash publicado en
//! `Repr-Digest`. Comprimida, sin `Repr-Digest`: un proxy que la descomprime
//! dejaría pasar la cabecera de los bytes comprimidos con el cuerpo
//! descomprimido, y la cabecera sería falsa. Lo que decodifica el navegador es
//! la página publicada.
//!
//! El servidor no compone la página ni mete datos en ella: los datos llegan
//! por la API. Es la misma para todas las instancias de una versión.

use std::io::Write;
use std::path::Path;

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Redirect, Response};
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

/// Cómo va codificada la página en una respuesta (D56).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codificacion {
    /// Sin codificar: los bytes publicados.
    Identidad,
    /// Brotli (`br`).
    Brotli,
    /// Gzip (`gzip`).
    Gzip,
}

/// La codificación de la página para un `Accept-Encoding`.
///
/// Brotli antes que gzip si las dos valen lo mismo; con `q=0`, o sin
/// `Accept-Encoding`, sin codificar. `*` vale para las que no se nombran. Un
/// `q` que no se entiende cuenta como 0. Nunca da 406: sin codificar vale
/// siempre, aunque se pida `identity;q=0`.
pub fn codificacion_preferida(accept_encoding: Option<&str>) -> Codificacion {
    let Some(valor) = accept_encoding else {
        return Codificacion::Identidad;
    };
    let (mut br, mut gzip, mut resto) = (None, None, None);
    for elemento in valor.split(',') {
        let mut partes = elemento.split(';');
        let nombre = partes.next().unwrap_or("").trim().to_ascii_lowercase();
        let mut q = 1.0_f32;
        for parametro in partes {
            if let Some((clave, v)) = parametro.split_once('=')
                && clave.trim().eq_ignore_ascii_case("q")
            {
                q = v
                    .trim()
                    .parse()
                    .ok()
                    .filter(|q: &f32| (0.0..=1.0).contains(q))
                    .unwrap_or(0.0);
            }
        }
        match nombre.as_str() {
            "br" => br = Some(q),
            "gzip" | "x-gzip" => gzip = Some(q),
            "*" => resto = Some(q),
            _ => {}
        }
    }
    let br = br.or(resto).unwrap_or(0.0);
    let gzip = gzip.or(resto).unwrap_or(0.0);
    if br > 0.0 && br >= gzip {
        Codificacion::Brotli
    } else if gzip > 0.0 {
        Codificacion::Gzip
    } else {
        Codificacion::Identidad
    }
}

/// Una página lista para servir: sus bytes, sin codificar y comprimidos, su
/// hash y su CSP.
#[derive(Debug, Clone)]
pub struct Pagina {
    identidad: Bytes,
    brotli: Bytes,
    gzip: Bytes,
    sha256: [u8; 32],
    csp: HeaderValue,
    /// El `Repr-Digest` de la página sin codificar.
    digest: HeaderValue,
}

impl Pagina {
    /// La página de unos bytes, si su SHA-256 es `esperado` (en hexadecimal).
    /// La comprime en brotli y gzip (D56).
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
            brotli: comprimir_brotli(&html)?.into(),
            gzip: comprimir_gzip(&html)?.into(),
            identidad: html.into(),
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

    /// Los bytes de la página con una codificación.
    pub fn bytes(&self, codificacion: Codificacion) -> &[u8] {
        self.cuerpo(codificacion)
    }

    fn cuerpo(&self, codificacion: Codificacion) -> &Bytes {
        match codificacion {
            Codificacion::Identidad => &self.identidad,
            Codificacion::Brotli => &self.brotli,
            Codificacion::Gzip => &self.gzip,
        }
    }
}

/// Lo que pesa la página con cada codificación, para el arranque.
pub fn tamanos(p: &Pagina) -> String {
    format!(
        "{} bytes; brotli {}; gzip {}",
        p.bytes(Codificacion::Identidad).len(),
        p.bytes(Codificacion::Brotli).len(),
        p.bytes(Codificacion::Gzip).len()
    )
}

/// Brotli con calidad 9 y la ventana más grande (24 bits), una vez al
/// arrancar (D56). Con la página de v0.10.0 (5,2 MB) da 1,47 MB en 0,5 s; la
/// calidad 11 daría 1,34 MB en 6 s, y el arranque se nota con `Recreate`.
fn comprimir_brotli(html: &[u8]) -> Result<Vec<u8>, String> {
    let params = brotli::enc::BrotliEncoderParams {
        quality: 9,
        lgwin: 24,
        size_hint: html.len(),
        ..Default::default()
    };
    let mut salida = Vec::new();
    brotli::BrotliCompress(&mut &html[..], &mut salida, &params)
        .map_err(|e| format!("no se puede comprimir en brotli: {e}"))?;
    Ok(salida)
}

/// Gzip con el nivel más alto (9), sin nombre ni fecha en la cabecera.
fn comprimir_gzip(html: &[u8]) -> Result<Vec<u8>, String> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gz.write_all(html)
        .and_then(|()| gz.finish())
        .map_err(|e| format!("no se puede comprimir en gzip: {e}"))
}

/// La CSP de la etiqueta `<meta>` de la página.
fn csp_de(html: &str) -> Option<&str> {
    const INICIO: &str = r#"<meta http-equiv="Content-Security-Policy" content=""#;
    let resto = &html[html.find(INICIO)? + INICIO.len()..];
    Some(&resto[..resto.find('"')?])
}

/// La ruta de la página que firma, para juntarla con las de la API. La raíz
/// de la instancia lleva a su inicio (D64), con 303.
pub fn rutas(pagina: Pagina) -> Router {
    Router::new()
        .route(
            RUTA_FIRMAR,
            get(move |cabeceras: HeaderMap| {
                let p = pagina.clone();
                async move { servir(&p, &cabeceras) }
            }),
        )
        .route("/", get(|| async { Redirect::to(RUTA_FIRMAR) }))
}

fn servir(p: &Pagina, peticion: &HeaderMap) -> Response {
    let accept = peticion.get(header::ACCEPT_ENCODING).and_then(|v| v.to_str().ok());
    let codificacion = codificacion_preferida(accept);
    let mut cabeceras = HeaderMap::new();
    cabeceras.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    match codificacion {
        // `Repr-Digest` solo sin codificar: es el hash publicado. Comprimida no
        // lleva, porque un proxy que la descomprime dejaría pasar la cabecera
        // de los bytes comprimidos, y sería falsa (D56).
        Codificacion::Identidad => {
            cabeceras.insert(header::HeaderName::from_static("repr-digest"), p.digest.clone());
        }
        Codificacion::Brotli => {
            cabeceras.insert(header::CONTENT_ENCODING, HeaderValue::from_static("br"));
        }
        Codificacion::Gzip => {
            cabeceras.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        }
    }
    // La respuesta cambia con `Accept-Encoding`: una caché no da una por otra.
    cabeceras.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    cabeceras.insert(header::CONTENT_SECURITY_POLICY, p.csp.clone());
    cabeceras.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // `no-transform`: un proxy o una CDN no reescribe la página (scripts
    // inyectados, correos ofuscados), que dejaría de dar su hash (D35). No
    // todos lo respetan para la codificación: hay CDN que descomprimen (D56).
    cabeceras.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    cabeceras.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    (cabeceras, p.cuerpo(codificacion).clone()).into_response()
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
    fn la_codificacion_sale_de_accept_encoding() {
        use Codificacion::*;
        for (accept, esperada) in [
            (None, Identidad),
            (Some(""), Identidad),
            (Some("identity"), Identidad),
            (Some("gzip"), Gzip),
            (Some("x-gzip"), Gzip),
            (Some("br"), Brotli),
            (Some("gzip, deflate, br, zstd"), Brotli),
            (Some("GZIP, BR"), Brotli),
            (Some("br;q=0, gzip"), Gzip),
            (Some("br;q=0.5, gzip;q=0.8"), Gzip),
            (Some("br;q=0.8, gzip;q=0.8"), Brotli),
            (Some("br ; Q=0.9 , gzip;q=1"), Gzip),
            (Some("br;q=0, gzip;q=0"), Identidad),
            (Some("identity;q=0"), Identidad),
            (Some("*"), Brotli),
            (Some("gzip, *;q=0"), Gzip),
            (Some("br;q=abc, gzip"), Gzip),
            (Some("br;q=2"), Identidad),
            (Some("deflate, zstd"), Identidad),
        ] {
            assert_eq!(codificacion_preferida(accept), esperada, "{accept:?}");
        }
    }

    #[test]
    fn la_csp_sale_de_la_pagina() {
        let html = r#"<meta http-equiv="Content-Security-Policy" content="default-src 'none'; connect-src 'self'">"#;
        assert_eq!(csp_de(html), Some("default-src 'none'; connect-src 'self'"));
        assert_eq!(csp_de("<html></html>"), None);
    }
}
