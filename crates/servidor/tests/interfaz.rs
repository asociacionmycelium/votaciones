//! La página que firma (D31): el servidor la sirve solo si su hash es el
//! publicado, con su CSP en la cabecera y su hash en `Repr-Digest`, y
//! comprimida si se pide, sin `Repr-Digest` (D56).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use axum::body::Body;
use std::io::Read;

use axum::http::{Method, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::BodyExt;
use tower::ServiceExt;
use votaciones_registro::formato::{hex, sha256};
use votaciones_servidor::interfaz::{self, Codificacion, FIRMAR, Pagina, RUTA_FIRMAR};

const CSP: &str = "default-src 'none'; script-src 'sha256-AAAA' 'wasm-unsafe-eval'; connect-src 'self'";

fn pagina_de_prueba() -> Vec<u8> {
    format!(
        "<!DOCTYPE html><html><head><meta http-equiv=\"Content-Security-Policy\" content=\"{CSP}\"></head><body>prueba</body></html>"
    )
    .into_bytes()
}

#[tokio::test]
async fn sirve_la_pagina_con_su_csp_y_su_hash() {
    let html = pagina_de_prueba();
    let sha = sha256(&html);
    let pagina = Pagina::desde_bytes(html.clone(), &hex(&sha)).unwrap();
    assert_eq!(pagina.sha256_hex(), hex(&sha));

    let respuesta = interfaz::rutas(pagina)
        .oneshot(
            Request::get(format!("{RUTA_FIRMAR}?organo=o&asunto=a"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(respuesta.status(), StatusCode::OK);
    let h = respuesta.headers();
    assert_eq!(h[header::CONTENT_TYPE], "text/html; charset=utf-8");
    assert_eq!(
        h[header::CONTENT_SECURITY_POLICY],
        format!("{CSP}; frame-ancestors 'none'").as_str()
    );
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(h[header::CACHE_CONTROL], "no-cache, no-transform");
    assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
    assert_eq!(h["repr-digest"], format!("sha-256=:{}:", STANDARD.encode(sha)).as_str());
    assert_eq!(h[header::VARY], "Accept-Encoding");
    assert!(h.get(header::CONTENT_ENCODING).is_none());
    let cuerpo = respuesta.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(cuerpo.as_ref(), html.as_slice());
}

/// La raíz de la instancia lleva al inicio de la página que firma (D64).
#[tokio::test]
async fn la_raiz_lleva_al_inicio() {
    let html = pagina_de_prueba();
    let pagina = Pagina::desde_bytes(html.clone(), &hex(&sha256(&html))).unwrap();
    let respuesta = interfaz::rutas(pagina)
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(respuesta.status(), StatusCode::SEE_OTHER);
    assert_eq!(respuesta.headers()[header::LOCATION], RUTA_FIRMAR);
}

/// Una página de prueba más grande, para que comprimir se note.
fn pagina_grande() -> Vec<u8> {
    let relleno = "<p>Lo que se firma es lo que se enseña.</p>".repeat(2000);
    format!(
        "<!DOCTYPE html><html><head><meta http-equiv=\"Content-Security-Policy\" content=\"{CSP}\"></head><body>{relleno}</body></html>"
    )
    .into_bytes()
}

async fn pedir(pagina: &Pagina, metodo: Method, accept: Option<&str>) -> (axum::http::HeaderMap, Vec<u8>) {
    let mut peticion = Request::builder().method(metodo).uri(RUTA_FIRMAR);
    if let Some(a) = accept {
        peticion = peticion.header(header::ACCEPT_ENCODING, a);
    }
    let respuesta = interfaz::rutas(pagina.clone())
        .oneshot(peticion.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(respuesta.status(), StatusCode::OK);
    let h = respuesta.headers().clone();
    let cuerpo = respuesta.into_body().collect().await.unwrap().to_bytes().to_vec();
    (h, cuerpo)
}

fn repr_digest(bytes: &[u8]) -> String {
    format!("sha-256=:{}:", STANDARD.encode(sha256(bytes)))
}

#[tokio::test]
async fn sirve_la_pagina_comprimida_si_se_pide() {
    let html = pagina_grande();
    let pagina = Pagina::desde_bytes(html.clone(), &hex(&sha256(&html))).unwrap();

    // Brotli: lo que se decodifica es la página publicada. Sin Repr-Digest: un
    // proxy que descomprime lo dejaría pasar con otro cuerpo.
    let (h, cuerpo) = pedir(&pagina, Method::GET, Some("gzip, deflate, br, zstd")).await;
    assert_eq!(h[header::CONTENT_ENCODING], "br");
    assert_eq!(h[header::VARY], "Accept-Encoding");
    assert_eq!(h[header::CACHE_CONTROL], "no-cache, no-transform");
    assert!(h.get("repr-digest").is_none());
    assert_eq!(cuerpo, pagina.bytes(Codificacion::Brotli));
    assert!(
        cuerpo.len() * 10 < html.len(),
        "brotli: {} de {}",
        cuerpo.len(),
        html.len()
    );
    let mut decodificado = Vec::new();
    brotli::Decompressor::new(cuerpo.as_slice(), 4096)
        .read_to_end(&mut decodificado)
        .unwrap();
    assert_eq!(decodificado, html);

    // Gzip, si no se acepta brotli.
    let (h, cuerpo) = pedir(&pagina, Method::GET, Some("gzip, br;q=0")).await;
    assert_eq!(h[header::CONTENT_ENCODING], "gzip");
    assert!(h.get("repr-digest").is_none());
    let mut decodificado = Vec::new();
    flate2::read::GzDecoder::new(cuerpo.as_slice())
        .read_to_end(&mut decodificado)
        .unwrap();
    assert_eq!(decodificado, html);

    // Sin ninguna de las dos, los bytes publicados con su hash.
    let (h, cuerpo) = pedir(&pagina, Method::GET, Some("deflate, zstd")).await;
    assert!(h.get(header::CONTENT_ENCODING).is_none());
    assert_eq!(h["repr-digest"], repr_digest(&html).as_str());
    assert_eq!(cuerpo, html);

    // HEAD da las mismas cabeceras que GET, sin cuerpo.
    for accept in [None, Some("br"), Some("gzip")] {
        let (get, _) = pedir(&pagina, Method::GET, accept).await;
        let (head, cuerpo) = pedir(&pagina, Method::HEAD, accept).await;
        assert!(cuerpo.is_empty());
        for nombre in ["content-encoding", "repr-digest", "vary", "content-length"] {
            assert_eq!(get.get(nombre), head.get(nombre), "{accept:?}: {nombre}");
        }
    }
}

#[test]
fn comprimir_da_siempre_los_mismos_bytes() {
    let html = pagina_grande();
    let a = Pagina::desde_bytes(html.clone(), &hex(&sha256(&html))).unwrap();
    let b = Pagina::desde_bytes(html.clone(), &hex(&sha256(&html))).unwrap();
    for c in [Codificacion::Identidad, Codificacion::Brotli, Codificacion::Gzip] {
        assert_eq!(a.bytes(c), b.bytes(c), "{c:?}");
    }
}

#[test]
fn no_sirve_una_pagina_que_no_es_la_publicada() {
    let html = pagina_de_prueba();
    let error = Pagina::desde_bytes(html.clone(), &"0".repeat(64)).unwrap_err();
    assert!(error.contains("publicado"), "{error}");
    // Ni una página sin CSP, aunque el hash cuadre.
    let sin_csp = b"<html></html>".to_vec();
    let error = Pagina::desde_bytes(sin_csp.clone(), &hex(&sha256(&sin_csp))).unwrap_err();
    assert!(error.contains("CSP"), "{error}");
}

#[test]
fn el_programa_compara_con_el_hash_de_su_version() {
    // Una página cualquiera no es la publicada en interfaz/SHA256SUMS.
    let dir = std::env::temp_dir().join(format!("votaciones-interfaz-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ruta = dir.join(FIRMAR);
    std::fs::write(&ruta, pagina_de_prueba()).unwrap();
    let error = Pagina::cargar_firmar(&ruta).unwrap_err();
    assert!(error.contains(interfaz::publicado(FIRMAR).unwrap()), "{error}");
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(
        Pagina::cargar_firmar(&dir.join("no-existe.html"))
            .unwrap_err()
            .contains("no-existe.html")
    );
}
