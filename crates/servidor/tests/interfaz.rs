//! La página que firma (D31): el servidor la sirve solo si su hash es el
//! publicado, con su CSP en la cabecera y su hash en `Repr-Digest`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::BodyExt;
use tower::ServiceExt;
use votaciones_registro::formato::{hex, sha256};
use votaciones_servidor::interfaz::{self, FIRMAR, Pagina, RUTA_FIRMAR};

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
    let cuerpo = respuesta.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(cuerpo.as_ref(), html.as_slice());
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
