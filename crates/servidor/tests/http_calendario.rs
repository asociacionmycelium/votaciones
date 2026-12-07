//! El transporte HTTP del sellador (D29) contra un calendario falso en
//! 127.0.0.1, por http: las cabeceras, el cuerpo, el 404 de lo pendiente, el
//! límite de 10 000 bytes, que no sigue redirecciones y el tiempo de espera.
//! No sale de la máquina.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use votaciones_servidor::sellador::{ESPERA, Http, RESPUESTA_MAXIMA, Transporte};

async fn digest(cabeceras: HeaderMap, cuerpo: Bytes) -> impl IntoResponse {
    let acepta = cabeceras.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    let agente = cabeceras
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if acepta != Some("application/vnd.opentimestamps.v1") || !agente.starts_with("votaciones-servidor/") {
        return (StatusCode::BAD_REQUEST, Vec::new());
    }
    let mut r = b"marca de ".to_vec();
    r.extend_from_slice(&cuerpo);
    (StatusCode::OK, r)
}

async fn timestamp(Path(mensaje): Path<String>) -> impl IntoResponse {
    if mensaje == "aa" {
        (
            StatusCode::NOT_FOUND,
            b"Pending confirmation in Bitcoin blockchain".to_vec(),
        )
    } else {
        (StatusCode::OK, mensaje.into_bytes())
    }
}

async fn calendario() -> String {
    let rutas = Router::new()
        .route("/digest", post(digest))
        .route("/timestamp/{mensaje}", get(timestamp))
        .route("/grande/digest", post(|| async { vec![0u8; RESPUESTA_MAXIMA + 1] }))
        .route("/justo/digest", post(|| async { vec![0u8; RESPUESTA_MAXIMA] }))
        .route(
            "/redirige/digest",
            post(|| async { (StatusCode::FOUND, [(header::LOCATION, "/digest")]) }),
        )
        .route("/error/digest", post(|| async { StatusCode::INTERNAL_SERVER_ERROR }))
        .route(
            "/lento/digest",
            post(|| async {
                tokio::time::sleep(ESPERA + Duration::from_secs(2)).await;
                "tarde"
            }),
        );
    let oyente = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = oyente.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(oyente, rutas).await.unwrap() });
    format!("http://{dir}")
}

#[tokio::test]
async fn el_transporte_http() {
    let base = calendario().await;
    let http = Http::nuevo().unwrap();

    assert_eq!(http.enviar(&base, &[1, 2, 3]).await.unwrap(), b"marca de \x01\x02\x03");
    assert_eq!(http.consultar(&base, "aa").await.unwrap(), None);
    assert_eq!(http.consultar(&base, "bb").await.unwrap(), Some(b"bb".to_vec()));

    assert_eq!(
        http.enviar(&format!("{base}/justo"), &[1]).await.unwrap().len(),
        RESPUESTA_MAXIMA
    );
    let e = http.enviar(&format!("{base}/grande"), &[1]).await.unwrap_err();
    assert!(e.contains("10000 bytes"), "{e}");
    let e = http.enviar(&format!("{base}/redirige"), &[1]).await.unwrap_err();
    assert!(e.contains("302"), "{e}");
    let e = http.enviar(&format!("{base}/error"), &[1]).await.unwrap_err();
    assert!(e.contains("500"), "{e}");

    let antes = Instant::now();
    assert!(http.enviar(&format!("{base}/lento"), &[1]).await.is_err());
    assert!(antes.elapsed() < ESPERA + Duration::from_secs(1));
}
