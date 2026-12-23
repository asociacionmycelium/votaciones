//! La entrada con passkey y los permisos de cada ruta (R10, D34), por la API
//! y con el mismo almacenamiento que las demás pruebas. Datos inventados.

use axum::http::StatusCode;
use serde_json::{Value, json};
use votaciones_registro::formato::{de_b64u, huella_acto, reto_de_sesion};
use votaciones_servidor::Almacen;

use super::cliente::{ASUNTO, OPERADOR, ORGANO, cookie_de};
use super::extremo::Prueba;
use super::passkey::Passkey;

/// Un caso de entrada que no vale: lo que dice el rechazo y el cuerpo, a partir
/// del nonce.
type Caso<'a> = (&'a str, Box<dyn Fn(&str) -> Value + 'a>);

const DIA: i64 = 86_400;
const HORA: i64 = 3_600;

fn asunto(final_: &str) -> String {
    format!("/v1/organos/{ORGANO}/asuntos/{ASUNTO}/{final_}")
}

fn organo(final_: &str) -> String {
    if final_.is_empty() {
        format!("/v1/organos/{ORGANO}")
    } else {
        format!("/v1/organos/{ORGANO}/{final_}")
    }
}

/// Un nonce nuevo del servidor.
async fn nonce<A: Almacen + 'static>(p: &Prueba<A>) -> String {
    let (codigo, _, reto) = p.pedir_con(None, None, "POST", "/v1/sesion/reto", None).await;
    assert_eq!(codigo, StatusCode::OK, "{reto}");
    reto["nonce"].as_str().unwrap().to_string()
}

/// Entra con este cuerpo y da el código, las cabeceras y la respuesta.
async fn entrar_con<A: Almacen + 'static>(p: &Prueba<A>, cuerpo: &Value) -> (StatusCode, Option<String>, Value) {
    let (codigo, cabeceras, r) = p.pedir_con(None, None, "POST", "/v1/sesion", Some(cuerpo)).await;
    (codigo, cookie_de(&cabeceras), r)
}

/// Entrar con passkey: lo que vale y lo que no (D34, A14).
pub async fn entrar_con_passkey<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    let instancia = p.config.instancia.clone();
    let (origen, rp_id) = (instancia.origen.as_str(), instancia.rp_id.as_str());
    let m1 = p.passkey("M1");

    // Sin sesión, nadie sabe quién es.
    let (codigo, _, r) = p.pedir_con(None, None, "GET", "/v1/sesion", None).await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED, "{r}");

    // M1 entra: la cookie es HttpOnly, Secure y SameSite=Strict.
    let n = nonce(&p).await;
    let (codigo, cabeceras, quien) = p
        .pedir_con(None, None, "POST", "/v1/sesion", Some(&m1.entrar(&n, origen, rp_id)))
        .await;
    assert_eq!(codigo, StatusCode::OK, "{quien}");
    let puesta = cabeceras.get("set-cookie").unwrap().to_str().unwrap().to_string();
    for atributo in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
        assert!(puesta.contains(atributo), "{puesta}");
    }
    assert_eq!(quien["operador"], false);
    assert_eq!(
        quien["organos"],
        json!([{ "organo": ORGANO, "miembro": "M1", "constituido": true }])
    );
    // Los órganos de la instancia, solo para quien opera (D64).
    assert!(quien.get("instancia").is_none(), "{quien}");
    let cookie = cookie_de(&cabeceras).unwrap();
    let (codigo, _, otra_vez) = p.pedir_con(Some(&cookie), None, "GET", "/v1/sesion", None).await;
    assert_eq!(codigo, StatusCode::OK);
    assert_eq!(otra_vez, quien);

    // El reto vale una sola vez.
    let (codigo, _, r) = entrar_con(&p, &m1.entrar(&n, origen, rp_id)).await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED, "{r}");
    assert!(r["error"].as_str().unwrap().contains("el reto no vale"), "{r}");

    // Lo que no vale, cada caso con un reto nuevo.
    let huella = huella_acto(&json!({ "tipo": "voto" })).unwrap();
    let otra = Passkey::nueva();
    let casos: Vec<Caso> = vec![
        (
            "origen distinto",
            Box::new(|n| m1.entrar(n, "https://otro.example", rp_id)),
        ),
        ("rpIdHash distinto", Box::new(|n| m1.entrar(n, origen, "otro.example"))),
        (
            "faltan las banderas UP y UV",
            Box::new(|n| {
                let reto = reto_de_sesion(&de_b64u(n).unwrap());
                m1.entrar_sobre(n, &reto, origen, rp_id, 0x01)
            }),
        ),
        // A14: la huella de un acto no sirve para entrar.
        (
            "el challenge no es el reto de la sesión",
            Box::new(|n| m1.entrar_sobre(n, &huella, origen, rp_id, 0x05)),
        ),
        ("no conoce esta passkey", Box::new(|n| otra.entrar(n, origen, rp_id))),
    ];
    for (esperado, cuerpo) in casos {
        let n = nonce(&p).await;
        let (codigo, cookie, r) = entrar_con(&p, &cuerpo(&n)).await;
        assert_eq!(codigo, StatusCode::UNAUTHORIZED, "{esperado}: {r}");
        assert!(cookie.is_none());
        assert!(r["error"].as_str().unwrap().contains(esperado), "{esperado}: {r}");
    }

    // D62: una aserción que no vale no gasta el reto, y M1 entra después con
    // él. Un reto con un byte cambiado no vale: lleva el HMAC de la instancia.
    let n = nonce(&p).await;
    let (codigo, _, _) = entrar_con(&p, &otra.entrar(&n, origen, rp_id)).await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED);
    let (codigo, _, r) = entrar_con(&p, &m1.entrar(&n, origen, rp_id)).await;
    assert_eq!(codigo, StatusCode::OK, "{r}");
    let mut cambiado = de_b64u(&nonce(&p).await).unwrap();
    cambiado[3] ^= 1;
    let cambiado = votaciones_registro::formato::b64u(&cambiado);
    let (codigo, _, r) = entrar_con(&p, &m1.entrar(&cambiado, origen, rp_id)).await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED, "{r}");
    assert!(r["error"].as_str().unwrap().contains("el reto no vale"), "{r}");

    // El reto caduca a los 5 minutos.
    let n = nonce(&p).await;
    p.a_las(6 * 60);
    let (codigo, _, _) = entrar_con(&p, &m1.entrar(&n, origen, rp_id)).await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED);

    // A14: la aserción de entrar no vale como firma de un acto.
    let n = nonce(&p).await;
    let mut firma = m1.entrar(&n, origen, rp_id);
    firma.as_object_mut().unwrap().remove("nonce");
    let exp = p.exportacion().await;
    let entradas = exp["entradas"].as_array().unwrap();
    let acto = json!({
        "formato": "votaciones/v1/acto",
        "organo": ORGANO, "asunto": ASUNTO, "tipo": "oposicion",
        "apertura": votaciones_registro::formato::hash_entrada(&entradas[0]["cabecera"]).unwrap(),
        "cabeza": votaciones_registro::formato::hash_entrada(&entradas.last().unwrap()["cabecera"]).unwrap(),
        "miembro": "M1", "fecha": p.fecha(),
    });
    let (codigo, r) = p.post("actos", &json!({ "acto": acto, "firma": firma })).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(r.to_string().contains("el challenge no es la huella del acto"), "{r}");

    // Quien opera entra y lo dice la sesión.
    let operador = p.entrar(OPERADOR).await.unwrap();
    let (_, _, quien) = p.pedir_con(Some(&operador), None, "GET", "/v1/sesion", None).await;
    assert_eq!(quien["operador"], true);
    assert_eq!(quien["organos"], json!([]));
    // Quien opera ve todos los órganos de la instancia, con si están
    // constituidos, para llegar a ellos desde el inicio (D64).
    let de_la_instancia = quien["instancia"].as_array().unwrap();
    assert_eq!(de_la_instancia.len(), p.config.organos.len(), "{quien}");
    assert!(
        de_la_instancia.contains(&json!({ "organo": ORGANO, "constituido": true })),
        "{quien}"
    );

    // La sesión caduca a las 8 horas.
    let cookie = p.entrar("M2").await.unwrap();
    p.a_las(6 * 60 + 8 * HORA + 1);
    let (codigo, _, _) = p.pedir_con(Some(&cookie), None, "GET", "/v1/sesion", None).await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED);

    // Salir la cierra y borra la cookie.
    let cookie = p.entrar("M2").await.unwrap();
    let (codigo, cabeceras, _) = p.pedir_con(Some(&cookie), None, "DELETE", "/v1/sesion", None).await;
    assert_eq!(codigo, StatusCode::NO_CONTENT);
    assert!(
        cabeceras
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let (codigo, _, _) = p.pedir_con(Some(&cookie), None, "GET", "/v1/sesion", None).await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED);
}

/// Sin sesión, 401 en cada ruta; con sesión y sin permiso, 403 (D34).
pub async fn permisos_de_cada_ruta<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    let cuerpo = json!({});
    let protegidas: Vec<(&str, String, Option<&Value>)> = vec![
        ("GET", organo(""), None),
        ("GET", organo("constitucion"), None),
        ("POST", organo("constitucion"), Some(&cuerpo)),
        ("POST", organo("constitucion/firmas"), Some(&cuerpo)),
        ("GET", organo("registro"), None),
        ("POST", organo("credenciales"), Some(&cuerpo)),
        ("GET", organo("avisos"), None),
        ("PUT", organo("avisos"), Some(&cuerpo)),
        ("DELETE", organo("avisos"), None),
        ("GET", organo("asuntos"), None),
        ("POST", asunto("actos"), Some(&cuerpo)),
        ("GET", asunto("exportacion"), None),
        ("POST", asunto("propuesta"), Some(&cuerpo)),
        ("GET", asunto("acta"), None),
        ("POST", asunto("sesion/votacion"), Some(&cuerpo)),
        ("POST", asunto("sesion/cierre"), Some(&cuerpo)),
    ];
    for (metodo, ruta, c) in &protegidas {
        let (codigo, _, r) = p.pedir_con(None, None, metodo, ruta, *c).await;
        assert_eq!(codigo, StatusCode::UNAUTHORIZED, "{metodo} {ruta}: {r}");
        // Una cookie que no es de ninguna sesión es lo mismo.
        let (codigo, _, _) = p.pedir_con(Some("AAAA"), None, metodo, ruta, *c).await;
        assert_eq!(codigo, StatusCode::UNAUTHORIZED, "{metodo} {ruta}");
    }

    // Un miembro no envía la propuesta ni sube el borrador: es de quien opera.
    let texto = json!({ "texto": "Propuesta de prueba." });
    let (codigo, r) = p.post_como("M2", "propuesta", &texto).await;
    assert_eq!(codigo, StatusCode::FORBIDDEN, "{r}");
    assert!(r["error"].as_str().unwrap().contains("quien opera"), "{r}");
    let (codigo, _) = p
        .al_organo_como("M2", "POST", "constitucion", Some(&json!({ "acto": {} })))
        .await;
    assert_eq!(codigo, StatusCode::FORBIDDEN);
    assert_eq!(p.post("propuesta", &texto).await.0, StatusCode::CREATED);

    // Ni da de alta o de baja una credencial: es de los miembros (D38).
    let (codigo, r) = p.al_organo_como(OPERADOR, "POST", "credenciales", Some(&cuerpo)).await;
    assert_eq!(codigo, StatusCode::FORBIDDEN, "{r}");

    // Quien opera lee, pero no envía actos: no es miembro.
    let exp = p.exportacion().await;
    let entradas = exp["entradas"].as_array().unwrap();
    let (codigo, r) = p
        .post_como(OPERADOR, "actos", &json!({ "acto": { "miembro": "M1" }, "firma": {} }))
        .await;
    assert_eq!(codigo, StatusCode::FORBIDDEN, "{r}");
    assert!(!entradas.is_empty());

    // Un miembro de este órgano no es de otro.
    let (codigo, _, _) = p
        .pedir_con(
            Some(&p.entrar("M1").await.unwrap()),
            None,
            "GET",
            "/v1/organos/asamblea_de_prueba",
            None,
        )
        .await;
    assert_eq!(codigo, StatusCode::FORBIDDEN);

    // Una petición que escribe desde otro sitio no entra, aunque traiga la
    // cookie; desde el origen de la instancia, sí.
    let m3 = p.entrar("M3").await.unwrap();
    let (codigo, _, r) = p
        .pedir_con(
            Some(&m3),
            Some("https://otro.example"),
            "POST",
            &asunto("actos"),
            Some(&cuerpo),
        )
        .await;
    assert_eq!(codigo, StatusCode::FORBIDDEN, "{r}");
    let (codigo, _, _) = p
        .pedir_con(Some(&m3), Some("https://otro.example"), "POST", "/v1/sesion/reto", None)
        .await;
    assert_eq!(codigo, StatusCode::FORBIDDEN);
    let (codigo, _, _) = p
        .pedir_con(
            Some(&m3),
            Some("https://otro.example"),
            "PUT",
            &organo("avisos"),
            Some(&cuerpo),
        )
        .await;
    assert_eq!(codigo, StatusCode::FORBIDDEN);
    let origen = p.config.instancia.origen.clone();
    let (codigo, _, _) = p
        .pedir_con(Some(&m3), Some(&origen), "POST", &asunto("actos"), Some(&cuerpo))
        .await;
    assert_eq!(codigo, StatusCode::BAD_REQUEST);
    // Una lectura desde otro sitio no escribe nada: la cookie SameSite=Strict
    // no viaja, y la respuesta no la lee otro origen sin CORS.
    let (codigo, _, _) = p
        .pedir_con(
            Some(&m3),
            Some("https://otro.example"),
            "GET",
            &asunto("exportacion"),
            None,
        )
        .await;
    assert_eq!(codigo, StatusCode::OK);

    // La votación en sesión la abre y la cierra quien convocó (D34).
    p.a_las(DIA);
    assert_eq!(p.acto("oposicion", "M3", json!({})).await.0, StatusCode::CREATED);
    p.a_las(DIA + HORA);
    assert_eq!(p.convocar(4 * DIA + HORA).await.0, StatusCode::CREATED);
    let primera = json!({ "convocatoria": "primera" });
    for actor in ["M2", OPERADOR] {
        let (codigo, r) = p.post_como(actor, "sesion/votacion", &primera).await;
        assert_eq!(codigo, StatusCode::FORBIDDEN, "{actor}: {r}");
        let (codigo, _) = p.post_como(actor, "sesion/cierre", &json!({})).await;
        assert_eq!(codigo, StatusCode::FORBIDDEN, "{actor}");
    }
    // M1 convocó: pasa el permiso, y la capa dice que aún no es la hora.
    let (codigo, r) = p.post_como("M1", "sesion/votacion", &primera).await;
    assert_ne!(codigo, StatusCode::FORBIDDEN, "{r}");
    assert_ne!(codigo, StatusCode::UNAUTHORIZED, "{r}");
}
