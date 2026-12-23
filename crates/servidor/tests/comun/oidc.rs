//! Entrar con la cuenta de la organización (D66), contra un proveedor de
//! identidad falso en 127.0.0.1 que firma sus tokens de verdad. No sale de la
//! máquina. Datos inventados.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{self, KeyPair, RsaKeyPair};
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use p256::ecdsa::signature::Signer as _;
use serde_json::{Value, json};
use votaciones_registro::formato::{b64u, hash_entrada, sha256};
use votaciones_servidor::config::Oidc;
use votaciones_servidor::oidc::{COOKIE_FLUJO, FLUJO_SEGUNDOS, Proveedor, RUTA_VUELTA, limpiar_cuentas};
use votaciones_servidor::{Almacen, sesion};

use super::cliente::{ASUNTO, OPERADOR, ORGANO, cookie_de};
use super::extremo::Prueba;
use super::passkey::Passkey;

const CLIENTE: &str = "votaciones de prueba";
const SECRETO: &str = "secreto:inventado & raro";
const HORA: i64 = 3_600;

/// Lo que cambia un caso en la cabecera y los datos del token antes de firmar.
type Cambio = Box<dyn Fn(&mut Value, &mut Value) + Send>;

/// Un código dado, con lo que hace falta para cambiarlo por el token.
struct Dado {
    reto: String,
    nonce: String,
    vuelta: String,
    sub: String,
}

/// Con qué firma el proveedor falso.
#[derive(Clone, Copy, PartialEq)]
enum Firma {
    Es256,
    Rs256,
    /// Con una clave que no publica, y el `kid` de la que sí.
    Ajena,
    /// Con el secreto del cliente, HS256.
    Hmac,
    /// `alg: none`, sin firma.
    Ninguna,
}

struct Interior {
    emisor: String,
    ahora: i64,
    firma: Firma,
    cambio: Option<Cambio>,
    dados: HashMap<String, Dado>,
    en_el_cuerpo: bool,
    otro_emisor: bool,
}

struct Falso {
    p256: p256::ecdsa::SigningKey,
    ajena: p256::ecdsa::SigningKey,
    rsa: RsaKeyPair,
    interior: Mutex<Interior>,
}

fn clave_p256(semilla: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[semilla; 32]).unwrap()
}

/// Los pares de una consulta o de un formulario.
fn pares(texto: &str) -> HashMap<String, String> {
    reqwest::Url::parse(&format!("http://localhost/?{texto}"))
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

async fn descubrimiento(State(f): State<Arc<Falso>>) -> Json<Value> {
    let i = f.interior.lock().unwrap();
    let e = &i.emisor;
    let metodo = if i.en_el_cuerpo {
        "client_secret_post"
    } else {
        "client_secret_basic"
    };
    Json(json!({
        "issuer": if i.otro_emisor { "https://otro.example" } else { e.as_str() },
        "authorization_endpoint": format!("{e}/entrar?tema=claro"),
        "token_endpoint": format!("{e}/token"),
        "jwks_uri": format!("{e}/claves"),
        "token_endpoint_auth_methods_supported": [metodo],
    }))
}

async fn claves(State(f): State<Arc<Falso>>) -> Json<Value> {
    let punto = f.p256.verifying_key().to_sec1_point(false);
    let publica = f.rsa.public_key();
    Json(json!({ "keys": [
        { "kty": "raro", "kid": "de otro tipo" },
        { "kty": "RSA", "use": "enc", "kid": "de cifrar", "n": "AQAB", "e": "AQAB" },
        { "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": "ec",
          "x": b64u(punto.x().unwrap()), "y": b64u(punto.y().unwrap()) },
        { "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "rsa",
          "n": b64u(publica.modulus().big_endian_without_leading_zero()),
          "e": b64u(publica.exponent().big_endian_without_leading_zero()) },
    ] }))
}

/// Cambia el código por el token: comprueba el secreto, el código de un solo
/// uso, la `redirect_uri` y el PKCE, como un proveedor de verdad.
async fn token(State(f): State<Arc<Falso>>, cabeceras: HeaderMap, cuerpo: String) -> Response {
    let mal = || (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" }))).into_response();
    let datos = pares(&cuerpo);
    let mut i = f.interior.lock().unwrap();
    let quien = if i.en_el_cuerpo {
        Some((datos["client_id"].clone(), datos["client_secret"].clone()))
    } else {
        let basic = cabeceras[header::AUTHORIZATION].to_str().unwrap();
        let texto = String::from_utf8(STANDARD.decode(basic.strip_prefix("Basic ").unwrap()).unwrap()).unwrap();
        let (id, secreto) = texto.split_once(':').unwrap();
        let p = pares(&format!("id={id}&secreto={secreto}"));
        assert!(!datos.contains_key("client_secret"));
        Some((p["id"].clone(), p["secreto"].clone()))
    };
    if quien != Some((CLIENTE.into(), SECRETO.into())) || datos["grant_type"] != "authorization_code" {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(dado) = i.dados.remove(&datos["code"]) else {
        return mal();
    };
    if dado.vuelta != datos["redirect_uri"] || dado.reto != b64u(&sha256(datos["code_verifier"].as_bytes())) {
        return mal();
    }
    let (alg, kid) = match i.firma {
        Firma::Es256 | Firma::Ajena => ("ES256", "ec"),
        Firma::Rs256 => ("RS256", "rsa"),
        Firma::Hmac => ("HS256", "ec"),
        Firma::Ninguna => ("none", "ec"),
    };
    let mut cabecera = json!({ "alg": alg, "typ": "JWT", "kid": kid });
    let mut datos = json!({
        "iss": i.emisor, "sub": dado.sub, "aud": CLIENTE, "nonce": dado.nonce,
        "iat": i.ahora, "exp": i.ahora + 300, "auth_time": i.ahora,
    });
    if let Some(cambio) = &i.cambio {
        cambio(&mut cabecera, &mut datos);
    }
    let mensaje = format!(
        "{}.{}",
        b64u(cabecera.to_string().as_bytes()),
        b64u(datos.to_string().as_bytes())
    );
    let firma = match i.firma {
        Firma::Es256 | Firma::Ajena => {
            let clave = if i.firma == Firma::Ajena { &f.ajena } else { &f.p256 };
            let s: p256::ecdsa::Signature = clave.sign(mensaje.as_bytes());
            s.to_bytes().to_vec()
        }
        Firma::Rs256 => {
            let mut s = vec![0; f.rsa.public_modulus_len()];
            f.rsa
                .sign(
                    &signature::RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    mensaje.as_bytes(),
                    &mut s,
                )
                .unwrap();
            s
        }
        Firma::Hmac => {
            let k = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, SECRETO.as_bytes());
            aws_lc_rs::hmac::sign(&k, mensaje.as_bytes()).as_ref().to_vec()
        }
        Firma::Ninguna => Vec::new(),
    };
    Json(json!({ "access_token": "x", "token_type": "Bearer", "id_token": format!("{mensaje}.{}", b64u(&firma)) }))
        .into_response()
}

impl Falso {
    /// Arranca el proveedor y da también el de la instancia, que apunta a él.
    async fn arrancar() -> (Arc<Falso>, Arc<Proveedor>) {
        let oyente = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let emisor = format!("http://{}/organizacion", oyente.local_addr().unwrap());
        let falso = Arc::new(Falso {
            p256: clave_p256(7),
            ajena: clave_p256(9),
            rsa: RsaKeyPair::generate(KeySize::Rsa2048).unwrap(),
            interior: Mutex::new(Interior {
                emisor: emisor.clone(),
                ahora: 0,
                firma: Firma::Es256,
                cambio: None,
                dados: HashMap::new(),
                en_el_cuerpo: false,
                otro_emisor: false,
            }),
        });
        let rutas = Router::new()
            .route("/organizacion/.well-known/openid-configuration", get(descubrimiento))
            .route("/organizacion/claves", get(claves))
            .route("/organizacion/token", post(token))
            .with_state(Arc::clone(&falso));
        tokio::spawn(async move { axum::serve(oyente, rutas).await.unwrap() });
        let proveedor = falso.proveedor();
        (falso, proveedor)
    }

    /// Un proveedor nuevo de la instancia, sin nada recordado.
    fn proveedor(&self) -> Arc<Proveedor> {
        let config = Oidc {
            emisor: self.interior.lock().unwrap().emisor.clone(),
            cliente: CLIENTE.into(),
            secreto_en: "VOTACIONES_OIDC_PRUEBAS".into(),
            nombre: "la cuenta de prueba".into(),
        };
        Arc::new(Proveedor::nuevo(&config, SECRETO.into(), &super::config().instancia.origen).unwrap())
    }

    fn con<T>(&self, f: impl FnOnce(&mut Interior) -> T) -> T {
        f(&mut self.interior.lock().unwrap())
    }

    /// Lo que hace el proveedor cuando `sub` entra en la dirección a la que lo
    /// manda la instancia: da la ruta de la vuelta, con su código.
    fn acepta(&self, ir: &str, sub: &str) -> String {
        let url = reqwest::Url::parse(ir).unwrap();
        let p = pares(url.query().unwrap());
        self.con(|i| {
            assert!(ir.starts_with(&format!("{}/entrar?tema=claro&", i.emisor)), "{ir}");
            assert_eq!(p["response_type"], "code");
            assert_eq!(p["scope"], "openid", "no se pide ni el nombre ni el correo");
            assert_eq!(p["client_id"], CLIENTE);
            assert_eq!(p["code_challenge_method"], "S256");
            assert!(p["redirect_uri"].ends_with(RUTA_VUELTA));
            let codigo = format!("codigo-{}", i.dados.len() + 1);
            i.dados.insert(
                codigo.clone(),
                Dado {
                    reto: p["code_challenge"].clone(),
                    nonce: p["nonce"].clone(),
                    vuelta: p["redirect_uri"].clone(),
                    sub: sub.into(),
                },
            );
            format!("{RUTA_VUELTA}?code={codigo}&state={}", p["state"])
        })
    }
}

/// El valor de la cookie del flujo de una respuesta.
fn cookie_del_flujo(cabeceras: &HeaderMap) -> String {
    let todas: Vec<&str> = cabeceras
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    let c = todas.iter().find(|c| c.starts_with(COOKIE_FLUJO)).unwrap();
    for atributo in ["Path=/", "HttpOnly", "Secure", "SameSite=Lax"] {
        assert!(c.contains(atributo), "{c}");
    }
    assert!(!c.contains("Domain"), "{c}");
    let valor = c.split_once('=').unwrap().1;
    valor.split(';').next().unwrap().to_string()
}

/// La sesión de passkey de alguien, para enlazar su cuenta.
#[derive(Clone, Copy)]
struct ConPasskey<'a> {
    cookie: &'a str,
    actor: &'a str,
}

/// El cuerpo con el que se enlaza: el órgano, el asunto y una aserción nueva
/// de la passkey del actor.
async fn cuerpo_del_enlace<A: Almacen + 'static>(p: &Prueba<A>, actor: &str) -> Value {
    let (_, _, reto) = p.pedir_con(None, None, "POST", "/v1/sesion/reto", None).await;
    let i = &p.config.instancia;
    let mut cuerpo = p
        .passkey_de(actor)
        .entrar(reto["nonce"].as_str().unwrap(), &i.origen, &i.rp_id);
    cuerpo["organo"] = json!(ORGANO);
    cuerpo["asunto"] = json!("A & B");
    cuerpo
}

/// Empieza a entrar o, con la sesión de una passkey, a enlazar: la dirección
/// del proveedor y la cookie del flujo.
async fn empezar<A: Almacen + 'static>(p: &Prueba<A>, enlaza: Option<ConPasskey<'_>>) -> (String, String) {
    let (ruta, cuerpo) = match enlaza {
        None => ("/v1/sesion/oidc", json!({ "organo": ORGANO, "asunto": "A & B" })),
        Some(s) => ("/v1/sesion/oidc/enlace", cuerpo_del_enlace(p, s.actor).await),
    };
    let sesion = enlaza.map(|s| s.cookie);
    let (codigo, cabeceras, r) = p.pedir_con(sesion, None, "POST", ruta, Some(&cuerpo)).await;
    assert_eq!(codigo, StatusCode::OK, "{r}");
    (r["ir"].as_str().unwrap().to_string(), cookie_del_flujo(&cabeceras))
}

/// La vuelta desde el proveedor: cómo acaba y la cookie de la sesión, si la hay.
async fn volver<A: Almacen + 'static>(p: &Prueba<A>, ruta: &str, flujo: Option<&str>) -> (String, Option<String>) {
    let mut peticion = Request::get(ruta);
    if let Some(c) = flujo {
        peticion = peticion.header(header::COOKIE, format!("otra=1; {COOKIE_FLUJO}={c}"));
    }
    let (codigo, cabeceras, _) = p.pedir_con_cabeceras(peticion.body(Body::empty()).unwrap()).await;
    assert_eq!(codigo, StatusCode::SEE_OTHER);
    assert_eq!(cabeceras[header::CACHE_CONTROL], "no-store");
    assert_eq!(cookie_del_flujo(&cabeceras), "", "la cookie del flujo se borra");
    let destino = cabeceras[header::LOCATION].to_str().unwrap();
    let (antes, fin) = destino.rsplit_once("oidc=").unwrap();
    if fin == "caducada" {
        assert_eq!(antes, "/firmar?");
    } else {
        assert_eq!(antes, format!("/firmar?organo={ORGANO}&asunto=A%20%26%20B&"));
    }
    (fin.to_string(), cookie_de(&cabeceras))
}

/// Un paso por el proveedor entero, como `sub`.
async fn pasar<A: Almacen + 'static>(
    p: &Prueba<A>,
    falso: &Falso,
    enlaza: Option<ConPasskey<'_>>,
    sub: &str,
) -> (String, Option<String>) {
    falso.con(|i| i.ahora = p.ahora());
    let (ir, flujo) = empezar(p, enlaza).await;
    assert_eq!(ir.contains("prompt=login&max_age=0"), enlaza.is_some(), "{ir}");
    volver(p, &falso.acepta(&ir, sub), Some(&flujo)).await
}

fn asunto(final_: &str) -> String {
    format!("/v1/organos/{ORGANO}/asuntos/{ASUNTO}/{final_}")
}

fn organo(final_: &str) -> String {
    format!("/v1/organos/{ORGANO}{final_}")
}

/// Un miembro y quien opera enlazan su cuenta y entran con ella: leen lo mismo
/// que con su passkey y envían actos firmados, y lo que no lleva firma pide la
/// passkey. El enlace se quita, se cambia y se pierde con la passkey.
pub async fn entrar_con_la_cuenta<A: Almacen + 'static>(almacen: A) {
    let (falso, proveedor) = Falso::arrancar().await;
    let p = Prueba::con_oidc(almacen, proveedor);

    // La página sabe, sin sesión, con qué se entra.
    let (codigo, _, r) = p.pedir_con(None, None, "GET", "/v1/sesion/metodos", None).await;
    assert_eq!(codigo, StatusCode::OK);
    assert_eq!(
        r,
        json!({ "passkey": true, "oidc": { "nombre": "la cuenta de prueba" } })
    );

    assert_eq!(p.abrir().await.0, StatusCode::CREATED);

    // Una cuenta que nadie ha enlazado no entra.
    assert_eq!(pasar(&p, &falso, None, "sub-m3").await, ("sin-enlazar".into(), None));

    // Sin sesión no se enlaza. M3 enlaza la suya tras entrar con su passkey.
    let cuerpo = json!({});
    let (codigo, _, _) = p
        .pedir_con(None, None, "POST", "/v1/sesion/oidc/enlace", Some(&cuerpo))
        .await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED);
    let con_passkey = p.entrar("M3").await.unwrap();
    let m3_passkey = ConPasskey {
        cookie: &con_passkey,
        actor: "M3",
    };
    // Con la sesión no basta: hay que usar la passkey, la misma, y una vez por
    // reto. Quien encuentra la sesión abierta no enlaza su propia cuenta.
    let m2 = cuerpo_del_enlace(&p, "M2").await;
    let mut otro_reto = cuerpo_del_enlace(&p, "M3").await;
    otro_reto["nonce"] = cuerpo_del_enlace(&p, "M3").await["nonce"].clone();
    let usado = cuerpo_del_enlace(&p, "M3").await;
    for (caso, cuerpo, codigo) in [
        ("sin aserción", &cuerpo, StatusCode::BAD_REQUEST),
        ("con otra passkey", &m2, StatusCode::FORBIDDEN),
        ("de otro reto", &otro_reto, StatusCode::UNAUTHORIZED),
        ("buena", &usado, StatusCode::OK),
        ("repetida", &usado, StatusCode::UNAUTHORIZED),
    ] {
        let (c, _, r) = p
            .pedir_con(Some(&con_passkey), None, "POST", "/v1/sesion/oidc/enlace", Some(cuerpo))
            .await;
        assert_eq!(c, codigo, "{caso}: {r}");
    }
    let (_, _, quien) = p.pedir_con(Some(&con_passkey), None, "GET", "/v1/sesion", None).await;
    assert_eq!(
        (&quien["metodo"], &quien["cuenta_enlazada"]),
        (&json!("passkey"), &json!(false))
    );
    // Enlazar no abre ninguna sesión.
    assert_eq!(
        pasar(&p, &falso, Some(m3_passkey), "sub-m3").await,
        ("enlazada".into(), None)
    );
    let (_, _, quien) = p.pedir_con(Some(&con_passkey), None, "GET", "/v1/sesion", None).await;
    assert_eq!(quien["cuenta_enlazada"], true);

    // Entra con la cuenta: es M3, y lee lo que M3.
    let (fin, cookie) = pasar(&p, &falso, None, "sub-m3").await;
    assert_eq!(fin, "entra");
    let m3 = cookie.unwrap();
    let (codigo, _, con_cuenta) = p.pedir_con(Some(&m3), None, "GET", "/v1/sesion", None).await;
    assert_eq!(codigo, StatusCode::OK);
    assert_eq!(con_cuenta["metodo"], "oidc");
    for campo in ["credencial", "organos", "libros", "operador", "cuenta_enlazada"] {
        assert_eq!(con_cuenta[campo], quien[campo], "{campo}");
    }
    for ruta in [
        organo(""),
        organo("/registro"),
        organo("/asuntos"),
        organo("/avisos"),
        organo("/libro"),
        asunto("exportacion"),
        asunto("reglas"),
    ] {
        let (con_la_cuenta, _, a) = p.pedir_con(Some(&m3), None, "GET", &ruta, None).await;
        let (con_la_passkey, _, b) = p.pedir_con(Some(&con_passkey), None, "GET", &ruta, None).await;
        assert_eq!((con_la_cuenta, a), (con_la_passkey, b), "{ruta}");
        assert_eq!(con_la_cuenta, StatusCode::OK, "{ruta}");
    }

    // Lo que no lleva firma pide la passkey, también a quien opera.
    let op_passkey = p.entrar(OPERADOR).await.unwrap();
    assert_eq!(
        pasar(
            &p,
            &falso,
            Some(ConPasskey {
                cookie: &op_passkey,
                actor: OPERADOR
            }),
            "sub-op"
        )
        .await
        .0,
        "enlazada"
    );
    let op = pasar(&p, &falso, None, "sub-op").await.1.unwrap();
    let (_, _, quien) = p.pedir_con(Some(&op), None, "GET", "/v1/sesion", None).await;
    assert_eq!(quien["operador"], true);
    let (codigo, _, _) = p.pedir_con(Some(&op), None, "GET", &asunto("exportacion"), None).await;
    assert_eq!(codigo, StatusCode::OK);
    let texto = json!({ "texto": "Propuesta de prueba." });
    for (cookie, metodo, ruta, cuerpo) in [
        (&m3, "PUT", organo("/avisos"), Some(&cuerpo)),
        (&m3, "DELETE", organo("/avisos"), None),
        (&m3, "POST", asunto("sesion/votacion"), Some(&cuerpo)),
        (&m3, "POST", asunto("sesion/cierre"), Some(&cuerpo)),
        (&m3, "POST", "/v1/sesion/oidc/enlace".into(), Some(&cuerpo)),
        (&m3, "DELETE", "/v1/sesion/oidc/enlace".into(), None),
        (&op, "POST", asunto("propuesta"), Some(&texto)),
        (&op, "POST", organo("/constitucion"), Some(&cuerpo)),
    ] {
        let (codigo, _, r) = p.pedir_con(Some(cookie), None, metodo, &ruta, cuerpo).await;
        assert_eq!(codigo, StatusCode::FORBIDDEN, "{metodo} {ruta}: {r}");
        assert!(
            r["error"].as_str().unwrap().contains("entrar con la passkey"),
            "{ruta}: {r}"
        );
    }

    // Un acto firmado sí entra con la cuenta: lo que vale es su firma.
    assert_eq!(p.post("propuesta", &texto).await.0, StatusCode::CREATED);
    p.a_las(HORA);
    let exp = p.exportacion().await;
    let entradas = exp["entradas"].as_array().unwrap();
    let acto = json!({
        "formato": "votaciones/v1/acto", "organo": ORGANO, "asunto": ASUNTO, "tipo": "oposicion",
        "apertura": hash_entrada(&entradas[0]["cabecera"]).unwrap(),
        "cabeza": hash_entrada(&entradas.last().unwrap()["cabecera"]).unwrap(),
        "miembro": "M3", "fecha": p.fecha(),
    });
    let instancia = &p.config.instancia;
    let firma = p.passkey("M3").firmar(&acto, &instancia.origen, &instancia.rp_id);
    let firmado = json!({ "acto": acto, "firma": firma });
    let (codigo, _, r) = p
        .pedir_con(Some(&m3), None, "POST", &asunto("actos"), Some(&firmado))
        .await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");

    // Nada de esto está en el registro.
    let todo = format!("{}{}", p.exportacion().await, p.registro_del_organo().await.unwrap());
    assert!(!todo.contains("sub-m3") && !todo.contains("oidc"), "{todo}");

    // Quitar el enlace corta la sesión de la cuenta, no la de la passkey.
    let (codigo, _, _) = p
        .pedir_con(Some(&con_passkey), None, "DELETE", "/v1/sesion/oidc/enlace", None)
        .await;
    assert_eq!(codigo, StatusCode::NO_CONTENT);
    let (codigo, _, _) = p.pedir_con(Some(&m3), None, "GET", "/v1/sesion", None).await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED);
    let (codigo, _, _) = p.pedir_con(Some(&con_passkey), None, "GET", "/v1/sesion", None).await;
    assert_eq!(codigo, StatusCode::OK);
    assert_eq!(pasar(&p, &falso, None, "sub-m3").await.0, "sin-enlazar");

    // Enlazar otra cuenta sustituye a la anterior, que deja de entrar.
    pasar(&p, &falso, Some(m3_passkey), "sub-m3").await;
    let vieja = pasar(&p, &falso, None, "sub-m3").await.1.unwrap();
    pasar(&p, &falso, Some(m3_passkey), "sub-m3-nueva").await;
    let (codigo, _, _) = p.pedir_con(Some(&vieja), None, "GET", "/v1/sesion", None).await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED);
    assert_eq!(pasar(&p, &falso, None, "sub-m3").await.0, "sin-enlazar");
    let m3 = pasar(&p, &falso, None, "sub-m3-nueva").await.1.unwrap();

    // M3 sustituye su passkey: la cuenta enlazada a la vieja deja de valer.
    let nueva = Passkey::nueva();
    let alta = p
        .acto_de_credencial("alta_credencial", "M3", nueva.credencial(), None)
        .await;
    let firmas = [
        p.firma_con("M3", &nueva, &alta),
        p.firma_con("M2", &p.passkey("M2"), &alta),
    ];
    assert_eq!(p.enviar_credencial("M2", &alta, &firmas).await.0, StatusCode::CREATED);
    let baja = p
        .acto_de_credencial(
            "baja_credencial",
            "M3",
            p.passkey("M3").credencial(),
            Some("sustitucion"),
        )
        .await;
    let firmas = [p.firma_con("M3", &nueva, &baja)];
    assert_eq!(limpiar_cuentas(&*p.estado).await, 0, "todavía valen las dos");
    assert_eq!(p.enviar_credencial("M2", &baja, &firmas).await.0, StatusCode::CREATED);
    // M1 da de alta otra con el id de la que era de M3 y otra clave: no es la
    // que enlazó M3, y no mantiene vivo su enlace.
    let mut otra = Passkey::nueva();
    otra.id = p.passkey("M3").id.clone();
    let alta = p
        .acto_de_credencial("alta_credencial", "M1", otra.credencial(), None)
        .await;
    let firmas = [
        p.firma_con("M1", &otra, &alta),
        p.firma_con("M2", &p.passkey("M2"), &alta),
    ];
    assert_eq!(p.enviar_credencial("M2", &alta, &firmas).await.0, StatusCode::CREATED);
    for ruta in [organo(""), asunto("exportacion")] {
        let (codigo, _, _) = p.pedir_con(Some(&m3), None, "GET", &ruta, None).await;
        assert_eq!(codigo, StatusCode::FORBIDDEN, "{ruta}");
    }
    assert_eq!(pasar(&p, &falso, None, "sub-m3-nueva").await.0, "sin-enlazar");
    // Tampoco se enlaza con una sesión de la passkey vieja, ni usándola.
    let cuerpo = cuerpo_del_enlace(&p, "M3").await;
    let (codigo, _, _) = p
        .pedir_con(
            Some(&con_passkey),
            None,
            "POST",
            "/v1/sesion/oidc/enlace",
            Some(&cuerpo),
        )
        .await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED);
    // La tarea borra ese enlace, y deja el de quien opera.
    assert_eq!(limpiar_cuentas(&*p.estado).await, 1);
    assert_eq!(p.estado.almacen.credenciales_enlazadas().await.unwrap().len(), 1);

    // La sesión de la cuenta dura lo mismo que la otra.
    p.a_las(HORA + sesion::SESION_SEGUNDOS + 1);
    let (codigo, _, _) = p.pedir_con(Some(&op), None, "GET", "/v1/sesion", None).await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED);
}

/// Lo que no entra: un token que no vale, una vuelta que no es de este
/// navegador y un proveedor que no responde como debe.
pub async fn vueltas_que_no_valen<A: Almacen + 'static>(almacen: A) {
    let (falso, proveedor) = Falso::arrancar().await;
    let p = Prueba::con_oidc(almacen, proveedor);
    let ahora = p.ahora();
    p.constituir_antes_de_t0().await;
    p.a_las(0);
    let m1 = p.entrar("M1").await.unwrap();
    let m1 = ConPasskey {
        cookie: &m1,
        actor: "M1",
    };
    // Al enlazar, el proveedor tiene que haber identificado a la persona ahora.
    let hace_rato = ahora - 61;
    for cambio in [Value::Null, json!(hace_rato)] {
        falso.con(|i| i.cambio = Some(Box::new(move |_, d| d["auth_time"] = cambio.clone())));
        assert_eq!(pasar(&p, &falso, Some(m1), "sub-m1").await.0, "fallo");
    }
    falso.con(|i| i.cambio = None);
    assert_eq!(pasar(&p, &falso, Some(m1), "sub-m1").await.0, "enlazada");
    let entra = |fin: &(String, Option<String>)| fin.0 == "entra" && fin.1.is_some();
    let falla = ("fallo".to_string(), None);

    // Las firmas que valen, y las que no.
    for (firma, vale) in [
        (Firma::Es256, true),
        (Firma::Rs256, true),
        (Firma::Ajena, false),
        (Firma::Hmac, false),
        (Firma::Ninguna, false),
    ] {
        falso.con(|i| i.firma = firma);
        let fin = pasar(&p, &falso, None, "sub-m1").await;
        assert_eq!(entra(&fin), vale, "{fin:?}");
        assert!(vale || fin == falla, "{fin:?}");
    }
    falso.con(|i| i.firma = Firma::Es256);

    // Los datos del token.
    let casos: Vec<(&str, bool, Cambio)> = vec![
        (
            "otro emisor",
            false,
            Box::new(|_, d| d["iss"] = json!("https://otro.example")),
        ),
        ("emisor en lista", false, Box::new(|_, d| d["iss"] = json!([d["iss"]]))),
        ("otro cliente", false, Box::new(|_, d| d["aud"] = json!("otro"))),
        ("sin aud", false, Box::new(|_, d| d["aud"] = Value::Null)),
        ("en lista", true, Box::new(|_, d| d["aud"] = json!([CLIENTE]))),
        (
            "para varios",
            false,
            Box::new(|_, d| d["aud"] = json!([CLIENTE, "otro"])),
        ),
        (
            "para varios, dado a este",
            true,
            Box::new(|_, d| {
                d["aud"] = json!([CLIENTE, "otro"]);
                d["azp"] = json!(CLIENTE);
            }),
        ),
        ("dado a otro", false, Box::new(|_, d| d["azp"] = json!("otro"))),
        ("otro nonce", false, Box::new(|_, d| d["nonce"] = json!("otro"))),
        ("sin nonce", false, Box::new(|_, d| d["nonce"] = Value::Null)),
        ("caducado", false, Box::new(move |_, d| d["exp"] = json!(ahora - 61))),
        (
            "dentro de la holgura",
            true,
            Box::new(move |_, d| d["exp"] = json!(ahora - 30)),
        ),
        ("sin caducidad", false, Box::new(|_, d| d["exp"] = Value::Null)),
        ("del futuro", false, Box::new(move |_, d| d["iat"] = json!(ahora + 61))),
        ("todavía no", false, Box::new(move |_, d| d["nbf"] = json!(ahora + 61))),
        ("sin sub", false, Box::new(|_, d| d["sub"] = json!(""))),
        (
            "sin kid",
            true,
            Box::new(|c, _| {
                c.as_object_mut().unwrap().remove("kid");
            }),
        ),
        ("kid desconocido", false, Box::new(|c, _| c["kid"] = json!("otra"))),
        ("clave de cifrar", false, Box::new(|c, _| c["kid"] = json!("de cifrar"))),
        ("clave de otro tipo", false, Box::new(|c, _| c["kid"] = json!("rsa"))),
        ("extensión crítica", false, Box::new(|c, _| c["crit"] = json!(["algo"]))),
    ];
    for (caso, vale, cambio) in casos {
        falso.con(|i| i.cambio = Some(cambio));
        let fin = pasar(&p, &falso, None, "sub-m1").await;
        assert_eq!(entra(&fin), vale, "{caso}: {fin:?}");
        assert!(vale || fin == falla, "{caso}: {fin:?}");
    }
    falso.con(|i| i.cambio = None);

    // La vuelta es de este navegador: el state, la cookie y su sello.
    let (ir, flujo) = empezar(&p, None).await;
    let vuelta = falso.acepta(&ir, "sub-m1");
    let (_, otro_flujo) = empezar(&p, None).await;
    assert_eq!(volver(&p, &vuelta, Some(&otro_flujo)).await, falla);
    assert_eq!(volver(&p, &vuelta, None).await, ("caducada".into(), None));
    let (datos, sello) = flujo.split_once('.').unwrap();
    let mut cambiados: Value = serde_json::from_slice(&votaciones_registro::formato::de_b64u(datos).unwrap()).unwrap();
    let m2 = p.passkey("M2").credencial();
    cambiados["enlaza"] = json!(format!(
        "{}.{}",
        m2["id"].as_str().unwrap(),
        m2["clave_publica"].as_str().unwrap()
    ));
    let falsa = format!("{}.{sello}", b64u(cambiados.to_string().as_bytes()));
    assert_eq!(volver(&p, &vuelta, Some(&falsa)).await, ("caducada".into(), None));
    // Lo que falló no gastó el código: con la cookie buena entra, y solo una vez.
    assert!(entra(&volver(&p, &vuelta, Some(&flujo)).await));
    assert_eq!(volver(&p, &vuelta, Some(&flujo)).await, falla);

    // A los cinco minutos ya no vale.
    let (ir, flujo) = empezar(&p, None).await;
    let vuelta = falso.acepta(&ir, "sub-m1");
    p.a_las(FLUJO_SEGUNDOS);
    assert_eq!(volver(&p, &vuelta, Some(&flujo)).await, ("caducada".into(), None));
    p.a_las(0);

    // El proveedor dice que no, o que es otro.
    let (ir, flujo) = empezar(&p, None).await;
    let estado = pares(reqwest::Url::parse(&ir).unwrap().query().unwrap())["state"].clone();
    for (resto, fin) in [
        ("error=access_denied", "cancelada"),
        ("error=server_error", "fallo"),
        ("error=%0Afalso", "fallo"),
        ("code=x&iss=https://otro.example", "fallo"),
        ("code=x", "fallo"),
        ("", "fallo"),
    ] {
        let ruta = format!("{RUTA_VUELTA}?state={estado}&{resto}");
        assert_eq!(volver(&p, &ruta, Some(&flujo)).await, (fin.into(), None), "{resto}");
    }

    // Desde otro sitio no se empieza.
    let (codigo, _, _) = p
        .pedir_con(
            None,
            Some("https://otro.example"),
            "POST",
            "/v1/sesion/oidc",
            Some(&json!({})),
        )
        .await;
    assert_eq!(codigo, StatusCode::FORBIDDEN);

    // El secreto en el cuerpo, si el proveedor solo lo admite así.
    falso.con(|i| i.en_el_cuerpo = true);
    let q = Prueba::con_oidc(super::Directorio::nuevo().sqlite(), falso.proveedor());
    assert_eq!(pasar(&q, &falso, None, "sub-m1").await.0, "sin-enlazar");
    // Un descubrimiento de otro emisor no vale, y el fallo se recuerda un poco:
    // no se vuelve a preguntar en cada petición.
    falso.con(|i| i.otro_emisor = true);
    let q = Prueba::con_oidc(super::Directorio::nuevo().sqlite(), falso.proveedor());
    for otro in [true, false] {
        falso.con(|i| i.otro_emisor = otro);
        let (c, _, r) = q
            .pedir_con(None, None, "POST", "/v1/sesion/oidc", Some(&json!({})))
            .await;
        assert_eq!(c, StatusCode::BAD_GATEWAY, "{r}");
    }

    // Sin configurar, la instancia no tiene nada de esto.
    let q = Prueba::nueva(super::Directorio::nuevo().sqlite());
    let (_, _, r) = q.pedir_con(None, None, "GET", "/v1/sesion/metodos", None).await;
    assert_eq!(r["oidc"], Value::Null);
    for (metodo, ruta) in [("POST", "/v1/sesion/oidc"), ("GET", RUTA_VUELTA)] {
        let (codigo, _, _) = q.pedir_con(None, None, metodo, ruta, Some(&json!({}))).await;
        assert_eq!(codigo, StatusCode::NOT_FOUND, "{ruta}");
    }
}
