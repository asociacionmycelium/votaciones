//! Un asunto de prueba de principio a fin por la API (D27, #11): un
//! procedimiento escrito con tres miembros que firman con passkey. La capa abre
//! la votación, la cierra, escribe el acta y sella cada fase según el
//! calendario, con un reloj de prueba. La exportación y el acta pasan el
//! verificador. Datos inventados.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use votaciones_registro::formato::{hash_entrada, sha256_hex};
use votaciones_registro::{Informe, verificar};
use votaciones_reglas::{fecha_rfc3339, fecha_unix};
use votaciones_servidor::Almacen;
use votaciones_servidor::api::{Estado, avanzar_todos, rutas};

use super::config;
use super::passkey::Passkey;

const ORGANO: &str = "junta_de_prueba";
const ASUNTO: &str = "A-7";
const DIA: i64 = 86_400;
const HORA: i64 = 3_600;

/// Una instancia de prueba con su reloj y los tres miembros de la junta.
pub struct Prueba<A> {
    pub estado: Arc<Estado<A>>,
    reloj: Arc<AtomicI64>,
    pub t0: i64,
    miembros: Vec<(&'static str, &'static str, Passkey)>,
}

impl<A: Almacen + 'static> Prueba<A> {
    pub fn nueva(almacen: A) -> Prueba<A> {
        let t0 = fecha_unix("2026-03-02T09:00:00Z").unwrap();
        let reloj = Arc::new(AtomicI64::new(t0));
        let mut estado = Estado::new(almacen, config());
        let r = Arc::clone(&reloj);
        estado.reloj = Arc::new(move || Ok(r.load(Ordering::SeqCst)));
        Prueba {
            estado: Arc::new(estado),
            reloj,
            t0,
            miembros: vec![
                ("M1", "presidencia", Passkey::nueva()),
                ("M2", "secretaria", Passkey::nueva()),
                ("M3", "tesoreria", Passkey::nueva()),
            ],
        }
    }

    pub fn a_las(&self, segundos_desde_t0: i64) {
        self.reloj.store(self.t0 + segundos_desde_t0, Ordering::SeqCst);
    }

    fn fecha(&self) -> String {
        fecha_rfc3339(self.reloj.load(Ordering::SeqCst)).unwrap()
    }

    fn ruta(&self, final_: &str) -> String {
        format!("/v1/organos/{ORGANO}/asuntos/{ASUNTO}/{final_}")
    }

    pub async fn pedir(&self, peticion: Request<Body>) -> (StatusCode, Vec<u8>) {
        let respuesta = rutas(Arc::clone(&self.estado)).oneshot(peticion).await.unwrap();
        let codigo = respuesta.status();
        let bytes = respuesta.into_body().collect().await.unwrap().to_bytes();
        (codigo, bytes.to_vec())
    }

    pub async fn post(&self, final_: &str, cuerpo: &Value) -> (StatusCode, Value) {
        let peticion = Request::post(self.ruta(final_))
            .header("content-type", "application/json")
            .body(Body::from(cuerpo.to_string()))
            .unwrap();
        let (codigo, bytes) = self.pedir(peticion).await;
        (codigo, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    pub async fn exportacion(&self) -> Value {
        let (codigo, bytes) = self
            .pedir(Request::get(self.ruta("exportacion")).body(Body::empty()).unwrap())
            .await;
        assert_eq!(codigo, StatusCode::OK);
        serde_json::from_slice(&bytes).unwrap()
    }

    pub async fn acta(&self) -> (StatusCode, Vec<u8>) {
        self.pedir(Request::get(self.ruta("acta")).body(Body::empty()).unwrap())
            .await
    }

    /// Las cabeceras de la exportación, por tipo.
    pub async fn tipos(&self) -> Vec<String> {
        self.exportacion().await["entradas"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["cabecera"]["tipo"].as_str().unwrap().to_string())
            .collect()
    }

    fn passkey(&self, miembro: &str) -> &Passkey {
        &self.miembros.iter().find(|(m, _, _)| *m == miembro).unwrap().2
    }

    fn firmado(&self, acto: Value) -> Value {
        let miembro = acto["miembro"].as_str().unwrap();
        let instancia = &self.estado.config.instancia;
        let firma = self.passkey(miembro).firmar(&acto, &instancia.origen, &instancia.rp_id);
        json!({ "acto": acto, "firma": firma })
    }

    /// Abre el asunto por escrito: M1 firma la apertura.
    pub async fn abrir(&self) -> (StatusCode, Value) {
        let org = self.estado.config.organos.iter().find(|o| o.id == ORGANO).unwrap();
        let instancia = &self.estado.config.instancia;
        let censo: Vec<Value> = self
            .miembros
            .iter()
            .map(
                |(m, cargo, p)| json!({ "miembro": m, "cargo": cargo, "voto": true, "credenciales": [p.credencial()] }),
            )
            .collect();
        let acto = json!({
            "formato": "votaciones/v1/acto",
            "organo": ORGANO, "asunto": ASUNTO, "tipo": "apertura",
            "miembro": "M1", "fecha": self.fecha(),
            "asunto_detalle": { "tipo_de_asunto": "acuerdo", "titulo": "Comprar sillas para la sala de reuniones (prueba)" },
            "modalidad": "procedimiento_escrito",
            "calendario": {
                "deliberacion_hasta": fecha_rfc3339(self.t0 + 3 * DIA).unwrap(),
                "votacion_hasta": fecha_rfc3339(self.t0 + 5 * DIA).unwrap(),
            },
            "reglas": { "fichero": org.fichero_reglas, "sha256": sha256_hex(org.yaml.as_bytes()), "version_esquema": 1 },
            "instancia": { "origen": instancia.origen, "rp_id": instancia.rp_id },
            "deliberacion": { "herramienta": "manual", "hilo": null },
            "censo": censo,
        });
        self.post("actos", &self.firmado(acto)).await
    }

    /// Un acto de un miembro sobre el asunto, con la cabeza que ve ahora.
    pub async fn acto(&self, tipo: &str, miembro: &str, campos: Value) -> (StatusCode, Value) {
        let exp = self.exportacion().await;
        let entradas = exp["entradas"].as_array().unwrap();
        let apertura = hash_entrada(&entradas[0]["cabecera"]).unwrap();
        let cabeza = hash_entrada(&entradas.last().unwrap()["cabecera"]).unwrap();
        let mut acto = json!({
            "formato": "votaciones/v1/acto",
            "organo": ORGANO, "asunto": ASUNTO, "tipo": tipo,
            "apertura": apertura, "cabeza": cabeza,
            "miembro": miembro, "fecha": self.fecha(),
        });
        for (k, v) in campos.as_object().unwrap() {
            acto[k] = v.clone();
        }
        self.post("actos", &self.firmado(acto)).await
    }

    /// El voto de un miembro en la última ronda abierta.
    pub async fn votar(&self, miembro: &str, opcion: &str) -> (StatusCode, Value) {
        let exp = self.exportacion().await;
        let votacion = exp["entradas"]
            .as_array()
            .unwrap()
            .iter()
            .rfind(|e| e["cabecera"]["tipo"] == "apertura_votacion")
            .unwrap()["contenido"]
            .clone();
        self.acto(
            "voto",
            miembro,
            json!({ "ronda": votacion["ronda"], "sha256_texto": votacion["sha256_texto"], "opcion": opcion }),
        )
        .await
    }

    pub fn verificar(&self, exportacion: &Value, acta: Option<&[u8]>) -> Informe {
        verificar(
            &serde_json::to_vec(exportacion).unwrap(),
            acta,
            &self.estado.config.confianza,
        )
    }

    pub async fn avanzar(&self) -> usize {
        avanzar_todos(&self.estado).await
    }
}

/// Lo que se espera de un informe del verificador: sin fallos, y solo los
/// avisos de los sellos sin prueba y de ES256 en cuestión (D21).
fn sin_fallos(informe: &Informe) {
    assert!(informe.fallos.is_empty(), "fallos: {:#?}", informe.fallos);
    for a in &informe.avisos {
        assert!(
            (a.starts_with("sello ") && a.contains("sin prueba")) || a.contains("algoritmo en cuestión"),
            "aviso inesperado: {a}"
        );
    }
}

fn tiene(informe: &Informe, texto: &str) {
    assert!(
        informe.ok.iter().any(|o| o.contains(texto)),
        "falta «{texto}»: {:#?}",
        informe.ok
    );
}

/// El procedimiento escrito entero: apertura, propuesta, votación, cierre,
/// acta, sus firmas y los sellos.
pub async fn extremo_a_extremo<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);

    let (codigo, cuerpo) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    // La capa sella la apertura en cuanto entra.
    let exp = p.exportacion().await;
    assert_eq!(exp["sellos"][0]["fase"], "apertura");

    p.a_las(5 * 60);
    let texto = "Se acuerda comprar seis sillas para la sala de reuniones, por un máximo de 600 euros.";
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": texto })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // Antes de que termine la deliberación, la capa no hace nada.
    p.a_las(DIA);
    assert_eq!(p.avanzar().await, 0);
    let (codigo, _) = p.votar_sin_votacion().await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY);

    // En deliberacion_hasta abre la votación sobre la última versión y la sella.
    p.a_las(3 * DIA);
    assert_eq!(p.avanzar().await, 2);
    assert_eq!(p.avanzar().await, 0, "avanzar dos veces no escribe dos veces");
    let exp = p.exportacion().await;
    let votacion = &exp["entradas"][2]["contenido"];
    assert_eq!(votacion["ronda"], 1);
    assert_eq!(votacion["version"], "v1");
    assert_eq!(votacion["sha256_texto"], sha256_hex(texto.as_bytes()));
    assert_eq!(votacion["hasta"], fecha_rfc3339(p.t0 + 5 * DIA).unwrap());

    for (miembro, opcion, cuando) in [
        ("M1", "a_favor", 3 * DIA + 2 * HORA),
        ("M2", "a_favor", 4 * DIA),
        ("M3", "en_contra", 4 * DIA + 5 * HORA),
    ] {
        p.a_las(cuando);
        let (codigo, cuerpo) = p.votar(miembro, opcion).await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }

    // Todavía no hay acta.
    let (codigo, _) = p.acta().await;
    assert_eq!(codigo, StatusCode::NOT_FOUND);

    // En votacion_hasta: el cierre con el resultado del motor, su sello y el acta.
    p.a_las(5 * DIA);
    assert_eq!(p.avanzar().await, 3);
    assert_eq!(p.avanzar().await, 0);
    let exp = p.exportacion().await;
    let cierre = &exp["entradas"][6]["contenido"];
    assert_eq!(exp["entradas"][6]["cabecera"]["tipo"], "cierre");
    assert_eq!(
        cierre["recuento"],
        json!({ "a_favor": 2, "en_contra": 1, "abstencion": 0 })
    );
    assert_eq!(cierre["resultado"], "adoptado");

    // Un voto después del cierre no entra.
    p.a_las(5 * DIA + HORA);
    let (codigo, _) = p.votar("M3", "a_favor").await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY);

    let (codigo, acta) = p.acta().await;
    assert_eq!(codigo, StatusCode::OK);
    let texto_acta = String::from_utf8(acta.clone()).unwrap();
    assert!(texto_acta.contains("M3, tesoreria: en contra"), "{texto_acta}");
    assert!(texto_acta.contains("Resultado: acuerdo adoptado"), "{texto_acta}");
    let sha_acta = sha256_hex(&acta);

    // Quien levanta y quien visa firman el acta; con la segunda firma, la
    // capa sella el acta visada.
    for (miembro, papel, cuando) in [
        ("M2", "levanta", 5 * DIA + 2 * HORA),
        ("M1", "visa", 5 * DIA + 3 * HORA),
    ] {
        p.a_las(cuando);
        let (codigo, cuerpo) = p
            .acto(
                "firma_acta",
                miembro,
                json!({ "sha256_acta": sha_acta, "papel": papel }),
            )
            .await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }

    let exp = p.exportacion().await;
    assert_eq!(
        p.tipos().await,
        [
            "apertura",
            "version_propuesta",
            "apertura_votacion",
            "voto",
            "voto",
            "voto",
            "cierre",
            "acta",
            "firma_acta",
            "firma_acta"
        ]
    );
    let fases: Vec<&str> = exp["sellos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["fase"].as_str().unwrap())
        .collect();
    assert_eq!(fases, ["apertura", "apertura_votacion", "cierre", "acta_visada"]);

    let informe = p.verificar(&exp, Some(&acta));
    sin_fallos(&informe);
    tiene(
        &informe,
        "cierre 6: nivel 2: el resultado «adoptado» es el que dan las reglas",
    );
    tiene(&informe, "acta: coincide con el registro y con el sello del cierre");
    tiene(&informe, "acta firmada: levanta, visa");
    tiene(&informe, "sello acta_visada");
    tiene(&informe, "nivel 2: plazos del procedimiento escrito");
    // La tarea de avance encuentra el asunto.
    assert_eq!(p.estado.almacen.asuntos(ORGANO).await.unwrap(), [ASUNTO]);
}

/// Un empate manda repetir: la capa cierra la ronda 1 y abre la 2 con el
/// plazo mínimo de votación de las reglas.
pub async fn empate_repite_la_votacion<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    p.a_las(HORA);
    let (codigo, _) = p.post("propuesta", &json!({ "texto": "Propuesta de prueba." })).await;
    assert_eq!(codigo, StatusCode::CREATED);
    p.a_las(3 * DIA);
    p.avanzar().await;
    for (miembro, opcion) in [("M1", "a_favor"), ("M2", "en_contra"), ("M3", "abstencion")] {
        p.a_las(4 * DIA);
        assert_eq!(p.votar(miembro, opcion).await.0, StatusCode::CREATED);
    }
    p.a_las(5 * DIA);
    // El cierre que manda repetir, su sello, la apertura de la ronda 2 y su sello.
    assert_eq!(p.avanzar().await, 4);
    let exp = p.exportacion().await;
    let entradas = exp["entradas"].as_array().unwrap();
    let cierre = entradas.iter().find(|e| e["cabecera"]["tipo"] == "cierre").unwrap();
    assert_eq!(cierre["contenido"]["resultado"], "repetir");
    let ronda2 = entradas.last().unwrap();
    assert_eq!(ronda2["cabecera"]["tipo"], "apertura_votacion");
    assert_eq!(ronda2["contenido"]["ronda"], 2);
    assert_eq!(ronda2["contenido"]["hasta"], fecha_rfc3339(p.t0 + 7 * DIA).unwrap());
    sin_fallos(&p.verificar(&exp, None));
}

impl<A: Almacen + 'static> Prueba<A> {
    /// Un voto cuando todavía no hay ninguna votación abierta.
    async fn votar_sin_votacion(&self) -> (StatusCode, Value) {
        self.acto(
            "voto",
            "M1",
            json!({ "ronda": 1, "sha256_texto": sha256_hex(b"x"), "opcion": "a_favor" }),
        )
        .await
    }
}

/// La capa avanza cada cierto tiempo, así que abre la votación un poco
/// después de `deliberacion_hasta`. El plazo de votación no baja del mínimo
/// de las reglas: termina en `votacion_hasta` o, si es más tarde, al cumplirse
/// ese mínimo desde la apertura.
pub async fn la_votacion_abre_tarde<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    p.a_las(HORA);
    assert_eq!(
        p.post("propuesta", &json!({ "texto": "Propuesta de prueba." })).await.0,
        StatusCode::CREATED
    );
    p.a_las(3 * DIA + 30);
    let escritos = p.avanzar().await;
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, None);
    assert_eq!(escritos, 2, "{:#?}", informe.fallos);
    sin_fallos(&informe);
    let votacion = exp["entradas"].as_array().unwrap().last().unwrap();
    assert_eq!(
        votacion["contenido"]["hasta"],
        fecha_rfc3339(p.t0 + 5 * DIA + 30).unwrap()
    );
}

/// Si el calendario da menos deliberación que el mínimo de las reglas, desde
/// la fecha de la apertura en el registro, la capa espera a ese mínimo.
pub async fn la_deliberacion_dura_el_minimo<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    // La apertura llega una hora después de la fecha con la que se calculó su calendario.
    p.a_las(HORA);
    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    p.a_las(2 * HORA);
    assert_eq!(
        p.post("propuesta", &json!({ "texto": "Propuesta de prueba." })).await.0,
        StatusCode::CREATED
    );
    p.a_las(3 * DIA);
    assert_eq!(p.avanzar().await, 0);
    p.a_las(3 * DIA + HORA);
    assert_eq!(p.avanzar().await, 2);
    sin_fallos(&p.verificar(&p.exportacion().await, None));
}
