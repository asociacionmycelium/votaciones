//! Los avisos por correo (D65), por la API y con un cartero falso en memoria:
//! qué sale, a quién y cuándo. Las direcciones son inventadas (`.example`) y
//! nada sale a la red.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use serde_json::{Value, json};
use votaciones_servidor::Almacen;
use votaciones_servidor::avisos::{
    CADUCA, Cartero, Envio, Fallo, Mensaje, REINTENTO, encolar_avisos, enviar_avisos, limpiar_direcciones,
};

use super::cliente::{ASUNTO, OPERADOR, ORGANO};
use super::extremo::Prueba;
use super::passkey::Passkey;

const DIA: i64 = 86_400;
const HORA: i64 = 3_600;
const TITULO_DE_PRUEBA: &str = "avisos activados";

/// Un cartero que guarda lo que le dan, o que falla como se le diga.
#[derive(Clone, Default)]
pub struct Buzon {
    llegados: Arc<Mutex<Vec<(String, Mensaje)>>>,
    falla: Arc<Mutex<Option<Fallo>>>,
}

impl Cartero for Buzon {
    fn enviar<'a>(&'a self, para: &'a str, mensaje: &'a Mensaje) -> Envio<'a> {
        Box::pin(async move {
            if let Some(f) = self.falla.lock().unwrap().clone() {
                return Err(f);
            }
            self.llegados.lock().unwrap().push((para.to_string(), mensaje.clone()));
            Ok(())
        })
    }
}

impl Buzon {
    /// Saca lo que ha llegado: a quién y el final del título, en orden.
    fn vaciar(&self) -> Vec<(String, String)> {
        let mut todo: Vec<_> = std::mem::take(&mut *self.llegados.lock().unwrap())
            .into_iter()
            .map(|(para, m)| {
                let (_, titulo) = m.titulo.rsplit_once(": ").unwrap();
                (para.split('@').next().unwrap().to_string(), titulo.to_string())
            })
            .collect();
        todo.sort();
        todo
    }

    fn fallar(&self, codigo: Option<u16>) {
        *self.falla.lock().unwrap() = Some(Fallo {
            codigo,
            causa: "fallo de prueba",
        });
    }

    fn arreglar(&self) {
        *self.falla.lock().unwrap() = None;
    }
}

pub fn a(quien: &[&str], titulo: &str) -> Vec<(String, String)> {
    quien.iter().map(|q| (q.to_string(), titulo.to_string())).collect()
}

fn direccion_de(miembro: &str) -> Value {
    json!({ "direccion": format!("{}@correo.example", miembro.to_lowercase()) })
}

pub async fn poner<A: Almacen + 'static>(p: &Prueba<A>, miembro: &str) {
    let (codigo, r) = p
        .al_organo_como(miembro, "PUT", "avisos", Some(&direccion_de(miembro)))
        .await;
    assert_eq!(codigo, StatusCode::OK, "{r}");
}

/// Una vuelta de la tarea de los avisos. Devuelve lo que ha llegado.
pub async fn vuelta<A: Almacen + 'static>(p: &Prueba<A>, buzon: &Buzon) -> Vec<(String, String)> {
    encolar_avisos(&p.estado).await;
    enviar_avisos(&p.estado).await;
    buzon.vaciar()
}

/// Un órgano constituido, con las direcciones de estos miembros ya probadas.
async fn con_direcciones<A: Almacen + 'static>(almacen: A, miembros: &[&str]) -> (Prueba<A>, Buzon) {
    let buzon = Buzon::default();
    let p = Prueba::con_cartero(almacen, Arc::new(buzon.clone()));
    p.constituir_antes_de_t0().await;
    for m in miembros {
        poner(&p, m).await;
    }
    let esperado: Vec<String> = miembros.iter().map(|m| m.to_lowercase()).collect();
    let esperado: Vec<&str> = esperado.iter().map(String::as_str).collect();
    assert_eq!(vuelta(&p, &buzon).await, a(&esperado, TITULO_DE_PRUEBA));
    (p, buzon)
}

/// Un asunto por escrito de la apertura al acta: un correo por miembro con
/// dirección y por momento, y ninguno lleva el título, el texto ni un seudónimo.
pub async fn avisos_de_un_asunto<A: Almacen + 'static>(almacen: A) {
    let (p, buzon) = con_direcciones(almacen, &["M1", "M2"]).await;
    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    assert_eq!(vuelta(&p, &buzon).await, a(&["m1", "m2"], "asunto abierto"));
    assert_eq!(vuelta(&p, &buzon).await, [], "cada aviso sale una vez");

    p.a_las(5 * 60);
    let texto = "Se acuerda comprar seis sillas para la sala de reuniones.";
    assert_eq!(
        p.post("propuesta", &json!({ "texto": texto })).await.0,
        StatusCode::CREATED
    );
    assert_eq!(vuelta(&p, &buzon).await, [], "la propuesta no pide nada todavía");

    p.a_las(3 * DIA);
    p.avanzar().await;
    encolar_avisos(&p.estado).await;
    enviar_avisos(&p.estado).await;
    let apertura = p.exportacion().await["entradas"][0]["contenido"]["acto"].clone();
    for (_, m) in buzon.llegados.lock().unwrap().iter() {
        assert!(
            m.cuerpo.contains("Se vota hasta: 2026-03-07 09:00 (UTC)."),
            "{}",
            m.cuerpo
        );
        assert!(
            m.cuerpo.contains(&format!("/firmar?organo={ORGANO}&asunto={ASUNTO}\n")),
            "{}",
            m.cuerpo
        );
        for ajeno in [
            apertura["asunto_detalle"]["titulo"].as_str().unwrap(),
            texto,
            "M1",
            "M2",
            "M3",
        ] {
            assert!(!m.cuerpo.contains(ajeno) && !m.titulo.contains(ajeno), "{ajeno}: {m:?}");
        }
    }
    assert_eq!(buzon.vaciar(), a(&["m1", "m2"], "votación abierta"));

    super::extremo::votar_y_cerrar(&p).await;
    let mut esperado = a(&["m1", "m2"], "acta lista");
    esperado.extend(a(&["m1", "m2"], "asunto terminado"));
    esperado.sort();
    assert_eq!(vuelta(&p, &buzon).await, esperado);

    // La dirección no está en ninguna exportación.
    let registro = p.registro_del_organo().await.unwrap().to_string();
    let exportacion = p.exportacion().await.to_string();
    assert!(!registro.contains("correo.example") && !exportacion.contains("correo.example"));
}

/// Lo que pasa justo después de poner la primera dirección del órgano, antes
/// de que la tarea de los avisos dé una vuelta, también se avisa.
pub async fn avisos_desde_la_primera_direccion<A: Almacen + 'static>(almacen: A) {
    let buzon = Buzon::default();
    let p = Prueba::con_cartero(almacen, Arc::new(buzon.clone()));
    p.constituir_antes_de_t0().await;
    // Sin ninguna dirección, la tarea no apunta nada.
    assert_eq!(encolar_avisos(&p.estado).await, 0);
    assert!(p.estado.almacen.cursores_de_avisos(ORGANO).await.unwrap().is_empty());
    poner(&p, "M1").await;
    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    let mut esperado = a(&["m1"], "asunto abierto");
    esperado.extend(a(&["m1"], TITULO_DE_PRUEBA));
    assert_eq!(vuelta(&p, &buzon).await, esperado);
}

/// La ruta de cada miembro: solo ve y cambia su dirección, y ve quién no
/// tiene. Al cambiarla, la anterior lo sabe.
pub async fn direccion_de_cada_miembro<A: Almacen + 'static>(almacen: A) {
    let (p, buzon) = con_direcciones(almacen, &["M1"]).await;
    let (codigo, r) = p.al_organo_como("M1", "GET", "avisos", None).await;
    assert_eq!(codigo, StatusCode::OK);
    assert_eq!(
        r,
        json!({ "activos": true, "direccion": "m1@correo.example", "sin_direccion": ["M2", "M3"] })
    );
    let (_, r) = p.al_organo_como("M2", "GET", "avisos", None).await;
    assert_eq!(r["direccion"], Value::Null);
    assert!(!r.to_string().contains("m1@"), "{r}");
    // Quien opera no es miembro: ni la ve ni la pone.
    for metodo in ["GET", "PUT", "DELETE"] {
        let cuerpo = (metodo == "PUT").then(|| direccion_de("X"));
        let (codigo, r) = p.al_organo_como(OPERADOR, metodo, "avisos", cuerpo.as_ref()).await;
        assert_eq!(codigo, StatusCode::FORBIDDEN, "{metodo}: {r}");
    }
    for mala in [json!({}), json!({ "direccion": "m1" }), json!({ "direccion": 3 })] {
        let (codigo, _) = p.al_organo_como("M1", "PUT", "avisos", Some(&mala)).await;
        assert_eq!(codigo, StatusCode::BAD_REQUEST, "{mala}");
    }

    // Un cambio: la prueba a la nueva y la despedida a la anterior.
    let nueva = json!({ "direccion": "otra@correo.example" });
    let (codigo, r) = p.al_organo_como("M1", "PUT", "avisos", Some(&nueva)).await;
    assert_eq!(codigo, StatusCode::OK);
    assert_eq!(r["direccion"], "otra@correo.example");
    // Otro cambio antes de que salga la prueba no manda otra despedida.
    let (codigo, _) = p.al_organo_como("M1", "PUT", "avisos", Some(&direccion_de("M1"))).await;
    assert_eq!(codigo, StatusCode::OK);
    esperar_despedidas(&buzon, 1).await;
    let mut esperado = a(&["m1"], "avisos desactivados");
    esperado.extend(a(&["m1"], TITULO_DE_PRUEBA));
    esperado.sort();
    assert_eq!(vuelta(&p, &buzon).await, esperado);

    // Borrarla: la despedida, y ningún aviso más.
    let (codigo, r) = p.al_organo_como("M1", "DELETE", "avisos", None).await;
    assert_eq!(codigo, StatusCode::OK);
    assert_eq!(r["direccion"], Value::Null);
    esperar_despedidas(&buzon, 1).await;
    assert_eq!(buzon.vaciar(), a(&["m1"], "avisos desactivados"));
    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    assert_eq!(vuelta(&p, &buzon).await, []);
}

/// La despedida sale en su propia tarea.
async fn esperar_despedidas(buzon: &Buzon, cuantas: usize) {
    for _ in 0..200 {
        let van = buzon.llegados.lock().unwrap().len();
        if van >= cuantas {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("no ha salido la despedida");
}

/// Un cambio de composición lo sabe también quien sale. Su dirección se borra
/// cuando ya no está en el censo de un asunto abierto.
pub async fn avisos_a_quien_sale<A: Almacen + 'static>(almacen: A) {
    let (p, buzon) = con_direcciones(almacen, &["M1", "M2", "M3"]).await;
    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    p.a_las(5 * 60);
    let texto = json!({ "texto": "Propuesta inventada." });
    assert_eq!(p.post("propuesta", &texto).await.0, StatusCode::CREATED);
    vuelta(&p, &buzon).await;

    p.a_las(DIA);
    let m4 = Arc::new(Passkey::nueva());
    let cambio = p
        .acto_del_registro(
            "composicion",
            json!({ "cambios": [
                { "sale": "M3" },
                { "entra": "M4", "cargo": "tesoreria", "voto": true, "credencial": m4.credencial() },
            ] }),
        )
        .await;
    let firmas = [
        p.firma_con("M4", &m4, &cambio),
        p.firma_con("M2", &p.passkey("M2"), &cambio),
    ];
    let (codigo, r) = p.enviar_al_registro("M2", &cambio, &firmas).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(vuelta(&p, &buzon).await, a(&["m1", "m2", "m3"], "cambio en el órgano"));

    // M4 pone la suya: no está en el censo de A-1. M3 salió y sigue en él.
    p.usar_passkey("M4", Arc::clone(&m4));
    poner(&p, "M4").await;
    assert_eq!(vuelta(&p, &buzon).await, a(&["m4"], TITULO_DE_PRUEBA));
    assert_eq!(limpiar_direcciones(&p.estado).await, 0);
    let (codigo, r) = p.al_organo_como("M3", "GET", "avisos", None).await;
    assert_eq!(codigo, StatusCode::OK);
    assert_eq!(r["direccion"], "m3@correo.example");
    p.a_las(3 * DIA);
    p.avanzar().await;
    assert_eq!(vuelta(&p, &buzon).await, a(&["m1", "m2", "m3"], "votación abierta"));

    // Con el asunto cerrado, la dirección de M3 se borra cuando no le queda
    // ningún aviso por enviar.
    super::extremo::votar_y_cerrar(&p).await;
    encolar_avisos(&p.estado).await;
    assert_eq!(limpiar_direcciones(&p.estado).await, 0, "le quedan avisos");
    let llegados = vuelta(&p, &buzon).await;
    assert!(llegados.contains(&("m3".into(), "acta lista".into())), "{llegados:?}");
    assert_eq!(limpiar_direcciones(&p.estado).await, 1);
    assert_eq!(
        p.estado.almacen.con_direccion(ORGANO).await.unwrap(),
        ["M1", "M2", "M4"]
    );
}

/// Los fallos: sin servidor se reintenta cada vez más tarde y no se pierde
/// nada; un buzón que no existe no se reintenta; a los 3 días, caduca.
pub async fn avisos_que_fallan<A: Almacen + 'static>(almacen: A) {
    let (p, buzon) = con_direcciones(almacen, &["M1", "M2"]).await;
    let en_cola = || async { p.estado.almacen.avisos_en_cola().await.unwrap() };
    buzon.fallar(None);
    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    assert_eq!(vuelta(&p, &buzon).await, []);
    // Sin servidor, el segundo espera a la vuelta siguiente sin intentarlo.
    let intentos: Vec<i64> = en_cola().await.iter().map(|a| a.intentos).collect();
    assert_eq!(intentos, [0, 1]);
    buzon.arreglar();
    assert_eq!(vuelta(&p, &buzon).await, a(&["m2"], "asunto abierto"));
    assert_eq!(vuelta(&p, &buzon).await, [], "M1 espera a su reintento");
    p.a_las(REINTENTO);
    assert_eq!(vuelta(&p, &buzon).await, a(&["m1"], "asunto abierto"));
    assert!(en_cola().await.is_empty());

    // Un buzón que no existe: fuera de la cola, a la primera.
    p.a_las(5 * 60);
    let texto = json!({ "texto": "Propuesta inventada." });
    assert_eq!(p.post("propuesta", &texto).await.0, StatusCode::CREATED);
    p.a_las(3 * DIA);
    p.avanzar().await;
    buzon.fallar(Some(550));
    assert_eq!(vuelta(&p, &buzon).await, []);
    assert!(en_cola().await.is_empty());

    // Un fallo que dura: con el código, se intentan todos; a los 3 días, fuera.
    super::extremo::votar_y_cerrar(&p).await;
    buzon.fallar(Some(451));
    let cerrado = p.ahora() - p.t0;
    assert_eq!(vuelta(&p, &buzon).await, []);
    let cola = en_cola().await;
    assert_eq!(cola.len(), 4);
    assert!(cola.iter().all(|a| a.intentos == 1), "{cola:?}");
    p.a_las(cerrado + CADUCA + HORA);
    buzon.arreglar();
    assert_eq!(vuelta(&p, &buzon).await, []);
    assert!(en_cola().await.is_empty());
}

/// Una instancia que empieza a enviar avisos con asuntos en marcha no avisa de
/// lo antiguo, y sin cartero no se puede poner una dirección, pero sí borrarla.
pub async fn activar_los_avisos_con_historia<A: Almacen + Clone + 'static>(almacen: A) {
    let sin = Prueba::nueva(almacen);
    assert_eq!(sin.abrir().await.0, StatusCode::CREATED);
    let (codigo, r) = sin.al_organo_como("M1", "GET", "avisos", None).await;
    assert_eq!((codigo, &r["activos"]), (StatusCode::OK, &json!(false)));
    let (codigo, r) = sin
        .al_organo_como("M1", "PUT", "avisos", Some(&direccion_de("M1")))
        .await;
    assert_eq!(codigo, StatusCode::CONFLICT, "{r}");

    let buzon = Buzon::default();
    let p = sin.reiniciada_con_cartero(Arc::new(buzon.clone()));
    poner(&p, "M1").await;
    assert_eq!(vuelta(&p, &buzon).await, a(&["m1"], TITULO_DE_PRUEBA));
    let cursores = p.estado.almacen.cursores_de_avisos(ORGANO).await.unwrap();
    assert_eq!(cursores, BTreeMap::from([(String::new(), 1), (ASUNTO.to_string(), 0)]));
    // Lo nuevo, sí.
    p.a_las(5 * 60);
    let texto = json!({ "texto": "Propuesta inventada." });
    assert_eq!(p.post("propuesta", &texto).await.0, StatusCode::CREATED);
    p.a_las(3 * DIA);
    p.avanzar().await;
    assert_eq!(vuelta(&p, &buzon).await, a(&["m1"], "votación abierta"));

    // Otra vez sin cartero: la dirección que quedó se puede borrar.
    let sin = p.reiniciada(votaciones_servidor::Claves::solo(super::clave()));
    let (codigo, r) = sin.al_organo_como("M1", "DELETE", "avisos", None).await;
    assert_eq!((codigo, &r["direccion"]), (StatusCode::OK, &Value::Null));
}
