//! El sellado con OpenTimestamps (D29) contra el calendario falso: el
//! procedimiento escrito entero, el envío, la confirmación, los calendarios
//! que no responden y las respuestas que no valen. Nada sale a la red.

use serde_json::Value;
use votaciones_servidor::Almacen;
use votaciones_servidor::api::completar_sellos;
use votaciones_servidor::sellador::OpenTimestamps;

use super::calendario::{BLOQUE, Calendario, config_ots};
use super::config;
use super::extremo::{Prueba, procedimiento_escrito};

const HORA: i64 = 3_600;

type ConOts<A> = Prueba<A, OpenTimestamps<Calendario>>;

fn prueba<A: Almacen + 'static>(almacen: A) -> (ConOts<A>, Calendario) {
    let cal = Calendario::default();
    let sellador = OpenTimestamps::nuevo(cal.clone(), config_ots());
    (Prueba::con_sellador(almacen, config(), sellador), cal)
}

fn pruebas(exp: &Value) -> Vec<Value> {
    exp["sellos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["pruebas"][0]["prueba"].clone())
        .collect()
}

fn cuenta(lineas: &[String], texto: &str) -> usize {
    lineas.iter().filter(|l| l.contains(texto)).count()
}

/// El procedimiento escrito entero; después, cada sello se envía a los
/// calendarios, queda pendiente y, cuando se confirma, llega a un bloque.
pub async fn sellado_extremo_a_extremo<A: Almacen + 'static>(almacen: A) {
    let (p, cal) = prueba(almacen);
    let (exp, acta) = procedimiento_escrito(&p).await;
    // La capa guarda los sellos sin salir a la red.
    assert_eq!(cal.con(|e| e.envios), 0);
    assert!(pruebas(&exp).iter().all(Value::is_null));
    assert_eq!(
        exp["sellos"][0]["pruebas"][0]["nota"],
        "pendiente de enviar a los calendarios"
    );

    // Se envían los siete sellos, cada uno a los cuatro calendarios: los
    // cuatro del asunto y los tres del registro del órgano (constitucion,
    // asunto_abierto y asunto_cerrado).
    assert_eq!(completar_sellos(&p.estado).await, 7);
    assert_eq!(cal.con(|e| e.envios), 28);
    let exp = p.exportacion().await;
    assert!(pruebas(&exp).iter().all(Value::is_string));
    let informe = p.verificar(&exp, Some(&acta)).await;
    assert!(informe.fallos.is_empty(), "{:#?}", informe.fallos);
    assert_eq!(cuenta(&informe.avisos, "sin prueba"), 0);
    // Siete sellos con cuatro calendarios pendientes.
    assert_eq!(cuenta(&informe.avisos, "OpenTimestamps pendiente en https://"), 28);
    assert_eq!(cuenta(&informe.avisos, "pendiente en https://a.calendario.example"), 7);

    // Antes de `revisar_cada` no se pregunta.
    assert_eq!(completar_sellos(&p.estado).await, 0);
    assert_eq!(cal.con(|e| e.consultas), 0);

    // Pasada una hora, se pregunta, pero sigue pendiente.
    p.a_las(5 * 86_400 + 5 * HORA);
    assert_eq!(completar_sellos(&p.estado).await, 0);
    assert_eq!(cal.con(|e| e.consultas), 28);

    // Confirmado: cada sello llega al bloque.
    cal.con(|e| e.confirmado = true);
    p.a_las(5 * 86_400 + 7 * HORA);
    assert_eq!(completar_sellos(&p.estado).await, 7);
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    assert!(informe.fallos.is_empty(), "{:#?}", informe.fallos);
    assert_eq!(
        cuenta(&informe.ok, &format!("OpenTimestamps en el bloque {BLOQUE} de Bitcoin")),
        28
    );
    for fase in [
        "apertura",
        "apertura_votacion",
        "cierre",
        "acta_visada",
        "constitucion",
        "asunto_abierto",
        "asunto_cerrado",
    ] {
        assert_eq!(
            cuenta(&informe.ok, &format!("sello {fase}: OpenTimestamps en el bloque")),
            4,
            "{fase}"
        );
    }
    // Las líneas del acta y del registro no cambian.
    assert_eq!(
        cuenta(&informe.ok, "acta: coincide con el registro y con el sello del cierre"),
        1
    );

    // Confirmada, no se vuelve a preguntar.
    let consultas = cal.con(|e| e.consultas);
    p.a_las(6 * 86_400);
    assert_eq!(completar_sellos(&p.estado).await, 0);
    assert_eq!(cal.con(|e| e.consultas), consultas);
}

/// Con menos de `minimo` calendarios no se guarda nada, y se reintenta.
pub async fn pocos_calendarios<A: Almacen + 'static>(almacen: A) {
    let (p, cal) = prueba(almacen);
    cal.con(|e| {
        for c in [
            "https://a.pool.example",
            "https://b.pool.example",
            "https://c.pool.example",
        ] {
            e.caidos.insert(c.into());
        }
    });
    let (codigo, cuerpo) = p.abrir().await;
    assert!(codigo.is_success(), "{cuerpo}");
    // Tres sellos: la constitución, la apertura y el asunto_abierto.
    assert_eq!(completar_sellos(&p.estado).await, 0);
    assert_eq!(cal.con(|e| e.envios), 12);
    assert!(pruebas(&p.exportacion().await)[0].is_null());

    // Antes de cinco minutos no se reintenta.
    p.a_las(4 * 60);
    assert_eq!(completar_sellos(&p.estado).await, 0);
    assert_eq!(cal.con(|e| e.envios), 12);

    // Vuelve uno: con dos, se guarda.
    cal.con(|e| e.caidos.remove("https://b.pool.example"));
    p.a_las(6 * 60);
    assert_eq!(completar_sellos(&p.estado).await, 3);
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, None).await;
    assert!(informe.fallos.is_empty(), "{:#?}", informe.fallos);
    assert_eq!(cuenta(&informe.avisos, "OpenTimestamps pendiente en"), 6);
    assert_eq!(cuenta(&informe.avisos, "pendiente en https://b.calendario.example"), 3);
    assert_eq!(cuenta(&informe.avisos, "pendiente en https://d.calendario.example"), 3);
}

/// Una respuesta que no es una marca, o con una atestación pendiente fuera de
/// la lista de confianza, no cuenta.
pub async fn respuestas_que_no_valen<A: Almacen + 'static>(almacen: A) {
    let (p, cal) = prueba(almacen);
    cal.con(|e| {
        e.basura.insert("https://a.pool.example".into());
        e.fuera.insert("https://b.pool.example".into());
        e.fuera.insert("https://c.pool.example".into());
    });
    let (codigo, cuerpo) = p.abrir().await;
    assert!(codigo.is_success(), "{cuerpo}");
    // Solo vale la de d: no llega al mínimo.
    assert_eq!(completar_sellos(&p.estado).await, 0);
    assert!(pruebas(&p.exportacion().await)[0].is_null());

    // Con c bien, sí: y la prueba no lleva ninguna URI de fuera.
    cal.con(|e| e.fuera.remove("https://c.pool.example"));
    p.a_las(10 * 60);
    assert_eq!(completar_sellos(&p.estado).await, 3);
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, None).await;
    assert!(informe.fallos.is_empty(), "{:#?}", informe.fallos);
    assert_eq!(cuenta(&informe.avisos, "OpenTimestamps pendiente en"), 6);
    assert_eq!(cuenta(&informe.avisos, "otro.example"), 0);
}
