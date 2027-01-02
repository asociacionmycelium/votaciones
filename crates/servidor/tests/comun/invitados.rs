//! Los votantes invitados (D72, D74): personas que no son miembros del órgano.
//! Las invitaciones en el registro del órgano, los asuntos que los llevan, lo que
//! leen y el acta. Datos inventados.

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{Value, json};
use votaciones_servidor::avisos::{encolar_avisos, limpiar_direcciones};
use votaciones_servidor::{Almacen, Claves, Config};

use super::avisos::{Buzon, a, poner, vuelta};
use super::cliente::{ASUNTO, OPERADOR, ORGANO};
use super::config;
use super::extremo::{Prueba, procedimiento_escrito, tiene, tipos_del_registro};
use super::passkey::Passkey;

const DIA: i64 = 86_400;
const HORA: i64 = 3_600;
/// Otro asunto del órgano.
const OTRO: &str = "A-8";

/// La configuración de prueba con la Junta que admite votantes invitados, con
/// el cambio de reglas del ejemplo V18: los añade la presidencia, hasta dos.
pub fn config_con_invitados() -> Config {
    let mut config = config();
    let org = config.organos.iter_mut().find(|o| o.id == ORGANO).unwrap();
    assert!(org.reglas.invitados.is_none());
    org.yaml
        .push_str("\ninvitados:\n  tipos_de_asunto: [acuerdo]\n  anade: { cargo: presidencia }\n  maximo: 2\n");
    org.reglas = votaciones_reglas::cargar(&org.yaml).unwrap();
    config
}

/// Un cambio que invita a alguien con su passkey.
fn invita(quien: &str, passkey: &Passkey) -> Value {
    json!({ "invita": quien, "credencial": passkey.credencial() })
}

impl<A: Almacen + 'static> Prueba<A> {
    /// Envía un acto `invitados` con estos cambios. Lo firman las personas
    /// invitadas, con su passkey, y M2, que da fe; lo envía M2.
    async fn invitar(&self, cambios: Value, invitados: &[(&str, &Passkey)]) -> (StatusCode, Value) {
        let acto = self.acto_del_registro("invitados", json!({ "cambios": cambios })).await;
        let mut firmas: Vec<Value> = invitados.iter().map(|(m, p)| self.firma_con(m, p, &acto)).collect();
        firmas.push(self.firma_con("M2", &self.passkey("M2"), &acto));
        self.enviar_al_registro("M2", &acto, &firmas).await
    }

    /// El alta de una passkey, con la firma de su dueño y la de M2.
    async fn alta(&self, quien: &str, nueva: &Passkey) -> (StatusCode, Value) {
        let acto = self
            .acto_de_credencial("alta_credencial", quien, nueva.credencial(), None)
            .await;
        let firmas = [
            self.firma_con(quien, nueva, &acto),
            self.firma_con("M2", &self.passkey("M2"), &acto),
        ];
        self.enviar_credencial("M2", &acto, &firmas).await
    }

    /// El órgano constituido, con estas personas invitadas: cada una firma y
    /// entra después con su passkey.
    async fn con_invitados(&self, quienes: &[&str]) {
        self.constituir_antes_de_t0().await;
        let passkeys: Vec<Arc<Passkey>> = quienes.iter().map(|_| Arc::new(Passkey::nueva())).collect();
        let con: Vec<(&str, &Passkey)> = quienes.iter().copied().zip(passkeys.iter().map(|p| &**p)).collect();
        let cambios: Vec<Value> = con.iter().map(|(m, p)| invita(m, p)).collect();
        let (codigo, r) = self.invitar(json!(cambios), &con).await;
        assert_eq!(codigo, StatusCode::CREATED, "{r}");
        for (m, p) in quienes.iter().zip(passkeys) {
            self.usar_passkey(m, p);
        }
    }

    /// El campo `invitados` de una apertura con estas personas, tal como están
    /// en el registro del órgano.
    async fn los_invitados(&self, quienes: &[&str]) -> Value {
        let todos = self.posicion().await["invitados"].clone();
        todos
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| quienes.contains(&x["miembro"].as_str().unwrap()))
            .cloned()
            .collect()
    }

    /// M1 abre en sesión este asunto con estas personas invitadas.
    async fn abrir_con_invitados(&self, asunto: &str, quienes: &[&str]) {
        let invitados = self.los_invitados(quienes).await;
        let (codigo, r) = self
            .abrir_en_sesion_con("M1", asunto, json!({ "invitados": invitados }))
            .await;
        assert_eq!(codigo, StatusCode::CREATED, "{r}");
    }

    /// El código de un `GET` de esta persona en una ruta del órgano.
    async fn lee(&self, quien: &str, final_: &str) -> StatusCode {
        self.al_organo_como(quien, "GET", final_, None).await.0
    }

    /// La posición del registro del órgano que ve quien opera.
    async fn posicion(&self) -> Value {
        self.al_organo("GET", "", None).await.1["registro_organo"].clone()
    }
}

/// Que la instancia responde 422 con un fallo que dice esto.
fn rechazado((codigo, cuerpo): (StatusCode, Value), texto: &str) {
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{cuerpo}");
    assert!(cuerpo.to_string().contains(texto), "falta «{texto}»: {cuerpo}");
}

/// Las invitaciones por `POST …/registro`: van en una lista aparte de la
/// composición, con sus altas y bajas de credencial, y no dejan entrar a nadie
/// en la instancia. Una invitación se retira también con unas reglas que ya no
/// las admiten.
pub async fn invitaciones<A: Almacen + Clone + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_invitados());
    p.constituir_antes_de_t0().await;
    p.a_las(HORA);
    let (i1, i2) = (Passkey::nueva(), Passkey::nueva());
    let composicion = p.posicion().await["composicion"].clone();
    assert!(p.posicion().await.get("invitados").is_none());

    // Lo que no entra, sin escribir nada.
    let acto = p
        .acto_del_registro("invitados", json!({ "cambios": [invita("I1", &i1)] }))
        .await;
    let de_i1 = p.firma_con("I1", &i1, &acto);
    let de_m2 = p.firma_con("M2", &p.passkey("M2"), &acto);
    let firmas = [de_i1.clone(), de_m2.clone()];
    assert_eq!(
        p.enviar_credencial("M2", &acto, &firmas).await.0,
        StatusCode::BAD_REQUEST
    );
    let mut de_mas = acto.clone();
    de_mas["nota"] = json!("viene el martes");
    assert_eq!(
        p.enviar_al_registro("M2", &de_mas, &firmas).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(p.invitar(json!([]), &[]).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        p.enviar_al_registro(OPERADOR, &acto, &firmas).await.0,
        StatusCode::FORBIDDEN
    );
    rechazado(
        p.enviar_al_registro("M2", &acto, &[de_m2]).await,
        "la firma de cada persona a la que invita",
    );
    let de_m1 = p.firma_con("M1", &p.passkey("M1"), &acto);
    rechazado(
        p.enviar_al_registro("M1", &acto, &[de_i1, de_m1]).await,
        "no tiene el cargo que da fe",
    );
    // La passkey de un miembro no vale para un invitado, aunque cambie otro dato.
    let m3 = p.passkey("M3");
    rechazado(
        p.invitar(json!([invita("I1", &m3)]), &[("I1", &m3)]).await,
        "ya está activa",
    );
    // Tampoco con otro `id` y la misma clave: eso solo lo ve la instancia.
    let casi = m3.con_otro_id();
    rechazado(
        p.invitar(json!([invita("I1", &casi)]), &[("I1", &casi)]).await,
        "tiene el id o la clave de otra que lo está",
    );
    assert_eq!(tipos_del_registro(&p).await, ["constitucion"]);

    let (codigo, r) = p
        .invitar(
            json!([invita("I1", &i1), invita("I2", &i2)]),
            &[("I1", &i1), ("I2", &i2)],
        )
        .await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(r["copias"], json!([]));
    let posicion = p.posicion().await;
    assert_eq!(posicion["composicion"], composicion);
    assert_eq!(
        posicion["invitados"],
        json!([
            { "miembro": "I1", "credenciales": [i1.credencial()] },
            { "miembro": "I2", "credenciales": [i2.credencial()] },
        ])
    );
    // Sin un asunto que los lleve, no entran en la instancia.
    assert_eq!(p.entrar_con(&i1).await, StatusCode::UNAUTHORIZED);

    // Las altas y las bajas de un invitado: el órgano se sigue leyendo.
    let otra = Passkey::nueva();
    let (codigo, r) = p.alta("I1", &otra).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let posicion = p.posicion().await;
    assert_eq!(posicion["composicion"], composicion);
    assert_eq!(
        posicion["invitados"][0]["credenciales"],
        json!([i1.credencial(), otra.credencial()])
    );
    let baja = p
        .acto_de_credencial("baja_credencial", "I1", i1.credencial(), Some("sustitucion"))
        .await;
    let firma = [p.firma_con("M2", &p.passkey("M2"), &baja)];
    let (codigo, r) = p.enviar_credencial("M2", &baja, &firma).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(
        p.posicion().await["invitados"][0]["credenciales"],
        json!([otra.credencial()])
    );
    // Nadie comparte passkey con un invitado, tampoco con un alta.
    rechazado(p.alta("I1", &m3).await, "activa");
    rechazado(p.alta("M1", &i2).await, "activa");
    rechazado(
        p.alta("M1", &i2.con_otro_id()).await,
        "tiene el id o la clave de otra que lo está",
    );

    // Con unas reglas que ya no los admiten, se retira pero no se invita.
    let p = p.reiniciada_con(config(), Claves::solo(super::clave()));
    let i3 = Passkey::nueva();
    rechazado(
        p.invitar(json!([invita("I3", &i3)]), &[("I3", &i3)]).await,
        "las reglas del órgano no admiten votantes invitados",
    );
    let (codigo, r) = p.invitar(json!([{ "retira": "I2" }]), &[]).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let posicion = p.posicion().await;
    assert_eq!(
        posicion["invitados"],
        json!([{ "miembro": "I1", "credenciales": [otra.credencial()] }])
    );

    // Quien estuvo entre los invitados no vuelve con el mismo seudónimo.
    let p = p.reiniciada_con(config_con_invitados(), Claves::solo(super::clave()));
    rechazado(
        p.invitar(json!([invita("I2", &i3)]), &[("I2", &i3)]).await,
        "ya está o estuvo",
    );
    assert_eq!(
        tipos_del_registro(&p).await,
        [
            "constitucion",
            "invitados",
            "alta_credencial",
            "baja_credencial",
            "invitados"
        ]
    );
    // El órgano sigue funcionando: un asunto sin invitados se abre.
    let (codigo, r) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
}

/// Un asunto en sesión con un votante invitado, de la invitación al acta. I1
/// lee solo ese asunto mientras está abierto, sustituye su passkey, y su voto
/// decide aunque después de abrir se retire su invitación. Con el asunto
/// cerrado ya no entra.
pub async fn asunto_con_un_invitado<A: Almacen + Clone + 'static>(almacen: A) {
    let buzon = Buzon::default();
    let p = Prueba::con_config(almacen, config_con_invitados()).reiniciada_con_cartero(Arc::new(buzon.clone()));
    p.con_invitados(&["I1", "I2"]).await;
    p.abrir_con_invitados(ASUNTO, &["I1"]).await;
    let (codigo, r) = p.abrir_en_sesion_con("M1", OTRO, json!({})).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");

    // I1 entra, y la sesión dice en qué asuntos está. I2, que no está en
    // ninguno, no entra.
    assert_eq!(p.entrar_con(&p.passkey("I2")).await, StatusCode::UNAUTHORIZED);
    let (codigo, sesion) = p.enviar(Some("I1"), "GET", "/v1/sesion", None).await;
    assert_eq!(codigo, StatusCode::OK, "{sesion}");
    assert_eq!(
        sesion["organos"],
        json!([{ "organo": ORGANO, "miembro": "I1", "constituido": true, "invitado": true, "asuntos": [ASUNTO] }])
    );
    assert_eq!(sesion["libros"], json!([]));
    // Lee las reglas del órgano, pero no quién está en él.
    let (codigo, info) = p.al_organo_como("I1", "GET", "", None).await;
    assert_eq!(codigo, StatusCode::OK, "{info}");
    assert_eq!(
        info["reglas"]["invitados"],
        json!({ "tipos_de_asunto": ["acuerdo"], "anade": "presidencia", "maximo": 2 })
    );
    assert_eq!(info["registro_organo"], Value::Null);
    let (codigo, lista) = p.al_organo_como("I1", "GET", "asuntos", None).await;
    assert_eq!(codigo, StatusCode::OK, "{lista}");
    let ids: Vec<&Value> = lista["asuntos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| &x["asunto"])
        .collect();
    assert_eq!(ids, [ASUNTO]);
    for (ruta, esperado) in [
        (format!("asuntos/{ASUNTO}/exportacion"), StatusCode::OK),
        (format!("asuntos/{OTRO}/exportacion"), StatusCode::FORBIDDEN),
        (format!("asuntos/{OTRO}/acta"), StatusCode::FORBIDDEN),
        ("registro".into(), StatusCode::FORBIDDEN),
        ("constitucion".into(), StatusCode::FORBIDDEN),
        ("libro".into(), StatusCode::FORBIDDEN),
        ("libro.html".into(), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(p.lee("I1", &ruta).await, esperado, "{ruta}");
    }

    poner(&p, "I1").await;
    // Un miembro ve quién no tiene dirección; I1, solo la suya.
    let (_, avisos) = p.al_organo_como("M1", "GET", "avisos", None).await;
    assert_eq!(avisos["sin_direccion"], json!(["M1", "M2", "M3"]));
    let (_, avisos) = p.al_organo_como("I1", "GET", "avisos", None).await;
    assert_eq!(avisos["direccion"], "i1@correo.example");
    assert_eq!(avisos["sin_direccion"], json!([]));
    p.a_las(HORA);
    let (codigo, r) = p
        .post("propuesta", &json!({ "texto": "Se acuerda comprar seis sillas." }))
        .await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let (codigo, r) = p.convocar(4 * DIA).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");

    // I1 sustituye su passkey: el alta y la baja se copian al asunto que lo
    // lleva, y a ningún otro. No las envía I1, que no es miembro.
    p.a_las(DIA);
    let (vieja, nueva) = (p.passkey("I1"), Arc::new(Passkey::nueva()));
    let acto = p
        .acto_de_credencial("alta_credencial", "I1", nueva.credencial(), None)
        .await;
    let firmas = [
        p.firma_con("I1", &nueva, &acto),
        p.firma_con("M2", &p.passkey("M2"), &acto),
    ];
    assert_eq!(p.enviar_credencial("I1", &acto, &firmas).await.0, StatusCode::FORBIDDEN);
    let (codigo, r) = p.enviar_credencial("M2", &acto, &firmas).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(r["copias"], json!([ASUNTO]));
    let baja = p
        .acto_de_credencial("baja_credencial", "I1", vieja.credencial(), Some("sustitucion"))
        .await;
    let firma = [p.firma_con("I1", &nueva, &baja)];
    let (codigo, r) = p.enviar_credencial("M2", &baja, &firma).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(r["copias"], json!([ASUNTO]));
    assert_eq!(p.entrar_con(&vieja).await, StatusCode::UNAUTHORIZED);
    p.usar_passkey("I1", Arc::clone(&nueva));

    // Retirar su invitación vale desde la apertura siguiente: en este sigue.
    let (codigo, r) = p.invitar(json!([{ "retira": "I1" }, { "retira": "I2" }]), &[]).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(r["copias"], json!([]));
    assert_eq!(
        p.lee("I1", &format!("asuntos/{ASUNTO}/exportacion")).await,
        StatusCode::OK
    );

    // Lo que no puede firmar no se escribe.
    let antes = p.tipos().await;
    let exp = p.exportacion().await;
    let la_suya = exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .rfind(|e| e["cabecera"]["tipo"] == "convocatoria")
        .unwrap();
    let hash = votaciones_registro::formato::hash_entrada(&la_suya["cabecera"]).unwrap();
    let convocatoria = json!({ "forma": "telematica", "primera": "2030-01-01T09:00:00Z", "canales": ["plataforma"] });
    for (tipo, campos) in [
        ("convocatoria", convocatoria),
        ("oposicion", json!({})),
        ("delegacion", json!({ "convocatoria": hash, "en": "M1" })),
        ("firma_acta", json!({ "sha256_acta": "ab", "papel": "levanta" })),
    ] {
        rechazado(
            p.acto(tipo, "I1", campos).await,
            "I1 es un votante invitado y no puede firmar este acto",
        );
    }
    assert_eq!(p.tipos().await, antes);
    // Ni la votación en sesión, que abre quien convoca.
    let (codigo, r) = p
        .post_como("I1", "sesion/votacion", &json!({ "convocatoria": "primera" }))
        .await;
    assert_eq!(codigo, StatusCode::FORBIDDEN, "{r}");

    p.a_las(4 * DIA);
    for m in ["M1", "M2", "I1"] {
        p.en_la_sala("asistencia", m).await;
    }
    p.a_las(4 * DIA + 600);
    let (codigo, r) = p.post("sesion/votacion", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    for (m, opcion) in [("M1", "a_favor"), ("M2", "en_contra"), ("I1", "a_favor")] {
        let (codigo, r) = p.votar(m, opcion).await;
        assert_eq!(codigo, StatusCode::CREATED, "{m}: {r}");
    }
    p.a_las(4 * DIA + 1800);
    let (codigo, r) = p.post("sesion/cierre", &json!({})).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    p.avanzar().await;

    // El acta lo nombra aparte de los miembros, y su voto está en ella.
    let (_, acta) = p.acta().await;
    let texto = String::from_utf8(acta).unwrap();
    for linea in [
        "Votantes invitados, que no son miembros del órgano: I1.",
        "  I1, votante invitado: a favor",
        "  M3, tesoreria: no vota",
        "Quórum: 3 de 4 personas de la base; se cumple.",
        "Resultado: acuerdo adoptado (2 a favor, 1 en contra).",
    ] {
        assert!(texto.lines().any(|l| l == linea), "falta «{linea}»:\n{texto}");
    }
    assert_eq!(p.lee("I1", &format!("asuntos/{ASUNTO}/acta")).await, StatusCode::OK);

    let acta = p.firmar_acta(4 * DIA + 2 * HORA).await;
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    assert!(informe.fallos.is_empty(), "{:#?}", informe.fallos);
    tiene(&informe, "nivel 2: el resultado «adoptado» es el que dan las reglas");
    tiene(&informe, "acta firmada: levanta, visa");
    assert!(
        informe.avisos.iter().any(|a| a.contains("1 votante(s) invitado(s)")),
        "{:#?}",
        informe.avisos
    );
    p.volcar("asunto_con_un_invitado", &exp, &acta).await;

    // Con el asunto cerrado, la sesión que tenía ya no lee nada, y no entra.
    for ruta in [
        String::new(),
        "asuntos".into(),
        format!("asuntos/{ASUNTO}/exportacion"),
        format!("asuntos/{ASUNTO}/acta"),
        "libro".into(),
    ] {
        let codigo = p.lee("I1", &ruta).await;
        assert!(
            codigo == StatusCode::FORBIDDEN || codigo == StatusCode::UNAUTHORIZED,
            "{ruta}: {codigo}"
        );
    }
    assert_eq!(p.entrar_con(&nueva).await, StatusCode::UNAUTHORIZED);
    // Su dirección se borra cuando no le queda ningún aviso por enviar.
    let llegados = vuelta(&p, &buzon).await;
    assert!(llegados.contains(&("i1".into(), "acta lista".into())), "{llegados:?}");
    assert_eq!(limpiar_direcciones(&p.estado).await, 1);
    assert!(p.estado.almacen.con_direccion(ORGANO).await.unwrap().is_empty());
}

/// Un asunto sin invitados, con unas reglas que los admiten: el acta dice que
/// no hay ninguno (`procedimiento_escrito` lo comprueba), y sin esas reglas no
/// dice nada.
pub async fn acta_sin_invitados<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_invitados());
    procedimiento_escrito(&p).await;
}

/// Las aperturas con invitados que no entran, sin escribir nada.
pub async fn aperturas_con_invitados_que_no_entran<A: Almacen + Clone + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_invitados());
    p.con_invitados(&["I1", "I2", "I3"]).await;
    let i1 = p.los_invitados(&["I1"]).await;
    let intenta = async |p: &Prueba<A>, abre: &str, campos: Value, texto: &str| {
        rechazado(p.abrir_en_sesion_con(abre, ASUNTO, campos).await, texto);
    };
    let los_tres = p.los_invitados(&["I1", "I2", "I3"]).await;
    intenta(
        &p,
        "M1",
        json!({ "invitados": los_tres }),
        "3 votantes invitados, y las reglas permiten 2",
    )
    .await;
    let de_dar_cuenta = json!({
        "invitados": i1,
        "asunto_detalle": { "tipo_de_asunto": "dar_cuenta", "titulo": "Cuentas de prueba" },
    });
    intenta(
        &p,
        "M1",
        de_dar_cuenta,
        "no admiten votantes invitados en un asunto de tipo «dar_cuenta»",
    )
    .await;
    // Los añade la presidencia, no la tesorería ni quien dio fe de ellos.
    intenta(&p, "M3", json!({ "invitados": i1 }), "nivel 2").await;
    intenta(&p, "M2", json!({ "invitados": i1 }), "paso 9").await;
    intenta(
        &p,
        "M1",
        json!({ "invitados": [] }),
        "no es una lista con algún votante invitado",
    )
    .await;
    // Ni quien no está invitado, ni una passkey que no es la suya, ni un miembro.
    let otra = Passkey::nueva().credencial();
    for quien in ["I9", "I1"] {
        let inventado = json!([{ "miembro": quien, "credenciales": [otra] }]);
        intenta(&p, "M1", json!({ "invitados": inventado }), "paso 9").await;
    }
    let miembro = json!([{ "miembro": "M3", "credenciales": [otra] }]);
    intenta(&p, "M1", json!({ "invitados": miembro }), "también entre los invitados").await;

    // Con una passkey de un algoritmo que la instancia ya no acepta (D21).
    let i4 = Passkey::ed25519();
    let (codigo, r) = p.invitar(json!([invita("I4", &i4)]), &[("I4", &i4)]).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let mut solo_es256 = config_con_invitados();
    solo_es256.algoritmos = vec!["ES256".into()];
    let q = p.reiniciada_con(solo_es256, Claves::solo(super::clave()));
    let i4 = q.los_invitados(&["I4"]).await;
    intenta(
        &q,
        "M1",
        json!({ "invitados": i4 }),
        "I4 usa EdDSA, que esta instancia no acepta",
    )
    .await;
    // Y con unas reglas que no admiten invitados.
    let q = p.reiniciada_con(config(), Claves::solo(super::clave()));
    intenta(&q, "M1", json!({ "invitados": i1 }), "no admiten votantes invitados").await;

    assert!(p.estado.almacen.asuntos(ORGANO).await.unwrap().is_empty());
    assert_eq!(tipos_del_registro(&p).await, ["constitucion", "invitados", "invitados"]);
}

/// D74: M1 abre un asunto con I1 y después pasa a tener el cargo que da fe. No
/// puede dar fe de otra passkey de I1 mientras el asunto está abierto; otro
/// invitado, que no está en él, sí. El asunto no se queda parado.
pub async fn quien_abrio_no_da_fe_del_invitado<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_invitados());
    p.con_invitados(&["I1", "I2"]).await;
    p.abrir_con_invitados(ASUNTO, &["I1"]).await;
    p.a_las(HORA);
    let cambio = p
        .acto_del_registro(
            "composicion",
            json!({ "cambios": [
                { "cambia": "M1", "cargo": "secretaria", "voto": true },
                { "cambia": "M2", "cargo": "presidencia", "voto": true },
                { "cambia": "M3", "cargo": "secretaria", "voto": true },
            ] }),
        )
        .await;
    let firma = [p.firma_con("M2", &p.passkey("M2"), &cambio)];
    let (codigo, r) = p.enviar_al_registro("M2", &cambio, &firma).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");

    let alta = async |quien: &str, da_fe: &str| {
        let nueva = Passkey::nueva();
        let acto = p
            .acto_de_credencial("alta_credencial", quien, nueva.credencial(), None)
            .await;
        let firmas = [
            p.firma_con(quien, &nueva, &acto),
            p.firma_con(da_fe, &p.passkey(da_fe), &acto),
        ];
        p.enviar_credencial(da_fe, &acto, &firmas).await
    };
    let antes = tipos_del_registro(&p).await;
    rechazado(
        alta("I1", "M1").await,
        "M1 abrió el asunto A-7, que lleva a I1 como votante invitado",
    );
    assert_eq!(tipos_del_registro(&p).await, antes);
    // De la de I2, que no está en el asunto, sí. Y de la de I1, M3.
    let (codigo, r) = alta("I2", "M1").await;
    assert_eq!((codigo, &r["copias"]), (StatusCode::CREATED, &json!([])), "{r}");
    let (codigo, r) = alta("I1", "M3").await;
    assert_eq!((codigo, &r["copias"]), (StatusCode::CREATED, &json!([ASUNTO])), "{r}");
    assert_eq!(p.tipos().await, ["apertura", "credencial"]);
}

/// Los avisos de un invitado (D65): los de sus asuntos y los de sus passkeys, y
/// ninguno más.
pub async fn avisos_de_un_invitado<A: Almacen + Clone + 'static>(almacen: A) {
    let buzon = Buzon::default();
    let p = Prueba::con_config(almacen, config_con_invitados()).reiniciada_con_cartero(Arc::new(buzon.clone()));
    p.con_invitados(&["I1"]).await;
    p.abrir_con_invitados(ASUNTO, &["I1"]).await;
    poner(&p, "I1").await;
    assert_eq!(vuelta(&p, &buzon).await, a(&["i1"], "avisos activados"));

    p.a_las(HORA);
    assert_eq!(
        p.abrir_en_sesion_con("M1", OTRO, json!({})).await.0,
        StatusCode::CREATED
    );
    assert_eq!(vuelta(&p, &buzon).await, a(&[], ""));
    p.abrir_con_invitados("A-9", &["I1"]).await;
    assert_eq!(vuelta(&p, &buzon).await, a(&["i1"], "asunto abierto"));
    let texto = json!({ "texto": "Propuesta inventada." });
    assert_eq!(p.post("propuesta", &texto).await.0, StatusCode::CREATED);
    assert_eq!(p.convocar(4 * DIA).await.0, StatusCode::CREATED);
    assert_eq!(vuelta(&p, &buzon).await, a(&["i1"], "reunión convocada"));
    let (codigo, r) = p.alta("I1", &Passkey::nueva()).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(vuelta(&p, &buzon).await, a(&["i1"], "passkey nueva"));
    // De la passkey de un miembro y de la lista de invitados, nada.
    let (codigo, r) = p.alta("M3", &Passkey::nueva()).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let i2 = Passkey::nueva();
    let (codigo, r) = p.invitar(json!([invita("I2", &i2)]), &[("I2", &i2)]).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(vuelta(&p, &buzon).await, a(&[], ""));
    encolar_avisos(&p.estado).await;
    assert_eq!(limpiar_direcciones(&p.estado).await, 0);
}

/// Una apertura con invitados que cita el registro del órgano de antes de un
/// cambio de personas o de passkeys no entra (409): llevaría a quien ya no está
/// invitado, o dejaría parado el asunto por D74.
pub async fn apertura_con_invitados_de_antes<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_invitados());
    p.con_invitados(&["I1", "I2"]).await;
    let de_antes = p.posicion().await;
    let campos = json!({
        "invitados": p.los_invitados(&["I1"]).await,
        "censo": de_antes["composicion"],
        "registro_organo": { "n": de_antes["n"], "cabeza": de_antes["cabeza"] },
    });
    let (codigo, r) = p.invitar(json!([{ "retira": "I1" }]), &[]).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let (codigo, r) = p.abrir_en_sesion_con("M1", ASUNTO, campos).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "{r}");
    assert!(r.to_string().contains("anterior a un cambio en sus personas"), "{r}");

    // Otro asunto que se abre entremedias no cambia a nadie: vale.
    let de_antes = p.posicion().await;
    assert_eq!(
        p.abrir_en_sesion_con("M1", OTRO, json!({})).await.0,
        StatusCode::CREATED
    );
    let campos = json!({
        "invitados": p.los_invitados(&["I2"]).await,
        "registro_organo": { "n": de_antes["n"], "cabeza": de_antes["cabeza"] },
    });
    let (codigo, r) = p.abrir_en_sesion_con("M1", ASUNTO, campos).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
}

/// Una persona con dos seudónimos: I1 en un asunto, y después de retirar su
/// invitación, I3 en otro, con la misma passkey. Lee los dos asuntos, y su
/// dirección vale para los avisos de los dos.
pub async fn invitado_con_dos_seudonimos<A: Almacen + Clone + 'static>(almacen: A) {
    let buzon = Buzon::default();
    let p = Prueba::con_config(almacen, config_con_invitados()).reiniciada_con_cartero(Arc::new(buzon.clone()));
    p.con_invitados(&["I1"]).await;
    p.abrir_con_invitados(ASUNTO, &["I1"]).await;
    poner(&p, "I1").await;
    let suya = p.passkey("I1");
    let (codigo, r) = p
        .invitar(json!([{ "retira": "I1" }, invita("I3", &suya)]), &[("I3", &suya)])
        .await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    p.abrir_con_invitados(OTRO, &["I3"]).await;

    let (_, sesion) = p.enviar(Some("I1"), "GET", "/v1/sesion", None).await;
    assert_eq!(
        sesion["organos"],
        json!([
            { "organo": ORGANO, "miembro": "I1", "constituido": true, "invitado": true, "asuntos": [ASUNTO] },
            { "organo": ORGANO, "miembro": "I3", "constituido": true, "invitado": true, "asuntos": [OTRO] },
        ])
    );
    for asunto in [ASUNTO, OTRO] {
        assert_eq!(
            p.lee("I1", &format!("asuntos/{asunto}/exportacion")).await,
            StatusCode::OK
        );
    }
    // I3 no tiene dirección: la pone otra vez, y vale para los dos.
    let (_, avisos) = p.al_organo_como("I1", "GET", "avisos", None).await;
    assert_eq!(avisos["direccion"], Value::Null);
    vuelta(&p, &buzon).await;
    poner(&p, "I1").await;
    assert_eq!(vuelta(&p, &buzon).await, a(&["i1"], "avisos activados"));
    let mut con = p.estado.almacen.con_direccion(ORGANO).await.unwrap();
    con.sort();
    assert_eq!(con, ["I1", "I3"]);
    let (_, avisos) = p.al_organo_como("I1", "GET", "avisos", None).await;
    assert_eq!(avisos["direccion"], "i1@correo.example");
    assert_eq!(avisos["sin_direccion"], json!([]));
    let (codigo, r) = p.al_organo_como("I1", "DELETE", "avisos", None).await;
    assert_eq!(codigo, StatusCode::OK, "{r}");
    assert!(p.estado.almacen.con_direccion(ORGANO).await.unwrap().is_empty());
}

/// M3 sale del órgano con un asunto abierto que lleva a I1. La passkey de M3 ya
/// no está activa en el registro, pero sí en el asunto: I1 no la da de alta, y
/// el asunto no se queda parado.
pub async fn passkey_de_otro_en_el_asunto<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_invitados());
    p.con_invitados(&["I1"]).await;
    p.abrir_con_invitados(ASUNTO, &["I1"]).await;
    let cambio = p
        .acto_del_registro("composicion", json!({ "cambios": [{ "sale": "M3" }] }))
        .await;
    let firma = [p.firma_con("M2", &p.passkey("M2"), &cambio)];
    let (codigo, r) = p.enviar_al_registro("M2", &cambio, &firma).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    rechazado(
        p.alta("I1", &p.passkey("M3")).await,
        "la credencial es la de M3 en el asunto A-7, que sigue abierto",
    );
    let (codigo, r) = p.alta("I1", &Passkey::nueva()).await;
    assert_eq!((codigo, &r["copias"]), (StatusCode::CREATED, &json!([ASUNTO])), "{r}");
}

/// Con un asunto abierto, M3 sale del órgano y a I1 se le retira la invitación.
/// Después se da de baja la passkey de cada uno (D75): la baja se copia al asunto,
/// y con ella ya no se entra ni se lee.
pub async fn baja_de_quien_ya_no_esta<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_invitados());
    p.con_invitados(&["I1"]).await;
    p.abrir_con_invitados(ASUNTO, &["I1"]).await;
    let (m3, i1) = (p.passkey("M3"), p.passkey("I1"));
    let (codigo, r) = p.invitar(json!([{ "retira": "I1" }]), &[]).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let acto = p
        .acto_del_registro("composicion", json!({ "cambios": [{ "sale": "M3" }] }))
        .await;
    let firma = [p.firma_con("M2", &p.passkey("M2"), &acto)];
    let (codigo, r) = p.enviar_al_registro("M2", &acto, &firma).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");

    // Siguen en el asunto, y la instancia dice qué passkeys les quedan.
    for quien in ["M3", "I1"] {
        assert_eq!(
            p.lee(quien, &format!("asuntos/{ASUNTO}/exportacion")).await,
            StatusCode::OK
        );
    }
    assert_eq!(
        p.posicion().await["salieron"],
        json!([
            { "miembro": "I1", "credenciales": [i1.credencial()] },
            { "miembro": "M3", "credenciales": [m3.credencial()] },
        ])
    );

    // Una que no era suya no se da de baja, ni la firma quien no da fe.
    let ajena = p
        .acto_de_credencial("baja_credencial", "I1", m3.credencial(), Some("robo"))
        .await;
    let firma = [p.firma_con("M2", &p.passkey("M2"), &ajena)];
    rechazado(
        p.enviar_al_registro("M2", &ajena, &firma).await,
        "la credencial no está activa",
    );
    for (miembro, suya) in [("M3", &m3), ("I1", &i1)] {
        let acto = p
            .acto_de_credencial("baja_credencial", miembro, suya.credencial(), Some("robo"))
            .await;
        let firma = [p.firma_con("M1", &p.passkey("M1"), &acto)];
        rechazado(
            p.enviar_al_registro("M1", &acto, &firma).await,
            "no es el miembro ni tiene el cargo que da fe",
        );
        let firma = [p.firma_con("M2", &p.passkey("M2"), &acto)];
        let (codigo, r) = p.enviar_al_registro("M2", &acto, &firma).await;
        assert_eq!((codigo, &r["copias"]), (StatusCode::CREATED, &json!([ASUNTO])), "{r}");
        assert_eq!(
            p.lee(miembro, &format!("asuntos/{ASUNTO}/exportacion")).await,
            StatusCode::FORBIDDEN
        );
    }
    // No queda nada que dar de baja, y el registro se sigue leyendo.
    let posicion = p.posicion().await;
    assert!(posicion.get("salieron").is_none(), "{posicion}");
    assert_eq!(posicion["composicion"].as_array().unwrap().len(), 2);
    // Otro alta, después de la baja de quien ya no está, entra como siempre.
    let (codigo, r) = p.alta("M1", &Passkey::nueva()).await;
    assert_eq!((codigo, &r["copias"]), (StatusCode::CREATED, &json!([ASUNTO])), "{r}");
}
