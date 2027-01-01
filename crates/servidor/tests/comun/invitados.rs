//! Los votantes invitados (D72, D74): personas que no son miembros del órgano.
//! Aquí, las invitaciones en el registro del órgano. Datos inventados.

use axum::http::StatusCode;
use serde_json::{Value, json};
use votaciones_servidor::{Almacen, Claves, Config};

use super::cliente::{OPERADOR, ORGANO};
use super::config;
use super::extremo::{Prueba, tipos_del_registro};
use super::passkey::Passkey;

const HORA: i64 = 3_600;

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
