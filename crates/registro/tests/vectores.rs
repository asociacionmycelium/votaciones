//! Los vectores de test del registro: `v1-a1.json` a `v19-a1.json` verifican, y
//! cada manipulación que genera el script de referencia en Python se detecta
//! (D20), con el primer fallo que dice su índice.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::path::PathBuf;

use serde_json::Value;
use votaciones_registro::formato::hash_entrada;
use votaciones_registro::{AVISO_ACTA_BORRADA, Aportado, Confianza, verificar, verificar_con};

fn ejemplos() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/registro/ejemplos")
}

fn leer(nombre: &str) -> Vec<u8> {
    std::fs::read(ejemplos().join(nombre)).unwrap_or_else(|e| panic!("{nombre}: {e}"))
}

fn confianza() -> Confianza {
    Confianza::desde_json(&String::from_utf8(leer("confianza-de-prueba.json")).unwrap()).unwrap()
}

#[test]
fn el_ejemplo_verifica() {
    let informe = verificar(&leer("v1-a1.json"), Some(&leer("v1-a1-acta.txt")), &confianza());
    assert!(informe.verifica(), "fallos: {:#?}", informe.fallos);
    // Las cinco firmas, el recuento y su resultado, los cuatro sellos y el acta.
    for esperado in [
        "entrada 0 (apertura): firma de M1 con webauthn",
        "entrada 7 (voto): firma de M3 con certificado",
        "cierre 8: recuento",
        "cierre 8: nivel 2: el resultado «adoptado» es el que dan las reglas",
        "sello acta_visada",
        "acta: coincide con el registro y con el sello del cierre",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|m| m.contains(esperado)),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    // Avisos: los sellos sin prueba y las passkeys ES256 (D21).
    assert_eq!(
        informe
            .avisos
            .iter()
            .filter(|a| a.contains("sin prueba de opentimestamps"))
            .count(),
        4
    );
    assert!(
        informe
            .avisos
            .iter()
            .any(|a| a.contains("de M1 con ES256: algoritmo en cuestión"))
    );
    assert!(
        informe
            .avisos
            .iter()
            .any(|a| a.contains("de M2 con ES256: algoritmo en cuestión"))
    );
    assert!(
        !informe.avisos.iter().any(|a| a.contains("M3")),
        "M3 firma con RSA: {:#?}",
        informe.avisos
    );
}

#[test]
fn v8_verifica_con_una_passkey_eddsa() {
    // V8: M2 firma con una passkey Ed25519 la constitución, su voto y el acta (D53).
    let informe = con_sus_recibos("v8", &leer("v8-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        "registro del órgano, entrada 0 (constitucion): firma de M2 con webauthn",
        "entrada 6 (voto): firma de M2 con webauthn",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|m| m.contains(esperado)),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    // Se acepta con aviso, como ES256 (D21).
    assert!(
        informe
            .avisos
            .iter()
            .any(|a| a.contains("de M2 con EdDSA: algoritmo en cuestión")),
        "{:#?}",
        informe.avisos
    );
    assert!(
        !informe.avisos.iter().any(|a| a.contains("de M2 con ES256")),
        "{:#?}",
        informe.avisos
    );
}

#[test]
fn el_algoritmo_y_la_clave_tienen_que_cuadrar() {
    // Una credencial que dice EdDSA con una clave P-256, y al revés (D53).
    let exp: Value = serde_json::from_slice(&leer("v8-a1.json")).unwrap();
    let apertura = &exp["entradas"][0]["contenido"];
    let acto = &apertura["acto"];
    let firma = &apertura["firma"];
    let censo = acto["censo"].as_array().unwrap();
    let m1 = censo.iter().find(|m| m["miembro"] == "M1").unwrap();
    let m2 = censo.iter().find(|m| m["miembro"] == "M2").unwrap();
    let instancia = votaciones_registro::firmas::Instancia {
        origen: acto["instancia"]["origen"].as_str().unwrap(),
        rp_id: acto["instancia"]["rp_id"].as_str().unwrap(),
    };
    let mut cred = m1["credenciales"][0].clone();
    assert!(votaciones_registro::firmas::verificar_webauthn(acto, firma, &cred, &instancia).is_ok());
    cred["alg"] = "EdDSA".into();
    let fallo = votaciones_registro::firmas::verificar_webauthn(acto, firma, &cred, &instancia).unwrap_err();
    assert_eq!(fallo.0, "la clave pública del censo no es Ed25519 en SPKI");
    let mut cred = m1["credenciales"][0].clone();
    cred["clave_publica"] = m2["credenciales"][0]["clave_publica"].clone();
    let fallo = votaciones_registro::firmas::verificar_webauthn(acto, firma, &cred, &instancia).unwrap_err();
    assert_eq!(fallo.0, "la clave pública del censo no es P-256 en SPKI");
}

#[test]
fn una_clave_ed25519_de_orden_pequeno_no_vale() {
    // El voto de M2 en V8 con el punto neutro como clave y una firma (R neutro,
    // S = 0) que, sin la comprobación estricta, valdría para cualquier acto
    // (D53). El script da el mismo fallo (`clave_de_orden_pequeno_no_vale`).
    let exp: Value = serde_json::from_slice(&leer("v8-a1.json")).unwrap();
    let votos: Vec<&Value> = exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["cabecera"]["tipo"] == "voto")
        .collect();
    let contenido = &votos[1]["contenido"];
    let instancia_json = &exp["entradas"][0]["contenido"]["acto"]["instancia"];
    let instancia = votaciones_registro::firmas::Instancia {
        origen: instancia_json["origen"].as_str().unwrap(),
        rp_id: instancia_json["rp_id"].as_str().unwrap(),
    };
    let mut neutro = [0u8; 32];
    neutro[0] = 1;
    let mut spki = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    spki.extend_from_slice(&neutro);
    let cred = serde_json::json!({
        "metodo": "webauthn", "id": contenido["firma"]["credencial"], "alg": "EdDSA",
        "clave_publica": votaciones_registro::formato::b64u(&spki),
    });
    let mut firma = contenido["firma"].clone();
    firma["firma"] = votaciones_registro::formato::b64u(&[&neutro[..], &[0u8; 32]].concat()).into();
    let fallo =
        votaciones_registro::firmas::verificar_webauthn(&contenido["acto"], &firma, &cred, &instancia).unwrap_err();
    assert_eq!(fallo.0, "firma WebAuthn no válida");
}

#[test]
fn v9_verifica_con_un_certificado_ecdsa() {
    // V9: M3 firma con un certificado ECDSA P-384 (SHA-384) de una AC ECDSA P-256
    // la constitución y su voto (D54).
    let informe = con_sus_recibos("v9", &leer("v9-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        "registro del órgano, entrada 0 (constitucion): firma de M3 con certificado",
        "entrada 7 (voto): firma de M3 con certificado",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|m| m.contains(esperado)),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    // P-384 no está en cuestión (D21): no se avisa de M3.
    assert!(
        !informe.avisos.iter().any(|a| a.contains("M3")),
        "{:#?}",
        informe.avisos
    );
}

#[test]
fn v10_verifica_con_una_firma_cades() {
    // V10: M3 firma en CAdES-B, con atributos firmados, la constitución y su voto (D55).
    let informe = con_sus_recibos("v10", &leer("v10-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        "registro del órgano, entrada 0 (constitucion): firma de M3 con certificado",
        "entrada 7 (voto): firma de M3 con certificado",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|m| m.contains(esperado)),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
}

#[test]
fn v11_cuenta_el_voto_de_bloqueo() {
    // V11: unas reglas con bloqueo que cuenta como en contra; M2 bloquea (D57).
    // El recuento lo lleva aparte, y el nivel 2 lo convierte: se rechaza.
    let informe = con_sus_recibos("v11", &leer("v11-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        r#"cierre 8: recuento {"a_favor":1,"abstencion":0,"bloqueo":1,"en_contra":1}"#,
        "cierre 8: nivel 2: el resultado «rechazado» es el que dan las reglas",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|m| m.contains(esperado)),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
}

/// El voto de M3 en V10 (CAdES-B), con sus atributos firmados cambiados por
/// `cambiar`, pasado por `verificar_certificado`: el fallo que da.
fn cades_de_v10_cambiada(cambiar: impl FnOnce(&mut Vec<x509_cert::attr::Attribute>)) -> String {
    use der::{Decode, Encode};
    use votaciones_registro::formato::{b64u, de_b64u, jcs};
    let exp: Value = serde_json::from_slice(&leer("v10-a1.json")).unwrap();
    let voto = exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["cabecera"]["tipo"] == "voto" && e["contenido"]["acto"]["miembro"] == "M3")
        .unwrap();
    let acto = &voto["contenido"]["acto"];
    let m3 = exp["entradas"][0]["contenido"]["acto"]["censo"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["miembro"] == "M3")
        .unwrap()
        .clone();
    let cms_der = de_b64u(voto["contenido"]["firma"]["cms"].as_str().unwrap()).unwrap();
    let mut info = cms::content_info::ContentInfo::from_der(&cms_der).unwrap();
    let mut datos: cms::signed_data::SignedData = info.content.decode_as().unwrap();
    let mut firmantes: Vec<_> = datos.signer_infos.0.iter().cloned().collect();
    let mut atributos: Vec<_> = firmantes[0].signed_attrs.take().unwrap().iter().cloned().collect();
    cambiar(&mut atributos);
    // `SetOfVec` ordena y no admite dos elementos iguales: se arma sin comprobarlo.
    firmantes[0].signed_attrs = Some(der::asn1::SetOfVec::from_iter(atributos).unwrap());
    datos.signer_infos = cms::signed_data::SignerInfos(der::asn1::SetOfVec::from_iter(firmantes).unwrap());
    info.content = der::Any::encode_from(&datos).unwrap();
    let firma = serde_json::json!({"metodo": "certificado", "cms": b64u(&info.to_der().unwrap())});
    votaciones_registro::firmas::verificar_certificado(
        &jcs(acto).unwrap(),
        &firma,
        &m3["credenciales"][0],
        &confianza(),
        1_780_000_000,
    )
    .unwrap_err()
    .0
}

#[test]
fn los_atributos_firmados_de_una_firma_cades() {
    // D55: lo que no tiene vector de manipulación. Cambiar un atributo rompe la
    // firma, así que lo que pasa las comprobaciones de los atributos acaba en
    // «firma con certificado no válida».
    use const_oid::db::rfc5911::{ID_AA_SIGNING_CERTIFICATE_V_2, ID_MESSAGE_DIGEST};
    let repite = "la firma CMS repite un atributo firmado o le da más de un valor";
    let falta = "la firma CMS no lleva los atributos firmados content-type y message-digest";
    let no_valida = "firma con certificado no válida";
    // message-digest con dos valores.
    assert_eq!(
        cades_de_v10_cambiada(|atributos| {
            let md = atributos.iter_mut().find(|a| a.oid == ID_MESSAGE_DIGEST).unwrap();
            let otro = der::Any::new(der::Tag::OctetString, vec![0; 32]).unwrap();
            md.values.insert(otro).unwrap();
        }),
        repite
    );
    // Sin message-digest.
    assert_eq!(
        cades_de_v10_cambiada(|atributos| atributos.retain(|a| a.oid != ID_MESSAGE_DIGEST)),
        falta
    );
    // signing-certificate-v2 con SHA-384 explícito y el resumen bueno, y con un
    // issuerSerial que no es el del certificado: pasan los atributos.
    let cert_der = {
        let exp: Value = serde_json::from_slice(&leer("v10-a1.json")).unwrap();
        let censo = exp["entradas"][0]["contenido"]["acto"]["censo"].clone();
        let m3 = censo
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["miembro"] == "M3")
            .unwrap()
            .clone();
        votaciones_registro::formato::de_b64u(m3["credenciales"][0]["certificado"].as_str().unwrap()).unwrap()
    };
    let con_scv2 = |id: Vec<u8>| {
        move |atributos: &mut Vec<x509_cert::attr::Attribute>| {
            let a = atributos
                .iter_mut()
                .find(|a| a.oid == ID_AA_SIGNING_CERTIFICATE_V_2)
                .unwrap();
            let secuencia = |c: &[u8]| [&[0x30, c.len() as u8][..], c].concat();
            let nuevo = <der::Any as der::Decode>::from_der(&secuencia(&secuencia(&secuencia(&id)))).unwrap();
            a.values = der::asn1::SetOfVec::from_iter([nuevo]).unwrap();
        }
    };
    use sha2::Digest;
    let alg_sha384 = hex("300d06096086480165030402020500");
    let hash384 = [hex("0430"), sha2::Sha384::digest(&cert_der).to_vec()].concat();
    assert_eq!(
        cades_de_v10_cambiada(con_scv2([alg_sha384, hash384].concat())),
        no_valida
    );
    let hash256 = [hex("0420"), sha2::Sha256::digest(&cert_der).to_vec()].concat();
    let issuer_serial_ajeno = hex("3009300430020500020101");
    assert_eq!(
        cades_de_v10_cambiada(con_scv2([hash256, issuer_serial_ajeno].concat())),
        no_valida
    );
    // Con SHA-1 en ESSCertIDv2.
    assert_eq!(
        cades_de_v10_cambiada(con_scv2([hex("300706052b0e03021a"), hex("0414"), vec![0; 20]].concat())),
        "el atributo signing-certificate-v2 de la firma CMS no usa SHA-256, SHA-384 ni SHA-512"
    );
    // Un signing-certificate-v2 que no se puede leer.
    assert_eq!(
        cades_de_v10_cambiada(con_scv2(hex("0101ff"))),
        "el atributo signing-certificate-v2 de la firma CMS no es el certificado del censo"
    );
}

#[test]
fn el_algoritmo_de_la_clave_de_un_certificado() {
    // D54: RSA, ECDSA con P-256 (ES256, con aviso) o con P-384; otra clave es un
    // fallo, el mismo que da el script (`certificado_p521_no_vale`).
    use votaciones_registro::firmas::algoritmo_de_clave;
    use votaciones_registro::formato::de_b64u;
    let censo_de = |variante: &str| -> Vec<Value> {
        let exp: Value = serde_json::from_slice(&leer(&format!("{variante}-a1.json"))).unwrap();
        exp["entradas"][0]["contenido"]["acto"]["censo"]
            .as_array()
            .unwrap()
            .clone()
    };
    let spki_del_certificado = |miembro: &Value| -> Vec<u8> {
        use der::{Decode, Encode};
        let der = de_b64u(miembro["credenciales"][0]["certificado"].as_str().unwrap()).unwrap();
        let cert = x509_cert::Certificate::from_der(&der).unwrap();
        cert.tbs_certificate().subject_public_key_info().to_der().unwrap()
    };
    let m3 = |variante: &str| censo_de(variante).into_iter().find(|m| m["miembro"] == "M3").unwrap();
    assert_eq!(algoritmo_de_clave(&spki_del_certificado(&m3("v1"))).unwrap(), "RSA");
    assert_eq!(
        algoritmo_de_clave(&spki_del_certificado(&m3("v9"))).unwrap(),
        "ECDSA-P384"
    );
    let m1 = censo_de("v1").into_iter().find(|m| m["miembro"] == "M1").unwrap();
    let p256 = de_b64u(m1["credenciales"][0]["clave_publica"].as_str().unwrap()).unwrap();
    assert_eq!(algoritmo_de_clave(&p256).unwrap(), "ES256");
    // Una clave P-521 (id-ecPublicKey, secp521r1) y una Ed25519.
    let mut p521 = hex("30819b301006072a8648ce3d020106052b810400230381860004");
    p521.resize(p521.len() + 132, 1);
    let ed25519 = [hex("302a300506032b6570032100"), vec![1; 32]].concat();
    for clave in [p521, ed25519] {
        assert_eq!(
            algoritmo_de_clave(&clave).unwrap_err().0,
            "clave del certificado que este verificador no implementa (RSA, ECDSA con P-256 o P-384)"
        );
    }
}

fn hex(texto: &str) -> Vec<u8> {
    (0..texto.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&texto[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn el_ejemplo_en_sesion_verifica() {
    // V2: M2 se opone, el asunto pasa a sesión y se adopta con M1 y M2 presentes.
    let informe = verificar(&leer("v2-a1.json"), Some(&leer("v2-a1-acta.txt")), &confianza());
    assert!(informe.verifica(), "fallos: {:#?}", informe.fallos);
    for esperado in [
        "entrada 2 (oposicion): firma de M2 con webauthn",
        "entrada 3 (fin_procedimiento_escrito): pasa_a_sesion",
        "entrada 4 (convocatoria): firma de M1 con webauthn",
        "entrada 6 (asistencia): firma de M2 con webauthn",
        "nivel 2: plazos del procedimiento escrito",
        "nivel 2: plazos de la sesión convocada en la entrada 4",
        "cierre 10: nivel 2: el resultado «adoptado» es el que dan las reglas",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|m| m.contains(esperado)),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    assert!(
        !informe.avisos.iter().any(|a| a.contains("nivel 2")),
        "{:#?}",
        informe.avisos
    );
}

#[test]
fn las_cabeceras_dan_la_misma_cadena_que_python() {
    // Dos implementaciones independientes: el hash que calcula Rust de cada
    // cabecera es el «anterior» que escribió Python en la siguiente.
    let exp: Value = serde_json::from_slice(&leer("v1-a1.json")).unwrap();
    let entradas = exp["entradas"].as_array().unwrap();
    for par in entradas.windows(2) {
        assert_eq!(
            hash_entrada(&par[0]["cabecera"]).unwrap(),
            par[1]["cabecera"]["anterior"].as_str().unwrap()
        );
    }
}

#[test]
fn sin_ancla_de_confianza_la_firma_con_certificado_no_vale() {
    let informe = verificar(&leer("v1-a1.json"), None, &Confianza::vacia());
    // El voto de M3 no vale, y por eso tampoco el recuento del cierre.
    assert_eq!(
        informe.fallos[0],
        "entrada 7 (voto): el certificado no encadena con ninguna autoridad de confianza"
    );
    assert!(
        informe
            .fallos
            .iter()
            .all(|f| f.starts_with("entrada 7") || f.starts_with("cierre 8")),
        "{:#?}",
        informe.fallos
    );
}

#[test]
fn cada_manipulacion_se_detecta() {
    let indice: Value = serde_json::from_slice(&leer("manipulaciones/indice.json")).unwrap();
    let casos = indice["casos"].as_array().unwrap();
    assert_eq!(casos.len(), 180);
    let confianza = confianza();
    for caso in casos {
        let fichero = caso["fichero"].as_str().unwrap();
        assert!(!leer(caso["original"].as_str().unwrap()).is_empty(), "{fichero}");
        let acta = caso["acta"].as_str().map(leer);
        // Los casos del registro del órgano traen el suyo, y los de los recibos,
        // también sus recibos; los demás van sin ellos.
        let organo = caso["organo"].as_str().map(|o| leer(&format!("manipulaciones/{o}")));
        let recibos = caso["recibos"].as_str().map(|r| leer(&format!("manipulaciones/{r}")));
        let libro = caso["libro"].as_str().map(|l| leer(&format!("manipulaciones/{l}")));
        let aportado = Aportado {
            acta: acta.as_deref(),
            organo: organo.as_deref(),
            recibos: recibos.as_deref(),
            libro: libro.as_deref(),
        };
        let informe = verificar_con(&leer(&format!("manipulaciones/{fichero}")), &aportado, &confianza);
        assert!(
            !informe.verifica(),
            "NO se detecta: {} ({fichero})",
            caso["descripcion"]
        );
        // Las dos implementaciones lo detectan por el mismo motivo. Los de nivel
        // 2 los detecta solo el motor de reglas: el script no tiene nivel 2.
        assert_eq!(informe.fallos[0], caso["primer_fallo"].as_str().unwrap(), "{fichero}");
        let nivel = caso["nivel"].as_u64().unwrap();
        assert_eq!(
            informe.fallos[0].contains("nivel 2"),
            nivel == 2,
            "{fichero}: nivel {nivel}"
        );
    }
}

fn con_su_organo(variante: &str) -> votaciones_registro::Informe {
    let acta = leer(&format!("{variante}-a1-acta.txt"));
    let organo = leer(&format!("{variante}-organo.json"));
    let aportado = Aportado {
        acta: Some(&acta),
        organo: Some(&organo),
        recibos: None,
        libro: None,
    };
    verificar_con(&leer(&format!("{variante}-a1.json")), &aportado, &confianza())
}

fn con_sus_recibos(variante: &str, recibos: &[u8]) -> votaciones_registro::Informe {
    let acta = leer(&format!("{variante}-a1-acta.txt"));
    let organo = leer(&format!("{variante}-organo.json"));
    let aportado = Aportado {
        acta: Some(&acta),
        organo: Some(&organo),
        recibos: Some(recibos),
        libro: None,
    };
    verificar_con(&leer(&format!("{variante}-a1.json")), &aportado, &confianza())
}

#[test]
fn los_ejemplos_verifican_con_su_registro_del_organo() {
    for variante in ["v1", "v2"] {
        let informe = con_su_organo(variante);
        assert!(informe.verifica(), "{variante}: {:#?}", informe.fallos);
        for esperado in [
            "registro del órgano: cadena y compromisos de 3 entradas",
            "registro del órgano, entrada 0 (constitucion): firma de M1 con webauthn",
            "registro del órgano, entrada 0 (constitucion): firma de M3 con certificado",
            "registro del órgano, entrada 0 (constitucion): clave de la instancia ML-DSA-87",
            "registro del órgano, sello asunto_cerrado: compromiso de la cabeza en la entrada 2",
            "paso 9: el censo es la composición del registro del órgano en su entrada 0",
            "paso 10: asunto número 1 del registro del órgano, en su entrada 1",
            "paso 10: el registro del órgano cierra el asunto en su último sello",
        ] {
            assert!(
                informe.ok.iter().any(|m| m == esperado),
                "{variante}: falta «{esperado}»: {:#?}",
                informe.ok
            );
        }
        // Con él, ya no se avisa de que faltan los pasos 9 y 10.
        assert!(!informe.avisos.iter().any(|a| a.contains("pasos 9 y 10")));
        // El nivel 2 sigue después de los pasos 9 y 10.
        assert!(
            informe
                .ok
                .iter()
                .any(|m| m.contains("nivel 2: el resultado «adoptado»"))
        );
    }
}

#[test]
fn v3_verifica_con_las_altas_y_bajas_de_credenciales() {
    let informe = con_sus_recibos("v3", &leer("v3-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        // Sin el registro del órgano: la copia se comprueba con el censo y las reglas del asunto (D37)
        "entrada 4 (credencial): alta de una credencial de M1, firmada con ella y por M2",
        "entrada 5 (credencial): baja de una credencial de M1 (sustitucion), firmada por M1",
        // M1 vota con la passkey nueva, y M3 con la passkey que dio de alta antes de abrir
        "entrada 7 (voto): firma de M1 con webauthn",
        "entrada 9 (voto): firma de M3 con webauthn",
        // Con él: el censo es el estado después del alta de M3, y cada copia está en su posición
        "paso 9: el censo es la composición del registro del órgano en su entrada 1",
        "paso 9: la entrada 4 (credencial) copia la entrada 3 del registro del órgano",
        "paso 9: la entrada 5 (credencial) copia la entrada 4 del registro del órgano",
        "paso 10: asunto número 1 del registro del órgano, en su entrada 2",
    ] {
        assert!(
            informe.ok.iter().any(|m| m == esperado),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    assert!(
        !informe
            .avisos
            .iter()
            .any(|a| a.contains("copia") || a.contains("da fe")),
        "{:#?}",
        informe.avisos
    );
}

#[test]
fn v4_verifica_con_cambios_de_composicion_y_la_rotacion_de_la_clave() {
    let informe = con_sus_recibos("v4", &leer("v4-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        // Antes de abrir, M3 sale y entra M4; con el asunto abierto, M2 deja la Secretaría a M5 (D42)
        "registro del órgano, entrada 1 (composicion): sale M3, entra M4 (tesoreria); firmado por M4 y M2",
        "registro del órgano, entrada 3 (composicion): sale M2, entra M5 (secretaria); firmado por M5 y M2",
        "registro del órgano, entrada 4 (alta_credencial): alta de una credencial de M1, firmada con ella y por M5",
        "registro del órgano, entrada 6 (clave_instancia): clave de la instancia nueva (rotacion), firmada por M5",
        // El censo es el estado después de la primera composición; la segunda no se copia
        "paso 9: el censo es la composición del registro del órgano en su entrada 1",
        "paso 9: la entrada 4 (credencial) copia la entrada 4 del registro del órgano",
        "paso 9: la entrada 5 (credencial) copia la entrada 5 del registro del órgano",
        // En el asunto, M5 no está en el censo: su firma la comprueba el registro del órgano
        "entrada 4 (credencial): alta de una credencial de M1, firmada con ella y por M5, que no está en el censo",
        // M2 ya no está en el órgano, pero sí en el censo del asunto: vota y levanta el acta
        "entrada 8 (voto): firma de M2 con webauthn",
        // El recibo de la apertura va con la clave de la constitución, y los de después de la rotación, con la nueva (D43)
        "paso 11, recibo 0: entrada 0 (apertura), firmado con la clave de la instancia",
        "paso 11, recibo 3: entrada 9 (voto), firmado con la clave de la instancia",
    ] {
        assert!(
            informe.ok.iter().any(|m| m == esperado),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    assert!(
        !informe
            .avisos
            .iter()
            .any(|a| a.contains("censo") || a.contains("da fe") || a.contains("compromiso")),
        "{:#?}",
        informe.avisos
    );
}

#[test]
fn v5_termina_sin_votacion() {
    // Un asunto que no se vota (D46): el fin sin votación fija la última versión,
    // y el acta, sus firmas y el sello van detrás, como en uno que se vota.
    let informe = con_sus_recibos("v5", &leer("v5-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        "entrada 4 (fin_sin_votacion): se da cuenta de la versión v2; el asunto termina sin votación",
        "sello fin_sin_votacion: compromiso de la cabeza en la entrada 4",
        "acta: coincide con el registro y con el sello del cierre",
        "acta firmada: levanta, visa",
        "paso 10: el registro del órgano cierra el asunto en su último sello",
    ] {
        assert!(
            informe.ok.iter().any(|m| m == esperado),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    // Ni cierres ni nada que el nivel 2 no sepa leer
    assert!(!informe.ok.iter().any(|m| m.starts_with("cierre")), "{:#?}", informe.ok);
    assert!(
        !informe.avisos.iter().any(|a| a.contains("nivel 2")),
        "{:#?}",
        informe.avisos
    );
}

#[test]
fn v12_lleva_los_acuses_de_lectura() {
    // Como V5, con unas reglas que piden el acuse (D59): M1 acusa la v1 y la v2, M3
    // la v2 y M2 ninguna. El fin llega igual, y el nivel 2 comprueba los acuses.
    let informe = con_sus_recibos("v12", &leer("v12-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        "entrada 2 (enterado): firma de M1 con webauthn",
        "entrada 5 (enterado): firma de M1 con webauthn",
        "entrada 6 (enterado): firma de M3 con certificado",
        "entrada 7 (fin_sin_votacion): se da cuenta de la versión v2; el asunto termina sin votación",
        "nivel 2: plazos de los acuses de lectura",
        "acta firmada: levanta, visa",
        "paso 10: el registro del órgano cierra el asunto en su último sello",
    ] {
        assert!(
            informe.ok.iter().any(|m| m == esperado),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    assert!(
        !informe.avisos.iter().any(|a| a.contains("nivel 2")),
        "{:#?}",
        informe.avisos
    );
}

#[test]
fn v13_cuenta_el_primer_voto() {
    // M2 vota a favor y después en contra, con unas reglas que no permiten cambiar
    // el voto (D67): vale el primero, el acuerdo se adopta y el verificador avisa.
    let informe = con_sus_recibos("v13", &leer("v13-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        "cierre 9: recuento {\"a_favor\":2,\"abstencion\":0,\"en_contra\":1}",
        "cierre 9: nivel 2: el resultado «adoptado» es el que dan las reglas",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|m| m == esperado),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    let repetidos: Vec<_> = informe
        .avisos
        .iter()
        .filter(|a| a.contains("ya había votado"))
        .collect();
    assert_eq!(
        repetidos,
        [
            "entrada 8 (voto): M2 ya había votado en la ronda 1 y las reglas no permiten cambiar el voto: \
          vale el de la entrada 6"
        ]
    );
}

#[test]
fn v14_no_cuenta_el_voto_de_quien_declara_un_conflicto() {
    // M3 vota en contra y después declara un conflicto, con unas reglas que lo
    // excluyen de la votación (D69): su voto no cuenta y el verificador avisa.
    let informe = con_sus_recibos("v14", &leer("v14-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        "cierre 9: recuento {\"a_favor\":2,\"abstencion\":0,\"en_contra\":0}",
        "cierre 9: nivel 2: el resultado «adoptado» es el que dan las reglas",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|m| m == esperado),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    let excluidos: Vec<_> = informe.avisos.iter().filter(|a| a.contains("conflicto")).collect();
    assert_eq!(
        excluidos,
        [
            "entrada 7 (voto): M3 declaró un conflicto de intereses en la entrada 8 y las reglas lo excluyen de la \
          votación: su voto no cuenta en la ronda 1"
        ]
    );
}

#[test]
fn v15_admite_miembros_sin_credencial() {
    // M4 está en la constitución sin credencial y M5 entra después sin ella (D68):
    // no firman, y el verificador lo avisa. M4 da de alta su primera passkey con el
    // asunto abierto, y desde entonces firma su asistencia y su voto.
    let informe = con_sus_recibos("v15", &leer("v15-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        "registro del órgano, entrada 1 (composicion): entra M5 (vocalia), sin credencial; firmado por M2",
        "cierre 13: nivel 2: el resultado «adoptado» es el que dan las reglas",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|m| m == esperado),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    let sin_credencial: Vec<_> = informe.avisos.iter().filter(|a| a.contains("sin credencial")).collect();
    assert_eq!(
        sin_credencial,
        [
            "registro del órgano, entrada 0 (constitucion): 1 miembro(s) sin credencial (M4): los respaldan las \
             firmas de los demás",
            "registro del órgano, entrada 1 (composicion): 1 miembro(s) sin credencial (M5): los respalda solo la \
             firma de quien da fe",
        ]
    );
}

#[test]
fn v16_cuenta_los_votos_registrados() {
    // M2 registra y M1 confirma los votos en papel de M3 y M4 (D68). M3 firma
    // después el suyo, distinto: vale el que firma, y se avisa. Cuenta uno registrado.
    let informe = con_sus_recibos("v16", &leer("v16-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        "entrada 9 (registrado_en_sesion): voto de M3, M4; registra M2 y confirma M1",
        "entrada 9 (registrado_en_sesion): nivel 2: las reglas admiten lo que registra",
        "cierre 11: recuento {\"a_favor\":3,\"abstencion\":0,\"en_contra\":1}",
        "cierre 11: nivel 2: el resultado «adoptado» es el que dan las reglas",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|m| m == esperado),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    let registrados: Vec<_> = informe.avisos.iter().filter(|a| a.contains("registra")).collect();
    assert_eq!(
        registrados,
        [
            "entrada 9 (registrado_en_sesion): el voto registrado de M3 en la ronda 1 no es el que firmó en la \
             entrada 10: vale el que firmó",
            "cierre 11: 1 de los votos que cuentan no los firmó su titular: los registraron y confirmaron otros dos \
             miembros",
        ]
    );
}

#[test]
fn v17_cuenta_el_voto_delegado() {
    // M3 no asiste y delegó en M1, que vota también en su nombre (D71). Sin ese
    // voto habría empate.
    let informe = con_sus_recibos("v17", &leer("v17-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        "entrada 9 (voto_delegado): firma de M1 en nombre de M3 con webauthn",
        "cierre 10: recuento {\"a_favor\":2,\"abstencion\":0,\"en_contra\":1}",
        "cierre 10: 1 de los votos que cuentan los firmó quien representa a su titular",
        "cierre 10: nivel 2: el resultado «adoptado» es el que dan las reglas",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|m| m == esperado),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    // Votar por quien delega es lo que dicen las reglas: no se avisa.
    assert!(
        !informe
            .avisos
            .iter()
            .any(|a| a.contains("delega") || a.contains("en nombre de")),
        "{:#?}",
        informe.avisos
    );
}

#[test]
fn v18_cuenta_el_voto_del_invitado() {
    // I1 no es miembro del órgano y vota en este asunto (D72). M3 no asiste, y sin
    // el voto de I1 habría empate.
    let informe = con_sus_recibos("v18", &leer("v18-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        "entrada 11 (voto): firma de I1 con webauthn",
        "entrada 0 (apertura): nivel 2: las reglas admiten sus votantes invitados",
        "cierre 12: recuento {\"a_favor\":2,\"abstencion\":0,\"en_contra\":1}",
        "cierre 12: nivel 2: el resultado «adoptado» es el que dan las reglas",
        "registro del órgano, entrada 1 (invitados): invita a I1, invita a I2; firmado por I1 y I2 y M2",
        "registro del órgano, entrada 5 (invitados): retira la invitación de I2; firmado por M2",
        "paso 9: I1, votante invitado, está en el registro del órgano en su entrada 1, y quien abre no dio fe de sus \
         credenciales",
        "paso 9: la entrada 3 (credencial) copia la entrada 3 del registro del órgano",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|m| m == esperado),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
}

#[test]
fn v19_da_de_baja_a_quien_ya_no_esta() {
    // Con el asunto abierto, I1 deja de estar invitado y M3 sale del órgano. Se
    // les da de baja después una passkey a cada uno, y se copia al asunto (D75).
    let informe = con_sus_recibos("v19", &leer("v19-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        "registro del órgano, entrada 7 (baja_credencial): baja de una credencial de I1, que ya no está en el órgano ni \
         entre sus invitados (robo), firmada por I1",
        "registro del órgano, entrada 8 (baja_credencial): baja de una credencial de M3, que ya no está en el órgano ni \
         entre sus invitados (perdida), firmada por M2",
        "entrada 5 (credencial): baja de una credencial de I1 (robo), firmada por I1",
        "paso 9: la entrada 6 (credencial) copia la entrada 8 del registro del órgano",
    ] {
        assert!(
            informe.ok.iter().any(|m| m == esperado),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
}

#[test]
fn siempre_se_avisa_de_los_votantes_invitados() {
    let aviso = "el asunto tiene 1 votante(s) invitado(s), que no son miembros del órgano (I1)";
    let avisa = |fichero: &str| {
        let informe = verificar(&leer(fichero), None, &confianza());
        informe.avisos.iter().filter(|a| *a == aviso).count()
    };
    assert_eq!(avisa("v18-a1.json"), 1);
    // También con el asunto recién abierto, y aunque algo falle.
    assert_eq!(avisa("manipulaciones/169-v18-abre-sin-el-cargo.json"), 1);
    assert_eq!(avisa("v17-a1.json"), 0);
}

/// Los avisos de los votos delegados y registrados de una manipulación.
fn avisos_de_los_votos(fichero: &str) -> Vec<String> {
    verificar(&leer(&format!("manipulaciones/{fichero}.json")), None, &confianza())
        .avisos
        .into_iter()
        .filter(|a| a.contains("(voto_delegado)") || a.contains("(registrado_en_sesion): el voto"))
        .collect()
}

#[test]
fn se_avisa_de_cada_voto_delegado_que_no_vale() {
    // El voto no cuenta, y se dice por qué: ninguno de estos es un fallo de su
    // entrada (D71). Lo que falla en cada caso es un cierre que cuenta mal.
    for (fichero, aviso) in [
        (
            "116-v17-cuenta-el-del-representante",
            "el voto de M1 en nombre de M3 en la ronda 1 no es el que firmó en la entrada 10: vale el que firmó",
        ),
        (
            "117-v17-representante-con-conflicto",
            "el voto de M1 en nombre de M3 no cuenta en la ronda 1: a M1 lo excluye de la votación el conflicto de \
             intereses de la entrada 10",
        ),
        (
            "118-v17-delega-quien-asiste",
            "el voto de M1 en nombre de M3 no cuenta en la ronda 1: M3 asiste",
        ),
        (
            "119-v17-representante-que-se-fue",
            "el voto de M1 en nombre de M3 no cuenta en la ronda 1: M1 no asiste",
        ),
        (
            "120-v17-delegacion-para-otra-convocatoria",
            "el voto de M1 en nombre de M3 no cuenta en la ronda 1: la delegación es para otra convocatoria",
        ),
        (
            "121-v17-delegacion-tardia",
            "el voto de M1 en nombre de M3 no cuenta en la ronda 1: la delegación es posterior a la apertura de la \
             votación",
        ),
        (
            "122-v17-mas-delegaciones-del-maximo",
            "el voto de M1 en nombre de M3 no cuenta en la ronda 1: M1 ya recibe el máximo de delegaciones",
        ),
        (
            "123-v17-cuenta-el-segundo-voto-delegado",
            "M1 ya había votado en nombre de M3 en la ronda 1 y las reglas no permiten cambiar el voto: vale el de la \
             entrada 9",
        ),
        (
            "124-v17-reglas-que-no-admiten-delegar",
            "el voto de M1 en nombre de M3 no cuenta en la ronda 1: las reglas no admiten la delegación de voto",
        ),
        (
            "125-v17-registrado-por-delante-del-representante",
            "el voto registrado de M3 en la ronda 1 no es el que firmó M1 en su nombre en la entrada 9: vale el que \
             firmó M1",
        ),
    ] {
        let avisos = avisos_de_los_votos(fichero);
        assert_eq!(avisos.len(), 1, "{fichero}: {avisos:#?}");
        assert!(avisos[0].ends_with(&format!("): {aviso}")), "{fichero}: {avisos:#?}");
    }
}

#[test]
fn una_constitucion_sin_ninguna_credencial_es_un_fallo() {
    // Nadie la firma: no hay nada que la respalde (D68). La constitución se vacía de
    // credenciales y de firmas, sin rehacer la cadena.
    let mut organo: Value = serde_json::from_slice(&leer("v1-organo.json")).unwrap();
    let contenido = &mut organo["entradas"][0]["contenido"];
    for m in contenido["acto"]["composicion"].as_array_mut().unwrap() {
        m["credenciales"] = serde_json::json!([]);
    }
    contenido["firmas"] = serde_json::json!([]);
    let informe =
        votaciones_registro::verificar_organo(&serde_json::to_vec(&organo).unwrap(), &confianza(), Some("secretaria"));
    assert!(
        informe
            .fallos
            .iter()
            .any(|f| f.ends_with("ningún miembro tiene una credencial con la que firmar")),
        "{:#?}",
        informe.fallos
    );
}

#[test]
fn un_acuse_que_no_cita_una_version_es_un_fallo() {
    // Sin una versión anterior que citar, el acuse no vale (D59). Se cambia el acto
    // y su firma deja de valer, pero el fallo de la cita va antes.
    let mut exp: Value = serde_json::from_slice(&leer("v12-a1.json")).unwrap();
    let acto = &mut exp["entradas"][2]["contenido"]["acto"];
    acto["entrada_version"] = Value::String("00".repeat(32));
    let informe = verificar(&serde_json::to_vec(&exp).unwrap(), None, &confianza());
    assert!(
        informe
            .fallos
            .iter()
            .any(|f| f == "entrada 2 (enterado): el acuse no cita una versión anterior de la propuesta"),
        "{:#?}",
        informe.fallos
    );
}

#[test]
fn v6_visa_quien_sustituye_a_la_presidencia() {
    // Con el asunto abierto, un cambio de composición da la Presidencia a M3, que
    // visa el acta citando esa posición del registro del órgano (D50).
    let informe = con_sus_recibos("v6", &leer("v6-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        "paso 9: en la posición 2 del registro del órgano, M3 tiene el cargo con el que firma la entrada 11 (firma_acta)",
        "entrada 11 (firma_acta): nivel 2: M3 firma como quien la visa con el cargo que tiene en el registro del órgano (paso 9)",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|m| m == esperado),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    assert!(
        !informe.avisos.iter().any(|a| a.contains("D50")),
        "{:#?}",
        informe.avisos
    );
    // Sin el registro del órgano, el cargo de M3 no se comprueba: se avisa.
    let sin = verificar(&leer("v6-a1.json"), Some(&leer("v6-a1-acta.txt")), &confianza());
    assert!(sin.verifica(), "{:#?}", sin.fallos);
    assert!(
        sin.avisos.contains(
            &"entrada 11 (firma_acta): M3 firma el acta como quien la visa con el cargo «presidencia» del registro del órgano; sin el registro del órgano no se comprueba (D50)"
                .to_string()
        ),
        "{:#?}",
        sin.avisos
    );
}

#[test]
fn v7_el_cargo_que_da_fe_cambia_con_el_asunto_abierto() {
    // Con el asunto abierto, el cargo que da fe pasa de la Secretaría a la
    // Presidencia en el registro del órgano, y M1, de la Presidencia, da fe del
    // alta de M3, que se copia al asunto (D51).
    let informe = con_sus_recibos("v7", &leer("v7-a1-recibos.json"));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for esperado in [
        "registro del órgano, entrada 2 (composicion): el cargo que da fe pasa de secretaria a presidencia; firmado por M2",
        "registro del órgano, entrada 3 (alta_credencial): alta de una credencial de M3, firmada con ella y por M1",
        "paso 9: la entrada 4 (credencial) copia la entrada 3 del registro del órgano",
    ] {
        assert!(
            informe.ok.iter().any(|m| m == esperado),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    assert!(
        !informe.avisos.iter().any(|a| a.contains("cargo que da fe")),
        "{:#?}",
        informe.avisos
    );
    // Sin el registro del órgano, el cargo de M1 no se comprueba: se avisa.
    let sin = verificar(&leer("v7-a1.json"), Some(&leer("v7-a1-acta.txt")), &confianza());
    assert!(sin.verifica(), "{:#?}", sin.fallos);
    assert!(
        sin.avisos.contains(
            &"entrada 4 (credencial): firma de M1: no tiene en el censo el cargo que da fe en las reglas del asunto (secretaria); sin el registro del órgano no se comprueba"
                .to_string()
        ),
        "{:#?}",
        sin.avisos
    );
}

#[test]
fn el_registro_del_organo_solo_con_el_cargo_de_hoy() {
    // El registro del órgano solo se ancla en su última posición: con el cargo de
    // hoy (la Presidencia) vale, y con el de antes del cambio, no (D51).
    let organo = leer("v7-organo.json");
    let hoy = votaciones_registro::verificar_organo(&organo, &confianza(), Some("presidencia"));
    assert!(hoy.verifica(), "{:#?}", hoy.fallos);
    let antes = votaciones_registro::verificar_organo(&organo, &confianza(), Some("secretaria"));
    assert_eq!(
        antes.fallos,
        ["registro del órgano, entrada 4: el cargo que da fe es presidencia, y en las reglas es secretaria"]
    );
    // Sin reglas, como antes de D51: no se comprueba el cargo, y se avisa.
    let sin = votaciones_registro::verificar_organo(&organo, &confianza(), None);
    assert!(sin.verifica(), "{:#?}", sin.fallos);
    assert!(
        sin.avisos.iter().any(|a| a
            == "registro del órgano, entrada 2 (composicion): sin las reglas no se comprueba que M2 tenga el cargo que da fe, ni que quede alguien con él"),
        "{:#?}",
        sin.avisos
    );
}

/// El registro del órgano de V7 con los cambios de su entrada 2 sustituidos.
/// Las firmas y el compromiso dejan de valer, pero lo que se comprueba antes
/// de ellos da su propio fallo.
fn v7_con_cambios(cambios: Value) -> votaciones_registro::Informe {
    let mut organo: Value = serde_json::from_slice(&leer("v7-organo.json")).unwrap();
    organo["entradas"][2]["contenido"]["acto"]["cambios"] = cambios;
    let bytes = serde_json::to_vec(&organo).unwrap();
    votaciones_registro::verificar_organo(&bytes, &confianza(), Some("presidencia"))
}

#[test]
fn un_cambio_del_cargo_que_da_fe_mal_formado() {
    use serde_json::json;
    for (cambios, esperado) in [
        (
            json!([{"da_fe": "presidencia"}]),
            "el cambio del cargo que da fe no lleva justo da_fe y antes",
        ),
        (
            json!([{"da_fe": "Presidencia", "antes": "secretaria"}]),
            "el cargo que da fe no se puede leer",
        ),
        (
            json!([{"da_fe": "presidencia", "antes": "secretaria"}, {"da_fe": "tesoreria", "antes": "presidencia"}]),
            "el cargo que da fe cambia más de una vez en el cambio",
        ),
        (
            json!([{"da_fe": "secretaria", "antes": "secretaria"}]),
            "el cambio del cargo que da fe no cambia nada",
        ),
    ] {
        let informe = v7_con_cambios(cambios);
        let fallo = format!("registro del órgano, entrada 2 (composicion): {esperado}");
        assert!(
            informe.fallos.contains(&fallo),
            "falta «{fallo}»: {:#?}",
            informe.fallos
        );
    }
}

#[test]
fn un_segundo_cambio_desde_otro_cargo() {
    // La entrada 3 de V7 pasa a ser un segundo cambio del cargo que da fe, que
    // dice que antes daba fe la Secretaría: después del primero, es la Presidencia.
    let mut organo: Value = serde_json::from_slice(&leer("v7-organo.json")).unwrap();
    let entrada = &mut organo["entradas"][3];
    entrada["cabecera"]["tipo"] = "composicion".into();
    let acto = &mut entrada["contenido"]["acto"];
    acto["tipo"] = "composicion".into();
    acto["cambios"] = serde_json::json!([{"da_fe": "tesoreria", "antes": "secretaria"}]);
    let bytes = serde_json::to_vec(&organo).unwrap();
    let informe = votaciones_registro::verificar_organo(&bytes, &confianza(), Some("presidencia"));
    let fallo = "registro del órgano, entrada 3 (composicion): el cargo que da fe antes del cambio es presidencia, no secretaria";
    assert!(
        informe.fallos.iter().any(|f| f == fallo),
        "falta «{fallo}»: {:#?}",
        informe.fallos
    );
}

#[test]
fn un_segundo_fin_sin_votacion_es_un_fallo() {
    // Se repite el fin sin votación al final de V5: el asunto ya terminó.
    let mut exp: Value = serde_json::from_slice(&leer("v5-a1.json")).unwrap();
    let entradas = exp["entradas"].as_array_mut().unwrap();
    let mut otro = entradas[4].clone();
    let n = entradas.len();
    otro["cabecera"]["n"] = n.into();
    otro["cabecera"]["anterior"] = hash_entrada(&entradas[n - 1]["cabecera"]).unwrap().into();
    entradas.push(otro);
    let informe = verificar(&serde_json::to_vec(&exp).unwrap(), None, &confianza());
    assert_eq!(
        informe.fallos.first().map(String::as_str),
        Some("entrada 8 (fin_sin_votacion): el asunto ya terminó sin votación"),
        "{:#?}",
        informe.fallos
    );
}

#[test]
fn v4_sin_el_registro_del_organo_avisa_de_quien_da_fe_fuera_del_censo() {
    let informe = verificar(&leer("v4-a1.json"), Some(&leer("v4-a1-acta.txt")), &confianza());
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    assert!(
        informe.avisos.iter().any(|a| a
            == "entrada 4 (credencial): firma de M5: no está en el censo del asunto; \
                sin el registro del órgano no se comprueba"),
        "{:#?}",
        informe.avisos
    );
}

#[test]
fn los_cambios_del_registro_del_organo_se_comprueban_con_quien_da_fe() {
    let organo = leer("v4-organo.json");
    // Sin las reglas: las firmas valen, y se avisa de que no se comprueba el cargo.
    let informe = votaciones_registro::verificar_organo(&organo, &confianza(), None);
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for m in [
        "registro del órgano, entrada 1 (composicion): sin las reglas no se comprueba que M2 tenga el cargo que da fe, \
         ni que quede alguien con él",
        "registro del órgano, entrada 6 (clave_instancia): sin las reglas no se comprueba que M5 tenga el cargo que da fe",
    ] {
        assert!(informe.avisos.iter().any(|a| a == m), "{m}: {:#?}", informe.avisos);
    }
    // Con otro cargo, la primera composición no vale.
    let informe = votaciones_registro::verificar_organo(&organo, &confianza(), Some("tesoreria"));
    assert_eq!(
        informe.fallos[0],
        "registro del órgano, entrada 1 (composicion): firma de M2: no tiene el cargo que da fe (tesoreria)"
    );
}

#[test]
fn sin_el_cierre_en_el_registro_del_organo_una_copia_que_falta_es_un_aviso() {
    // El servidor no copia la baja, y el registro del órgano todavía no cierra el asunto.
    let mut org: Value =
        serde_json::from_slice(&leer("manipulaciones/23-v3-baja-ocultada-al-asunto-organo.json")).unwrap();
    let entradas = org["entradas"].as_array_mut().unwrap();
    assert_eq!(entradas.last().unwrap()["cabecera"]["tipo"], "asunto_cerrado");
    entradas.pop();
    org["sellos"].as_array_mut().unwrap().pop();
    let organo = serde_json::to_vec(&org).unwrap();
    let aportado = Aportado {
        organo: Some(&organo),
        ..Aportado::default()
    };
    let informe = verificar_con(
        &leer("manipulaciones/23-v3-baja-ocultada-al-asunto.json"),
        &aportado,
        &confianza(),
    );
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    assert!(
        informe.avisos.iter().any(|a| a
            == "paso 9: el asunto no tiene la copia de la entrada 4 (baja_credencial) del registro del órgano; \
                su exportación puede ser anterior"),
        "{:#?}",
        informe.avisos
    );
}

#[test]
fn sin_registro_del_organo_se_avisa() {
    let informe = verificar(&leer("v1-a1.json"), Some(&leer("v1-a1-acta.txt")), &confianza());
    assert!(informe.verifica());
    assert!(
        informe
            .avisos
            .iter()
            .any(|a| a == "sin el registro del órgano no se comprueban los pasos 9 y 10")
    );
}

#[test]
fn el_registro_del_organo_de_otra_variante_no_vale() {
    // Mismo órgano y mismo asunto A-1, pero otra historia: su constitución
    // tiene otra cabeza, y la apertura de V1 no está en él.
    let organo = leer("v2-organo.json");
    let aportado = Aportado {
        acta: None,
        organo: Some(&organo),
        recibos: None,
        libro: None,
    };
    let informe = verificar_con(&leer("v1-a1.json"), &aportado, &confianza());
    assert_eq!(
        informe.fallos,
        [
            "paso 9: la cabeza que cita la apertura no es la de esa posición del registro del órgano",
            "paso 10: el registro del órgano abre el asunto con otra apertura",
            "paso 10: el registro del órgano cierra el asunto en una cabeza que no es la de su último sello",
        ]
    );
}

#[test]
fn una_entrada_de_un_tipo_desconocido_del_registro_del_organo_es_un_fallo() {
    // Un tipo que el verificador no conoce no se ignora.
    let mut organo: Value = serde_json::from_slice(&leer("v1-organo.json")).unwrap();
    organo["entradas"][2]["cabecera"]["tipo"] = "otro_tipo".into();
    let organo = serde_json::to_vec(&organo).unwrap();
    let aportado = Aportado {
        acta: None,
        organo: Some(&organo),
        recibos: None,
        libro: None,
    };
    let informe = verificar_con(&leer("v1-a1.json"), &aportado, &confianza());
    assert_eq!(
        informe.fallos[0],
        "registro del órgano, entrada 2 (otro_tipo): este tipo de entrada no se conoce"
    );
}

#[test]
fn las_cabeceras_del_registro_del_organo_dan_la_misma_cadena_que_python() {
    let org: Value = serde_json::from_slice(&leer("v1-organo.json")).unwrap();
    let entradas = org["entradas"].as_array().unwrap();
    for par in entradas.windows(2) {
        assert_eq!(
            hash_entrada(&par[0]["cabecera"]).unwrap(),
            par[1]["cabecera"]["anterior"].as_str().unwrap()
        );
    }
    let exp: Value = serde_json::from_slice(&leer("v1-a1.json")).unwrap();
    let posicion = &exp["entradas"][0]["contenido"]["acto"]["registro_organo"];
    assert_eq!(
        hash_entrada(&entradas[0]["cabecera"]).unwrap(),
        posicion["cabeza"].as_str().unwrap()
    );
}

#[test]
fn lo_que_no_es_una_exportacion() {
    let confianza = Confianza::vacia();
    assert!(!verificar(b"no es json", None, &confianza).verifica());
    assert!(!verificar(br#"{"formato":"otra/cosa"}"#, None, &confianza).verifica());
    assert!(
        !verificar(
            br#"{"formato":"votaciones/v1/exportacion","organo":"o","asunto":"a","entradas":[]}"#,
            None,
            &confianza
        )
        .verifica()
    );
}

#[test]
fn los_ejemplos_verifican_con_sus_recibos() {
    // Un recibo por cada acto firmado: 6 en V1, 9 en V2, 6 en V3, 6 en V4, 3 en V5,
    // 6 en V6 y 6 en V7. Las copias de las altas y bajas (D25) las escribe la capa:
    // no tienen recibo.
    let variantes = [
        ("v1", 6),
        ("v2", 9),
        ("v3", 6),
        ("v4", 6),
        ("v5", 3),
        ("v6", 6),
        ("v7", 6),
        ("v8", 6),
        ("v9", 6),
        ("v10", 6),
        ("v11", 6),
        ("v12", 6),
        ("v13", 7),
        ("v14", 7),
        ("v15", 12),
        ("v16", 11),
        ("v17", 10),
        ("v18", 10),
        ("v19", 10),
    ];
    for (variante, cuantos) in variantes {
        let informe = con_sus_recibos(variante, &leer(&format!("{variante}-a1-recibos.json")));
        assert!(informe.verifica(), "{variante}: {:#?}", informe.fallos);
        let paso_11: Vec<_> = informe.ok.iter().filter(|m| m.starts_with("paso 11")).collect();
        assert_eq!(paso_11.len(), cuantos, "{variante}: {paso_11:#?}");
        assert_eq!(
            paso_11[0],
            "paso 11, recibo 0: entrada 0 (apertura), firmado con la clave de la instancia"
        );
        // Sin recibos que falten ni avisos nuevos: el paso 11 es para los que se aportan.
        assert!(
            !informe.avisos.iter().any(|a| a.contains("recibo")),
            "{:#?}",
            informe.avisos
        );
    }
}

#[test]
fn sin_recibos_no_se_avisa_del_paso_11() {
    let informe = con_su_organo("v1");
    assert!(informe.verifica());
    assert!(!informe.avisos.iter().any(|a| a.contains("recibo")));
}

#[test]
fn recibos_sin_registro_del_organo_se_avisa() {
    let recibos = leer("v1-a1-recibos.json");
    let aportado = Aportado {
        acta: None,
        organo: None,
        recibos: Some(&recibos),
        libro: None,
    };
    let informe = verificar_con(&leer("v1-a1.json"), &aportado, &confianza());
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    assert!(
        informe
            .avisos
            .iter()
            .any(|a| a == "sin el registro del órgano no se comprueban los recibos (paso 11)")
    );
}

#[test]
fn los_recibos_de_otra_variante_no_coinciden() {
    // La misma clave de la instancia y el mismo asunto A-1, pero otra historia.
    let informe = con_sus_recibos("v1", &leer("v2-a1-recibos.json"));
    assert_eq!(
        informe.fallos[0],
        "paso 11, recibo 0: la cabeza de la entrada 0 no es la del recibo"
    );
}

#[test]
fn un_recibo_de_una_entrada_borrada_solo_comprueba_su_numero_y_su_cabeza() {
    // R17: el contenido de un voto se borra; la cadena y su recibo siguen valiendo.
    let mut exp: Value = serde_json::from_slice(&leer("v1-a1.json")).unwrap();
    exp["entradas"][5]["contenido"] = Value::Null;
    let exp = serde_json::to_vec(&exp).unwrap();
    let organo = leer("v1-organo.json");
    let recibos = leer("v1-a1-recibos.json");
    let aportado = Aportado {
        acta: None,
        organo: Some(&organo),
        recibos: Some(&recibos),
        libro: None,
    };
    let informe = verificar_con(&exp, &aportado, &confianza());
    assert!(
        informe.avisos.iter().any(|a| a
            == "paso 11, recibo 1: la entrada 5 (voto) tiene el contenido borrado; \
                solo se comprueban su número y su cabeza"),
        "{:#?}",
        informe.avisos
    );
    assert!(
        !informe.fallos.iter().any(|f| f.starts_with("paso 11")),
        "{:#?}",
        informe.fallos
    );
}

#[test]
fn la_constitucion_sin_clave_de_la_instancia_es_un_fallo() {
    let mut organo: Value = serde_json::from_slice(&leer("v1-organo.json")).unwrap();
    let acto = organo["entradas"][0]["contenido"]["acto"].as_object_mut().unwrap();
    acto.remove("clave_instancia");
    let organo = serde_json::to_vec(&organo).unwrap();
    let recibos = leer("v1-a1-recibos.json");
    let aportado = Aportado {
        acta: None,
        organo: Some(&organo),
        recibos: Some(&recibos),
        libro: None,
    };
    let informe = verificar_con(&leer("v1-a1.json"), &aportado, &confianza());
    // Cambia el contenido, así que falla primero su compromiso; y sin clave, el paso 11.
    for esperado in [
        "registro del órgano, entrada 0 (constitucion): falta la clave de la instancia",
        "paso 11: el registro del órgano no tiene una clave de la instancia que se pueda leer",
    ] {
        assert!(informe.fallos.iter().any(|f| f == esperado), "{:#?}", informe.fallos);
    }
}

#[test]
fn el_registro_del_organo_se_verifica_solo() {
    for variante in ["v1", "v2", "v3", "v4"] {
        let informe = votaciones_registro::verificar_organo(
            &leer(&format!("{variante}-organo.json")),
            &confianza(),
            Some("secretaria"),
        );
        assert!(informe.verifica(), "{variante}: {:#?}", informe.fallos);
        assert!(
            informe
                .ok
                .iter()
                .any(|m| m == "registro del órgano, entrada 0 (constitucion): clave de la instancia ML-DSA-87")
        );
        // Sin asunto no hay pasos 9 a 11.
        assert!(!informe.ok.iter().any(|m| m.starts_with("paso")));
        assert!(!informe.avisos.iter().any(|m| m.contains("cargo que da fe")));
    }
    // El mismo primer fallo que con un asunto.
    let informe = votaciones_registro::verificar_organo(
        &leer("manipulaciones/17-constitucion-sin-una-firma-organo.json"),
        &confianza(),
        Some("secretaria"),
    );
    assert_eq!(
        informe.fallos,
        ["registro del órgano, entrada 0 (constitucion): falta la firma de M3"]
    );
    assert!(!votaciones_registro::verificar_organo(b"no", &confianza(), None).verifica());
    assert!(!votaciones_registro::verificar_organo(&leer("v1-a1.json"), &confianza(), None).verifica());
}

#[test]
fn las_altas_y_bajas_del_registro_del_organo_se_comprueban_con_quien_da_fe() {
    let organo = leer("v3-organo.json");
    // Con el cargo de las reglas: las tres entradas valen.
    let informe = votaciones_registro::verificar_organo(&organo, &confianza(), Some("secretaria"));
    for m in [
        "registro del órgano, entrada 1 (alta_credencial): alta de una credencial de M3, firmada con ella y por M2",
        "registro del órgano, entrada 3 (alta_credencial): alta de una credencial de M1, firmada con ella y por M2",
        "registro del órgano, entrada 4 (baja_credencial): baja de una credencial de M1 (sustitucion), firmada por M1",
    ] {
        assert!(informe.ok.iter().any(|o| o == m), "{m}: {:#?}", informe.ok);
    }
    // Sin las reglas: las firmas valen, y se avisa de que no se comprueba el cargo.
    let informe = votaciones_registro::verificar_organo(&organo, &confianza(), None);
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    for m in [
        "registro del órgano, entrada 1 (alta_credencial): sin las reglas no se comprueba que M2 tenga el cargo que da fe",
        "registro del órgano, entrada 3 (alta_credencial): sin las reglas no se comprueba que M2 tenga el cargo que da fe",
    ] {
        assert!(informe.avisos.iter().any(|a| a == m), "{m}: {:#?}", informe.avisos);
    }
    // La baja la firma el propio miembro: no hay cargo que comprobar.
    assert!(!informe.avisos.iter().any(|a| a.contains("entrada 4")));
    // Con otro cargo, el alta no vale.
    let informe = votaciones_registro::verificar_organo(&organo, &confianza(), Some("tesoreria"));
    assert_eq!(
        informe.fallos[0],
        "registro del órgano, entrada 1 (alta_credencial): firma de M2: no tiene el cargo que da fe (tesoreria)"
    );
}

#[test]
fn con_el_contenido_del_acta_borrado_el_acta_no_se_coteja_y_se_avisa() {
    // #28: el contenido de la entrada del acta se borra por su plazo (D19, D39).
    // Con el acta, el verificador avisa y no falla, como el script de Python
    // (`registro_ejemplo.py comprobar`, `acta_borrada_solo_avisa`).
    let mut exp: Value = serde_json::from_slice(&leer("v1-a1.json")).unwrap();
    let entradas = exp["entradas"].as_array_mut().unwrap();
    let i = entradas.iter().position(|e| e["cabecera"]["tipo"] == "acta").unwrap();
    entradas[i]["contenido"] = Value::Null;
    entradas[i]["nonce"] = Value::Null;
    let exp = serde_json::to_vec(&exp).unwrap();
    let acta = leer("v1-a1-acta.txt");
    let informe = verificar(&exp, Some(&acta), &confianza());
    assert!(informe.fallos.is_empty(), "{:#?}", informe.fallos);
    assert!(
        informe.avisos.iter().any(|a| a == AVISO_ACTA_BORRADA),
        "{:#?}",
        informe.avisos
    );
    assert!(!informe.ok.iter().any(|o| o.starts_with("acta")), "{:#?}", informe.ok);
    // Otra acta tampoco falla: no hay con qué cotejarla.
    let informe = verificar(&exp, Some(b"otra acta"), &confianza());
    assert!(informe.fallos.is_empty(), "{:#?}", informe.fallos);
    // Sin el acta no se avisa del paso 7.
    let informe = verificar(&exp, None, &confianza());
    assert!(!informe.avisos.iter().any(|a| a == AVISO_ACTA_BORRADA));
}

/// V1 con el contenido borrado por sus plazos (D39) y el libro de actas del
/// órgano (D52): con el libro, el acta y sus firmas se cotejan sin avisar,
/// también los recibos de las firmas; sin él, se avisa como antes (#28).
#[test]
fn el_libro_de_actas_coteja_el_acta_borrada() {
    let exp = leer("v1-a1-borrado.json");
    let libro = leer("v1-libro.json");
    let organo = leer("v1-organo.json");
    let recibos = leer("v1-a1-recibos.json");
    let acta = leer("v1-a1-acta.txt");
    let con = |acta: Option<&[u8]>, libro: Option<&[u8]>| {
        verificar_con(
            &exp,
            &Aportado {
                acta,
                organo: Some(&organo),
                recibos: Some(&recibos),
                libro,
            },
            &confianza(),
        )
    };
    // Sin acta aparte: el texto sale del libro.
    let informe = con(None, Some(&libro));
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    assert!(
        !informe.avisos.iter().any(|a| a == AVISO_ACTA_BORRADA),
        "{:#?}",
        informe.avisos
    );
    for esperado in [
        "libro de actas: el acta de A-1 y sus 2 firmas coinciden con la exportación",
        "entrada 10 (firma_acta): firma de M2 con webauthn",
        "acta: coincide con el registro y con el sello del cierre",
        "acta firmada: levanta, visa",
    ] {
        assert!(
            informe.ok.iter().any(|o| o.starts_with(esperado)),
            "falta «{esperado}»: {:#?}",
            informe.ok
        );
    }
    // Los recibos de las firmas del acta se comprueban enteros.
    assert!(
        !informe
            .avisos
            .iter()
            .any(|a| a.contains("entrada 10 (firma_acta) tiene el contenido borrado")),
        "{:#?}",
        informe.avisos
    );
    // Con el acta aparte, la misma; con otra, falla.
    assert!(con(Some(&acta), Some(&libro)).verifica());
    let otra = con(Some(b"otra acta"), Some(&libro));
    assert_eq!(otra.fallos[0], "libro de actas: el texto no es el del acta dada");
    // Sin el libro, como antes: se avisa y no se coteja.
    let sin = con(Some(&acta), None);
    assert!(sin.verifica(), "{:#?}", sin.fallos);
    assert!(sin.avisos.iter().any(|a| a == AVISO_ACTA_BORRADA));
    // Con el asunto entero, el libro también cuadra.
    let entero = verificar_con(
        &leer("v1-a1.json"),
        &Aportado {
            libro: Some(&libro),
            ..Aportado::default()
        },
        &confianza(),
    );
    assert!(entero.verifica(), "{:#?}", entero.fallos);
    // Un fichero que no es un libro.
    let malo = verificar_con(
        &exp,
        &Aportado {
            libro: Some(&organo),
            ..Aportado::default()
        },
        &confianza(),
    );
    assert_eq!(malo.fallos[0], "libro de actas: formato desconocido");
}
