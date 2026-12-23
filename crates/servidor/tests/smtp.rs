//! El cartero SMTP (D65) contra un servidor falso en 127.0.0.1, sin cifrar: el
//! sobre, las cabeceras, el texto, la entrada con usuario y clave, los
//! rechazos y el tiempo de espera. No sale de la máquina.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use votaciones_servidor::avisos::{Cartero, ESPERA, Mensaje, Smtp};
use votaciones_servidor::config::{Cifrado, Correo};

/// Un servidor SMTP que apunta cada línea. A `RCPT TO` responde lo que se le
/// diga; con `None`, no responde.
async fn servidor(rcpt: Option<&'static str>) -> (u16, Arc<Mutex<Vec<String>>>) {
    let oyente = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let puerto = oyente.local_addr().unwrap().port();
    let lineas = Arc::new(Mutex::new(Vec::new()));
    let apuntes = Arc::clone(&lineas);
    tokio::spawn(async move {
        while let Ok((con, _)) = oyente.accept().await {
            let apuntes = Arc::clone(&apuntes);
            tokio::spawn(async move {
                let (lee, mut escribe) = con.into_split();
                let mut lee = BufReader::new(lee).lines();
                escribe.write_all(b"220 prueba.example\r\n").await.unwrap();
                let mut datos = false;
                while let Ok(Some(linea)) = lee.next_line().await {
                    apuntes.lock().unwrap().push(linea.clone());
                    let orden = linea.to_ascii_uppercase();
                    let r = if datos {
                        if linea != "." {
                            continue;
                        }
                        datos = false;
                        "250 recibido"
                    } else if orden.starts_with("EHLO") {
                        "250-prueba.example\r\n250 AUTH PLAIN"
                    } else if orden.starts_with("AUTH") {
                        "235 dentro"
                    } else if orden.starts_with("RCPT") {
                        match rcpt {
                            Some(r) => r,
                            None => {
                                tokio::time::sleep(ESPERA * 3).await;
                                return;
                            }
                        }
                    } else if orden == "DATA" {
                        datos = true;
                        "354 sigue"
                    } else {
                        "250 vale"
                    };
                    if escribe.write_all(format!("{r}\r\n").as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (puerto, lineas)
}

fn correo(puerto: u16) -> Correo {
    Correo {
        servidor: "127.0.0.1".into(),
        puerto,
        cifrado: Cifrado::Ninguno,
        usuario: None,
        clave_en: None,
        remitente: "avisos@votaciones.example".into(),
    }
}

fn mensaje() -> Mensaje {
    Mensaje {
        titulo: "Junta de prueba: votación abierta".into(),
        cuerpo: "Se ha abierto la votación.\n.\nhttps://votaciones.example/firmar?organo=junta\n".into(),
    }
}

#[tokio::test]
async fn un_correo_entero() {
    let (puerto, lineas) = servidor(Some("250 vale")).await;
    // La variable de entorno que ya existe en cualquier `cargo test`.
    let con_clave = Correo {
        usuario: Some("avisos".into()),
        clave_en: Some("CARGO_PKG_NAME".into()),
        ..correo(puerto)
    };
    let smtp = Smtp::nuevo(&con_clave).unwrap();
    smtp.enviar("m1@correo.example", &mensaje()).await.unwrap();
    let lineas = lineas.lock().unwrap().clone();
    let hay = |l: &str| assert!(lineas.iter().any(|x| x == l), "falta «{l}»: {lineas:#?}");
    hay("EHLO votaciones.example");
    hay(&format!(
        "AUTH PLAIN {}",
        STANDARD.encode(format!("\0avisos\0{}", env!("CARGO_PKG_NAME")))
    ));
    hay("MAIL FROM:<avisos@votaciones.example>");
    hay("RCPT TO:<m1@correo.example>");
    hay("From: avisos@votaciones.example");
    hay("To: m1@correo.example");
    hay("Auto-Submitted: auto-generated");
    hay("Content-Type: text/plain; charset=utf-8");
    let con = |ini: &str| lineas.iter().filter(|l| l.starts_with(ini)).count();
    assert_eq!(con("RCPT TO:"), 1);
    assert_eq!(con("Date: "), 1);
    assert_eq!(con("Message-ID: <"), 1);
    // El título lleva tildes: va codificado, en ASCII.
    assert_eq!(con("Subject: "), 1);
    assert!(lineas.iter().all(|l| l.is_ascii()), "{lineas:#?}");
}

#[tokio::test]
async fn sin_la_variable_de_la_clave_no_hay_cartero() {
    let sin = Correo {
        usuario: Some("avisos".into()),
        clave_en: Some("VOTACIONES_PRUEBA_QUE_NO_EXISTE".into()),
        ..correo(2525)
    };
    let e = Smtp::nuevo(&sin).err().unwrap();
    assert!(e.contains("VOTACIONES_PRUEBA_QUE_NO_EXISTE"), "{e}");
}

#[tokio::test]
async fn los_rechazos() {
    for (respuesta, codigo, permanente) in [
        ("550 no existe <m1@correo.example>", 550, true),
        ("451 prueba luego", 451, false),
    ] {
        let (puerto, _) = servidor(Some(respuesta)).await;
        let smtp = Smtp::nuevo(&correo(puerto)).unwrap();
        let fallo = smtp.enviar("m1@correo.example", &mensaje()).await.unwrap_err();
        assert_eq!(fallo.codigo, Some(codigo));
        assert_eq!(fallo.permanente(), permanente);
        // Lo que va al registro del proceso no lleva la dirección.
        assert!(!format!("{fallo} {fallo:?}").contains('@'), "{fallo:?}");
    }
}

/// `starttls` contra un servidor que no lo ofrece: no se envía nada en claro.
#[tokio::test]
async fn starttls_es_obligatorio() {
    let (puerto, lineas) = servidor(Some("250 vale")).await;
    let smtp = Smtp::nuevo(&Correo {
        cifrado: Cifrado::Starttls,
        ..correo(puerto)
    })
    .unwrap();
    let fallo = smtp.enviar("m1@correo.example", &mensaje()).await.unwrap_err();
    assert_eq!(fallo.codigo, None);
    assert!(
        !lineas
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("MAIL") || l.contains("m1@"))
    );
}

#[tokio::test]
async fn sin_servidor() {
    // Un puerto que se acaba de soltar: nadie escucha.
    let libre = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let smtp = Smtp::nuevo(&correo(libre)).unwrap();
    let fallo = smtp.enviar("m1@correo.example", &mensaje()).await.unwrap_err();
    assert_eq!(fallo.codigo, None);
}

/// Un servidor que se queda callado a mitad: el envío se corta.
#[tokio::test]
async fn un_servidor_que_no_responde() {
    let (puerto, _) = servidor(None).await;
    let smtp = Smtp::nuevo(&correo(puerto)).unwrap();
    let antes = Instant::now();
    let fallo = smtp.enviar("m1@correo.example", &mensaje()).await.unwrap_err();
    assert_eq!(fallo.codigo, None);
    assert!(
        antes.elapsed() < ESPERA + Duration::from_secs(5),
        "{:?}",
        antes.elapsed()
    );
}
