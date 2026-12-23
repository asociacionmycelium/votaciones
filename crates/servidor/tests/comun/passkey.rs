//! Una passkey de prueba (ES256, o EdDSA con Ed25519, D53): firma un acto como lo haría un navegador
//! con WebAuthn, con `challenge` igual a la huella del acto
//! (`docs/registro/README.md`, «Métodos de firma»). Es la misma construcción
//! que `firmar_webauthn` del script de referencia. Firma también el reto de
//! inicio de sesión (D34). Las claves de los miembros son nuevas en cada
//! prueba; la de quien opera sale de una semilla fija, publicada aquí, para
//! que vaya en la configuración: no sirve fuera de las pruebas.

use std::sync::atomic::{AtomicU32, Ordering};

use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{Value, json};
use votaciones_registro::formato::{b64u, de_b64u, huella_acto, reto_de_sesion, sha256};

/// La cabecera DER de una clave pública P-256 en SPKI (id-ecPublicKey,
/// prime256v1), antes del punto sin comprimir.
const SPKI_P256: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// La cabecera DER de una clave pública Ed25519 en SPKI (id-Ed25519, RFC 8410),
/// antes de sus 32 bytes.
const SPKI_ED25519: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

enum Clave {
    Es256(SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
}

pub struct Passkey {
    pub id: String,
    clave: Clave,
    contador: AtomicU32,
}

fn id_nuevo() -> String {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).unwrap();
    b64u(&id)
}

impl Passkey {
    pub fn nueva() -> Passkey {
        let clave = loop {
            let mut semilla = [0u8; 32];
            getrandom::fill(&mut semilla).unwrap();
            if let Ok(k) = SigningKey::from_slice(&semilla) {
                break k;
            }
        };
        Passkey {
            id: id_nuevo(),
            clave: Clave::Es256(clave),
            contador: AtomicU32::new(0),
        }
    }

    /// Una passkey EdDSA (Ed25519) nueva (D53).
    pub fn ed25519() -> Passkey {
        let mut semilla = [0u8; 32];
        getrandom::fill(&mut semilla).unwrap();
        Passkey {
            id: id_nuevo(),
            clave: Clave::Ed25519(ed25519_dalek::SigningKey::from_bytes(&semilla)),
            contador: AtomicU32::new(0),
        }
    }

    /// La passkey de quien opera la instancia de prueba: siempre la misma, para
    /// que su credencial vaya en `operadores` de la configuración (D34).
    pub fn operador() -> Passkey {
        Passkey {
            id: b64u(b"operador-de-prueba"),
            clave: Clave::Es256(SigningKey::from_slice(&[7u8; 32]).unwrap()),
            contador: AtomicU32::new(0),
        }
    }

    /// La credencial pública, como va en el censo.
    pub fn credencial(&self) -> Value {
        let (alg, spki) = match &self.clave {
            Clave::Es256(k) => (
                "ES256",
                [&SPKI_P256[..], k.verifying_key().to_sec1_point(false).as_bytes()].concat(),
            ),
            Clave::Ed25519(k) => ("EdDSA", [&SPKI_ED25519[..], k.verifying_key().as_bytes()].concat()),
        };
        json!({ "metodo": "webauthn", "id": self.id, "alg": alg, "clave_publica": b64u(&spki) })
    }

    /// Una credencial con la clave de esta y otro `id`.
    pub fn con_otro_id(&self) -> Passkey {
        Passkey {
            id: id_nuevo(),
            clave: match &self.clave {
                Clave::Es256(k) => Clave::Es256(k.clone()),
                Clave::Ed25519(k) => Clave::Ed25519(k.clone()),
            },
            contador: AtomicU32::new(0),
        }
    }

    /// La misma credencial con la clave escrita de otra forma que también vale:
    /// el punto de P-256, comprimido.
    pub fn credencial_comprimida(&self) -> Value {
        let Clave::Es256(k) = &self.clave else {
            panic!("solo una passkey ES256 tiene el punto comprimido");
        };
        // Como `SPKI_P256`, con un punto de 33 bytes en lugar de 65.
        let mut cabecera = SPKI_P256;
        cabecera[1] = 0x39;
        cabecera[24] = 0x22;
        let spki = [&cabecera[..], k.verifying_key().to_sec1_point(true).as_bytes()].concat();
        let mut c = self.credencial();
        c["clave_publica"] = json!(b64u(&spki));
        c
    }

    /// La firma de un acto para la instancia `origen` (`rp_id`).
    pub fn firmar(&self, acto: &Value, origen: &str, rp_id: &str) -> Value {
        self.asercion(&huella_acto(acto).unwrap(), origen, rp_id, 0x01 | 0x04)
    }

    /// El cuerpo de `POST /v1/sesion` para entrar con el nonce del servidor:
    /// la aserción sobre el reto de la sesión (D34).
    pub fn entrar(&self, nonce: &str, origen: &str, rp_id: &str) -> Value {
        let reto = reto_de_sesion(&de_b64u(nonce).unwrap());
        self.entrar_sobre(nonce, &reto, origen, rp_id, 0x01 | 0x04)
    }

    /// Como [`Passkey::entrar`], con otro `challenge` y otras banderas, para
    /// probar lo que no vale.
    pub fn entrar_sobre(&self, nonce: &str, challenge: &[u8], origen: &str, rp_id: &str, banderas: u8) -> Value {
        let mut cuerpo = self.asercion(challenge, origen, rp_id, banderas);
        cuerpo["nonce"] = json!(nonce);
        cuerpo
    }

    /// Una aserción WebAuthn sobre `challenge`, con estas banderas.
    pub fn asercion(&self, challenge: &[u8], origen: &str, rp_id: &str, banderas: u8) -> Value {
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": b64u(challenge),
            "origin": origen,
            "crossOrigin": false,
        }))
        .unwrap();
        let contador = self.contador.fetch_add(1, Ordering::SeqCst) + 1;
        let mut auth_data = sha256(rp_id.as_bytes()).to_vec();
        auth_data.push(banderas);
        auth_data.extend_from_slice(&contador.to_be_bytes());
        let mut mensaje = auth_data.clone();
        mensaje.extend_from_slice(&sha256(&client_data));
        let firma = match &self.clave {
            Clave::Es256(k) => {
                let firma: Signature = k.sign(&mensaje);
                firma.to_der().as_bytes().to_vec()
            }
            Clave::Ed25519(k) => ed25519_dalek::Signer::sign(k, &mensaje).to_bytes().to_vec(),
        };
        json!({
            "metodo": "webauthn",
            "credencial": self.id,
            "authenticator_data": b64u(&auth_data),
            "client_data_json": b64u(&client_data),
            "firma": b64u(&firma),
        })
    }
}
