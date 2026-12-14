//! Verificación de las firmas de los actos (`docs/registro/README.md`,
//! «Actos firmados»): passkey (WebAuthn) y certificado (CMS).

use const_oid::ObjectIdentifier;
use const_oid::db::rfc5911::{
    ID_AA_SIGNING_CERTIFICATE, ID_AA_SIGNING_CERTIFICATE_V_2, ID_CONTENT_TYPE, ID_DATA, ID_MESSAGE_DIGEST,
};
use const_oid::db::rfc5912::ID_SHA_512;
use const_oid::db::rfc5912::{
    ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_384, ID_EC_PUBLIC_KEY, ID_SHA_256, ID_SHA_384, RSA_ENCRYPTION, SECP_256_R_1,
    SECP_384_R_1, SHA_256_WITH_RSA_ENCRYPTION, SHA_384_WITH_RSA_ENCRYPTION,
};
use der::asn1::Any;
use der::{Decode, Encode, Tag, Tagged};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use serde_json::Value;
use sha2::Digest;
use x509_cert::Certificate;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

use crate::formato::{b64u, de_b64u, fecha_unix, huella_acto, jcs, sha256};

/// Por qué una firma no vale. El texto va al informe del verificador.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fallo(pub String);

impl Fallo {
    pub(crate) fn new(m: impl Into<String>) -> Self {
        Fallo(m.into())
    }
}

/// Los algoritmos de firma que están en cuestión (D21, K5). Una firma con uno
/// de ellos vale, pero el verificador lo avisa.
pub const ALGORITMOS_EN_CUESTION: &[&str] = &["ES256", "EdDSA"];

/// Las autoridades de certificación en las que confía quien verifica.
///
/// Las da quien verifica, nunca la exportación: en producción, la Lista de
/// confianza de la UE; en el ejemplo, una AC inventada.
#[derive(Debug, Clone, Default)]
pub struct Confianza {
    anclas: Vec<Certificate>,
}

impl Confianza {
    /// Sin ninguna autoridad: ninguna firma con certificado valdrá.
    pub fn vacia() -> Self {
        Self::default()
    }

    /// Lee el fichero JSON de confianza (`formato: votaciones/v1/confianza`).
    pub fn desde_json(texto: &str) -> Result<Self, String> {
        let v: Value = serde_json::from_str(texto).map_err(|e| format!("no es JSON: {e}"))?;
        if v.get("formato").and_then(Value::as_str) != Some("votaciones/v1/confianza") {
            return Err("no es un fichero de confianza (votaciones/v1/confianza)".into());
        }
        let lista = v
            .get("certificados")
            .and_then(Value::as_array)
            .ok_or("falta «certificados»")?;
        let mut anclas = Vec::new();
        for (i, c) in lista.iter().enumerate() {
            let der = c
                .as_str()
                .and_then(de_b64u)
                .ok_or(format!("certificado {i}: no es base64url"))?;
            anclas.push(Certificate::from_der(&der).map_err(|e| format!("certificado {i}: {e}"))?);
        }
        Ok(Self { anclas })
    }
}

/// Las dos credenciales públicas de la apertura que necesita WebAuthn.
pub struct Instancia<'a> {
    /// Origen web, como `https://votaciones.example`.
    pub origen: &'a str,
    /// Identificador WebAuthn (`rp_id`).
    pub rp_id: &'a str,
}

fn texto<'a>(v: &'a Value, clave: &str) -> Result<&'a str, Fallo> {
    v.get(clave)
        .and_then(Value::as_str)
        .ok_or_else(|| Fallo::new(format!("falta «{clave}»")))
}

fn binario(v: &Value, clave: &str) -> Result<Vec<u8>, Fallo> {
    de_b64u(texto(v, clave)?).ok_or_else(|| Fallo::new(format!("«{clave}» no es base64url")))
}

/// Passkey: `challenge` = huella del acto, origen y `rpIdHash` de la apertura,
/// banderas UP y UV, y la firma con la clave pública del censo.
pub fn verificar_webauthn(acto: &Value, firma: &Value, credencial: &Value, instancia: &Instancia) -> Result<(), Fallo> {
    let huella = huella_acto(acto).map_err(|e| Fallo::new(e.0))?;
    verificar_asercion(&huella, "la huella del acto", firma, credencial, instancia)
}

/// Una aserción WebAuthn sobre un `challenge` dado: el tipo, el `challenge`,
/// el origen y el `rpIdHash` de la instancia, las banderas UP y UV, y la firma
/// con la clave pública de la credencial. `que` dice qué es el `challenge`
/// en el mensaje del fallo.
///
/// La usan los actos (con la huella del acto) y el inicio de sesión del
/// servidor (con el reto de la sesión, D34).
pub fn verificar_asercion(
    challenge: &[u8],
    que: &str,
    firma: &Value,
    credencial: &Value,
    instancia: &Instancia,
) -> Result<(), Fallo> {
    let client_data_bytes = binario(firma, "client_data_json")?;
    let client_data: Value =
        serde_json::from_slice(&client_data_bytes).map_err(|_| Fallo::new("clientDataJSON no es JSON"))?;
    let auth_data = binario(firma, "authenticator_data")?;
    if client_data.get("type").and_then(Value::as_str) != Some("webauthn.get") {
        return Err(Fallo::new("clientDataJSON no es de tipo webauthn.get"));
    }
    if client_data.get("challenge").and_then(Value::as_str) != Some(b64u(challenge).as_str()) {
        return Err(Fallo::new(format!("el challenge no es {que}")));
    }
    if client_data.get("origin").and_then(Value::as_str) != Some(instancia.origen) {
        return Err(Fallo::new("origen distinto del de la apertura"));
    }
    if auth_data.len() < 37 {
        return Err(Fallo::new("authenticatorData demasiado corto"));
    }
    if auth_data[..32] != sha256(instancia.rp_id.as_bytes()) {
        return Err(Fallo::new("rpIdHash distinto del de la apertura"));
    }
    if auth_data[32] & 0x05 != 0x05 {
        return Err(Fallo::new("faltan las banderas UP y UV"));
    }
    let alg = texto(credencial, "alg")?;
    if alg != "ES256" && alg != "EdDSA" {
        return Err(Fallo::new(format!(
            "algoritmo que este verificador todavía no implementa: {alg}"
        )));
    }
    let spki = binario(credencial, "clave_publica")?;
    let firma_bytes = binario(firma, "firma")?;
    let mut mensaje = auth_data;
    mensaje.extend_from_slice(&sha256(&client_data_bytes));
    if alg == "EdDSA" {
        verificar_ed25519(&spki, &mensaje, &firma_bytes)
    } else {
        verificar_es256(&spki, &mensaje, &firma_bytes)
    }
}

/// ES256: clave P-256 en SPKI y firma ECDSA con SHA-256 en DER.
fn verificar_es256(spki: &[u8], mensaje: &[u8], firma: &[u8]) -> Result<(), Fallo> {
    let clave = <p256::ecdsa::VerifyingKey as p256::pkcs8::DecodePublicKey>::from_public_key_der(spki)
        .map_err(|_| Fallo::new("la clave pública del censo no es P-256 en SPKI"))?;
    let sig = p256::ecdsa::DerSignature::from_bytes(firma).map_err(|_| Fallo::new("la firma WebAuthn no es DER"))?;
    clave
        .verify(mensaje, &sig)
        .map_err(|_| Fallo::new("firma WebAuthn no válida"))
}

/// EdDSA, que en WebAuthn es siempre Ed25519 (COSE -8, D53): clave Ed25519 en
/// SPKI y firma de 64 bytes. Con la comprobación estricta, que rechaza las
/// firmas maleables y las claves de orden pequeño.
fn verificar_ed25519(spki: &[u8], mensaje: &[u8], firma: &[u8]) -> Result<(), Fallo> {
    let clave = <ed25519_dalek::VerifyingKey as ed25519_dalek::pkcs8::DecodePublicKey>::from_public_key_der(spki)
        .map_err(|_| Fallo::new("la clave pública del censo no es Ed25519 en SPKI"))?;
    let sig = ed25519_dalek::Signature::from_slice(firma)
        .map_err(|_| Fallo::new("la firma WebAuthn no es Ed25519 (64 bytes)"))?;
    clave
        .verify_strict(mensaje, &sig)
        .map_err(|_| Fallo::new("firma WebAuthn no válida"))
}

/// Una clave de certificado que este verificador implementa (D54).
const CLAVE_NO_IMPLEMENTADA: &str =
    "clave del certificado que este verificador no implementa (RSA, ECDSA con P-256 o P-384)";

/// El algoritmo de la clave pública de un certificado, en SPKI (D54): `RSA`,
/// `ES256` (ECDSA con P-256, en cuestión: D21) o `ECDSA-P384`. Son los
/// nombres de `algoritmos` en la configuración de la instancia. Cualquier
/// otra clave es un fallo.
pub fn algoritmo_de_clave(spki_der: &[u8]) -> Result<&'static str, Fallo> {
    let spki =
        spki::SubjectPublicKeyInfoRef::try_from(spki_der).map_err(|_| Fallo::new("clave pública mal codificada"))?;
    if spki.algorithm.oid == RSA_ENCRYPTION {
        return Ok("RSA");
    }
    if spki.algorithm.oid == ID_EC_PUBLIC_KEY {
        match spki.algorithm.parameters_oid() {
            Ok(curva) if curva == SECP_256_R_1 => return Ok("ES256"),
            Ok(curva) if curva == SECP_384_R_1 => return Ok("ECDSA-P384"),
            _ => {}
        }
    }
    Err(Fallo::new(CLAVE_NO_IMPLEMENTADA))
}

/// El resumen de una firma con certificado (D54).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resumen {
    Sha256,
    Sha384,
}

impl Resumen {
    fn de(&self, mensaje: &[u8]) -> Vec<u8> {
        match self {
            Resumen::Sha256 => sha2::Sha256::digest(mensaje).to_vec(),
            Resumen::Sha384 => sha2::Sha384::digest(mensaje).to_vec(),
        }
    }
}

/// Comprueba una firma con la clave de un certificado: RSA PKCS#1 v1.5, o
/// ECDSA con P-256 o P-384 en DER, con el resumen dado (D54).
fn verificar_con_clave(spki_der: &[u8], resumen: Resumen, mensaje: &[u8], firma: &[u8]) -> Result<(), Fallo> {
    let no_valida = || Fallo::new("firma no válida");
    match algoritmo_de_clave(spki_der)? {
        "RSA" => {
            use rsa::signature::Verifier as _;
            let spki = spki::SubjectPublicKeyInfoRef::try_from(spki_der)
                .map_err(|_| Fallo::new("clave pública mal codificada"))?;
            let clave = rsa::PublicKey::try_from(spki).map_err(|_| Fallo::new("clave RSA no válida"))?;
            let firma = rsa::pkcs1v15::Signature::try_from(firma).map_err(|_| Fallo::new("firma RSA mal formada"))?;
            match resumen {
                Resumen::Sha256 => rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(clave).verify(mensaje, &firma),
                Resumen::Sha384 => rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha384>::new(clave).verify(mensaje, &firma),
            }
            .map_err(|_| no_valida())
        }
        "ES256" => {
            let clave = <p256::ecdsa::VerifyingKey as p256::pkcs8::DecodePublicKey>::from_public_key_der(spki_der)
                .map_err(|_| Fallo::new("clave P-256 no válida"))?;
            let firma = p256::ecdsa::Signature::from_der(firma).map_err(|_| Fallo::new("firma ECDSA mal formada"))?;
            clave
                .verify_prehash(&resumen.de(mensaje), &firma)
                .map_err(|_| no_valida())
        }
        _ => {
            let clave = <p384::ecdsa::VerifyingKey as p384::pkcs8::DecodePublicKey>::from_public_key_der(spki_der)
                .map_err(|_| Fallo::new("clave P-384 no válida"))?;
            let firma = p384::ecdsa::Signature::from_der(firma).map_err(|_| Fallo::new("firma ECDSA mal formada"))?;
            clave
                .verify_prehash(&resumen.de(mensaje), &firma)
                .map_err(|_| no_valida())
        }
    }
}

/// El algoritmo de firma de CMS o de X.509 cuadra con la clave y el resumen
/// (D54): con RSA, `rsaEncryption` o `sha256/384WithRSAEncryption`; con
/// ECDSA, `ecdsa-with-SHA256/384`. La firma de un certificado no admite
/// `rsaEncryption` solo (`con_rsa_solo`).
fn algoritmo_cuadra(firma: ObjectIdentifier, clave: &str, resumen: Resumen, con_rsa_solo: bool) -> bool {
    match (clave, resumen) {
        ("RSA", Resumen::Sha256) => firma == SHA_256_WITH_RSA_ENCRYPTION || (con_rsa_solo && firma == RSA_ENCRYPTION),
        ("RSA", Resumen::Sha384) => firma == SHA_384_WITH_RSA_ENCRYPTION || (con_rsa_solo && firma == RSA_ENCRYPTION),
        (_, Resumen::Sha256) => firma == ECDSA_WITH_SHA_256,
        (_, Resumen::Sha384) => firma == ECDSA_WITH_SHA_384,
    }
}

fn vigente(cert: &Certificate, cuando: i64) -> bool {
    let validez = cert.tbs_certificate().validity();
    let segundos = |t: x509_cert::time::Time| i64::try_from(t.to_unix_duration().as_secs()).unwrap_or(i64::MAX);
    segundos(validez.not_before) <= cuando && cuando <= segundos(validez.not_after)
}

/// El certificado encadena con un ancla de confianza: lo emite ella, la firma
/// es válida, ella es una AC y los dos están vigentes en la fecha del acto.
fn encadena(cert: &Certificate, confianza: &Confianza, cuando: i64) -> Result<(), Fallo> {
    let emisor = cert.tbs_certificate().issuer();
    let ancla = confianza
        .anclas
        .iter()
        .find(|a| a.tbs_certificate().subject() == emisor)
        .ok_or_else(|| Fallo::new("el certificado no encadena con ninguna autoridad de confianza"))?;
    let es_ac = matches!(ancla.tbs_certificate().get_extension::<BasicConstraints>(), Ok(Some((_, bc))) if bc.ca);
    if !es_ac {
        return Err(Fallo::new("el ancla de confianza no es una autoridad de certificación"));
    }
    let alg = cert.signature_algorithm().oid;
    let resumen = if alg == SHA_256_WITH_RSA_ENCRYPTION || alg == ECDSA_WITH_SHA_256 {
        Resumen::Sha256
    } else if alg == SHA_384_WITH_RSA_ENCRYPTION || alg == ECDSA_WITH_SHA_384 {
        Resumen::Sha384
    } else {
        return Err(Fallo::new(
            "el certificado está firmado con un algoritmo que este verificador no implementa",
        ));
    };
    let ancla_der = ancla
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| Fallo::new("certificado mal codificado"))?;
    let no_vale = || Fallo::new("la firma de la autoridad sobre el certificado no es válida");
    let clave_ancla = algoritmo_de_clave(&ancla_der).map_err(|_| no_vale())?;
    if !algoritmo_cuadra(alg, clave_ancla, resumen, false) {
        return Err(no_vale());
    }
    let tbs = cert
        .tbs_certificate()
        .to_der()
        .map_err(|_| Fallo::new("certificado mal codificado"))?;
    let firma = cert
        .signature()
        .as_bytes()
        .ok_or_else(|| Fallo::new("firma del certificado mal codificada"))?;
    verificar_con_clave(&ancla_der, resumen, &tbs, firma).map_err(|_| no_vale())?;
    if !vigente(cert, cuando) || !vigente(ancla, cuando) {
        return Err(Fallo::new("el certificado no estaba vigente en la fecha del acto"));
    }
    let uso = cert.tbs_certificate().get_extension::<KeyUsage>();
    if let Ok(Some((_, uso))) = uso
        && !(uso.digital_signature() || uso.non_repudiation())
    {
        return Err(Fallo::new("el certificado no es para firmar"));
    }
    Ok(())
}

/// La firma de un miembro sobre un acto, con una de sus credenciales: la de
/// `credencial` si es una passkey, o su certificado. `miembro` es su entrada
/// en el censo de un asunto o en la composición del registro del órgano.
///
/// Devuelve el algoritmo de la passkey o de la clave del certificado, para
/// avisar de los que están en cuestión (D21, D54).
pub fn verificar_firma_de_miembro(
    acto: &Value,
    firma: &Value,
    miembro: &Value,
    instancia: &Instancia,
    confianza: &Confianza,
) -> Result<Option<String>, Fallo> {
    let metodo = texto(firma, "metodo")?;
    let credenciales: Vec<&Value> = miembro
        .get("credenciales")
        .and_then(Value::as_array)
        .ok_or_else(|| Fallo::new("«credenciales» no es una lista"))?
        .iter()
        .filter(|c| c.get("metodo").and_then(Value::as_str) == Some(metodo))
        .collect();
    match metodo {
        "webauthn" => {
            let id = texto(firma, "credencial")?;
            let cred = credenciales
                .iter()
                .find(|c| c.get("id").and_then(Value::as_str) == Some(id))
                .ok_or_else(|| Fallo::new("credencial que no está en el censo"))?;
            verificar_webauthn(acto, firma, cred, instancia)?;
            Ok(Some(texto(cred, "alg")?.to_string()))
        }
        "certificado" => {
            if credenciales.is_empty() {
                return Err(Fallo::new("el miembro no tiene certificado en el censo"));
            }
            let cuando = fecha_unix(texto(acto, "fecha")?)
                .ok_or_else(|| Fallo::new("la fecha del acto no es RFC 3339 en UTC"))?;
            let contenido_firmado = jcs(acto).map_err(|x| Fallo::new(x.0))?;
            // Con varios certificados (un alta, D37), vale el que firma; si
            // ninguno, el fallo del primero, como en el script de referencia.
            let mut primero = None;
            for cred in &credenciales {
                match verificar_certificado(&contenido_firmado, firma, cred, confianza, cuando) {
                    Ok(alg) => return Ok(Some(alg.to_string())),
                    Err(f) => {
                        primero.get_or_insert(f);
                    }
                }
            }
            Err(primero.unwrap_or_else(|| Fallo::new("el miembro no tiene certificado en el censo")))
        }
        otro => Err(Fallo::new(format!("método de firma desconocido: {otro}"))),
    }
}

/// Certificado: firma CMS separada sobre `JCS(acto)`, del certificado del
/// censo, que encadena con una autoridad de `confianza` en la fecha del acto.
/// La clave es RSA, o ECDSA con P-256 o P-384, y el resumen SHA-256 o SHA-384
/// (D54). Devuelve el algoritmo de la clave (`algoritmo_de_clave`).
///
/// Con atributos firmados (CAdES-B, D55), los comprueba `atributos_firmados`,
/// y la firma va sobre ellos; sin ellos, sobre el contenido.
pub fn verificar_certificado(
    contenido: &[u8],
    firma: &Value,
    credencial: &Value,
    confianza: &Confianza,
    cuando: i64,
) -> Result<&'static str, Fallo> {
    let cms_der = binario(firma, "cms")?;
    let info = cms::content_info::ContentInfo::from_der(&cms_der).map_err(|_| Fallo::new("la firma no es CMS"))?;
    if info.content_type != const_oid::db::rfc5911::ID_SIGNED_DATA {
        return Err(Fallo::new("la firma CMS no es SignedData"));
    }
    let datos: cms::signed_data::SignedData = info
        .content
        .decode_as()
        .map_err(|_| Fallo::new("SignedData mal formado"))?;
    if datos.encap_content_info.econtent.is_some() {
        return Err(Fallo::new("la firma CMS no es separada: lleva el contenido dentro"));
    }
    let firmantes: Vec<_> = datos.signer_infos.0.iter().collect();
    let [firmante] = firmantes.as_slice() else {
        return Err(Fallo::new("la firma CMS tiene que tener un solo firmante"));
    };
    let resumen = match firmante.digest_alg.oid {
        o if o == ID_SHA_256 => Resumen::Sha256,
        o if o == ID_SHA_384 => Resumen::Sha384,
        _ => return Err(Fallo::new("la firma CMS no usa SHA-256 ni SHA-384")),
    };

    let cert_der = binario(credencial, "certificado")?;
    let cert = Certificate::from_der(&cert_der).map_err(|_| Fallo::new("el certificado del censo no es X.509"))?;
    let cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(id) = &firmante.sid else {
        return Err(Fallo::new(
            "la firma CMS no identifica al firmante por emisor y número de serie",
        ));
    };
    if &id.issuer != cert.tbs_certificate().issuer()
        || id.serial_number.as_bytes() != cert.tbs_certificate().serial_number().as_bytes()
    {
        return Err(Fallo::new("el certificado firmante no es el del censo"));
    }
    let spki_der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| Fallo::new("certificado mal codificado"))?;
    let clave = algoritmo_de_clave(&spki_der)?;
    if !algoritmo_cuadra(firmante.signature_algorithm.oid, clave, resumen, true) {
        return Err(Fallo::new(
            "la firma CMS usa un algoritmo que este verificador no implementa",
        ));
    }
    let firmados = atributos_firmados(firmante, resumen, contenido, &cert_der)?;
    verificar_con_clave(
        &spki_der,
        resumen,
        firmados.as_deref().unwrap_or(contenido),
        firmante.signature.as_bytes(),
    )
    .map_err(|_| Fallo::new("firma con certificado no válida"))?;
    encadena(&cert, confianza, cuando)?;
    Ok(clave)
}

/// Los atributos firmados de una firma CAdES-B (D55), en este orden: los de
/// `content-type`, `message-digest`, `signing-certificate` y
/// `signing-certificate-v2` como mucho una vez y con un valor; `content-type`
/// y `message-digest` presentes; `content-type` es `id-data`;
/// `message-digest` es el resumen del contenido; sin `signing-certificate`
/// (SHA-1); y `signing-certificate-v2`, si está, con el resumen del
/// certificado del censo. Los demás atributos (`signing-time`, la política de
/// firma…) e `issuerSerial` no se miran.
///
/// Devuelve lo que se firma: el DER de los atributos con la etiqueta SET
/// (RFC 5652, §5.4), o nada si la firma no lleva atributos.
fn atributos_firmados(
    firmante: &cms::signed_data::SignerInfo,
    resumen: Resumen,
    contenido: &[u8],
    cert_der: &[u8],
) -> Result<Option<Vec<u8>>, Fallo> {
    let Some(atributos) = &firmante.signed_attrs else {
        return Ok(None);
    };
    let unico = |oid: ObjectIdentifier| -> Result<Option<&Any>, Fallo> {
        let mut con_oid = atributos.iter().filter(|a| a.oid == oid);
        match (con_oid.next(), con_oid.next()) {
            (None, _) => Ok(None),
            (Some(a), None) if a.values.len() == 1 => Ok(a.values.iter().next()),
            _ => Err(Fallo::new(
                "la firma CMS repite un atributo firmado o le da más de un valor",
            )),
        }
    };
    let tipo = unico(ID_CONTENT_TYPE)?;
    let digest = unico(ID_MESSAGE_DIGEST)?;
    let certificado_v1 = unico(ID_AA_SIGNING_CERTIFICATE)?;
    let certificado_v2 = unico(ID_AA_SIGNING_CERTIFICATE_V_2)?;
    let (Some(tipo), Some(digest)) = (tipo, digest) else {
        return Err(Fallo::new(
            "la firma CMS no lleva los atributos firmados content-type y message-digest",
        ));
    };
    if tipo.decode_as::<ObjectIdentifier>().ok() != Some(ID_DATA) {
        return Err(Fallo::new("el atributo content-type de la firma CMS no es id-data"));
    }
    if digest.tag() != Tag::OctetString || digest.value() != resumen.de(contenido).as_slice() {
        return Err(Fallo::new(
            "el atributo message-digest de la firma CMS no es el resumen del acto",
        ));
    }
    if certificado_v1.is_some() {
        return Err(Fallo::new(
            "la firma CMS usa signing-certificate con SHA-1: hace falta signing-certificate-v2",
        ));
    }
    if let Some(valor) = certificado_v2 {
        let no_es = || Fallo::new("el atributo signing-certificate-v2 de la firma CMS no es el certificado del censo");
        let (oid_hash, hash) = primer_ess_cert_id_v2(valor).ok_or_else(no_es)?;
        let propio = match oid_hash {
            o if o == ID_SHA_256 => sha2::Sha256::digest(cert_der).to_vec(),
            o if o == ID_SHA_384 => sha2::Sha384::digest(cert_der).to_vec(),
            o if o == ID_SHA_512 => sha2::Sha512::digest(cert_der).to_vec(),
            _ => {
                return Err(Fallo::new(
                    "el atributo signing-certificate-v2 de la firma CMS no usa SHA-256, SHA-384 ni SHA-512",
                ));
            }
        };
        if hash != propio {
            return Err(no_es());
        }
    }
    atributos
        .to_der()
        .map(Some)
        .map_err(|_| Fallo::new("SignedData mal formado"))
}

/// El resumen del primer `ESSCertIDv2` de un `SigningCertificateV2`
/// (RFC 5035), con su algoritmo: SHA-256 si no lo dice.
fn primer_ess_cert_id_v2(valor: &Any) -> Option<(ObjectIdentifier, Vec<u8>)> {
    let secuencia = |a: &Any| -> Option<Vec<Any>> {
        (a.tag() == Tag::Sequence)
            .then(|| a.decode_as::<Vec<Any>>().ok())
            .flatten()
    };
    let certificado = secuencia(valor)?;
    let ids = secuencia(certificado.first()?)?;
    let id = secuencia(ids.first()?)?;
    let (oid_hash, hash) = match id.first()? {
        alg if alg.tag() == Tag::Sequence => (alg.decode_as::<spki::AlgorithmIdentifierOwned>().ok()?.oid, id.get(1)?),
        hash => (ID_SHA_256, hash),
    };
    (hash.tag() == Tag::OctetString).then(|| (oid_hash, hash.value().to_vec()))
}
