//! El núcleo en WebAssembly para el navegador (D20).
//!
//! Exporta estas funciones:
//! - `verificar`: el verificador de niveles 1 y 2, el mismo que el programa
//!   `votaciones-verificar`, para una página de verificación sin conexión (R14);
//! - `verificarOrgano`: el registro del órgano solo, sin un asunto, con el que
//!   la página que firma comprueba un alta o una baja de credencial después de
//!   enviarla (D37, D38);
//! - `huellaActo`: la huella del acto que se va a firmar, que la interfaz
//!   enseña y pasa como `challenge` a la passkey (A7);
//! - `hashEntrada`: el hash de la cabecera de una entrada, con el que la
//!   interfaz que firma saca la `apertura` y la `cabeza` del acto (D31);
//! - `representados`: a quién se representa en una ronda y quién lo hace, con
//!   la misma cuenta que el quórum y el acta (D70, D71): la página que firma no
//!   la repite en JavaScript;
//! - `retoDeSesion`: el `challenge` del inicio de sesión, con su propia
//!   etiqueta para que nunca sea la huella de un acto (D34).
//!
//! Las funciones de Rust (`verificar_exportacion`, `verificar_registro_organo`,
//! `huella_del_acto`, `hash_de_entrada`, `representados_en`,
//! `reto_de_sesion_b64u`) no dependen de JavaScript y se prueban en nativo. Los envoltorios de
//! `#[wasm_bindgen]` solo convierten los tipos. Se construye con
//! `crates/wasm/construir.sh` y se prueba en Node con `crates/wasm/tests/node.mjs`.

use serde_json::{Value, json};
use votaciones_registro::formato::{b64u, de_b64u, hash_entrada, hex, huella_acto, reto_de_sesion};
use votaciones_registro::{Aportado, Confianza, Informe, representados, verificar_con, verificar_organo};
use wasm_bindgen::prelude::*;

/// La huella de un acto: en hexadecimal y como `challenge` de WebAuthn (base64url).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Huella {
    /// SHA-256 etiquetado del acto canónico, en hexadecimal.
    pub hex: String,
    /// La misma huella en base64url sin relleno: el `challenge` de la passkey.
    pub challenge: String,
}

/// Calcula la huella de un acto dado en JSON (`votaciones/v1/acto`).
pub fn huella_del_acto(acto_json: &str) -> Result<Huella, String> {
    let acto: Value = serde_json::from_str(acto_json).map_err(|e| format!("el acto no es JSON: {e}"))?;
    if !acto.is_object() {
        return Err("el acto no es un objeto JSON".into());
    }
    let huella = huella_acto(&acto).map_err(|e| e.0)?;
    Ok(Huella {
        hex: hex(&huella),
        challenge: b64u(&huella),
    })
}

/// El hash de una entrada, en hexadecimal, a partir de su cabecera en JSON:
/// el que va en `anterior` de la siguiente y en `apertura` y `cabeza` de un acto.
pub fn hash_de_entrada(cabecera_json: &str) -> Result<String, String> {
    let cabecera: Value = serde_json::from_str(cabecera_json).map_err(|e| format!("la cabecera no es JSON: {e}"))?;
    if !cabecera.is_object() {
        return Err("la cabecera no es un objeto JSON".into());
    }
    hash_entrada(&cabecera).map_err(|e| e.0)
}

/// El `challenge` del inicio de sesión, en base64url, a partir del nonce que
/// da el servidor, también en base64url (D34).
pub fn reto_de_sesion_b64u(nonce_b64u: &str) -> Result<String, String> {
    let nonce = de_b64u(nonce_b64u).ok_or("el nonce no es base64url")?;
    if nonce.len() != 32 {
        return Err("el nonce no tiene 32 bytes".into());
    }
    Ok(b64u(&reto_de_sesion(&nonce)))
}

/// Los miembros representados en `ronda` (D70), en JSON: una lista de
/// `{"entrada", "miembro", "por"}`, con la posición de la delegación en la
/// exportación, quien delegó y quien lo representa. Vacía si la ronda no es de
/// una sesión. Sin fichero de confianza, lo firmado con certificado no cuenta.
pub fn representados_en(exportacion: &[u8], ronda: i32, confianza_json: Option<&str>) -> Result<String, String> {
    let confianza = match confianza_json {
        None => Confianza::vacia(),
        Some(t) => Confianza::desde_json(t).map_err(|e| format!("confianza: {e}"))?,
    };
    let lista: Vec<Value> = representados(exportacion, &confianza, ronda.into())?
        .into_iter()
        .map(|r| json!({ "entrada": r.entrada, "miembro": r.miembro, "por": r.por }))
        .collect();
    Ok(Value::from(lista).to_string())
}

/// Verifica una exportación con su acta, el fichero de confianza, la
/// exportación del registro del órgano, los recibos y el libro de actas del
/// órgano (D52), si se dan.
///
/// Sin fichero de confianza no vale ninguna firma con certificado, como en el
/// programa. Solo da error si el fichero de confianza no vale: lo que falla en
/// la exportación va en el informe.
pub fn verificar_exportacion(
    exportacion: &[u8],
    acta: Option<&[u8]>,
    confianza_json: Option<&str>,
    organo: Option<&[u8]>,
    recibos: Option<&[u8]>,
    libro: Option<&[u8]>,
) -> Result<Informe, String> {
    let confianza = match confianza_json {
        None => Confianza::vacia(),
        Some(t) => Confianza::desde_json(t).map_err(|e| format!("confianza: {e}"))?,
    };
    Ok(verificar_con(
        exportacion,
        &Aportado {
            acta,
            organo,
            recibos,
            libro,
        },
        &confianza,
    ))
}

/// Verifica solo la exportación del registro del órgano
/// (`votaciones/v1/exportacion_organo`), sin un asunto: su cadena, sus sellos,
/// la constitución y las altas y bajas de credenciales (D37).
///
/// `da_fe` es el cargo de `credenciales.da_fe` de las reglas del órgano; sin
/// él, se comprueban las firmas y se avisa de que no se comprueba el cargo. Sin
/// fichero de confianza no vale ninguna firma con certificado. Solo da error si
/// el fichero de confianza no vale.
pub fn verificar_registro_organo(
    organo: &[u8],
    confianza_json: Option<&str>,
    da_fe: Option<&str>,
) -> Result<Informe, String> {
    let confianza = match confianza_json {
        None => Confianza::vacia(),
        Some(t) => Confianza::desde_json(t).map_err(|e| format!("confianza: {e}"))?,
    };
    Ok(verificar_organo(organo, &confianza, da_fe))
}

/// El informe del verificador, para JavaScript.
#[wasm_bindgen(js_name = Informe)]
pub struct InformeJs(Informe);

#[wasm_bindgen(js_class = Informe)]
impl InformeJs {
    /// Si la exportación verifica: no hay ningún fallo.
    #[wasm_bindgen(getter)]
    pub fn verifica(&self) -> bool {
        self.0.verifica()
    }

    /// Lo que se ha comprobado y está bien.
    #[wasm_bindgen(getter)]
    pub fn ok(&self) -> Vec<String> {
        self.0.ok.clone()
    }

    /// Lo que está mal, en el orden en que se ha encontrado.
    #[wasm_bindgen(getter)]
    pub fn fallos(&self) -> Vec<String> {
        self.0.fallos.clone()
    }

    /// Lo que no se ha podido comprobar o conviene saber.
    #[wasm_bindgen(getter)]
    pub fn avisos(&self) -> Vec<String> {
        self.0.avisos.clone()
    }
}

/// La huella de un acto, para JavaScript.
#[wasm_bindgen(js_name = Huella)]
pub struct HuellaJs(Huella);

#[wasm_bindgen(js_class = Huella)]
impl HuellaJs {
    /// En hexadecimal, para enseñarla.
    #[wasm_bindgen(getter)]
    pub fn hex(&self) -> String {
        self.0.hex.clone()
    }

    /// En base64url: el `challenge` de WebAuthn.
    #[wasm_bindgen(getter)]
    pub fn challenge(&self) -> String {
        self.0.challenge.clone()
    }
}

/// Verifica una exportación (`votaciones/v1/exportacion`) y, si se dan, su
/// acta, el fichero de confianza (`votaciones/v1/confianza`), la exportación
/// del registro del órgano (`votaciones/v1/exportacion_organo`), los recibos
/// (`votaciones/v1/recibos`) y el libro de actas del órgano
/// (`votaciones/v1/libro`, D52).
#[wasm_bindgen(js_name = verificar)]
pub fn verificar_js(
    exportacion: &[u8],
    acta: Option<Vec<u8>>,
    confianza: Option<String>,
    organo: Option<Vec<u8>>,
    recibos: Option<Vec<u8>>,
    libro: Option<Vec<u8>>,
) -> Result<InformeJs, JsError> {
    verificar_exportacion(
        exportacion,
        acta.as_deref(),
        confianza.as_deref(),
        organo.as_deref(),
        recibos.as_deref(),
        libro.as_deref(),
    )
    .map(InformeJs)
    .map_err(|e| JsError::new(&e))
}

/// Verifica la exportación del registro del órgano sola, con el fichero de
/// confianza y el cargo que da fe, si se dan.
#[wasm_bindgen(js_name = verificarOrgano)]
pub fn verificar_organo_js(
    organo: &[u8],
    confianza: Option<String>,
    da_fe: Option<String>,
) -> Result<InformeJs, JsError> {
    verificar_registro_organo(organo, confianza.as_deref(), da_fe.as_deref())
        .map(InformeJs)
        .map_err(|e| JsError::new(&e))
}

/// La huella del acto que se va a firmar, dado en JSON.
#[wasm_bindgen(js_name = huellaActo)]
pub fn huella_acto_js(acto: &str) -> Result<HuellaJs, JsError> {
    huella_del_acto(acto).map(HuellaJs).map_err(|e| JsError::new(&e))
}

/// El hash de una entrada, dada su cabecera en JSON.
#[wasm_bindgen(js_name = hashEntrada)]
pub fn hash_entrada_js(cabecera: &str) -> Result<String, JsError> {
    hash_de_entrada(cabecera).map_err(|e| JsError::new(&e))
}

/// Los miembros representados en una ronda, en JSON (D70, D71).
#[wasm_bindgen(js_name = representados)]
pub fn representados_js(exportacion: &[u8], ronda: i32, confianza: Option<String>) -> Result<String, JsError> {
    representados_en(exportacion, ronda, confianza.as_deref()).map_err(|e| JsError::new(&e))
}

/// El `challenge` del inicio de sesión, dado el nonce del servidor (D34).
#[wasm_bindgen(js_name = retoDeSesion)]
pub fn reto_de_sesion_js(nonce: &str) -> Result<String, JsError> {
    reto_de_sesion_b64u(nonce).map_err(|e| JsError::new(&e))
}
