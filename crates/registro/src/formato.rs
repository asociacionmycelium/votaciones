//! Formato común (`docs/registro/README.md`, «Formato común»): JSON canónico,
//! hashes con separación de dominio, codificaciones y fechas.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Etiqueta del hash de una cabecera: encadena las entradas.
pub const ETIQUETA_ENTRADA: &str = "votaciones/v1/entrada";
/// Etiqueta del compromiso del contenido de una entrada.
pub const ETIQUETA_CONTENIDO: &str = "votaciones/v1/contenido";
/// Etiqueta de la huella de un acto firmado. Es también el `formato` del acto.
pub const ETIQUETA_ACTO: &str = "votaciones/v1/acto";
/// Etiqueta del compromiso que se sella.
pub const ETIQUETA_SELLO: &str = "votaciones/v1/sello";

/// Un valor que no se puede serializar en el JSON canónico del registro.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoCanonico(pub String);

/// JSON canónico: el subconjunto de JCS (RFC 8785) que usa el registro.
///
/// Claves ASCII ordenadas, sin espacios, UTF-8 y sin números decimales. Con
/// esas restricciones coincide con cualquier implementación completa de JCS.
pub fn jcs(valor: &Value) -> Result<Vec<u8>, NoCanonico> {
    let mut salida = Vec::new();
    escribir(valor, &mut salida)?;
    Ok(salida)
}

fn escribir(valor: &Value, salida: &mut Vec<u8>) -> Result<(), NoCanonico> {
    match valor {
        Value::Null => salida.extend_from_slice(b"null"),
        Value::Bool(true) => salida.extend_from_slice(b"true"),
        Value::Bool(false) => salida.extend_from_slice(b"false"),
        Value::Number(n) => {
            if n.is_f64() {
                return Err(NoCanonico(format!("el registro no admite números decimales: {n}")));
            }
            salida.extend_from_slice(n.to_string().as_bytes());
        }
        Value::String(s) => escribir_cadena(s, salida),
        Value::Array(lista) => {
            salida.push(b'[');
            for (i, v) in lista.iter().enumerate() {
                if i > 0 {
                    salida.push(b',');
                }
                escribir(v, salida)?;
            }
            salida.push(b']');
        }
        Value::Object(mapa) => {
            let mut claves: Vec<&String> = mapa.keys().collect();
            if let Some(k) = claves.iter().find(|k| !k.is_ascii()) {
                return Err(NoCanonico(format!("clave no ASCII: {k:?}")));
            }
            // Con claves ASCII, el orden de bytes es el de unidades UTF-16 que pide JCS.
            claves.sort();
            salida.push(b'{');
            for (i, k) in claves.into_iter().enumerate() {
                if i > 0 {
                    salida.push(b',');
                }
                escribir_cadena(k, salida);
                salida.push(b':');
                if let Some(v) = mapa.get(k) {
                    escribir(v, salida)?;
                }
            }
            salida.push(b'}');
        }
    }
    Ok(())
}

/// Escapa como `JSON.stringify` de ECMAScript, que es lo que pide JCS.
fn escribir_cadena(s: &str, salida: &mut Vec<u8>) {
    salida.push(b'"');
    for c in s.chars() {
        match c {
            '"' => salida.extend_from_slice(b"\\\""),
            '\\' => salida.extend_from_slice(b"\\\\"),
            '\u{08}' => salida.extend_from_slice(b"\\b"),
            '\u{0c}' => salida.extend_from_slice(b"\\f"),
            '\n' => salida.extend_from_slice(b"\\n"),
            '\r' => salida.extend_from_slice(b"\\r"),
            '\t' => salida.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => salida.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes()),
            c => {
                let mut buf = [0u8; 4];
                salida.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    salida.push(b'"');
}

/// SHA-256 de unos bytes.
pub fn sha256(datos: &[u8]) -> [u8; 32] {
    Sha256::digest(datos).into()
}

/// SHA-256 en hexadecimal, como lo da `sha256sum`.
pub fn sha256_hex(datos: &[u8]) -> String {
    hex(&sha256(datos))
}

/// `H(etiqueta, datos) = SHA-256(etiqueta ‖ 0x00 ‖ datos)`.
pub fn h(etiqueta: &str, partes: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(etiqueta.as_bytes());
    hasher.update([0u8]);
    for p in partes {
        hasher.update(p);
    }
    hasher.finalize().into()
}

/// Hash de una cabecera, en hexadecimal: encadena las entradas y da la cabeza.
pub fn hash_entrada(cabecera: &Value) -> Result<String, NoCanonico> {
    Ok(hex(&h(ETIQUETA_ENTRADA, &[&jcs(cabecera)?])))
}

/// Compromiso del contenido de una entrada, en hexadecimal.
pub fn compromiso_contenido(nonce: &[u8], contenido: &Value) -> Result<String, NoCanonico> {
    Ok(hex(&h(ETIQUETA_CONTENIDO, &[nonce, &jcs(contenido)?])))
}

/// Huella de un acto firmado: es lo que se firma con passkey (`challenge`).
pub fn huella_acto(acto: &Value) -> Result<[u8; 32], NoCanonico> {
    Ok(h(ETIQUETA_ACTO, &[&jcs(acto)?]))
}

/// Compromiso que se sella: `H("votaciones/v1/sello", nonce ‖ cabeza)`.
pub fn compromiso_sello(nonce: &[u8], cabeza: &[u8]) -> String {
    hex(&h(ETIQUETA_SELLO, &[nonce, cabeza]))
}

/// Hexadecimal en minúsculas.
pub fn hex(datos: &[u8]) -> String {
    const DIGITOS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(datos.len() * 2);
    for b in datos {
        s.push(char::from(DIGITOS[usize::from(b >> 4)]));
        s.push(char::from(DIGITOS[usize::from(b & 0x0f)]));
    }
    s
}

/// Lee hexadecimal en minúsculas o mayúsculas.
pub fn de_hex(texto: &str) -> Option<Vec<u8>> {
    if !texto.len().is_multiple_of(2) {
        return None;
    }
    let digito = |c: u8| (c as char).to_digit(16).and_then(|d| u8::try_from(d).ok());
    texto
        .as_bytes()
        .chunks(2)
        .map(|par| Some(digito(par[0])? << 4 | digito(par[1])?))
        .collect()
}

/// base64url sin relleno.
pub fn b64u(datos: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(datos)
}

/// Lee base64url sin relleno.
pub fn de_b64u(texto: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(texto).ok()
}

/// Segundos desde 1970 de una fecha RFC 3339 en UTC, como `2026-03-05T11:00:00Z`.
///
/// Es el único formato de fecha del registro.
pub fn fecha_unix(texto: &str) -> Option<i64> {
    let b = texto.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z'
    {
        return None;
    }
    let num = |desde: usize, hasta: usize| -> Option<i64> {
        let s = texto.get(desde..hasta)?;
        if !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    let (anio, mes, dia) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hora, minuto, segundo) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let bisiesto = (anio % 4 == 0 && anio % 100 != 0) || anio % 400 == 0;
    let dias_mes = [
        31,
        if bisiesto { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&mes) || dia < 1 || hora > 23 || minuto > 59 || segundo > 59 {
        return None;
    }
    if dia > dias_mes[usize::try_from(mes - 1).ok()?] {
        return None;
    }
    // Días desde 1970-01-01 (algoritmo de los días civiles de Howard Hinnant).
    let a = if mes <= 2 { anio - 1 } else { anio };
    let era = a.div_euclid(400);
    let yoe = a - era * 400;
    let m = if mes > 2 { mes - 3 } else { mes + 9 };
    let doy = (153 * m + 2) / 5 + dia - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let dias = era * 146_097 + doe - 719_468;
    Some(dias * 86_400 + hora * 3600 + minuto * 60 + segundo)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    #[test]
    fn jcs_ordena_y_escapa_como_ecmascript() {
        let v = json!({"b": 1, "a": [true, null, "x\"\\\n\u{1}ñ"], "c": {"z": -2, "y": "€"}});
        assert_eq!(
            String::from_utf8(jcs(&v).unwrap()).unwrap(),
            "{\"a\":[true,null,\"x\\\"\\\\\\n\\u0001ñ\"],\"b\":1,\"c\":{\"y\":\"€\",\"z\":-2}}"
        );
    }

    #[test]
    fn jcs_rechaza_decimales_y_claves_no_ascii() {
        assert!(jcs(&json!({"a": 0.5})).is_err());
        assert!(jcs(&json!({"año": 1})).is_err());
    }

    #[test]
    fn separacion_de_dominio() {
        // Mismos datos, etiqueta distinta: hash distinto.
        assert_ne!(h(ETIQUETA_ENTRADA, &[b"x"]), h(ETIQUETA_ACTO, &[b"x"]));
        assert_eq!(h("t", &[b"ab", b"c"]), h("t", &[b"abc"]));
        assert_eq!(h("t", &[b"x"]), sha256(b"t\0x"));
    }

    #[test]
    fn hex_y_base64url() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(de_hex("00ABff"), Some(vec![0x00, 0xab, 0xff]));
        assert_eq!(de_hex("0g"), None);
        assert_eq!(de_b64u(&b64u(&[0xfb, 0xff])), Some(vec![0xfb, 0xff]));
        assert_eq!(b64u(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn fechas() {
        assert_eq!(fecha_unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(fecha_unix("2026-03-05T11:00:00Z"), Some(1_772_708_400));
        assert_eq!(fecha_unix("2024-02-29T00:00:00Z"), Some(1_709_164_800));
        for mala in [
            "2026-02-29T00:00:00Z",
            "2026-03-05T11:00:00",
            "2026-03-05 11:00:00Z",
            "2026-13-01T00:00:00Z",
        ] {
            assert_eq!(fecha_unix(mala), None, "{mala}");
        }
    }
}
