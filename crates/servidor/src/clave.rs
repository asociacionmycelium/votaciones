//! La clave de la instancia (D17, D21, D24, D32): la clave ML-DSA-87 con la
//! que la instancia firma los recibos. Su clave pública va en la constitución
//! de cada órgano, y el verificador la lee de ahí (paso 11).
//!
//! El fichero va aparte de las bases de datos (K3): es la semilla de 32 bytes
//! de FIPS 204, en hexadecimal, y solo lo puede leer quien lo creó. Lo crea
//! `votaciones-servidor --clave-nueva RUTA`. La clave privada sale de la
//! semilla con `aws-lc-rs`; `ml-dsa`, en el verificador, saca la misma clave
//! pública de la misma semilla (lo prueba el ejemplo del registro).
//!
//! Cada acto firmado que acepta la API lleva su recibo ([`ClaveInstancia::recibo`]):
//! ML-DSA-87 pura, con el contexto vacío, sobre `JCS(recibo)`, y con
//! aleatoriedad (D32). El paso 11 del verificador lo comprueba.
//!
//! **La rotación** (D43): la instancia tiene una clave actual, con la que se
//! constituye un órgano nuevo y a la que rota cada órgano, y las anteriores
//! que algún órgano todavía no ha rotado ([`Claves`]). Los recibos de cada
//! órgano se firman con la clave vigente en su registro.

use std::path::Path;

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use serde_json::{Value, json};
use votaciones_registro::formato::{b64u, de_hex, hash_entrada, hex, huella_acto, jcs, sha256_hex};

/// El algoritmo de la clave de la instancia.
pub const ALGORITMO: &str = "ML-DSA-87";

/// La clave de la instancia, lista para firmar.
pub struct ClaveInstancia {
    par: PqdsaKeyPair,
    publica: Vec<u8>,
    id: String,
}

impl std::fmt::Debug for ClaveInstancia {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Nunca la semilla ni la clave privada.
        f.debug_struct("ClaveInstancia").field("id", &self.id).finish()
    }
}

impl ClaveInstancia {
    /// La clave que sale de una semilla de 32 bytes (FIPS 204, `ML-DSA.KeyGen_internal`).
    pub fn desde_semilla(semilla: &[u8]) -> Result<Self, String> {
        let par = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, semilla)
            .map_err(|e| format!("la semilla de la clave de la instancia no vale: {e}"))?;
        let publica = par.public_key().as_ref().to_vec();
        let id = sha256_hex(&publica);
        Ok(ClaveInstancia { par, publica, id })
    }

    /// Lee el fichero de la clave: la semilla en hexadecimal. En Unix, se niega
    /// si otros usuarios lo pueden leer.
    pub fn leer(ruta: &Path) -> Result<Self, String> {
        let error = |m: &str| format!("clave de la instancia {}: {m}", ruta.display());
        let texto = std::fs::read_to_string(ruta).map_err(|e| {
            error(&format!(
                "{e}. Créala con «votaciones-servidor --clave-nueva {}»",
                ruta.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let modo = std::fs::metadata(ruta)
                .map_err(|e| error(&e.to_string()))?
                .permissions()
                .mode();
            if modo & 0o077 != 0 {
                return Err(error(&format!(
                    "la pueden leer otros usuarios (permisos {:o}); déjala en 600",
                    modo & 0o777
                )));
            }
        }
        let semilla = de_hex(texto.trim())
            .filter(|s| s.len() == 32)
            .ok_or_else(|| error("no es una semilla de 32 bytes en hexadecimal"))?;
        Self::desde_semilla(&semilla).map_err(|e| error(&e))
    }

    /// Crea un fichero de clave nuevo con una semilla aleatoria, con permisos
    /// 600. No sobrescribe uno que ya exista.
    pub fn crear(ruta: &Path) -> Result<Self, String> {
        let error = |m: &str| format!("clave de la instancia {}: {m}", ruta.display());
        let mut semilla = [0u8; 32];
        getrandom::fill(&mut semilla).map_err(|e| error(&e.to_string()))?;
        let clave = Self::desde_semilla(&semilla)?;
        let mut opciones = std::fs::OpenOptions::new();
        opciones.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opciones.mode(0o600);
        }
        let mut fichero = opciones.open(ruta).map_err(|e| error(&e.to_string()))?;
        std::io::Write::write_all(&mut fichero, format!("{}\n", hex(&semilla)).as_bytes())
            .map_err(|e| error(&e.to_string()))?;
        Ok(clave)
    }

    /// El identificador de la clave: el SHA-256 de la clave pública, en hexadecimal.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// La clave pública, codificada según FIPS 204.
    pub fn publica(&self) -> &[u8] {
        &self.publica
    }

    /// La clave pública como va en la constitución: `{id, alg, clave_publica}`.
    pub fn json(&self) -> Value {
        json!({ "id": self.id, "alg": ALGORITMO, "clave_publica": b64u(&self.publica) })
    }

    /// El recibo firmado de un acto que la instancia acaba de aceptar (D17;
    /// `docs/registro/README.md`, «Recibos»): `{"recibo": …, "firma": …}`.
    /// `cabecera` es la de la entrada del acto, y `fecha`, la de esa entrada.
    pub fn recibo(
        &self,
        organo: &str,
        asunto: &str,
        cabecera: &Value,
        acto: &Value,
        fecha: &str,
    ) -> Result<Value, String> {
        let n = cabecera
            .get("n")
            .filter(|n| n.is_u64())
            .ok_or("la cabecera no tiene número de entrada")?;
        let cabeza = hash_entrada(cabecera).map_err(|e| e.0)?;
        let huella = hex(&huella_acto(acto).map_err(|e| e.0)?);
        let recibo = json!({
            "formato": "votaciones/v1/recibo",
            "organo": organo,
            "asunto": asunto,
            "n": n,
            "cabeza": cabeza,
            "huella_acto": huella,
            "fecha": fecha,
            "clave": self.id,
        });
        let mensaje = jcs(&recibo).map_err(|e| e.0)?;
        let mut firma = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
        let largo = self
            .par
            .sign(&mensaje, &mut firma)
            .map_err(|_| "no se pudo firmar el recibo con la clave de la instancia".to_string())?;
        firma.truncate(largo);
        Ok(json!({ "recibo": recibo, "firma": b64u(&firma) }))
    }
}

/// Las claves de la instancia (D43): la actual y las anteriores que algún
/// órgano todavía no ha rotado.
#[derive(Debug)]
pub struct Claves {
    actual: ClaveInstancia,
    anteriores: Vec<ClaveInstancia>,
}

impl Claves {
    /// Las claves, sin repetir ninguna: la actual no puede estar entre las
    /// anteriores.
    pub fn nuevas(actual: ClaveInstancia, anteriores: Vec<ClaveInstancia>) -> Result<Self, String> {
        let mut ids = vec![actual.id()];
        for c in &anteriores {
            if ids.contains(&c.id()) {
                return Err(format!("la clave de la instancia {} está dos veces", c.id()));
            }
            ids.push(c.id());
        }
        Ok(Claves { actual, anteriores })
    }

    /// Solo la actual.
    pub fn solo(actual: ClaveInstancia) -> Self {
        Claves {
            actual,
            anteriores: vec![],
        }
    }

    /// La clave actual: la de los órganos nuevos y la de las rotaciones.
    pub fn actual(&self) -> &ClaveInstancia {
        &self.actual
    }

    /// Las anteriores, en el orden de la configuración.
    pub fn anteriores(&self) -> &[ClaveInstancia] {
        &self.anteriores
    }

    /// La clave con este `id`, si la instancia la tiene.
    pub fn por_id(&self, id: &str) -> Option<&ClaveInstancia> {
        std::iter::once(&self.actual)
            .chain(&self.anteriores)
            .find(|c| c.id() == id)
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{ML_DSA_87, UnparsedPublicKey};
    use votaciones_registro::formato::de_b64u;

    use super::*;

    type Prueba = Result<(), String>;

    fn clave() -> Result<ClaveInstancia, String> {
        ClaveInstancia::desde_semilla(&[7u8; 32])
    }

    fn firmar(c: &ClaveInstancia) -> Result<Value, String> {
        let cabecera = json!({
            "organo": "junta", "asunto": "A-1", "n": 3, "tipo": "voto",
            "fecha": "2026-03-05T11:00:00Z", "anterior": "00", "contenido": "11",
        });
        let acto = json!({ "formato": "votaciones/v1/acto", "tipo": "voto", "miembro": "M1" });
        c.recibo("junta", "A-1", &cabecera, &acto, "2026-03-05T11:00:00Z")
    }

    #[test]
    fn el_recibo_se_verifica_con_la_clave_publica() -> Prueba {
        let c = clave()?;
        let firmado = firmar(&c)?;
        let r = &firmado["recibo"];
        assert_eq!(r["n"], 3);
        assert_eq!(r["clave"], c.id());
        let firma = firmado["firma"]
            .as_str()
            .and_then(de_b64u)
            .ok_or("firma sin base64url")?;
        let publica = UnparsedPublicKey::new(&ML_DSA_87, c.publica());
        let mensaje = jcs(r).map_err(|e| e.0)?;
        publica.verify(&mensaje, &firma).map_err(|_| "la firma no vale")?;
        let mut otro = r.clone();
        otro["n"] = json!(4);
        let mensaje = jcs(&otro).map_err(|e| e.0)?;
        assert!(publica.verify(&mensaje, &firma).is_err());
        Ok(())
    }

    #[test]
    fn la_firma_lleva_aleatoriedad() -> Prueba {
        let c = clave()?;
        assert_ne!(firmar(&c)?["firma"], firmar(&c)?["firma"]);
        Ok(())
    }

    #[test]
    fn las_claves_no_se_repiten_y_se_buscan_por_su_id() -> Prueba {
        let actual = clave()?;
        let anterior = ClaveInstancia::desde_semilla(&[8u8; 32])?;
        let (id_actual, id_anterior) = (actual.id().to_string(), anterior.id().to_string());
        let claves = Claves::nuevas(actual, vec![anterior])?;
        assert_eq!(
            claves.por_id(&id_actual).map(ClaveInstancia::id),
            Some(id_actual.as_str())
        );
        assert_eq!(
            claves.por_id(&id_anterior).map(ClaveInstancia::id),
            Some(id_anterior.as_str())
        );
        assert!(claves.por_id("00").is_none());
        assert!(Claves::nuevas(clave()?, vec![clave()?]).is_err());
        Ok(())
    }

    #[test]
    fn debug_no_ensena_la_clave_privada() -> Prueba {
        let c = clave()?;
        assert_eq!(format!("{c:?}"), format!("ClaveInstancia {{ id: {:?} }}", c.id()));
        Ok(())
    }
}
