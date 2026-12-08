//! La clave de la instancia (D17, D21, D24, D32): la clave ML-DSA-87 con la
//! que la instancia firma los recibos. Su clave pública va en la constitución
//! de cada órgano, y el verificador la lee de ahí (paso 11).
//!
//! El fichero va aparte de las bases de datos (K3): es la semilla de 32 bytes
//! de FIPS 204, en hexadecimal, y solo lo puede leer quien lo creó. Lo crea
//! `votaciones-servidor --clave-nueva RUTA`. La clave privada sale de la
//! semilla con `aws-lc-rs`; `ml-dsa`, en el verificador, saca la misma clave
//! pública de la misma semilla (lo prueba el ejemplo del registro).

use std::path::Path;

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use serde_json::{Value, json};
use votaciones_registro::formato::{b64u, de_hex, hex, sha256_hex};

/// El algoritmo de la clave de la instancia.
pub const ALGORITMO: &str = "ML-DSA-87";

/// La clave de la instancia, lista para firmar.
pub struct ClaveInstancia {
    // Se usa para firmar los recibos (#13).
    #[allow(dead_code)]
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
}
