//! Fracciones exactas: «1/2», «2/3». Nunca un número decimal (D9).

use std::cmp::Ordering;
use std::fmt;

use serde::Deserialize;

/// Una fracción positiva y exacta, como se escribe en la configuración.
///
/// Se guarda tal cual se escribió (sin simplificar), para poder citarla en los
/// errores. Las comparaciones se hacen en `u128`, así que no desbordan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Fraccion {
    numerador: u64,
    denominador: u64,
}

impl Fraccion {
    /// Crea una fracción. El numerador y el denominador tienen que ser mayores que cero.
    pub fn nueva(numerador: u64, denominador: u64) -> Option<Self> {
        (numerador > 0 && denominador > 0).then_some(Self { numerador, denominador })
    }

    /// El numerador, tal como se escribió.
    pub fn numerador(&self) -> u64 {
        self.numerador
    }

    /// El denominador, tal como se escribió.
    pub fn denominador(&self) -> u64 {
        self.denominador
    }

    /// Si la fracción pasa de 1.
    pub fn mayor_que_uno(&self) -> bool {
        self.numerador > self.denominador
    }

    /// Compara `parte / total` con esta fracción, sin decimales.
    ///
    /// Si `total` es cero, la proporción no existe y devuelve `None`.
    pub fn comparar_proporcion(&self, parte: u64, total: u64) -> Option<Ordering> {
        if total == 0 {
            return None;
        }
        // parte/total ⋛ n/d  ⇔  parte·d ⋛ n·total
        let izquierda = u128::from(parte) * u128::from(self.denominador);
        let derecha = u128::from(self.numerador) * u128::from(total);
        Some(izquierda.cmp(&derecha))
    }
}

impl TryFrom<String> for Fraccion {
    type Error = String;

    fn try_from(texto: String) -> Result<Self, Self::Error> {
        texto.parse()
    }
}

impl std::str::FromStr for Fraccion {
    type Err = String;

    fn from_str(texto: &str) -> Result<Self, Self::Err> {
        let error = || format!("fracción no válida: «{texto}» (se escribe como «2/3»)");
        let (n, d) = texto.split_once('/').ok_or_else(error)?;
        let solo_digitos = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if !solo_digitos(n) || !solo_digitos(d) {
            return Err(error());
        }
        let n: u64 = n.parse().map_err(|_| error())?;
        let d: u64 = d.parse().map_err(|_| error())?;
        Self::nueva(n, d).ok_or_else(error)
    }
}

impl fmt::Display for Fraccion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.numerador, self.denominador)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn lee_y_compara_sin_decimales() {
        let mitad: Fraccion = "1/2".parse().unwrap();
        assert_eq!(mitad.comparar_proporcion(2, 4), Some(Ordering::Equal));
        assert_eq!(mitad.comparar_proporcion(3, 4), Some(Ordering::Greater));
        assert_eq!(mitad.comparar_proporcion(1, 3), Some(Ordering::Less));
        assert_eq!(mitad.comparar_proporcion(1, 0), None);
        let dos_tercios: Fraccion = "2/3".parse().unwrap();
        // 0,666… no se redondea: 2 de 3 es exactamente el umbral.
        assert_eq!(dos_tercios.comparar_proporcion(2, 3), Some(Ordering::Equal));
        assert_eq!(
            dos_tercios.comparar_proporcion(u64::MAX, u64::MAX),
            Some(Ordering::Greater)
        );
    }

    #[test]
    fn rechaza_lo_que_no_es_una_fraccion() {
        for malo in ["0/2", "1/0", "0.5", "1/2/3", "/2", "1/", "-1/2", "+1/2", " 1/2"] {
            assert!(malo.parse::<Fraccion>().is_err(), "{malo}");
        }
        assert!("3/2".parse::<Fraccion>().unwrap().mayor_que_uno());
        assert!(!"2/2".parse::<Fraccion>().unwrap().mayor_que_uno());
    }
}
