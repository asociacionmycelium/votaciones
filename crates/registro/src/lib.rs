//! Registro de un asunto: formato común y verificador de niveles 1 y 2 (D11–D14, R14).
//!
//! Es una biblioteca pura, sin entrada ni salida, que compila también a
//! WebAssembly (D20). El diseño está en `docs/registro/README.md`, y el vector
//! de test es `docs/registro/ejemplos/v1-a1.json` con sus manipulaciones.

mod cambios;
mod credenciales;
pub mod firmas;
pub mod formato;
mod invitados;
mod libro;
mod nivel2;
mod organo;
pub mod ots;
mod recibos;
mod registrado;
mod verificar;

pub use firmas::{ALGORITMOS_EN_CUESTION, Confianza};
pub use libro::FORMATO_LIBRO;
pub use nivel2::DelegacionSinEfecto;
pub use organo::verificar_organo;
pub use verificar::{
    AVISO_ACTA_BORRADA, Aportado, Informe, Representado, cierre_propuesto, delegacion_sin_efecto, representados,
    verificar, verificar_con, voto_delegado_sin_efecto,
};
