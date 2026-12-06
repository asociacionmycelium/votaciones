//! Registro de un asunto: formato común y verificador de nivel 1 (D11–D13, R14).
//!
//! Es una biblioteca pura, sin entrada ni salida, que compila también a
//! WebAssembly (D20). El diseño está en `docs/registro/README.md`, y el vector
//! de test es `docs/registro/ejemplos/v1-a1.json` con sus manipulaciones.

pub mod firmas;
pub mod formato;
mod verificar;

pub use firmas::{ALGORITMOS_EN_CUESTION, Confianza};
pub use verificar::{Informe, verificar};
