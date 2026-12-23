//! El servidor de la capa (D24): la configuración de la instancia, el
//! almacenamiento de los registros, con SQLite y con PostgreSQL, y la API HTTP
//! (D26). La API acepta los actos que firman los miembros y sirve la
//! exportación y el acta. La capa escribe sus propias entradas (D27): la versión
//! de la propuesta, y, por escrito, la apertura de la votación, el cierre y el
//! acta según el calendario, con un sello en cada fase. Cada miembro y quien
//! opera la instancia entran con su passkey, y cada ruta pide su permiso
//! ([`sesion`], D34). Si la instancia lo configura, avisa por correo a cada
//! miembro que ha puesto su dirección ([`avisos`], D65).
//!
//! El servidor no es de confianza para la integridad (D14): todo lo que guarda
//! se comprueba con el verificador, que usa el mismo núcleo. Antes de guardar
//! un acto, el servidor lo pasa por ese mismo verificador ([`aceptar`]).

pub mod aceptar;
pub mod acta;
pub mod almacen;
pub mod api;
pub mod avisos;
pub mod capa;
pub mod clave;
pub mod config;
pub mod interfaz;
pub mod libro;
pub mod oidc;
pub mod registro_organo;
pub mod sellador;
pub mod sesion;

pub use aceptar::{Rechazo, aceptar_acto, anadir_de_la_capa};
pub use almacen::postgres::Postgres;
pub use almacen::sqlite::Sqlite;
pub use almacen::{Almacen, anadir_ahora, borrar_vencidos, importar};
pub use capa::{
    Avance, abrir_votacion_en_sesion, avanzar, cerrar_votacion_en_sesion, con_otras_reglas, proponer_version,
};
pub use clave::{ClaveInstancia, Claves};
pub use config::Config;
pub use registro_organo::con_otro_da_fe;
pub use sellador::{Sellador, SinPrueba};
