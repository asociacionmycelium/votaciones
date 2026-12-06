//! El servidor de la capa (D24): la configuración de la instancia, el
//! almacenamiento de los registros, con SQLite y con PostgreSQL, y la API HTTP
//! (D26). Por ahora la API acepta los actos que firman los miembros y sirve la
//! exportación. El sellador, las entradas de la capa, el adaptador de
//! deliberación, los avisos y la autenticación vienen después (#11).
//!
//! El servidor no es de confianza para la integridad (D14): todo lo que guarda
//! se comprueba con el verificador, que usa el mismo núcleo. Antes de guardar
//! un acto, el servidor lo pasa por ese mismo verificador ([`aceptar`]).

pub mod aceptar;
pub mod almacen;
pub mod api;
pub mod config;

pub use aceptar::{Rechazo, aceptar_acto};
pub use almacen::postgres::Postgres;
pub use almacen::sqlite::Sqlite;
pub use almacen::{Almacen, anadir_ahora, borrar_vencidos, importar};
pub use config::Config;
