//! El servidor de la capa (D24). Por ahora, la configuración de la instancia y
//! el almacenamiento de los registros, con SQLite y con PostgreSQL. La API, el
//! sellador, el adaptador de deliberación y los avisos vienen después (#11).
//!
//! El servidor no es de confianza para la integridad (D14): todo lo que guarda
//! se comprueba con el verificador, que usa el mismo núcleo.

pub mod almacen;
pub mod config;

pub use almacen::postgres::Postgres;
pub use almacen::sqlite::Sqlite;
pub use almacen::{Almacen, anadir_ahora, borrar_vencidos, importar};
pub use config::Config;
