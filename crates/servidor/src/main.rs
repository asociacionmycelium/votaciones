//! `votaciones-servidor <config.yaml>`: abre el almacenamiento de la instancia
//! y sirve la API (D24, D26). Cada 30 segundos, la capa escribe en cada asunto
//! lo que toca según su calendario (D27).

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use votaciones_servidor::api::{Estado, avanzar_todos, rutas};
use votaciones_servidor::config::Almacenamiento;
use votaciones_servidor::{Almacen, Config, Postgres, Sqlite};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [ruta] = args.as_slice() else {
        eprintln!("uso: votaciones-servidor <config.yaml>");
        return ExitCode::from(2);
    };
    match arrancar(PathBuf::from(ruta)).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("votaciones-servidor: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn arrancar(ruta: PathBuf) -> Result<(), String> {
    let config = Config::cargar(&ruta).map_err(|e| e.to_string())?;
    match config.almacenamiento.clone() {
        Almacenamiento::Sqlite { registro, contenidos } => {
            for fichero in [&registro, &contenidos] {
                if let Some(dir) = fichero.parent() {
                    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                }
            }
            let almacen = Sqlite::abrir(&registro, &contenidos).map_err(|e| e.to_string())?;
            servir(almacen, config).await
        }
        Almacenamiento::Postgres { url_en } => {
            let url = std::env::var(&url_en).map_err(|_| format!("falta la variable de entorno {url_en}"))?;
            let almacen = Postgres::conectar(&url).await.map_err(|e| e.to_string())?;
            servir(almacen, config).await
        }
    }
}

async fn servir<A: Almacen + 'static>(almacen: A, config: Config) -> Result<(), String> {
    let escucha = config.escucha;
    let oyente = tokio::net::TcpListener::bind(escucha)
        .await
        .map_err(|e| format!("{escucha}: {e}"))?;
    eprintln!("votaciones-servidor: escucha en http://{escucha} (sin autenticación: solo local)");
    let estado = Arc::new(Estado::new(almacen, config));
    let del_reloj = Arc::clone(&estado);
    tokio::spawn(async move {
        let mut cada = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            cada.tick().await;
            avanzar_todos(&del_reloj).await;
        }
    });
    axum::serve(oyente, rutas(estado)).await.map_err(|e| e.to_string())
}
