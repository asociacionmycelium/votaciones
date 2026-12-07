//! `votaciones-servidor <config.yaml>`: abre el almacenamiento de la instancia
//! y sirve la API (D24, D26). Cada 30 segundos, la capa escribe en cada asunto
//! lo que toca según su calendario (D27) y, después, se completan las pruebas
//! de los sellos con el sellador de la configuración (D29).

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use votaciones_servidor::api::{Estado, avanzar_todos, completar_sellos, rutas};
use votaciones_servidor::config::{Almacenamiento, Sellado};
use votaciones_servidor::sellador::{Http, OpenTimestamps};
use votaciones_servidor::{Almacen, Config, Postgres, Sellador, SinPrueba, Sqlite};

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
            con_sellador(almacen, config).await
        }
        Almacenamiento::Postgres { url_en } => {
            let url = std::env::var(&url_en).map_err(|_| format!("falta la variable de entorno {url_en}"))?;
            let almacen = Postgres::conectar(&url).await.map_err(|e| e.to_string())?;
            con_sellador(almacen, config).await
        }
    }
}

async fn con_sellador<A: Almacen + 'static>(almacen: A, config: Config) -> Result<(), String> {
    match config.sellado.clone() {
        Sellado::Ninguno => {
            eprintln!("votaciones-servidor: sellado: ninguno (los sellos van sin prueba)");
            servir(almacen, config, SinPrueba).await
        }
        Sellado::OpenTimestamps(ots) => {
            eprintln!(
                "votaciones-servidor: sellado: OpenTimestamps en {} (mínimo {})",
                ots.calendarios.join(", "),
                ots.minimo
            );
            let sellador = OpenTimestamps::nuevo(Http::nuevo()?, ots);
            servir(almacen, config, sellador).await
        }
    }
}

async fn servir<A: Almacen + 'static, S: Sellador + 'static>(
    almacen: A,
    config: Config,
    sellador: S,
) -> Result<(), String> {
    let escucha = config.escucha;
    let oyente = tokio::net::TcpListener::bind(escucha)
        .await
        .map_err(|e| format!("{escucha}: {e}"))?;
    eprintln!("votaciones-servidor: escucha en http://{escucha} (sin autenticación: solo local)");
    let estado = Arc::new(Estado::con_sellador(almacen, config, sellador));
    let del_reloj = Arc::clone(&estado);
    tokio::spawn(async move {
        let mut cada = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            cada.tick().await;
            avanzar_todos(&del_reloj).await;
            completar_sellos(&del_reloj).await;
        }
    });
    axum::serve(oyente, rutas(estado)).await.map_err(|e| e.to_string())
}
