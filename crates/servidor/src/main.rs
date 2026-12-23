//! `votaciones-servidor <config.yaml>`: abre el almacenamiento de la instancia
//! y sirve la API (D24, D26). Cada 30 segundos, la capa escribe en cada asunto
//! lo que toca según su calendario (D27) y, después, se completan las pruebas
//! de los sellos con el sellador de la configuración (D29). Si la configuración
//! lleva `avisos`, otra tarea los envía por correo a cada miembro (D65).
//!
//! `votaciones-servidor --clave-nueva RUTA` crea el fichero de la clave de la
//! instancia (D24, D32), que la configuración cita en `clave_instancia`.
//!
//! `votaciones-servidor --comprobar <config.yaml>` comprueba la configuración
//! sin arrancar: las reglas de cada órgano, la clave de la instancia y la
//! página que firma. No abre el almacenamiento ni sale a la red. Escribe cada
//! órgano con el SHA-256 de su fichero de reglas, el que cita la apertura.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use votaciones_registro::formato::sha256_hex;
use votaciones_servidor::api::{Estado, avanzar_todos, borrar_vencidos, completar_sellos, rutas};
use votaciones_servidor::avisos::{Cartero, Smtp, encolar_avisos, enviar_avisos, limpiar_direcciones};
use votaciones_servidor::config::{Almacenamiento, Sellado};
use votaciones_servidor::interfaz::{self, Pagina};
use votaciones_servidor::oidc::{Proveedor, limpiar_cuentas};
use votaciones_servidor::sellador::{Http, OpenTimestamps};
use votaciones_servidor::{
    Almacen, ClaveInstancia, Claves, Config, Postgres, Sellador, SinPrueba, Sqlite, con_otras_reglas, con_otro_da_fe,
};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [opcion, ruta] = args.as_slice()
        && opcion == "--clave-nueva"
    {
        return match ClaveInstancia::crear(&PathBuf::from(ruta)) {
            Ok(clave) => {
                println!("clave de la instancia en {ruta}: ML-DSA-87, id {}", clave.id());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("votaciones-servidor: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if let [opcion, ruta] = args.as_slice()
        && opcion == "--comprobar"
    {
        return match comprobar(&PathBuf::from(ruta)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("votaciones-servidor: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let [ruta] = args.as_slice() else {
        eprintln!(
            "uso: votaciones-servidor <config.yaml>\n     votaciones-servidor --comprobar <config.yaml>\n     votaciones-servidor --clave-nueva <fichero>"
        );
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

/// Lo que comprueba el arranque antes de abrir nada, sin abrirlo: la
/// configuración con las reglas de cada órgano, la clave de la instancia y, si
/// se sirve, el hash de la página que firma (D31).
fn comprobar(ruta: &Path) -> Result<(), String> {
    let config = Config::cargar(ruta).map_err(|e| e.to_string())?;
    let claves = cargar_claves(&config)?;
    println!("clave de la instancia: ML-DSA-87, id {}", claves.actual().id());
    for c in claves.anteriores() {
        println!("clave anterior de la instancia: ML-DSA-87, id {}", c.id());
    }
    if let Some(ruta) = &config.interfaz_firmar {
        let pagina = Pagina::cargar_firmar(ruta)?;
        println!(
            "página que firma: SHA-256 {}, {}",
            pagina.sha256_hex(),
            interfaz::tamanos(&pagina)
        );
    }
    for organo in &config.organos {
        println!(
            "órgano {}: reglas {}, SHA-256 {}",
            organo.id,
            organo.fichero_reglas,
            sha256_hex(organo.yaml.as_bytes())
        );
    }
    match &config.correo {
        None => println!("avisos: ninguno"),
        Some(c) => println!("avisos: por correo, en {}:{}", c.servidor, c.puerto),
    }
    if let Some(o) = &config.oidc {
        println!(
            "entrada con la cuenta de la organización: {}, con el secreto en {}",
            o.emisor, o.secreto_en
        );
    }
    println!("configuración correcta: {}", ruta.display());
    Ok(())
}

/// La clave actual y las anteriores (D43), cada una de su fichero.
fn cargar_claves(config: &Config) -> Result<Claves, String> {
    let actual = ClaveInstancia::leer(&config.clave_instancia)?;
    let anteriores = config
        .claves_anteriores
        .iter()
        .map(|r| ClaveInstancia::leer(r))
        .collect::<Result<Vec<_>, _>>()?;
    Claves::nuevas(actual, anteriores)
}

async fn arrancar(ruta: PathBuf) -> Result<(), String> {
    let config = Config::cargar(&ruta).map_err(|e| e.to_string())?;
    let clave = cargar_claves(&config)?;
    eprintln!(
        "votaciones-servidor: clave de la instancia ML-DSA-87, id {}",
        clave.actual().id()
    );
    for c in clave.anteriores() {
        eprintln!("votaciones-servidor: clave anterior de la instancia, id {}", c.id());
    }
    // La página que firma se comprueba antes de abrir nada: si su hash no es el
    // publicado de esta versión, la instancia no arranca (D31).
    let pagina = match &config.interfaz_firmar {
        None => None,
        Some(ruta) => Some(Pagina::cargar_firmar(ruta)?),
    };
    match config.almacenamiento.clone() {
        Almacenamiento::Sqlite { registro, contenidos } => {
            for fichero in [&registro, &contenidos] {
                if let Some(dir) = fichero.parent() {
                    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                }
            }
            let almacen = Sqlite::abrir(&registro, &contenidos).map_err(|e| e.to_string())?;
            con_sellador(almacen, config, clave, pagina).await
        }
        Almacenamiento::Postgres { url_en } => {
            let url = std::env::var(&url_en).map_err(|_| format!("falta la variable de entorno {url_en}"))?;
            let almacen = Postgres::conectar(&url).await.map_err(|e| e.to_string())?;
            con_sellador(almacen, config, clave, pagina).await
        }
    }
}

async fn con_sellador<A: Almacen + 'static>(
    almacen: A,
    config: Config,
    clave: Claves,
    pagina: Option<Pagina>,
) -> Result<(), String> {
    match config.sellado.clone() {
        Sellado::Ninguno => {
            eprintln!("votaciones-servidor: sellado: ninguno (los sellos van sin prueba)");
            servir(almacen, config, clave, SinPrueba, pagina).await
        }
        Sellado::OpenTimestamps(ots) => {
            eprintln!(
                "votaciones-servidor: sellado: OpenTimestamps en {} (mínimo {})",
                ots.calendarios.join(", "),
                ots.minimo
            );
            let sellador = OpenTimestamps::nuevo(Http::nuevo()?, ots);
            servir(almacen, config, clave, sellador, pagina).await
        }
    }
}

async fn servir<A: Almacen + 'static, S: Sellador + 'static>(
    almacen: A,
    config: Config,
    clave: Claves,
    sellador: S,
    pagina: Option<Pagina>,
) -> Result<(), String> {
    let escucha = config.escucha;
    let oyente = tokio::net::TcpListener::bind(escucha)
        .await
        .map_err(|e| format!("{escucha}: {e}"))?;
    eprintln!(
        "votaciones-servidor: escucha en http://{escucha}, con {} operadores",
        config.operadores.len()
    );
    // Los asuntos abiertos con otras reglas siguen con las suyas (D48).
    for linea in con_otras_reglas(&almacen, &config).await {
        eprintln!("votaciones-servidor: aviso: {linea}");
    }
    // Y el cargo que da fe de cada órgano, si no es el de su registro (D51).
    for linea in con_otro_da_fe(&almacen, &config).await {
        eprintln!("votaciones-servidor: aviso: {linea}");
    }
    let cartero: Option<Arc<dyn Cartero>> = match &config.correo {
        None => None,
        Some(c) => {
            eprintln!(
                "votaciones-servidor: avisos: por correo, en {}:{}",
                c.servidor, c.puerto
            );
            Some(Arc::new(Smtp::nuevo(c)?))
        }
    };
    let proveedor = match &config.oidc {
        None => None,
        Some(o) => {
            let secreto =
                std::env::var(&o.secreto_en).map_err(|_| format!("falta la variable de entorno {}", o.secreto_en))?;
            eprintln!(
                "votaciones-servidor: entrada con la cuenta de la organización: {}",
                o.emisor
            );
            Some(Arc::new(Proveedor::nuevo(o, secreto, &config.instancia.origen)?))
        }
    };
    let mut estado = Estado::con_claves(almacen, config, clave, sellador);
    estado.oidc = proveedor;
    estado.cartero = cartero;
    let estado = Arc::new(estado);
    let del_reloj = Arc::clone(&estado);
    tokio::spawn(async move {
        let mut cada = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            cada.tick().await;
            avanzar_todos(&del_reloj).await;
            completar_sellos(&del_reloj).await;
        }
    });
    // Los avisos (D65), aparte: un servidor de correo lento no para a la capa.
    if estado.cartero.is_some() {
        let de_los_avisos = Arc::clone(&estado);
        tokio::spawn(async move {
            let mut cada = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                cada.tick().await;
                encolar_avisos(&de_los_avisos).await;
                enviar_avisos(&de_los_avisos).await;
            }
        });
    }
    // El borrado por plazos (D19, D39), al arrancar y después cada hora, y las
    // direcciones de quien ya no está (D65).
    let del_borrado = Arc::clone(&estado);
    tokio::spawn(async move {
        let mut cada = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            cada.tick().await;
            let borradas = borrar_vencidos(&del_borrado).await;
            if borradas > 0 {
                eprintln!("votaciones-servidor: conservación: {borradas} contenidos borrados por su plazo");
            }
            let direcciones = limpiar_direcciones(&del_borrado).await;
            if direcciones > 0 {
                eprintln!("votaciones-servidor: avisos: {direcciones} direcciones borradas de quien ya no está");
            }
            let cuentas = limpiar_cuentas(&del_borrado).await;
            if cuentas > 0 {
                eprintln!("votaciones-servidor: {cuentas} cuentas desenlazadas de passkeys que ya no valen");
            }
        }
    });
    let mut app = rutas(estado);
    if let Some(p) = pagina {
        eprintln!(
            "votaciones-servidor: sirve la página que firma en http://{escucha}{} (SHA-256 {}, {})",
            interfaz::RUTA_FIRMAR,
            p.sha256_hex(),
            interfaz::tamanos(&p)
        );
        app = app.merge(interfaz::rutas(p));
    }
    axum::serve(oyente, app).await.map_err(|e| e.to_string())
}
