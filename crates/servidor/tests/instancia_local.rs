//! Una instancia local con el reloj real (#11): arranca el programa
//! `votaciones-servidor` con una configuración de prueba, y tres miembros
//! llevan un asunto por escrito de principio a fin por HTTP. Nadie mueve el
//! reloj ni llama a la capa: la tarea del programa, cada 30 segundos, abre la
//! votación, la cierra y escribe el acta según el calendario (D27). Las reglas
//! tienen plazos de un minuto (`ejemplos/junta-de-prueba-rapida.yaml`), así
//! que tarda de dos a tres minutos. Datos y claves inventados; los sellos no se
//! envían a ningún servicio (`SinPrueba`).
//!
//! Se lanza a mano, o en el CI, con:
//!
//! ```text
//! cargo test -p votaciones-servidor --test instancia_local -- --ignored --nocapture
//! ```
//!
//! Con `VOTACIONES_INSTANCIA_SALIDA=<directorio>`, deja allí `exportacion.json`,
//! `acta.txt`, `organo.json` y `recibos.json`, para pasarlos por
//! `votaciones-verificar`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod comun;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde_json::{Value, json};
use votaciones_servidor::Config;
use votaciones_servidor::almacen::segundos_ahora;

use comun::Directorio;
use comun::cliente::{Cliente, Transporte, fases, tipos};
use comun::extremo::{sin_fallos, tiene};

/// Lo más que se espera a cada paso de la capa. La tarea pasa cada 30 s.
const ESPERA_MAXIMA: Duration = Duration::from_secs(4 * 60);

/// El programa del servidor, que se para al terminar la prueba, también si
/// falla.
struct Servidor {
    proceso: Child,
    errores: PathBuf,
}

impl Servidor {
    fn errores(&self) -> String {
        std::fs::read_to_string(&self.errores).unwrap_or_default()
    }
}

impl Drop for Servidor {
    fn drop(&mut self) {
        let _ = self.proceso.kill();
        let _ = self.proceso.wait();
    }
}

/// Un puerto local libre en este momento.
fn puerto_libre() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn ruta_yaml(ruta: &Path) -> String {
    serde_json::to_string(ruta.to_str().unwrap()).unwrap()
}

/// La configuración de la instancia, con rutas absolutas.
fn escribir_config(dir: &Path, direccion: SocketAddr) -> PathBuf {
    let raiz = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let docs = raiz.join("../../docs");
    let texto = format!(
        "# Instancia local de prueba (tests/instancia_local.rs). Datos inventados.
instancia:
  origen: https://votaciones.example
  rp_id: votaciones.example
escucha: {direccion}
almacenamiento:
  sqlite:
    registro: {registro}
    contenidos: {contenidos}
clave_instancia: {clave}
confianza: {confianza}
algoritmos: [ES256]
conservacion:
  deliberacion: P26W
  actos: sin_limite
  capa: sin_limite
  libro_de_actas: sin_limite
sellado: ninguno
organos:
  - id: junta_de_prueba
    reglas: {junta}
  - id: asamblea_de_prueba
    reglas: {asamblea}
operadores:
  - nombre: operador
    credencial: {operador}
",
        registro = ruta_yaml(&dir.join("datos/registro.sqlite")),
        contenidos = ruta_yaml(&dir.join("datos/contenidos.sqlite")),
        clave = ruta_yaml(&dir.join("secretos/clave-instancia.key")),
        confianza = ruta_yaml(&docs.join("registro/ejemplos/confianza-de-prueba.json")),
        junta = ruta_yaml(&raiz.join("ejemplos/junta-de-prueba-rapida.yaml")),
        asamblea = ruta_yaml(&docs.join("modelo-de-reglas/ejemplos/asamblea-de-prueba.yaml")),
        operador = comun::passkey::Passkey::operador().credencial(),
    );
    let ruta = dir.join("instancia.yaml");
    std::fs::write(&ruta, texto).unwrap();
    ruta
}

/// Arranca el programa y espera a que acepte conexiones.
async fn arrancar(dir: &Path, config: &Path, direccion: SocketAddr) -> Servidor {
    let errores = dir.join("servidor.log");
    let mut servidor = Servidor {
        proceso: Command::new(env!("CARGO_BIN_EXE_votaciones-servidor"))
            .arg(config)
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&errores).unwrap())
            .spawn()
            .unwrap(),
        errores,
    };
    let inicio = Instant::now();
    loop {
        if tokio::net::TcpStream::connect(direccion).await.is_ok() {
            return servidor;
        }
        if let Some(salida) = servidor.proceso.try_wait().unwrap() {
            panic!("el servidor terminó ({salida}):\n{}", servidor.errores());
        }
        assert!(
            inicio.elapsed() < Duration::from_secs(30),
            "el servidor no escucha:\n{}",
            servidor.errores()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Espera a que la exportación tenga una entrada de este tipo.
async fn esperar(cliente: &Cliente, servidor: &Servidor, tipo: &str) -> Value {
    let inicio = Instant::now();
    loop {
        let exp = cliente.exportacion().await;
        if tipos(&exp).iter().any(|t| t == tipo) {
            eprintln!("{:>4} s: {tipo}", inicio.elapsed().as_secs());
            return exp;
        }
        assert!(
            inicio.elapsed() < ESPERA_MAXIMA,
            "no llega «{tipo}»: {:?}\n{}",
            tipos(&exp),
            servidor.errores()
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[tokio::test]
#[ignore = "el programa con el reloj del sistema: de 2 a 3 minutos"]
async fn procedimiento_escrito_con_el_reloj_real() {
    let dir = Directorio::nuevo();
    let direccion: SocketAddr = format!("127.0.0.1:{}", puerto_libre()).parse().unwrap();
    let ruta_config = escribir_config(&dir.0, direccion);
    let config = Config::cargar(&ruta_config).unwrap();
    // La clave de la instancia, con el programa, como en una instalación.
    std::fs::create_dir_all(dir.0.join("secretos")).unwrap();
    let creada = Command::new(env!("CARGO_BIN_EXE_votaciones-servidor"))
        .arg("--clave-nueva")
        .arg(&config.clave_instancia)
        .status()
        .unwrap();
    assert!(creada.success());
    let servidor = arrancar(&dir.0, &ruta_config, direccion).await;
    let cliente = Cliente::nuevo(
        config,
        Transporte::Http(direccion),
        Arc::new(|| segundos_ahora().unwrap()),
    );

    // Un minuto de deliberación y uno de votación, el mínimo de las reglas.
    let ahora = cliente.ahora();
    // El órgano se constituye antes: cada miembro firma el borrador (D33).
    cliente.constituir().await;
    let (codigo, cuerpo) = cliente.abrir_con(ahora + 60, ahora + 120).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    let texto = "Se acuerda comprar seis sillas para la sala de reuniones, por un máximo de 600 euros.";
    let (codigo, cuerpo) = cliente.post("propuesta", &json!({ "texto": texto })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    assert_eq!(fases(&cliente.exportacion().await), ["apertura"]);

    // La tarea del programa abre la votación al terminar la deliberación.
    esperar(&cliente, &servidor, "apertura_votacion").await;
    for (miembro, opcion) in [("M1", "a_favor"), ("M2", "a_favor"), ("M3", "en_contra")] {
        let (codigo, cuerpo) = cliente.votar(miembro, opcion).await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }

    // Y la cierra al terminar la votación, con el acta.
    let exp = esperar(&cliente, &servidor, "acta").await;
    let cierre = &exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["cabecera"]["tipo"] == "cierre")
        .unwrap()["contenido"];
    assert_eq!(
        cierre["recuento"],
        json!({ "a_favor": 2, "en_contra": 1, "abstencion": 0 })
    );
    assert_eq!(cierre["resultado"], "adoptado");

    let (codigo, acta) = cliente.acta().await;
    assert_eq!(codigo, StatusCode::OK);
    cliente.firmar_acta_como("M2", "levanta", &acta).await;
    cliente.firmar_acta_como("M1", "visa", &acta).await;

    let exp = cliente.exportacion().await;
    assert_eq!(
        tipos(&exp),
        [
            "apertura",
            "version_propuesta",
            "apertura_votacion",
            "voto",
            "voto",
            "voto",
            "cierre",
            "acta",
            "firma_acta",
            "firma_acta"
        ]
    );
    assert_eq!(fases(&exp), ["apertura", "apertura_votacion", "cierre", "acta_visada"]);

    let informe = cliente.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    tiene(
        &informe,
        "cierre 6: nivel 2: el resultado «adoptado» es el que dan las reglas",
    );
    tiene(&informe, "acta: coincide con el registro y con el sello del cierre");
    tiene(&informe, "acta firmada: levanta, visa");
    tiene(&informe, "sello acta_visada");
    tiene(&informe, "nivel 2: plazos del procedimiento escrito");
    tiene(
        &informe,
        "paso 10: el registro del órgano cierra el asunto en su último sello",
    );
    tiene(
        &informe,
        "paso 11, recibo 0: entrada 0 (apertura), firmado con la clave de la instancia",
    );
    let registro = cliente.registro_del_organo().await.unwrap();

    if let Some(salida) = std::env::var_os("VOTACIONES_INSTANCIA_SALIDA") {
        let salida = PathBuf::from(salida);
        std::fs::create_dir_all(&salida).unwrap();
        std::fs::write(
            salida.join("exportacion.json"),
            serde_json::to_vec_pretty(&exp).unwrap(),
        )
        .unwrap();
        std::fs::write(salida.join("acta.txt"), &acta).unwrap();
        std::fs::write(
            salida.join("organo.json"),
            serde_json::to_vec_pretty(&registro).unwrap(),
        )
        .unwrap();
        std::fs::write(
            salida.join("recibos.json"),
            serde_json::to_vec_pretty(&cliente.recibos()).unwrap(),
        )
        .unwrap();
    }
}
