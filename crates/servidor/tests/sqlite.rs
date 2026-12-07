//! La batería del almacenamiento con SQLite, y lo que solo tiene SQLite: los
//! dos ficheros, el borrado que pone a cero y SQLite sin extensiones (D24).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod comun;

use std::path::PathBuf;
use std::sync::Arc;

use votaciones_servidor::{Almacen, Sqlite, importar};

/// Un directorio nuevo para cada prueba, que se borra al terminar.
struct Directorio(PathBuf);

impl Directorio {
    fn nuevo() -> Directorio {
        let mut azar = [0u8; 8];
        getrandom::fill(&mut azar).unwrap();
        let nombre: String = azar.iter().map(|b| format!("{b:02x}")).collect();
        let ruta = std::env::temp_dir().join(format!("votaciones-prueba-{nombre}"));
        std::fs::create_dir_all(&ruta).unwrap();
        Directorio(ruta)
    }

    fn sqlite(&self) -> Sqlite {
        Sqlite::abrir(&self.0.join("registro.sqlite"), &self.0.join("contenidos.sqlite")).unwrap()
    }
}

impl Drop for Directorio {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn importar_y_exportar() {
    for ejemplo in comun::EJEMPLOS {
        let dir = Directorio::nuevo();
        comun::importar_y_exportar(&dir.sqlite(), ejemplo).await;
    }
}

#[tokio::test]
async fn reconstruir_con_anadir() {
    for ejemplo in comun::EJEMPLOS {
        let dir = Directorio::nuevo();
        comun::reconstruir_con_anadir(&dir.sqlite(), ejemplo).await;
    }
}

#[tokio::test]
async fn borrar_un_contenido() {
    let dir = Directorio::nuevo();
    comun::borrar_un_contenido(&dir.sqlite()).await;
}

#[tokio::test]
async fn borrar_vencidos_por_categoria() {
    let dir = Directorio::nuevo();
    comun::borrar_vencidos_por_categoria(&dir.sqlite()).await;
}

#[tokio::test]
async fn rechaza_lo_que_rompe_la_cadena() {
    let dir = Directorio::nuevo();
    comun::rechaza_lo_que_rompe_la_cadena(&dir.sqlite()).await;
}

#[tokio::test]
async fn registro_del_organo() {
    let dir = Directorio::nuevo();
    comun::registro_del_organo(&dir.sqlite()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn entradas_a_la_vez() {
    let dir = Directorio::nuevo();
    comun::entradas_a_la_vez(Arc::new(dir.sqlite())).await;
}

#[tokio::test]
async fn aceptar_el_ejemplo() {
    for ejemplo in comun::EJEMPLOS {
        let dir = Directorio::nuevo();
        comun::aceptar_el_ejemplo(&dir.sqlite(), ejemplo).await;
    }
}

#[tokio::test]
async fn rechazar_actos() {
    let dir = Directorio::nuevo();
    comun::rechazar_actos(&dir.sqlite()).await;
}

#[tokio::test]
async fn voto_con_la_ronda_cerrada() {
    let dir = Directorio::nuevo();
    comun::voto_con_la_ronda_cerrada(&dir.sqlite()).await;
}

/// Lo borrado no queda en ninguno de los dos ficheros: `secure_delete` lo pone
/// a cero. Se comprueba también que antes sí estaba.
#[tokio::test]
async fn el_borrado_no_deja_el_texto_en_el_fichero() {
    let dir = Directorio::nuevo();
    let almacen = dir.sqlite();
    importar(&almacen, &comun::exportacion("v1-a1")).await.unwrap();
    let contiene = |fichero: &str| {
        let bytes = std::fs::read(dir.0.join(fichero)).unwrap();
        bytes
            .windows(comun::TEXTO_DE_LA_LECTURA.len())
            .any(|w| w == comun::TEXTO_DE_LA_LECTURA.as_bytes())
    };
    assert!(contiene("contenidos.sqlite"));
    assert!(!contiene("registro.sqlite"));
    almacen
        .borrar_contenido("junta_de_prueba", Some("A-1"), 2)
        .await
        .unwrap();
    drop(almacen);
    assert!(!contiene("contenidos.sqlite"));
    assert!(!contiene("registro.sqlite"));
    // Con el diario DELETE no quedan ficheros de diario.
    let mut nombres: Vec<String> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    nombres.sort();
    assert_eq!(nombres, ["contenidos.sqlite", "registro.sqlite"]);
}

/// La base de datos no deja cambiar ni borrar una cabecera.
#[tokio::test]
async fn las_cabeceras_no_se_cambian() {
    let dir = Directorio::nuevo();
    let almacen = dir.sqlite();
    importar(&almacen, &comun::exportacion("v1-a1")).await.unwrap();
    for sql in [
        "UPDATE cabeceras SET tipo = 'voto' WHERE n = 2",
        "DELETE FROM cabeceras WHERE n = 11",
        "DELETE FROM cadenas",
    ] {
        let err = almacen.sql_directo(sql).await.unwrap_err();
        assert!(err.to_string().contains("(D24)"), "{sql}: {err}");
    }
    assert_eq!(
        almacen.exportar("junta_de_prueba", Some("A-1")).await.unwrap(),
        comun::exportacion("v1-a1")
    );
}

/// SQLite 3.54.1 o posterior, sin FTS, R-Tree ni carga de extensiones, y con
/// `secure_delete` por defecto (`.cargo/config.toml`).
#[tokio::test]
async fn sqlite_compilado_sin_extensiones() {
    let dir = Directorio::nuevo();
    let (version, opciones) = dir.sqlite().compilado().await.unwrap();
    let partes: Vec<u32> = version.split('.').map(|p| p.parse().unwrap()).collect();
    assert!(partes >= vec![3, 54, 1], "SQLite {version}");
    for prohibida in [
        "ENABLE_FTS3",
        "ENABLE_FTS4",
        "ENABLE_FTS5",
        "ENABLE_RTREE",
        "ENABLE_DBSTAT_VTAB",
        "ENABLE_SESSION",
    ] {
        assert!(
            !opciones.iter().any(|o| o.starts_with(prohibida)),
            "{prohibida}: {opciones:?}"
        );
    }
    for necesaria in ["SECURE_DELETE", "OMIT_LOAD_EXTENSION"] {
        assert!(opciones.iter().any(|o| o == necesaria), "{necesaria}: {opciones:?}");
    }
}

#[tokio::test]
async fn extremo_a_extremo() {
    let dir = Directorio::nuevo();
    comun::extremo::extremo_a_extremo(dir.sqlite()).await;
}

#[tokio::test]
async fn empate_repite_la_votacion() {
    let dir = Directorio::nuevo();
    comun::extremo::empate_repite_la_votacion(dir.sqlite()).await;
}

#[tokio::test]
async fn la_votacion_abre_tarde() {
    let dir = Directorio::nuevo();
    comun::extremo::la_votacion_abre_tarde(dir.sqlite()).await;
}

#[tokio::test]
async fn la_deliberacion_dura_el_minimo() {
    let dir = Directorio::nuevo();
    comun::extremo::la_deliberacion_dura_el_minimo(dir.sqlite()).await;
}

#[tokio::test]
async fn oposicion_pasa_a_sesion() {
    let dir = Directorio::nuevo();
    comun::extremo::oposicion_pasa_a_sesion(dir.sqlite()).await;
}

#[tokio::test]
async fn oposicion_con_la_votacion_abierta() {
    let dir = Directorio::nuevo();
    comun::extremo::oposicion_con_la_votacion_abierta(dir.sqlite()).await;
}
