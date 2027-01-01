//! La batería del almacenamiento con SQLite, y lo que solo tiene SQLite: los
//! dos ficheros, el borrado que pone a cero y SQLite sin extensiones (D24).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod comun;

use std::sync::Arc;

use comun::Directorio;
use votaciones_servidor::{Almacen, importar};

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

#[tokio::test]
async fn borrador_de_la_constitucion() {
    let dir = Directorio::nuevo();
    comun::borrador_de_la_constitucion(&dir.sqlite()).await;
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
async fn borrado_por_plazos() {
    let dir = Directorio::nuevo();
    comun::extremo::borrado_por_plazos(dir.sqlite()).await;
}

#[tokio::test]
async fn borrado_por_plazos_cerrado() {
    let dir = Directorio::nuevo();
    comun::extremo::borrado_por_plazos_cerrado(dir.sqlite()).await;
}

#[tokio::test]
async fn libro_de_actas() {
    let dir = Directorio::nuevo();
    comun::extremo::libro_de_actas(dir.sqlite()).await;
}

#[tokio::test]
async fn libro_de_actas_con_plazo_corto() {
    let dir = Directorio::nuevo();
    comun::extremo::libro_de_actas_con_plazo_corto(dir.sqlite()).await;
}

#[tokio::test]
async fn empate_repite_la_votacion() {
    let dir = Directorio::nuevo();
    comun::extremo::empate_repite_la_votacion(dir.sqlite()).await;
}

#[tokio::test]
async fn sin_quorum_repite_la_votacion() {
    let dir = Directorio::nuevo();
    comun::extremo::sin_quorum_repite_la_votacion(dir.sqlite()).await;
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
async fn volver_a_convocar() {
    let dir = Directorio::nuevo();
    comun::extremo::volver_a_convocar(dir.sqlite()).await;
}

#[tokio::test]
async fn oposicion_con_la_votacion_abierta() {
    let dir = Directorio::nuevo();
    comun::extremo::oposicion_con_la_votacion_abierta(dir.sqlite()).await;
}

#[tokio::test]
async fn sellado_extremo_a_extremo() {
    let dir = Directorio::nuevo();
    comun::sellado::sellado_extremo_a_extremo(dir.sqlite()).await;
}

#[tokio::test]
async fn sellado_con_pocos_calendarios() {
    let dir = Directorio::nuevo();
    comun::sellado::pocos_calendarios(dir.sqlite()).await;
}

#[tokio::test]
async fn sellado_con_respuestas_que_no_valen() {
    let dir = Directorio::nuevo();
    comun::sellado::respuestas_que_no_valen(dir.sqlite()).await;
}

#[test]
fn la_clave_de_la_instancia_es_la_del_ejemplo() {
    // aws-lc-rs saca de la semilla del ejemplo la misma clave pública que
    // escribieron cryptography y dilithium-py en la constitución, y que
    // ml-dsa verifica (D32).
    let organo: serde_json::Value =
        serde_json::from_slice(&std::fs::read(comun::ejemplos().join("v1-organo.json")).unwrap()).unwrap();
    let en_el_ejemplo = &organo["entradas"][0]["contenido"]["acto"]["clave_instancia"];
    assert_eq!(&comun::clave().json(), en_el_ejemplo);
}

#[test]
fn la_clave_de_la_instancia_se_crea_y_se_lee() {
    let dir = comun::Directorio::nuevo();
    let ruta = dir.0.join("clave.key");
    let creada = votaciones_servidor::ClaveInstancia::crear(&ruta).unwrap();
    let leida = votaciones_servidor::ClaveInstancia::leer(&ruta).unwrap();
    assert_eq!(creada.id(), leida.id());
    assert_eq!(leida.publica().len(), 2592);
    // No sobrescribe una que ya existe.
    assert!(votaciones_servidor::ClaveInstancia::crear(&ruta).is_err());
    // Ni lee una que pueden leer otros usuarios.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ruta, std::fs::Permissions::from_mode(0o644)).unwrap();
        let error = votaciones_servidor::ClaveInstancia::leer(&ruta).unwrap_err();
        assert!(error.contains("la pueden leer otros usuarios"), "{error}");
    }
    let falta = votaciones_servidor::ClaveInstancia::leer(&dir.0.join("no-esta.key")).unwrap_err();
    assert!(falta.contains("--clave-nueva"), "{falta}");
}

#[tokio::test]
async fn constitucion_asincrona() {
    let dir = Directorio::nuevo();
    comun::extremo::constitucion_asincrona(dir.sqlite()).await;
}

#[tokio::test]
async fn altas_y_bajas_de_credenciales() {
    let dir = Directorio::nuevo();
    comun::extremo::altas_y_bajas_de_credenciales(dir.sqlite()).await;
}

#[tokio::test]
async fn invitaciones() {
    let dir = Directorio::nuevo();
    comun::invitados::invitaciones(Arc::new(dir.sqlite())).await;
}

#[tokio::test]
async fn asunto_con_un_invitado() {
    let dir = Directorio::nuevo();
    comun::invitados::asunto_con_un_invitado(Arc::new(dir.sqlite())).await;
}

#[tokio::test]
async fn acta_sin_invitados() {
    let dir = Directorio::nuevo();
    comun::invitados::acta_sin_invitados(dir.sqlite()).await;
}

#[tokio::test]
async fn aperturas_con_invitados_que_no_entran() {
    let dir = Directorio::nuevo();
    comun::invitados::aperturas_con_invitados_que_no_entran(Arc::new(dir.sqlite())).await;
}

#[tokio::test]
async fn quien_abrio_no_da_fe_del_invitado() {
    let dir = Directorio::nuevo();
    comun::invitados::quien_abrio_no_da_fe_del_invitado(dir.sqlite()).await;
}

#[tokio::test]
async fn avisos_de_un_invitado() {
    let dir = Directorio::nuevo();
    comun::invitados::avisos_de_un_invitado(Arc::new(dir.sqlite())).await;
}

#[tokio::test]
async fn apertura_con_invitados_de_antes() {
    let dir = Directorio::nuevo();
    comun::invitados::apertura_con_invitados_de_antes(dir.sqlite()).await;
}

#[tokio::test]
async fn invitado_con_dos_seudonimos() {
    let dir = Directorio::nuevo();
    comun::invitados::invitado_con_dos_seudonimos(Arc::new(dir.sqlite())).await;
}

#[tokio::test]
async fn passkey_de_otro_en_el_asunto() {
    let dir = Directorio::nuevo();
    comun::invitados::passkey_de_otro_en_el_asunto(dir.sqlite()).await;
}

#[tokio::test]
async fn baja_de_quien_ya_no_esta() {
    let dir = Directorio::nuevo();
    comun::invitados::baja_de_quien_ya_no_esta(dir.sqlite()).await;
}

#[tokio::test]
async fn cambios_de_composicion() {
    let dir = Directorio::nuevo();
    comun::extremo::cambios_de_composicion(dir.sqlite()).await;
}

#[tokio::test]
async fn constitucion_con_miembro_sin_credencial() {
    let dir = Directorio::nuevo();
    comun::extremo::constitucion_con_miembro_sin_credencial(std::sync::Arc::new(dir.sqlite())).await;
}

#[tokio::test]
async fn miembro_que_entra_sin_credencial() {
    let dir = Directorio::nuevo();
    comun::extremo::miembro_que_entra_sin_credencial(dir.sqlite()).await;
}

#[tokio::test]
async fn lista_de_asuntos() {
    let dir = Directorio::nuevo();
    comun::extremo::lista_de_asuntos(dir.sqlite()).await;
}

#[tokio::test]
async fn asunto_que_decae() {
    let dir = Directorio::nuevo();
    comun::extremo::asunto_que_decae(dir.sqlite()).await;
}

#[tokio::test]
async fn passkey_eddsa() {
    let dir = Directorio::nuevo();
    comun::extremo::passkey_eddsa(dir.sqlite()).await;
}

#[tokio::test]
async fn sustitucion_en_el_acta() {
    let dir = Directorio::nuevo();
    comun::extremo::sustitucion_en_el_acta(dir.sqlite()).await;
}

#[tokio::test]
async fn rotacion_de_la_clave() {
    let dir = Directorio::nuevo();
    comun::extremo::rotacion_de_la_clave(dir.sqlite()).await;
}

#[tokio::test]
async fn cargo_que_da_fe_cambia() {
    let dir = Directorio::nuevo();
    comun::extremo::cargo_que_da_fe_cambia(dir.sqlite()).await;
}

#[tokio::test]
async fn reglas_que_cambian_con_el_asunto_abierto() {
    let dir = Directorio::nuevo();
    comun::extremo::reglas_que_cambian_con_el_asunto_abierto(dir.sqlite()).await;
}

#[tokio::test]
async fn organo_sin_constituir() {
    let dir = Directorio::nuevo();
    comun::extremo::organo_sin_constituir(dir.sqlite()).await;
}

#[tokio::test]
async fn apertura_con_el_registro_del_organo() {
    let dir = Directorio::nuevo();
    comun::extremo::apertura_con_el_registro_del_organo(dir.sqlite()).await;
}

#[tokio::test]
async fn entrar_con_passkey() {
    let dir = Directorio::nuevo();
    comun::sesiones::entrar_con_passkey(dir.sqlite()).await;
}

#[tokio::test]
async fn permisos_de_cada_ruta() {
    let dir = Directorio::nuevo();
    comun::sesiones::permisos_de_cada_ruta(dir.sqlite()).await;
}

#[tokio::test]
async fn firma_del_acta_repetida() {
    let dir = Directorio::nuevo();
    comun::extremo::firma_del_acta_repetida(dir.sqlite()).await;
}

#[tokio::test]
async fn voto_repetido() {
    let dir = Directorio::nuevo();
    comun::extremo::voto_repetido(dir.sqlite()).await;
}

#[tokio::test]
async fn cambio_de_voto() {
    let dir = Directorio::nuevo();
    comun::extremo::cambio_de_voto(dir.sqlite()).await;
}

#[tokio::test]
async fn voto_de_bloqueo() {
    let dir = Directorio::nuevo();
    comun::extremo::voto_de_bloqueo(dir.sqlite()).await;
}

#[tokio::test]
async fn dar_cuenta_por_escrito() {
    let dir = Directorio::nuevo();
    comun::extremo::dar_cuenta_por_escrito(dir.sqlite()).await;
}

#[tokio::test]
async fn acuse_de_lectura() {
    let dir = Directorio::nuevo();
    comun::extremo::acuse_de_lectura(dir.sqlite()).await;
}

#[tokio::test]
async fn dar_cuenta_pasa_a_sesion() {
    let dir = Directorio::nuevo();
    comun::extremo::dar_cuenta_pasa_a_sesion(dir.sqlite()).await;
}

#[tokio::test]
async fn avisos_de_un_asunto() {
    let dir = Directorio::nuevo();
    comun::avisos::avisos_de_un_asunto(dir.sqlite()).await;
}

#[tokio::test]
async fn direccion_de_cada_miembro() {
    let dir = Directorio::nuevo();
    comun::avisos::direccion_de_cada_miembro(dir.sqlite()).await;
}

#[tokio::test]
async fn avisos_a_quien_sale() {
    let dir = Directorio::nuevo();
    comun::avisos::avisos_a_quien_sale(dir.sqlite()).await;
}

#[tokio::test]
async fn avisos_que_fallan() {
    let dir = Directorio::nuevo();
    comun::avisos::avisos_que_fallan(dir.sqlite()).await;
}

#[tokio::test]
async fn activar_los_avisos_con_historia() {
    let dir = Directorio::nuevo();
    comun::avisos::activar_los_avisos_con_historia(dir.sqlite()).await;
}

#[tokio::test]
async fn avisos_desde_la_primera_direccion() {
    let dir = Directorio::nuevo();
    comun::avisos::avisos_desde_la_primera_direccion(dir.sqlite()).await;
}

#[tokio::test]
async fn passkeys_con_el_mismo_id() {
    let dir = Directorio::nuevo();
    comun::sesiones::passkeys_con_el_mismo_id(dir.sqlite()).await;
}

// Entrar con la cuenta de la organización (D66).
#[tokio::test]
async fn entrar_con_la_cuenta() {
    let dir = Directorio::nuevo();
    comun::oidc::entrar_con_la_cuenta(dir.sqlite()).await;
}

#[tokio::test]
async fn vueltas_que_no_valen() {
    let dir = Directorio::nuevo();
    comun::oidc::vueltas_que_no_valen(dir.sqlite()).await;
}

#[tokio::test]
async fn conflicto_despues_de_votar() {
    let dir = Directorio::nuevo();
    comun::extremo::conflicto_despues_de_votar(dir.sqlite()).await;
}

#[tokio::test]
async fn conflicto_de_todos() {
    let dir = Directorio::nuevo();
    comun::extremo::conflicto_de_todos(dir.sqlite()).await;
}

#[tokio::test]
async fn voto_de_quien_no_asiste() {
    let dir = Directorio::nuevo();
    comun::extremo::voto_de_quien_no_asiste(dir.sqlite()).await;
}

#[tokio::test]
async fn delegacion_que_las_reglas_no_admiten() {
    let dir = Directorio::nuevo();
    comun::extremo::delegacion_que_las_reglas_no_admiten(dir.sqlite()).await;
}

#[tokio::test]
async fn delegacion_que_ya_estaba() {
    let dir = Directorio::nuevo();
    comun::extremo::delegacion_que_ya_estaba(dir.sqlite()).await;
}

#[tokio::test]
async fn delegacion_que_cuenta() {
    let dir = Directorio::nuevo();
    comun::extremo::delegacion_que_cuenta(dir.sqlite()).await;
}

#[tokio::test]
async fn delegaciones_que_no_entran() {
    let dir = Directorio::nuevo();
    comun::extremo::delegaciones_que_no_entran(dir.sqlite()).await;
}

#[tokio::test]
async fn delegaciones_que_dejan_de_valer() {
    let dir = Directorio::nuevo();
    comun::extremo::delegaciones_que_dejan_de_valer(dir.sqlite()).await;
}

#[tokio::test]
async fn delegar_y_asistir() {
    let dir = Directorio::nuevo();
    comun::extremo::delegar_y_asistir(dir.sqlite()).await;
}

#[tokio::test]
async fn aceptar_lo_registrado() {
    let dir = Directorio::nuevo();
    comun::aceptar_lo_registrado(&dir.sqlite()).await;
    let dir = Directorio::nuevo();
    comun::importar_y_exportar(&dir.sqlite(), "v16-a1").await;
}

#[tokio::test]
async fn votos_registrados_en_la_sesion() {
    let dir = Directorio::nuevo();
    comun::extremo::votos_registrados_en_la_sesion(dir.sqlite()).await;
}

#[tokio::test]
async fn lo_registrado_que_no_entra() {
    let dir = Directorio::nuevo();
    comun::extremo::lo_registrado_que_no_entra(dir.sqlite()).await;
}

#[tokio::test]
async fn voto_registrado_que_cambia() {
    let dir = Directorio::nuevo();
    comun::extremo::voto_registrado_que_cambia(dir.sqlite()).await;
}

#[tokio::test]
async fn nada_registrado_en_sesion_telematica() {
    let dir = Directorio::nuevo();
    comun::extremo::nada_registrado_en_sesion_telematica(dir.sqlite()).await;
}

#[tokio::test]
async fn nada_registrado_sin_la_opcion() {
    let dir = Directorio::nuevo();
    comun::extremo::nada_registrado_sin_la_opcion(dir.sqlite()).await;
}

// El voto en nombre de quien delega (D71).
#[tokio::test]
async fn aceptar_lo_delegado() {
    let dir = Directorio::nuevo();
    comun::aceptar_lo_delegado(&dir.sqlite()).await;
    let dir = Directorio::nuevo();
    comun::importar_y_exportar(&dir.sqlite(), "v17-a1").await;
}

#[tokio::test]
async fn voto_en_nombre_de_quien_delega() {
    let dir = Directorio::nuevo();
    comun::extremo::voto_en_nombre_de_quien_delega(dir.sqlite()).await;
}

#[tokio::test]
async fn acta_de_antes_de_los_representados() {
    let dir = Directorio::nuevo();
    comun::extremo::acta_de_antes_de_los_representados(dir.sqlite()).await;
}

#[tokio::test]
async fn votos_delegados_que_no_entran() {
    let dir = Directorio::nuevo();
    comun::extremo::votos_delegados_que_no_entran(dir.sqlite()).await;
}

#[tokio::test]
async fn el_titular_prevalece() {
    let dir = Directorio::nuevo();
    comun::extremo::el_titular_prevalece(dir.sqlite()).await;
}

#[tokio::test]
async fn representante_con_conflicto() {
    let dir = Directorio::nuevo();
    comun::extremo::representante_con_conflicto(dir.sqlite()).await;
}

#[tokio::test]
async fn no_vota_por_otros_con_conflicto() {
    let dir = Directorio::nuevo();
    comun::extremo::no_vota_por_otros_con_conflicto(dir.sqlite()).await;
}

#[tokio::test]
async fn el_representante_prevalece_sobre_lo_registrado() {
    let dir = Directorio::nuevo();
    comun::extremo::el_representante_prevalece_sobre_lo_registrado(dir.sqlite()).await;
}
