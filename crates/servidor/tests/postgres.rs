//! La batería del almacenamiento con PostgreSQL (D24). Necesita una base de
//! datos de pruebas en `VOTACIONES_PG_URL_PRUEBAS`. Sin ella, cada prueba dice
//! que se salta. Cada prueba usa sus propios esquemas y los borra al acabar.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod comun;

use std::sync::Arc;

use votaciones_servidor::{Almacen, Postgres, importar};

async fn postgres() -> Option<Postgres> {
    let Ok(url) = std::env::var("VOTACIONES_PG_URL_PRUEBAS") else {
        eprintln!("sin VOTACIONES_PG_URL_PRUEBAS: se salta la prueba de PostgreSQL");
        return None;
    };
    let mut azar = [0u8; 6];
    getrandom::fill(&mut azar).unwrap();
    let sufijo: String = azar.iter().map(|b| format!("{b:02x}")).collect();
    Some(
        Postgres::conectar_con_esquemas(&url, &format!("prueba_r_{sufijo}"), &format!("prueba_c_{sufijo}"))
            .await
            .unwrap(),
    )
}

/// Ejecuta una prueba de la batería con esquemas nuevos y los borra después.
macro_rules! con_postgres {
    ($nombre:ident, |$a:ident| $cuerpo:expr) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $nombre() {
            let Some(pg) = postgres().await else { return };
            let pg = Arc::new(pg);
            {
                let $a = Arc::clone(&pg);
                $cuerpo.await;
            }
            pg.borrar_esquemas().await.unwrap();
        }
    };
}

con_postgres!(importar_y_exportar_v1, |a| comun::importar_y_exportar(&*a, "v1-a1"));
con_postgres!(importar_y_exportar_v2, |a| comun::importar_y_exportar(&*a, "v2-a1"));
con_postgres!(reconstruir_con_anadir_v1, |a| comun::reconstruir_con_anadir(
    &*a, "v1-a1"
));
con_postgres!(reconstruir_con_anadir_v2, |a| comun::reconstruir_con_anadir(
    &*a, "v2-a1"
));
con_postgres!(borrar_un_contenido, |a| comun::borrar_un_contenido(&*a));
con_postgres!(borrar_vencidos_por_categoria, |a| comun::borrar_vencidos_por_categoria(
    &*a
));
con_postgres!(rechaza_lo_que_rompe_la_cadena, |a| {
    comun::rechaza_lo_que_rompe_la_cadena(&*a)
});
con_postgres!(registro_del_organo, |a| comun::registro_del_organo(&*a));
con_postgres!(borrador_de_la_constitucion, |a| comun::borrador_de_la_constitucion(&*a));
con_postgres!(entradas_a_la_vez, |a| comun::entradas_a_la_vez(a));
con_postgres!(aceptar_el_ejemplo_v1, |a| comun::aceptar_el_ejemplo(&*a, "v1-a1"));
con_postgres!(aceptar_el_ejemplo_v2, |a| comun::aceptar_el_ejemplo(&*a, "v2-a1"));
con_postgres!(rechazar_actos, |a| comun::rechazar_actos(&*a));
con_postgres!(voto_con_la_ronda_cerrada, |a| comun::voto_con_la_ronda_cerrada(&*a));

// La base de datos no deja cambiar, borrar ni vaciar las cabeceras.
con_postgres!(las_cabeceras_no_se_cambian, |a| async move {
    importar(&*a, &comun::exportacion("v1-a1")).await.unwrap();
    for sql in [
        "UPDATE {r}.cabeceras SET tipo = 'voto' WHERE n = 2",
        "DELETE FROM {r}.cabeceras WHERE n = 11",
        "TRUNCATE {r}.cabeceras CASCADE",
        "DELETE FROM {r}.cadenas",
    ] {
        let err = a.sql_directo(sql).await.unwrap_err();
        assert!(err.to_string().contains("(D24)"), "{sql}: {err}");
    }
    assert_eq!(
        a.exportar("junta_de_prueba", Some("A-1")).await.unwrap(),
        comun::exportacion("v1-a1")
    );
});
con_postgres!(extremo_a_extremo, |a| comun::extremo::extremo_a_extremo(a));
con_postgres!(borrado_por_plazos, |a| comun::extremo::borrado_por_plazos(a));
con_postgres!(borrado_por_plazos_cerrado, |a| {
    comun::extremo::borrado_por_plazos_cerrado(a)
});
con_postgres!(libro_de_actas, |a| comun::extremo::libro_de_actas(a));
con_postgres!(libro_de_actas_con_plazo_corto, |a| {
    comun::extremo::libro_de_actas_con_plazo_corto(a)
});
con_postgres!(constitucion_asincrona, |a| comun::extremo::constitucion_asincrona(a));
con_postgres!(altas_y_bajas_de_credenciales, |a| {
    comun::extremo::altas_y_bajas_de_credenciales(a)
});
con_postgres!(invitaciones, |a| comun::invitados::invitaciones(a));
con_postgres!(asunto_con_un_invitado, |a| comun::invitados::asunto_con_un_invitado(a));
con_postgres!(acta_sin_invitados, |a| comun::invitados::acta_sin_invitados(a));
con_postgres!(aperturas_con_invitados_que_no_entran, |a| {
    comun::invitados::aperturas_con_invitados_que_no_entran(a)
});
con_postgres!(quien_abrio_no_da_fe_del_invitado, |a| {
    comun::invitados::quien_abrio_no_da_fe_del_invitado(a)
});
con_postgres!(avisos_de_un_invitado, |a| comun::invitados::avisos_de_un_invitado(a));
con_postgres!(apertura_con_invitados_de_antes, |a| {
    comun::invitados::apertura_con_invitados_de_antes(a)
});
con_postgres!(invitado_con_dos_seudonimos, |a| {
    comun::invitados::invitado_con_dos_seudonimos(a)
});
con_postgres!(passkey_de_otro_en_el_asunto, |a| {
    comun::invitados::passkey_de_otro_en_el_asunto(a)
});
con_postgres!(
    baja_de_quien_ya_no_esta,
    |a| comun::invitados::baja_de_quien_ya_no_esta(a)
);
con_postgres!(cambios_de_composicion, |a| comun::extremo::cambios_de_composicion(a));
con_postgres!(constitucion_con_miembro_sin_credencial, |a| {
    comun::extremo::constitucion_con_miembro_sin_credencial(a)
});
con_postgres!(miembro_que_entra_sin_credencial, |a| {
    comun::extremo::miembro_que_entra_sin_credencial(a)
});
con_postgres!(lista_de_asuntos, |a| comun::extremo::lista_de_asuntos(a));
con_postgres!(asunto_que_decae, |a| comun::extremo::asunto_que_decae(a));
con_postgres!(sustitucion_en_el_acta, |a| comun::extremo::sustitucion_en_el_acta(a));
con_postgres!(passkey_eddsa, |a| comun::extremo::passkey_eddsa(a));
con_postgres!(rotacion_de_la_clave, |a| comun::extremo::rotacion_de_la_clave(a));
con_postgres!(cargo_que_da_fe_cambia, |a| comun::extremo::cargo_que_da_fe_cambia(a));
con_postgres!(reglas_que_cambian_con_el_asunto_abierto, |a| {
    comun::extremo::reglas_que_cambian_con_el_asunto_abierto(a)
});
con_postgres!(voto_de_bloqueo, |a| comun::extremo::voto_de_bloqueo(a));
con_postgres!(firma_del_acta_repetida, |a| comun::extremo::firma_del_acta_repetida(a));
con_postgres!(voto_repetido, |a| comun::extremo::voto_repetido(a));
con_postgres!(cambio_de_voto, |a| comun::extremo::cambio_de_voto(a));
con_postgres!(conflicto_despues_de_votar, |a| {
    comun::extremo::conflicto_despues_de_votar(a)
});
con_postgres!(conflicto_de_todos, |a| comun::extremo::conflicto_de_todos(a));
con_postgres!(dar_cuenta_por_escrito, |a| comun::extremo::dar_cuenta_por_escrito(a));
con_postgres!(acuse_de_lectura, |a| comun::extremo::acuse_de_lectura(a));
con_postgres!(dar_cuenta_pasa_a_sesion, |a| comun::extremo::dar_cuenta_pasa_a_sesion(
    a
));
con_postgres!(
    empate_repite_la_votacion,
    |a| comun::extremo::empate_repite_la_votacion(a)
);
con_postgres!(sin_quorum_repite_la_votacion, |a| {
    comun::extremo::sin_quorum_repite_la_votacion(a)
});
con_postgres!(la_votacion_abre_tarde, |a| comun::extremo::la_votacion_abre_tarde(a));
con_postgres!(la_deliberacion_dura_el_minimo, |a| {
    comun::extremo::la_deliberacion_dura_el_minimo(a)
});
con_postgres!(oposicion_pasa_a_sesion, |a| comun::extremo::oposicion_pasa_a_sesion(a));
con_postgres!(volver_a_convocar, |a| comun::extremo::volver_a_convocar(a));
con_postgres!(oposicion_con_la_votacion_abierta, |a| {
    comun::extremo::oposicion_con_la_votacion_abierta(a)
});
con_postgres!(
    sellado_extremo_a_extremo,
    |a| comun::sellado::sellado_extremo_a_extremo(a)
);
con_postgres!(sellado_con_pocos_calendarios, |a| comun::sellado::pocos_calendarios(a));
con_postgres!(sellado_con_respuestas_que_no_valen, |a| {
    comun::sellado::respuestas_que_no_valen(a)
});
con_postgres!(organo_sin_constituir, |a| comun::extremo::organo_sin_constituir(a));
con_postgres!(apertura_con_el_registro_del_organo, |a| {
    comun::extremo::apertura_con_el_registro_del_organo(a)
});
con_postgres!(entrar_con_passkey, |a| comun::sesiones::entrar_con_passkey(a));
con_postgres!(permisos_de_cada_ruta, |a| comun::sesiones::permisos_de_cada_ruta(a));

// Los avisos por correo (D65).
con_postgres!(avisos_de_un_asunto, |a| comun::avisos::avisos_de_un_asunto(a));
con_postgres!(direccion_de_cada_miembro, |a| comun::avisos::direccion_de_cada_miembro(
    a
));
con_postgres!(avisos_a_quien_sale, |a| comun::avisos::avisos_a_quien_sale(a));
con_postgres!(avisos_que_fallan, |a| comun::avisos::avisos_que_fallan(a));
con_postgres!(activar_los_avisos_con_historia, |a| {
    comun::avisos::activar_los_avisos_con_historia(a)
});
con_postgres!(avisos_desde_la_primera_direccion, |a| {
    comun::avisos::avisos_desde_la_primera_direccion(a)
});

con_postgres!(passkeys_con_el_mismo_id, |a| comun::sesiones::passkeys_con_el_mismo_id(
    a
));

// Entrar con la cuenta de la organización (D66).
con_postgres!(entrar_con_la_cuenta, |a| comun::oidc::entrar_con_la_cuenta(a));
con_postgres!(vueltas_que_no_valen, |a| comun::oidc::vueltas_que_no_valen(a));

// Los votos fuera de la plataforma (D68).
con_postgres!(importar_y_exportar_v16, |a| comun::importar_y_exportar(&*a, "v16-a1"));
con_postgres!(aceptar_lo_registrado, |a| comun::aceptar_lo_registrado(&*a));
// El voto en nombre de quien delega (D71).
con_postgres!(importar_y_exportar_v17, |a| comun::importar_y_exportar(&*a, "v17-a1"));
con_postgres!(aceptar_lo_delegado, |a| comun::aceptar_lo_delegado(&*a));
con_postgres!(voto_en_nombre_de_quien_delega, |a| {
    comun::extremo::voto_en_nombre_de_quien_delega(a)
});
con_postgres!(acta_de_antes_de_los_representados, |a| {
    comun::extremo::acta_de_antes_de_los_representados(a)
});
con_postgres!(votos_delegados_que_no_entran, |a| {
    comun::extremo::votos_delegados_que_no_entran(a)
});
con_postgres!(el_titular_prevalece, |a| comun::extremo::el_titular_prevalece(a));
con_postgres!(representante_con_conflicto, |a| {
    comun::extremo::representante_con_conflicto(a)
});
con_postgres!(no_vota_por_otros_con_conflicto, |a| {
    comun::extremo::no_vota_por_otros_con_conflicto(a)
});
con_postgres!(el_representante_prevalece_sobre_lo_registrado, |a| {
    comun::extremo::el_representante_prevalece_sobre_lo_registrado(a)
});
con_postgres!(voto_de_quien_no_asiste, |a| comun::extremo::voto_de_quien_no_asiste(a));
con_postgres!(delegacion_que_las_reglas_no_admiten, |a| {
    comun::extremo::delegacion_que_las_reglas_no_admiten(a)
});
con_postgres!(delegacion_que_ya_estaba, |a| comun::extremo::delegacion_que_ya_estaba(
    a
));
con_postgres!(delegacion_que_cuenta, |a| comun::extremo::delegacion_que_cuenta(a));
con_postgres!(delegaciones_que_no_entran, |a| {
    comun::extremo::delegaciones_que_no_entran(a)
});
con_postgres!(delegaciones_que_dejan_de_valer, |a| {
    comun::extremo::delegaciones_que_dejan_de_valer(a)
});
con_postgres!(delegar_y_asistir, |a| comun::extremo::delegar_y_asistir(a));
con_postgres!(votos_registrados_en_la_sesion, |a| {
    comun::extremo::votos_registrados_en_la_sesion(a)
});
con_postgres!(lo_registrado_que_no_entra, |a| {
    comun::extremo::lo_registrado_que_no_entra(a)
});
con_postgres!(voto_registrado_que_cambia, |a| {
    comun::extremo::voto_registrado_que_cambia(a)
});
con_postgres!(nada_registrado_en_sesion_telematica, |a| {
    comun::extremo::nada_registrado_en_sesion_telematica(a)
});
con_postgres!(nada_registrado_sin_la_opcion, |a| {
    comun::extremo::nada_registrado_sin_la_opcion(a)
});
