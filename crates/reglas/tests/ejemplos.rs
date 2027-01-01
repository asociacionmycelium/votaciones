//! Los ejemplos del modelo de reglas cargan, y cada comprobación semántica
//! rechaza una variante hecha para romperla. Todos los datos son inventados.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use votaciones_reglas::{Error, MedioDeVoto, cargar};

const JUNTA_A: &str = include_str!("../../../docs/modelo-de-reglas/ejemplos/junta-de-prueba-a.yaml");
const JUNTA_B: &str = include_str!("../../../docs/modelo-de-reglas/ejemplos/junta-de-prueba-b.yaml");
const ASAMBLEA: &str = include_str!("../../../docs/modelo-de-reglas/ejemplos/asamblea-de-prueba.yaml");
const EN_PAPEL: &str = include_str!("../../../docs/modelo-de-reglas/ejemplos/asamblea-de-prueba-en-papel.yaml");
const CON_INVITADOS: &str = include_str!("../../../docs/modelo-de-reglas/ejemplos/junta-de-prueba-con-invitados.yaml");

const ORGANOS: &[&str] = &["junta_de_prueba", "asamblea_de_prueba"];

/// Cambia un trozo del YAML, que tiene que estar exactamente una vez.
fn cambiar(yaml: &str, de: &str, a: &str) -> String {
    assert_eq!(yaml.matches(de).count(), 1, "«{de}» no está una sola vez");
    yaml.replace(de, a)
}

/// Carga una variante que tiene que fallar, y devuelve sus errores semánticos.
fn errores_semanticos(yaml: &str) -> Vec<String> {
    let errores = cargar(yaml).expect_err("la variante tenía que fallar");
    errores
        .iter()
        .map(|e| match e {
            Error::Semantica(m) => m.clone(),
            otro => panic!("se esperaba un error semántico, no: {otro}"),
        })
        .collect()
}

fn contiene(errores: &[String], trozo: &str) {
    assert!(
        errores.iter().any(|e| e.contains(trozo)),
        "ningún error dice «{trozo}»: {errores:?}"
    );
}

#[test]
fn los_ejemplos_cargan() {
    for yaml in [JUNTA_A, JUNTA_B, ASAMBLEA, EN_PAPEL, CON_INVITADOS] {
        let reglas = cargar(yaml).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(reglas.version, 1);
        assert!(reglas.comprobar_organos(ORGANOS).is_empty());
    }
    let junta = cargar(JUNTA_A).unwrap();
    assert_eq!(junta.organo.id, "junta_de_prueba");
    assert_eq!(junta.mayoria.minimo.fraccion().to_string(), "1/2");
}

#[test]
fn yaml_roto() {
    let errores = cargar("version: [1").unwrap_err();
    assert!(matches!(errores[0], Error::Yaml(_)));
}

#[test]
fn el_esquema_rechaza_una_clave_desconocida() {
    let yaml = cambiar(JUNTA_A, "version: 1\n", "version: 1\ninventada: true\n");
    let errores = cargar(&yaml).unwrap_err();
    assert!(
        errores.iter().all(|e| matches!(e, Error::Esquema { .. })),
        "{errores:?}"
    );
}

#[test]
fn el_esquema_rechaza_un_decimal() {
    let yaml = cambiar(
        JUNTA_A,
        r#"minimo: { mas_de: "1/2" }
  base: votos_a_favor_y_en_contra"#,
        "minimo: { mas_de: 0.5 }\n  base: votos_a_favor_y_en_contra",
    );
    assert!(matches!(cargar(&yaml).unwrap_err()[0], Error::Esquema { .. }));
}

#[test]
fn cargo_citado_que_no_existe() {
    let yaml = cambiar(
        JUNTA_B,
        "voto_de_calidad: { cargo: presidencia }",
        "voto_de_calidad: { cargo: vocalia }",
    );
    contiene(&errores_semanticos(&yaml), "cita el cargo «vocalia»");
    let yaml = cambiar(JUNTA_A, "da_fe: { cargo: secretaria }", "da_fe: { cargo: vocalia }");
    contiene(&errores_semanticos(&yaml), "credenciales.da_fe cita el cargo «vocalia»");
}

#[test]
fn fraccion_mayor_que_uno() {
    let yaml = cambiar(
        ASAMBLEA,
        r#"minimo: { al_menos: "3/5" }"#,
        r#"minimo: { al_menos: "5/3" }"#,
    );
    contiene(&errores_semanticos(&yaml), "la fracción 5/3 pasa de 1");
}

#[test]
fn tipo_de_asunto_que_eleva_sin_organo_superior() {
    let yaml = cambiar(ASAMBLEA, "empate: [rechazar]", "empate: [elevar]");
    contiene(
        &errores_semanticos(&yaml),
        "tipos_de_asunto.cambio_de_estatutos.empate usa «elevar»",
    );
}

#[test]
fn cadena_de_empate_que_no_termina() {
    let yaml = cambiar(
        JUNTA_A,
        "  - repetir: { veces: 1, cuando: mismo_procedimiento }\n  - elevar\n",
        "  - repetir: { veces: 1, cuando: mismo_procedimiento }\n",
    );
    contiene(
        &errores_semanticos(&yaml),
        "empate tiene que terminar en «elevar» o «rechazar»",
    );
}

#[test]
fn voto_secreto_que_se_revelaria() {
    let yaml = cambiar(JUNTA_B, "tipo: nominal", "tipo: secreto");
    let errores = errores_semanticos(&yaml);
    contiene(&errores, "no puede llevar «voto_de_cada_miembro»");
    contiene(&errores, "no se puede usar «voto_de_calidad»");
}

#[test]
fn segunda_convocatoria_a_medias() {
    let yaml = cambiar(ASAMBLEA, "  segunda_convocatoria:\n    separacion_minima: PT1H\n", "");
    contiene(&errores_semanticos(&yaml), "sin «convocatoria.segunda_convocatoria»");
    let yaml = cambiar(ASAMBLEA, "  en_segunda_convocatoria: sin_minimo\n", "");
    contiene(&errores_semanticos(&yaml), "sin «quorum.en_segunda_convocatoria»");
}

#[test]
fn organo_que_no_puede_decidir() {
    let yaml = cambiar(ASAMBLEA, "sesion: [presencial, telematica, mixta]", "sesion: []");
    contiene(&errores_semanticos(&yaml), "el órgano no puede decidir");
    let yaml = cambiar(JUNTA_A, "sesion: [telematica]", "sesion: []");
    contiene(
        &errores_semanticos(&yaml),
        "la oposición hace que el asunto pase a sesión",
    );
}

#[test]
fn organo_citado_que_no_existe_en_la_instancia() {
    let junta = cargar(JUNTA_A).unwrap();
    let errores = junta.comprobar_organos(&["junta_de_prueba"]);
    assert_eq!(errores.len(), 1);
    assert!(
        errores[0]
            .to_string()
            .contains("«asamblea_de_prueba», que no existe en la instancia")
    );
    let asamblea = cargar(ASAMBLEA).unwrap();
    assert_eq!(asamblea.comprobar_organos(&["asamblea_de_prueba"]).len(), 1);
}

#[test]
fn lectores_del_libro_de_actas() {
    // B cita la asamblea como órgano superior y como lectora (D47).
    let junta = cargar(JUNTA_B).unwrap();
    assert_eq!(junta.acta.lectores, ["asamblea_de_prueba"]);
    let errores = junta.comprobar_organos(&["junta_de_prueba"]);
    assert!(errores.iter().any(|e| {
        e.to_string()
            .contains("acta.lectores[0] cita el órgano «asamblea_de_prueba»")
    }));
    // Sin lectores, la lista está vacía.
    assert!(cargar(JUNTA_A).unwrap().acta.lectores.is_empty());
    // El propio órgano no es lector de su libro.
    let propio = JUNTA_B.replace("lectores: [asamblea_de_prueba]", "lectores: [junta_de_prueba]");
    let errores = cargar(&propio)
        .unwrap()
        .comprobar_organos(&["junta_de_prueba", "asamblea_de_prueba"]);
    assert_eq!(errores.len(), 1);
    assert!(errores[0].to_string().contains("cita el propio órgano"));
    // Un lector repetido no pasa el esquema.
    let repetido = JUNTA_B.replace(
        "lectores: [asamblea_de_prueba]",
        "lectores: [asamblea_de_prueba, asamblea_de_prueba]",
    );
    assert!(cargar(&repetido).is_err());
}

#[test]
fn acuse_de_lectura_solo_en_un_tipo_que_no_se_vota() {
    // B pide el acuse en `dar_cuenta` (D59); A no lo pide.
    let junta = cargar(JUNTA_B).unwrap();
    assert!(junta.tipos_de_asunto["dar_cuenta"].acuse);
    assert!(!junta.tipos_de_asunto["acuerdo"].acuse);
    assert!(!cargar(JUNTA_A).unwrap().tipos_de_asunto["dar_cuenta"].acuse);
    // En un tipo que se vota, el esquema no lo admite.
    let yaml = cambiar(
        JUNTA_B,
        "acuerdo: { se_vota: true }",
        "acuerdo: { se_vota: true, acuse: true }",
    );
    let errores = cargar(&yaml).unwrap_err();
    assert!(
        errores.iter().all(|e| matches!(e, Error::Esquema { .. })),
        "{errores:?}"
    );
    // `acuse: false` en un tipo que se vota tampoco: el campo es solo de los que no se votan.
    let yaml = cambiar(
        JUNTA_B,
        "acuerdo: { se_vota: true }",
        "acuerdo: { se_vota: true, acuse: false }",
    );
    assert!(cargar(&yaml).is_err());
}

#[test]
fn repetir_sin_quorum_solo_con_veces() {
    // B repite una vez la ronda sin quórum (D61); A no dice nada y no repite.
    let junta = cargar(JUNTA_B).unwrap();
    let repetir = junta.modalidades.procedimiento_escrito.si_no_hay_quorum.unwrap();
    assert_eq!(repetir.repetir.veces, 1);
    assert!(
        cargar(JUNTA_A)
            .unwrap()
            .modalidades
            .procedimiento_escrito
            .si_no_hay_quorum
            .is_none()
    );
    for (a, que) in [
        ("repetir: { veces: 0 }", "veces 0"),
        ("repetir: { veces: 1, cuando: mismo_procedimiento }", "cuando"),
        ("terminar: true", "otra regla"),
    ] {
        let yaml = cambiar(JUNTA_B, "repetir: { veces: 1 }", a);
        let errores = cargar(&yaml).expect_err(que);
        assert!(
            errores.iter().all(|e| matches!(e, Error::Esquema { .. })),
            "{que}: {errores:?}"
        );
    }
}

#[test]
fn votos_fuera_de_la_plataforma() {
    // Es opcional (D68): solo lo lleva el ejemplo en papel.
    for yaml in [JUNTA_A, JUNTA_B, ASAMBLEA] {
        assert!(cargar(yaml).unwrap().voto.fuera_de_la_plataforma.is_none());
    }
    let fuera = cargar(EN_PAPEL).unwrap().voto.fuera_de_la_plataforma.unwrap();
    assert_eq!(fuera.medios, [MedioDeVoto::Papel, MedioDeVoto::ManoAlzada]);
    assert_eq!(fuera.registra.cargo, "secretaria");
    assert_eq!(fuera.confirma.cargo, "presidencia");
}

#[test]
fn votos_fuera_de_la_plataforma_que_las_reglas_no_admiten() {
    let sesion = "sesion: [presencial, telematica, mixta]";
    // Cada variante rompe una sola regla: da un solo error.
    for (de, a, esperado) in [
        (
            "registra: { cargo: secretaria }",
            "registra: { cargo: vocalia }",
            "voto.fuera_de_la_plataforma.registra cita el cargo «vocalia»",
        ),
        (
            "confirma: { cargo: presidencia }",
            "confirma: { cargo: vocalia }",
            "voto.fuera_de_la_plataforma.confirma cita el cargo «vocalia»",
        ),
        (
            "confirma: { cargo: presidencia }",
            "confirma: { cargo: secretaria }",
            "registra y confirma el mismo cargo, «secretaria»",
        ),
        ("tipo: nominal", "tipo: secreto", "necesita «voto.tipo: nominal»"),
        (
            "el_asunto_puede_cambiarlo: false",
            "el_asunto_puede_cambiarlo: true",
            "necesita «voto.el_asunto_puede_cambiarlo: false»",
        ),
        (
            sesion,
            "sesion: [telematica]",
            "necesita una sesión «presencial» o «mixta»",
        ),
    ] {
        let errores = errores_semanticos(&cambiar(EN_PAPEL, de, a));
        assert_eq!(errores.len(), 1, "{a}: {errores:?}");
        contiene(&errores, esperado);
    }
    // Basta con una de las dos formas.
    for forma in ["presencial", "mixta"] {
        assert!(cargar(&cambiar(EN_PAPEL, sesion, &format!("sesion: [{forma}]"))).is_ok());
    }
}

#[test]
fn el_esquema_de_los_votos_fuera_de_la_plataforma() {
    let medios = "medios: [papel, mano_alzada]";
    for (de, a) in [
        (medios, "medios: []"),
        (medios, "medios: [papel, papel]"),
        (medios, "medios: [correo_postal]"),
        ("    medios: [papel, mano_alzada]\n", ""),
        ("    registra: { cargo: secretaria }\n", ""),
        (
            "    confirma: { cargo: presidencia }   # no es quien da fe de las credenciales\n",
            "",
        ),
        (medios, "medios: [papel]\n    custodia: { cargo: secretaria }"),
    ] {
        let errores = cargar(&cambiar(EN_PAPEL, de, a)).expect_err(a);
        assert!(
            errores.iter().all(|e| matches!(e, Error::Esquema { .. })),
            "{de} -> {a}: {errores:?}"
        );
    }
}

#[test]
fn votantes_invitados() {
    // Es opcional (D72): solo lo lleva su ejemplo.
    for yaml in [JUNTA_A, JUNTA_B, ASAMBLEA, EN_PAPEL] {
        assert!(cargar(yaml).unwrap().invitados.is_none());
    }
    let invitados = cargar(CON_INVITADOS).unwrap().invitados.unwrap();
    assert_eq!(invitados.tipos_de_asunto, ["acuerdo"]);
    assert_eq!(invitados.anade.cargo, "presidencia");
    assert_eq!(invitados.maximo, 2);
}

#[test]
fn votantes_invitados_que_las_reglas_no_admiten() {
    let anade = "anade: { cargo: presidencia }";
    let tipos = "tipos_de_asunto: [acuerdo]";
    // Cada variante rompe una sola regla: da un solo error.
    for (de, a, esperado) in [
        (
            anade,
            "anade: { cargo: vocalia }",
            "invitados.anade cita el cargo «vocalia»",
        ),
        (
            anade,
            "anade: { cargo: secretaria }",
            "el mismo cargo que da fe de las credenciales, «secretaria»",
        ),
        (
            tipos,
            "tipos_de_asunto: [acuerdo, inventado]",
            "cita el tipo «inventado», que no está en «tipos_de_asunto»",
        ),
        (
            tipos,
            "tipos_de_asunto: [acuerdo, dar_cuenta]",
            "cita el tipo «dar_cuenta», que no se vota",
        ),
    ] {
        let errores = errores_semanticos(&cambiar(CON_INVITADOS, de, a));
        assert_eq!(errores.len(), 1, "{a}: {errores:?}");
        contiene(&errores, esperado);
    }
}

#[test]
fn el_esquema_de_los_votantes_invitados() {
    let tipos = "  tipos_de_asunto: [acuerdo]\n";
    let maximo = "  maximo: 2\n";
    for (de, a) in [
        (tipos, ""),
        (tipos, "  tipos_de_asunto: []\n"),
        (tipos, "  tipos_de_asunto: [acuerdo, acuerdo]\n"),
        (
            "  anade: { cargo: presidencia }   # no es quien da fe de las credenciales\n",
            "",
        ),
        (maximo, ""),
        (maximo, "  maximo: 0\n"),
        (maximo, "  maximo: 2\n  minimo: 1\n"),
    ] {
        let errores = cargar(&cambiar(CON_INVITADOS, de, a)).expect_err(a);
        assert!(
            errores.iter().all(|e| matches!(e, Error::Esquema { .. })),
            "{de} -> {a}: {errores:?}"
        );
    }
}
