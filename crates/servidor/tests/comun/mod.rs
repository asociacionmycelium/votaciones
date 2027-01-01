//! La batería de tests del almacenamiento (D24). Es la misma para SQLite y
//! para PostgreSQL: cada fichero de tests la ejecuta con su implementación.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs, dead_code)]

pub mod avisos;
pub mod calendario;
pub mod cliente;
pub mod extremo;
pub mod invitados;
pub mod oidc;
pub mod passkey;
pub mod sellado;
pub mod sesiones;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Value, json};
use votaciones_registro::formato::hash_entrada;
use votaciones_registro::{Confianza, Informe, verificar};
use votaciones_servidor::almacen::{Error as StoreError, ReglasExportadas, nonce_de_texto};
use votaciones_servidor::config::Conservacion;
use votaciones_servidor::{Almacen, ClaveInstancia, Config, Rechazo, Sqlite, aceptar_acto, borrar_vencidos, importar};

/// La semilla de la clave de la instancia del ejemplo del registro
/// (`bytes_de("instancia/ml-dsa-87", 32)` en `registro_ejemplo.py`). Es pública:
/// solo vale para las pruebas.
pub const SEMILLA_DEL_EJEMPLO: &str = "025b885d2c10ab8557a729be40a1df5dcc751fea18d3194d8f2965cb4f4c8a87";

/// La clave de la instancia de las pruebas: la del ejemplo del registro.
pub fn clave() -> ClaveInstancia {
    let semilla = votaciones_registro::formato::de_hex(SEMILLA_DEL_EJEMPLO).unwrap();
    ClaveInstancia::desde_semilla(&semilla).unwrap()
}

/// Un directorio nuevo para cada prueba, que se borra al terminar.
pub struct Directorio(pub PathBuf);

impl Directorio {
    pub fn nuevo() -> Directorio {
        let mut azar = [0u8; 8];
        getrandom::fill(&mut azar).unwrap();
        let nombre: String = azar.iter().map(|b| format!("{b:02x}")).collect();
        let ruta = std::env::temp_dir().join(format!("votaciones-prueba-{nombre}"));
        std::fs::create_dir_all(&ruta).unwrap();
        Directorio(ruta)
    }

    pub fn sqlite(&self) -> Sqlite {
        Sqlite::abrir(&self.0.join("registro.sqlite"), &self.0.join("contenidos.sqlite")).unwrap()
    }
}

impl Drop for Directorio {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub const EJEMPLOS: [&str; 2] = ["v1-a1", "v2-a1"];

/// Un texto que solo está en el contenido de la entrada 2 de v1-a1, una
/// lectura de la deliberación.
pub const TEXTO_DE_LA_LECTURA: &str = "Propongo una enmienda";

pub fn ejemplos() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/registro/ejemplos")
}

pub fn leer(nombre: &str) -> Vec<u8> {
    std::fs::read(ejemplos().join(nombre)).unwrap_or_else(|e| panic!("{nombre}: {e}"))
}

/// La exportación de un ejemplo, sin su `nota`, que no es parte del registro.
pub fn exportacion(ejemplo: &str) -> Value {
    let mut v: Value = serde_json::from_slice(&leer(&format!("{ejemplo}.json"))).unwrap();
    v.as_object_mut().unwrap().remove("nota");
    v
}

pub fn informe(exportacion: &Value, ejemplo: &str) -> Informe {
    let confianza = Confianza::desde_json(&String::from_utf8(leer("confianza-de-prueba.json")).unwrap()).unwrap();
    let acta = leer(&format!("{ejemplo}-acta.txt"));
    verificar(&serde_json::to_vec(exportacion).unwrap(), Some(&acta), &confianza)
}

pub fn mismo_informe(a: &Informe, b: &Informe) {
    assert_eq!(a.fallos, b.fallos);
    assert_eq!(a.avisos, b.avisos);
    assert_eq!(a.ok, b.ok);
}

fn entradas(v: &Value) -> &Vec<Value> {
    v["entradas"].as_array().unwrap()
}

fn organo_y_asunto(v: &Value) -> (String, String) {
    (
        v["organo"].as_str().unwrap().into(),
        v["asunto"].as_str().unwrap().into(),
    )
}

/// 1. Importar y exportar da el mismo JSON, y el verificador da el mismo informe.
pub async fn importar_y_exportar<A: Almacen>(almacen: &A, ejemplo: &str) {
    {
        let original = exportacion(ejemplo);
        importar(almacen, &original).await.unwrap();
        let (organo, asunto) = organo_y_asunto(&original);
        let exportada = almacen.exportar(&organo, Some(&asunto)).await.unwrap();
        assert_eq!(exportada, original, "{ejemplo}");
        let antes = informe(&original, ejemplo);
        assert!(antes.verifica(), "{ejemplo}: {:#?}", antes.fallos);
        mismo_informe(&informe(&exportada, ejemplo), &antes);
    }
}

/// 2. Con las fechas y los nonces del ejemplo, `anadir` da las mismas cabeceras.
pub async fn reconstruir_con_anadir<A: Almacen>(almacen: &A, ejemplo: &str) {
    {
        let original = exportacion(ejemplo);
        let (organo, asunto) = organo_y_asunto(&original);
        let reglas = ReglasExportadas {
            fichero: original["reglas"]["fichero"].as_str().unwrap().into(),
            yaml: original["reglas"]["yaml"].as_str().unwrap().into(),
        };
        almacen
            .crear_cadena(&organo, Some(&asunto), Some(&reglas))
            .await
            .unwrap();
        for e in entradas(&original) {
            let c = &e["cabecera"];
            let nonce = nonce_de_texto(e["nonce"].as_str().unwrap()).unwrap();
            let cabecera = almacen
                .anadir(
                    &organo,
                    Some(&asunto),
                    c["tipo"].as_str().unwrap(),
                    c["fecha"].as_str().unwrap(),
                    &e["contenido"],
                    &nonce,
                )
                .await
                .unwrap();
            assert_eq!(&cabecera, c, "{ejemplo}");
        }
        for s in original["sellos"].as_array().unwrap() {
            almacen.guardar_sello(&organo, Some(&asunto), s).await.unwrap();
        }
        assert_eq!(
            almacen.exportar(&organo, Some(&asunto)).await.unwrap(),
            original,
            "{ejemplo}"
        );
    }
}

/// 3. Borrar un contenido deja la cadena válida, con su aviso.
pub async fn borrar_un_contenido<A: Almacen>(almacen: &A) {
    let original = exportacion("v1-a1");
    assert_eq!(original.to_string().matches(TEXTO_DE_LA_LECTURA).count(), 1);
    assert_eq!(entradas(&original)[2]["cabecera"]["tipo"], "lectura_deliberacion");
    importar(almacen, &original).await.unwrap();
    assert!(
        almacen
            .borrar_contenido("junta_de_prueba", Some("A-1"), 2)
            .await
            .unwrap()
    );
    assert!(
        !almacen
            .borrar_contenido("junta_de_prueba", Some("A-1"), 2)
            .await
            .unwrap()
    );
    let exportada = almacen.exportar("junta_de_prueba", Some("A-1")).await.unwrap();
    let e = &entradas(&exportada)[2];
    assert_eq!(e["contenido"], Value::Null);
    assert_eq!(e["nonce"], Value::Null);
    assert_eq!(e["cabecera"], entradas(&original)[2]["cabecera"]);
    assert!(!exportada.to_string().contains(TEXTO_DE_LA_LECTURA));
    let inf = informe(&exportada, "v1-a1");
    assert!(inf.verifica(), "{:#?}", inf.fallos);
    assert!(
        inf.avisos.iter().any(|a| a.contains("contenido borrado")),
        "{:#?}",
        inf.avisos
    );
    // Una exportación con el contenido borrado se puede volver a cargar.
    let (organo, _) = organo_y_asunto(&exportada);
    let mut otra = exportada.clone();
    otra["asunto"] = json!("A-1-copia");
    for e in otra["entradas"].as_array_mut().unwrap() {
        e["cabecera"]["asunto"] = json!("A-1-copia");
    }
    // Cambiar el asunto cambia los hashes: se vuelven a encadenar.
    let mut anterior = Value::Null;
    for e in otra["entradas"].as_array_mut().unwrap() {
        e["cabecera"]["anterior"] = anterior;
        anterior = json!(hash_entrada(&e["cabecera"]).unwrap());
    }
    otra["sellos"] = json!([]);
    importar(almacen, &otra).await.unwrap();
    let copia = almacen.exportar(&organo, Some("A-1-copia")).await.unwrap();
    assert_eq!(copia, otra);
}

/// 4. El borrado por plazos respeta cada categoría y `sin_limite`.
pub async fn borrar_vencidos_por_categoria<A: Almacen>(almacen: &A) {
    importar(almacen, &exportacion("v1-a1")).await.unwrap();
    let plazos: BTreeMap<String, String> = [
        ("deliberacion", "P1D"),
        ("actos", "sin_limite"),
        ("capa", "P1W"),
        ("libro_de_actas", "sin_limite"),
    ]
    .into_iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    let conservacion = Conservacion::desde(&plazos).unwrap();
    let ahora = votaciones_reglas::fecha_unix("2026-03-04T10:00:00Z").unwrap();
    // Un asunto que no está entre los cerrados no se toca (D39).
    let ninguno = BTreeSet::new();
    assert_eq!(
        borrar_vencidos(almacen, ahora, &conservacion, &ninguno).await.unwrap(),
        0
    );
    let cerrados = BTreeSet::from([("junta_de_prueba".to_string(), "A-1".to_string())]);
    // Vencen las entradas 1 y 2 (deliberación de hace un día o más); la 3 no.
    assert_eq!(
        borrar_vencidos(almacen, ahora, &conservacion, &cerrados).await.unwrap(),
        2
    );
    let quedan = |v: &Value| -> Vec<i64> {
        entradas(v)
            .iter()
            .filter(|e| !e["contenido"].is_null())
            .map(|e| e["cabecera"]["n"].as_i64().unwrap())
            .collect()
    };
    let v = almacen.exportar("junta_de_prueba", Some("A-1")).await.unwrap();
    assert_eq!(quedan(&v), vec![0, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    // Mucho después: la deliberación y la capa; los actos, nunca.
    let lejos = votaciones_reglas::fecha_unix("2030-01-01T00:00:00Z").unwrap();
    assert_eq!(
        borrar_vencidos(almacen, lejos, &conservacion, &cerrados).await.unwrap(),
        4
    );
    let v = almacen.exportar("junta_de_prueba", Some("A-1")).await.unwrap();
    assert_eq!(quedan(&v), vec![0, 5, 6, 7, 10, 11]);
    assert_eq!(
        borrar_vencidos(almacen, lejos, &conservacion, &cerrados).await.unwrap(),
        0
    );
}

/// 5. Lo que rompería la cadena se rechaza.
pub async fn rechaza_lo_que_rompe_la_cadena<A: Almacen>(almacen: &A) {
    // Un contenido que no es el de su compromiso.
    let mut v = exportacion("v1-a1");
    v["entradas"][5]["contenido"]["acto"]["opcion"] = json!("en_contra");
    let err = importar(almacen, &v).await.unwrap_err();
    assert!(err.to_string().contains("compromiso"), "{err}");

    // Un anterior que no es el de la entrada previa.
    let mut v = exportacion("v1-a1");
    v["asunto"] = json!("A-2");
    for e in v["entradas"].as_array_mut().unwrap() {
        e["cabecera"]["asunto"] = json!("A-2");
    }
    let err = importar(almacen, &v).await.unwrap_err();
    assert!(err.to_string().contains("anterior"), "{err}");

    // Una fecha anterior a la de la entrada previa, un tipo desconocido, una
    // cadena que no existe y una que ya existe.
    let reglas = ReglasExportadas {
        fichero: "r.yaml".into(),
        yaml: "x".into(),
    };
    almacen
        .crear_cadena("organo_x", Some("B-1"), Some(&reglas))
        .await
        .unwrap();
    let nonce = [7u8; 32];
    almacen
        .anadir(
            "organo_x",
            Some("B-1"),
            "version_propuesta",
            "2026-01-02T00:00:00Z",
            &json!({}),
            &nonce,
        )
        .await
        .unwrap();
    for (tipo, fecha) in [
        ("version_propuesta", "2026-01-01T00:00:00Z"),
        ("inventado", "2026-01-03T00:00:00Z"),
        ("voto", "2026-01-03"),
    ] {
        let err = almacen
            .anadir("organo_x", Some("B-1"), tipo, fecha, &json!({}), &nonce)
            .await
            .unwrap_err();
        assert!(
            matches!(err, votaciones_servidor::almacen::Error::Cadena(_)),
            "{tipo} {fecha}: {err}"
        );
    }
    let err = almacen
        .anadir(
            "organo_x",
            Some("B-9"),
            "voto",
            "2026-01-03T00:00:00Z",
            &json!({}),
            &nonce,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, votaciones_servidor::almacen::Error::NoExiste(_)), "{err}");
    assert!(
        almacen
            .crear_cadena("organo_x", Some("B-1"), Some(&reglas))
            .await
            .is_err()
    );
    // Un asunto sin reglas, o el registro del órgano con ellas.
    assert!(almacen.crear_cadena("organo_x", Some("B-2"), None).await.is_err());
    assert!(almacen.crear_cadena("organo_x", None, Some(&reglas)).await.is_err());
    // Un sello que llega a una entrada que no existe.
    let sello = json!({ "fase": "apertura", "hasta_n": 5 });
    assert!(almacen.guardar_sello("organo_x", Some("B-1"), &sello).await.is_err());
}

/// 6b. El borrador de la constitución (D33): fuera del registro, se sustituye y se borra.
pub async fn borrador_de_la_constitucion<A: Almacen>(almacen: &A) {
    assert_eq!(almacen.borrador("organo_b").await.unwrap(), None);
    let primero = json!({"acto": {"tipo": "constitucion"}, "firmas": {}});
    almacen.guardar_borrador("organo_b", &primero).await.unwrap();
    assert_eq!(almacen.borrador("organo_b").await.unwrap(), Some(primero));
    let segundo = json!({"acto": {"tipo": "constitucion"}, "firmas": {"M1": {"metodo": "webauthn"}}});
    almacen.guardar_borrador("organo_b", &segundo).await.unwrap();
    assert_eq!(almacen.borrador("organo_b").await.unwrap(), Some(segundo));
    // Cada órgano tiene el suyo.
    assert_eq!(almacen.borrador("organo_c").await.unwrap(), None);
    almacen.borrar_borrador("organo_b").await.unwrap();
    assert_eq!(almacen.borrador("organo_b").await.unwrap(), None);
    // Borrar lo que no está no es un error.
    almacen.borrar_borrador("organo_b").await.unwrap();
}

/// 6. El registro de un órgano: `asunto` es `null` y no lleva reglas.
pub async fn registro_del_organo<A: Almacen>(almacen: &A) {
    almacen.crear_cadena("organo_y", None, None).await.unwrap();
    let c0 = almacen
        .anadir(
            "organo_y",
            None,
            "constitucion",
            "2026-01-01T00:00:00Z",
            &json!({"composicion": []}),
            &[1u8; 32],
        )
        .await
        .unwrap();
    assert_eq!(c0["asunto"], Value::Null);
    let c1 = almacen
        .anadir(
            "organo_y",
            None,
            "asunto_abierto",
            "2026-01-02T00:00:00Z",
            &json!({"asunto": "A-1", "numero": 1}),
            &[2u8; 32],
        )
        .await
        .unwrap();
    assert_eq!(c1["anterior"], json!(hash_entrada(&c0).unwrap()));
    let v = almacen.exportar("organo_y", None).await.unwrap();
    assert_eq!(v["formato"], "votaciones/v1/exportacion_organo");
    assert!(v.get("reglas").is_none() && v.get("asunto").is_none());
    assert_eq!(entradas(&v).len(), 2);
}

/// 7. Muchas entradas a la vez en la misma cadena no la bifurcan.
pub async fn entradas_a_la_vez<A: Almacen + 'static>(almacen: Arc<A>) {
    let reglas = ReglasExportadas {
        fichero: "r.yaml".into(),
        yaml: "x".into(),
    };
    almacen
        .crear_cadena("organo_z", Some("C-1"), Some(&reglas))
        .await
        .unwrap();
    let mut tareas = Vec::new();
    for i in 0..16u8 {
        let a = Arc::clone(&almacen);
        tareas.push(tokio::spawn(async move {
            a.anadir(
                "organo_z",
                Some("C-1"),
                "lectura_deliberacion",
                "2026-01-01T00:00:00Z",
                &json!({ "i": i }),
                &[i; 32],
            )
            .await
        }));
    }
    for t in tareas {
        t.await.unwrap().unwrap();
    }
    let v = almacen.exportar("organo_z", Some("C-1")).await.unwrap();
    let mut anterior = Value::Null;
    for (i, e) in entradas(&v).iter().enumerate() {
        assert_eq!(e["cabecera"]["n"], json!(i));
        assert_eq!(e["cabecera"]["anterior"], anterior);
        anterior = json!(hash_entrada(&e["cabecera"]).unwrap());
    }
    assert_eq!(entradas(&v).len(), 16);
}

// ---------------------------------------------------------------------------
// Aceptar actos firmados (D26)
// ---------------------------------------------------------------------------

/// La configuración de la instancia de prueba (`ejemplos/instancia-de-prueba.yaml`),
/// con la passkey de quien opera en `operadores` (D34).
pub fn config() -> Config {
    let mut config =
        Config::cargar(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ejemplos/instancia-de-prueba.yaml")).unwrap();
    config.operadores = vec![votaciones_servidor::config::Operador {
        nombre: "operador".into(),
        credencial: passkey::Passkey::operador().credencial(),
    }];
    config
}

/// La configuración de prueba con la Junta que admite votos fuera de la
/// plataforma (D68), con el cambio de reglas del ejemplo V15.
pub fn config_con_votos_fuera() -> Config {
    let mut config = config();
    let org = config.organos.iter_mut().find(|o| o.id == "junta_de_prueba").unwrap();
    for (sin, con) in [
        (
            "cargos: [presidencia, secretaria, tesoreria]\n",
            "cargos: [presidencia, secretaria, tesoreria, vocalia]\n",
        ),
        (
            "  sesion: [telematica]\n",
            "  sesion: [presencial, telematica, mixta]\n",
        ),
        (
            "  se_puede_cambiar_hasta_el_cierre: false\n",
            "  se_puede_cambiar_hasta_el_cierre: false\n  fuera_de_la_plataforma:\n    medios: [papel, mano_alzada]\n    \
             registra: { cargo: secretaria }\n    confirma: { cargo: presidencia }\n",
        ),
    ] {
        assert_eq!(org.yaml.matches(sin).count(), 1, "{sin}");
        org.yaml = org.yaml.replace(sin, con);
    }
    org.reglas = votaciones_reglas::cargar(&org.yaml).unwrap();
    assert!(org.reglas.voto.fuera_de_la_plataforma.is_some());
    config
}

fn tiene_acto(e: &Value) -> bool {
    e["contenido"].get("acto").is_some()
}

/// Añade a una cadena las entradas `desde..hasta` del ejemplo, con sus fechas
/// y sus nonces: los actos firmados por `aceptar_acto`, y las entradas de la
/// capa directamente. Comprueba que cada cabecera es la del ejemplo.
/// Importa la constitución del registro del órgano del ejemplo cuya
/// apertura cita `original` (la entrada 0 de `v1-organo.json`, de
/// `v2-organo.json`, de `v16-organo.json` o de `v17-organo.json`, con su sello), si el órgano no está constituido. La capa
/// no corre aquí: el `asunto_abierto` no se escribe.
pub async fn constituir_como_el_ejemplo<A: Almacen>(almacen: &A, original: &Value) {
    let (organo, _) = organo_y_asunto(original);
    if almacen.exportar(&organo, None).await.is_ok() {
        return;
    }
    let citada = &entradas(original)[0]["contenido"]["acto"]["registro_organo"]["cabeza"];
    for fichero in ["v1-organo.json", "v2-organo.json", "v16-organo.json", "v17-organo.json"] {
        let mut registro: Value = serde_json::from_slice(&std::fs::read(ejemplos().join(fichero)).unwrap()).unwrap();
        if &json!(hash_entrada(&registro["entradas"][0]["cabecera"]).unwrap()) != citada {
            continue;
        }
        registro["entradas"].as_array_mut().unwrap().truncate(1);
        registro["sellos"].as_array_mut().unwrap().retain(|s| s["hasta_n"] == 0);
        importar(almacen, &registro).await.unwrap();
        return;
    }
    panic!("la apertura no cita la constitución de ningún ejemplo");
}

pub async fn reproducir<A: Almacen>(almacen: &A, config: &Config, original: &Value, desde: usize, hasta: usize) {
    let (organo, asunto) = organo_y_asunto(original);
    if desde == 0 {
        constituir_como_el_ejemplo(almacen, original).await;
    }
    for (i, e) in entradas(original)[desde..hasta].iter().enumerate() {
        let c = &e["cabecera"];
        let fecha = c["fecha"].as_str().unwrap();
        let nonce = nonce_de_texto(e["nonce"].as_str().unwrap()).unwrap();
        let cabecera = if tiene_acto(e) {
            aceptar_acto(almacen, config, &organo, &asunto, &e["contenido"], fecha, &nonce)
                .await
                .unwrap_or_else(|r| panic!("entrada {}: {r}", desde + i))
        } else {
            almacen
                .anadir(
                    &organo,
                    Some(&asunto),
                    c["tipo"].as_str().unwrap(),
                    fecha,
                    &e["contenido"],
                    &nonce,
                )
                .await
                .unwrap()
        };
        assert_eq!(&cabecera, c, "entrada {}", desde + i);
    }
}

/// 8. Cada acto firmado del ejemplo pasa por `aceptar_acto` y se acepta.
///
/// La exportación final es el ejemplo y da el mismo informe.
pub async fn aceptar_el_ejemplo<A: Almacen>(almacen: &A, ejemplo: &str) {
    aceptar_con(almacen, ejemplo, &config()).await;
}

/// Lo mismo con V16 (D68), que tiene sus propias reglas: un asunto con lo que
/// registran dos cargos en la sesión. Y se importa y se exporta igual.
pub async fn aceptar_lo_registrado<A: Almacen>(almacen: &A) {
    aceptar_con_sus_reglas(almacen, "v16-a1").await;
}

/// Lo mismo con V17 (D71): un voto en nombre de quien delega.
pub async fn aceptar_lo_delegado<A: Almacen>(almacen: &A) {
    aceptar_con_sus_reglas(almacen, "v17-a1").await;
}

/// Con las reglas que lleva el ejemplo, en vez de las de la configuración.
async fn aceptar_con_sus_reglas<A: Almacen>(almacen: &A, ejemplo: &str) {
    let original = exportacion(ejemplo);
    let mut config = config();
    let org = config.organos.iter_mut().find(|o| o.id == "junta_de_prueba").unwrap();
    org.fichero_reglas = original["reglas"]["fichero"].as_str().unwrap().into();
    org.yaml = original["reglas"]["yaml"].as_str().unwrap().into();
    org.reglas = votaciones_reglas::cargar(&org.yaml).unwrap();
    aceptar_con(almacen, ejemplo, &config).await;
}

async fn aceptar_con<A: Almacen>(almacen: &A, ejemplo: &str, config: &Config) {
    let original = exportacion(ejemplo);
    let (organo, asunto) = organo_y_asunto(&original);
    reproducir(almacen, config, &original, 0, entradas(&original).len()).await;
    for s in original["sellos"].as_array().unwrap() {
        almacen.guardar_sello(&organo, Some(&asunto), s).await.unwrap();
    }
    let exportada = almacen.exportar(&organo, Some(&asunto)).await.unwrap();
    assert_eq!(exportada, original, "{ejemplo}");
    mismo_informe(&informe(&exportada, ejemplo), &informe(&original, ejemplo));
}

/// 9. Lo que el verificador rechazaría no se guarda, y la cadena queda igual.
pub async fn rechazar_actos<A: Almacen>(almacen: &A) {
    let config = config();
    let original = exportacion("v1-a1");
    let (organo, asunto) = organo_y_asunto(&original);
    // Hasta el primer voto (la entrada 5).
    let i_voto = entradas(&original)
        .iter()
        .position(|e| e["cabecera"]["tipo"] == "voto")
        .unwrap();
    reproducir(almacen, &config, &original, 0, i_voto).await;
    let antes = almacen.exportar(&organo, Some(&asunto)).await.unwrap();
    let voto = &entradas(&original)[i_voto];
    let fecha = voto["cabecera"]["fecha"].as_str().unwrap();
    let nonce = [7u8; 32];
    let aceptar = |contenido: Value, organo: String, asunto: String, config: Config| async move {
        aceptar_acto(almacen, &config, &organo, &asunto, &contenido, fecha, &nonce).await
    };
    let fallos = |r: Result<Value, Rechazo>| match r {
        Err(Rechazo::Acto(f)) => f,
        otro => panic!("tocaba Rechazo::Acto: {otro:?}"),
    };

    // La opción cambiada: la firma ya no vale.
    let mut cambiado = voto["contenido"].clone();
    cambiado["acto"]["opcion"] = json!("en_contra");
    let f = fallos(aceptar(cambiado, organo.clone(), asunto.clone(), config.clone()).await);
    assert!(
        f.iter().any(|x| x.starts_with(&format!("entrada {i_voto} (voto)"))),
        "{f:?}"
    );

    // Una opción que las reglas no tienen: no entra. Las reglas rápidas no
    // tienen el bloqueo (D57).
    for opcion in ["bloqueo", "quizas"] {
        let mut cambiado = voto["contenido"].clone();
        cambiado["acto"]["opcion"] = json!(opcion);
        let f = fallos(aceptar(cambiado, organo.clone(), asunto.clone(), config.clone()).await);
        assert_eq!(
            f,
            [format!(
                "la opción de voto \"{opcion}\" no es una de las que acepta esta instancia para este órgano (a_favor, en_contra, abstencion)"
            )]
        );
    }

    // Un acto de otro asunto.
    let mut otro = voto["contenido"].clone();
    otro["acto"]["asunto"] = json!("A-9");
    let f = fallos(aceptar(otro, organo.clone(), asunto.clone(), config.clone()).await);
    assert!(f.iter().any(|x| x.contains("otro asunto")), "{f:?}");

    // Un voto que llega fuera de su plazo (nivel 2): el mismo acto, un año después.
    let tarde = aceptar_acto(
        almacen,
        &config,
        &organo,
        &asunto,
        &voto["contenido"],
        "2027-03-02T09:00:00Z",
        &nonce,
    )
    .await;
    let f = fallos(tarde);
    assert!(f.iter().any(|x| x.contains("fuera de plazo")), "{f:?}");

    // Abrir otra vez el mismo asunto.
    let apertura = entradas(&original)[0]["contenido"].clone();
    let r = aceptar(apertura.clone(), organo.clone(), asunto.clone(), config.clone()).await;
    assert!(matches!(r, Err(Rechazo::Conflicto(_))), "{r:?}");

    // Una apertura para otra instancia.
    let mut otra_instancia = apertura.clone();
    otra_instancia["acto"]["instancia"]["origen"] = json!("https://otra.example");
    let f = fallos(aceptar(otra_instancia, organo.clone(), "A-2".into(), config.clone()).await);
    assert!(f.iter().any(|x| x.contains("otra instancia")), "{f:?}");

    // Una apertura con un algoritmo que la instancia no acepta (D21).
    let mut solo_rsa = config.clone();
    solo_rsa.algoritmos = vec!["RSA".into()];
    let f = fallos(aceptar(apertura.clone(), organo.clone(), "A-2".into(), solo_rsa).await);
    assert!(f.iter().any(|x| x.contains("ES256")), "{f:?}");

    // Una apertura válida bajo otro identificador de asunto: su acto dice A-1.
    let f = fallos(aceptar(apertura.clone(), organo.clone(), "A-2".into(), config.clone()).await);
    assert!(!f.is_empty());
    assert!(matches!(
        almacen.exportar(&organo, Some("A-2")).await,
        Err(StoreError::NoExiste(_))
    ));

    // Lo que no es un acto firmado por un miembro.
    for cuerpo in [
        json!({"acto": {"tipo": "cierre"}, "firma": {}}),
        json!({"acto": voto["contenido"]["acto"].clone()}),
        json!({"acto": voto["contenido"]["acto"].clone(), "firma": {}, "otra": 1}),
        json!([1, 2]),
    ] {
        let r = aceptar(cuerpo.clone(), organo.clone(), asunto.clone(), config.clone()).await;
        assert!(matches!(r, Err(Rechazo::Peticion(_))), "{cuerpo}: {r:?}");
    }

    // Un órgano o un asunto que no existen.
    let r = aceptar(
        voto["contenido"].clone(),
        "organo_x".into(),
        asunto.clone(),
        config.clone(),
    )
    .await;
    assert!(matches!(r, Err(Rechazo::NoExiste(_))), "{r:?}");
    let r = aceptar(voto["contenido"].clone(), organo.clone(), "A-3".into(), config.clone()).await;
    assert!(matches!(r, Err(Rechazo::NoExiste(_))), "{r:?}");

    assert_eq!(almacen.exportar(&organo, Some(&asunto)).await.unwrap(), antes);

    // Y el voto bueno, con su fecha, sí entra.
    let r = aceptar(
        voto["contenido"].clone(),
        organo.clone(),
        asunto.clone(),
        config.clone(),
    )
    .await;
    assert_eq!(r.unwrap()["n"], json!(i_voto));
}

/// 10. Con la ronda cerrada, un voto ya no entra: el cierre no lo contaría.
pub async fn voto_con_la_ronda_cerrada<A: Almacen>(almacen: &A) {
    let config = config();
    let original = exportacion("v1-a1");
    let (organo, asunto) = organo_y_asunto(&original);
    let i_cierre = entradas(&original)
        .iter()
        .position(|e| e["cabecera"]["tipo"] == "cierre")
        .unwrap();
    reproducir(almacen, &config, &original, 0, i_cierre + 1).await;
    let voto = entradas(&original)
        .iter()
        .find(|e| e["cabecera"]["tipo"] == "voto")
        .unwrap();
    let fecha = entradas(&original)[i_cierre]["cabecera"]["fecha"].as_str().unwrap();
    let r = aceptar_acto(
        almacen,
        &config,
        &organo,
        &asunto,
        &voto["contenido"],
        fecha,
        &[8u8; 32],
    )
    .await;
    assert_eq!(r, Err(Rechazo::Acto(vec!["la ronda 1 ya está cerrada".into()])));
}
