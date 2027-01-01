//! Un asunto de prueba de principio a fin por la API (D27, #11): un
//! procedimiento escrito con tres miembros que firman con passkey. La capa abre
//! la votación, la cierra, escribe el acta y sella cada fase según el
//! calendario, con un reloj de prueba. Con oposición, la capa termina el
//! procedimiento escrito y la votación sigue en sesión, abierta y cerrada por
//! las rutas de quien preside (D23). La exportación y el acta pasan el
//! verificador. Datos inventados.

use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use votaciones_registro::Informe;
use votaciones_registro::formato::{de_hex, hash_entrada, sha256_hex};
use votaciones_reglas::{fecha_rfc3339, fecha_unix};
use votaciones_servidor::api::{Estado, avanzar_todos, borrar_vencidos, rutas};
use votaciones_servidor::avisos::Cartero;
use votaciones_servidor::capa::acta_escrita;
use votaciones_servidor::config::Conservacion;
use votaciones_servidor::oidc::Proveedor;
use votaciones_servidor::{
    Almacen, ClaveInstancia, Claves, Config, Sellador, SinPrueba, avanzar, con_otras_reglas, con_otro_da_fe,
};

use super::cliente::{ASUNTO, Cliente, OPERADOR, ORGANO, Transporte, fases};
use super::passkey::Passkey;
use super::{config, config_con_votos_fuera};

const DIA: i64 = 86_400;
const HORA: i64 = 3_600;

/// Una instancia de prueba en memoria, con su reloj, y los tres miembros de la
/// junta, que llegan a ella sin abrir un puerto.
pub struct Prueba<A, S = SinPrueba> {
    cliente: Cliente,
    pub estado: Arc<Estado<A, S>>,
    reloj: Arc<AtomicI64>,
    pub t0: i64,
}

impl<A, S> Deref for Prueba<A, S> {
    type Target = Cliente;

    fn deref(&self) -> &Cliente {
        &self.cliente
    }
}

impl<A: Almacen + 'static> Prueba<A> {
    pub fn nueva(almacen: A) -> Prueba<A> {
        Prueba::con_config(almacen, config())
    }

    pub fn con_config(almacen: A, config: Config) -> Prueba<A> {
        Prueba::con_sellador(almacen, config, SinPrueba)
    }

    /// Como [`Prueba::nueva`], con quien entrega los avisos por correo (D65).
    pub fn con_cartero(almacen: A, cartero: Arc<dyn Cartero>) -> Prueba<A> {
        Prueba::montar(almacen, config(), SinPrueba, |e| e.cartero = Some(cartero))
    }

    /// Como [`Prueba::nueva`], con la entrada con la cuenta de la organización
    /// (D66) en este proveedor.
    pub fn con_oidc(almacen: A, proveedor: Arc<Proveedor>) -> Prueba<A> {
        Prueba::montar(almacen, config(), SinPrueba, |e| e.oidc = Some(proveedor))
    }

    /// Como [`Prueba::nueva`], con otra passkey del miembro en la composición
    /// con la que se constituye el órgano.
    pub fn con_passkey(almacen: A, miembro: &str, passkey: Arc<Passkey>) -> Prueba<A> {
        let mut p = Prueba::nueva(almacen);
        p.cliente.con_passkey_en_la_composicion(miembro, passkey);
        p
    }
}

impl<A: Almacen + Clone + 'static> Prueba<A> {
    /// La misma instancia, reiniciada con otras claves (D43): el mismo
    /// almacén, el mismo reloj y los mismos miembros con sus recibos, sin
    /// sesiones.
    pub fn reiniciada(&self, claves: Claves) -> Prueba<A> {
        self.reiniciada_con(self.config.clone(), claves)
    }

    /// La misma instancia, reiniciada con otra configuración y otras claves
    /// (D43, D48).
    pub fn reiniciada_con(&self, config: Config, claves: Claves) -> Prueba<A> {
        self.reiniciar(config, claves, None)
    }

    /// La misma instancia, reiniciada con quien entrega los avisos (D65).
    pub fn reiniciada_con_cartero(&self, cartero: Arc<dyn Cartero>) -> Prueba<A> {
        self.reiniciar(self.config.clone(), Claves::solo(super::clave()), Some(cartero))
    }

    fn reiniciar(&self, config: Config, claves: Claves, cartero: Option<Arc<dyn Cartero>>) -> Prueba<A> {
        let mut estado = Estado::con_claves(self.estado.almacen.clone(), config.clone(), claves, SinPrueba);
        estado.cartero = cartero;
        let r = Arc::clone(&self.reloj);
        estado.reloj = Arc::new(move || Ok(r.load(Ordering::SeqCst)));
        let estado = Arc::new(estado);
        let r = Arc::clone(&self.reloj);
        let cliente = self.cliente.hacia(
            config,
            Transporte::Memoria(rutas(Arc::clone(&estado))),
            Arc::new(move || r.load(Ordering::SeqCst)),
        );
        Prueba {
            cliente,
            estado,
            reloj: Arc::clone(&self.reloj),
            t0: self.t0,
        }
    }
}

impl<A: Almacen + 'static, S: Sellador + 'static> Prueba<A, S> {
    pub fn con_sellador(almacen: A, config: Config, sellador: S) -> Prueba<A, S> {
        Prueba::montar(almacen, config, sellador, |_| {})
    }

    /// Con `ajustar` se le pone al estado lo que es opcional: quien entrega los
    /// avisos (D65), el proveedor de identidad (D66).
    fn montar(almacen: A, config: Config, sellador: S, ajustar: impl FnOnce(&mut Estado<A, S>)) -> Prueba<A, S> {
        let t0 = fecha_unix("2026-03-02T09:00:00Z").unwrap();
        let reloj = Arc::new(AtomicI64::new(t0));
        let mut estado = Estado::con_sellador(almacen, config.clone(), super::clave(), sellador);
        ajustar(&mut estado);
        let r = Arc::clone(&reloj);
        estado.reloj = Arc::new(move || Ok(r.load(Ordering::SeqCst)));
        let estado = Arc::new(estado);
        let r = Arc::clone(&reloj);
        let cliente = Cliente::nuevo(
            config,
            Transporte::Memoria(rutas(Arc::clone(&estado))),
            Arc::new(move || r.load(Ordering::SeqCst)),
        );
        Prueba {
            cliente,
            estado,
            reloj,
            t0,
        }
    }

    pub fn a_las(&self, segundos_desde_t0: i64) {
        self.reloj.store(self.t0 + segundos_desde_t0, Ordering::SeqCst);
    }

    /// Abre el asunto por escrito, con tres días de deliberación y dos de
    /// votación desde `t0`: M1 firma la apertura. Antes, si no lo está,
    /// constituye el órgano, con las firmas en días distintos (D33).
    pub async fn abrir(&self) -> (StatusCode, Value) {
        if self.registro_del_organo().await.is_none() {
            self.constituir_antes_de_t0().await;
        }
        self.abrir_con(self.t0 + 3 * DIA, self.t0 + 5 * DIA).await
    }

    /// Constituye el órgano en los tres días antes de `t0`, cada miembro un
    /// día, y deja el reloj donde estaba.
    pub async fn constituir_antes_de_t0(&self) {
        let antes = self.ahora() - self.t0;
        self.a_las(-3 * DIA);
        let acto = self.acto_de_constitucion().await;
        let (codigo, cuerpo) = self
            .al_organo("POST", "constitucion", Some(&json!({ "acto": acto })))
            .await;
        assert_eq!(codigo, StatusCode::OK, "{cuerpo}");
        for (dia, m) in [(-3, "M1"), (-2, "M2"), (-1, "M3")] {
            self.a_las(dia * DIA + HORA);
            let (codigo, cuerpo) = self.firmar_constitucion(m).await;
            assert!(codigo.is_success(), "{m}: {cuerpo}");
        }
        self.a_las(antes);
    }

    pub async fn avanzar(&self) -> usize {
        avanzar_todos(&self.estado).await
    }
}

/// Lo que se espera de un informe del verificador: sin fallos, y solo los
/// avisos de los sellos sin prueba y de ES256 en cuestión (D21). El registro
/// del órgano se da: los pasos 9 y 10 se comprueban.
pub fn sin_fallos(informe: &Informe) {
    assert!(informe.fallos.is_empty(), "fallos: {:#?}", informe.fallos);
    for a in &informe.avisos {
        assert!(
            ((a.starts_with("sello ") || a.starts_with("registro del órgano, sello ")) && a.contains("sin prueba"))
                || a.contains("algoritmo en cuestión"),
            "aviso inesperado: {a}"
        );
    }
    tiene(informe, "paso 9: el censo es la composición del registro del órgano");
    tiene(informe, "paso 10: asunto número 1 del registro del órgano");
}

pub fn tiene(informe: &Informe, texto: &str) {
    assert!(
        informe.ok.iter().any(|o| o.contains(texto)),
        "falta «{texto}»: {:#?}",
        informe.ok
    );
}

/// El procedimiento escrito entero: apertura, propuesta, votación, cierre,
/// acta, sus firmas y los sellos.
pub async fn extremo_a_extremo<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    let (exp, acta) = procedimiento_escrito(&p).await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    // El asunto en el registro del órgano: abierto, y cerrado en el sello del
    // acta visada, cada entrada con su sello (D15).
    tiene(
        &informe,
        "paso 10: el registro del órgano cierra el asunto en su último sello",
    );
    // Un recibo de la instancia por cada acto firmado, y el paso 11 los da
    // por buenos (D17).
    let recibos = p.recibos();
    let actos: Vec<usize> = exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .filter(|(_, e)| e["contenido"].get("acto").is_some())
        .map(|(i, _)| i)
        .collect();
    let lista = recibos["recibos"].as_array().unwrap();
    assert_eq!(lista.len(), actos.len());
    for (k, (recibo, i)) in lista.iter().zip(&actos).enumerate() {
        assert_eq!(recibo["recibo"]["n"], json!(i));
        assert_eq!(recibo["recibo"]["clave"], json!(p.estado.claves.actual().id()));
        tiene(&informe, &format!("paso 11, recibo {k}: entrada {i} ("));
    }
    // Un recibo cambiado no pasa.
    let mut cambiado = recibos.clone();
    cambiado["recibos"][0]["recibo"]["n"] = json!(actos[1]);
    let informe = p.verificar_con_recibos(&exp, Some(&acta), Some(&cambiado)).await;
    assert_eq!(informe.fallos, ["paso 11, recibo 0: la firma no vale"]);

    let registro = p.registro_del_organo().await.unwrap();
    let tipos: Vec<&Value> = registro["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["cabecera"]["tipo"])
        .collect();
    assert_eq!(
        tipos,
        [
            &json!("constitucion"),
            &json!("asunto_abierto"),
            &json!("asunto_cerrado")
        ]
    );
    let fases: Vec<&Value> = registro["sellos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| &s["fase"])
        .collect();
    assert_eq!(fases, tipos);
    assert_eq!(registro["entradas"][1]["contenido"]["numero"], 1);
    assert_eq!(
        registro["entradas"][1]["contenido"]["apertura"],
        json!(hash_entrada(&exp["entradas"][0]["cabecera"]).unwrap())
    );
    assert_eq!(
        registro["entradas"][2]["contenido"]["cabeza"],
        exp["sellos"][3]["cabeza"]
    );
    // La capa no vuelve a escribir en él.
    p.a_las(30 * DIA);
    assert_eq!(p.avanzar().await, 0);
}

/// Un asunto que no se vota, por escrito (D46). Su calendario no lleva
/// `votacion_hasta`, y no admite votos. En `deliberacion_hasta`, la capa
/// escribe el fin sin votación con la última versión y lo sella; después
/// vienen el acta, que dice «se da cuenta», sus firmas, el acta visada y el
/// asunto cerrado en el registro del órgano. Todo pasa el verificador.
pub async fn dar_cuenta_por_escrito<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    p.constituir_antes_de_t0().await;
    let (codigo, cuerpo) = p
        .abrir_de_tipo("dar_cuenta", p.t0 + 3 * DIA, Some(p.t0 + 5 * DIA), None)
        .await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{cuerpo}");
    assert!(cuerpo.to_string().contains("no lleva votacion_hasta"), "{cuerpo}");
    let (codigo, cuerpo) = p.abrir_de_tipo("dar_cuenta", p.t0 + 3 * DIA, None, None).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    p.a_las(5 * 60);
    let (codigo, cuerpo) = p
        .post("propuesta", &json!({ "texto": "Primer borrador del informe." }))
        .await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(DIA);
    let texto = "Informe de la Tesorería sobre las cuentas del primer trimestre (datos inventados).";
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": texto })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // Sus reglas no piden acuse de lectura (D59): el verificador lo rechaza.
    let sha = sha256_hex(texto.as_bytes());
    let v2 = hash_entrada(&p.exportacion().await["entradas"][2]["cabecera"]).unwrap();
    let (codigo, cuerpo) = p
        .acto(
            "enterado",
            "M1",
            json!({ "entrada_version": v2, "version": "v2", "sha256_texto": sha }),
        )
        .await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{cuerpo}");
    assert!(cuerpo.to_string().contains("no pide acuse de lectura"), "{cuerpo}");

    // No admite votos, ni se abre una votación en sesión.
    let (codigo, cuerpo) = p
        .acto(
            "voto",
            "M1",
            json!({ "ronda": 1, "sha256_texto": sha, "opcion": "a_favor" }),
        )
        .await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{cuerpo}");
    assert!(cuerpo.to_string().contains("no se vota"), "{cuerpo}");
    let (codigo, _) = p.post("sesion/cierre", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "sigue por escrito");

    // Antes de deliberacion_hasta, la capa no escribe nada.
    p.a_las(3 * DIA - 60);
    assert_eq!(p.avanzar().await, 0);
    p.a_las(3 * DIA);
    let avance = p.avance().await;
    assert!(avance.avisos.is_empty(), "{avance:?}");
    let exp = p.exportacion().await;
    let fin = exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["cabecera"]["tipo"] == "fin_sin_votacion")
        .unwrap();
    assert_eq!(fin["contenido"]["version"], "v2");
    assert_eq!(fin["contenido"]["sha256_texto"], sha);
    assert!(fin["contenido"].get("convocatoria").is_none());
    let (codigo, _) = p.post("propuesta", &json!({ "texto": "Tarde." })).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "el texto ya no cambia");

    let acta = p.firmar_acta(3 * DIA + HORA).await;
    let texto_acta = String::from_utf8(acta.clone()).unwrap();
    for linea in [
        "Sistema seguido: procedimiento escrito y sin sesión.",
        "Texto del que se da cuenta: versión v2 (entrada 2 del registro)",
        "Votos: no aplica, porque el asunto no se vota.",
        "Quórum: no aplica, porque el asunto no se vota.",
        "Resultado: se da cuenta; el asunto no se vota.",
        "Fecha del último voto: no aplica, porque el asunto no se vota.",
    ] {
        assert!(texto_acta.contains(linea), "falta «{linea}»:\n{texto_acta}");
    }
    assert_eq!(
        p.tipos().await,
        [
            "apertura",
            "version_propuesta",
            "version_propuesta",
            "fin_sin_votacion",
            "acta",
            "firma_acta",
            "firma_acta"
        ]
    );
    assert_eq!(p.fases().await, ["apertura", "fin_sin_votacion", "acta_visada"]);
    let exp = p.exportacion().await;
    assert_eq!(
        exp["entradas"][4]["contenido"]["cierre_cabeza"],
        json!(hash_entrada(&exp["entradas"][3]["cabecera"]).unwrap())
    );
    let informe = p.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    tiene(
        &informe,
        "entrada 3 (fin_sin_votacion): se da cuenta de la versión v2; el asunto termina sin votación",
    );
    p.volcar("dar_cuenta_por_escrito", &exp, &acta).await;
    tiene(&informe, "acta: coincide con el registro y con el sello del cierre");
    tiene(&informe, "acta firmada: levanta, visa");
    tiene(
        &informe,
        "paso 10: el registro del órgano cierra el asunto en su último sello",
    );
    // La capa no vuelve a escribir.
    p.a_las(30 * DIA);
    assert_eq!(p.avanzar().await, 0);
}

/// El acuse de lectura de un asunto que no se vota (D59). Las reglas lo
/// piden en `dar_cuenta`. Cada acuse cita la última versión del texto, una
/// vez por miembro; el fin no lo espera, y después ya no se admite. El acta
/// dice quién firmó el de la versión del fin, quién solo el de una anterior y
/// quién ninguno.
pub async fn acuse_de_lectura<A: Almacen + 'static>(almacen: A) {
    let mut con_acuse = config();
    let org = con_acuse.organos.iter_mut().find(|o| o.id == ORGANO).unwrap();
    let sin = "  dar_cuenta: { se_vota: false }\n";
    assert!(org.yaml.contains(sin));
    org.yaml = org.yaml.replace(sin, "  dar_cuenta: { se_vota: false, acuse: true }\n");
    org.reglas = votaciones_reglas::cargar(&org.yaml).unwrap();
    let p = Prueba::con_config(almacen, con_acuse);
    p.constituir_antes_de_t0().await;
    let (codigo, cuerpo) = p.abrir_de_tipo("dar_cuenta", p.t0 + 3 * DIA, None, None).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // La página sabe que el tipo pide acuse.
    let (codigo, organo) = p.al_organo_como("M2", "GET", "", None).await;
    assert_eq!(codigo, StatusCode::OK, "{organo}");
    assert_eq!(organo["reglas"]["tipos_de_asunto"]["dar_cuenta"]["acuse"], true);
    assert_eq!(organo["reglas"]["tipos_de_asunto"]["acuerdo"]["acuse"], false);

    let acuse = |entrada: &str, version: &str, texto: &str| json!({ "entrada_version": entrada, "version": version, "sha256_texto": sha256_hex(texto.as_bytes()) });
    // Sin una versión del texto, no hay nada que acusar.
    let (codigo, cuerpo) = p.acto("enterado", "M1", acuse(&"00".repeat(32), "v1", "nada")).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "{cuerpo}");

    p.a_las(5 * 60);
    let borrador = "Primer borrador del informe.";
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": borrador })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    let v1 = hash_entrada(&p.exportacion().await["entradas"][1]["cabecera"]).unwrap();

    // M1 y M2 acusan la v1; dos veces la misma, no.
    p.a_las(HORA);
    for miembro in ["M1", "M2"] {
        let (codigo, cuerpo) = p.acto("enterado", miembro, acuse(&v1, "v1", borrador)).await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }
    let (codigo, cuerpo) = p.acto("enterado", "M1", acuse(&v1, "v1", borrador)).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "{cuerpo}");
    assert!(cuerpo.to_string().contains("ya está firmado"), "{cuerpo}");

    // Con la v2, el acuse de la v1 ya no se admite; el de la v2, sí.
    p.a_las(DIA);
    let texto = "Informe de la Tesorería sobre las cuentas del primer trimestre (datos inventados).";
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": texto })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    let v2 = hash_entrada(&p.exportacion().await["entradas"][4]["cabecera"]).unwrap();
    p.a_las(DIA + HORA);
    let (codigo, cuerpo) = p.acto("enterado", "M3", acuse(&v1, "v1", borrador)).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "{cuerpo}");
    assert!(cuerpo.to_string().contains("última versión"), "{cuerpo}");
    // Con otro texto que el de la versión que cita, lo rechaza el verificador.
    let (codigo, cuerpo) = p.acto("enterado", "M1", acuse(&v2, "v2", borrador)).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{cuerpo}");
    assert!(cuerpo.to_string().contains("no es sobre el texto"), "{cuerpo}");
    let (codigo, cuerpo) = p.acto("enterado", "M1", acuse(&v2, "v2", texto)).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // El fin llega en deliberacion_hasta, sin esperar el acuse de M3; después, no se admite.
    p.a_las(3 * DIA);
    let avance = p.avance().await;
    assert!(avance.avisos.is_empty(), "{avance:?}");
    p.a_las(3 * DIA + 10 * 60);
    let (codigo, cuerpo) = p.acto("enterado", "M3", acuse(&v2, "v2", texto)).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{cuerpo}");
    assert!(cuerpo.to_string().contains("ya terminó sin votación"), "{cuerpo}");

    let acta = p.firmar_acta(3 * DIA + HORA).await;
    let texto_acta = String::from_utf8(acta.clone()).unwrap();
    for linea in [
        "Texto del que se da cuenta: versión v2 (entrada 4 del registro)",
        "Acuse de lectura de la versión v2: M1, presidencia. Solo de una versión anterior: M2, secretaria. \
         Sin acuse: M3, tesoreria.",
        "Resultado: se da cuenta; el asunto no se vota.",
    ] {
        assert!(texto_acta.contains(linea), "falta «{linea}»:\n{texto_acta}");
    }
    assert_eq!(
        p.tipos().await,
        [
            "apertura",
            "version_propuesta",
            "enterado",
            "enterado",
            "version_propuesta",
            "enterado",
            "fin_sin_votacion",
            "acta",
            "firma_acta",
            "firma_acta"
        ]
    );
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    tiene(&informe, "entrada 5 (enterado): firma de M1 con webauthn");
    tiene(&informe, "nivel 2: plazos de los acuses de lectura");
    tiene(&informe, "acta firmada: levanta, visa");
    p.volcar("acuse_de_lectura", &exp, &acta).await;
}

/// Un asunto que no se vota pasa a sesión por oposición (D46). En
/// `deliberacion_hasta` la capa ya no lo termina. Quien preside convoca y,
/// desde la hora convocada, lo termina sin votación con la ruta del cierre,
/// diciendo en qué convocatoria. El acta lleva a quienes firmaron su
/// asistencia.
pub async fn dar_cuenta_pasa_a_sesion<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    p.constituir_antes_de_t0().await;
    let (codigo, cuerpo) = p.abrir_de_tipo("dar_cuenta", p.t0 + 3 * DIA, None, None).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(5 * 60);
    let texto = "Informe de la Tesorería sobre las cuentas del primer trimestre (datos inventados).";
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": texto })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // La oposición de M3 lleva el asunto a sesión.
    p.a_las(DIA);
    let (codigo, cuerpo) = p.acto("oposicion", "M3", json!({})).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    assert_eq!(p.fases().await, ["apertura", "fin_procedimiento_escrito"]);
    p.a_las(3 * DIA);
    let avance = p.avance().await;
    assert!(avance.hecho.is_empty() && avance.avisos.is_empty(), "{avance:?}");

    // Sin convocatoria no se termina.
    let (codigo, _) = p.post("sesion/cierre", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::CONFLICT);

    p.a_las(DIA + HORA);
    let (codigo, cuerpo) = p.convocar(4 * DIA + HORA).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // Antes de la hora convocada, el verificador rechaza el fin y no se escribe nada.
    p.a_las(2 * DIA);
    let antes = p.tipos().await;
    let (codigo, cuerpo) = p.post("sesion/cierre", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "antes de la hora: {cuerpo}");
    assert!(cuerpo.to_string().contains("antes de la hora convocada"), "{cuerpo}");
    assert_eq!(p.tipos().await, antes, "no se escribe nada");

    p.a_las(4 * DIA + HORA);
    for miembro in ["M1", "M2"] {
        let (codigo, cuerpo) = p.asistir(miembro).await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }

    // No se abre una votación, y el cierre pide la convocatoria.
    p.a_las(4 * DIA + HORA + 10 * 60);
    let (codigo, cuerpo) = p.post("sesion/votacion", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "{cuerpo}");
    assert!(cuerpo.to_string().contains("no se vota"), "{cuerpo}");
    let (codigo, _) = p.post("sesion/cierre", &json!({})).await;
    assert_eq!(codigo, StatusCode::BAD_REQUEST);
    let (codigo, _) = p.post("sesion/cierre", &json!({ "convocatoria": "tercera" })).await;
    assert_eq!(codigo, StatusCode::BAD_REQUEST);

    p.a_las(4 * DIA + HORA + 20 * 60);
    let (codigo, cuerpo) = p.post("sesion/cierre", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    assert_eq!(cuerpo["cabecera"]["tipo"], "fin_sin_votacion");
    let (codigo, _) = p.post("sesion/cierre", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "ya terminó");

    let acta = p.firmar_acta(4 * DIA + 3 * HORA).await;
    let texto_acta = String::from_utf8(acta.clone()).unwrap();
    for linea in [
        "la oposición lo llevó a sesión",
        "Texto del que se da cuenta: versión v1 (entrada 1 del registro)",
        "Resultado: se da cuenta; el asunto no se vota.",
    ] {
        assert!(texto_acta.contains(linea), "falta «{linea}»:\n{texto_acta}");
    }
    assert_eq!(
        p.tipos().await,
        [
            "apertura",
            "version_propuesta",
            "oposicion",
            "fin_procedimiento_escrito",
            "convocatoria",
            "asistencia",
            "asistencia",
            "fin_sin_votacion",
            "acta",
            "firma_acta",
            "firma_acta"
        ]
    );
    assert_eq!(
        p.fases().await,
        [
            "apertura",
            "fin_procedimiento_escrito",
            "fin_sin_votacion",
            "acta_visada"
        ]
    );
    let exp = p.exportacion().await;
    assert_eq!(exp["entradas"][7]["contenido"]["convocatoria"], "primera");
    let informe = p.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    tiene(&informe, "entrada 7 (fin_sin_votacion): se da cuenta de la versión v1");
    p.volcar("dar_cuenta_pasa_a_sesion", &exp, &acta).await;
    tiene(&informe, "acta firmada: levanta, visa");
}

/// El borrado por plazos (D19, D39): con todos los plazos vencidos, un asunto
/// abierto no se toca.
pub async fn borrado_por_plazos<A: Almacen + 'static>(almacen: A) {
    let mut config = config();
    let plazos = [
        ("deliberacion", "P1D"),
        ("actos", "P1D"),
        ("capa", "P1D"),
        ("libro_de_actas", "sin_limite"),
    ]
    .into_iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    config.conservacion = Conservacion::desde(&plazos).unwrap();
    let p = Prueba::con_config(almacen, config);
    let (codigo, cuerpo) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    // Dos días después de la apertura: vencida, pero el asunto sigue abierto.
    p.a_las(2 * DIA);
    assert_eq!(borrar_vencidos(&p.estado).await, 0);
    assert!(!p.exportacion().await["entradas"][0]["contenido"].is_null());
}

/// Cerrado el asunto, se borran sus contenidos salvo la apertura, el registro
/// del órgano se queda entero, y la cadena sigue verificando con el aviso de
/// lo borrado.
pub async fn borrado_por_plazos_cerrado<A: Almacen + 'static>(almacen: A) {
    let mut config = config();
    let plazos = [
        ("deliberacion", "P1D"),
        ("actos", "P1D"),
        ("capa", "P1D"),
        ("libro_de_actas", "sin_limite"),
    ]
    .into_iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    config.conservacion = Conservacion::desde(&plazos).unwrap();
    let p = Prueba::con_config(almacen, config);
    let (_, acta) = procedimiento_escrito(&p).await;
    let organo_antes = p.registro_del_organo().await.unwrap();
    p.a_las(60 * DIA);
    let entradas = p.exportacion().await["entradas"].as_array().unwrap().len();
    assert_eq!(borrar_vencidos(&p.estado).await, entradas - 1);
    // Queda solo la apertura, sin la que el asunto no se verifica.
    let exp = p.exportacion().await;
    let lista = exp["entradas"].as_array().unwrap();
    assert!(!lista[0]["contenido"].is_null());
    assert!(
        lista[1..]
            .iter()
            .all(|e| e["contenido"].is_null() && e["nonce"].is_null())
    );
    // El registro del órgano se queda entero: lo necesita la composición.
    assert_eq!(p.registro_del_organo().await.unwrap(), organo_antes);
    // La segunda vez no queda nada que borrar.
    assert_eq!(borrar_vencidos(&p.estado).await, 0);
    let informe = p.verificar(&exp, None).await;
    assert!(informe.fallos.is_empty(), "fallos: {:#?}", informe.fallos);
    // Con el contenido de la entrada del acta borrado, el acta ya no se puede
    // cotejar con el registro: el verificador lo avisa y no falla (#28).
    let con_acta = p.verificar(&exp, Some(&acta)).await;
    assert!(con_acta.fallos.is_empty(), "fallos: {:#?}", con_acta.fallos);
    assert!(
        con_acta
            .avisos
            .iter()
            .any(|a| a == votaciones_registro::AVISO_ACTA_BORRADA),
        "avisos: {:#?}",
        con_acta.avisos
    );
    assert!(
        informe.avisos.iter().any(|a| a.contains("borrad")),
        "avisos: {:#?}",
        informe.avisos
    );
}

/// Un órgano sin constituir (D33): no se abre ningún asunto, cite o no un
/// registro del órgano, y no queda nada escrito.
pub async fn organo_sin_constituir<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    // Sin borrador, la instancia no conoce a M1: no puede entrar (D34).
    let (codigo, _) = p.abrir_con(p.t0 + 3 * DIA, p.t0 + 5 * DIA).await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED);
    // Con el borrador, M1 entra, pero el órgano sigue sin constituir.
    let acto = p.acto_de_constitucion().await;
    let (codigo, cuerpo) = p
        .al_organo("POST", "constitucion", Some(&json!({ "acto": acto })))
        .await;
    assert_eq!(codigo, StatusCode::OK, "{cuerpo}");
    let esperado = format!(
        "conflicto: el órgano {ORGANO} no está constituido: antes de abrir un asunto, sus miembros firman la constitución"
    );
    let posicion = json!({ "n": 0, "cabeza": "ab".repeat(32) });
    for cita in [Some(posicion), None] {
        let (codigo, cuerpo) = p.abrir_citando(p.t0 + 3 * DIA, p.t0 + 5 * DIA, cita).await;
        assert_eq!(codigo, StatusCode::CONFLICT, "{cuerpo}");
        assert_eq!(cuerpo["error"], json!(esperado));
    }
    assert_eq!(p.registro_del_organo().await, None);
    let ruta = format!("/v1/organos/{ORGANO}/asuntos/{ASUNTO}/exportacion");
    let (codigo, _) = p.enviar(Some(OPERADOR), "GET", &ruta, None).await;
    assert_eq!(codigo, StatusCode::NOT_FOUND);
}

/// Con el órgano constituido, la apertura tiene que citar su registro en una
/// posición que existe, con su cabeza: si no, no entra (pasos 9 y 10 antes de
/// escribir). La buena entra, y la capa escribe y sella su asunto_abierto.
pub async fn apertura_con_el_registro_del_organo<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    p.constituir_antes_de_t0().await;
    let (d, v) = (p.t0 + 3 * DIA, p.t0 + 5 * DIA);
    for (posicion, fallo) in [
        (
            json!({ "n": 0, "cabeza": "ab".repeat(32) }),
            "paso 9: la cabeza que cita la apertura",
        ),
        (
            json!({ "n": 7, "cabeza": "ab".repeat(32) }),
            "paso 9: la apertura cita una posición",
        ),
    ] {
        let (codigo, cuerpo) = p.abrir_citando(d, v, Some(posicion)).await;
        assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{cuerpo}");
        assert!(
            cuerpo["fallos"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f.as_str().unwrap().starts_with(fallo)),
            "{cuerpo}"
        );
    }
    // Sin citarlo, tampoco: el órgano está constituido.
    let (codigo, cuerpo) = p.abrir_citando(d, v, Some(Value::Null)).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{cuerpo}");
    assert!(
        p.registro_del_organo().await.unwrap()["entradas"]
            .as_array()
            .unwrap()
            .len()
            == 1
    );

    let (codigo, cuerpo) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    let registro = p.registro_del_organo().await.unwrap();
    assert_eq!(registro["entradas"][1]["cabecera"]["tipo"], "asunto_abierto");
    assert_eq!(registro["sellos"][1]["fase"], "asunto_abierto");
    let informe = p.verificar(&p.exportacion().await, None).await;
    sin_fallos(&informe);
    let bytes = serde_json::to_vec(&registro).unwrap();
    let solo = votaciones_registro::verificar_organo(&bytes, &p.config.confianza, Some("secretaria"));
    assert!(solo.fallos.is_empty(), "{:#?}", solo.fallos);
}

/// El procedimiento escrito entero con cualquier sellador. Devuelve la
/// exportación y el acta, ya comprobadas.
pub async fn procedimiento_escrito<A: Almacen + 'static, S: Sellador + 'static>(p: &Prueba<A, S>) -> (Value, Vec<u8>) {
    let (codigo, cuerpo) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    // La capa sella la apertura en cuanto entra.
    let exp = p.exportacion().await;
    assert_eq!(exp["sellos"][0]["fase"], "apertura");

    p.a_las(5 * 60);
    let texto = "Se acuerda comprar seis sillas para la sala de reuniones, por un máximo de 600 euros.";
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": texto })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // Antes de que termine la deliberación, la capa no hace nada.
    p.a_las(DIA);
    assert_eq!(p.avanzar().await, 0);
    let (codigo, _) = p.votar_sin_votacion().await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY);

    // En deliberacion_hasta abre la votación sobre la última versión y la sella.
    p.a_las(3 * DIA);
    assert_eq!(p.avanzar().await, 2);
    assert_eq!(p.avanzar().await, 0, "avanzar dos veces no escribe dos veces");
    let exp = p.exportacion().await;
    let votacion = &exp["entradas"][2]["contenido"];
    assert_eq!(votacion["ronda"], 1);
    assert_eq!(votacion["version"], "v1");
    assert_eq!(votacion["sha256_texto"], sha256_hex(texto.as_bytes()));
    assert_eq!(votacion["hasta"], fecha_rfc3339(p.t0 + 5 * DIA).unwrap());

    for (miembro, opcion, cuando) in [
        ("M1", "a_favor", 3 * DIA + 2 * HORA),
        ("M2", "a_favor", 4 * DIA),
        ("M3", "en_contra", 4 * DIA + 5 * HORA),
    ] {
        p.a_las(cuando);
        let (codigo, cuerpo) = p.votar(miembro, opcion).await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }

    // Todavía no hay acta.
    let (codigo, _) = p.acta().await;
    assert_eq!(codigo, StatusCode::NOT_FOUND);

    // En votacion_hasta: el cierre con el resultado del motor, su sello y el acta.
    p.a_las(5 * DIA);
    assert_eq!(p.avanzar().await, 3);
    assert_eq!(p.avanzar().await, 0);
    let exp = p.exportacion().await;
    let cierre = &exp["entradas"][6]["contenido"];
    assert_eq!(exp["entradas"][6]["cabecera"]["tipo"], "cierre");
    assert_eq!(
        cierre["recuento"],
        json!({ "a_favor": 2, "en_contra": 1, "abstencion": 0 })
    );
    assert_eq!(cierre["resultado"], "adoptado");

    // Un voto después del cierre no entra.
    p.a_las(5 * DIA + HORA);
    let (codigo, _) = p.votar("M3", "a_favor").await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY);

    let (codigo, acta) = p.acta().await;
    assert_eq!(codigo, StatusCode::OK);
    let texto_acta = String::from_utf8(acta.clone()).unwrap();
    assert!(texto_acta.contains("M3, tesoreria: en contra"), "{texto_acta}");
    assert!(texto_acta.contains("Resultado: acuerdo adoptado"), "{texto_acta}");
    let sha_acta = sha256_hex(&acta);

    // Solo firma con cada papel el cargo que piden las reglas (R9): M3, de la
    // tesorería, y M1, de la presidencia, no levantan el acta, y M2, de la
    // secretaría, no la visa. La instancia lo rechaza sin escribir nada.
    p.a_las(5 * DIA + HORA + 30 * 60);
    let antes = p.exportacion().await["entradas"].as_array().unwrap().len();
    for (miembro, papel, pedido) in [
        ("M3", "levanta", "secretaria"),
        ("M1", "levanta", "secretaria"),
        ("M2", "visa", "presidencia"),
    ] {
        let (codigo, cuerpo) = p
            .acto(
                "firma_acta",
                miembro,
                json!({ "sha256_acta": sha_acta, "papel": papel }),
            )
            .await;
        assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{miembro}: {cuerpo}");
        let fallo =
            format!("{miembro} firma el acta como quien la {papel} sin el cargo que piden las reglas («{pedido}»)");
        assert!(cuerpo.to_string().contains(&fallo), "{cuerpo}");
    }
    assert_eq!(p.exportacion().await["entradas"].as_array().unwrap().len(), antes);

    // Quien levanta y quien visa firman el acta; con la segunda firma, la
    // capa sella el acta visada.
    for (miembro, papel, cuando) in [
        ("M2", "levanta", 5 * DIA + 2 * HORA),
        ("M1", "visa", 5 * DIA + 3 * HORA),
    ] {
        p.a_las(cuando);
        let (codigo, cuerpo) = p
            .acto(
                "firma_acta",
                miembro,
                json!({ "sha256_acta": sha_acta, "papel": papel }),
            )
            .await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }

    let exp = p.exportacion().await;
    assert_eq!(
        p.tipos().await,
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
    let fases: Vec<&str> = exp["sellos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["fase"].as_str().unwrap())
        .collect();
    assert_eq!(fases, ["apertura", "apertura_votacion", "cierre", "acta_visada"]);

    let informe = p.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    tiene(
        &informe,
        "cierre 6: nivel 2: el resultado «adoptado» es el que dan las reglas",
    );
    tiene(&informe, "acta: coincide con el registro y con el sello del cierre");
    tiene(&informe, "acta firmada: levanta, visa");
    tiene(&informe, "sello acta_visada");
    tiene(&informe, "nivel 2: plazos del procedimiento escrito");
    // La tarea de avance encuentra el asunto.
    assert_eq!(p.estado.almacen.asuntos(ORGANO).await.unwrap(), [ASUNTO]);
    // El acta dice si hay votantes invitados solo si las reglas los admiten (D72).
    let organo = p.config.organos.iter().find(|o| o.id == ORGANO).unwrap();
    let texto = String::from_utf8_lossy(&acta);
    let linea = "\nVotantes invitados, que no son miembros del órgano: ninguno.\n";
    assert_eq!(texto.contains(linea), organo.reglas.invitados.is_some(), "{texto}");
    assert!(!texto.contains("votante invitado"), "{texto}");
    (exp, acta)
}

/// Una passkey EdDSA (Ed25519, D53): M2 constituye el órgano, vota y levanta
/// el acta con ella. La instancia la acepta, porque su configuración lleva
/// EdDSA, y el verificador da el asunto por bueno con su aviso (D21).
pub async fn passkey_eddsa<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_passkey(almacen, "M2", Arc::new(Passkey::ed25519()));
    assert!(p.config.algoritmos.iter().any(|a| a == "EdDSA"));
    let (exp, acta) = procedimiento_escrito(&p).await;
    let censo = exp["entradas"][0]["contenido"]["acto"]["censo"].as_array().unwrap();
    let m2 = censo.iter().find(|m| m["miembro"] == "M2").unwrap();
    assert_eq!(m2["credenciales"][0]["alg"], "EdDSA");
    let informe = p.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    tiene(
        &informe,
        "registro del órgano, entrada 0 (constitucion): firma de M2 con webauthn",
    );
    tiene(&informe, "entrada 4 (voto): firma de M2 con webauthn");
    assert!(
        informe
            .avisos
            .iter()
            .any(|a| a.contains("de M2 con EdDSA: algoritmo en cuestión")),
        "{:#?}",
        informe.avisos
    );
}

/// El libro de actas (R15, R16, D47). El acta visada entra en el libro de su
/// órgano con sus pruebas. Lo leen quien opera, los miembros del órgano y los
/// de un órgano lector constituido; el borrador de ese órgano no da permiso.
/// Borrado el asunto por sus plazos, el acta se sigue sirviendo desde el
/// libro, hasta que vence el plazo del libro.
pub async fn libro_de_actas<A: Almacen + 'static>(almacen: A) {
    const ASAMBLEA: &str = "asamblea_de_prueba";
    let mut config = config();
    for o in &mut config.organos {
        if o.id == ORGANO {
            o.reglas.acta.lectores = vec![ASAMBLEA.into()];
        }
    }
    let plazos = [
        ("deliberacion", "P1D"),
        ("actos", "P1D"),
        ("capa", "P1D"),
        ("libro_de_actas", "P52W"),
    ]
    .into_iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    config.conservacion = Conservacion::desde(&plazos).unwrap();
    let p = Prueba::con_config(almacen, config);
    let ruta_libro = format!("/v1/organos/{ORGANO}/libro");

    // Antes de ningún acta, el libro está vacío.
    let (codigo, libro) = p.al_organo("GET", "libro", None).await;
    assert_eq!(codigo, StatusCode::OK, "{libro}");
    assert_eq!(
        libro,
        json!({ "formato": "votaciones/v1/libro", "organo": ORGANO, "actas": [] })
    );

    let (exp, acta) = procedimiento_escrito(&p).await;
    let (codigo, libro) = p.al_organo("GET", "libro", None).await;
    assert_eq!(codigo, StatusCode::OK, "{libro}");
    let actas = libro["actas"].as_array().unwrap();
    assert_eq!(actas.len(), 1, "{libro}");
    let a = &actas[0];
    assert_eq!(a["asunto"], ASUNTO);
    assert_eq!(a["tipo_de_asunto"], "acuerdo");
    assert!(a["titulo"].is_string());
    assert_eq!(a["acta"].as_str().unwrap().as_bytes(), acta.as_slice());
    // Su SHA-256 es el de la entrada `acta`, y la entrada va tal cual.
    let entrada_acta = exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .rfind(|e| e["cabecera"]["tipo"] == "acta")
        .unwrap();
    assert_eq!(a["sha256_acta"], entrada_acta["contenido"]["sha256_acta"]);
    assert_eq!(a["sha256_acta"], sha256_hex(&acta));
    assert_eq!(&a["entradas"][0], entrada_acta);
    let tipos: Vec<&str> = a["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["cabecera"]["tipo"].as_str().unwrap())
        .collect();
    assert_eq!(tipos, ["acta", "firma_acta", "firma_acta"]);
    assert_eq!(fases(a), ["cierre", "acta_visada"]);
    assert_eq!(a["fecha"], a["sellos"][1]["fecha"]);

    // Un miembro del órgano lo lee; sin sesión, no.
    let (codigo, _) = p.al_organo_como("M3", "GET", "libro", None).await;
    assert_eq!(codigo, StatusCode::OK);
    let (codigo, _, _) = p.pedir_con(None, None, "GET", &ruta_libro, None).await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED);

    // La asamblea, lectora: con su borrador, A1 entra pero no lee el libro;
    // con la asamblea constituida, sí.
    let a1 = Arc::new(Passkey::nueva());
    p.usar_passkey("A1", Arc::clone(&a1));
    let (codigo, info) = p
        .enviar(Some(OPERADOR), "GET", &format!("/v1/organos/{ASAMBLEA}"), None)
        .await;
    assert_eq!(codigo, StatusCode::OK, "{info}");
    let constitucion = json!({
        "formato": "votaciones/v1/acto",
        "organo": ASAMBLEA, "asunto": null, "tipo": "constitucion",
        "fecha": p.fecha(),
        "instancia": info["instancia"],
        "composicion": [{ "miembro": "A1", "cargo": "secretaria", "voto": true, "credenciales": [a1.credencial()] }],
        "clave_instancia": info["clave_instancia"],
    });
    let ruta_asamblea = format!("/v1/organos/{ASAMBLEA}/constitucion");
    let (codigo, cuerpo) = p
        .enviar(
            Some(OPERADOR),
            "POST",
            &ruta_asamblea,
            Some(&json!({ "acto": constitucion })),
        )
        .await;
    assert_eq!(codigo, StatusCode::OK, "{cuerpo}");
    let (codigo, _) = p.enviar(Some("A1"), "GET", &ruta_libro, None).await;
    assert_eq!(
        codigo,
        StatusCode::FORBIDDEN,
        "el borrador de la asamblea no da permiso"
    );
    // La sesión dice qué libros lee: con el borrador, solo el de la asamblea.
    let (codigo, sesion) = p.enviar(Some("A1"), "GET", "/v1/sesion", None).await;
    assert_eq!(codigo, StatusCode::OK, "{sesion}");
    assert_eq!(sesion["libros"], json!([ASAMBLEA]));
    let instancia = &p.config.instancia;
    let firma = a1.firmar(&constitucion, &instancia.origen, &instancia.rp_id);
    let (codigo, cuerpo) = p
        .enviar(
            Some("A1"),
            "POST",
            &format!("{ruta_asamblea}/firmas"),
            Some(&json!({ "miembro": "A1", "firma": firma })),
        )
        .await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    let (codigo, desde_la_asamblea) = p.enviar(Some("A1"), "GET", &ruta_libro, None).await;
    assert_eq!(codigo, StatusCode::OK, "{desde_la_asamblea}");
    assert_eq!(desde_la_asamblea, libro);
    // Con la asamblea constituida, la sesión de A1 da también el libro del
    // órgano, que la nombra entre sus lectores; la de M3, solo el suyo.
    let (_, sesion) = p.enviar(Some("A1"), "GET", "/v1/sesion", None).await;
    let mut libros: Vec<&str> = sesion["libros"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap())
        .collect();
    libros.sort_unstable();
    assert_eq!(libros, [ASAMBLEA, ORGANO]);
    let (_, sesion) = p.enviar(Some("M3"), "GET", "/v1/sesion", None).await;
    assert_eq!(sesion["libros"], json!([ORGANO]));
    // Pero A1 no lee el asunto: el libro no abre el registro.
    let (codigo, _) = p
        .enviar(
            Some("A1"),
            "GET",
            &format!("/v1/organos/{ORGANO}/asuntos/{ASUNTO}/exportacion"),
            None,
        )
        .await;
    assert_eq!(codigo, StatusCode::FORBIDDEN);

    // El libro en HTML: sin scripts ni conexiones, con el acta escapada.
    let cookie = p.entrar(OPERADOR).await.unwrap();
    let (codigo, cabeceras, cuerpo) = p
        .pedir_con_cabeceras(
            axum::http::Request::get(format!("{ruta_libro}.html"))
                .header(
                    axum::http::header::COOKIE,
                    format!("{}={cookie}", votaciones_servidor::sesion::COOKIE),
                )
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(codigo, StatusCode::OK);
    assert_eq!(cabeceras["content-type"], "text/html; charset=utf-8");
    let csp = cabeceras["content-security-policy"].to_str().unwrap();
    assert!(csp.starts_with("default-src 'none'; style-src 'sha256-"), "{csp}");
    let html = String::from_utf8(cuerpo).unwrap();
    assert!(html.contains(a["sha256_acta"].as_str().unwrap()));
    assert!(!html.contains("<script"));
    // Lleva el estilo común (D64), sin nada de fuera, y la CSP admite justo el
    // estilo que se sirve.
    let estilo = html.split_once("<style>").unwrap().1.split_once("</style>").unwrap().0;
    assert!(estilo.starts_with(include_str!("../../../../interfaz/estilo.css")));
    assert!(!estilo.contains("url(") && !estilo.contains("@import"));
    let resumen = de_hex(&sha256_hex(estilo.as_bytes())).unwrap();
    assert!(
        csp.contains(&format!("style-src 'sha256-{}'", STANDARD.encode(resumen))),
        "{csp}"
    );
    assert!(html.contains("1 acta visada."), "una sola, en singular");
    let html_raro = votaciones_servidor::libro::html(&json!({
        "organo": ORGANO,
        "actas": [{ "asunto": "<b>A</b>", "titulo": "\"x\" & 'y'", "acta": "<script>alert(1)</script>" }],
    }));
    assert!(html_raro.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html_raro.contains("&lt;b&gt;A&lt;/b&gt;: &quot;x&quot; &amp; &#39;y&#39;"));
    assert!(!html_raro.contains("<script>") && !html_raro.contains("<b>"));

    // Borrado el contenido del asunto, el acta sale del libro, cotejada con
    // la cabecera de su entrada.
    p.a_las(60 * DIA);
    let entradas = exp["entradas"].as_array().unwrap().len();
    assert_eq!(borrar_vencidos(&p.estado).await, entradas - 1);
    assert!(p.exportacion().await["entradas"][9]["contenido"].is_null());
    assert_eq!(p.avanzar().await, 0, "el acta ya está en el libro");
    let (codigo, desde_el_libro) = p.acta().await;
    assert_eq!(codigo, StatusCode::OK);
    assert_eq!(desde_el_libro, acta);
    let (_, sigue) = p.al_organo("GET", "libro", None).await;
    assert_eq!(sigue, libro);

    // Vencido el plazo del libro, el acta sale de él y no vuelve.
    p.a_las(60 * DIA + 52 * 7 * DIA);
    assert_eq!(borrar_vencidos(&p.estado).await, 1);
    assert_eq!(p.avanzar().await, 0);
    let (_, vacio) = p.al_organo("GET", "libro", None).await;
    assert_eq!(vacio["actas"], json!([]));
    let (codigo, _) = p.acta().await;
    assert_eq!(codigo, StatusCode::NOT_FOUND);
}

/// Con el plazo del libro más corto que el del asunto, el acta sale del libro
/// a su plazo y la capa no la vuelve a meter, aunque el asunto la conserve.
pub async fn libro_de_actas_con_plazo_corto<A: Almacen + 'static>(almacen: A) {
    let mut config = config();
    let plazos = [
        ("deliberacion", "sin_limite"),
        ("actos", "sin_limite"),
        ("capa", "sin_limite"),
        ("libro_de_actas", "P1D"),
    ]
    .into_iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    config.conservacion = Conservacion::desde(&plazos).unwrap();
    let p = Prueba::con_config(almacen, config);
    let (_, acta) = procedimiento_escrito(&p).await;
    let (_, libro) = p.al_organo("GET", "libro", None).await;
    assert_eq!(libro["actas"].as_array().unwrap().len(), 1);
    p.a_las(60 * DIA);
    assert_eq!(borrar_vencidos(&p.estado).await, 1);
    assert_eq!(p.avanzar().await, 0, "el acta vencida no vuelve al libro");
    let (_, libro) = p.al_organo("GET", "libro", None).await;
    assert_eq!(libro["actas"], json!([]));
    // El asunto conserva su acta: se sigue sirviendo desde el registro.
    let (codigo, del_registro) = p.acta().await;
    assert_eq!(codigo, StatusCode::OK);
    assert_eq!(del_registro, acta);
}

/// Un empate manda repetir: la capa cierra la ronda 1 y abre la 2 con el
/// plazo mínimo de votación de las reglas.
pub async fn empate_repite_la_votacion<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    p.a_las(HORA);
    let (codigo, _) = p.post("propuesta", &json!({ "texto": "Propuesta de prueba." })).await;
    assert_eq!(codigo, StatusCode::CREATED);
    p.a_las(3 * DIA);
    p.avanzar().await;
    for (miembro, opcion) in [("M1", "a_favor"), ("M2", "en_contra"), ("M3", "abstencion")] {
        p.a_las(4 * DIA);
        assert_eq!(p.votar(miembro, opcion).await.0, StatusCode::CREATED);
    }
    p.a_las(5 * DIA);
    // El cierre que manda repetir, su sello, la apertura de la ronda 2 y su sello.
    assert_eq!(p.avanzar().await, 4);
    let exp = p.exportacion().await;
    let entradas = exp["entradas"].as_array().unwrap();
    let cierre = entradas.iter().find(|e| e["cabecera"]["tipo"] == "cierre").unwrap();
    assert_eq!(cierre["contenido"]["resultado"], "repetir");
    let ronda2 = entradas.last().unwrap();
    assert_eq!(ronda2["cabecera"]["tipo"], "apertura_votacion");
    assert_eq!(ronda2["contenido"]["ronda"], 2);
    assert_eq!(ronda2["contenido"]["hasta"], fecha_rfc3339(p.t0 + 7 * DIA).unwrap());
    sin_fallos(&p.verificar(&exp, None).await);
}

/// Un procedimiento escrito sin quórum con unas reglas que lo repiten una vez
/// (D61, R3): la API da `si_no_hay_quorum` a la página, el primer cierre
/// manda repetir con el quórum sin cumplir, la ronda 2 dura la votación
/// mínima y, sin quórum otra vez, el asunto termina sin acuerdo y con acta.
/// Todo verifica.
pub async fn sin_quorum_repite_la_votacion<A: Almacen + 'static>(almacen: A) {
    let mut repite = config();
    let org = repite.organos.iter_mut().find(|o| o.id == ORGANO).unwrap();
    let plazos = "    plazos_minimos:\n      deliberacion: P3D\n      votacion: P2D\n";
    assert!(org.yaml.contains(plazos));
    org.yaml = org.yaml.replace(
        plazos,
        &format!("{plazos}    si_no_hay_quorum: {{ repetir: {{ veces: 1 }} }}\n"),
    );
    org.reglas = votaciones_reglas::cargar(&org.yaml).unwrap();
    let p = Prueba::con_config(almacen, repite);
    let (codigo, cuerpo) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // La página que firma sabe que una ronda sin quórum se repite.
    let (codigo, organo) = p.al_organo_como("M1", "GET", "", None).await;
    assert_eq!(codigo, StatusCode::OK, "{organo}");
    assert_eq!(
        organo["reglas"]["procedimiento_escrito"]["si_no_hay_quorum"],
        json!({ "repetir": { "veces": 1 } })
    );
    let (codigo, del_asunto) = p
        .al_organo_como("M1", "GET", &format!("asuntos/{ASUNTO}/reglas"), None)
        .await;
    assert_eq!(codigo, StatusCode::OK, "{del_asunto}");
    assert_eq!(
        del_asunto["reglas"]["procedimiento_escrito"],
        organo["reglas"]["procedimiento_escrito"]
    );

    p.a_las(HORA);
    let (codigo, _) = p.post("propuesta", &json!({ "texto": "Propuesta de prueba." })).await;
    assert_eq!(codigo, StatusCode::CREATED);
    p.a_las(3 * DIA);
    p.avanzar().await;
    // Vota uno de tres: el quórum pide más de la mitad.
    p.a_las(4 * DIA);
    assert_eq!(p.votar("M1", "a_favor").await.0, StatusCode::CREATED);
    p.a_las(5 * DIA);
    // El cierre que manda repetir, su sello, la apertura de la ronda 2 y su sello.
    assert_eq!(p.avanzar().await, 4);
    let exp = p.exportacion().await;
    let entradas = exp["entradas"].as_array().unwrap();
    let cierre = entradas.iter().find(|e| e["cabecera"]["tipo"] == "cierre").unwrap();
    assert_eq!(cierre["contenido"]["resultado"], "repetir");
    assert_eq!(cierre["contenido"]["quorum"]["cumple"], false);
    let ronda2 = entradas.last().unwrap();
    assert_eq!(ronda2["cabecera"]["tipo"], "apertura_votacion");
    assert_eq!(ronda2["contenido"]["ronda"], 2);
    assert_eq!(ronda2["contenido"]["hasta"], fecha_rfc3339(p.t0 + 7 * DIA).unwrap());

    // En la ronda 2 vota otro, y tampoco hay quórum: ya no se repite.
    p.a_las(6 * DIA);
    assert_eq!(p.votar("M3", "en_contra").await.0, StatusCode::CREATED);
    p.a_las(7 * DIA);
    p.avanzar().await;
    let exp = p.exportacion().await;
    let cierres: Vec<&Value> = exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["cabecera"]["tipo"] == "cierre")
        .collect();
    assert_eq!(cierres.len(), 2);
    assert_eq!(cierres[1]["contenido"]["ronda"], 2);
    assert_eq!(cierres[1]["contenido"]["resultado"], "sin_quorum");

    let acta = p.firmar_acta(7 * DIA + 2 * HORA).await;
    let texto_acta = String::from_utf8(acta.clone()).unwrap();
    assert!(
        texto_acta.contains("sin quórum, no hay acuerdo"),
        "el acta no dice el resultado:\n{texto_acta}"
    );
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    tiene(&informe, "nivel 2: el resultado «repetir» es el que dan las reglas");
    tiene(&informe, "nivel 2: el resultado «sin_quorum» es el que dan las reglas");
    tiene(&informe, "acta firmada: levanta, visa");
    p.volcar("sin_quorum_repite_la_votacion", &exp, &acta).await;
}

impl<A: Almacen + 'static, S: Sellador + 'static> Prueba<A, S> {
    /// Un voto cuando todavía no hay ninguna votación abierta.
    async fn votar_sin_votacion(&self) -> (StatusCode, Value) {
        self.acto(
            "voto",
            "M1",
            json!({ "ronda": 1, "sha256_texto": sha256_hex(b"x"), "opcion": "a_favor" }),
        )
        .await
    }
}

/// La capa avanza cada cierto tiempo, así que abre la votación un poco
/// después de `deliberacion_hasta`. El plazo de votación no baja del mínimo
/// de las reglas: termina en `votacion_hasta` o, si es más tarde, al cumplirse
/// ese mínimo desde la apertura.
pub async fn la_votacion_abre_tarde<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    p.a_las(HORA);
    assert_eq!(
        p.post("propuesta", &json!({ "texto": "Propuesta de prueba." })).await.0,
        StatusCode::CREATED
    );
    p.a_las(3 * DIA + 30);
    let escritos = p.avanzar().await;
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, None).await;
    assert_eq!(escritos, 2, "{:#?}", informe.fallos);
    sin_fallos(&informe);
    let votacion = exp["entradas"].as_array().unwrap().last().unwrap();
    assert_eq!(
        votacion["contenido"]["hasta"],
        fecha_rfc3339(p.t0 + 5 * DIA + 30).unwrap()
    );
}

/// Si el calendario da menos deliberación que el mínimo de las reglas, desde
/// la fecha de la apertura en el registro, la capa espera a ese mínimo.
pub async fn la_deliberacion_dura_el_minimo<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    // La apertura llega una hora después de la fecha con la que se calculó su calendario.
    p.a_las(HORA);
    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    p.a_las(2 * HORA);
    assert_eq!(
        p.post("propuesta", &json!({ "texto": "Propuesta de prueba." })).await.0,
        StatusCode::CREATED
    );
    p.a_las(3 * DIA);
    assert_eq!(p.avanzar().await, 0);
    p.a_las(3 * DIA + HORA);
    assert_eq!(p.avanzar().await, 2);
    sin_fallos(&p.verificar(&p.exportacion().await, None).await);
}

impl<A: Almacen + 'static, S: Sellador + 'static> Prueba<A, S> {
    /// El hash de la cabecera de la última entrada de un tipo.
    async fn hash_de_la_ultima(&self, tipo: &str) -> String {
        let exp = self.exportacion().await;
        let e = exp["entradas"]
            .as_array()
            .unwrap()
            .iter()
            .rfind(|e| e["cabecera"]["tipo"] == tipo)
            .unwrap()
            .clone();
        hash_entrada(&e["cabecera"]).unwrap()
    }

    /// M1, que preside, convoca la sesión telemática para `primera`.
    pub async fn convocar(&self, primera: i64) -> (StatusCode, Value) {
        self.acto(
            "convocatoria",
            "M1",
            json!({
                "forma": "telematica",
                "primera": fecha_rfc3339(self.t0 + primera).unwrap(),
                "canales": ["plataforma", "correo_electronico"],
            }),
        )
        .await
    }

    /// Un miembro firma su asistencia a la última convocatoria.
    async fn asistir(&self, miembro: &str) -> (StatusCode, Value) {
        let convocatoria = self.hash_de_la_ultima("convocatoria").await;
        self.acto("asistencia", miembro, json!({ "convocatoria": convocatoria }))
            .await
    }

    /// Las fases de los sellos, en orden.
    async fn fases(&self) -> Vec<String> {
        fases(&self.exportacion().await)
    }

    /// Lo que la capa escribe y avisa ahora, sin pasar por la API.
    async fn avance(&self) -> votaciones_servidor::Avance {
        let ahora = self.reloj.load(Ordering::SeqCst);
        avanzar(
            &self.estado.almacen,
            &self.estado.config,
            &SinPrueba,
            ORGANO,
            ASUNTO,
            ahora,
        )
        .await
        .unwrap()
    }

    /// Si se pide con `VOTACIONES_PRUEBA_SALIDA`, deja en `<salida>/<nombre>/`
    /// la exportación, el acta, el registro del órgano y los recibos, para
    /// pasarlos por `votaciones-verificar` o por el script de referencia.
    pub async fn volcar(&self, nombre: &str, exportacion: &Value, acta: &[u8]) {
        let Some(salida) = std::env::var_os("VOTACIONES_PRUEBA_SALIDA") else {
            return;
        };
        let dir = std::path::PathBuf::from(salida).join(nombre);
        std::fs::create_dir_all(&dir).unwrap();
        let organo = self.registro_del_organo().await.unwrap();
        for (fichero, valor) in [
            ("exportacion.json", exportacion),
            ("organo.json", &organo),
            ("recibos.json", &self.recibos()),
        ] {
            std::fs::write(dir.join(fichero), serde_json::to_vec_pretty(valor).unwrap()).unwrap();
        }
        std::fs::write(dir.join("acta.txt"), acta).unwrap();
    }

    /// Quien levanta el acta y quien la visa la firman.
    pub async fn firmar_acta(&self, desde: i64) -> Vec<u8> {
        let (codigo, acta) = self.acta().await;
        assert_eq!(codigo, StatusCode::OK);
        for (miembro, papel, cuando) in [("M2", "levanta", desde), ("M1", "visa", desde + HORA)] {
            self.a_las(cuando);
            self.firmar_acta_como(miembro, papel, &acta).await;
        }
        acta
    }
}

/// El caso de v2: una oposición antes de abrir la votación termina el
/// procedimiento escrito y lleva el asunto a sesión. Quien preside convoca,
/// los asistentes firman, quien preside abre y cierra la votación, y la capa
/// escribe el acta y la sella cuando está firmada.
pub async fn oposicion_pasa_a_sesion<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    p.a_las(5 * 60);
    let texto = "Se acuerda contratar un servicio de alojamiento web por un máximo de 15 euros al mes.";
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": texto })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // En procedimiento escrito no se abre ni se cierra la votación a mano.
    let (codigo, _) = p.post("sesion/votacion", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::CONFLICT);
    let (codigo, _) = p.post("sesion/cierre", &json!({})).await;
    assert_eq!(codigo, StatusCode::CONFLICT);

    // La oposición de M3 basta (mínimo 1): la capa escribe el fin y lo sella
    // en cuanto entra.
    p.a_las(DIA);
    let (codigo, cuerpo) = p.acto("oposicion", "M3", json!({})).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    let exp = p.exportacion().await;
    let fin = &exp["entradas"][3];
    assert_eq!(fin["cabecera"]["tipo"], "fin_procedimiento_escrito");
    assert_eq!(fin["contenido"]["efecto"], "pasa_a_sesion");
    assert_eq!(
        fin["contenido"]["oposiciones"],
        json!([hash_entrada(&exp["entradas"][2]["cabecera"]).unwrap()])
    );
    assert_eq!(p.fases().await, ["apertura", "fin_procedimiento_escrito"]);

    // En deliberacion_hasta, la capa ya no abre la votación.
    p.a_las(3 * DIA);
    let avance = p.avance().await;
    assert!(avance.hecho.is_empty() && avance.avisos.is_empty(), "{avance:?}");

    // Sin convocatoria, quien preside no puede abrir la votación.
    let (codigo, _) = p.post("sesion/votacion", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::CONFLICT);

    // M1 convoca con 72 horas de antelación; M1 y M2 asisten.
    p.a_las(DIA + HORA);
    let (codigo, cuerpo) = p.convocar(4 * DIA + HORA).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(4 * DIA + HORA);
    for miembro in ["M1", "M2"] {
        let (codigo, cuerpo) = p.asistir(miembro).await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }

    // La convocatoria tiene que ser primera o segunda, y esta no tiene segunda.
    p.a_las(4 * DIA + HORA + 10 * 60);
    let (codigo, _) = p.post("sesion/votacion", &json!({ "convocatoria": "tercera" })).await;
    assert_eq!(codigo, StatusCode::BAD_REQUEST);
    let (codigo, _) = p.post("sesion/votacion", &json!({})).await;
    assert_eq!(codigo, StatusCode::BAD_REQUEST);
    let (codigo, _) = p.post("sesion/votacion", &json!({ "convocatoria": "segunda" })).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY);
    let (codigo, _) = p.post("sesion/cierre", &json!({})).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "no hay ninguna ronda abierta");

    // Quien preside abre la votación en primera convocatoria.
    let (codigo, cuerpo) = p.post("sesion/votacion", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    let (codigo, _) = p.post("sesion/votacion", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "la ronda ya está abierta");
    let exp = p.exportacion().await;
    let votacion = &exp["entradas"].as_array().unwrap().last().unwrap()["contenido"];
    assert_eq!(votacion["ronda"], 1);
    assert_eq!(votacion["convocatoria"], "primera");
    assert_eq!(votacion["sha256_texto"], sha256_hex(texto.as_bytes()));
    assert!(votacion.get("hasta").is_none());

    for (miembro, minutos) in [("M1", 15), ("M2", 16)] {
        p.a_las(4 * DIA + HORA + minutos * 60);
        let (codigo, cuerpo) = p.votar(miembro, "a_favor").await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }

    // La capa no cierra sola una votación en sesión.
    p.a_las(6 * DIA);
    assert_eq!(p.avanzar().await, 0);

    // Quien preside la cierra: el cierre del núcleo, su sello y el acta.
    p.a_las(4 * DIA + HORA + 30 * 60);
    let (codigo, cuerpo) = p.post("sesion/cierre", &json!({})).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    assert_eq!(cuerpo["cabecera"]["tipo"], "cierre");
    let exp = p.exportacion().await;
    let cierre = exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["cabecera"]["tipo"] == "cierre")
        .unwrap()["contenido"]
        .clone();
    assert_eq!(
        cierre["recuento"],
        json!({ "a_favor": 2, "en_contra": 0, "abstencion": 0 })
    );
    assert_eq!(cierre["quorum"], json!({ "base": 3, "asistentes": 2, "cumple": true }));
    assert_eq!(cierre["resultado"], "adoptado");
    let (codigo, _) = p.post("sesion/cierre", &json!({})).await;
    assert_eq!(codigo, StatusCode::CONFLICT);
    let (codigo, _) = p.post("sesion/votacion", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "ya hay un cierre con resultado");

    let acta = p.firmar_acta(4 * DIA + 3 * HORA).await;
    let texto_acta = String::from_utf8(acta.clone()).unwrap();
    assert!(texto_acta.contains("la oposición lo llevó a sesión"), "{texto_acta}");

    assert_eq!(
        p.tipos().await,
        [
            "apertura",
            "version_propuesta",
            "oposicion",
            "fin_procedimiento_escrito",
            "convocatoria",
            "asistencia",
            "asistencia",
            "apertura_votacion",
            "voto",
            "voto",
            "cierre",
            "acta",
            "firma_acta",
            "firma_acta"
        ]
    );
    assert_eq!(
        p.fases().await,
        [
            "apertura",
            "fin_procedimiento_escrito",
            "apertura_votacion",
            "cierre",
            "acta_visada"
        ]
    );
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    tiene(&informe, "entrada 3 (fin_procedimiento_escrito): pasa_a_sesion");
    tiene(
        &informe,
        "cierre 10: nivel 2: el resultado «adoptado» es el que dan las reglas",
    );
    tiene(&informe, "acta: coincide con el registro y con el sello del cierre");
    tiene(&informe, "acta firmada: levanta, visa");
}

/// Volver a convocar (#34): a la primera convocatoria solo asiste M3, sin
/// quórum, y M1 vuelve a convocar. La votación espera a la hora de la nueva,
/// la abre y la cierra quien la firmó, y el acta cuenta solo la asistencia
/// a ella: la de M3 a la anterior no vale.
pub async fn volver_a_convocar<A: Almacen + 'static>(almacen: A) {
    // El acta tiene que decir quién asiste.
    let mut config = config();
    let org = config.organos.iter_mut().find(|o| o.id == ORGANO).unwrap();
    assert!(org.yaml.contains("    - sistema_seguido\n"));
    org.yaml = org
        .yaml
        .replace("    - sistema_seguido\n", "    - sistema_seguido\n    - asistentes\n");
    org.reglas = votaciones_reglas::cargar(&org.yaml).unwrap();
    let p = Prueba::con_config(almacen, config);
    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    p.a_las(5 * 60);
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": "Propuesta de prueba." })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(DIA);
    let (codigo, cuerpo) = p.acto("oposicion", "M3", json!({})).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // La primera convocatoria: solo asiste M3.
    p.a_las(DIA + HORA);
    let (codigo, cuerpo) = p.convocar(4 * DIA + HORA).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(4 * DIA + HORA);
    let (codigo, cuerpo) = p.asistir("M3").await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // M1 vuelve a convocar, con la antelación mínima desde ahora.
    p.a_las(4 * DIA + 2 * HORA);
    let (codigo, cuerpo) = p.convocar(4 * DIA + 2 * HORA + 2 * DIA).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "menos de 72 horas: {cuerpo}");
    let (codigo, cuerpo) = p.convocar(7 * DIA + 3 * HORA).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // La hora de la primera ya ha pasado, pero la votación es en la nueva.
    p.a_las(4 * DIA + 3 * HORA);
    let (codigo, cuerpo) = p.post("sesion/votacion", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "antes de la hora: {cuerpo}");

    p.a_las(7 * DIA + 3 * HORA);
    for miembro in ["M1", "M2"] {
        let (codigo, cuerpo) = p.asistir(miembro).await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }
    p.a_las(7 * DIA + 3 * HORA + 10 * 60);
    let (codigo, cuerpo) = p.post("sesion/votacion", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    for (miembro, minutos) in [("M1", 15), ("M2", 16)] {
        p.a_las(7 * DIA + 3 * HORA + minutos * 60);
        let (codigo, cuerpo) = p.votar(miembro, "a_favor").await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }
    p.a_las(7 * DIA + 3 * HORA + 30 * 60);
    let (codigo, cuerpo) = p.post("sesion/cierre", &json!({})).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    let exp = p.exportacion().await;
    let cierre = &exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .rfind(|e| e["cabecera"]["tipo"] == "cierre")
        .unwrap()["contenido"];
    assert_eq!(cierre["quorum"], json!({ "base": 3, "asistentes": 2, "cumple": true }));
    assert_eq!(cierre["resultado"], "adoptado");

    let acta = p.firmar_acta(7 * DIA + 4 * HORA).await;
    let texto = String::from_utf8(acta.clone()).unwrap();
    let asistentes = texto
        .lines()
        .find(|l| l.starts_with("Asistentes:"))
        .unwrap_or_else(|| panic!("{texto}"));
    assert!(asistentes.contains("M1") && asistentes.contains("M2"), "{asistentes}");
    assert!(
        !asistentes.contains("M3"),
        "la asistencia a la convocatoria anterior no cuenta: {asistentes}"
    );

    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    tiene(&informe, "acta: coincide con el registro y con el sello del cierre");
}

/// Con el plazo de oposición hasta cerrar la votación, una oposición con la
/// ronda por escrito abierta termina el procedimiento escrito. La ronda se
/// queda sin cierre, y la capa no intenta cerrarla. La votación en sesión es
/// la ronda 2: los votos de la ronda 1 no cuentan.
pub async fn oposicion_con_la_votacion_abierta<A: Almacen + 'static>(almacen: A) {
    let mut config = config();
    let org = config.organos.iter_mut().find(|o| o.id == ORGANO).unwrap();
    assert!(org.yaml.contains("plazo: hasta_abrir_votacion"));
    org.yaml = org
        .yaml
        .replace("plazo: hasta_abrir_votacion", "plazo: hasta_cerrar_votacion");
    org.reglas = votaciones_reglas::cargar(&org.yaml).unwrap();
    let p = Prueba::con_config(almacen, config);

    assert_eq!(p.abrir().await.0, StatusCode::CREATED);
    p.a_las(HORA);
    let (codigo, _) = p.post("propuesta", &json!({ "texto": "Propuesta de prueba." })).await;
    assert_eq!(codigo, StatusCode::CREATED);
    p.a_las(3 * DIA);
    assert_eq!(p.avanzar().await, 2);
    p.a_las(3 * DIA + HORA);
    assert_eq!(p.votar("M1", "en_contra").await.0, StatusCode::CREATED);

    // M3 se opone con la votación abierta.
    p.a_las(4 * DIA);
    let (codigo, cuerpo) = p.acto("oposicion", "M3", json!({})).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    assert_eq!(
        p.tipos().await,
        [
            "apertura",
            "version_propuesta",
            "apertura_votacion",
            "voto",
            "oposicion",
            "fin_procedimiento_escrito"
        ]
    );

    // En votacion_hasta, y después, la capa no intenta cerrar la ronda 1.
    for cuando in [5 * DIA, 6 * DIA] {
        p.a_las(cuando);
        let avance = p.avance().await;
        assert!(avance.hecho.is_empty() && avance.avisos.is_empty(), "{avance:?}");
    }
    sin_fallos(&p.verificar(&p.exportacion().await, None).await);

    // La sesión: convocatoria, asistencia de los tres y la ronda 2.
    p.a_las(4 * DIA + HORA);
    assert_eq!(p.convocar(7 * DIA + HORA).await.0, StatusCode::CREATED);
    p.a_las(7 * DIA + HORA);
    for miembro in ["M1", "M2", "M3"] {
        assert_eq!(p.asistir(miembro).await.0, StatusCode::CREATED, "{miembro}");
    }
    p.a_las(7 * DIA + 2 * HORA);
    let (codigo, cuerpo) = p.post("sesion/votacion", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    let exp = p.exportacion().await;
    assert_eq!(
        exp["entradas"].as_array().unwrap().last().unwrap()["contenido"]["ronda"],
        2
    );
    for (miembro, opcion) in [("M1", "a_favor"), ("M2", "a_favor"), ("M3", "en_contra")] {
        assert_eq!(p.votar(miembro, opcion).await.0, StatusCode::CREATED, "{miembro}");
    }
    p.a_las(7 * DIA + 3 * HORA);
    let (codigo, cuerpo) = p.post("sesion/cierre", &json!({})).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    let exp = p.exportacion().await;
    let cierre = &exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .rfind(|e| e["cabecera"]["tipo"] == "cierre")
        .unwrap()["contenido"];
    assert_eq!(cierre["ronda"], 2);
    assert_eq!(
        cierre["recuento"],
        json!({ "a_favor": 2, "en_contra": 1, "abstencion": 0 })
    );
    assert_eq!(cierre["resultado"], "adoptado");

    let acta = p.firmar_acta(7 * DIA + 4 * HORA).await;
    let exp = p.exportacion().await;
    sin_fallos(&p.verificar(&exp, Some(&acta)).await);
    assert_eq!(
        p.fases().await,
        [
            "apertura",
            "apertura_votacion",
            "fin_procedimiento_escrito",
            "apertura_votacion",
            "cierre",
            "acta_visada"
        ]
    );
}

/// La constitución del órgano (D33): un borrador en el servidor y la firma de
/// cada miembro, cada uno cuando quiere. Con la última, el registro del órgano
/// empieza con la constitución sellada, y verifica.
pub async fn constitucion_asincrona<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    let (codigo, estado) = p.al_organo("GET", "constitucion", None).await;
    assert_eq!(codigo, StatusCode::OK);
    assert_eq!(estado, json!({ "constituido": false, "acto": null }));
    assert_eq!(p.registro_del_organo().await, None);
    // Sin borrador, la instancia no conoce la passkey de M1: no puede entrar.
    let (codigo, _) = p.firmar_constitucion_sin_borrador().await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED);

    // Lo que no es para esta instancia, o no es una constitución, no entra.
    p.a_las(-3 * DIA);
    let bueno = p.acto_de_constitucion().await;
    let mut otra_clave = bueno.clone();
    otra_clave["clave_instancia"]["id"] = json!("00");
    let mut futuro = bueno.clone();
    futuro["fecha"] = json!(fecha_rfc3339(p.t0).unwrap());
    let mut cargo = bueno.clone();
    cargo["composicion"][2]["cargo"] = json!("tesoreria_inventada");
    let mut repetido = bueno.clone();
    repetido["composicion"][2]["miembro"] = json!("M1");
    for (malo, esperado) in [
        (&otra_clave, StatusCode::UNPROCESSABLE_ENTITY),
        (&futuro, StatusCode::BAD_REQUEST),
        (&cargo, StatusCode::BAD_REQUEST),
        (&repetido, StatusCode::BAD_REQUEST),
    ] {
        let (codigo, cuerpo) = p
            .al_organo("POST", "constitucion", Some(&json!({ "acto": malo })))
            .await;
        assert_eq!(codigo, esperado, "{cuerpo}");
    }

    // El borrador, y M2 firma primero.
    let (codigo, estado) = p
        .al_organo("POST", "constitucion", Some(&json!({ "acto": bueno })))
        .await;
    assert_eq!(codigo, StatusCode::OK, "{estado}");
    assert_eq!(estado["faltan"], json!(["M1", "M2", "M3"]));
    p.a_las(-2 * DIA);
    let (codigo, estado) = p.firmar_constitucion("M2").await;
    assert_eq!(codigo, StatusCode::OK, "{estado}");
    assert_eq!(estado["firmado_por"], json!(["M2"]));
    // Firmar dos veces, la firma de otro y alguien de fuera, no.
    assert_eq!(p.firmar_constitucion("M2").await.0, StatusCode::CONFLICT);
    let instancia = &p.config.instancia;
    let de_m1 = p.passkey("M1").firmar(&bueno, &instancia.origen, &instancia.rp_id);
    let (codigo, cuerpo) = p
        .al_organo(
            "POST",
            "constitucion/firmas",
            Some(&json!({ "miembro": "M3", "firma": de_m1 })),
        )
        .await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{cuerpo}");
    let (codigo, _) = p
        .al_organo(
            "POST",
            "constitucion/firmas",
            Some(&json!({ "miembro": "M9", "firma": de_m1 })),
        )
        .await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY);

    // Volver a subir el mismo acto conserva las firmas; cambiarlo las descarta.
    let (_, estado) = p
        .al_organo("POST", "constitucion", Some(&json!({ "acto": bueno })))
        .await;
    assert_eq!(estado["firmado_por"], json!(["M2"]));
    let mut cambiado = bueno.clone();
    cambiado["composicion"][2]["voto"] = json!(false);
    let (_, estado) = p
        .al_organo("POST", "constitucion", Some(&json!({ "acto": cambiado })))
        .await;
    assert_eq!(estado["descartadas"], json!(["M2"]));
    assert_eq!(estado["firmado_por"], json!([]));
    let (_, estado) = p
        .al_organo("POST", "constitucion", Some(&json!({ "acto": bueno })))
        .await;
    assert_eq!(estado["firmado_por"], json!([]));

    // Cada uno desde su casa, días distintos.
    for (dia, m) in [(-2, "M2"), (-1, "M1")] {
        p.a_las(dia * DIA);
        let (codigo, estado) = p.firmar_constitucion(m).await;
        assert_eq!(codigo, StatusCode::OK, "{m}: {estado}");
    }
    p.a_las(-HORA);
    let (codigo, estado) = p.firmar_constitucion("M3").await;
    assert_eq!(codigo, StatusCode::CREATED, "{estado}");
    assert_eq!(estado["constituido"], true);

    // El registro del órgano: la constitución con las tres firmas, sellada.
    let registro = p.registro_del_organo().await.unwrap();
    let entradas = registro["entradas"].as_array().unwrap();
    assert_eq!(entradas.len(), 1);
    assert_eq!(entradas[0]["cabecera"]["fecha"], fecha_rfc3339(p.t0 - HORA).unwrap());
    let firmas: Vec<&Value> = entradas[0]["contenido"]["firmas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| &f["miembro"])
        .collect();
    assert_eq!(firmas, [&json!("M1"), &json!("M2"), &json!("M3")]);
    assert_eq!(registro["sellos"][0]["fase"], "constitucion");
    let informe =
        votaciones_registro::verificar_organo(&serde_json::to_vec(&registro).unwrap(), &p.config.confianza, None);
    assert!(informe.fallos.is_empty(), "{:#?}", informe.fallos);
    tiene(&informe, "constitucion): clave de la instancia ML-DSA-87");

    // La posición que citará la apertura, y no se constituye dos veces.
    let (_, info) = p.al_organo("GET", "", None).await;
    assert_eq!(info["registro_organo"]["n"], 0);
    assert_eq!(
        info["registro_organo"]["cabeza"],
        json!(hash_entrada(&entradas[0]["cabecera"]).unwrap())
    );
    assert_eq!(info["registro_organo"]["composicion"], json!(p.composicion()));
    let (_, estado) = p.al_organo("GET", "constitucion", None).await;
    assert_eq!(estado["constituido"], true);
    let (codigo, _) = p
        .al_organo("POST", "constitucion", Some(&json!({ "acto": bueno })))
        .await;
    assert_eq!(codigo, StatusCode::CONFLICT);
    assert_eq!(p.firmar_constitucion_sin_borrador().await.0, StatusCode::CONFLICT);
}

/// Las altas y bajas de credenciales (D37, D38). Antes de abrir el asunto, M3
/// da de alta una passkey, con la firma de M2, que da fe; la apertura la lleva
/// en el censo y M3 vota con ella. Con el asunto abierto, M1 sustituye la suya:
/// la capa copia el alta y la baja al asunto, la passkey vieja ya no entra ni
/// firma, y M1 vota y visa el acta con la nueva. Todo pasa el verificador.
pub async fn altas_y_bajas_de_credenciales<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    let ruta = format!("/v1/organos/{ORGANO}/credenciales");

    // Sin constituir, no hay registro en el que escribirla.
    p.a_las(-4 * DIA);
    let acto = p.acto_de_constitucion().await;
    let (codigo, cuerpo) = p
        .al_organo("POST", "constitucion", Some(&json!({ "acto": acto })))
        .await;
    assert_eq!(codigo, StatusCode::OK, "{cuerpo}");
    let nueva_m3 = Arc::new(Passkey::nueva());
    let mut sin_registro = json!({
        "formato": "votaciones/v1/acto", "organo": ORGANO, "asunto": null, "tipo": "alta_credencial",
        "cabeza": "00", "miembro": "M3", "credencial": nueva_m3.credencial(), "fecha": p.fecha(),
    });
    let firmas = [p.firma_con("M3", &nueva_m3, &sin_registro)];
    let (codigo, cuerpo) = p.enviar_credencial("M2", &sin_registro, &firmas).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "{cuerpo}");
    sin_registro["tipo"] = json!("cambio_de_nombre");
    assert_eq!(
        p.enviar_credencial("M2", &sin_registro, &firmas).await.0,
        StatusCode::BAD_REQUEST
    );

    p.constituir_antes_de_t0().await;
    p.a_las(-HORA);
    let acto = p
        .acto_de_credencial("alta_credencial", "M3", nueva_m3.credencial(), None)
        .await;
    let firmas = [
        p.firma_con("M3", &nueva_m3, &acto),
        p.firma_con("M2", &p.passkey("M2"), &acto),
    ];
    let cuerpo = json!({ "acto": acto, "firmas": firmas });

    // Sin sesión, 401; quien opera no es miembro, 403.
    let (codigo, _, r) = p.pedir_con(None, None, "POST", &ruta, Some(&cuerpo)).await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED, "{r}");
    assert_eq!(
        p.enviar_credencial(OPERADOR, &acto, &firmas).await.0,
        StatusCode::FORBIDDEN
    );
    // Lo que no tiene la forma de un alta o una baja: 400.
    let mut de_mas = acto.clone();
    de_mas["nota"] = json!("traída en mano");
    assert_eq!(
        p.enviar_credencial("M2", &de_mas, &firmas).await.0,
        StatusCode::BAD_REQUEST
    );
    let mut motivo = p
        .acto_de_credencial(
            "baja_credencial",
            "M3",
            p.passkey("M3").credencial(),
            Some("aburrimiento"),
        )
        .await;
    let firma = [p.firma_con("M2", &p.passkey("M2"), &motivo)];
    assert_eq!(
        p.enviar_credencial("M2", &motivo, &firma).await.0,
        StatusCode::BAD_REQUEST
    );
    motivo["fecha"] = json!(fecha_rfc3339(p.t0).unwrap());
    assert_eq!(
        p.enviar_credencial("M2", &motivo, &firma).await.0,
        StatusCode::BAD_REQUEST
    );
    // Lo que el verificador no da por bueno: 422, sin escribir nada.
    let sin_fe = [
        p.firma_con("M3", &nueva_m3, &acto),
        p.firma_con("M3", &p.passkey("M3"), &acto),
    ];
    let (codigo, cuerpo_r) = p.enviar_credencial("M3", &acto, &sin_fe).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{cuerpo_r}");
    assert!(
        cuerpo_r.to_string().contains("no tiene el cargo que da fe"),
        "{cuerpo_r}"
    );
    let activa = p
        .acto_de_credencial("alta_credencial", "M1", p.passkey("M1").credencial(), None)
        .await;
    let firmas_activa = [
        p.firma_con("M1", &p.passkey("M1"), &activa),
        p.firma_con("M2", &p.passkey("M2"), &activa),
    ];
    let (codigo, cuerpo_r) = p.enviar_credencial("M2", &activa, &firmas_activa).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{cuerpo_r}");
    assert_eq!(
        p.registro_del_organo().await.unwrap()["entradas"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // El alta de M3, enviada por quien da fe. No hay asuntos a los que copiarla.
    let (codigo, r) = p.enviar_credencial("M2", &acto, &firmas).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(r["copias"], json!([]));
    assert_eq!(r["cabecera"]["tipo"], "alta_credencial");
    let (_, info) = p.al_organo("GET", "", None).await;
    assert_eq!(info["registro_organo"]["n"], 1);
    assert_eq!(
        info["registro_organo"]["composicion"][2]["credenciales"],
        json!([p.passkey("M3").credencial(), nueva_m3.credencial()])
    );
    // La passkey nueva de M3 ya entra.
    assert_eq!(p.entrar_con(&nueva_m3).await, StatusCode::OK);
    p.usar_passkey("M3", Arc::clone(&nueva_m3));

    // El asunto se abre citando el registro con el alta: el censo la lleva.
    p.a_las(0);
    let (codigo, cuerpo) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(5 * 60);
    let texto = "Se acuerda comprar seis sillas para la sala de reuniones, por un máximo de 600 euros.";
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": texto })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // Con el asunto abierto, M1 sustituye su passkey: el alta la firman la
    // nueva y M2; la baja de la vieja, M1 con la nueva, y la envía M1 con la
    // sesión que tenía. La capa copia las dos al asunto.
    p.a_las(DIA);
    let vieja_m1 = p.passkey("M1");
    let nueva_m1 = Arc::new(Passkey::nueva());
    let alta = p
        .acto_de_credencial("alta_credencial", "M1", nueva_m1.credencial(), None)
        .await;
    let firmas = [
        p.firma_con("M1", &nueva_m1, &alta),
        p.firma_con("M2", &p.passkey("M2"), &alta),
    ];
    let (codigo, r) = p.enviar_credencial("M2", &alta, &firmas).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(r["copias"], json!([ASUNTO]));
    p.a_las(DIA + HORA);
    let baja = p
        .acto_de_credencial("baja_credencial", "M1", vieja_m1.credencial(), Some("sustitucion"))
        .await;
    let (codigo, r) = p
        .enviar_credencial("M1", &baja, &[p.firma_con("M1", &nueva_m1, &baja)])
        .await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(r["copias"], json!([ASUNTO]));
    assert_eq!(
        p.tipos().await,
        ["apertura", "version_propuesta", "credencial", "credencial"]
    );
    let exp = p.exportacion().await;
    assert_eq!(exp["entradas"][2]["contenido"]["registro_organo"]["n"], 3);
    assert_eq!(exp["entradas"][3]["contenido"]["registro_organo"]["n"], 4);
    assert_eq!(p.avanzar().await, 0, "las copias no se repiten");

    // La sesión de la passkey vieja ya no vale, y la passkey vieja no entra.
    let (codigo, _) = p.al_organo_como("M1", "GET", "registro", None).await;
    assert_eq!(codigo, StatusCode::FORBIDDEN);
    let (codigo, _) = p
        .enviar(
            Some("M1"),
            "GET",
            &format!("/v1/organos/{ORGANO}/asuntos/{ASUNTO}/exportacion"),
            None,
        )
        .await;
    assert_eq!(codigo, StatusCode::FORBIDDEN);
    assert_eq!(p.entrar_con(&vieja_m1).await, StatusCode::UNAUTHORIZED);
    p.usar_passkey("M1", Arc::clone(&nueva_m1));

    // La votación: un voto con la passkey vieja no entra; con la nueva, sí.
    p.a_las(3 * DIA);
    assert_eq!(p.avanzar().await, 2);
    p.a_las(3 * DIA + HORA);
    let (codigo, cuerpo) = p.votar_con_passkey("M1", "a_favor", &vieja_m1).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{cuerpo}");
    for (miembro, opcion, cuando) in [
        ("M1", "a_favor", 3 * DIA + 2 * HORA),
        ("M2", "a_favor", 4 * DIA),
        ("M3", "en_contra", 4 * DIA + 5 * HORA),
    ] {
        p.a_las(cuando);
        let (codigo, cuerpo) = p.votar(miembro, opcion).await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }
    p.a_las(5 * DIA);
    assert_eq!(p.avanzar().await, 3);
    let (codigo, acta) = p.acta().await;
    assert_eq!(codigo, StatusCode::OK);
    p.a_las(5 * DIA + 2 * HORA);
    p.firmar_acta_como("M2", "levanta", &acta).await;
    p.a_las(5 * DIA + 3 * HORA);
    p.firmar_acta_como("M1", "visa", &acta).await;

    // El verificador lo da todo por bueno: las copias están, en su posición.
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    tiene(
        &informe,
        "paso 9: la entrada 2 (credencial) copia la entrada 3 del registro del órgano",
    );
    tiene(
        &informe,
        "paso 9: la entrada 3 (credencial) copia la entrada 4 del registro del órgano",
    );
    tiene(
        &informe,
        "paso 10: el registro del órgano cierra el asunto en su último sello",
    );
    let registro = p.registro_del_organo().await.unwrap();
    let tipos: Vec<&Value> = registro["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["cabecera"]["tipo"])
        .collect();
    assert_eq!(
        tipos,
        [
            &json!("constitucion"),
            &json!("alta_credencial"),
            &json!("asunto_abierto"),
            &json!("alta_credencial"),
            &json!("baja_credencial"),
            &json!("asunto_cerrado")
        ]
    );
    let fases: Vec<&Value> = registro["sellos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| &s["fase"])
        .collect();
    assert_eq!(fases, tipos);
    let solo = votaciones_registro::verificar_organo(
        &serde_json::to_vec(&registro).unwrap(),
        &p.config.confianza,
        p.config.da_fe(ORGANO),
    );
    assert!(solo.fallos.is_empty(), "{:#?}", solo.fallos);

    // Con el asunto cerrado, una baja por robo que firma quien da fe no se
    // copia a ningún sitio.
    p.a_las(6 * DIA);
    let robo = p
        .acto_de_credencial("baja_credencial", "M3", nueva_m3.credencial(), Some("robo"))
        .await;
    let (codigo, r) = p
        .enviar_credencial("M2", &robo, &[p.firma_con("M2", &p.passkey("M2"), &robo)])
        .await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(r["copias"], json!([]));
    assert_eq!(p.entrar_con(&nueva_m3).await, StatusCode::UNAUTHORIZED);
}

/// La exportación del asunto, del acta y del registro del órgano, con el
/// asunto cerrado: votan M1, M2 y M3, y M2 levanta el acta y M1 la visa.
pub async fn votar_y_cerrar<A: Almacen + 'static>(p: &Prueba<A>) -> Vec<u8> {
    for (miembro, cuando) in [("M1", 3 * DIA + 2 * HORA), ("M2", 4 * DIA), ("M3", 4 * DIA + 5 * HORA)] {
        p.a_las(cuando);
        let (codigo, cuerpo) = p.votar(miembro, "a_favor").await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }
    p.a_las(5 * DIA);
    p.avanzar().await;
    let (codigo, acta) = p.acta().await;
    assert_eq!(codigo, StatusCode::OK);
    p.a_las(5 * DIA + 2 * HORA);
    p.firmar_acta_como("M2", "levanta", &acta).await;
    p.a_las(5 * DIA + 3 * HORA);
    p.firmar_acta_como("M1", "visa", &acta).await;
    acta
}

/// Los tipos de las entradas del registro del órgano, y que cada una tiene su
/// sello con su tipo como fase.
pub async fn tipos_del_registro<A: Almacen + 'static>(p: &Prueba<A>) -> Vec<String> {
    let registro = p.registro_del_organo().await.unwrap();
    let de = |lista: &str, campo: &str| -> Vec<String> {
        registro[lista]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.pointer(campo).and_then(Value::as_str).unwrap().to_string())
            .collect()
    };
    let tipos = de("entradas", "/cabecera/tipo");
    assert_eq!(de("sellos", "/fase"), tipos);
    let solo = votaciones_registro::verificar_organo(
        &serde_json::to_vec(&registro).unwrap(),
        &p.config.confianza,
        p.config.da_fe(ORGANO),
    );
    assert!(solo.fallos.is_empty(), "{:#?}", solo.fallos);
    tipos
}

/// Los cambios de composición (D42) por `POST …/registro`: con el asunto
/// abierto, M3 deja la Tesorería y entra M4. El asunto sigue con su censo: M3
/// entra en la instancia, lee el asunto y vota en él, pero no es miembro del
/// órgano; M4 es miembro, pero su voto no vale en ese asunto, y su alta no se
/// copia. Con el asunto cerrado, M3 ya no entra.
pub async fn cambios_de_composicion<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    let (codigo, cuerpo) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(5 * 60);
    let texto = "Se acuerda comprar seis sillas para la sala de reuniones, por un máximo de 600 euros.";
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": texto })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    p.a_las(DIA);
    let m4 = Arc::new(Passkey::nueva());
    let cambio = p
        .acto_del_registro(
            "composicion",
            json!({ "cambios": [
                { "sale": "M3" },
                { "entra": "M4", "cargo": "tesoreria", "voto": true, "credencial": m4.credencial() },
            ] }),
        )
        .await;
    let firmas = [
        p.firma_con("M4", &m4, &cambio),
        p.firma_con("M2", &p.passkey("M2"), &cambio),
    ];
    // Por la ruta de las credenciales, no; con un campo de más, tampoco: 400.
    assert_eq!(
        p.enviar_credencial("M2", &cambio, &firmas).await.0,
        StatusCode::BAD_REQUEST
    );
    let mut de_mas = cambio.clone();
    de_mas["nota"] = json!("traída en mano");
    assert_eq!(
        p.enviar_al_registro("M2", &de_mas, &firmas).await.0,
        StatusCode::BAD_REQUEST
    );
    // Sin la firma de quien entra, o firmado por quien no da fe: 422, sin escribir nada.
    let (codigo, r) = p.enviar_al_registro("M2", &cambio, &firmas[1..]).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    let sin_fe = [firmas[0].clone(), p.firma_con("M1", &p.passkey("M1"), &cambio)];
    let (codigo, r) = p.enviar_al_registro("M1", &cambio, &sin_fe).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(r.to_string().contains("no tiene el cargo que da fe"), "{r}");
    // Entrar sin credencial lo admite el verificador, pero no estas reglas (D68).
    let sin_credencial = p
        .acto_del_registro(
            "composicion",
            json!({ "cambios": [{ "entra": "M4", "cargo": "tesoreria", "voto": true }] }),
        )
        .await;
    let de_quien_da_fe = [p.firma_con("M2", &p.passkey("M2"), &sin_credencial)];
    let (codigo, r) = p.enviar_al_registro("M2", &sin_credencial, &de_quien_da_fe).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(r.to_string().contains("no admiten votos fuera de la plataforma"), "{r}");
    // Quien opera no lo envía.
    assert_eq!(
        p.enviar_al_registro(OPERADOR, &cambio, &firmas).await.0,
        StatusCode::FORBIDDEN
    );

    let (codigo, r) = p.enviar_al_registro("M2", &cambio, &firmas).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(r["cabecera"]["tipo"], "composicion");
    // No se copia al asunto: sigue con su censo.
    assert_eq!(r["copias"], json!([]));
    let (_, info) = p.al_organo("GET", "", None).await;
    let miembros: Vec<&Value> = info["registro_organo"]["composicion"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| &m["miembro"])
        .collect();
    assert_eq!(miembros, [&json!("M1"), &json!("M2"), &json!("M4")]);
    assert_eq!(p.tipos().await, ["apertura", "version_propuesta"]);

    // M4 entra en la instancia y es miembro del órgano.
    p.usar_passkey("M4", Arc::clone(&m4));
    assert_eq!(p.entrar_con(&m4).await, StatusCode::OK);
    assert_eq!(p.al_organo_como("M4", "GET", "registro", None).await.0, StatusCode::OK);
    // M3 sigue entrando: lee el órgano y el asunto en cuyo censo está, pero no
    // es miembro: no envía nada al registro del órgano.
    assert_eq!(p.entrar_con(&p.passkey("M3")).await, StatusCode::OK);
    assert_eq!(p.al_organo_como("M3", "GET", "", None).await.0, StatusCode::OK);
    // La sesión dice que salió y en qué asuntos sigue, para la página.
    let (codigo, sesion) = p.enviar(Some("M3"), "GET", "/v1/sesion", None).await;
    assert_eq!(codigo, StatusCode::OK, "{sesion}");
    assert_eq!(
        sesion["organos"],
        json!([{ "organo": ORGANO, "miembro": "M3", "constituido": true, "salio": true, "asuntos": [ASUNTO] }])
    );
    // Quien sigue en el órgano no lleva «salio».
    let (_, sesion) = p.enviar(Some("M1"), "GET", "/v1/sesion", None).await;
    assert_eq!(
        sesion["organos"],
        json!([{ "organo": ORGANO, "miembro": "M1", "constituido": true }])
    );
    let (codigo, _) = p
        .enviar(
            Some("M3"),
            "GET",
            &format!("/v1/organos/{ORGANO}/asuntos/{ASUNTO}/exportacion"),
            None,
        )
        .await;
    assert_eq!(codigo, StatusCode::OK);
    let otra_m3 = Arc::new(Passkey::nueva());
    let alta_m3 = p
        .acto_de_credencial("alta_credencial", "M3", otra_m3.credencial(), None)
        .await;
    let firmas_m3 = [
        p.firma_con("M3", &otra_m3, &alta_m3),
        p.firma_con("M2", &p.passkey("M2"), &alta_m3),
    ];
    assert_eq!(
        p.enviar_credencial("M3", &alta_m3, &firmas_m3).await.0,
        StatusCode::FORBIDDEN
    );

    // Un alta de M4, que no está en el censo del asunto: no se copia (D42).
    p.a_las(DIA + HORA);
    let otra_m4 = Arc::new(Passkey::nueva());
    let alta_m4 = p
        .acto_de_credencial("alta_credencial", "M4", otra_m4.credencial(), None)
        .await;
    let firmas_m4 = [
        p.firma_con("M4", &otra_m4, &alta_m4),
        p.firma_con("M2", &p.passkey("M2"), &alta_m4),
    ];
    let (codigo, r) = p.enviar_credencial("M2", &alta_m4, &firmas_m4).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(r["copias"], json!([]));
    assert_eq!(p.avanzar().await, 0, "no hay nada que copiar");

    // La votación: M4 no está en el censo, y su voto no vale; M3, sí.
    p.a_las(3 * DIA);
    p.avanzar().await;
    p.a_las(3 * DIA + HORA);
    let (codigo, cuerpo) = p.votar("M4", "a_favor").await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{cuerpo}");
    let acta = votar_y_cerrar(&p).await;

    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    tiene(
        &informe,
        "registro del órgano, entrada 2 (composicion): sale M3, entra M4 (tesoreria); firmado por M4 y M2",
    );
    tiene(
        &informe,
        "paso 10: el registro del órgano cierra el asunto en su último sello",
    );
    assert_eq!(
        tipos_del_registro(&p).await,
        [
            "constitucion",
            "asunto_abierto",
            "composicion",
            "alta_credencial",
            "asunto_cerrado"
        ]
    );
    // Con el asunto cerrado, M3 ya no entra.
    assert_eq!(p.entrar_con(&p.passkey("M3")).await, StatusCode::UNAUTHORIZED);
}

/// La constitución con un miembro sin credencial (D68): no se le espera, nadie
/// firma por él, y el órgano queda constituido con las firmas de los demás. Sin
/// la opción en las reglas, o si quien da fe no tiene credencial, no entra ni el
/// borrador.
pub async fn constitucion_con_miembro_sin_credencial<A: Almacen + Clone + 'static>(almacen: A) {
    let sin_opcion = Prueba::nueva(almacen);
    let p = sin_opcion.reiniciada_con(config_con_votos_fuera(), Claves::solo(super::clave()));
    p.a_las(-3 * DIA);
    let mut acto = p.acto_de_constitucion().await;
    // Con un cargo que está en las dos reglas, para que solo falle la credencial.
    let m4 = json!({ "miembro": "M4", "cargo": "tesoreria", "voto": true, "credenciales": [] });
    acto["composicion"].as_array_mut().unwrap().push(m4);

    let (codigo, r) = sin_opcion
        .al_organo("POST", "constitucion", Some(&json!({ "acto": acto })))
        .await;
    assert_eq!(codigo, StatusCode::BAD_REQUEST, "{r}");
    assert!(r.to_string().contains("M4 no tiene credenciales"), "{r}");
    let mut sin_fe = acto.clone();
    sin_fe["composicion"][1]["credenciales"] = json!([]);
    let mut sin_lista = acto.clone();
    sin_lista["composicion"][3]["credenciales"] = Value::Null;
    for (malo, esperado, texto) in [
        (
            &sin_fe,
            StatusCode::UNPROCESSABLE_ENTITY,
            "ningún miembro con credencial tiene el cargo que da fe (secretaria)",
        ),
        (&sin_lista, StatusCode::BAD_REQUEST, "M4 no tiene credenciales"),
    ] {
        let (codigo, r) = p
            .al_organo("POST", "constitucion", Some(&json!({ "acto": malo })))
            .await;
        assert_eq!(codigo, esperado, "{r}");
        assert!(r.to_string().contains(texto), "{r}");
    }
    let (_, estado) = p.al_organo("GET", "constitucion", None).await;
    assert_eq!(estado["acto"], Value::Null, "{estado}");

    let (codigo, estado) = p
        .al_organo("POST", "constitucion", Some(&json!({ "acto": acto })))
        .await;
    assert_eq!(codigo, StatusCode::OK, "{estado}");
    assert_eq!(estado["faltan"], json!(["M1", "M2", "M3"]));
    // Nadie firma por M4, ni con una passkey recién hecha.
    let ajena = p.firma_con("M4", &Passkey::nueva(), &acto);
    let (codigo, r) = p
        .al_organo_como("M1", "POST", "constitucion/firmas", Some(&ajena))
        .await;
    assert!(codigo.is_client_error(), "{codigo}: {r}");
    for m in ["M3", "M1"] {
        let (codigo, r) = p.firmar_constitucion(m).await;
        assert_eq!(codigo, StatusCode::OK, "{m}: {r}");
    }
    let (_, estado) = p.al_organo("GET", "constitucion", None).await;
    assert_eq!(estado["firmado_por"], json!(["M1", "M3"]));
    assert_eq!(estado["faltan"], json!(["M2"]));
    let (codigo, r) = p.firmar_constitucion("M2").await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");

    let registro = p.registro_del_organo().await.unwrap();
    let firmas: Vec<&Value> = registro["entradas"][0]["contenido"]["firmas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| &f["miembro"])
        .collect();
    assert_eq!(firmas, [&json!("M1"), &json!("M2"), &json!("M3")]);
    assert_eq!(tipos_del_registro(&p).await, ["constitucion"]);
    let informe = votaciones_registro::verificar_organo(
        &serde_json::to_vec(&registro).unwrap(),
        &p.config.confianza,
        p.config.da_fe(ORGANO),
    );
    assert!(
        informe
            .avisos
            .iter()
            .any(|a| a.contains("1 miembro(s) sin credencial (M4)")),
        "{:#?}",
        informe.avisos
    );
}

/// Un miembro que entra sin credencial (D68), con la firma de quien da fe y
/// ninguna más. No puede quedarse solo con el cargo que da fe, y con él en el
/// censo un asunto no se abre por escrito, pero sí en sesión. Con el asunto
/// abierto da de alta su primera passkey, que se copia al asunto.
pub async fn miembro_que_entra_sin_credencial<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_votos_fuera());
    p.constituir_antes_de_t0().await;
    let entra = p
        .acto_del_registro(
            "composicion",
            json!({ "cambios": [{ "entra": "M5", "cargo": "vocalia", "voto": true }] }),
        )
        .await;
    let (codigo, r) = p
        .enviar_al_registro("M1", &entra, &[p.firma_con("M1", &p.passkey("M1"), &entra)])
        .await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(r.to_string().contains("no tiene el cargo que da fe"), "{r}");
    assert_eq!(tipos_del_registro(&p).await, ["constitucion"]);
    let (codigo, r) = p
        .enviar_al_registro("M2", &entra, &[p.firma_con("M2", &p.passkey("M2"), &entra)])
        .await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let (_, info) = p.al_organo("GET", "", None).await;
    assert_eq!(
        info["registro_organo"]["composicion"][3],
        json!({ "miembro": "M5", "cargo": "vocalia", "voto": true, "credenciales": [] })
    );

    // Si M5 se quedara con el cargo que da fe, nadie podría dar fe de nada.
    let relevo = p
        .acto_del_registro(
            "composicion",
            json!({ "cambios": [{ "cambia": "M5", "cargo": "secretaria", "voto": true }, { "sale": "M2" }] }),
        )
        .await;
    let (codigo, r) = p
        .enviar_al_registro("M2", &relevo, &[p.firma_con("M2", &p.passkey("M2"), &relevo)])
        .await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(
        r.to_string()
            .contains("no queda ningún miembro con credencial y con el cargo que da fe (secretaria)"),
        "{r}"
    );
    assert_eq!(tipos_del_registro(&p).await, ["constitucion", "composicion"]);

    // Por escrito no podría oponerse ni votar.
    let (codigo, r) = p.abrir().await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(
        r.to_string()
            .contains("no se puede abrir por escrito: en su censo hay miembros sin credencial (M5)"),
        "{r}"
    );
    assert_eq!(tipos_del_registro(&p).await, ["constitucion", "composicion"]);
    assert!(p.estado.almacen.asuntos(ORGANO).await.unwrap().is_empty());
    let (codigo, r) = p.abrir_en_sesion().await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");

    // Su primera passkey: la firma con ella, y M2 da fe.
    p.a_las(HORA);
    let m5 = Arc::new(Passkey::nueva());
    assert_eq!(p.entrar_con(&m5).await, StatusCode::UNAUTHORIZED);
    let alta = p
        .acto_de_credencial("alta_credencial", "M5", m5.credencial(), None)
        .await;
    let firmas = [
        p.firma_con("M5", &m5, &alta),
        p.firma_con("M2", &p.passkey("M2"), &alta),
    ];
    let (codigo, r) = p.enviar_credencial("M2", &alta, &firmas).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(r["copias"], json!([ASUNTO]));
    assert_eq!(p.tipos().await, ["apertura", "credencial"]);
    assert_eq!(p.entrar_con(&m5).await, StatusCode::OK);
    assert_eq!(
        tipos_del_registro(&p).await,
        ["constitucion", "composicion", "asunto_abierto", "alta_credencial"]
    );
}

/// La rotación de la clave de la instancia (D43). El órgano se constituye con
/// K1. La instancia se reinicia con K2 como actual: sin K1, un acto del órgano
/// se rechaza; con K1 en las anteriores, sus recibos siguen con K1 hasta que
/// quien da fe firma la rotación, y después van con K2. El verificador da por
/// buenos los recibos de las dos.
pub async fn rotacion_de_la_clave<A: Almacen + Clone + 'static>(almacen: A) {
    let k2 = || ClaveInstancia::desde_semilla(&[9u8; 32]).unwrap();
    let p = Prueba::nueva(almacen);
    let k1 = p.estado.claves.actual().id().to_string();
    let (codigo, cuerpo) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(5 * 60);
    let texto = "Se acuerda comprar seis sillas para la sala de reuniones, por un máximo de 600 euros.";
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": texto })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // A una clave que no es la actual de la instancia, no: 422.
    p.a_las(DIA);
    let a_k2 = p
        .acto_del_registro(
            "clave_instancia",
            json!({ "clave_instancia": k2().json(), "motivo": "rotacion" }),
        )
        .await;
    let (codigo, r) = p
        .enviar_al_registro("M2", &a_k2, &[p.firma_con("M2", &p.passkey("M2"), &a_k2)])
        .await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(r.to_string().contains("no es la clave actual"), "{r}");

    p.a_las(3 * DIA);
    p.avanzar().await;

    // Reiniciada con K2 y sin K1: el órgano sigue con K1, y un voto no se escribe.
    p.a_las(3 * DIA + HORA);
    let sin_k1 = p.reiniciada(Claves::solo(k2()));
    let antes = sin_k1.tipos().await;
    let (codigo, r) = sin_k1.votar("M1", "a_favor").await;
    assert_eq!(codigo, StatusCode::CONFLICT, "{r}");
    assert!(r.to_string().contains("claves_anteriores"), "{r}");
    assert_eq!(sin_k1.tipos().await, antes);

    // Con K1 entre las anteriores, el recibo va con K1.
    let q = p.reiniciada(Claves::nuevas(k2(), vec![super::clave()]).unwrap());
    let (_, info) = q.al_organo("GET", "", None).await;
    assert_eq!(info["clave_instancia"], k2().json());
    assert_eq!(info["clave_vigente"], json!(k1));
    q.a_las(3 * DIA + 2 * HORA);
    let (codigo, r) = q.votar("M1", "a_favor").await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(r["recibo"]["recibo"]["clave"], json!(k1));

    // La rotación: no la firma quien no da fe; la firma M2, y va.
    q.a_las(3 * DIA + 3 * HORA);
    let rotacion = q
        .acto_del_registro(
            "clave_instancia",
            json!({ "clave_instancia": k2().json(), "motivo": "rotacion" }),
        )
        .await;
    let (codigo, r) = q
        .enviar_al_registro("M3", &rotacion, &[q.firma_con("M3", &q.passkey("M3"), &rotacion)])
        .await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    let (codigo, r) = q
        .enviar_al_registro("M2", &rotacion, &[q.firma_con("M2", &q.passkey("M2"), &rotacion)])
        .await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(r["copias"], json!([]));
    let (_, info) = q.al_organo("GET", "", None).await;
    assert_eq!(info["clave_vigente"], json!(k2().id()));

    // Desde la rotación, los recibos van con K2.
    for (miembro, cuando) in [("M2", 4 * DIA), ("M3", 4 * DIA + 5 * HORA)] {
        q.a_las(cuando);
        let (codigo, r) = q.votar(miembro, "a_favor").await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {r}");
        assert_eq!(r["recibo"]["recibo"]["clave"], json!(k2().id()));
    }
    q.a_las(5 * DIA);
    q.avanzar().await;
    let (codigo, acta) = q.acta().await;
    assert_eq!(codigo, StatusCode::OK);
    q.a_las(5 * DIA + 2 * HORA);
    q.firmar_acta_como("M2", "levanta", &acta).await;
    q.a_las(5 * DIA + 3 * HORA);
    q.firmar_acta_como("M1", "visa", &acta).await;

    let exp = q.exportacion().await;
    let informe = q.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    tiene(
        &informe,
        "registro del órgano, entrada 2 (clave_instancia): clave de la instancia nueva (rotacion), firmada por M2",
    );
    let recibos = informe.ok.iter().filter(|m| m.starts_with("paso 11")).count();
    assert_eq!(recibos, 6, "{:#?}", informe.ok);
    assert_eq!(
        tipos_del_registro(&q).await,
        ["constitucion", "asunto_abierto", "clave_instancia", "asunto_cerrado"]
    );
}

/// Las reglas del órgano cambian con un asunto abierto (D48, #38): la instancia
/// reinicia con otras, y el asunto sigue con las que citó al abrirse hasta el
/// acta visada. Con las nuevas («más de 2/3») no se adoptaría; con las suyas
/// («más de 1/2»), sí. Las nuevas añaden `acta.lectores`, el caso de D47.
pub async fn reglas_que_cambian_con_el_asunto_abierto<A: Almacen + Clone + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    let (codigo, cuerpo) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(5 * 60);
    let texto = "Se acuerda comprar seis sillas para la sala de reuniones, por un máximo de 600 euros.";
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": texto })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    let citadas = p.exportacion().await["reglas"]["yaml"].clone();

    let mut otra = config();
    let org = otra.organos.iter_mut().find(|o| o.id == ORGANO).unwrap();
    assert!(org.yaml.contains("  minimo: { mas_de: \"1/2\" }\n"));
    assert!(org.yaml.contains("  visa: { cargo: presidencia }\n"));
    org.yaml = org
        .yaml
        .replace("  minimo: { mas_de: \"1/2\" }\n", "  minimo: { mas_de: \"2/3\" }\n")
        .replace(
            "  visa: { cargo: presidencia }\n",
            "  visa: { cargo: presidencia }\n  lectores: [asamblea_de_prueba]\n",
        );
    org.reglas = votaciones_reglas::cargar(&org.yaml).unwrap();
    let nuevas = org.yaml.clone();
    assert_ne!(json!(nuevas), citadas);

    p.a_las(DIA);
    let avisos = con_otras_reglas(&p.estado.almacen, &otra).await;
    assert_eq!(avisos.len(), 1, "{avisos:#?}");
    assert!(
        avisos[0].starts_with(&format!("el asunto {ORGANO}/{ASUNTO} sigue con sus reglas")),
        "{avisos:#?}"
    );
    let q = p.reiniciada_con(otra.clone(), Claves::solo(super::clave()));
    // La página lee las reglas del asunto, que son las que citó (#41), y las
    // del órgano, que son las de la configuración. Un miembro del censo las lee.
    let (codigo, del_asunto) = q
        .al_organo_como("M3", "GET", &format!("asuntos/{ASUNTO}/reglas"), None)
        .await;
    assert_eq!(codigo, StatusCode::OK, "{del_asunto}");
    assert_eq!(del_asunto["reglas"]["yaml"], citadas);
    assert_eq!(del_asunto["reglas"]["acta"]["lectores"], json!([]));
    let (codigo, del_organo) = q.al_organo_como("M3", "GET", "", None).await;
    assert_eq!(codigo, StatusCode::OK, "{del_organo}");
    assert_eq!(del_organo["reglas"]["yaml"], json!(nuevas));
    assert_eq!(del_organo["reglas"]["acta"]["lectores"], json!(["asamblea_de_prueba"]));
    // Las dos con la misma forma.
    let claves = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(claves(&del_asunto["reglas"]), claves(&del_organo["reglas"]));
    // Sin sesión, 401; un asunto que no existe, 404.
    let (codigo, _) = q
        .enviar(
            None,
            "GET",
            &format!("/v1/organos/{ORGANO}/asuntos/{ASUNTO}/reglas"),
            None,
        )
        .await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED);
    let (codigo, _) = q.al_organo_como("M3", "GET", "asuntos/NO-EXISTE/reglas", None).await;
    assert_eq!(codigo, StatusCode::NOT_FOUND);
    q.a_las(3 * DIA);
    q.avanzar().await;
    assert_eq!(q.tipos().await.last().map(String::as_str), Some("apertura_votacion"));
    for (miembro, opcion, cuando) in [
        ("M1", "a_favor", 3 * DIA + 2 * HORA),
        ("M2", "a_favor", 4 * DIA),
        ("M3", "en_contra", 4 * DIA + 5 * HORA),
    ] {
        q.a_las(cuando);
        let (codigo, cuerpo) = q.votar(miembro, opcion).await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }
    q.a_las(5 * DIA);
    q.avanzar().await;
    let exp = q.exportacion().await;
    let cierre = exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["cabecera"]["tipo"] == "cierre")
        .expect("el cierre");
    assert_eq!(cierre["contenido"]["resultado"], "adoptado");
    assert_eq!(exp["reglas"]["yaml"], citadas);

    let (codigo, acta) = q.acta().await;
    assert_eq!(codigo, StatusCode::OK);
    q.a_las(5 * DIA + 2 * HORA);
    q.firmar_acta_como("M2", "levanta", &acta).await;
    q.a_las(5 * DIA + 3 * HORA);
    q.firmar_acta_como("M1", "visa", &acta).await;
    let exp = q.exportacion().await;
    let informe = q.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    assert!(fases(&exp).contains(&"acta_visada".to_string()), "{:?}", fases(&exp));
    // Terminado, ya no se avisa de él.
    assert_eq!(con_otras_reglas(&q.estado.almacen, &otra).await, Vec::<String>::new());
}

/// Cambia el cargo que da fe con un asunto abierto (D51, #42). Con un alta ya
/// firmada por la Secretaría, la configuración pasa a la Presidencia: la
/// instancia avisa y no abre asuntos hasta que la Secretaría registra el
/// cambio. Después, un alta que firma la Presidencia se copia al asunto
/// abierto, que sigue con sus reglas, y el asunto llega al acta. Todo verifica.
pub async fn cargo_que_da_fe_cambia<A: Almacen + Clone + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    let (codigo, cuerpo) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(5 * 60);
    let texto = "Se acuerda comprar seis sillas para la sala de reuniones, por un máximo de 600 euros.";
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": texto })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // Un alta de M3 que firma la Secretaría (M2), con el cargo de las reglas.
    p.a_las(HORA);
    let nueva_m3 = Arc::new(Passkey::nueva());
    let alta = p
        .acto_de_credencial("alta_credencial", "M3", nueva_m3.credencial(), None)
        .await;
    let firmas = [
        p.firma_con("M3", &nueva_m3, &alta),
        p.firma_con("M2", &p.passkey("M2"), &alta),
    ];
    let (codigo, r) = p.enviar_credencial("M2", &alta, &firmas).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(r["copias"], json!([ASUNTO]));
    assert_eq!(con_otro_da_fe(&p.estado.almacen, &p.config).await, Vec::<String>::new());

    // La configuración pasa a la Presidencia: la instancia avisa al arrancar.
    let mut otra = config();
    let org = otra.organos.iter_mut().find(|o| o.id == ORGANO).unwrap();
    assert!(org.yaml.contains("  da_fe: { cargo: secretaria }\n"));
    org.yaml = org
        .yaml
        .replace("  da_fe: { cargo: secretaria }\n", "  da_fe: { cargo: presidencia }\n");
    org.reglas = votaciones_reglas::cargar(&org.yaml).unwrap();
    let avisos = con_otro_da_fe(&p.estado.almacen, &otra).await;
    assert_eq!(avisos.len(), 1, "{avisos:#?}");
    assert!(
        avisos[0].starts_with(&format!(
            "el cargo que da fe en el registro del órgano {ORGANO} es secretaria, y en la configuración es presidencia"
        )),
        "{avisos:#?}"
    );
    let q = p.reiniciada_con(otra.clone(), Claves::solo(super::clave()));
    let (_, info) = q.al_organo("GET", "", None).await;
    assert_eq!(info["da_fe_vigente"], "secretaria");
    assert_eq!(info["reglas"]["credenciales"]["da_fe"], "presidencia");

    // Hasta que se registre el cambio, no se abre ningún asunto: 409.
    q.a_las(2 * HORA);
    let (codigo, r) = abrir_otro(&q, "A-8").await;
    assert_eq!(codigo, StatusCode::CONFLICT, "{r}");
    assert!(r.to_string().contains("registre el cambio"), "{r}");

    // El cargo nuevo tiene que ser el de la configuración, y el anterior, el
    // del registro: 422, sin escribir nada.
    let mal_nuevo = q
        .acto_del_registro(
            "composicion",
            json!({ "cambios": [{ "da_fe": "tesoreria", "antes": "secretaria" }] }),
        )
        .await;
    let (codigo, r) = q
        .enviar_al_registro("M2", &mal_nuevo, &[q.firma_con("M2", &q.passkey("M2"), &mal_nuevo)])
        .await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(r.to_string().contains("no es el de la configuración"), "{r}");
    // La Tesorería dice que daba fe ella: el verificador solo no lo vería
    // (D51), la instancia sí.
    let mal_antes = q
        .acto_del_registro(
            "composicion",
            json!({ "cambios": [{ "da_fe": "presidencia", "antes": "tesoreria" }] }),
        )
        .await;
    let (codigo, r) = q
        .enviar_al_registro("M3", &mal_antes, &[q.firma_con("M3", &q.passkey("M3"), &mal_antes)])
        .await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(r.to_string().contains("es secretaria, no tesoreria"), "{r}");
    let antes_del_cambio = tipos_del_registro_con(&q, "secretaria").await;

    // La Secretaría registra el cambio.
    let cambio = q
        .acto_del_registro(
            "composicion",
            json!({ "cambios": [{ "da_fe": "presidencia", "antes": "secretaria" }] }),
        )
        .await;
    let (codigo, r) = q
        .enviar_al_registro("M2", &cambio, &[q.firma_con("M2", &q.passkey("M2"), &cambio)])
        .await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    assert_eq!(r["copias"], json!([]));
    let (_, info) = q.al_organo("GET", "", None).await;
    assert_eq!(info["da_fe_vigente"], "presidencia");
    let miembros: Vec<&Value> = info["registro_organo"]["composicion"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| &m["miembro"])
        .collect();
    assert_eq!(miembros, [&json!("M1"), &json!("M2"), &json!("M3")]);
    assert_eq!(con_otro_da_fe(&q.estado.almacen, &otra).await, Vec::<String>::new());
    let mut con_el_cambio = antes_del_cambio.clone();
    con_el_cambio.push("composicion".into());
    assert_eq!(tipos_del_registro_con(&q, "presidencia").await, con_el_cambio);

    // Ya da fe la Presidencia (M1), y la Secretaría no.
    q.a_las(3 * HORA);
    let otra_m3 = Arc::new(Passkey::nueva());
    let alta = q
        .acto_de_credencial("alta_credencial", "M3", otra_m3.credencial(), None)
        .await;
    let (codigo, r) = q
        .enviar_credencial(
            "M2",
            &alta,
            &[
                q.firma_con("M3", &otra_m3, &alta),
                q.firma_con("M2", &q.passkey("M2"), &alta),
            ],
        )
        .await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    let (codigo, r) = q
        .enviar_credencial(
            "M1",
            &alta,
            &[
                q.firma_con("M3", &otra_m3, &alta),
                q.firma_con("M1", &q.passkey("M1"), &alta),
            ],
        )
        .await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    // La capa la copia al asunto abierto, que sigue con las reglas que citó.
    assert_eq!(r["copias"], json!([ASUNTO]));
    assert_eq!(
        q.tipos().await,
        ["apertura", "version_propuesta", "credencial", "credencial"]
    );

    // El asunto llega al acta, y todo verifica.
    q.a_las(3 * DIA);
    q.avanzar().await;
    let acta = votar_y_cerrar(&q).await;
    let exp = q.exportacion().await;
    assert!(fases(&exp).contains(&"acta_visada".to_string()), "{:?}", fases(&exp));
    let informe = q.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    q.avanzar().await;
    q.volcar("cargo-que-da-fe-cambia", &exp, &acta).await;
    let tipos = tipos_del_registro_con(&q, "presidencia").await;
    assert_eq!(tipos.last().map(String::as_str), Some("asunto_cerrado"));

    // Y se abre otro asunto.
    q.a_las(6 * DIA);
    let (codigo, r) = abrir_otro(&q, "A-8").await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
}

/// La lista de asuntos de un órgano (D64): quien opera y los miembros ven
/// todos, primero los que no han terminado y el abierto más tarde antes;
/// quien salió (D42), solo los abiertos en cuyo censo sigue, y después ya
/// no entra.
pub async fn lista_de_asuntos<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    let (codigo, cuerpo) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(5 * 60);
    let texto = "Se acuerda comprar seis sillas para la sala de reuniones, por un máximo de 600 euros.";
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": texto })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    let (codigo, lista) = p.al_organo("GET", "asuntos", None).await;
    assert_eq!(codigo, StatusCode::OK, "{lista}");
    assert_eq!(lista["organo"], ORGANO);
    let a1 = &lista["asuntos"][0];
    assert_eq!(lista["asuntos"].as_array().unwrap().len(), 1, "{lista}");
    assert_eq!(a1["asunto"], ASUNTO);
    assert_eq!(a1["titulo"], "Comprar sillas para la sala de reuniones (prueba)");
    assert_eq!(a1["tipo"], "acuerdo");
    assert_eq!(a1["modalidad"], "procedimiento_escrito");
    assert_eq!(a1["abierto"], fecha_rfc3339(p.t0).unwrap());
    assert_eq!(a1["ultima"]["tipo"], "version_propuesta");
    assert_eq!(a1["ultima"]["n"], 1);
    assert_eq!(a1["terminado"], false);
    assert_eq!(a1["termino"], Value::Null);
    // Un miembro ve lo mismo que quien opera.
    assert_eq!(
        p.al_organo_como("M2", "GET", "asuntos", None).await,
        (StatusCode::OK, lista)
    );
    // Un órgano que no existe: 404.
    let (codigo, _) = p.enviar(Some("M2"), "GET", "/v1/organos/no_existe/asuntos", None).await;
    assert_eq!(codigo, StatusCode::NOT_FOUND);

    // M3 sale y entra M4; después se abre otro asunto, sin M3 en su censo.
    p.a_las(DIA);
    let m4 = Arc::new(Passkey::nueva());
    let cambio = p
        .acto_del_registro(
            "composicion",
            json!({ "cambios": [
                { "sale": "M3" },
                { "entra": "M4", "cargo": "tesoreria", "voto": true, "credencial": m4.credencial() },
            ] }),
        )
        .await;
    let firmas = [
        p.firma_con("M4", &m4, &cambio),
        p.firma_con("M2", &p.passkey("M2"), &cambio),
    ];
    let (codigo, r) = p.enviar_al_registro("M2", &cambio, &firmas).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    p.a_las(DIA + HORA);
    let (codigo, r) = abrir_otro(&p, "A-8").await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");

    let ids = |lista: &Value| -> Vec<String> {
        lista["asuntos"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["asunto"].as_str().unwrap().to_string())
            .collect()
    };
    let (_, lista) = p.al_organo("GET", "asuntos", None).await;
    assert_eq!(ids(&lista), ["A-8", ASUNTO], "el abierto más tarde, antes");
    // M3 sigue en el censo del primero y solo ve ese.
    assert_eq!(p.entrar_con(&p.passkey("M3")).await, StatusCode::OK);
    let (codigo, solo) = p.al_organo_como("M3", "GET", "asuntos", None).await;
    assert_eq!(codigo, StatusCode::OK, "{solo}");
    assert_eq!(ids(&solo), [ASUNTO]);

    // Con el primero terminado y cerrado en el registro del órgano, va al
    // final, y M3 ya no entra: su sesión deja de valer (D42).
    p.a_las(3 * DIA);
    p.avanzar().await;
    votar_y_cerrar(&p).await;
    p.avanzar().await;
    let (_, lista) = p.al_organo("GET", "asuntos", None).await;
    assert_eq!(ids(&lista), ["A-8", ASUNTO]);
    assert_eq!(lista["asuntos"][0]["terminado"], false);
    assert_eq!(lista["asuntos"][1]["terminado"], true);
    assert_eq!(lista["asuntos"][1]["termino"], "acta");
    assert_eq!(lista["asuntos"][1]["ultima"]["tipo"], "firma_acta");
    let (codigo, r) = p.al_organo_como("M3", "GET", "asuntos", None).await;
    assert_eq!(codigo, StatusCode::UNAUTHORIZED, "{r}");
}

/// Un asunto que decae por oposición (D23) sale terminado y sin acta en la
/// lista de asuntos (#65), también cuando su plazo borra el contenido del fin
/// del procedimiento escrito (D39).
pub async fn asunto_que_decae<A: Almacen + 'static>(almacen: A) {
    let mut decae = config();
    let org = decae.organos.iter_mut().find(|o| o.id == ORGANO).unwrap();
    assert_eq!(org.yaml.matches("efecto: pasa_a_sesion").count(), 1);
    org.yaml = org.yaml.replace("efecto: pasa_a_sesion", "efecto: decae");
    org.reglas = votaciones_reglas::cargar(&org.yaml).unwrap();
    let plazos = [
        ("deliberacion", "P1D"),
        ("actos", "P1D"),
        ("capa", "P1D"),
        ("libro_de_actas", "sin_limite"),
    ]
    .into_iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    decae.conservacion = Conservacion::desde(&plazos).unwrap();
    let p = Prueba::con_config(almacen, decae);
    let (codigo, cuerpo) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(HORA);
    let (codigo, cuerpo) = p.acto("oposicion", "M3", json!({})).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.avanzar().await;
    let decayo = |lista: &Value| {
        let a = &lista["asuntos"][0];
        assert_eq!(a["asunto"], ASUNTO, "{lista}");
        assert_eq!(a["ultima"]["tipo"], "fin_procedimiento_escrito");
        assert_eq!(a["terminado"], true, "{lista}");
        assert_eq!(a["termino"], "decae");
    };
    let (_, lista) = p.al_organo("GET", "asuntos", None).await;
    decayo(&lista);
    let (codigo, _) = p.acta().await;
    assert_eq!(codigo, StatusCode::NOT_FOUND, "un asunto que decae no tiene acta");

    // La oposición y el fin se borran al vencer su plazo; la apertura, no.
    p.a_las(60 * DIA);
    assert_eq!(borrar_vencidos(&p.estado).await, 2);
    assert_eq!(p.exportacion().await["entradas"][2]["contenido"], Value::Null);
    let (_, lista) = p.al_organo("GET", "asuntos", None).await;
    decayo(&lista);
    assert_eq!(p.avanzar().await, 0, "la capa no sigue con un asunto que decayó");
}

/// Abre otro asunto por escrito, como el de la prueba, con la configuración y
/// la posición del registro del órgano de ahora: M1 firma la apertura.
async fn abrir_otro<A: Almacen + 'static>(p: &Prueba<A>, asunto: &str) -> (StatusCode, Value) {
    let (_, info) = p.al_organo("GET", "", None).await;
    let registro = &info["registro_organo"];
    let org = p.config.organos.iter().find(|o| o.id == ORGANO).unwrap();
    let mut acto = p.exportacion().await["entradas"][0]["contenido"]["acto"].clone();
    acto["asunto"] = json!(asunto);
    acto["fecha"] = json!(p.fecha());
    acto["calendario"] = json!({
        "deliberacion_hasta": fecha_rfc3339(p.ahora() + 3 * DIA).unwrap(),
        "votacion_hasta": fecha_rfc3339(p.ahora() + 5 * DIA).unwrap(),
    });
    acto["reglas"] =
        json!({ "fichero": org.fichero_reglas, "sha256": sha256_hex(org.yaml.as_bytes()), "version_esquema": 1 });
    acto["censo"] = registro["composicion"].clone();
    acto["registro_organo"] = json!({ "n": registro["n"], "cabeza": registro["cabeza"] });
    let instancia = &p.config.instancia;
    let firma = p.passkey("M1").firmar(&acto, &instancia.origen, &instancia.rp_id);
    p.enviar(
        Some("M1"),
        "POST",
        &format!("/v1/organos/{ORGANO}/asuntos/{asunto}/actos"),
        Some(&json!({ "acto": acto, "firma": firma })),
    )
    .await
}

/// Como [`tipos_del_registro`], con el registro del órgano verificado solo
/// con este cargo que da fe en su última posición (D51).
async fn tipos_del_registro_con<A: Almacen + 'static>(p: &Prueba<A>, da_fe: &str) -> Vec<String> {
    let registro = p.registro_del_organo().await.unwrap();
    let solo = votaciones_registro::verificar_organo(
        &serde_json::to_vec(&registro).unwrap(),
        &p.config.confianza,
        Some(da_fe),
    );
    assert!(solo.fallos.is_empty(), "{da_fe}: {:#?}", solo.fallos);
    registro["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["cabecera"]["tipo"].as_str().unwrap().to_string())
        .collect()
}

/// Quien sustituye a un cargo firma el acta de un asunto abierto (D50): con el
/// acta escrita, un cambio de composición da la Presidencia a M3, que visa
/// citando la última posición del registro del órgano. Sin citarla, o citando
/// otra, no entra.
pub async fn sustitucion_en_el_acta<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    let (codigo, cuerpo) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(5 * 60);
    let texto = "Se acuerda comprar seis sillas para la sala de reuniones, por un máximo de 600 euros.";
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": texto })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(3 * DIA);
    p.avanzar().await;
    for (miembro, cuando) in [("M1", 3 * DIA + 2 * HORA), ("M2", 4 * DIA), ("M3", 4 * DIA + 5 * HORA)] {
        p.a_las(cuando);
        let (codigo, cuerpo) = p.votar(miembro, "a_favor").await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }
    p.a_las(5 * DIA);
    p.avanzar().await;
    let (codigo, acta) = p.acta().await;
    assert_eq!(codigo, StatusCode::OK);
    p.a_las(5 * DIA + HORA);
    p.firmar_acta_como("M2", "levanta", &acta).await;

    // La posición antes del cambio, y el cambio: M3 pasa a la Presidencia y M1 a la Tesorería.
    let (_, info) = p.al_organo("GET", "", None).await;
    let antes = json!({ "n": info["registro_organo"]["n"], "cabeza": info["registro_organo"]["cabeza"] });
    p.a_las(5 * DIA + 2 * HORA);
    let cambio = p
        .acto_del_registro(
            "composicion",
            json!({ "cambios": [
                { "cambia": "M3", "cargo": "presidencia", "voto": true },
                { "cambia": "M1", "cargo": "tesoreria", "voto": true },
            ] }),
        )
        .await;
    let firmas = [p.firma_con("M2", &p.passkey("M2"), &cambio)];
    let (codigo, r) = p.enviar_al_registro("M2", &cambio, &firmas).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let (_, info) = p.al_organo("GET", "", None).await;
    let ultima = json!({ "n": info["registro_organo"]["n"], "cabeza": info["registro_organo"]["cabeza"] });
    assert_ne!(antes, ultima);

    p.a_las(5 * DIA + 3 * HORA);
    let visa = |cita: Option<&Value>| {
        let mut campos = json!({ "sha256_acta": sha256_hex(&acta), "papel": "visa" });
        if let Some(c) = cita {
            campos["registro_organo"] = c.clone();
        }
        campos
    };
    // Sin citar el registro del órgano, M3 no tiene el cargo en el censo: 422.
    let (codigo, r) = p.acto("firma_acta", "M3", visa(None)).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(r.to_string().contains("sin el cargo que piden las reglas"), "{r}");
    // Citando una posición que no es la última: 409.
    let (codigo, r) = p.acto("firma_acta", "M3", visa(Some(&antes))).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "{r}");
    // M2 tampoco tiene la Presidencia en la última posición: 422.
    let (codigo, r) = p.acto("firma_acta", "M2", visa(Some(&ultima))).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(r.to_string().contains("no tiene el cargo «presidencia»"), "{r}");
    // Citando la última, sí.
    let (codigo, r) = p.acto("firma_acta", "M3", visa(Some(&ultima))).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");

    p.avanzar().await;
    let exp = p.exportacion().await;
    assert!(fases(&exp).contains(&"acta_visada".to_string()), "{:?}", fases(&exp));
    let informe = p.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    let firma_m3 = exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .rposition(|e| e["cabecera"]["tipo"] == "firma_acta")
        .unwrap();
    tiene(
        &informe,
        &format!(
            "paso 9: en la posición {} del registro del órgano, M3 tiene el cargo con el que firma la entrada {firma_m3} (firma_acta)",
            ultima["n"]
        ),
    );
    tiene(
        &informe,
        "paso 10: el registro del órgano cierra el asunto en su último sello",
    );
}

/// El voto de bloqueo (D57, R7): con unas reglas que lo tienen y lo cuentan
/// como en contra, M2 bloquea. La instancia lo acepta, el cierre lo lleva
/// aparte en el recuento, el resultado lo cuenta como en contra (se rechaza)
/// y el acta lo dice. Todo verifica.
pub async fn voto_de_bloqueo<A: Almacen + 'static>(almacen: A) {
    let mut con_bloqueo = config();
    let org = con_bloqueo.organos.iter_mut().find(|o| o.id == ORGANO).unwrap();
    let sin = "  opciones: [a_favor, en_contra, abstencion]\n";
    assert!(org.yaml.contains(sin));
    // Con el recuento en el acta, que estas reglas no piden.
    let voto_de_cada_miembro = "    - voto_de_cada_miembro\n";
    assert!(org.yaml.contains(voto_de_cada_miembro));
    org.yaml = org
        .yaml
        .replace(
            sin,
            "  opciones: [a_favor, en_contra, abstencion, bloqueo]\n  bloqueo_cuenta_como: en_contra\n",
        )
        .replace(voto_de_cada_miembro, "    - voto_de_cada_miembro\n    - recuento\n");
    org.reglas = votaciones_reglas::cargar(&org.yaml).unwrap();
    let p = Prueba::con_config(almacen, con_bloqueo);
    let (codigo, cuerpo) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");

    // La página que firma ofrece el bloqueo y sabe cómo cuenta.
    let (codigo, organo) = p.al_organo_como("M2", "GET", "", None).await;
    assert_eq!(codigo, StatusCode::OK, "{organo}");
    assert_eq!(
        organo["reglas"]["voto"],
        json!({ "opciones": ["a_favor", "en_contra", "abstencion", "bloqueo"], "bloqueo_cuenta_como": "en_contra", "se_puede_cambiar_hasta_el_cierre": false, "fuera_de_la_plataforma": null })
    );
    let (codigo, del_asunto) = p
        .al_organo_como("M2", "GET", &format!("asuntos/{ASUNTO}/reglas"), None)
        .await;
    assert_eq!(codigo, StatusCode::OK, "{del_asunto}");
    assert_eq!(del_asunto["reglas"]["voto"], organo["reglas"]["voto"]);

    p.a_las(5 * 60);
    let texto = "Se acuerda comprar seis sillas para la sala de reuniones, por un máximo de 600 euros.";
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": texto })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(3 * DIA);
    p.avanzar().await;
    for (miembro, opcion, cuando) in [
        ("M1", "a_favor", 3 * DIA + 2 * HORA),
        ("M2", "bloqueo", 4 * DIA),
        ("M3", "en_contra", 4 * DIA + 5 * HORA),
    ] {
        p.a_las(cuando);
        let (codigo, cuerpo) = p.votar(miembro, opcion).await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }
    p.a_las(5 * DIA);
    p.avanzar().await;
    let exp = p.exportacion().await;
    let cierre = exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["cabecera"]["tipo"] == "cierre")
        .expect("el cierre");
    assert_eq!(
        cierre["contenido"]["recuento"],
        json!({ "a_favor": 1, "en_contra": 1, "abstencion": 0, "bloqueo": 1 })
    );
    assert_eq!(cierre["contenido"]["resultado"], "rechazado");

    let acta = p.firmar_acta(5 * DIA + 2 * HORA).await;
    let texto_acta = String::from_utf8(acta.clone()).unwrap();
    for linea in [
        "M2, secretaria: bloqueo",
        "Recuento: 1 a favor, 1 en contra, 0 abstenciones y 1 bloqueo, que cuenta como en contra.",
        "(1 a favor, 2 en contra).",
    ] {
        assert!(texto_acta.contains(linea), "falta «{linea}»:\n{texto_acta}");
    }
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    tiene(
        &informe,
        "cierre 6: nivel 2: el resultado «rechazado» es el que dan las reglas",
    );
    tiene(&informe, "acta firmada: levanta, visa");
    p.volcar("voto_de_bloqueo", &exp, &acta).await;
}

/// Lo que hace falta para votar en un asunto por escrito: abierto, con su
/// propuesta y la votación abierta.
async fn hasta_votar<A: Almacen + 'static>(p: &Prueba<A>) {
    let (codigo, cuerpo) = p.abrir().await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(HORA);
    let (codigo, cuerpo) = p.post("propuesta", &json!({ "texto": "Propuesta de prueba." })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(3 * DIA);
    p.avanzar().await;
}

/// El contenido del cierre de un asunto.
fn cierre_de(exp: &Value) -> &Value {
    let entradas = exp["entradas"].as_array().unwrap();
    &entradas
        .iter()
        .find(|e| e["cabecera"]["tipo"] == "cierre")
        .expect("el cierre")["contenido"]
}

/// Con unas reglas que no permiten cambiar el voto, la instancia rechaza el
/// segundo (D67). Si una versión anterior ya lo había guardado, el asunto
/// sigue: cuenta el primero, en el cierre y en el acta, y el verificador avisa.
pub async fn voto_repetido<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    hasta_votar(&p).await;
    p.a_las(3 * DIA + 2 * HORA);
    assert_eq!(p.votar("M1", "a_favor").await.0, StatusCode::CREATED);
    assert_eq!(p.votar("M2", "a_favor").await.0, StatusCode::CREATED);
    let antes = p.exportacion().await;
    p.a_las(4 * DIA);
    // Ni con otra opción ni con la misma.
    for opcion in ["en_contra", "a_favor"] {
        let (codigo, cuerpo) = p.votar("M2", opcion).await;
        assert_eq!(codigo, StatusCode::CONFLICT, "{cuerpo}");
        assert!(
            cuerpo
                .to_string()
                .contains("M2 ya ha votado en la ronda 1, y las reglas no permiten cambiar el voto"),
            "{cuerpo}"
        );
    }
    assert_eq!(p.exportacion().await, antes, "un voto rechazado no deja rastro");

    // El segundo voto que guardó una versión anterior: directo al almacén.
    let votacion = antes["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .rfind(|e| e["cabecera"]["tipo"] == "apertura_votacion")
        .unwrap()["contenido"]
        .clone();
    let campos = json!({ "ronda": 1, "sha256_texto": votacion["sha256_texto"], "opcion": "en_contra" });
    let segundo = p.acto_firmado("voto", "M2", campos, &p.passkey("M2")).await;
    p.estado
        .almacen
        .anadir(ORGANO, Some(ASUNTO), "voto", &p.fecha(), &segundo, &[7; 32])
        .await
        .unwrap();

    // M3 vota igual, y el asunto llega al acta.
    p.a_las(4 * DIA + 5 * HORA);
    let (codigo, cuerpo) = p.votar("M3", "en_contra").await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    p.a_las(5 * DIA);
    p.avanzar().await;
    let exp = p.exportacion().await;
    let cierre = cierre_de(&exp);
    assert_eq!(cierre["votos"].as_array().unwrap().len(), 4);
    assert_eq!(
        cierre["recuento"],
        json!({ "a_favor": 2, "en_contra": 1, "abstencion": 0 })
    );
    assert_eq!(cierre["quorum"]["asistentes"], 3);
    assert_eq!(cierre["resultado"], "adoptado");
    let acta = p.firmar_acta(5 * DIA + 2 * HORA).await;
    let texto_acta = String::from_utf8(acta.clone()).unwrap();
    assert!(texto_acta.contains("M2, secretaria: a favor"), "{texto_acta}");
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    assert!(
        informe
            .avisos
            .iter()
            .any(|a| a.contains("M2 ya había votado en la ronda 1") && a.contains("vale el de la entrada")),
        "{:#?}",
        informe.avisos
    );
    p.volcar("voto_repetido", &exp, &acta).await;
}

/// Un miembro firma el acta una vez con cada papel, y el acta visada no admite
/// más firmas (R9, #116). Si en el registro ya hay una firma repetida, porque la
/// aceptó una versión anterior, el asunto termina y se verifica igual.
pub async fn firma_del_acta_repetida<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    hasta_votar(&p).await;
    p.a_las(3 * DIA + 2 * HORA);
    for miembro in ["M1", "M2", "M3"] {
        assert_eq!(p.votar(miembro, "a_favor").await.0, StatusCode::CREATED);
    }
    p.a_las(5 * DIA);
    p.avanzar().await;
    let (codigo, acta) = p.acta().await;
    assert_eq!(codigo, StatusCode::OK);
    let firma = |papel: &str| json!({ "sha256_acta": sha256_hex(&acta), "papel": papel });

    p.a_las(5 * DIA + HORA);
    p.firmar_acta_como("M2", "levanta", &acta).await;
    let antes = p.exportacion().await;
    p.a_las(5 * DIA + 2 * HORA);
    let (codigo, cuerpo) = p.acto("firma_acta", "M2", firma("levanta")).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "{cuerpo}");
    assert!(
        cuerpo
            .to_string()
            .contains("M2 ya ha firmado esta acta como quien la levanta"),
        "{cuerpo}"
    );
    // Con el otro papel no es una repetición: lo rechaza el verificador, por su cargo.
    let (codigo, cuerpo) = p.acto("firma_acta", "M2", firma("visa")).await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{cuerpo}");
    assert_eq!(p.exportacion().await, antes, "una firma rechazada no deja rastro");

    // La firma repetida que guardó una versión anterior: directo al almacén.
    let repetida = p
        .acto_firmado("firma_acta", "M2", firma("levanta"), &p.passkey("M2"))
        .await;
    p.estado
        .almacen
        .anadir(ORGANO, Some(ASUNTO), "firma_acta", &p.fecha(), &repetida, &[7; 32])
        .await
        .unwrap();

    // Falta el visto bueno: la repetida no cuenta por él.
    p.avanzar().await;
    assert!(!fases(&p.exportacion().await).contains(&"acta_visada".to_string()));
    p.a_las(5 * DIA + 3 * HORA);
    p.firmar_acta_como("M1", "visa", &acta).await;
    p.avanzar().await;
    let visada = p.exportacion().await;
    assert!(fases(&visada).contains(&"acta_visada".to_string()));

    // Visada, no admite más firmas.
    p.a_las(6 * DIA);
    for (miembro, papel) in [("M1", "visa"), ("M2", "levanta")] {
        let (codigo, cuerpo) = p.acto("firma_acta", miembro, firma(papel)).await;
        assert_eq!(codigo, StatusCode::CONFLICT, "{miembro}: {cuerpo}");
    }
    let (codigo, cuerpo) = p.acto("firma_acta", "M3", firma("levanta")).await;
    assert_eq!(codigo, StatusCode::CONFLICT, "{cuerpo}");
    assert!(
        cuerpo
            .to_string()
            .contains("ya tiene todas las firmas que piden las reglas"),
        "{cuerpo}"
    );
    assert_eq!(p.exportacion().await, visada, "una firma rechazada no deja rastro");

    let informe = p.verificar(&visada, Some(&acta)).await;
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    p.volcar("firma_del_acta_repetida", &visada, &acta).await;
}

/// Con unas reglas que permiten cambiar el voto hasta el cierre, entra el
/// segundo y cuenta el último, sin aviso (R7, D67).
pub async fn cambio_de_voto<A: Almacen + 'static>(almacen: A) {
    let mut con_cambio = config();
    let org = con_cambio.organos.iter_mut().find(|o| o.id == ORGANO).unwrap();
    let sin = "se_puede_cambiar_hasta_el_cierre: false";
    assert!(org.yaml.contains(sin));
    org.yaml = org.yaml.replace(sin, "se_puede_cambiar_hasta_el_cierre: true");
    org.reglas = votaciones_reglas::cargar(&org.yaml).unwrap();
    let p = Prueba::con_config(almacen, con_cambio);
    hasta_votar(&p).await;
    for (miembro, opcion, cuando) in [
        ("M1", "a_favor", 3 * DIA + 2 * HORA),
        ("M2", "a_favor", 4 * DIA),
        ("M3", "en_contra", 4 * DIA + 5 * HORA),
        ("M2", "en_contra", 4 * DIA + 6 * HORA),
    ] {
        p.a_las(cuando);
        let (codigo, cuerpo) = p.votar(miembro, opcion).await;
        assert_eq!(codigo, StatusCode::CREATED, "{miembro}: {cuerpo}");
    }
    p.a_las(5 * DIA);
    p.avanzar().await;
    let exp = p.exportacion().await;
    assert_eq!(
        cierre_de(&exp)["recuento"],
        json!({ "a_favor": 1, "en_contra": 2, "abstencion": 0 })
    );
    assert_eq!(cierre_de(&exp)["resultado"], "rechazado");
    let acta = p.firmar_acta(5 * DIA + 2 * HORA).await;
    assert!(
        String::from_utf8(acta.clone())
            .unwrap()
            .contains("M2, secretaria: en contra")
    );
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    sin_fallos(&informe);
    assert!(
        !informe.avisos.iter().any(|a| a.contains("ya había votado")),
        "{:#?}",
        informe.avisos
    );
    p.volcar("cambio_de_voto", &exp, &acta).await;
}

/// Quien ha votado y declara después un conflicto de intereses, con unas
/// reglas que lo excluyen de la votación, deja de contar (D69): el asunto se
/// cierra sin su voto. Antes no se podía cerrar. Y quien lo ha declarado no vota.
pub async fn conflicto_despues_de_votar<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    hasta_votar(&p).await;
    p.a_las(3 * DIA + 2 * HORA);
    for (miembro, opcion) in [("M1", "a_favor"), ("M2", "a_favor"), ("M3", "en_contra")] {
        assert_eq!(p.votar(miembro, opcion).await.0, StatusCode::CREATED);
    }
    p.a_las(4 * DIA);
    let (codigo, cuerpo) = p.acto("conflicto", "M3", json!({})).await;
    assert_eq!(codigo, StatusCode::CREATED, "{cuerpo}");
    // Ya no vota: lo dice el conflicto, no el voto repetido.
    let antes = p.exportacion().await;
    let (codigo, cuerpo) = p.votar("M3", "a_favor").await;
    assert_eq!(codigo, StatusCode::CONFLICT, "{cuerpo}");
    assert!(
        cuerpo
            .to_string()
            .contains("M3 declaró un conflicto de intereses, y las reglas lo excluyen de la votación"),
        "{cuerpo}"
    );
    assert_eq!(p.exportacion().await, antes, "un voto rechazado no deja rastro");

    p.a_las(5 * DIA);
    p.avanzar().await;
    let exp = p.exportacion().await;
    let cierre = cierre_de(&exp);
    assert_eq!(cierre["votos"].as_array().unwrap().len(), 3, "los cita todos");
    assert_eq!(
        cierre["recuento"],
        json!({ "a_favor": 2, "en_contra": 0, "abstencion": 0 })
    );
    assert_eq!(cierre["quorum"], json!({ "base": 2, "asistentes": 2, "cumple": true }));
    assert_eq!(cierre["resultado"], "adoptado");
    let acta = p.firmar_acta(5 * DIA + 2 * HORA).await;
    let texto_acta = String::from_utf8(acta.clone()).unwrap();
    assert!(
        texto_acta.contains("Exclusiones por conflicto de intereses: M3"),
        "{texto_acta}"
    );
    assert!(!texto_acta.contains("M3, tesoreria: en contra"), "{texto_acta}");
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    assert!(
        informe
            .avisos
            .iter()
            .any(|a| a.contains("su voto no cuenta en la ronda 1")),
        "{:#?}",
        informe.avisos
    );
    p.volcar("conflicto_despues_de_votar", &exp, &acta).await;
}

/// El conflicto declarado antes de votar, y el de todos los miembros con voto
/// después de votar: el asunto termina como dicen las reglas (R5, D69), también
/// si una versión anterior aceptó el voto de quien ya lo había declarado.
pub async fn conflicto_de_todos<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    hasta_votar(&p).await;
    p.a_las(3 * DIA + 2 * HORA);
    assert_eq!(p.acto("conflicto", "M2", json!({})).await.0, StatusCode::CREATED);
    assert_eq!(p.votar("M2", "a_favor").await.0, StatusCode::CONFLICT);
    // El voto que aceptó una versión anterior: directo al almacén.
    let exp = p.exportacion().await;
    let votacion = exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .rfind(|e| e["cabecera"]["tipo"] == "apertura_votacion")
        .unwrap()["contenido"]
        .clone();
    let campos = json!({ "ronda": 1, "sha256_texto": votacion["sha256_texto"], "opcion": "a_favor" });
    let voto = p.acto_firmado("voto", "M2", campos, &p.passkey("M2")).await;
    p.estado
        .almacen
        .anadir(ORGANO, Some(ASUNTO), "voto", &p.fecha(), &voto, &[7; 32])
        .await
        .unwrap();
    for miembro in ["M1", "M3"] {
        assert_eq!(p.votar(miembro, "a_favor").await.0, StatusCode::CREATED);
        assert_eq!(p.acto("conflicto", miembro, json!({})).await.0, StatusCode::CREATED);
    }
    p.a_las(5 * DIA);
    p.avanzar().await;
    let exp = p.exportacion().await;
    let cierre = cierre_de(&exp);
    assert_eq!(cierre["votos"].as_array().unwrap().len(), 3);
    assert_eq!(
        cierre["recuento"],
        json!({ "a_favor": 0, "en_contra": 0, "abstencion": 0 })
    );
    assert_eq!(cierre["resultado"], "elevado");
    let acta = p.firmar_acta(5 * DIA + 2 * HORA).await;
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    let sin_contar = informe
        .avisos
        .iter()
        .filter(|a| a.contains("su voto no cuenta en la ronda 1"));
    assert_eq!(sin_contar.count(), 3, "{:#?}", informe.avisos);
    p.volcar("conflicto_de_todos", &exp, &acta).await;
}

/// El voto firmado de quien no asiste a la sesión no entra: el motor de reglas
/// lo rechaza en el cierre, y la ronda se quedaría sin poder cerrarse. Si M3
/// firma su asistencia con la votación ya abierta, tampoco vota en ella.
pub async fn voto_de_quien_no_asiste<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    p.constituir_antes_de_t0().await;
    let (codigo, r) = p.abrir_en_sesion().await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    p.a_las(HORA);
    let (codigo, r) = p
        .post("propuesta", &json!({ "texto": "Se acuerda comprar seis sillas." }))
        .await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let (codigo, r) = p.convocar(4 * DIA).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    p.a_las(4 * DIA);
    for m in ["M1", "M2"] {
        let (codigo, r) = p.asistir(m).await;
        assert_eq!(codigo, StatusCode::CREATED, "{m}: {r}");
    }
    p.a_las(4 * DIA + 600);
    let (codigo, r) = p.post("sesion/votacion", &json!({ "convocatoria": "primera" })).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    p.a_las(4 * DIA + 900);
    let (codigo, r) = p.votar("M1", "a_favor").await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let antes = p.exportacion().await;
    let (codigo, r) = p.votar("M3", "en_contra").await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(
        r.to_string().contains("vota M3, que no asiste ni está representado"),
        "{r}"
    );
    assert_eq!(p.exportacion().await, antes);

    let (codigo, r) = p.asistir("M3").await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let (codigo, r) = p.votar("M3", "en_contra").await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");

    let (codigo, r) = p.votar("M2", "a_favor").await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    p.a_las(4 * DIA + 1800);
    let (codigo, r) = p.post("sesion/cierre", &json!({})).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
}

/// La configuración de prueba con una Junta que admite delegar el voto (R8).
fn config_con_delegacion(maximo: u32) -> Config {
    let mut config = config();
    let org = config.organos.iter_mut().find(|o| o.id == ORGANO).unwrap();
    let sin = "delegacion:\n  permitida: false\n";
    assert_eq!(org.yaml.matches(sin).count(), 1);
    org.yaml = org.yaml.replace(
        sin,
        &format!(
            "delegacion:\n  permitida: true\n  en: miembros_con_voto\n  maximo_por_persona: {maximo}\n  \
             constancia: firma_electronica\n  alcance: por_reunion\n"
        ),
    );
    org.reglas = votaciones_reglas::cargar(&org.yaml).unwrap();
    config
}

impl<A: Almacen + 'static> Prueba<A> {
    /// Un asunto en sesión, con su propuesta y convocado para cuatro días
    /// después de `t0`. El reloj se queda en esa hora.
    async fn sesion_convocada(&self) {
        self.constituir_antes_de_t0().await;
        let (codigo, r) = self.abrir_en_sesion().await;
        assert_eq!(codigo, StatusCode::CREATED, "{r}");
        self.a_las(HORA);
        let (codigo, r) = self
            .post("propuesta", &json!({ "texto": "Se acuerda comprar seis sillas." }))
            .await;
        assert_eq!(codigo, StatusCode::CREATED, "{r}");
        let (codigo, r) = self.convocar(4 * DIA).await;
        assert_eq!(codigo, StatusCode::CREATED, "{r}");
        self.a_las(4 * DIA);
    }

    /// `de` firma la delegación de su voto en `en` para la última convocatoria.
    async fn delegar(&self, de: &str, en: &str) -> (StatusCode, Value) {
        let convocatoria = self.hash_de_la_ultima("convocatoria").await;
        self.acto("delegacion", de, json!({ "convocatoria": convocatoria, "en": en }))
            .await
    }

    /// La delegación que aceptó una versión anterior: directa al almacén.
    async fn delegar_sin_comprobar(&self, de: &str, en: &str) {
        let convocatoria = self.hash_de_la_ultima("convocatoria").await;
        let campos = json!({ "convocatoria": convocatoria, "en": en });
        let acto = self.acto_firmado("delegacion", de, campos, &self.passkey(de)).await;
        self.estado
            .almacen
            .anadir(ORGANO, Some(ASUNTO), "delegacion", &self.fecha(), &acto, &[7; 32])
            .await
            .unwrap();
    }

    /// `quien` firma su asistencia (`asistencia`) o que se va (`retirada`).
    pub async fn en_la_sala(&self, tipo: &str, quien: &str) {
        let convocatoria = self.hash_de_la_ultima("convocatoria").await;
        let (codigo, r) = self.acto(tipo, quien, json!({ "convocatoria": convocatoria })).await;
        assert_eq!(codigo, StatusCode::CREATED, "{tipo} de {quien}: {r}");
    }

    /// Abre la votación de la sesión, votan `votan` a favor, y la cierra: el
    /// asunto llega al acta y verifica. Devuelve el cierre y los avisos de las
    /// delegaciones.
    async fn votar_y_cerrar_la_sesion(&self, nombre: &str, votan: &[&str]) -> (Value, Vec<String>) {
        self.a_las(4 * DIA + 600);
        let (codigo, r) = self
            .post("sesion/votacion", &json!({ "convocatoria": "primera" }))
            .await;
        assert_eq!(codigo, StatusCode::CREATED, "{r}");
        self.a_las(4 * DIA + 900);
        for m in votan {
            let (codigo, r) = self.votar(m, "a_favor").await;
            assert_eq!(codigo, StatusCode::CREATED, "{m}: {r}");
        }
        self.a_las(4 * DIA + 1800);
        let (codigo, r) = self.post("sesion/cierre", &json!({})).await;
        assert_eq!(codigo, StatusCode::CREATED, "{r}");
        self.avanzar().await;
        let acta = self.firmar_acta(4 * DIA + 2 * HORA).await;
        let exp = self.exportacion().await;
        let informe = self.verificar(&exp, Some(&acta)).await;
        assert!(informe.verifica(), "{:#?}", informe.fallos);
        self.volcar(nombre, &exp, &acta).await;
        let avisos = informe
            .avisos
            .into_iter()
            .filter(|a| a.contains("(delegacion)"))
            .collect();
        (cierre_de(&exp).clone(), avisos)
    }
}

/// Sin delegación en las reglas (R8), la instancia la rechaza sin escribir
/// nada (D70, #132).
pub async fn delegacion_que_las_reglas_no_admiten<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    p.sesion_convocada().await;
    let antes = p.exportacion().await;
    let (codigo, r) = p.delegar("M3", "M1").await;
    assert_eq!(codigo, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(
        r.to_string().contains("las reglas no admiten la delegación de voto"),
        "{r}"
    );
    assert_eq!(p.exportacion().await, antes, "una delegación rechazada no deja rastro");
}

/// Un registro que ya lleva una delegación que las reglas no admiten, porque la
/// aceptó una versión anterior, se cierra sin contarla y con un aviso (D70).
pub async fn delegacion_que_ya_estaba<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    p.sesion_convocada().await;
    p.en_la_sala("asistencia", "M1").await;
    p.en_la_sala("asistencia", "M2").await;
    p.delegar_sin_comprobar("M3", "M1").await;
    let (cierre, avisos) = p
        .votar_y_cerrar_la_sesion("delegacion_que_ya_estaba", &["M1", "M2"])
        .await;
    assert_eq!(cierre["quorum"], json!({ "base": 3, "asistentes": 2, "cumple": true }));
    assert_eq!(cierre["resultado"], "adoptado");
    assert_eq!(avisos.len(), 1, "{avisos:#?}");
    assert!(
        avisos[0]
            .contains("la delegación de M3 en M1 no cuenta en la ronda 1: las reglas no admiten la delegación de voto"),
        "{avisos:#?}"
    );
}

/// Con delegación en las reglas, la que vale cuenta para el quórum, sin aviso.
/// Se puede delegar en quien todavía no ha firmado su asistencia.
pub async fn delegacion_que_cuenta<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_delegacion(1));
    p.sesion_convocada().await;
    let (codigo, r) = p.delegar("M3", "M1").await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    p.en_la_sala("asistencia", "M1").await;
    p.en_la_sala("asistencia", "M2").await;
    let (cierre, avisos) = p.votar_y_cerrar_la_sesion("delegacion_que_cuenta", &["M1", "M2"]).await;
    assert_eq!(cierre["quorum"], json!({ "base": 3, "asistentes": 3, "cumple": true }));
    assert!(avisos.is_empty(), "{avisos:#?}");
}

/// Lo que la instancia rechaza al llegar, con unas reglas que admiten delegar
/// (D70): en uno mismo, la de quien asiste y la que pasa del máximo.
pub async fn delegaciones_que_no_entran<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_delegacion(1));
    p.sesion_convocada().await;
    p.en_la_sala("asistencia", "M1").await;
    let antes = p.exportacion().await;
    for (de, en, esperado, texto) in [
        ("M3", "M3", StatusCode::UNPROCESSABLE_ENTITY, "nadie delega en sí mismo"),
        ("M1", "M2", StatusCode::CONFLICT, "M1 asiste"),
    ] {
        let (codigo, r) = p.delegar(de, en).await;
        assert_eq!(codigo, esperado, "{de} en {en}: {r}");
        assert!(r.to_string().contains(texto), "{r}");
    }
    assert_eq!(p.exportacion().await, antes);
    assert_eq!(p.delegar("M2", "M1").await.0, StatusCode::CREATED);
    let (codigo, r) = p.delegar("M3", "M1").await;
    assert_eq!(codigo, StatusCode::CONFLICT, "{r}");
    assert!(r.to_string().contains("M1 ya recibe el máximo de delegaciones"), "{r}");
    // Repetir la misma no suma otra: la última sustituye a la anterior.
    let (codigo, r) = p.delegar("M2", "M1").await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    // Quien se va puede delegar.
    p.en_la_sala("asistencia", "M3").await;
    p.en_la_sala("retirada", "M1").await;
    let (codigo, r) = p.delegar("M1", "M3").await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
}

/// Las que dejan de valer después de entrar no cuentan, y la ronda se cierra
/// (D70): quien delega asiste, o su representante no viene o se va.
pub async fn delegaciones_que_dejan_de_valer<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_delegacion(2));
    p.sesion_convocada().await;
    // M3 delega en M2, que no vendrá, y cambia a M1; al final, asiste.
    for en in ["M2", "M1"] {
        let (codigo, r) = p.delegar("M3", en).await;
        assert_eq!(codigo, StatusCode::CREATED, "{r}");
    }
    // M2 delega en M3, que se va antes de abrir la votación.
    assert_eq!(p.delegar("M2", "M3").await.0, StatusCode::CREATED);
    p.en_la_sala("asistencia", "M1").await;
    p.en_la_sala("asistencia", "M3").await;
    p.en_la_sala("retirada", "M3").await;
    let (cierre, avisos) = p
        .votar_y_cerrar_la_sesion("delegaciones_que_dejan_de_valer", &["M1"])
        .await;
    // M3 ya no asiste, y su última delegación, en M1, vuelve a contar.
    assert_eq!(cierre["quorum"], json!({ "base": 3, "asistentes": 2, "cumple": true }));
    assert_eq!(avisos.len(), 2, "{avisos:#?}");
    assert!(avisos[0].contains("la delegación de M3 en M2 no cuenta en la ronda 1: M3 delegó después otra vez"));
    assert!(avisos[1].contains("la delegación de M2 en M3 no cuenta en la ronda 1: M3 no asiste"));
}

/// Quien delega y después asiste, vota él: su asistencia prevalece (D70).
pub async fn delegar_y_asistir<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_delegacion(1));
    p.sesion_convocada().await;
    assert_eq!(p.delegar("M3", "M1").await.0, StatusCode::CREATED);
    p.en_la_sala("asistencia", "M1").await;
    p.en_la_sala("asistencia", "M3").await;
    let (cierre, avisos) = p.votar_y_cerrar_la_sesion("delegar_y_asistir", &["M1", "M3"]).await;
    assert_eq!(cierre["quorum"], json!({ "base": 3, "asistentes": 2, "cumple": true }));
    assert_eq!(avisos.len(), 1, "{avisos:#?}");
    assert!(avisos[0].contains("la delegación de M3 en M1 no cuenta en la ronda 1: M3 asiste"));
}

impl<A: Almacen + 'static> Prueba<A> {
    /// Los campos del voto de un representante en nombre de `de`, en la última
    /// ronda abierta y con la última delegación que firmó `firmada_por` (D71).
    async fn por_otro(&self, de: &str, firmada_por: &str, opcion: &str) -> Value {
        let exp = self.exportacion().await;
        let entradas = exp["entradas"].as_array().unwrap();
        let ultima = |tipo: &str| entradas.iter().rfind(|e| e["cabecera"]["tipo"] == tipo).unwrap();
        let votacion = &ultima("apertura_votacion")["contenido"];
        let delegacion = entradas
            .iter()
            .rfind(|e| e["cabecera"]["tipo"] == "delegacion" && e["contenido"]["acto"]["miembro"] == firmada_por)
            .unwrap();
        json!({
            "ronda": votacion["ronda"], "sha256_texto": votacion["sha256_texto"], "opcion": opcion,
            "en_nombre_de": de, "delegacion": hash_entrada(&delegacion["cabecera"]).unwrap(),
        })
    }

    /// `por` vota en nombre de `de`, que delegó en él.
    async fn votar_por(&self, por: &str, de: &str, opcion: &str) -> (StatusCode, Value) {
        let campos = self.por_otro(de, de, opcion).await;
        self.acto("voto_delegado", por, campos).await
    }

    /// Un acto que se rechaza con este código y este texto, sin escribir nada.
    async fn se_rechaza(&self, tipo: &str, miembro: &str, campos: Value, esperado: StatusCode, texto: &str) {
        let antes = self.exportacion().await;
        let (codigo, r) = self.acto(tipo, miembro, campos).await;
        assert_eq!(codigo, esperado, "{texto}: {r}");
        assert!(r.to_string().contains(texto), "falta «{texto}»: {r}");
        assert_eq!(self.exportacion().await, antes, "{texto}");
    }
}

/// Las líneas del acta que tienen que estar.
fn lleva(acta: &[u8], lineas: &[&str]) {
    let texto = String::from_utf8(acta.to_vec()).unwrap();
    for linea in lineas {
        assert!(texto.contains(linea), "falta «{linea}»:\n{texto}");
    }
}

/// Un representante vota por quien delegó en él, y su voto decide (D71). El
/// acta dice quién lo representa y qué voto firmó, y todo verifica. Un acta de
/// antes de D71, que no lo decía, se sigue generando igual.
pub async fn voto_en_nombre_de_quien_delega<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_delegacion(1));
    p.sesion_convocada().await;
    assert_eq!(p.delegar("M3", "M1").await.0, StatusCode::CREATED);
    p.en_la_sala("asistencia", "M1").await;
    p.en_la_sala("asistencia", "M2").await;
    p.a_las(4 * DIA + 600);
    p.abrir_la_ronda().await;
    p.a_las(4 * DIA + 900);
    for (m, opcion) in [("M1", "a_favor"), ("M2", "en_contra")] {
        let (codigo, r) = p.votar(m, opcion).await;
        assert_eq!(codigo, StatusCode::CREATED, "{m}: {r}");
    }
    let (codigo, r) = p.votar_por("M1", "M3", "a_favor").await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    // Las reglas no permiten cambiar el voto, tampoco el de otro (D67).
    let otra_vez = p.por_otro("M3", "M3", "en_contra").await;
    p.se_rechaza(
        "voto_delegado",
        "M1",
        otra_vez,
        StatusCode::CONFLICT,
        "M1 ya ha votado en nombre de M3",
    )
    .await;
    p.a_las(4 * DIA + 1800);
    let cierre = p.cerrar_la_ronda().await;
    assert_eq!(
        cierre["recuento"],
        json!({ "a_favor": 2, "en_contra": 1, "abstencion": 0 })
    );
    assert_eq!(cierre["quorum"], json!({ "base": 3, "asistentes": 3, "cumple": true }));
    assert_eq!(cierre["resultado"], "adoptado");
    let tarde = p.por_otro("M3", "M3", "a_favor").await;
    let cerrada = "la ronda 1 ya está cerrada";
    p.se_rechaza("voto_delegado", "M1", tarde, StatusCode::UNPROCESSABLE_ENTITY, cerrada)
        .await;

    p.avanzar().await;
    let acta = p.firmar_acta(4 * DIA + 2 * HORA).await;
    let exp = p.exportacion().await;
    let n = exp["entradas"]
        .as_array()
        .unwrap()
        .iter()
        .position(|e| e["cabecera"]["tipo"] == "delegacion")
        .unwrap();
    let representados =
        format!("Representados: M3, tesoreria, por M1, presidencia (delegación en la entrada {n} del registro).\n");
    let firmados = "Votos firmados por un representante: 1 (M1, presidencia, en nombre de M3, tesoreria).\n";
    lleva(
        &acta,
        &[
            "  M3, tesoreria: a favor (lo firma M1, presidencia, en su nombre)\n",
            &representados,
            firmados,
        ],
    );
    let informe = p.verificar(&exp, Some(&acta)).await;
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    tiene(&informe, "firma de M1 en nombre de M3");
    tiene(&informe, "acta: coincide con el registro y con el sello del cierre");
    p.volcar("voto_en_nombre_de_quien_delega", &exp, &acta).await;
}

/// Un acta escrita antes de D71 no decía quién estaba representado: se sigue
/// pudiendo leer, y ninguna otra pasa por ella.
pub async fn acta_de_antes_de_los_representados<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_delegacion(1));
    p.sesion_convocada().await;
    assert_eq!(p.delegar("M3", "M1").await.0, StatusCode::CREATED);
    p.en_la_sala("asistencia", "M1").await;
    p.en_la_sala("asistencia", "M2").await;
    p.votar_y_cerrar_la_sesion("acta_de_antes_de_los_representados", &["M1", "M2"])
        .await;
    let acta = String::from_utf8(p.acta().await.1).unwrap();
    let nuevas = |l: &&str| l.starts_with("Representados: ") || l.starts_with("Votos firmados por un representante: ");
    assert_eq!(acta.lines().filter(nuevas).count(), 2, "{acta}");
    assert!(
        acta.contains("Votos firmados por un representante: ninguno.\n"),
        "{acta}"
    );
    let de_antes: String = acta.lines().filter(|l| !nuevas(l)).map(|l| format!("{l}\n")).collect();
    let exp = p.exportacion().await;
    for (texto, esperada) in [(&acta, true), (&de_antes, true), (&format!("{acta}\n"), false)] {
        let leida = acta_escrita(&exp, &p.config, &sha256_hex(texto.as_bytes())).unwrap();
        assert_eq!(leida.as_ref(), esperada.then_some(texto));
    }
}

/// Los votos delegados que la instancia ya sabe que no valen no entran (D71).
pub async fn votos_delegados_que_no_entran<A: Almacen + 'static>(almacen: A) {
    const NO_VALE: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;
    let p = Prueba::con_config(almacen, config_con_delegacion(1));
    p.sesion_convocada().await;
    assert_eq!(p.delegar("M3", "M1").await.0, StatusCode::CREATED);
    assert_eq!(p.delegar("M2", "M3").await.0, StatusCode::CREATED);
    for m in ["M1", "M2"] {
        p.en_la_sala("asistencia", m).await;
    }
    p.a_las(4 * DIA + 600);
    p.abrir_la_ronda().await;
    p.a_las(4 * DIA + 900);
    let con = |mut campos: Value, clave: &str, valor: Value| {
        campos[clave] = valor;
        campos
    };
    let bueno = p.por_otro("M3", "M3", "a_favor").await;
    for (quien, campos, esperado, texto) in [
        // Una delegación que no es de quien dice, o no es en quien firma.
        ("M2", bueno.clone(), NO_VALE, "la delegación que cita no es de M3 en M2"),
        (
            "M1",
            p.por_otro("M3", "M2", "a_favor").await,
            NO_VALE,
            "no es de M3 en M1",
        ),
        (
            "M1",
            con(bueno.clone(), "delegacion", json!("0".repeat(64))),
            NO_VALE,
            "no cita una delegación anterior del registro",
        ),
        (
            "M1",
            con(bueno.clone(), "opcion", json!("quizas")),
            NO_VALE,
            "la opción de voto",
        ),
        // Quien delegó asiste: vota él.
        (
            "M3",
            p.por_otro("M2", "M2", "a_favor").await,
            StatusCode::CONFLICT,
            "M2 asiste",
        ),
    ] {
        p.se_rechaza("voto_delegado", quien, campos, esperado, texto).await;
    }
    // Quien delegó firma su voto, y prevalece el suyo.
    let (codigo, r) = p.votar("M3", "en_contra").await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let ya = "M3 ya ha firmado su voto en la ronda 1: vale ese";
    p.se_rechaza("voto_delegado", "M1", bueno, StatusCode::CONFLICT, ya)
        .await;
}

/// Si quien delegó firma su voto después de su representante, cuenta el suyo
/// (D71), y el acta lo dice así.
pub async fn el_titular_prevalece<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_delegacion(1));
    p.sesion_convocada().await;
    assert_eq!(p.delegar("M3", "M1").await.0, StatusCode::CREATED);
    p.en_la_sala("asistencia", "M1").await;
    p.en_la_sala("asistencia", "M2").await;
    p.a_las(4 * DIA + 600);
    p.abrir_la_ronda().await;
    p.a_las(4 * DIA + 900);
    assert_eq!(p.votar_por("M1", "M3", "a_favor").await.0, StatusCode::CREATED);
    for (m, opcion) in [("M3", "en_contra"), ("M1", "a_favor"), ("M2", "en_contra")] {
        let (codigo, r) = p.votar(m, opcion).await;
        assert_eq!(codigo, StatusCode::CREATED, "{m}: {r}");
    }
    p.a_las(4 * DIA + 1800);
    let cierre = p.cerrar_la_ronda().await;
    assert_eq!(cierre["votos"].as_array().unwrap().len(), 4);
    assert_eq!(
        cierre["recuento"],
        json!({ "a_favor": 1, "en_contra": 2, "abstencion": 0 })
    );
    p.avanzar().await;
    let acta = p.firmar_acta(4 * DIA + 2 * HORA).await;
    lleva(
        &acta,
        &[
            "  M3, tesoreria: en contra\n",
            "Representados: M3, tesoreria, por M1, presidencia",
            "Votos firmados por un representante: ninguno.\n",
        ],
    );
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    p.volcar("el_titular_prevalece", &exp, &acta).await;
}

/// A quien representa lo excluye de la votación un conflicto (D69): no vota por
/// nadie (D71). El voto que ya había firmado se queda y no cuenta, ni en el
/// cierre ni en el acta.
pub async fn representante_con_conflicto<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_delegacion(2));
    p.sesion_convocada().await;
    assert_eq!(p.delegar("M3", "M1").await.0, StatusCode::CREATED);
    p.en_la_sala("asistencia", "M1").await;
    p.en_la_sala("asistencia", "M2").await;
    p.a_las(4 * DIA + 600);
    p.abrir_la_ronda().await;
    p.a_las(4 * DIA + 900);
    assert_eq!(p.votar_por("M1", "M3", "en_contra").await.0, StatusCode::CREATED);
    assert_eq!(p.acto("conflicto", "M1", json!({})).await.0, StatusCode::CREATED);
    assert_eq!(p.votar("M2", "a_favor").await.0, StatusCode::CREATED);
    p.a_las(4 * DIA + 1800);
    let cierre = p.cerrar_la_ronda().await;
    assert_eq!(
        cierre["recuento"],
        json!({ "a_favor": 1, "en_contra": 0, "abstencion": 0 })
    );
    p.avanzar().await;
    let acta = p.firmar_acta(4 * DIA + 2 * HORA).await;
    lleva(
        &acta,
        &[
            "  M3, tesoreria: no vota\n",
            "Votos firmados por un representante: ninguno.\n",
        ],
    );
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    assert!(informe.verifica(), "{:#?}", informe.fallos);
    p.volcar("representante_con_conflicto", &exp, &acta).await;
}

/// El conflicto declarado antes de votar por otro: el voto no entra (D71).
pub async fn no_vota_por_otros_con_conflicto<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_delegacion(1));
    p.sesion_convocada().await;
    assert_eq!(p.delegar("M3", "M1").await.0, StatusCode::CREATED);
    p.en_la_sala("asistencia", "M1").await;
    p.en_la_sala("asistencia", "M2").await;
    p.a_las(4 * DIA + 600);
    p.abrir_la_ronda().await;
    p.a_las(4 * DIA + 900);
    assert_eq!(p.acto("conflicto", "M1", json!({})).await.0, StatusCode::CREATED);
    let campos = p.por_otro("M3", "M3", "a_favor").await;
    let excluido = "a M1 lo excluye de la votación el conflicto de intereses";
    p.se_rechaza("voto_delegado", "M1", campos, StatusCode::CONFLICT, excluido)
        .await;
}

/// Con votos en papel (D68) y delegación: el voto del representante prevalece
/// sobre el registrado, y después no se registra otro (D71).
pub async fn el_representante_prevalece_sobre_lo_registrado<A: Almacen + 'static>(almacen: A) {
    let con_delegacion = [(
        "delegacion:\n  permitida: false\n",
        "delegacion:\n  permitida: true\n  en: miembros_con_voto\n  maximo_por_persona: 1\n  \
         constancia: firma_electronica\n  alcance: por_reunion\n",
    )];
    let p = Prueba::con_config(almacen, con_votos_fuera_y(&con_delegacion));
    p.sesion_con_miembro_sin_credencial("mixta").await;
    assert_eq!(p.delegar("M3", "M1").await.0, StatusCode::CREATED);
    p.asisten(&["M1", "M2"]).await;
    p.a_las(4 * DIA + 10 * 60);
    p.abrir_la_ronda().await;
    p.a_las(4 * DIA + 15 * 60);
    p.registrar(p.votos_en("papel", &[("M3", "en_contra")]).await).await;
    let (codigo, r) = p.votar_por("M1", "M3", "a_favor").await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let otro = p.votos_en("papel", &[("M3", "en_contra")]).await;
    let ya = "M1 ya ha votado en nombre de M3 en la ronda 1: vale ese";
    p.no_se_registra(otro, StatusCode::CONFLICT, ya).await;
    for m in ["M1", "M2"] {
        assert_eq!(p.votar(m, "a_favor").await.0, StatusCode::CREATED);
    }
    p.a_las(4 * DIA + 30 * 60);
    let cierre = p.cerrar_la_ronda().await;
    assert_eq!(
        cierre["recuento"],
        json!({ "a_favor": 3, "en_contra": 0, "abstencion": 0 })
    );
    assert_eq!(cierre.get("registrados"), None);
    let acta = p.firmar_acta(4 * DIA + 3 * HORA).await;
    lleva(
        &acta,
        &[
            "  M3, tesoreria: a favor (lo firma M1, presidencia, en su nombre)\n",
            "Votos registrados: ninguno.\n",
        ],
    );
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    assert!(informe.fallos.is_empty(), "{:#?}", informe.fallos);
    p.volcar("el_representante_prevalece_sobre_lo_registrado", &exp, &acta)
        .await;
}

impl<A: Almacen + 'static> Prueba<A> {
    /// Una sesión en un órgano que admite votos fuera de la plataforma (D68),
    /// con M5 en el censo y sin credencial. M1 la convoca para cuatro días
    /// después de `t0`, con esta forma, y el reloj se queda en esa hora.
    async fn sesion_con_miembro_sin_credencial(&self, forma: &str) {
        self.constituir_antes_de_t0().await;
        let entra = self
            .acto_del_registro(
                "composicion",
                json!({ "cambios": [{ "entra": "M5", "cargo": "vocalia", "voto": true }] }),
            )
            .await;
        let firmas = [self.firma_con("M2", &self.passkey("M2"), &entra)];
        let (codigo, r) = self.enviar_al_registro("M2", &entra, &firmas).await;
        assert_eq!(codigo, StatusCode::CREATED, "{r}");
        let (codigo, r) = self.abrir_en_sesion().await;
        assert_eq!(codigo, StatusCode::CREATED, "{r}");
        self.a_las(HORA);
        let texto = json!({ "texto": "Se acuerda comprar seis sillas." });
        let (codigo, r) = self.post("propuesta", &texto).await;
        assert_eq!(codigo, StatusCode::CREATED, "{r}");
        let campos = json!({
            "forma": forma, "primera": fecha_rfc3339(self.t0 + 4 * DIA).unwrap(),
            "canales": ["plataforma", "correo_electronico"],
        });
        let (codigo, r) = self.acto("convocatoria", "M1", campos).await;
        assert_eq!(codigo, StatusCode::CREATED, "{r}");
        self.a_las(4 * DIA);
    }

    async fn asisten(&self, miembros: &[&str]) {
        for m in miembros {
            let (codigo, r) = self.asistir(m).await;
            assert_eq!(codigo, StatusCode::CREATED, "{m}: {r}");
        }
    }

    /// M2, que registra, y M1, que confirma, envían lo registrado: se acepta.
    async fn registrar(&self, campos: Value) {
        let contenido = self.registrado(&["M2", "M1"], campos).await;
        let (codigo, r) = self.post_como("M1", "actos", &contenido).await;
        assert_eq!(codigo, StatusCode::CREATED, "{r}");
    }

    /// Se rechaza con este código y este texto, y no se escribe nada.
    async fn no_entra(&self, contenido: &Value, esperado: StatusCode, texto: &str) {
        let antes = self.exportacion().await;
        let (codigo, r) = self.post_como("M2", "actos", contenido).await;
        assert_eq!(codigo, esperado, "{texto}: {r}");
        assert!(r.to_string().contains(texto), "falta «{texto}»: {r}");
        assert_eq!(self.exportacion().await, antes, "{texto}");
    }

    async fn no_se_registra(&self, campos: Value, esperado: StatusCode, texto: &str) {
        let contenido = self.registrado(&["M2", "M1"], campos).await;
        self.no_entra(&contenido, esperado, texto).await;
    }

    async fn abrir_la_ronda(&self) {
        let primera = json!({ "convocatoria": "primera" });
        let (codigo, r) = self.post("sesion/votacion", &primera).await;
        assert_eq!(codigo, StatusCode::CREATED, "{r}");
    }

    async fn cerrar_la_ronda(&self) -> Value {
        let (codigo, r) = self.post("sesion/cierre", &json!({})).await;
        assert_eq!(codigo, StatusCode::CREATED, "{r}");
        let exp = self.exportacion().await;
        exp["entradas"]
            .as_array()
            .unwrap()
            .iter()
            .rfind(|e| e["cabecera"]["tipo"] == "cierre")
            .unwrap()["contenido"]
            .clone()
    }
}

/// Las reglas de [`config_con_votos_fuera`], con estos cambios en el YAML.
fn con_votos_fuera_y(cambios: &[(&str, &str)]) -> Config {
    let mut config = config_con_votos_fuera();
    let org = config.organos.iter_mut().find(|o| o.id == ORGANO).unwrap();
    for (sin, con) in cambios {
        assert_eq!(org.yaml.matches(sin).count(), 1, "{sin}");
        org.yaml = org.yaml.replace(sin, con);
    }
    org.reglas = votaciones_reglas::cargar(&org.yaml).unwrap();
    config
}

/// Los votos en papel, de la apertura al acta visada (D68). M5 no tiene
/// credencial. M2 registra y M1 confirma su asistencia y su voto, y los de M3,
/// que después firma el suyo: vale el que firma. El cierre y el acta dicen
/// cuántos votos son registrados, y el verificador lo da por bueno.
pub async fn votos_registrados_en_la_sesion<A: Almacen + 'static>(almacen: A) {
    let con_asistentes = [("    - sistema_seguido\n", "    - sistema_seguido\n    - asistentes\n")];
    let p = Prueba::con_config(almacen, con_votos_fuera_y(&con_asistentes));
    p.sesion_con_miembro_sin_credencial("presencial").await;

    // Quien registra y quien confirma firman antes su propia asistencia.
    let asistencia = json!({ "que": "asistencia", "miembros": ["M3", "M5"] });
    let sin_asistir = StatusCode::UNPROCESSABLE_ENTITY;
    p.no_se_registra(asistencia.clone(), sin_asistir, "no ha firmado su asistencia")
        .await;
    p.asisten(&["M1", "M2"]).await;
    p.registrar(asistencia).await;

    p.a_las(4 * DIA + 10 * 60);
    p.abrir_la_ronda().await;
    p.a_las(4 * DIA + 15 * 60);
    let (codigo, r) = p.votar("M1", "a_favor").await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let votos = p.votos_en("papel", &[("M3", "a_favor"), ("M5", "a_favor")]).await;
    p.registrar(votos).await;
    p.a_las(4 * DIA + 18 * 60);
    for (m, opcion) in [("M3", "en_contra"), ("M2", "a_favor")] {
        let (codigo, r) = p.votar(m, opcion).await;
        assert_eq!(codigo, StatusCode::CREATED, "{m}: {r}");
    }
    p.a_las(4 * DIA + 30 * 60);
    let cierre = p.cerrar_la_ronda().await;
    assert_eq!(cierre["votos"].as_array().unwrap().len(), 4);
    assert_eq!(cierre["registrados"], 1);
    assert_eq!(
        cierre["recuento"],
        json!({ "a_favor": 3, "en_contra": 1, "abstencion": 0 })
    );
    assert_eq!(cierre["quorum"], json!({ "base": 4, "asistentes": 4, "cumple": true }));
    let tarde = p.votos_en("papel", &[("M5", "en_contra")]).await;
    p.no_se_registra(tarde, StatusCode::UNPROCESSABLE_ENTITY, "la ronda 1 ya está cerrada")
        .await;

    let acta = p.firmar_acta(4 * DIA + 3 * HORA).await;
    let texto = String::from_utf8(acta.clone()).unwrap();
    for linea in [
        "Asistentes: M1, presidencia; M2, secretaria; M3, tesoreria; M5, vocalia.\n",
        "  M3, tesoreria: en contra\n",
        "  M5, vocalia: a favor (en papel, registrado)\n\
         Votos registrados: 1. En papel, 1 (registra M2, secretaria; confirma M1, presidencia).\n",
        "Exclusiones por conflicto de intereses: ninguna.\n",
    ] {
        assert!(texto.contains(linea), "falta «{linea}»:\n{texto}");
    }
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    assert!(informe.fallos.is_empty(), "{:#?}", informe.fallos);
    tiene(&informe, "las reglas admiten lo que registra");
    tiene(&informe, "(registrado_en_sesion), firmado con la clave de la instancia");
    tiene(&informe, "acta: coincide con el registro y con el sello del cierre");
    for aviso in [
        "1 de los votos que cuentan no los firmó su titular",
        "el voto registrado de M3 en la ronda 1 no es el que firmó",
    ] {
        assert!(
            informe.avisos.iter().any(|a| a.contains(aviso)),
            "{aviso}: {:#?}",
            informe.avisos
        );
    }
    p.volcar("votos_registrados_en_la_sesion", &exp, &acta).await;
}

/// Lo registrado que no entra (D68), sin dejar nada escrito, y lo que registran
/// otros y sí cuenta: un conflicto de intereses y un voto a mano alzada, con los
/// cargos del registro del órgano (D50).
pub async fn lo_registrado_que_no_entra<A: Almacen + 'static>(almacen: A) {
    const NO_VALE: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;
    let p = Prueba::con_config(almacen, config_con_votos_fuera());
    p.sesion_con_miembro_sin_credencial("mixta").await;
    p.asisten(&["M1", "M2"]).await;

    // La forma del envío, y quién firma.
    let de_m5 = json!({ "que": "asistencia", "miembros": ["M5"] });
    let bueno = p.registrado(&["M2", "M1"], de_m5.clone()).await;
    let con_una = json!({ "acto": bueno["acto"], "firma": bueno["firmas"][0]["firma"] });
    p.no_entra(&con_una, StatusCode::BAD_REQUEST, "«acto» y «firmas»").await;
    for (firman, texto) in [
        (vec!["M2"], "lleva dos firmas"),
        (vec!["M2", "M2"], "tienen que ser dos miembros"),
        (vec!["M1", "M2"], "registra sin el cargo que piden las reglas"),
    ] {
        let contenido = p.registrado(&firman, de_m5.clone()).await;
        p.no_entra(&contenido, NO_VALE, texto).await;
    }
    let suya = json!({ "que": "asistencia", "miembros": ["M5", "M2"] });
    p.no_se_registra(suya, NO_VALE, "nadie registra lo suyo").await;
    let mut cambiado = bueno.clone();
    cambiado["acto"]["miembros"] = json!(["M3"]);
    p.no_entra(&cambiado, NO_VALE, "firma de M2").await;

    // Si cita el registro del órgano, cita su última posición.
    let (_, info) = p.al_organo("GET", "", None).await;
    let registro = p.registro_del_organo().await.unwrap();
    let primera = hash_entrada(&registro["entradas"][0]["cabecera"]).unwrap();
    let mut citando = de_m5.clone();
    citando["registro_organo"] = json!({ "n": 0, "cabeza": primera });
    let vieja =
        "lo registrado en la sesión cita una posición del registro del órgano junta_de_prueba que no es la última";
    p.no_se_registra(citando.clone(), StatusCode::CONFLICT, vieja).await;
    let ultima = &info["registro_organo"];
    citando["registro_organo"] = json!({ "n": ultima["n"], "cabeza": ultima["cabeza"] });
    p.registrar(citando).await;

    p.a_las(4 * DIA + 10 * 60);
    p.abrir_la_ronda().await;
    p.a_las(4 * DIA + 15 * 60);

    // Un voto que no vale rechaza la lista entera.
    let con_m5 = |m: &'static str, opcion: &'static str| [("M5", "a_favor"), (m, opcion)];
    let bloqueo = p.votos_en("papel", &[("M5", "bloqueo")]).await;
    p.no_se_registra(bloqueo, NO_VALE, "no es una de las que acepta").await;
    let sin_asistir = p.votos_en("papel", &con_m5("M3", "a_favor")).await;
    let texto = "no se podría cerrar la ronda 1: vota M3, que no asiste";
    p.no_se_registra(sin_asistir, NO_VALE, texto).await;
    let por_carta = p.votos_en("carta", &[("M5", "a_favor")]).await;
    p.no_se_registra(por_carta, NO_VALE, "no admiten votos por el medio «carta»")
        .await;
    let mut otra_ronda = p.votos_en("papel", &[("M5", "a_favor")]).await;
    otra_ronda["ronda"] = json!(2);
    p.no_se_registra(otra_ronda, NO_VALE, "no vio la apertura de su ronda")
        .await;

    // Se registra una vez, si las reglas no permiten cambiar el voto.
    let alzada = p.votos_en("mano_alzada", &[("M5", "a_favor")]).await;
    p.registrar(alzada.clone()).await;
    p.no_se_registra(alzada, StatusCode::CONFLICT, "el voto de M5 ya está registrado")
        .await;

    // Con un conflicto registrado o firmado no se registra su voto.
    p.registrar(json!({ "que": "conflicto", "miembros": ["M5"] })).await;
    let otra_vez = p.votos_en("papel", &[("M5", "en_contra")]).await;
    p.no_se_registra(
        otra_vez,
        StatusCode::CONFLICT,
        "tiene un conflicto de intereses registrado",
    )
    .await;
    let (codigo, r) = p.acto("conflicto", "M3", json!({})).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let de_m3 = p.votos_en("papel", &[("M3", "a_favor")]).await;
    p.no_se_registra(de_m3, StatusCode::CONFLICT, "M3 declaró un conflicto de intereses")
        .await;

    for m in ["M1", "M2"] {
        let (codigo, r) = p.votar(m, "a_favor").await;
        assert_eq!(codigo, StatusCode::CREATED, "{m}: {r}");
    }
    p.a_las(4 * DIA + 30 * 60);
    let cierre = p.cerrar_la_ronda().await;
    assert!(cierre.get("registrados").is_none(), "{cierre}");
    assert_eq!(cierre["recuento"]["a_favor"], 2);
    let acta = p.firmar_acta(4 * DIA + 3 * HORA).await;
    let texto = String::from_utf8(acta.clone()).unwrap();
    for linea in [
        "  M5, vocalia: no vota\nVotos registrados: ninguno.\n",
        "Exclusiones por conflicto de intereses: M3, tesoreria; M5, vocalia.\n",
    ] {
        assert!(texto.contains(linea), "falta «{linea}»:\n{texto}");
    }
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    assert!(informe.fallos.is_empty(), "{:#?}", informe.fallos);
    p.volcar("lo_registrado_que_no_entra", &exp, &acta).await;
}

/// Si las reglas permiten cambiar el voto (D67, D68), el registrado se corrige
/// con otro registrado y cuenta el último, pero no se registra ninguno de quien
/// ya firmó el suyo.
pub async fn voto_registrado_que_cambia<A: Almacen + 'static>(almacen: A) {
    let cambios = [(
        "se_puede_cambiar_hasta_el_cierre: false",
        "se_puede_cambiar_hasta_el_cierre: true",
    )];
    let p = Prueba::con_config(almacen, con_votos_fuera_y(&cambios));
    p.sesion_con_miembro_sin_credencial("presencial").await;
    p.asisten(&["M1", "M2", "M3"]).await;
    p.registrar(json!({ "que": "asistencia", "miembros": ["M5"] })).await;
    p.a_las(4 * DIA + 10 * 60);
    p.abrir_la_ronda().await;
    for (medio, opcion) in [("mano_alzada", "a_favor"), ("papel", "en_contra")] {
        let voto = p.votos_en(medio, &[("M5", opcion)]).await;
        p.registrar(voto).await;
    }
    for m in ["M1", "M2", "M3"] {
        let (codigo, r) = p.votar(m, "a_favor").await;
        assert_eq!(codigo, StatusCode::CREATED, "{m}: {r}");
    }
    let de_m3 = p.votos_en("papel", &[("M3", "en_contra")]).await;
    p.no_se_registra(de_m3, StatusCode::CONFLICT, "M3 ya ha firmado su voto en la ronda 1")
        .await;
    p.a_las(4 * DIA + 30 * 60);
    let cierre = p.cerrar_la_ronda().await;
    assert_eq!(cierre["registrados"], 1);
    assert_eq!(cierre["recuento"]["en_contra"], 1);
    let acta = p.firmar_acta(4 * DIA + 3 * HORA).await;
    let texto = String::from_utf8(acta.clone()).unwrap();
    assert!(
        texto.contains("  M5, vocalia: en contra (en papel, registrado)\n"),
        "{texto}"
    );
    let exp = p.exportacion().await;
    let informe = p.verificar(&exp, Some(&acta)).await;
    assert!(informe.fallos.is_empty(), "{:#?}", informe.fallos);
    p.volcar("voto_registrado_que_cambia", &exp, &acta).await;
}

/// En una sesión telemática no se registra nada por otros (D68).
pub async fn nada_registrado_en_sesion_telematica<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::con_config(almacen, config_con_votos_fuera());
    p.sesion_con_miembro_sin_credencial("telematica").await;
    p.asisten(&["M1", "M2"]).await;
    let asistencia = json!({ "que": "asistencia", "miembros": ["M5"] });
    let texto = "la sesión no es presencial ni mixta";
    p.no_se_registra(asistencia, StatusCode::UNPROCESSABLE_ENTITY, texto)
        .await;
}

/// Sin la opción en las reglas tampoco (D68).
pub async fn nada_registrado_sin_la_opcion<A: Almacen + 'static>(almacen: A) {
    let p = Prueba::nueva(almacen);
    p.constituir_antes_de_t0().await;
    let (codigo, r) = p.abrir_en_sesion().await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    let (codigo, r) = p.convocar(4 * DIA).await;
    assert_eq!(codigo, StatusCode::CREATED, "{r}");
    p.a_las(4 * DIA);
    p.asisten(&["M1", "M2"]).await;
    let asistencia = json!({ "que": "asistencia", "miembros": ["M3"] });
    let texto = "las reglas no admiten votos fuera de la plataforma";
    p.no_se_registra(asistencia, StatusCode::UNPROCESSABLE_ENTITY, texto)
        .await;
}
