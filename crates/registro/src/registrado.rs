//! Lo que dos cargos registran en una sesión por quien no firma (R19, D68;
//! `docs/registro/README.md`, «Lo registrado en la sesión»).
//!
//! Una entrada `registrado_en_sesion` lleva un acto y dos firmas: la de quien
//! registra y la de quien confirma. Aquí están las comprobaciones del nivel 1,
//! en el mismo orden que el script de referencia. Que las reglas lo admitan y
//! que quienes firman tengan sus cargos lo miran el paso 9 (`organo.rs`) y el
//! nivel 2 (`nivel2.rs`).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::credenciales::Estado;
use crate::firmas::{Confianza, Fallo, Instancia, verificar_firma_de_miembro};
use crate::formato::ETIQUETA_ACTO;

/// El tipo de la entrada.
pub(crate) const TIPO: &str = "registrado_en_sesion";

/// Lo que se puede registrar, uno por acto.
const QUE: [&str; 4] = ["asistencia", "retirada", "conflicto", "voto"];

/// Los campos de todo acto de este tipo.
const COMUNES: [&str; 9] = [
    "formato",
    "organo",
    "asunto",
    "tipo",
    "apertura",
    "cabeza",
    "convocatoria",
    "que",
    "fecha",
];

/// Lo que hay que saber del asunto hasta la entrada que se comprueba.
pub(crate) struct Contexto<'c> {
    pub organo: &'c str,
    pub asunto: &'c str,
    pub h_apertura: &'c str,
    /// Las cabezas de las entradas anteriores.
    pub cabezas: &'c [String],
    pub censo: &'c BTreeMap<&'c str, &'c Value>,
    pub activas: &'c Estado,
    pub dadas_de_baja: &'c BTreeMap<String, BTreeSet<String>>,
    /// Las convocatorias válidas anteriores: el hash de su entrada y su número.
    pub convocatorias: &'c BTreeMap<String, usize>,
    /// El SHA-256 del texto de cada ronda abierta, y la entrada de su apertura.
    pub rondas: &'c BTreeMap<i64, String>,
    pub rondas_desde: &'c BTreeMap<i64, usize>,
    /// Si cada miembro sigue en la sesión de cada convocatoria, según lo que
    /// ha firmado él mismo: su última asistencia o retirada.
    pub asisten: &'c BTreeMap<(String, String), bool>,
    pub instancia: &'c Instancia<'c>,
    pub confianza: &'c Confianza,
}

/// Un acto registrado que vale.
pub(crate) struct Registrado<'a> {
    pub que: &'a str,
    pub convocatoria: &'a str,
    /// De quién es lo que se registra.
    pub miembros: Vec<&'a str>,
    /// Con `voto`, la ronda y cada voto: `{miembro, opcion}`.
    pub ronda: Option<i64>,
    pub votos: Vec<(&'a str, &'a Value)>,
    pub medio: Option<&'a str>,
    /// Quien registra y quien confirma.
    pub firmantes: [&'a str; 2],
    /// Si cita el registro del órgano para sus cargos (D50).
    pub cita_el_registro: bool,
    /// El miembro y el algoritmo de cada firma (D21).
    pub algoritmos: Vec<(String, String)>,
}

fn cadena<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

fn claves(v: &Value) -> BTreeSet<&str> {
    v.as_object()
        .map(|o| o.keys().map(String::as_str).collect())
        .unwrap_or_default()
}

/// Comprueba una entrada `registrado_en_sesion` (pasos 4 y 5).
pub(crate) fn comprobar<'a>(contenido: &'a Value, ctx: &Contexto<'_>) -> Result<Registrado<'a>, Fallo> {
    let ilegible = || Fallo::new("no lleva un acto y sus dos firmas");
    let acto = contenido.get("acto").filter(|a| a.is_object()).ok_or_else(ilegible)?;
    let firmas = contenido.get("firmas").and_then(Value::as_array).ok_or_else(ilegible)?;
    if cadena(acto, "formato") != Some(ETIQUETA_ACTO) || cadena(acto, "tipo") != Some(TIPO) {
        return Err(Fallo::new("el acto no es del tipo de la entrada"));
    }
    if cadena(acto, "asunto") != Some(ctx.asunto) || cadena(acto, "organo") != Some(ctx.organo) {
        return Err(Fallo::new("el acto es de otro asunto"));
    }
    if cadena(acto, "apertura") != Some(ctx.h_apertura) {
        return Err(Fallo::new("el acto no apunta a la apertura de este asunto"));
    }
    let vista = ctx
        .cabezas
        .iter()
        .position(|c| Some(c.as_str()) == cadena(acto, "cabeza"))
        .ok_or_else(|| Fallo::new("la cabeza que vio quien firma no es la de una entrada anterior del registro"))?;

    // La forma: justo los campos de lo que se registra
    let que = cadena(acto, "que")
        .filter(|q| QUE.contains(q))
        .ok_or_else(|| Fallo::new("lo que registra no es una asistencia, una retirada, un conflicto ni votos"))?;
    let mut campos: BTreeSet<&str> = COMUNES.into();
    if que == "voto" {
        campos.extend(["medio", "ronda", "sha256_texto", "votos"]);
    } else {
        campos.insert("miembros");
    }
    if acto.get("registro_organo").is_some() {
        campos.insert("registro_organo");
    }
    if claves(acto) != campos {
        return Err(Fallo::new(format!(
            "no lleva justo los campos de un acto que registra «{que}»"
        )));
    }

    let convocatoria = cadena(acto, "convocatoria").unwrap_or_default();
    let n_convocatoria = *ctx
        .convocatorias
        .get(convocatoria)
        .ok_or_else(|| Fallo::new("el acto no apunta a una convocatoria anterior del registro"))?;
    if vista < n_convocatoria {
        return Err(Fallo::new("quien firma no vio su convocatoria"));
    }

    // Con votos, sobre el texto de su ronda y en la sesión en la que se abrió
    let mut ronda = None;
    let mut votos: Vec<(&str, &Value)> = Vec::new();
    let mut medio = None;
    let miembros: Option<Vec<&str>> = if que == "voto" {
        let r = acto.get("ronda").and_then(Value::as_i64);
        let desde = r.and_then(|r| ctx.rondas_desde.get(&r)).copied();
        let Some(desde) = desde.filter(|d| vista >= *d) else {
            return Err(Fallo::new("quien registra los votos no vio la apertura de su ronda"));
        };
        if ctx.convocatorias.values().filter(|c| **c < desde).max() != Some(&n_convocatoria) {
            return Err(Fallo::new(
                "la convocatoria no es la de la sesión en la que se abrió la ronda",
            ));
        }
        let texto = r.and_then(|r| ctx.rondas.get(&r)).map(String::as_str);
        if texto != cadena(acto, "sha256_texto") {
            return Err(Fallo::new("los votos no son sobre el texto fijado en su ronda"));
        }
        ronda = r;
        medio = cadena(acto, "medio");
        let lista = acto.get("votos").and_then(Value::as_array);
        let leidos: Option<Vec<(&str, &Value)>> = lista.and_then(|l| {
            l.iter()
                .map(|v| {
                    cadena(v, "opcion")?;
                    (claves(v) == BTreeSet::from(["miembro", "opcion"])).then_some((cadena(v, "miembro")?, v))
                })
                .collect()
        });
        votos = leidos.unwrap_or_default();
        Some(votos.iter().map(|(m, _)| *m).collect())
    } else {
        acto.get("miembros")
            .and_then(Value::as_array)
            .and_then(|l| l.iter().map(Value::as_str).collect())
    };
    let miembros = miembros
        .filter(|m| !m.is_empty())
        .ok_or_else(|| Fallo::new("la lista de miembros está vacía o no se puede leer"))?;
    let mut vistos = BTreeSet::new();
    for m in &miembros {
        if !vistos.insert(*m) {
            return Err(Fallo::new(format!("{m} está más de una vez en la lista")));
        }
        let Some(datos) = ctx.censo.get(m) else {
            return Err(Fallo::new(format!("{m} está en la lista y no en el censo")));
        };
        if que == "voto" && datos.get("voto").and_then(Value::as_bool) != Some(true) {
            return Err(Fallo::new(format!("registra el voto de {m}, que no tiene voto")));
        }
    }

    // Las dos firmas: de dos miembros que están en la sesión y no en la lista
    let dos = || Fallo::new("lleva dos firmas: la de quien registra y la de quien confirma");
    let [una, otra] = firmas.as_slice() else {
        return Err(dos());
    };
    let firmante = |f: &'a Value| {
        (claves(f) == BTreeSet::from(["miembro", "firma"]))
            .then(|| cadena(f, "miembro"))
            .flatten()
    };
    let (Some(registra), Some(confirma)) = (firmante(una), firmante(otra)) else {
        return Err(dos());
    };
    if registra == confirma {
        return Err(Fallo::new(format!(
            "{registra} registra y confirma: tienen que ser dos miembros"
        )));
    }
    let mut algoritmos = Vec::new();
    for (m, f) in [(registra, una), (confirma, otra)] {
        let datos = ctx
            .censo
            .get(m)
            .ok_or_else(|| Fallo::new(format!("{m} firma y no está en el censo")))?;
        if vistos.contains(m) {
            return Err(Fallo::new(format!(
                "{m} firma y está en la lista: nadie registra lo suyo"
            )));
        }
        if ctx.asisten.get(&(m.to_string(), convocatoria.to_string())) != Some(&true) {
            return Err(Fallo::new(format!(
                "{m} no ha firmado su asistencia a esa convocatoria, o ha firmado después su retirada"
            )));
        }
        let firma = f.get("firma").unwrap_or(&Value::Null);
        if cadena(firma, "metodo") == Some("webauthn")
            && let Some(id) = cadena(firma, "credencial")
            && ctx.dadas_de_baja.get(m).is_some_and(|b| b.contains(id))
        {
            return Err(Fallo::new(format!("firma de {m}: credencial dada de baja")));
        }
        let con_activas = ctx.activas.miembro(m);
        let alg = verificar_firma_de_miembro(
            acto,
            firma,
            con_activas.as_ref().unwrap_or(datos),
            ctx.instancia,
            ctx.confianza,
        )
        .map_err(|x| Fallo::new(format!("firma de {m}: {}", x.0)))?;
        if let Some(alg) = alg {
            algoritmos.push((m.to_string(), alg));
        }
    }
    Ok(Registrado {
        que,
        convocatoria,
        miembros,
        ronda,
        votos,
        medio,
        firmantes: [registra, confirma],
        cita_el_registro: acto.get("registro_organo").is_some_and(|p| !p.is_null()),
        algoritmos,
    })
}
