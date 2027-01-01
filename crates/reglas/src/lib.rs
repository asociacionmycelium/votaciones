//! Motor de reglas de un órgano (D9, D14).
//!
//! Es una biblioteca pura, sin entrada ni salida: la misma en la capa y en el
//! verificador. Hoy carga la configuración y la valida en sus dos niveles
//! (`docs/modelo-de-reglas/README.md`, «Validación»):
//!
//! 1. la forma, contra el esquema JSON del repositorio;
//! 2. la comprobación semántica que el esquema no puede expresar.
//!
//! Con las reglas cargadas, [`calcular`] da el quórum, la mayoría y el
//! resultado de una ronda de votación, y [`comprobar_procedimiento_escrito`] y
//! [`comprobar_sesion`] comprueban sus plazos (nivel 2 del verificador).

mod fecha;
mod fraccion;
mod plazos;
mod resultado;
mod semantica;

use std::fmt;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

pub use fecha::{duracion_segundos, fecha_rfc3339, fecha_unix};
pub use fraccion::Fraccion;
pub use plazos::{
    ActoFechado, AcusesLeidos, Comprobacion, ConvocatoriaLeida, FinPorOposicion, FinSinVotacionEnSesion,
    ProcedimientoEscritoLeido, SesionLeida, VotacionEnSesion, VotacionEscrita, comprobar_acuses,
    comprobar_procedimiento_escrito, comprobar_sesion,
};
pub use resultado::{
    Calculo, CalculoMayoria, CalculoQuorum, DelegacionDeVoto, Entrada, ErrorCalculo, MiembroDelCenso, Modalidad,
    Motivo, NumeroDeConvocatoria, Resultado, calcular,
};

/// El esquema de las reglas, versión 1. Es el mismo fichero que valida el CI.
pub const ESQUEMA_V1: &str = include_str!("../../../docs/modelo-de-reglas/reglas-organo.schema.json");

/// Un problema de la configuración. Los mensajes están en español.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// El texto no es un YAML válido.
    Yaml(String),
    /// No cumple el esquema: dónde y qué.
    Esquema {
        /// Ruta del valor dentro del fichero, como puntero JSON.
        ruta: String,
        /// Qué no cumple.
        mensaje: String,
    },
    /// Cumple el esquema pero no la comprobación semántica.
    Semantica(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Yaml(m) => write!(f, "YAML no válido: {m}"),
            Error::Esquema { ruta, mensaje } => {
                let ruta = if ruta.is_empty() { "/" } else { ruta };
                write!(f, "no cumple el esquema en {ruta}: {mensaje}")
            }
            Error::Semantica(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for Error {}

// ---------------------------------------------------------------------------
// El modelo tipado. Sigue al esquema; los nombres son los del YAML.
// ---------------------------------------------------------------------------

/// Las reglas de un órgano, ya validadas.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reglas {
    /// Versión del esquema con la que se escribió.
    pub version: u32,
    /// El órgano.
    pub organo: Organo,
    /// Cargos a los que se refieren las reglas.
    pub cargos: Vec<String>,
    /// Tipos de asunto (R4), por su identificador.
    pub tipos_de_asunto: std::collections::BTreeMap<String, TipoDeAsunto>,
    /// R1.
    pub modalidades: Modalidades,
    /// R2.
    pub convocatoria: Convocatoria,
    /// R3.
    pub quorum: Quorum,
    /// R4.
    pub mayoria: Mayoria,
    /// R5.
    pub conflicto_de_intereses: ConflictoDeIntereses,
    /// R6.
    pub empate: Vec<ReglaEmpate>,
    /// R7.
    pub voto: Voto,
    /// R8.
    pub delegacion: Delegacion,
    /// R9.
    pub acta: Acta,
    /// R10.
    pub credenciales: Credenciales,
    /// R20, D72. Votantes que no son miembros del órgano. Sin la sección, no se
    /// admiten.
    pub invitados: Option<Invitados>,
}

/// Identificación del órgano.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Organo {
    /// Identificador en la instancia.
    pub id: String,
    /// Nombre visible.
    pub nombre: String,
    /// Órgano al que se elevan los asuntos.
    pub organo_superior: Option<String>,
}

/// Un tipo de asunto del orden del día.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TipoDeAsunto {
    /// `false` si solo se da cuenta.
    pub se_vota: bool,
    /// Mayoría propia, en lugar de la del órgano.
    pub mayoria: Option<Mayoria>,
    /// Empate propio, en lugar del del órgano.
    pub empate: Option<Vec<ReglaEmpate>>,
    /// Solo en una sesión convocada con ese objeto.
    pub requiere_convocatoria_especifica: Option<bool>,
    /// `false` si no se puede decidir por escrito.
    pub admite_procedimiento_escrito: Option<bool>,
    /// Si cada miembro del censo firma el acuse de lectura del texto del que
    /// se da cuenta (D59). Solo en un tipo que no se vota.
    #[serde(default)]
    pub acuse: bool,
}

/// Una referencia a un cargo del órgano.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenciaCargo {
    /// El cargo.
    pub cargo: String,
}

/// Una fracción con su comparador.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Umbral {
    /// Estrictamente más.
    MasDe(Fraccion),
    /// Igual o más.
    AlMenos(Fraccion),
}

impl Umbral {
    /// La fracción del umbral.
    pub fn fraccion(&self) -> Fraccion {
        match self {
            Umbral::MasDe(f) | Umbral::AlMenos(f) => *f,
        }
    }
}

/// Un umbral, o «sin_minimo».
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(untagged)]
pub enum UmbralOSinMinimo {
    /// No se exige quórum.
    SinMinimo(SinMinimo),
    /// Un umbral.
    Umbral(Umbral),
}

/// El valor literal «sin_minimo».
#[derive(Debug, Clone, Copy, Deserialize)]
pub enum SinMinimo {
    /// «sin_minimo».
    #[serde(rename = "sin_minimo")]
    SinMinimo,
}

impl UmbralOSinMinimo {
    /// La fracción, si hay umbral.
    pub fn fraccion(&self) -> Option<Fraccion> {
        match self {
            UmbralOSinMinimo::Umbral(u) => Some(u.fraccion()),
            UmbralOSinMinimo::SinMinimo(_) => None,
        }
    }
}

/// R1.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Modalidades {
    /// Formas de sesión permitidas.
    pub sesion: Vec<FormaDeSesion>,
    /// Procedimiento escrito.
    pub procedimiento_escrito: ProcedimientoEscrito,
}

/// Una forma de sesión.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormaDeSesion {
    /// En persona.
    Presencial,
    /// A distancia.
    Telematica,
    /// Las dos.
    Mixta,
}

/// Procedimiento escrito y sin sesión.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcedimientoEscrito {
    /// Si está permitido.
    pub permitido: bool,
    /// Oposición al procedimiento, si está permitido.
    pub oposicion: Option<Oposicion>,
    /// Plazos mínimos, si está permitido.
    pub plazos_minimos: Option<PlazosMinimos>,
    /// Qué pasa con una ronda sin quórum (D61). Sin él, el asunto termina sin
    /// acuerdo.
    #[serde(default)]
    pub si_no_hay_quorum: Option<SiNoHayQuorum>,
}

/// Qué pasa con una ronda por escrito que no llega al quórum (R3, D61).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiNoHayQuorum {
    /// Repetir la ronda en el mismo procedimiento.
    pub repetir: RepetirSinQuorum,
}

/// Cuántas veces se repite una ronda sin quórum.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepetirSinQuorum {
    /// Cuántas veces, como mucho.
    pub veces: u32,
}

/// Quién puede oponerse al procedimiento escrito, hasta cuándo y con qué efecto.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Oposicion {
    /// Quién puede oponerse.
    pub quien: QuienSeOpone,
    /// Cuántas oposiciones bastan.
    pub minimo: u32,
    /// Hasta cuándo.
    pub plazo: PlazoOposicion,
    /// Qué pasa con el asunto.
    pub efecto: EfectoOposicion,
}

/// Quién puede oponerse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuienSeOpone {
    /// Cualquier miembro.
    CualquierMiembro,
    /// Los miembros con voto.
    MiembrosConVoto,
    /// Los miembros con voto en ese asunto (sin los excluidos por conflicto).
    MiembrosConVotoEnElAsunto,
}

/// Hasta cuándo se puede oponer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlazoOposicion {
    /// Hasta que se abre la votación.
    HastaAbrirVotacion,
    /// Hasta que se cierra.
    HastaCerrarVotacion,
}

/// Qué pasa si hay oposición.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EfectoOposicion {
    /// El asunto va a sesión.
    PasaASesion,
    /// El asunto decae.
    Decae,
}

/// Plazos mínimos del procedimiento escrito (duraciones ISO 8601).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlazosMinimos {
    /// Deliberación.
    pub deliberacion: String,
    /// Votación.
    pub votacion: String,
}

/// R2.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Convocatoria {
    /// Quién puede convocar.
    pub quien_convoca: Vec<Convocante>,
    /// Antelación mínima (ISO 8601).
    pub antelacion_minima: String,
    /// Canales.
    pub canales: Vec<String>,
    /// Reunión sin convocatoria si están todos y aceptan.
    pub sin_convocatoria_si_todos_presentes_y_aceptan: bool,
    /// Segunda convocatoria.
    pub segunda_convocatoria: Option<SegundaConvocatoria>,
    /// Petición de puntos del orden del día.
    pub peticion_de_puntos: Option<PeticionDePuntos>,
}

/// Quién puede convocar.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Convocante {
    /// Un cargo.
    Cargo(String),
    /// Otro órgano.
    Organo(String),
    /// Una fracción de los miembros con voto.
    PeticionDeMiembros(Umbral),
}

/// Segunda convocatoria.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SegundaConvocatoria {
    /// Separación mínima con la primera (ISO 8601).
    pub separacion_minima: String,
}

/// Petición de puntos del orden del día.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeticionDePuntos {
    /// Fracción de los miembros con voto que puede pedirlo.
    pub quien: Umbral,
    /// Hasta cuánto antes de la sesión (ISO 8601).
    pub hasta: String,
}

/// R3.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Quorum {
    /// Base.
    pub base: BaseQuorum,
    /// Mínimo.
    pub minimo: UmbralOSinMinimo,
    /// Mínimo de personas, además de la fracción.
    pub minimo_de_personas: Option<u32>,
    /// Quórum en segunda convocatoria.
    pub en_segunda_convocatoria: Option<UmbralOSinMinimo>,
    /// Quién cuenta como asistente en el procedimiento escrito.
    pub asistentes_en_procedimiento_escrito: Option<AsistentesEnProcedimientoEscrito>,
}

/// Base del quórum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaseQuorum {
    /// Todos los miembros.
    Miembros,
    /// Los miembros con voto.
    MiembrosConVoto,
}

/// Quién cuenta como asistente en el procedimiento escrito.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsistentesEnProcedimientoEscrito {
    /// Quien emite un voto, también la abstención.
    EmitenVotoIncluidaAbstencion,
    /// Quien vota a favor o en contra.
    EmitenVotoAFavorOEnContra,
}

/// R4.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mayoria {
    /// Umbral de votos a favor.
    pub minimo: Umbral,
    /// Base sobre la que se calcula.
    pub base: BaseMayoria,
}

/// Base de la mayoría.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaseMayoria {
    /// Votos a favor y en contra.
    VotosAFavorYEnContra,
    /// Votos emitidos, con las abstenciones.
    VotosEmitidos,
    /// Asistentes.
    Asistentes,
    /// Miembros con voto.
    MiembrosConVoto,
}

/// R5.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictoDeIntereses {
    /// De qué queda fuera quien lo declara.
    pub excluye_de: Vec<String>,
    /// Si cuenta para el quórum.
    pub cuenta_para_quorum: bool,
    /// Si cuenta para la mayoría.
    pub cuenta_para_mayoria: bool,
    /// Qué pasa si todos están afectados.
    pub si_todos_afectados: Terminal,
}

/// Elevar o rechazar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Terminal {
    /// Elevar al órgano superior.
    Elevar,
    /// Rechazar la propuesta.
    Rechazar,
}

/// Una regla de la cadena de empate (R6).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReglaEmpate {
    /// Repetir la votación.
    Repetir {
        /// Cuántas veces.
        veces: u32,
        /// Cuándo.
        cuando: CuandoRepetir,
    },
    /// Decide el voto de un cargo.
    VotoDeCalidad(ReferenciaCargo),
    /// Elevar al órgano superior.
    Elevar,
    /// Rechazar la propuesta.
    Rechazar,
}

/// Cuándo se repite la votación.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CuandoRepetir {
    /// En el mismo procedimiento.
    MismoProcedimiento,
    /// En el siguiente.
    SiguienteProcedimiento,
    /// En cualquiera de los dos.
    MismoOSiguienteProcedimiento,
}

/// R7.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Voto {
    /// Nominal o secreto.
    pub tipo: TipoDeVoto,
    /// Si un asunto puede fijar otro tipo.
    pub el_asunto_puede_cambiarlo: bool,
    /// Opciones de voto.
    pub opciones: Vec<OpcionDeVoto>,
    /// Cómo cuenta el bloqueo.
    pub bloqueo_cuenta_como: Option<OpcionDeVoto>,
    /// Si se puede cambiar el voto hasta el cierre.
    pub se_puede_cambiar_hasta_el_cierre: bool,
    /// R19, D68. Los votos en papel o a mano alzada de una sesión. Sin él, no
    /// se admiten.
    pub fuera_de_la_plataforma: Option<FueraDeLaPlataforma>,
}

/// Los votos que se emiten fuera de la plataforma, en una sesión presencial o
/// mixta (R19, D68). El cálculo del resultado no los distingue (D22).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FueraDeLaPlataforma {
    /// Los medios que se admiten.
    pub medios: Vec<MedioDeVoto>,
    /// Quién registra lo que hace quien no firma.
    pub registra: ReferenciaCargo,
    /// Quién lo confirma: un cargo distinto.
    pub confirma: ReferenciaCargo,
}

/// Cómo se emite un voto fuera de la plataforma.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MedioDeVoto {
    /// Con una papeleta.
    Papel,
    /// A mano alzada.
    ManoAlzada,
}

/// Tipo de voto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoDeVoto {
    /// Se sabe quién vota qué.
    Nominal,
    /// No se sabe.
    Secreto,
}

/// Una opción de voto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OpcionDeVoto {
    /// A favor.
    AFavor,
    /// En contra.
    EnContra,
    /// Abstención.
    Abstencion,
    /// Bloqueo, posición informativa.
    Bloqueo,
}

/// R8.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delegacion {
    /// Si se permite.
    pub permitida: bool,
    /// En quién.
    pub en: Option<String>,
    /// Máximo por persona.
    pub maximo_por_persona: Option<u32>,
    /// Constancia.
    pub constancia: Option<String>,
    /// Alcance.
    pub alcance: Option<String>,
}

/// R9.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acta {
    /// Quién la levanta.
    pub levanta: ReferenciaCargo,
    /// Quién la visa.
    pub visa: Option<ReferenciaCargo>,
    /// Tipo de firma.
    pub firma: String,
    /// Contenido mínimo.
    pub contenido_minimo: Vec<String>,
    /// R15, D47. Otros órganos de la instancia cuyos miembros leen el libro
    /// de actas de este órgano.
    #[serde(default)]
    pub lectores: Vec<String>,
}

impl Acta {
    /// El cargo que firma el acta con un papel (R9): `levanta` o `visa`.
    /// `None` si el papel no existe o si las reglas no piden visto bueno.
    #[must_use]
    pub fn cargo_del_papel(&self, papel: &str) -> Option<&str> {
        match papel {
            "levanta" => Some(self.levanta.cargo.as_str()),
            "visa" => self.visa.as_ref().map(|v| v.cargo.as_str()),
            _ => None,
        }
    }
}

/// R10.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credenciales {
    /// Cargo que da fe de las credenciales.
    pub da_fe: ReferenciaCargo,
}

/// Los votantes invitados: no son miembros del órgano y votan solo en un asunto
/// (R20, D72). En el cálculo cuentan como un miembro con voto y sin cargo.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invitados {
    /// En qué tipos de asunto puede haber invitados.
    pub tipos_de_asunto: Vec<String>,
    /// Quién los añade al abrir el asunto: no es quien da fe de las credenciales.
    pub anade: ReferenciaCargo,
    /// Cuántos como máximo en un asunto.
    pub maximo: u32,
}

// ---------------------------------------------------------------------------
// Carga
// ---------------------------------------------------------------------------

fn validador() -> Result<&'static jsonschema::Validator, Error> {
    static VALIDADOR: OnceLock<Result<jsonschema::Validator, String>> = OnceLock::new();
    VALIDADOR
        .get_or_init(|| {
            let esquema: serde_json::Value =
                serde_json::from_str(ESQUEMA_V1).map_err(|e| format!("el esquema no es JSON: {e}"))?;
            jsonschema::validator_for(&esquema).map_err(|e| format!("el esquema no es válido: {e}"))
        })
        .as_ref()
        .map_err(|m| Error::Esquema {
            ruta: String::new(),
            mensaje: m.clone(),
        })
}

/// Lee el YAML como valor JSON, sin validarlo.
pub fn leer_yaml(yaml: &str) -> Result<serde_json::Value, Error> {
    serde_saphyr::from_str(yaml).map_err(|e| Error::Yaml(e.to_string()))
}

/// Valida la forma contra el esquema. Devuelve todos los problemas.
pub fn validar_forma(valor: &serde_json::Value) -> Vec<Error> {
    let validador = match validador() {
        Ok(v) => v,
        Err(e) => return vec![e],
    };
    validador
        .iter_errors(valor)
        .map(|e| Error::Esquema {
            ruta: e.instance_path().to_string(),
            mensaje: e.to_string(),
        })
        .collect()
}

/// Carga las reglas de un órgano: YAML, esquema y comprobación semántica.
///
/// No comprueba que los órganos que se citan existan en la instancia, porque
/// eso depende de la instancia: para eso está [`Reglas::comprobar_organos`].
pub fn cargar(yaml: &str) -> Result<Reglas, Vec<Error>> {
    let valor = leer_yaml(yaml).map_err(|e| vec![e])?;
    let errores = validar_forma(&valor);
    if !errores.is_empty() {
        return Err(errores);
    }
    let reglas: Reglas = serde_json::from_value(valor).map_err(|e| {
        vec![Error::Esquema {
            ruta: String::new(),
            mensaje: e.to_string(),
        }]
    })?;
    let errores = semantica::comprobar(&reglas);
    if errores.is_empty() { Ok(reglas) } else { Err(errores) }
}

impl Reglas {
    /// Los órganos que se citan (`organo_superior`, `quien_convoca.organo`,
    /// `acta.lectores`) tienen que existir en la instancia.
    pub fn comprobar_organos(&self, organos_de_la_instancia: &[&str]) -> Vec<Error> {
        semantica::comprobar_organos(self, organos_de_la_instancia)
    }
}
