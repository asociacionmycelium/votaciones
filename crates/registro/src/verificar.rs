//! Verificador de niveles 1 y 2 (`docs/registro/README.md`, «Verificación»).
//!
//! El nivel 1, la integridad, sigue los pasos 1 a 8 del diseño, en el mismo
//! orden que el verificador de referencia en Python
//! (`docs/registro/ejemplos/registro_ejemplo.py`), y después, si se da el
//! registro del órgano, los pasos 9 y 10 (`organo.rs`). Además valida las reglas con
//! el motor (paso 3) y avisa de los algoritmos en cuestión (D21). El nivel 2
//! recalcula el resultado de cada cierre con el motor de reglas (`nivel2.rs`);
//! va al final, para que el primer fallo sea el mismo que en Python. Comprueba
//! también los plazos y la sesión (D23).

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use crate::credenciales::{self, Contexto, Estado};
use crate::firmas::{ALGORITMOS_EN_CUESTION, Confianza, Fallo, Instancia, verificar_firma_de_miembro};
use crate::formato::{ETIQUETA_ACTO, compromiso_contenido, compromiso_sello, de_hex, hash_entrada, hex, sha256_hex};
use crate::nivel2::{
    self, ActoDeSesion, ActoRegistrado, AperturaLeida, CierreLeido, ConvocatoriaDelRegistro, DelegacionSinEfecto,
    Fechado, FinLeido, FirmaDelActa, Hechos, NoCalculado,
};
use crate::{invitados, organo, ots, registrado};
use votaciones_reglas::Reglas;

/// El resultado de verificar una exportación.
#[derive(Debug, Clone, Default)]
pub struct Informe {
    /// Lo que se ha comprobado y está bien.
    pub ok: Vec<String>,
    /// Lo que está mal. Si hay alguno, la exportación no verifica.
    pub fallos: Vec<String>,
    /// Lo que no se ha podido comprobar o conviene saber.
    pub avisos: Vec<String>,
}

impl Informe {
    /// Si la exportación verifica (nivel 1).
    pub fn verifica(&self) -> bool {
        self.fallos.is_empty()
    }
}

/// Lo que se da para verificar además de la exportación del asunto.
#[derive(Debug, Clone, Copy, Default)]
pub struct Aportado<'a> {
    /// El acta (paso 7).
    pub acta: Option<&'a [u8]>,
    /// La exportación del registro del órgano (`votaciones/v1/exportacion_organo`),
    /// para los pasos 9 y 10.
    pub organo: Option<&'a [u8]>,
    /// Los recibos de la instancia (`votaciones/v1/recibos`), para el paso 11.
    /// Necesita el registro del órgano, que tiene la clave de la instancia.
    pub recibos: Option<&'a [u8]>,
    /// El libro de actas del órgano (`votaciones/v1/libro`, D52): coteja el
    /// acta del asunto aunque su contenido esté borrado.
    pub libro: Option<&'a [u8]>,
}

pub(crate) fn campo<'a>(v: &'a Value, clave: &str) -> Result<&'a Value, Fallo> {
    v.get(clave).ok_or_else(|| Fallo::new(format!("falta «{clave}»")))
}

pub(crate) fn texto<'a>(v: &'a Value, clave: &str) -> Result<&'a str, Fallo> {
    campo(v, clave)?
        .as_str()
        .ok_or_else(|| Fallo::new(format!("«{clave}» no es texto")))
}

pub(crate) fn entero(v: &Value, clave: &str) -> Result<i64, Fallo> {
    campo(v, clave)?
        .as_i64()
        .ok_or_else(|| Fallo::new(format!("«{clave}» no es un entero")))
}

pub(crate) fn lista<'a>(v: &'a Value, clave: &str) -> Result<&'a Vec<Value>, Fallo> {
    campo(v, clave)?
        .as_array()
        .ok_or_else(|| Fallo::new(format!("«{clave}» no es una lista")))
}

pub(crate) fn hex_bytes(v: &Value, clave: &str) -> Result<Vec<u8>, Fallo> {
    de_hex(texto(v, clave)?).ok_or_else(|| Fallo::new(format!("«{clave}» no es hexadecimal")))
}

/// Verifica una exportación de un asunto (`votaciones/v1/exportacion`) y,
/// si se da, su acta. Sin el registro del órgano: avisa de que no comprueba
/// los pasos 9 y 10.
pub fn verificar(exportacion: &[u8], acta: Option<&[u8]>, confianza: &Confianza) -> Informe {
    verificar_con(
        exportacion,
        &Aportado {
            acta,
            ..Aportado::default()
        },
        confianza,
    )
}

/// Verifica una exportación de un asunto con lo que se aporte: su acta, la
/// exportación del registro del órgano y los recibos.
pub fn verificar_con(exportacion: &[u8], aportado: &Aportado, confianza: &Confianza) -> Informe {
    let mut informe = Informe::default();
    if let Err(f) = verificar_en(&mut informe, exportacion, aportado, confianza, None) {
        informe.fallos.push(f.0);
    }
    informe
}

/// El contenido del cierre de la ronda `ronda` que toca escribir ahora al
/// final de la exportación de un asunto: los votos válidos de la ronda, su
/// recuento, el quórum, la mayoría y el resultado que dan las reglas de la
/// apertura (D27).
///
/// Sale de la misma lectura del registro y del mismo cálculo con los que el
/// verificador comprueba un cierre (pasos 6 y 12): lo que propone el servidor
/// y lo que comprueba el verificador no pueden divergir. No dice si el
/// registro verifica ni si toca cerrar: eso lo comprueba quien escribe, con
/// [`verificar`], antes de guardar el cierre.
pub fn cierre_propuesto(exportacion: &[u8], confianza: &Confianza, ronda: i64) -> Result<Value, String> {
    let mut cierre = None;
    preguntar(exportacion, confianza, Pregunta::Cierre(ronda, &mut cierre))?;
    cierre.unwrap_or_else(|| Err(SIN_LEER.into()))
}

/// Por qué no vale la delegación con la que termina la exportación de un
/// asunto, tal como está la sesión (R8, D70). `None` si vale, o si puede valer
/// cuando llegue quien la recibe. Un verificador no la da por fallo: solo avisa
/// de que no cuenta. Sirve a quien escribe para no guardarla.
///
/// Sale del mismo reparto con el que se calcula un cierre. No dice si la firma
/// vale: eso lo comprueba quien escribe, con [`verificar`].
pub fn delegacion_sin_efecto(exportacion: &[u8], confianza: &Confianza) -> Result<Option<DelegacionSinEfecto>, String> {
    let mut respuesta = None;
    preguntar(exportacion, confianza, Pregunta::Delegacion(&mut respuesta))?;
    respuesta.unwrap_or_else(|| Err(SIN_LEER.into()))
}

/// Por qué no cuenta el voto delegado con el que termina la exportación de un
/// asunto (D71): su delegación no vale en la ronda, o a quien representa lo
/// excluye de la votación un conflicto de intereses. `None` si cuenta. Como en
/// [`delegacion_sin_efecto`], un verificador solo avisa: sirve a quien escribe.
pub fn voto_delegado_sin_efecto(exportacion: &[u8], confianza: &Confianza) -> Result<Option<String>, String> {
    let mut respuesta = None;
    preguntar(exportacion, confianza, Pregunta::VotoDelegado(&mut respuesta))?;
    respuesta.unwrap_or_else(|| Err(SIN_LEER.into()))
}

/// Un miembro representado en una ronda (R8, D70).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Representado {
    /// La entrada `delegacion` que cuenta.
    pub entrada: usize,
    /// Quien delega.
    pub miembro: String,
    /// Quien lo representa.
    pub por: String,
}

/// Los miembros representados en `ronda`, con las delegaciones que cuentan en su
/// cierre, o en el que tocaría escribir ahora si no lo tiene. En el orden de la
/// cadena, y ninguno si la ronda no es de una sesión.
pub fn representados(exportacion: &[u8], confianza: &Confianza, ronda: i64) -> Result<Vec<Representado>, String> {
    let mut respuesta = None;
    preguntar(exportacion, confianza, Pregunta::Representados(ronda, &mut respuesta))?;
    respuesta.unwrap_or_else(|| Err(SIN_LEER.into()))
}

const SIN_LEER: &str = "no se ha podido leer el registro";

/// Lee el registro como el verificador y contesta a la pregunta.
fn preguntar(exportacion: &[u8], confianza: &Confianza, pregunta: Pregunta<'_>) -> Result<(), String> {
    let mut informe = Informe::default();
    verificar_en(
        &mut informe,
        exportacion,
        &Aportado::default(),
        confianza,
        Some(pregunta),
    )
    .map_err(|f| f.0)
}

/// Lo que se le pide a la lectura del registro en vez de un informe, y dónde
/// deja la respuesta.
enum Pregunta<'p> {
    /// [`cierre_propuesto`], con su ronda.
    Cierre(i64, &'p mut Option<Result<Value, String>>),
    /// [`delegacion_sin_efecto`].
    Delegacion(&'p mut Option<Result<Option<DelegacionSinEfecto>, String>>),
    /// [`voto_delegado_sin_efecto`].
    VotoDelegado(&'p mut Option<Result<Option<String>, String>>),
    /// [`representados`], con su ronda.
    Representados(i64, &'p mut Option<Result<Vec<Representado>, String>>),
}

/// El acto con el que un representante vota en nombre de quien delegó en él (D71).
pub(crate) const VOTO_DELEGADO: &str = "voto_delegado";

/// Quién responde de un voto. El orden es el de preferencia: lo que firma el
/// titular va por delante de lo que firma su representante, y eso, de lo que
/// registran otros (D68, D71).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Clase<'a> {
    /// Lo firma su titular.
    Titular,
    /// Lo firma quien lo representa, con la delegación de esa entrada (D71).
    Representante { por: &'a str, delegacion: usize },
    /// Lo registran otros en la sesión (D68).
    Registrado,
}

impl Clase<'_> {
    /// El puesto de la clase, sin mirar quién representa.
    fn puesto(self) -> u8 {
        match self {
            Clase::Titular => 0,
            Clase::Representante { .. } => 1,
            Clase::Registrado => 2,
        }
    }
}

/// Un voto válido.
#[derive(Clone, Copy)]
struct VotoLeido<'a> {
    /// La entrada en la que está.
    j: usize,
    ronda: i64,
    /// De quién es el voto: con una delegación, de quien delega.
    miembro: &'a str,
    /// El objeto que lleva la `opcion`: el acto o su elemento en la lista.
    de: &'a Value,
    clase: Clase<'a>,
}

impl VotoLeido<'_> {
    fn es_del_titular(&self) -> bool {
        self.clase == Clase::Titular
    }

    fn registrado(&self) -> bool {
        self.clase == Clase::Registrado
    }
}

/// Los votos válidos del asunto, por el hash de su entrada. Una entrada
/// `voto` o `voto_delegado` lleva uno; una `registrado_en_sesion`, los de su lista, todos de la
/// misma ronda.
type VotosValidos<'a> = BTreeMap<String, Vec<VotoLeido<'a>>>;

/// Todos los votos, en el orden de la cadena.
fn en_orden<'a>(votos: &VotosValidos<'a>) -> Vec<VotoLeido<'a>> {
    let mut todos: Vec<VotoLeido<'a>> = votos.values().flatten().copied().collect();
    todos.sort_by_key(|v| v.j);
    todos
}

/// Quiénes firmaron su voto en `ronda` antes de la entrada `i`.
fn firmaron(votos: &VotosValidos<'_>, ronda: i64, i: usize) -> BTreeSet<String> {
    votos
        .values()
        .flatten()
        .filter(|v| v.es_del_titular() && v.ronda == ronda && v.j < i)
        .map(|v| v.miembro.to_string())
        .collect()
}

/// Lo que cuenta un cierre a partir del voto que vale de cada miembro.
struct Contados {
    /// `a_favor`, `en_contra` y `abstencion`, como va en el cierre, y
    /// `bloqueo` solo si algún voto lo es (D57).
    recuento: Value,
    /// Si algún voto tiene una opción que el nivel 1 no sabe contar.
    desconocidas: bool,
    /// Miembro y opción, para el motor de reglas.
    votos: BTreeMap<String, String>,
    /// La fecha de cada voto que cuenta: la de la cabecera de su entrada.
    fechas_votos: BTreeMap<String, String>,
    /// Cuántos de los votos que cuentan registraron otros (D68).
    registrados: usize,
    /// Cuántos de los votos que cuentan firmó un representante (D71).
    delegados: usize,
}

/// El voto que vale de cada miembro entre los de una ronda (R7, D67). El que
/// firma su titular va por delante del que firma quien lo representa (D71), y
/// ese, de los que registran otros (D68). Entre los de la misma clase, el último si las reglas permiten cambiar el voto y, si no,
/// el primero. El orden es el de la cadena, no el de la lista del cierre, que
/// escribe quien lleva la instancia.
fn votos_que_valen<'a>(
    de_la_ronda: impl IntoIterator<Item = VotoLeido<'a>>,
    se_puede_cambiar: bool,
) -> BTreeMap<&'a str, VotoLeido<'a>> {
    let mut valen: BTreeMap<&str, VotoLeido> = BTreeMap::new();
    for v in de_la_ronda {
        let vale = valen.entry(v.miembro).or_insert(v);
        let mejor = if v.clase.puesto() != vale.clase.puesto() {
            v.clase.puesto() < vale.clase.puesto()
        } else if se_puede_cambiar {
            v.j > vale.j
        } else {
            v.j < vale.j
        };
        if mejor {
            *vale = v;
        }
    }
    valen
}

/// Los conflictos de intereses que excluyen de la votación (R5, D69): la
/// entrada del primero de cada miembro, el que firmó él y el que registraron
/// otros (D68).
struct Exclusiones<'a> {
    firmadas: BTreeMap<&'a str, usize>,
    registradas: BTreeMap<&'a str, usize>,
    /// Quién firmó su voto, en qué ronda y en qué entrada.
    votaron: Vec<(&'a str, i64, usize)>,
}

impl<'a> Exclusiones<'a> {
    /// Si las reglas no excluyen de la votación, o sin unas reglas que se
    /// puedan leer, no hay ninguna.
    fn leer(reglas: Option<&Reglas>, h: &'a Hechos<'_>, votos: &VotosValidos<'a>) -> Self {
        let excluyen = reglas.is_some_and(|r| r.conflicto_de_intereses.excluye_de.iter().any(|x| x == "votacion"));
        let primeros = |lista: &'a [Fechado]| {
            let mut primeros: BTreeMap<&str, usize> = BTreeMap::new();
            for c in lista.iter().filter(|_| excluyen) {
                let desde = primeros.entry(c.miembro.as_str()).or_insert(c.i);
                *desde = c.i.min(*desde);
            }
            primeros
        };
        Exclusiones {
            firmadas: primeros(&h.conflictos),
            registradas: primeros(&h.conflictos_registrados),
            votaron: votos
                .values()
                .flatten()
                .filter(|v| v.es_del_titular())
                .map(|v| (v.miembro, v.ronda, v.j))
                .collect(),
        }
    }

    /// El conflicto por el que no cuenta en el cierre `i` ningún voto de
    /// `miembro` en `ronda`, aunque votara antes de declararlo (D69), y si lo
    /// registraron otros. El que registraron otros no vale en una ronda en la
    /// que el miembro firmó su voto (D68).
    fn desde(&self, miembro: &str, ronda: i64, i: usize) -> Option<(usize, bool)> {
        if let Some(f) = self.firmadas.get(miembro).filter(|f| **f < i) {
            return Some((*f, false));
        }
        let voto = self
            .votaron
            .iter()
            .any(|(m, r, j)| *m == miembro && *r == ronda && *j < i);
        let r = self.registradas.get(miembro).filter(|r| **r < i && !voto)?;
        Some((*r, true))
    }
}

/// Lo que hace falta para saber si cuenta un voto delegado (D71).
struct Representacion<'r, 'a, 'h> {
    /// Las reglas y lo que dice la apertura. Sin unas que se puedan leer, que ya
    /// es un fallo, se cuentan todos los votos delegados.
    base: Option<(&'r Reglas, nivel2::Base<'r>)>,
    hechos: &'r Hechos<'h>,
    excluidos: &'r Exclusiones<'a>,
    votos: &'r VotosValidos<'a>,
}

impl<'r, 'a, 'h> Representacion<'r, 'a, 'h> {
    fn leer(
        reglas: Option<&'r Reglas>,
        hechos: &'r Hechos<'h>,
        excluidos: &'r Exclusiones<'a>,
        votos: &'r VotosValidos<'a>,
    ) -> Self {
        // Lo que no se lee de la apertura lo anota el nivel 2.
        let base = reglas.and_then(|r| Some((r, nivel2::base(&mut Informe::default(), hechos)?)));
        Representacion {
            base,
            hechos,
            excluidos,
            votos,
        }
    }

    /// Por qué no cuenta en el cierre `i` de su ronda un voto delegado: su
    /// delegación no vale en ella (D70), o a quien representa lo excluye de la
    /// votación un conflicto de intereses. `None` si cuenta, o si no es delegado.
    fn sin_efecto(&self, v: &VotoLeido<'_>, i: usize) -> Option<String> {
        let Clase::Representante { por, delegacion } = v.clase else {
            return None;
        };
        let (reglas, b) = self.base.as_ref()?;
        let firmaron = firmaron(self.votos, v.ronda, i);
        nivel2::delegacion_que_no_autoriza(reglas, self.hechos, b, (i, v.ronda), &firmaron, delegacion).or_else(|| {
            self.excluidos.desde(por, v.ronda, i).map(|(desde, _)| {
                format!("a {por} lo excluye de la votación el conflicto de intereses de la entrada {desde}")
            })
        })
    }

    /// Si un voto cuenta en el cierre `i` de su ronda: ni a su titular lo
    /// excluye un conflicto (D69), ni es un voto delegado que no vale (D71).
    fn cuenta(&self, v: &VotoLeido<'_>, i: usize) -> bool {
        self.excluidos.desde(v.miembro, v.ronda, i).is_none() && self.sin_efecto(v, i).is_none()
    }
}

/// El recuento de los votos que valen.
fn contar(valen: &BTreeMap<&str, VotoLeido<'_>>, fecha_de: &impl Fn(usize) -> String) -> Result<Contados, Fallo> {
    let mut recuento: BTreeMap<&str, u64> = [("a_favor", 0), ("en_contra", 0), ("abstencion", 0)].into();
    let mut desconocidas = false;
    for v in valen.values() {
        match texto(v.de, "opcion")? {
            // El bloqueo va aparte, y solo si hay alguno (D57): los cierres
            // sin bloqueos no cambian.
            "bloqueo" => *recuento.entry("bloqueo").or_insert(0) += 1,
            opcion => match recuento.get_mut(opcion) {
                Some(n) => *n += 1,
                None => desconocidas = true,
            },
        }
    }
    let votos = valen
        .iter()
        .map(|(m, v)| Ok(((*m).to_string(), texto(v.de, "opcion")?.to_string())))
        .collect::<Result<_, Fallo>>()?;
    let fechas_votos = valen.iter().map(|(m, v)| ((*m).to_string(), fecha_de(v.j))).collect();
    Ok(Contados {
        recuento: json!(recuento),
        desconocidas,
        votos,
        fechas_votos,
        registrados: valen.values().filter(|v| v.registrado()).count(),
        delegados: valen
            .values()
            .filter(|v| matches!(v.clase, Clase::Representante { .. }))
            .count(),
    })
}

/// El cierre de `ronda` como entrada `i`, la siguiente de la cadena.
fn proponer(
    reglas: Option<&Reglas>,
    h: &Hechos<'_>,
    votos_validos: &VotosValidos<'_>,
    i: usize,
    ronda: i64,
    fecha_de: &impl Fn(usize) -> String,
) -> Result<Value, String> {
    let reglas = reglas.ok_or("las reglas de la apertura no valen")?;
    if !h
        .votaciones
        .iter()
        .any(|v| v.contenido.get("ronda").and_then(Value::as_i64) == Some(ronda))
    {
        return Err(format!("la ronda {ronda} no tiene apertura de votación"));
    }
    // El cierre cita todos los votos válidos de la ronda, en el orden de la
    // cadena; de cada miembro vale uno (D67), y ninguno de quien está excluido
    // por un conflicto (D69) ni con una delegación que no vale (D71).
    let mut de_la_ronda: Vec<(usize, &String)> = votos_validos
        .iter()
        .filter_map(|(hv, votos)| votos.first().filter(|v| v.ronda == ronda).map(|v| (v.j, hv)))
        .collect();
    de_la_ronda.sort_unstable();
    let excluidos = Exclusiones::leer(Some(reglas), h, votos_validos);
    let representacion = Representacion::leer(Some(reglas), h, &excluidos, votos_validos);
    let valen = votos_que_valen(
        en_orden(votos_validos)
            .into_iter()
            .filter(|v| v.ronda == ronda && representacion.cuenta(v, i)),
        reglas.voto.se_puede_cambiar_hasta_el_cierre,
    );
    let contados = contar(&valen, fecha_de).map_err(|f| f.0)?;
    if contados.desconocidas {
        return Err("un voto tiene una opción que el nivel 1 no sabe contar".into());
    }
    let sin_contenido = Value::Null;
    let c = CierreLeido {
        i,
        ronda,
        cierre: &sin_contenido,
        votos: contados.votos,
        firmaron: firmaron(votos_validos, ronda, i),
        fecha: String::new(),
        fechas_votos: contados.fechas_votos,
    };
    let mut informe = Informe::default();
    let Some(b) = nivel2::base(&mut informe, h) else {
        return Err(informe
            .fallos
            .into_iter()
            .chain(informe.avisos)
            .collect::<Vec<_>>()
            .join("; "));
    };
    let calculo = nivel2::calcular_cierre(reglas, h, &b, &c).map_err(|e| match e {
        NoCalculado::Fallo(m) => m,
        NoCalculado::YaAnotado => "la ronda en sesión no tiene convocatoria o no dice en cuál se vota".into(),
    })?;
    let mut cierre = json!({
        "ronda": ronda,
        "votos": de_la_ronda.iter().map(|(_, hv)| hv.as_str()).collect::<Vec<_>>(),
        "recuento": contados.recuento,
        "resultado": calculo.resultado.nombre(),
    });
    if let Some(q) = calculo.quorum {
        cierre["quorum"] = json!({ "base": q.base, "asistentes": q.asistentes, "cumple": q.cumple });
    }
    if let Some(m) = calculo.mayoria {
        cierre["mayoria"] = json!({ "cumple": m.cumple });
    }
    // Solo si hay alguno: los cierres sin votos registrados no cambian (D68)
    if contados.registrados > 0 {
        cierre["registrados"] = json!(contados.registrados);
    }
    Ok(cierre)
}

fn verificar_en(
    inf: &mut Informe,
    bytes: &[u8],
    aportado: &Aportado,
    confianza: &Confianza,
    pregunta: Option<Pregunta<'_>>,
) -> Result<(), Fallo> {
    let mut exp: Value = serde_json::from_slice(bytes).map_err(|_| Fallo::new("la exportación no es JSON"))?;
    if exp.get("formato").and_then(Value::as_str) != Some("votaciones/v1/exportacion") {
        return Err(Fallo::new("formato de exportación desconocido"));
    }
    // El libro de actas (D52): devuelve el contenido borrado del acta y sus
    // firmas, y da el texto del acta si no se da aparte.
    let texto_libro = aportado
        .libro
        .and_then(|libro| crate::libro::aplicar(inf, &mut exp, libro, aportado.acta));
    let exp = exp;
    let acta = aportado.acta.or(texto_libro.as_deref());
    let organo = texto(&exp, "organo")?;
    let asunto = texto(&exp, "asunto")?;
    let entradas = lista(&exp, "entradas")?;
    if entradas.is_empty() {
        return Err(Fallo::new("la exportación no tiene entradas"));
    }

    // 1 y 2. Compromisos de contenido y cadena
    let mut cabezas: Vec<String> = Vec::with_capacity(entradas.len());
    let mut tipos: Vec<&str> = Vec::with_capacity(entradas.len());
    for (i, e) in entradas.iter().enumerate() {
        let c = campo(e, "cabecera").map_err(|f| Fallo::new(format!("entrada {i}: {}", f.0)))?;
        let tipo = texto(c, "tipo").map_err(|f| Fallo::new(format!("entrada {i}: {}", f.0)))?;
        let n = c.get("n").and_then(Value::as_u64);
        if n != u64::try_from(i).ok()
            || c.get("asunto").and_then(Value::as_str) != Some(asunto)
            || c.get("organo").and_then(Value::as_str) != Some(organo)
        {
            inf.fallos
                .push(format!("entrada {i}: número, asunto u órgano no cuadran"));
        }
        let anterior = c.get("anterior").and_then(Value::as_str);
        if anterior != cabezas.last().map(String::as_str) {
            inf.fallos.push(format!("entrada {i}: no se encadena con la anterior"));
        }
        match e.get("contenido") {
            None | Some(Value::Null) => inf.avisos.push(format!(
                "entrada {i} ({tipo}): contenido borrado; solo se comprueba la cadena"
            )),
            Some(contenido) => {
                let nonce = hex_bytes(e, "nonce").map_err(|f| Fallo::new(format!("entrada {i}: {}", f.0)))?;
                let compromiso = compromiso_contenido(&nonce, contenido).map_err(|x| Fallo::new(x.0))?;
                if c.get("contenido").and_then(Value::as_str) != Some(compromiso.as_str()) {
                    inf.fallos.push(format!(
                        "entrada {i} ({tipo}): el contenido no coincide con su compromiso"
                    ));
                }
            }
        }
        cabezas.push(hash_entrada(c).map_err(|x| Fallo::new(x.0))?);
        tipos.push(tipo);
    }
    inf.ok
        .push(format!("cadena y compromisos de {} entradas", entradas.len()));

    // 3. Reglas aplicadas (D9)
    let apertura = entradas[0].get("contenido").filter(|c| !c.is_null());
    let (true, Some(apertura)) = (tipos[0] == "apertura", apertura) else {
        return Err(Fallo::new("la primera entrada no es una apertura legible"));
    };
    let a = campo(apertura, "acto")?;
    let reglas_apertura = campo(a, "reglas")?;
    let reglas_exp = campo(&exp, "reglas")?;
    let yaml = texto(reglas_exp, "yaml")?;
    let mut reglas_validas = None;
    if sha256_hex(yaml.as_bytes()) != texto(reglas_apertura, "sha256")? {
        inf.fallos
            .push("las reglas de la exportación no son las de la apertura".into());
    } else {
        match votaciones_reglas::cargar(yaml) {
            Err(errores) => {
                for e in errores {
                    inf.fallos.push(format!("reglas de la apertura: {e}"));
                }
            }
            Ok(reglas) => {
                if i64::from(reglas.version) != entero(reglas_apertura, "version_esquema")? {
                    inf.fallos
                        .push("la versión de esquema de la apertura no es la de las reglas".into());
                } else {
                    inf.ok.push(format!(
                        "reglas: {}, versión de esquema {}; cumplen el esquema y la comprobación semántica",
                        texto(reglas_apertura, "fichero")?,
                        reglas.version
                    ));
                    reglas_validas = Some(reglas);
                }
            }
        }
    }
    let censo_lista = lista(a, "censo")?;
    let censo: BTreeMap<&str, &Value> = censo_lista
        .iter()
        .filter_map(|m| Some((m.get("miembro")?.as_str()?, m)))
        .collect();
    // El cargo que da fe de las credenciales, de las reglas de la apertura (D37)
    let da_fe = reglas_validas.as_ref().map(|r| r.credenciales.da_fe.cargo.clone());
    let instancia_v = campo(a, "instancia")?;
    let instancia = Instancia {
        origen: texto(instancia_v, "origen")?,
        rp_id: texto(instancia_v, "rp_id")?,
    };
    let h_apertura = cabezas[0].clone();
    // Los votantes invitados (D72), aparte del censo
    let invitados = invitados::leer(a, censo_lista).unwrap_or_else(|f| {
        inf.fallos.push(format!("entrada 0 (apertura): {}", f.0));
        Vec::new()
    });
    if !invitados.is_empty() {
        let quienes: Vec<&str> = invitados.iter().map(|(m, _)| m.as_str()).collect();
        inf.avisos.push(format!(
            "el asunto tiene {} votante(s) invitado(s), que no son miembros del órgano ({})",
            invitados.len(),
            quienes.join(", ")
        ));
    }

    // 4 y 5. Actos firmados
    let mut rondas: BTreeMap<i64, String> = BTreeMap::new();
    let mut rondas_desde: BTreeMap<i64, usize> = BTreeMap::new();
    let mut ultima_acta: Option<usize> = None;
    let mut votos_validos: VotosValidos<'_> = BTreeMap::new();
    // Si cada miembro sigue en la sesión de cada convocatoria, según lo que ha firmado él (D68)
    let mut asisten: BTreeMap<(String, String), bool> = BTreeMap::new();
    let mut en_cuestion: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut oposiciones_validas: BTreeMap<String, usize> = BTreeMap::new();
    let mut convocatorias_validas: BTreeMap<String, usize> = BTreeMap::new();
    // Las delegaciones que puede citar un voto delegado (D71): hash de la entrada -> número, quién y en quién
    let mut delegaciones_validas: BTreeMap<String, (usize, &str, &str)> = BTreeMap::new();
    // Las versiones de la propuesta que puede citar un acuse de lectura (D59): hash de la entrada -> número
    let versiones: BTreeMap<&str, usize> = (0..entradas.len())
        .filter(|j| tipos[*j] == "version_propuesta")
        .map(|j| (cabezas[j].as_str(), j))
        .collect();
    // Para el nivel 2: lo que pasó y cuándo, con la fecha de la cabecera (D23)
    let fecha_de = |i: usize| -> String {
        entradas[i]
            .get("cabecera")
            .and_then(|c| c.get("fecha"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let mut hechos = Hechos::new(a, fecha_de(0));
    hechos.invitados = invitados.iter().map(|(m, _)| m.clone()).collect();
    // Las credenciales activas de cada miembro, que cambian con las entradas `credencial` (D25, D37)
    let mut activas = Estado::desde(censo_lista).con_invitados(&invitados);
    let mut dadas_de_baja: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut ultima_copia: i64 = a
        .get("registro_organo")
        .and_then(|p| p.get("n"))
        .and_then(Value::as_i64)
        .unwrap_or(-1);
    for (i, e) in entradas.iter().enumerate() {
        let tipo = tipos[i];
        let Some(contenido) = e.get("contenido").filter(|c| !c.is_null()) else {
            continue;
        };
        if tipo == "apertura_votacion" {
            let ronda = entero(contenido, "ronda")?;
            rondas.insert(ronda, texto(contenido, "sha256_texto")?.to_string());
            rondas_desde.insert(ronda, i);
        }
        if tipo == "acta" {
            ultima_acta = Some(i);
        }
        if tipo == "apertura_votacion" {
            hechos.votaciones.push(AperturaLeida {
                i,
                contenido,
                fecha: fecha_de(i),
            });
        }
        if tipo == "credencial" {
            let resultado = (|| -> Result<credenciales::Comprobada, Fallo> {
                let k = contenido
                    .get("registro_organo")
                    .filter(|p| p.is_object())
                    .and_then(|p| p.get("n"))
                    .and_then(Value::as_i64)
                    .filter(|k| *k > ultima_copia)
                    .ok_or_else(|| {
                        Fallo::new(
                            "la copia no es de una posición del registro del órgano posterior \
                             a la que cita la apertura y a la copia anterior",
                        )
                    })?;
                ultima_copia = k;
                credenciales::comprobar(
                    &mut activas,
                    contenido.get("acto"),
                    contenido.get("firmas"),
                    None,
                    None,
                    &Contexto {
                        organo,
                        instancia: &instancia,
                        da_fe: da_fe.as_deref(),
                        abre: a.get("miembro").and_then(Value::as_str),
                        confianza,
                    },
                )
            })();
            match resultado {
                Ok(hecho) => {
                    for aviso in hecho.avisos {
                        inf.avisos.push(format!("entrada {i} (credencial): {aviso}"));
                    }
                    // Con el registro del órgano lo comprueba el paso 9, con el original (D42)
                    if let Some(s) = &hecho.fuera_del_censo
                        && aportado.organo.is_none()
                    {
                        inf.avisos.push(format!(
                            "entrada {i} (credencial): firma de {s}: no está en el censo del asunto; \
                             sin el registro del órgano no se comprueba"
                        ));
                    }
                    // Con el registro del órgano lo comprueba el paso 9, con el original (D51)
                    if let Some(s) = &hecho.otro_cargo
                        && aportado.organo.is_none()
                    {
                        inf.avisos.push(format!(
                            "entrada {i} (credencial): firma de {s}: no tiene en el censo el cargo que da fe \
                             en las reglas del asunto ({}); sin el registro del órgano no se comprueba",
                            da_fe.as_deref().unwrap_or_default()
                        ));
                    }
                    for (m, alg) in hecho.algoritmos {
                        if ALGORITMOS_EN_CUESTION.contains(&alg.as_str()) {
                            *en_cuestion.entry((m, alg)).or_default() += 1;
                        }
                    }
                    // Para decir «credencial dada de baja» de una firma con ella
                    let copiado = campo(contenido, "acto")?;
                    let cred = campo(copiado, "credencial")?;
                    if cred.get("metodo").and_then(Value::as_str) == Some("webauthn")
                        && let Some(id) = cred.get("id").and_then(Value::as_str)
                    {
                        let bajas = dadas_de_baja.entry(texto(copiado, "miembro")?.to_string()).or_default();
                        if texto(copiado, "tipo")? == "baja_credencial" {
                            bajas.insert(id.to_string());
                        } else {
                            bajas.remove(id);
                        }
                    }
                    inf.ok.push(format!("entrada {i} (credencial): {}", hecho.texto));
                }
                Err(f) => inf.fallos.push(format!("entrada {i} (credencial): {}", f.0)),
            }
            continue;
        }
        if tipo == registrado::TIPO {
            let resultado = registrado::comprobar(
                contenido,
                &registrado::Contexto {
                    organo,
                    asunto,
                    h_apertura: &h_apertura,
                    cabezas: &cabezas[..i],
                    censo: &censo,
                    activas: &activas,
                    dadas_de_baja: &dadas_de_baja,
                    convocatorias: &convocatorias_validas,
                    rondas: &rondas,
                    rondas_desde: &rondas_desde,
                    asisten: &asisten,
                    instancia: &instancia,
                    confianza,
                },
            );
            match resultado {
                Err(f) => inf.fallos.push(format!("entrada {i} ({tipo}): {}", f.0)),
                Ok(r) => {
                    inf.ok.push(format!(
                        "entrada {i} ({tipo}): {} de {}; registra {} y confirma {}",
                        r.que,
                        r.miembros.join(", "),
                        r.firmantes[0],
                        r.firmantes[1]
                    ));
                    for (m, alg) in r.algoritmos {
                        if ALGORITMOS_EN_CUESTION.contains(&alg.as_str()) {
                            *en_cuestion.entry((m, alg)).or_default() += 1;
                        }
                    }
                    let de_sesion = |m: &&str| ActoDeSesion {
                        i,
                        miembro: (*m).to_string(),
                        convocatoria: r.convocatoria.to_string(),
                        en: None,
                        fecha: fecha_de(i),
                        registrado: true,
                    };
                    match r.que {
                        "asistencia" => hechos.asistencias.extend(r.miembros.iter().map(de_sesion)),
                        "retirada" => hechos.retiradas.extend(r.miembros.iter().map(de_sesion)),
                        "conflicto" => hechos.conflictos_registrados.extend(r.miembros.iter().map(|m| Fechado {
                            i,
                            miembro: (*m).to_string(),
                            fecha: fecha_de(i),
                        })),
                        _ => {
                            let votos = r.votos.iter().map(|(miembro, de)| VotoLeido {
                                j: i,
                                ronda: r.ronda.unwrap_or_default(),
                                miembro,
                                de,
                                clase: Clase::Registrado,
                            });
                            votos_validos.insert(cabezas[i].clone(), votos.collect());
                        }
                    }
                    hechos.registrados.push(ActoRegistrado {
                        i,
                        convocatoria: r.convocatoria,
                        medio: r.medio,
                        firmantes: r.firmantes,
                        cita_el_registro: r.cita_el_registro,
                    });
                }
            }
            continue;
        }
        let Some(acto) = contenido.get("acto") else { continue };
        let resultado = (|| -> Result<String, Fallo> {
            let firma = campo(contenido, "firma")?;
            if acto.get("formato").and_then(Value::as_str) != Some(ETIQUETA_ACTO) || texto(acto, "tipo")? != tipo {
                return Err(Fallo::new("el acto no es del tipo de la entrada"));
            }
            if texto(acto, "asunto")? != asunto || texto(acto, "organo")? != organo {
                return Err(Fallo::new("el acto es de otro asunto"));
            }
            if tipo != "apertura" {
                if acto.get("apertura").and_then(Value::as_str) != Some(h_apertura.as_str()) {
                    return Err(Fallo::new("el acto no apunta a la apertura de este asunto"));
                }
                // D18: la cabeza que vio quien firma es la de una entrada anterior
                let vista = cabezas[..i]
                    .iter()
                    .position(|c| Some(c.as_str()) == acto.get("cabeza").and_then(Value::as_str))
                    .ok_or_else(|| {
                        Fallo::new("la cabeza que vio quien firma no es la de una entrada anterior del registro")
                    })?;
                if matches!(tipo, "voto" | VOTO_DELEGADO)
                    && vista < rondas_desde.get(&entero(acto, "ronda")?).copied().unwrap_or(i)
                {
                    return Err(Fallo::new("quien vota no vio la apertura de su ronda"));
                }
                if tipo == "firma_acta" && ultima_acta.is_some_and(|u| vista < u) {
                    return Err(Fallo::new("quien firma el acta no vio su entrada"));
                }
                if tipo == "enterado" {
                    let j = acto
                        .get("entrada_version")
                        .and_then(Value::as_str)
                        .and_then(|h| versiones.get(h))
                        .filter(|j| **j < i)
                        .ok_or_else(|| Fallo::new("el acuse no cita una versión anterior de la propuesta"))?;
                    if vista < *j {
                        return Err(Fallo::new("quien acusa no vio la versión que cita"));
                    }
                }
                if matches!(tipo, "asistencia" | "retirada" | "delegacion") {
                    let convocatoria = acto
                        .get("convocatoria")
                        .and_then(Value::as_str)
                        .and_then(|c| convocatorias_validas.get(c))
                        .ok_or_else(|| Fallo::new("el acto no apunta a una convocatoria anterior del registro"))?;
                    if vista < *convocatoria {
                        return Err(Fallo::new("quien firma no vio su convocatoria"));
                    }
                }
            }
            let miembro_id = texto(acto, "miembro")?;
            let invitado = activas.invitado(miembro_id);
            if invitado.is_some() && !invitados::ACTOS.contains(&tipo) {
                return Err(Fallo::new(format!(
                    "{miembro_id} es un votante invitado y no puede firmar este acto"
                )));
            }
            let miembro = censo
                .get(miembro_id)
                .copied()
                .or(invitado.as_ref())
                .ok_or_else(|| Fallo::new("quien firma no está en el censo"))?;
            let metodo = texto(firma, "metodo")?;
            if metodo == "webauthn"
                && let Some(id) = firma.get("credencial").and_then(Value::as_str)
                && dadas_de_baja.get(miembro_id).is_some_and(|b| b.contains(id))
            {
                return Err(Fallo::new("credencial dada de baja"));
            }
            let con_activas = activas.miembro(miembro_id);
            let firmante = con_activas.as_ref().unwrap_or(miembro);
            if let Some(alg) = verificar_firma_de_miembro(acto, firma, firmante, &instancia, confianza)?
                && ALGORITMOS_EN_CUESTION.contains(&alg.as_str())
            {
                *en_cuestion.entry((miembro_id.to_string(), alg)).or_default() += 1;
            }
            if matches!(tipo, "voto" | VOTO_DELEGADO) {
                // De quién es el voto, y quién responde de él (D71)
                let (titular, clase) = if tipo == VOTO_DELEGADO {
                    let de = texto(acto, "en_nombre_de")?;
                    let (delegacion, quien, en) = acto
                        .get("delegacion")
                        .and_then(Value::as_str)
                        .and_then(|d| delegaciones_validas.get(d))
                        .ok_or_else(|| Fallo::new("el voto no cita una delegación anterior del registro"))?;
                    if *quien != de || *en != miembro_id {
                        return Err(Fallo::new(format!(
                            "la delegación que cita no es de {de} en {miembro_id}"
                        )));
                    }
                    let clase = Clase::Representante {
                        por: miembro_id,
                        delegacion: *delegacion,
                    };
                    (de, clase)
                } else {
                    (miembro_id, Clase::Titular)
                };
                let miembro = censo.get(titular).copied().unwrap_or(miembro);
                if invitado.is_none() && miembro.get("voto").and_then(Value::as_bool) != Some(true) {
                    return Err(Fallo::new("vota quien no tiene voto"));
                }
                if rondas.get(&entero(acto, "ronda")?).map(String::as_str) != Some(texto(acto, "sha256_texto")?) {
                    return Err(Fallo::new("el voto no es sobre el texto fijado en su ronda"));
                }
                let voto = VotoLeido {
                    j: i,
                    ronda: entero(acto, "ronda")?,
                    miembro: titular,
                    de: acto,
                    clase,
                };
                votos_validos.insert(cabezas[i].clone(), vec![voto]);
            }
            if tipo == "enterado" {
                let j = acto
                    .get("entrada_version")
                    .and_then(Value::as_str)
                    .and_then(|h| versiones.get(h))
                    .copied()
                    .unwrap_or_default();
                if let Some(citada) = entradas[j].get("contenido").filter(|c| !c.is_null())
                    && ["version", "sha256_texto"]
                        .iter()
                        .any(|k| citada.get(k).is_none() || citada.get(k) != acto.get(k))
                {
                    return Err(Fallo::new("el acuse no es sobre el texto de la versión que cita"));
                }
            }
            if tipo == "delegacion" {
                if miembro.get("voto").and_then(Value::as_bool) != Some(true) {
                    return Err(Fallo::new("delega quien no tiene voto"));
                }
                let en = acto
                    .get("en")
                    .and_then(Value::as_str)
                    .filter(|en| censo.contains_key(en))
                    .ok_or_else(|| Fallo::new("delega en quien no está en el censo"))?;
                delegaciones_validas.insert(cabezas[i].clone(), (i, miembro_id, en));
            }
            let por_otro = match acto.get("en_nombre_de").and_then(Value::as_str) {
                Some(de) if tipo == VOTO_DELEGADO => format!(" en nombre de {de}"),
                _ => String::new(),
            };
            Ok(format!(
                "entrada {i} ({tipo}): firma de {miembro_id}{por_otro} con {metodo}"
            ))
        })();
        match resultado {
            Ok(m) => {
                inf.ok.push(m);
                let miembro = texto(acto, "miembro")?.to_string();
                let fechado = Fechado {
                    i,
                    miembro: miembro.clone(),
                    fecha: fecha_de(i),
                };
                let de_sesion = || -> Result<ActoDeSesion, Fallo> {
                    Ok(ActoDeSesion {
                        i,
                        miembro: miembro.clone(),
                        convocatoria: texto(acto, "convocatoria")?.to_string(),
                        en: acto.get("en").and_then(Value::as_str).map(str::to_string),
                        fecha: fecha_de(i),
                        registrado: false,
                    })
                };
                if matches!(tipo, "asistencia" | "retirada") {
                    let convocatoria = texto(acto, "convocatoria")?.to_string();
                    asisten.insert((miembro.clone(), convocatoria), tipo == "asistencia");
                }
                match tipo {
                    "conflicto" => hechos.conflictos.push(fechado),
                    "enterado" => hechos.acuses.push(fechado),
                    "oposicion" => {
                        oposiciones_validas.insert(cabezas[i].clone(), i);
                        hechos.oposiciones.push(fechado);
                    }
                    "convocatoria" => {
                        convocatorias_validas.insert(cabezas[i].clone(), i);
                        hechos.convocatorias.push(ConvocatoriaDelRegistro {
                            i,
                            hash: cabezas[i].clone(),
                            acto,
                            fecha: fecha_de(i),
                        });
                    }
                    "asistencia" => hechos.asistencias.push(de_sesion()?),
                    "retirada" => hechos.retiradas.push(de_sesion()?),
                    "delegacion" => hechos.delegaciones.push(de_sesion()?),
                    "firma_acta" => hechos.firmas_acta.push(FirmaDelActa {
                        i,
                        miembro,
                        papel: acto
                            .get("papel")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        cita_el_registro: acto.get("registro_organo").is_some_and(|p| !p.is_null()),
                    }),
                    _ => {}
                }
            }
            Err(f) => inf.fallos.push(format!("entrada {i} ({tipo}): {}", f.0)),
        }
    }
    for ((miembro, alg), n) in en_cuestion {
        inf.avisos.push(format!(
            "{n} firma(s) de {miembro} con {alg}: algoritmo en cuestión (D21); su prueba de fecha es el sello"
        ));
    }

    // El fin del procedimiento escrito cita oposiciones válidas y anteriores (D23)
    for (i, e) in entradas.iter().enumerate() {
        let Some(fin) = e
            .get("contenido")
            .filter(|c| !c.is_null() && tipos[i] == "fin_procedimiento_escrito")
        else {
            continue;
        };
        let citadas = lista(fin, "oposiciones")?;
        let mal = citadas.iter().any(|ho| {
            ho.as_str()
                .and_then(|ho| oposiciones_validas.get(ho))
                .is_none_or(|j| *j >= i)
        });
        let efecto = texto(fin, "efecto")?;
        if mal {
            inf.fallos.push(format!(
                "entrada {i} (fin_procedimiento_escrito): cita una oposición que no es válida o no existe"
            ));
        } else {
            inf.ok.push(format!(
                "entrada {i} (fin_procedimiento_escrito): {efecto}; cita oposiciones firmadas y anteriores"
            ));
        }
        hechos.fines.push(FinLeido {
            i,
            efecto: efecto.to_string(),
            fecha: fecha_de(i),
        });
    }

    // El fin sin votación de un asunto que no se vota (D46): uno solo, sin
    // votaciones, votos ni cierres, con el texto de la última versión anterior.
    // Los acuses de lectura (D59), solo en un asunto sin votación y antes de su fin.
    let termina_sin_votacion = tipos.contains(&"fin_sin_votacion");
    let tiene_votacion = tipos
        .iter()
        .any(|t| matches!(*t, "apertura_votacion" | "voto" | "cierre"));
    let mut primer_fin_sin_votacion = None;
    for (i, e) in entradas.iter().enumerate() {
        let tipo = tipos[i];
        if termina_sin_votacion && matches!(tipo, "apertura_votacion" | "voto" | "cierre") {
            inf.fallos
                .push(format!("entrada {i} ({tipo}): el asunto termina sin votación"));
        }
        if tipo == "enterado" {
            if tiene_votacion {
                inf.fallos.push(format!(
                    "entrada {i} (enterado): el asunto tiene votación: no admite acuses de lectura"
                ));
            } else if primer_fin_sin_votacion.is_some() {
                inf.fallos
                    .push(format!("entrada {i} (enterado): el asunto ya terminó sin votación"));
            }
        }
        if tipo != "fin_sin_votacion" {
            continue;
        }
        if primer_fin_sin_votacion.is_some() {
            inf.fallos.push(format!(
                "entrada {i} (fin_sin_votacion): el asunto ya terminó sin votación"
            ));
            continue;
        }
        primer_fin_sin_votacion = Some(i);
        let Some(fin) = e.get("contenido").filter(|c| !c.is_null()) else {
            continue;
        };
        // La última versión de la propuesta anterior al fin
        let version = (0..i).rev().find(|j| tipos[*j] == "version_propuesta");
        let de_la_version = version
            .and_then(|j| entradas[j].get("contenido"))
            .filter(|c| !c.is_null());
        let es_la_ultima = version
            .is_some_and(|j| fin.get("entrada_version").and_then(Value::as_str) == Some(cabezas[j].as_str()))
            && de_la_version.is_none_or(|v| {
                ["version", "sha256_texto"]
                    .iter()
                    .all(|k| v.get(k).is_some() && v.get(k) == fin.get(k))
            });
        if es_la_ultima {
            inf.ok.push(format!(
                "entrada {i} (fin_sin_votacion): se da cuenta de la versión {}; el asunto termina sin votación",
                fin.get("version").and_then(Value::as_str).unwrap_or("?")
            ));
        } else {
            inf.fallos.push(format!(
                "entrada {i} (fin_sin_votacion): el texto no es el de la última versión de la propuesta"
            ));
        }
        hechos.fines_sin_votacion.push(AperturaLeida {
            i,
            contenido: fin,
            fecha: fecha_de(i),
        });
    }

    // 6. Recuento del cierre. Si las reglas no permiten cambiar el voto, vale
    // el primero de cada miembro en la ronda, y se avisa de los demás (D67).
    // Sin unas reglas que se puedan leer, que ya es un fallo, vale el último.
    let se_puede_cambiar = reglas_validas
        .as_ref()
        .is_none_or(|r| r.voto.se_puede_cambiar_hasta_el_cierre);
    // La entrada del primer cierre de una ronda
    let cerrada = |ronda: i64| {
        entradas
            .iter()
            .enumerate()
            .position(|(i, e)| {
                tipos[i] == "cierre" && e.pointer("/contenido/ronda").and_then(Value::as_i64) == Some(ronda)
            })
            .unwrap_or(usize::MAX)
    };
    let excluidos = Exclusiones::leer(reglas_validas.as_ref(), &hechos, &votos_validos);
    let representacion = Representacion::leer(reglas_validas.as_ref(), &hechos, &excluidos, &votos_validos);
    // El voto que vale antes del cierre de una ronda entre los que firmaron los
    // titulares y entre los que firmaron sus representantes.
    let valen_de = |ronda: i64, del_titular: bool| {
        let hasta = cerrada(ronda);
        votos_que_valen(
            en_orden(&votos_validos).into_iter().filter(|v| {
                v.ronda == ronda
                    && v.j < hasta
                    && !v.registrado()
                    && v.es_del_titular() == del_titular
                    && representacion.sin_efecto(v, hasta).is_none()
            }),
            se_puede_cambiar,
        )
    };
    let firmados = |ronda: i64| valen_de(ronda, true);
    let representados = |ronda: i64| valen_de(ronda, false);
    if !se_puede_cambiar {
        let mut primeros: BTreeMap<(i64, &str, u8), usize> = BTreeMap::new();
        for v in en_orden(&votos_validos) {
            let VotoLeido { j, ronda, miembro, .. } = v;
            // De un voto delegado que no vale se avisa aparte (D71)
            if representacion.sin_efecto(&v, cerrada(ronda)).is_some() {
                continue;
            }
            let primero = *primeros.entry((ronda, miembro, v.clase.puesto())).or_insert(j);
            if primero == j {
                continue;
            }
            // Si vale el voto de otra clase, el repetido no cambia nada
            let firmo = firmados(ronda).contains_key(miembro);
            if let Clase::Representante { por, .. } = v.clase {
                if firmo {
                    continue;
                }
                inf.avisos.push(format!(
                    "entrada {j} ({VOTO_DELEGADO}): {por} ya había votado en nombre de {miembro} en la ronda {ronda} y \
                     las reglas no permiten cambiar el voto: vale el de la entrada {primero}"
                ));
            } else if v.es_del_titular() {
                inf.avisos.push(format!(
                    "entrada {j} (voto): {miembro} ya había votado en la ronda {ronda} y las reglas no permiten \
                     cambiar el voto: vale el de la entrada {primero}"
                ));
            } else if !firmo && !representados(ronda).contains_key(miembro) {
                inf.avisos.push(format!(
                    "entrada {j} ({}): el voto de {miembro} ya estaba registrado en la ronda {ronda} y las reglas \
                     no permiten cambiar el voto: vale el de la entrada {primero}",
                    registrado::TIPO
                ));
            }
        }
    }
    // Los votos de quien declara un conflicto que lo excluye de la votación no
    // cuentan en una ronda que no se había cerrado, y se avisa (D69).
    for VotoLeido { j, ronda, miembro, .. } in en_orden(&votos_validos) {
        if let Some((desde, registrado)) = excluidos.desde(miembro, ronda, cerrada(ronda)) {
            let conflicto = if registrado {
                "tiene un conflicto de intereses registrado"
            } else {
                "declaró un conflicto de intereses"
            };
            inf.avisos.push(format!(
                "entrada {j} ({}): {miembro} {conflicto} en la entrada {desde} y las \
                 reglas lo excluyen de la votación: su voto no cuenta en la ronda {ronda}",
                tipos[j]
            ));
        }
    }
    // Los votos delegados que no valen en su ronda no cuentan, y se avisa (D71).
    for v in en_orden(&votos_validos) {
        if let Clase::Representante { por, .. } = v.clase
            && let Some(motivo) = representacion.sin_efecto(&v, cerrada(v.ronda))
        {
            inf.avisos.push(format!(
                "entrada {} ({VOTO_DELEGADO}): el voto de {por} en nombre de {} no cuenta en la ronda {}: {motivo}",
                v.j, v.miembro, v.ronda
            ));
        }
    }
    // Lo que votó un representante o registraron otros y no cuadra con lo que
    // firmó el titular: vale lo que firmó él antes del cierre, y se avisa (D68, D71).
    for v in en_orden(&votos_validos).iter().filter(|v| !v.es_del_titular()) {
        let hasta = cerrada(v.ronda);
        let firmado = firmados(v.ronda).get(v.miembro).copied();
        let vale = firmado.or_else(|| {
            representados(v.ronda)
                .get(v.miembro)
                .copied()
                .filter(|_| v.registrado())
        });
        let Some(f) = vale else { continue };
        if f.de.get("opcion") == v.de.get("opcion") || representacion.sin_efecto(v, hasta).is_some() {
            continue;
        }
        let que = match v.clase {
            Clase::Representante { por, .. } => format!("el voto de {por} en nombre de {}", v.miembro),
            _ => format!("el voto registrado de {}", v.miembro),
        };
        let cual = match f.clase {
            Clase::Representante { por, .. } => {
                format!(
                    "firmó {por} en su nombre en la entrada {}: vale el que firmó {por}",
                    f.j
                )
            }
            _ => format!("firmó en la entrada {}: vale el que firmó", f.j),
        };
        inf.avisos.push(format!(
            "entrada {} ({}): {que} en la ronda {} no es el que {cual}",
            v.j, tipos[v.j], v.ronda
        ));
    }
    for (miembro, r) in &excluidos.registradas {
        for ronda in rondas.keys() {
            let i = cerrada(*ronda);
            if *r < i
                && excluidos.desde(miembro, *ronda, i).is_none()
                && let Some(f) = firmados(*ronda).get(miembro)
            {
                inf.avisos.push(format!(
                    "entrada {r} ({}): el conflicto de intereses registrado de {miembro} no lo excluye de la ronda \
                     {ronda}: firmó su voto en la entrada {}",
                    registrado::TIPO,
                    f.j
                ));
            }
        }
    }
    let mut cierres: Vec<CierreLeido<'_>> = Vec::new();
    for (i, e) in entradas.iter().enumerate() {
        let Some(cierre) = e.get("contenido").filter(|c| !c.is_null() && tipos[i] == "cierre") else {
            continue;
        };
        let ronda = entero(cierre, "ronda")?;
        let contados: Vec<&str> = lista(cierre, "votos")?.iter().filter_map(Value::as_str).collect();
        let mut de_la_ronda: Vec<VotoLeido<'_>> = Vec::new();
        for hv in &contados {
            match votos_validos.get(*hv) {
                None => inf
                    .fallos
                    .push(format!("cierre {i}: cuenta un voto que no es válido o no existe")),
                Some(votos) => {
                    de_la_ronda.extend(votos.iter().filter(|v| v.ronda == ronda && representacion.cuenta(v, i)))
                }
            }
        }
        let omitidos = votos_validos
            .iter()
            .any(|(hv, votos)| votos.iter().any(|v| v.ronda == ronda && v.j < i) && !contados.contains(&hv.as_str()));
        if omitidos {
            inf.fallos
                .push(format!("cierre {i}: deja fuera votos válidos de la ronda"));
        }
        let Contados {
            recuento,
            desconocidas,
            votos,
            fechas_votos,
            registrados,
            delegados,
        } = contar(&votos_que_valen(de_la_ronda, se_puede_cambiar), &fecha_de)?;
        if desconocidas {
            inf.fallos
                .push(format!("cierre {i}: opción de voto que el nivel 1 no sabe contar"));
        }
        cierres.push(CierreLeido {
            i,
            ronda,
            cierre,
            votos,
            firmaron: firmaron(&votos_validos, ronda, i),
            fecha: fecha_de(i),
            fechas_votos,
        });
        if Some(&recuento) != cierre.get("recuento") {
            inf.fallos
                .push(format!("cierre {i}: el recuento no cuadra con los votos firmados"));
        } else {
            inf.ok.push(format!("cierre {i}: recuento {recuento}"));
        }
        if delegados > 0 {
            inf.ok.push(format!(
                "cierre {i}: {delegados} de los votos que cuentan los firmó quien representa a su titular"
            ));
        }
        // Los registrados van solo si hay alguno, como el bloqueo (D57, D68)
        let esperados = (registrados > 0).then(|| json!(registrados));
        if cierre.get("registrados") != esperados.as_ref() {
            inf.fallos.push(format!(
                "cierre {i}: «registrados» no cuadra con los votos que cuentan y registraron otros ({registrados})"
            ));
        }
        if registrados > 0 {
            inf.avisos.push(format!(
                "cierre {i}: {registrados} de los votos que cuentan no los firmó su titular: los registraron y \
                 confirmaron otros dos miembros"
            ));
        }
    }

    // 8. Sellos: el compromiso corresponde a la cabeza de la cadena
    let sellos = lista(&exp, "sellos")?;
    for s in sellos {
        let fase = texto(s, "fase")?;
        let n = usize::try_from(entero(s, "hasta_n")?).unwrap_or(usize::MAX);
        let cabeza = texto(s, "cabeza")?;
        if cabezas.get(n).map(String::as_str) != Some(cabeza) {
            inf.fallos
                .push(format!("sello {fase}: la cabeza no es la de la entrada {n}"));
        } else if compromiso_sello(&hex_bytes(s, "nonce")?, &hex_bytes(s, "cabeza")?) != texto(s, "compromiso")? {
            inf.fallos
                .push(format!("sello {fase}: el compromiso no corresponde a la cabeza"));
        } else {
            inf.ok
                .push(format!("sello {fase}: compromiso de la cabeza en la entrada {n}"));
        }
        for p in lista(s, "pruebas")? {
            let servicio = p.get("servicio").and_then(Value::as_str).unwrap_or("?");
            match p.get("prueba") {
                None | Some(Value::Null) => {
                    let nota = p.get("nota").and_then(Value::as_str).unwrap_or("");
                    inf.avisos
                        .push(format!("sello {fase}: sin prueba de {servicio} ({nota})"));
                }
                Some(prueba) if servicio == "opentimestamps" => {
                    prueba_ots(inf, &format!("sello {fase}"), texto(s, "compromiso")?, prueba);
                }
                Some(_) => inf
                    .avisos
                    .push(format!("sello {fase}: la prueba de {servicio} no se comprueba aquí")),
            }
        }
    }

    // 7. Acta. Si el contenido de su entrada está borrado por su plazo (D19,
    // D39), no se puede cotejar: se avisa y no se comprueba (#28).
    let ultima = entradas.iter().zip(&tipos).rfind(|(_, t)| **t == "acta");
    let acta_borrada = ultima.is_some_and(|(e, _)| e.get("contenido").is_none_or(Value::is_null));
    if acta.is_some() && acta_borrada {
        inf.avisos.push(AVISO_ACTA_BORRADA.into());
    } else if let Some(acta) = acta {
        let sha_acta = sha256_hex(acta);
        let coincide = ultima
            .and_then(|(e, _)| e.get("contenido")?.get("sha256_acta")?.as_str())
            .is_some_and(|s| s == sha_acta);
        if !coincide {
            inf.fallos.push("el acta no es la del registro".into());
        } else {
            let sellados: BTreeSet<(&str, &str)> = sellos
                .iter()
                .filter_map(|s| Some((s.get("cabeza")?.as_str()?, s.get("compromiso")?.as_str()?)))
                .collect();
            match linea_integridad(acta) {
                Some((cabeza, compromiso)) if sellados.contains(&(cabeza.as_str(), compromiso.as_str())) => {
                    inf.ok
                        .push("acta: coincide con el registro y con el sello del cierre".into());
                }
                _ => inf
                    .fallos
                    .push("la línea «Integridad» del acta no corresponde a un sello del registro".into()),
            }
        }
        let papeles: BTreeSet<&str> = entradas
            .iter()
            .zip(&tipos)
            .filter(|(_, t)| **t == "firma_acta")
            .filter_map(|(e, _)| e.get("contenido")?.get("acto"))
            .filter(|acto| acto.get("sha256_acta").and_then(Value::as_str) == Some(sha_acta.as_str()))
            .filter_map(|acto| acto.get("papel")?.as_str())
            .collect();
        let papeles: Vec<&str> = papeles.into_iter().collect();
        inf.ok.push(format!(
            "acta firmada: {}",
            if papeles.is_empty() {
                "sin firmas".to_string()
            } else {
                papeles.join(", ")
            }
        ));
    }

    // 9 a 11. Con el registro del órgano
    if pregunta.is_none() {
        match aportado.organo {
            None => {
                inf.avisos
                    .push("sin el registro del órgano no se comprueban los pasos 9 y 10".into());
                if aportado.recibos.is_some() {
                    inf.avisos
                        .push("sin el registro del órgano no se comprueban los recibos (paso 11)".into());
                }
            }
            Some(bytes_organo) => {
                let asunto_leido = organo::AsuntoLeido {
                    invitados: &invitados,
                    organo,
                    asunto,
                    entradas,
                    cabezas: &cabezas,
                    apertura: a,
                    h_apertura: &h_apertura,
                    ultimo_sello: sellos.last().and_then(|s| s.get("cabeza")).and_then(Value::as_str),
                    da_fe: da_fe.as_deref(),
                    acta: reglas_validas.as_ref().map(|r| &r.acta),
                    fuera: reglas_validas
                        .as_ref()
                        .and_then(|r| r.voto.fuera_de_la_plataforma.as_ref()),
                };
                if let Err(f) = organo::comprobar(inf, bytes_organo, &asunto_leido, confianza, aportado.recibos) {
                    inf.fallos.push(format!("registro del órgano: {}", f.0));
                }
            }
        }
    }

    // Nivel 2: los plazos y el resultado de cada cierre
    hechos.cierres = cierres;
    let hechos_y_base = |inf: &mut Informe| match (&reglas_validas, nivel2::base(inf, &hechos)) {
        (Some(reglas), Some(b)) => Ok((reglas, b)),
        (None, _) => Err("las reglas de la apertura no valen".to_string()),
        (_, None) => Err("la apertura no se puede leer".to_string()),
    };
    match pregunta {
        Some(Pregunta::Cierre(ronda, cierre)) => {
            *cierre = Some(proponer(
                reglas_validas.as_ref(),
                &hechos,
                &votos_validos,
                entradas.len(),
                ronda,
                &fecha_de,
            ));
            return Ok(());
        }
        Some(Pregunta::Delegacion(respuesta)) => {
            *respuesta = Some(
                hechos_y_base(inf)
                    .map(|(reglas, b)| nivel2::delegacion_que_llega(reglas, &hechos, &b, entradas.len() - 1)),
            );
            return Ok(());
        }
        Some(Pregunta::VotoDelegado(respuesta)) => {
            *respuesta = Some(hechos_y_base(inf).and_then(|_| {
                let n = entradas.len();
                let ultimo = en_orden(&votos_validos)
                    .into_iter()
                    .find(|v| v.j + 1 == n && matches!(v.clase, Clase::Representante { .. }))
                    .ok_or("la última entrada no es un voto delegado válido")?;
                let excluidos = Exclusiones::leer(reglas_validas.as_ref(), &hechos, &votos_validos);
                let representacion = Representacion::leer(reglas_validas.as_ref(), &hechos, &excluidos, &votos_validos);
                Ok(representacion.sin_efecto(&ultimo, n))
            }));
            return Ok(());
        }
        Some(Pregunta::Representados(ronda, respuesta)) => {
            *respuesta = Some(hechos_y_base(inf).map(|(reglas, b)| {
                let i = cerrada(ronda).min(entradas.len());
                let firmaron = firmaron(&votos_validos, ronda, i);
                nivel2::delegaciones_que_cuentan(reglas, &hechos, &b, (i, ronda), &firmaron)
                    .into_iter()
                    .map(|d| Representado {
                        entrada: d.i,
                        miembro: d.miembro.clone(),
                        por: d.en.clone().unwrap_or_default(),
                    })
                    .collect()
            }));
            return Ok(());
        }
        None => {}
    }
    hechos.con_registro_organo = aportado.organo.is_some();
    nivel2::comprobar(inf, reglas_validas.as_ref(), &hechos);
    Ok(())
}

/// El paso 8 con una prueba de OpenTimestamps (D29): un `.ots` en base64 cuyo
/// resumen es el compromiso del sello. Sin conexión: de cada atestación de
/// Bitcoin da el bloque y la raíz de Merkle que tiene que tener, y la
/// comparación con la cabecera del bloque se hace fuera (`ots verify`).
pub(crate) fn prueba_ots(inf: &mut Informe, sello: &str, compromiso: &str, prueba: &Value) {
    let marca = prueba
        .as_str()
        .and_then(|t| STANDARD.decode(t).ok())
        .ok_or_else(|| ots::Error("no es base64".into()))
        .and_then(|b| ots::leer_fichero(&b));
    let marca = match marca {
        Ok(m) => m,
        Err(e) => {
            inf.fallos
                .push(format!("{sello}: la prueba de OpenTimestamps no se puede leer: {e}"));
            return;
        }
    };
    if de_hex(compromiso).as_deref() != Some(marca.mensaje.as_slice()) {
        inf.fallos
            .push(format!("{sello}: la prueba de OpenTimestamps no es del compromiso"));
        return;
    }
    let todas = marca.todas();
    if todas.is_empty() {
        inf.fallos.push(format!(
            "{sello}: la prueba de OpenTimestamps no tiene ninguna atestación"
        ));
    }
    for (mensaje, a) in todas {
        match a {
            ots::Atestacion::Pendiente(uri) => inf.avisos.push(format!("{sello}: OpenTimestamps pendiente en {uri}")),
            ots::Atestacion::Bitcoin(altura) if mensaje.len() == 32 => inf.ok.push(format!(
                "{sello}: OpenTimestamps en el bloque {altura} de Bitcoin, raíz de Merkle {}; \
                 compruébala contra la cabecera del bloque (ots verify)",
                ots::raiz_merkle_mostrada(mensaje)
            )),
            ots::Atestacion::Bitcoin(altura) => inf.fallos.push(format!(
                "{sello}: la atestación del bloque {altura} no llega a una raíz de Merkle de 32 bytes"
            )),
            ots::Atestacion::Desconocida(etiqueta, _) => inf.avisos.push(format!(
                "{sello}: atestación de OpenTimestamps desconocida ({}), sin comprobar",
                hex(etiqueta)
            )),
        }
    }
}

/// El aviso del paso 7 cuando el contenido de la entrada del acta está borrado
/// por su plazo de conservación: el acta no se puede cotejar (#28).
pub const AVISO_ACTA_BORRADA: &str = "el acta no se puede cotejar: el contenido de su entrada está borrado";

/// La línea «Integridad: registro <64 hex> · sello <64 hex>» del acta.
fn linea_integridad(acta: &[u8]) -> Option<(String, String)> {
    let acta = std::str::from_utf8(acta).ok()?;
    let resto = &acta[acta.find("Integridad: registro ")? + "Integridad: registro ".len()..];
    let es_hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    let cabeza = resto.get(..64)?;
    let resto = resto.get(64..)?.strip_prefix(" · sello ")?;
    let compromiso = resto.get(..64)?;
    (es_hex64(cabeza) && es_hex64(compromiso)).then(|| (cabeza.to_string(), compromiso.to_string()))
}
