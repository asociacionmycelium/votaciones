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
    self, ActoDeSesion, AperturaLeida, CierreLeido, ConvocatoriaDelRegistro, Fechado, FinLeido, FirmaDelActa, Hechos,
    NoCalculado,
};
use crate::{organo, ots};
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
    let mut informe = Informe::default();
    let mut propuesta = Propuesta { ronda, cierre: None };
    verificar_en(
        &mut informe,
        exportacion,
        &Aportado::default(),
        confianza,
        Some(&mut propuesta),
    )
    .map_err(|f| f.0)?;
    propuesta
        .cierre
        .unwrap_or_else(|| Err("no se ha podido leer el registro".into()))
}

/// Lo que pide [`cierre_propuesto`] y lo que obtiene.
struct Propuesta {
    ronda: i64,
    cierre: Option<Result<Value, String>>,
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
}

/// El voto que vale de cada miembro entre los de una ronda (R7, D67), con su
/// entrada: el último si las reglas permiten cambiar el voto y, si no, el
/// primero. El orden es el de la cadena, no el de la lista del cierre, que
/// escribe quien lleva la instancia.
fn votos_que_valen<'a>(
    de_la_ronda: impl IntoIterator<Item = (usize, &'a Value)>,
    se_puede_cambiar: bool,
) -> Result<BTreeMap<&'a str, (usize, &'a Value)>, Fallo> {
    let mut valen: BTreeMap<&str, (usize, &Value)> = BTreeMap::new();
    for (j, v) in de_la_ronda {
        let vale = valen.entry(texto(v, "miembro")?).or_insert((j, v));
        if (se_puede_cambiar && j > vale.0) || (!se_puede_cambiar && j < vale.0) {
            *vale = (j, v);
        }
    }
    Ok(valen)
}

/// La entrada en la que cada miembro declaró por primera vez un conflicto de
/// intereses, si las reglas excluyen de la votación a quien lo declara (R5,
/// D69). Si no lo excluyen, o sin unas reglas que se puedan leer, ninguna.
fn excluidos_de_votar<'a>(reglas: Option<&Reglas>, h: &'a Hechos<'_>) -> BTreeMap<&'a str, usize> {
    let mut excluidos: BTreeMap<&str, usize> = BTreeMap::new();
    if reglas.is_some_and(|r| r.conflicto_de_intereses.excluye_de.iter().any(|x| x == "votacion")) {
        for c in &h.conflictos {
            let desde = excluidos.entry(c.miembro.as_str()).or_insert(c.i);
            *desde = c.i.min(*desde);
        }
    }
    excluidos
}

/// Si un voto de `miembro` cuenta en el cierre `i`: no, si antes del cierre
/// declaró un conflicto que lo excluye, aunque votara antes de declararlo (D69).
fn cuenta_en(excluidos: &BTreeMap<&str, usize>, voto: &Value, i: usize) -> bool {
    voto.get("miembro")
        .and_then(Value::as_str)
        .and_then(|m| excluidos.get(m))
        .is_none_or(|desde| *desde > i)
}

/// El recuento de los votos que valen.
fn contar(valen: &BTreeMap<&str, (usize, &Value)>, fecha_de: &impl Fn(usize) -> String) -> Result<Contados, Fallo> {
    let mut recuento: BTreeMap<&str, u64> = [("a_favor", 0), ("en_contra", 0), ("abstencion", 0)].into();
    let mut desconocidas = false;
    for (_, v) in valen.values() {
        match texto(v, "opcion")? {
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
        .map(|(m, (_, v))| Ok(((*m).to_string(), texto(v, "opcion")?.to_string())))
        .collect::<Result<_, Fallo>>()?;
    let fechas_votos = valen
        .iter()
        .map(|(m, (j, _))| ((*m).to_string(), fecha_de(*j)))
        .collect();
    Ok(Contados {
        recuento: json!(recuento),
        desconocidas,
        votos,
        fechas_votos,
    })
}

/// El cierre de `ronda` como entrada `i`, la siguiente de la cadena.
fn proponer(
    reglas: Option<&Reglas>,
    h: &Hechos<'_>,
    votos_validos: &BTreeMap<String, (usize, &Value)>,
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
    // por un conflicto (D69).
    let mut de_la_ronda: Vec<(&String, usize, &Value)> = votos_validos
        .iter()
        .filter(|(_, (_, v))| v.get("ronda").and_then(Value::as_i64) == Some(ronda))
        .map(|(hv, (j, v))| (hv, *j, *v))
        .collect();
    de_la_ronda.sort_by_key(|(_, j, _)| *j);
    let excluidos = excluidos_de_votar(Some(reglas), h);
    let valen = votos_que_valen(
        de_la_ronda
            .iter()
            .map(|(_, j, v)| (*j, *v))
            .filter(|(_, v)| cuenta_en(&excluidos, v, i)),
        reglas.voto.se_puede_cambiar_hasta_el_cierre,
    )
    .map_err(|f| f.0)?;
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
        "votos": de_la_ronda.iter().map(|(hv, _, _)| hv.as_str()).collect::<Vec<_>>(),
        "recuento": contados.recuento,
        "resultado": calculo.resultado.nombre(),
    });
    if let Some(q) = calculo.quorum {
        cierre["quorum"] = json!({ "base": q.base, "asistentes": q.asistentes, "cumple": q.cumple });
    }
    if let Some(m) = calculo.mayoria {
        cierre["mayoria"] = json!({ "cumple": m.cumple });
    }
    Ok(cierre)
}

fn verificar_en(
    inf: &mut Informe,
    bytes: &[u8],
    aportado: &Aportado,
    confianza: &Confianza,
    propuesta: Option<&mut Propuesta>,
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

    // 4 y 5. Actos firmados
    let mut rondas: BTreeMap<i64, String> = BTreeMap::new();
    let mut rondas_desde: BTreeMap<i64, usize> = BTreeMap::new();
    let mut ultima_acta: Option<usize> = None;
    let mut votos_validos: BTreeMap<String, (usize, &Value)> = BTreeMap::new();
    let mut en_cuestion: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut oposiciones_validas: BTreeMap<String, usize> = BTreeMap::new();
    let mut convocatorias_validas: BTreeMap<String, usize> = BTreeMap::new();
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
    // Las credenciales activas de cada miembro, que cambian con las entradas `credencial` (D25, D37)
    let mut activas = Estado::desde(censo_lista);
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
                if tipo == "voto" && vista < rondas_desde.get(&entero(acto, "ronda")?).copied().unwrap_or(i) {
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
            let miembro = censo
                .get(miembro_id)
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
            if tipo == "voto" {
                if miembro.get("voto").and_then(Value::as_bool) != Some(true) {
                    return Err(Fallo::new("vota quien no tiene voto"));
                }
                if rondas.get(&entero(acto, "ronda")?).map(String::as_str) != Some(texto(acto, "sha256_texto")?) {
                    return Err(Fallo::new("el voto no es sobre el texto fijado en su ronda"));
                }
                votos_validos.insert(cabezas[i].clone(), (i, acto));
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
                if !acto
                    .get("en")
                    .and_then(Value::as_str)
                    .is_some_and(|en| censo.contains_key(en))
                {
                    return Err(Fallo::new("delega en quien no está en el censo"));
                }
            }
            Ok(format!("entrada {i} ({tipo}): firma de {miembro_id} con {metodo}"))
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
                    })
                };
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
    if !se_puede_cambiar {
        let mut por_orden: Vec<(usize, &Value)> = votos_validos.values().copied().collect();
        por_orden.sort_by_key(|(j, _)| *j);
        let mut primeros: BTreeMap<(i64, &str), usize> = BTreeMap::new();
        for (j, v) in por_orden {
            let (ronda, miembro) = (entero(v, "ronda")?, texto(v, "miembro")?);
            let primero = *primeros.entry((ronda, miembro)).or_insert(j);
            if primero != j {
                inf.avisos.push(format!(
                    "entrada {j} (voto): {miembro} ya había votado en la ronda {ronda} y las reglas no permiten \
                     cambiar el voto: vale el de la entrada {primero}"
                ));
            }
        }
    }
    // Los votos de quien declara un conflicto que lo excluye de la votación no
    // cuentan en una ronda que no se había cerrado, y se avisa (D69).
    let excluidos = excluidos_de_votar(reglas_validas.as_ref(), &hechos);
    if !excluidos.is_empty() {
        let mut por_orden: Vec<(usize, &Value)> = votos_validos.values().copied().collect();
        por_orden.sort_by_key(|(j, _)| *j);
        for (j, v) in por_orden {
            let (ronda, miembro) = (entero(v, "ronda")?, texto(v, "miembro")?);
            let cerrada = entradas.iter().enumerate().position(|(i, e)| {
                tipos[i] == "cierre" && e.pointer("/contenido/ronda").and_then(Value::as_i64) == Some(ronda)
            });
            if !cuenta_en(&excluidos, v, cerrada.unwrap_or(usize::MAX)) {
                let desde = excluidos.get(miembro).copied().unwrap_or_default();
                inf.avisos.push(format!(
                    "entrada {j} (voto): {miembro} declaró un conflicto de intereses en la entrada {desde} y las \
                     reglas lo excluyen de la votación: su voto no cuenta en la ronda {ronda}"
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
        let mut de_la_ronda: Vec<(usize, &Value)> = Vec::new();
        for hv in &contados {
            match votos_validos.get(*hv) {
                None => inf
                    .fallos
                    .push(format!("cierre {i}: cuenta un voto que no es válido o no existe")),
                Some((j, v))
                    if v.get("ronda").and_then(Value::as_i64) == Some(ronda) && cuenta_en(&excluidos, v, i) =>
                {
                    de_la_ronda.push((*j, v));
                }
                Some(_) => {}
            }
        }
        let omitidos = votos_validos.iter().any(|(hv, (j, v))| {
            v.get("ronda").and_then(Value::as_i64) == Some(ronda) && *j < i && !contados.contains(&hv.as_str())
        });
        if omitidos {
            inf.fallos
                .push(format!("cierre {i}: deja fuera votos válidos de la ronda"));
        }
        let Contados {
            recuento,
            desconocidas,
            votos,
            fechas_votos,
        } = contar(&votos_que_valen(de_la_ronda, se_puede_cambiar)?, &fecha_de)?;
        if desconocidas {
            inf.fallos
                .push(format!("cierre {i}: opción de voto que el nivel 1 no sabe contar"));
        }
        cierres.push(CierreLeido {
            i,
            ronda,
            cierre,
            votos,
            fecha: fecha_de(i),
            fechas_votos,
        });
        if Some(&recuento) != cierre.get("recuento") {
            inf.fallos
                .push(format!("cierre {i}: el recuento no cuadra con los votos firmados"));
        } else {
            inf.ok.push(format!("cierre {i}: recuento {recuento}"));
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
    if propuesta.is_none() {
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
                    organo,
                    asunto,
                    entradas,
                    cabezas: &cabezas,
                    apertura: a,
                    h_apertura: &h_apertura,
                    ultimo_sello: sellos.last().and_then(|s| s.get("cabeza")).and_then(Value::as_str),
                    da_fe: da_fe.as_deref(),
                    acta: reglas_validas.as_ref().map(|r| &r.acta),
                };
                if let Err(f) = organo::comprobar(inf, bytes_organo, &asunto_leido, confianza, aportado.recibos) {
                    inf.fallos.push(format!("registro del órgano: {}", f.0));
                }
            }
        }
    }

    // Nivel 2: los plazos y el resultado de cada cierre
    hechos.cierres = cierres;
    if let Some(p) = propuesta {
        p.cierre = Some(proponer(
            reglas_validas.as_ref(),
            &hechos,
            &votos_validos,
            entradas.len(),
            p.ronda,
            &fecha_de,
        ));
        return Ok(());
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
