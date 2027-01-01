//! Comprobación semántica: lo que el esquema no puede expresar
//! (`docs/modelo-de-reglas/README.md`, «Validación», punto 2).

use crate::{Convocante, Error, FormaDeSesion, Fraccion, ReglaEmpate, Reglas, TipoDeVoto};

fn error(mensaje: String) -> Error {
    Error::Semantica(mensaje)
}

/// Las cadenas de empate: la del órgano y la de cada tipo de asunto que tenga una.
fn cadenas_de_empate(r: &Reglas) -> Vec<(String, &[ReglaEmpate])> {
    let mut cadenas = vec![("empate".to_string(), r.empate.as_slice())];
    for (id, tipo) in &r.tipos_de_asunto {
        if let Some(e) = &tipo.empate {
            cadenas.push((format!("tipos_de_asunto.{id}.empate"), e.as_slice()));
        }
    }
    cadenas
}

/// Todas las comprobaciones menos la de los órganos de la instancia.
pub(crate) fn comprobar(r: &Reglas) -> Vec<Error> {
    let mut errores = Vec::new();
    cargos_citados(r, &mut errores);
    fracciones(r, &mut errores);
    elevar_con_organo_superior(r, &mut errores);
    cadenas_terminan(r, &mut errores);
    voto_secreto(r, &mut errores);
    fuera_de_la_plataforma(r, &mut errores);
    invitados(r, &mut errores);
    segunda_convocatoria(r, &mut errores);
    puede_decidir(r, &mut errores);
    duraciones(r, &mut errores);
    errores
}

/// Cada cargo que se cita está en `cargos`.
fn cargos_citados(r: &Reglas, errores: &mut Vec<Error>) {
    let mut citados: Vec<(String, &str)> = Vec::new();
    for (i, c) in r.convocatoria.quien_convoca.iter().enumerate() {
        if let Convocante::Cargo(cargo) = c {
            citados.push((format!("convocatoria.quien_convoca[{i}]"), cargo));
        }
    }
    citados.push(("acta.levanta".into(), &r.acta.levanta.cargo));
    if let Some(visa) = &r.acta.visa {
        citados.push(("acta.visa".into(), &visa.cargo));
    }
    citados.push(("credenciales.da_fe".into(), &r.credenciales.da_fe.cargo));
    if let Some(fuera) = &r.voto.fuera_de_la_plataforma {
        citados.push(("voto.fuera_de_la_plataforma.registra".into(), &fuera.registra.cargo));
        citados.push(("voto.fuera_de_la_plataforma.confirma".into(), &fuera.confirma.cargo));
    }
    if let Some(i) = &r.invitados {
        citados.push(("invitados.anade".into(), &i.anade.cargo));
    }
    for (donde, cadena) in cadenas_de_empate(r) {
        for regla in cadena {
            if let ReglaEmpate::VotoDeCalidad(ref_cargo) = regla {
                citados.push((format!("{donde}: voto_de_calidad"), &ref_cargo.cargo));
            }
        }
    }
    for (donde, cargo) in citados {
        if !r.cargos.iter().any(|c| c == cargo) {
            errores.push(error(format!(
                "{donde} cita el cargo «{cargo}», que no está en «cargos»"
            )));
        }
    }
}

/// Ninguna fracción pasa de 1.
fn fracciones(r: &Reglas, errores: &mut Vec<Error>) {
    let mut todas: Vec<(String, Fraccion)> = Vec::new();
    for (i, c) in r.convocatoria.quien_convoca.iter().enumerate() {
        if let Convocante::PeticionDeMiembros(u) = c {
            todas.push((format!("convocatoria.quien_convoca[{i}]"), u.fraccion()));
        }
    }
    if let Some(p) = &r.convocatoria.peticion_de_puntos {
        todas.push(("convocatoria.peticion_de_puntos.quien".into(), p.quien.fraccion()));
    }
    if let Some(f) = r.quorum.minimo.fraccion() {
        todas.push(("quorum.minimo".into(), f));
    }
    if let Some(f) = r.quorum.en_segunda_convocatoria.and_then(|q| q.fraccion()) {
        todas.push(("quorum.en_segunda_convocatoria".into(), f));
    }
    todas.push(("mayoria.minimo".into(), r.mayoria.minimo.fraccion()));
    for (id, tipo) in &r.tipos_de_asunto {
        if let Some(m) = &tipo.mayoria {
            todas.push((format!("tipos_de_asunto.{id}.mayoria.minimo"), m.minimo.fraccion()));
        }
    }
    for (donde, f) in todas {
        if f.mayor_que_uno() {
            errores.push(error(format!("{donde}: la fracción {f} pasa de 1")));
        }
    }
}

/// Si un tipo de asunto usa `elevar` en su empate, el órgano tiene `organo_superior`.
/// (Para el empate del órgano y el conflicto de intereses ya lo exige el esquema.)
fn elevar_con_organo_superior(r: &Reglas, errores: &mut Vec<Error>) {
    if r.organo.organo_superior.is_some() {
        return;
    }
    for (id, tipo) in &r.tipos_de_asunto {
        if let Some(e) = &tipo.empate
            && e.iter().any(|regla| matches!(regla, ReglaEmpate::Elevar))
        {
            errores.push(error(format!(
                "tipos_de_asunto.{id}.empate usa «elevar», pero el órgano no tiene «organo_superior»"
            )));
        }
    }
}

/// La última regla de cada cadena de empate es `elevar` o `rechazar`.
fn cadenas_terminan(r: &Reglas, errores: &mut Vec<Error>) {
    for (donde, cadena) in cadenas_de_empate(r) {
        if !matches!(cadena.last(), Some(ReglaEmpate::Elevar | ReglaEmpate::Rechazar)) {
            errores.push(error(format!(
                "{donde} tiene que terminar en «elevar» o «rechazar», para que el empate siempre se decida"
            )));
        }
    }
}

/// Con voto secreto, ni voto de cada miembro en el acta ni voto de calidad.
fn voto_secreto(r: &Reglas, errores: &mut Vec<Error>) {
    if r.voto.tipo != TipoDeVoto::Secreto {
        return;
    }
    if r.acta.contenido_minimo.iter().any(|c| c == "voto_de_cada_miembro") {
        errores.push(error(
            "con voto secreto, el acta no puede llevar «voto_de_cada_miembro»".to_string(),
        ));
    }
    for (donde, cadena) in cadenas_de_empate(r) {
        if cadena
            .iter()
            .any(|regla| matches!(regla, ReglaEmpate::VotoDeCalidad(_)))
        {
            errores.push(error(format!(
                "{donde}: con voto secreto no se puede usar «voto_de_calidad», que revelaría el voto del cargo"
            )));
        }
    }
}

/// Los votos fuera de la plataforma (D68): firman dos cargos distintos, dicen
/// de quién es cada voto y se emiten en una sesión a la que se asiste en persona.
fn fuera_de_la_plataforma(r: &Reglas, errores: &mut Vec<Error>) {
    let Some(fuera) = &r.voto.fuera_de_la_plataforma else {
        return;
    };
    if fuera.registra.cargo == fuera.confirma.cargo {
        errores.push(error(format!(
            "voto.fuera_de_la_plataforma: registra y confirma el mismo cargo, «{}», y tienen que ser dos distintos",
            fuera.registra.cargo
        )));
    }
    if r.voto.tipo != TipoDeVoto::Nominal {
        errores.push(error(
            "voto.fuera_de_la_plataforma necesita «voto.tipo: nominal»: quien registra un voto sabe de quién es"
                .to_string(),
        ));
    }
    if r.voto.el_asunto_puede_cambiarlo {
        errores.push(error(
            "voto.fuera_de_la_plataforma necesita «voto.el_asunto_puede_cambiarlo: false»: el voto es siempre nominal"
                .to_string(),
        ));
    }
    if !r
        .modalidades
        .sesion
        .iter()
        .any(|f| matches!(f, FormaDeSesion::Presencial | FormaDeSesion::Mixta))
    {
        errores.push(error(
            "voto.fuera_de_la_plataforma necesita una sesión «presencial» o «mixta» en «modalidades.sesion»"
                .to_string(),
        ));
    }
}

/// Los votantes invitados (D72): quien los añade no es quien da fe de sus
/// credenciales, y los tipos de asunto que los admiten existen y se votan.
fn invitados(r: &Reglas, errores: &mut Vec<Error>) {
    let Some(i) = &r.invitados else {
        return;
    };
    if i.anade.cargo == r.credenciales.da_fe.cargo {
        errores.push(error(format!(
            "invitados.anade: añade a los invitados el mismo cargo que da fe de las credenciales, «{}», y tienen que \
             ser dos distintos",
            i.anade.cargo
        )));
    }
    for id in &i.tipos_de_asunto {
        match r.tipos_de_asunto.get(id) {
            None => errores.push(error(format!(
                "invitados.tipos_de_asunto cita el tipo «{id}», que no está en «tipos_de_asunto»"
            ))),
            Some(tipo) if !tipo.se_vota => errores.push(error(format!(
                "invitados.tipos_de_asunto cita el tipo «{id}», que no se vota"
            ))),
            Some(_) => {}
        }
    }
}

/// `quorum.en_segunda_convocatoria` y `convocatoria.segunda_convocatoria` van juntos.
fn segunda_convocatoria(r: &Reglas, errores: &mut Vec<Error>) {
    match (
        r.quorum.en_segunda_convocatoria.is_some(),
        r.convocatoria.segunda_convocatoria.is_some(),
    ) {
        (true, false) => errores.push(error(
            "hay «quorum.en_segunda_convocatoria» sin «convocatoria.segunda_convocatoria»".to_string(),
        )),
        (false, true) => errores.push(error(
            "hay «convocatoria.segunda_convocatoria» sin «quorum.en_segunda_convocatoria»".to_string(),
        )),
        _ => {}
    }
}

/// El órgano puede decidir de algún modo, y la oposición tiene adónde llevar el asunto.
fn puede_decidir(r: &Reglas, errores: &mut Vec<Error>) {
    let escrito = &r.modalidades.procedimiento_escrito;
    if r.modalidades.sesion.is_empty() && !escrito.permitido {
        errores.push(error(
            "el órgano no puede decidir: no tiene ninguna forma de sesión y no permite el procedimiento escrito"
                .to_string(),
        ));
    }
    if let Some(o) = &escrito.oposicion
        && o.efecto == crate::EfectoOposicion::PasaASesion
        && r.modalidades.sesion.is_empty()
    {
        errores.push(error(
            "la oposición hace que el asunto pase a sesión, pero el órgano no tiene ninguna forma de sesión"
                .to_string(),
        ));
    }
}

/// Cada duración se puede leer. El esquema ya exige la forma ISO 8601; aquí
/// se descarta la que no cabe en segundos.
fn duraciones(r: &Reglas, errores: &mut Vec<Error>) {
    let mut todas: Vec<(&str, &str)> = vec![("convocatoria.antelacion_minima", &r.convocatoria.antelacion_minima)];
    if let Some(s) = &r.convocatoria.segunda_convocatoria {
        todas.push((
            "convocatoria.segunda_convocatoria.separacion_minima",
            &s.separacion_minima,
        ));
    }
    if let Some(p) = &r.convocatoria.peticion_de_puntos {
        todas.push(("convocatoria.peticion_de_puntos.hasta", &p.hasta));
    }
    if let Some(m) = &r.modalidades.procedimiento_escrito.plazos_minimos {
        todas.push((
            "modalidades.procedimiento_escrito.plazos_minimos.deliberacion",
            &m.deliberacion,
        ));
        todas.push(("modalidades.procedimiento_escrito.plazos_minimos.votacion", &m.votacion));
    }
    for (donde, d) in todas {
        if crate::duracion_segundos(d).is_none() {
            errores.push(error(format!("{donde}: la duración «{d}» no se puede leer")));
        }
    }
}

/// Los órganos que se citan existen en la instancia.
pub(crate) fn comprobar_organos(r: &Reglas, organos: &[&str]) -> Vec<Error> {
    let mut citados: Vec<(String, &str)> = Vec::new();
    if let Some(sup) = &r.organo.organo_superior {
        citados.push(("organo.organo_superior".into(), sup));
    }
    for (i, c) in r.convocatoria.quien_convoca.iter().enumerate() {
        if let Convocante::Organo(o) = c {
            citados.push((format!("convocatoria.quien_convoca[{i}]"), o));
        }
    }
    for (i, o) in r.acta.lectores.iter().enumerate() {
        citados.push((format!("acta.lectores[{i}]"), o));
    }
    let mut errores: Vec<Error> = citados
        .into_iter()
        .filter(|(_, o)| !organos.contains(o))
        .map(|(donde, o)| error(format!("{donde} cita el órgano «{o}», que no existe en la instancia")))
        .collect();
    // Los miembros del órgano ya leen su libro: citarse a sí mismo es un error
    // de escritura (D47).
    if r.acta.lectores.contains(&r.organo.id) {
        errores.push(error(format!(
            "acta.lectores cita el propio órgano «{}»: sus miembros ya leen su libro de actas",
            r.organo.id
        )));
    }
    errores
}
