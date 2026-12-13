//! `votaciones-verificar`: comprueba una exportación sin la plataforma (R14).
//!
//! Uso: votaciones-verificar EXPORTACION [--acta FICHERO] [--confianza FICHERO] [--organo FICHERO]
//!                           [--recibos FICHERO] [--libro FICHERO]
//!
//! Sale con 0 si verifica, 1 si no, y 2 si los argumentos o los ficheros no valen.

use std::path::PathBuf;
use std::process::ExitCode;

use votaciones_registro::{Aportado, Confianza, verificar_con};

const USO: &str = "Uso: votaciones-verificar EXPORTACION [--acta FICHERO] [--confianza FICHERO] [--organo FICHERO]
                            [--recibos FICHERO] [--libro FICHERO]

Verificador de la exportación de un asunto: nivel 1 (integridad) y
nivel 2 (el resultado de cada cierre, recalculado con las reglas del órgano).
  --acta        el acta, para comprobar que es la del registro y la de su sello
  --confianza   las autoridades de certificación en las que confías
                (formato votaciones/v1/confianza); sin él, ninguna firma con
                certificado vale
  --organo      la exportación del registro del órgano, para comprobar que el
                censo es el suyo y que el asunto está en él (pasos 9 y 10)
  --recibos     los recibos que dio la instancia (formato votaciones/v1/recibos),
                para comprobar que los firmó y que coinciden con el registro
                (paso 11); necesita --organo, que tiene la clave de la instancia
  --libro       el libro de actas del órgano (formato votaciones/v1/libro), para
                cotejar el acta del asunto aunque su contenido esté borrado por
                su plazo de conservación; sin --acta, el texto sale del libro";

struct Argumentos {
    exportacion: PathBuf,
    acta: Option<PathBuf>,
    confianza: Option<PathBuf>,
    organo: Option<PathBuf>,
    recibos: Option<PathBuf>,
    libro: Option<PathBuf>,
}

fn argumentos() -> Result<Argumentos, String> {
    let mut args = std::env::args_os().skip(1);
    let (mut exportacion, mut acta, mut confianza, mut organo, mut recibos, mut libro) =
        (None, None, None, None, None, None);
    while let Some(a) = args.next() {
        match a.to_str() {
            Some("-h" | "--help") => return Err(String::new()),
            Some("--acta") => acta = Some(args.next().ok_or("falta el fichero de --acta")?.into()),
            Some("--confianza") => confianza = Some(args.next().ok_or("falta el fichero de --confianza")?.into()),
            Some("--organo") => organo = Some(args.next().ok_or("falta el fichero de --organo")?.into()),
            Some("--recibos") => recibos = Some(args.next().ok_or("falta el fichero de --recibos")?.into()),
            Some("--libro") => libro = Some(args.next().ok_or("falta el fichero de --libro")?.into()),
            Some(s) if s.starts_with("--") => return Err(format!("opción desconocida: {s}")),
            _ if exportacion.is_none() => exportacion = Some(PathBuf::from(a)),
            _ => return Err("sobra un argumento".into()),
        }
    }
    Ok(Argumentos {
        exportacion: exportacion.ok_or("falta la exportación")?,
        acta,
        confianza,
        organo,
        recibos,
        libro,
    })
}

fn leer(ruta: &PathBuf) -> Result<Vec<u8>, String> {
    std::fs::read(ruta).map_err(|e| format!("{}: {e}", ruta.display()))
}

fn main() -> ExitCode {
    let a = match argumentos() {
        Ok(a) => a,
        Err(m) => {
            if !m.is_empty() {
                eprintln!("error: {m}\n");
            }
            eprintln!("{USO}");
            return ExitCode::from(2);
        }
    };
    let preparado = (|| -> Result<_, String> {
        let exportacion = leer(&a.exportacion)?;
        let acta = a.acta.as_ref().map(leer).transpose()?;
        let organo = a.organo.as_ref().map(leer).transpose()?;
        let recibos = a.recibos.as_ref().map(leer).transpose()?;
        let libro = a.libro.as_ref().map(leer).transpose()?;
        let confianza = match &a.confianza {
            None => Confianza::vacia(),
            Some(r) => {
                let texto = String::from_utf8(leer(r)?).map_err(|_| format!("{}: no es UTF-8", r.display()))?;
                Confianza::desde_json(&texto).map_err(|e| format!("{}: {e}", r.display()))?
            }
        };
        Ok((exportacion, acta, confianza, organo, recibos, libro))
    })();
    let (exportacion, acta, confianza, organo, recibos, libro) = match preparado {
        Ok(p) => p,
        Err(m) => {
            eprintln!("error: {m}");
            return ExitCode::from(2);
        }
    };

    let aportado = Aportado {
        acta: acta.as_deref(),
        organo: organo.as_deref(),
        recibos: recibos.as_deref(),
        libro: libro.as_deref(),
    };
    let informe = verificar_con(&exportacion, &aportado, &confianza);
    for m in &informe.ok {
        println!("  ok  {m}");
    }
    for m in &informe.fallos {
        println!("  MAL {m}");
    }
    for m in &informe.avisos {
        println!("  --  {m}");
    }
    if informe.verifica() {
        println!("RESULTADO: OK (niveles 1 y 2; sin comprobar en red las pruebas de sello)");
        ExitCode::SUCCESS
    } else {
        println!("RESULTADO: MAL");
        ExitCode::from(1)
    }
}
