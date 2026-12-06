//! `votaciones-verificar`: comprueba una exportación sin la plataforma (R14).
//!
//! Uso: votaciones-verificar EXPORTACION [--acta FICHERO] [--confianza FICHERO]
//!
//! Sale con 0 si verifica, 1 si no, y 2 si los argumentos o los ficheros no valen.

use std::path::PathBuf;
use std::process::ExitCode;

use votaciones_registro::{Confianza, verificar};

const USO: &str = "Uso: votaciones-verificar EXPORTACION [--acta FICHERO] [--confianza FICHERO]

Verificador de la exportación de un asunto: nivel 1 (integridad) y
nivel 2 (el resultado de cada cierre, recalculado con las reglas del órgano).
  --acta        el acta, para comprobar que es la del registro y la de su sello
  --confianza   las autoridades de certificación en las que confías
                (formato votaciones/v1/confianza); sin él, ninguna firma con
                certificado vale";

struct Argumentos {
    exportacion: PathBuf,
    acta: Option<PathBuf>,
    confianza: Option<PathBuf>,
}

fn argumentos() -> Result<Argumentos, String> {
    let mut args = std::env::args_os().skip(1);
    let (mut exportacion, mut acta, mut confianza) = (None, None, None);
    while let Some(a) = args.next() {
        match a.to_str() {
            Some("-h" | "--help") => return Err(String::new()),
            Some("--acta") => acta = Some(args.next().ok_or("falta el fichero de --acta")?.into()),
            Some("--confianza") => confianza = Some(args.next().ok_or("falta el fichero de --confianza")?.into()),
            Some(s) if s.starts_with("--") => return Err(format!("opción desconocida: {s}")),
            _ if exportacion.is_none() => exportacion = Some(PathBuf::from(a)),
            _ => return Err("sobra un argumento".into()),
        }
    }
    Ok(Argumentos {
        exportacion: exportacion.ok_or("falta la exportación")?,
        acta,
        confianza,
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
        let confianza = match &a.confianza {
            None => Confianza::vacia(),
            Some(r) => {
                let texto = String::from_utf8(leer(r)?).map_err(|_| format!("{}: no es UTF-8", r.display()))?;
                Confianza::desde_json(&texto).map_err(|e| format!("{}: {e}", r.display()))?
            }
        };
        Ok((exportacion, acta, confianza))
    })();
    let (exportacion, acta, confianza) = match preparado {
        Ok(p) => p,
        Err(m) => {
            eprintln!("error: {m}");
            return ExitCode::from(2);
        }
    };

    let informe = verificar(&exportacion, acta.as_deref(), &confianza);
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
