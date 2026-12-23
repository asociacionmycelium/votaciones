//! El almacenamiento en SQLite (D24): la implementación de referencia.
//!
//! Dos ficheros, con un solo commit atómico entre los dos (`ATTACH`):
//! - el del registro: las cadenas, las cabeceras y los sellos. No se borra nunca;
//! - el de los contenidos y sus nonces, que es lo que se borra (R17, D19).
//!
//! El diario es `DELETE` y no `WAL`: con WAL, una transacción que toca dos
//! ficheros no es atómica entre los dos. `secure_delete` pone a cero lo que se
//! borra, así que el contenido no queda en el fichero. Las copias de seguridad
//! y el disco dependen de la instancia.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};

use super::{
    Almacen, Aviso, ConContenido, EnElLibro, Error, ReglasExportadas, Resultado, asunto_de_clave, base, clave_asunto,
    clave_sello, comprobar_hecha, json_guardado, montar_exportacion, nonce_hex, nueva_cabecera,
};

const ESQUEMA: &str = "
CREATE TABLE IF NOT EXISTS main.cadenas (
    organo TEXT NOT NULL,
    asunto TEXT NOT NULL,
    reglas_fichero TEXT,
    reglas_yaml TEXT,
    PRIMARY KEY (organo, asunto)
) STRICT;
CREATE TABLE IF NOT EXISTS main.cabeceras (
    organo TEXT NOT NULL,
    asunto TEXT NOT NULL,
    n INTEGER NOT NULL,
    tipo TEXT NOT NULL,
    fecha TEXT NOT NULL,
    anterior TEXT,
    contenido TEXT NOT NULL,
    PRIMARY KEY (organo, asunto, n),
    FOREIGN KEY (organo, asunto) REFERENCES cadenas (organo, asunto)
) STRICT;
CREATE TRIGGER IF NOT EXISTS main.cabeceras_no_cambian BEFORE UPDATE ON cabeceras
BEGIN SELECT RAISE(ABORT, 'las cabeceras no se cambian (D24)'); END;
CREATE TRIGGER IF NOT EXISTS main.cabeceras_no_se_borran BEFORE DELETE ON cabeceras
BEGIN SELECT RAISE(ABORT, 'las cabeceras no se borran (D24)'); END;
CREATE TRIGGER IF NOT EXISTS main.cadenas_no_se_borran BEFORE DELETE ON cadenas
BEGIN SELECT RAISE(ABORT, 'las cadenas no se borran (D24)'); END;
CREATE TABLE IF NOT EXISTS main.sellos (
    organo TEXT NOT NULL,
    asunto TEXT NOT NULL,
    fase TEXT NOT NULL,
    hasta_n INTEGER NOT NULL,
    orden INTEGER NOT NULL,
    sello TEXT NOT NULL,
    PRIMARY KEY (organo, asunto, fase, hasta_n)
) STRICT;
CREATE TABLE IF NOT EXISTS contenidos.contenidos (
    organo TEXT NOT NULL,
    asunto TEXT NOT NULL,
    n INTEGER NOT NULL,
    contenido TEXT NOT NULL,
    nonce TEXT NOT NULL,
    PRIMARY KEY (organo, asunto, n)
) STRICT;
CREATE TABLE IF NOT EXISTS contenidos.borradores (
    organo TEXT NOT NULL PRIMARY KEY,
    borrador TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS contenidos.libro (
    organo TEXT NOT NULL,
    asunto TEXT NOT NULL,
    fecha TEXT NOT NULL,
    acta TEXT NOT NULL,
    PRIMARY KEY (organo, asunto)
) STRICT;
CREATE TABLE IF NOT EXISTS contenidos.direcciones (
    organo TEXT NOT NULL,
    miembro TEXT NOT NULL,
    direccion TEXT NOT NULL,
    PRIMARY KEY (organo, miembro)
) STRICT;
CREATE TABLE IF NOT EXISTS contenidos.cuentas (
    cuenta TEXT PRIMARY KEY,
    credencial TEXT NOT NULL UNIQUE
) STRICT;
CREATE TABLE IF NOT EXISTS contenidos.cursores_de_avisos (
    organo TEXT NOT NULL,
    cadena TEXT NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (organo, cadena)
) STRICT;
CREATE TABLE IF NOT EXISTS contenidos.avisos (
    organo TEXT NOT NULL,
    cadena TEXT NOT NULL,
    n INTEGER NOT NULL,
    miembro TEXT NOT NULL,
    motivo TEXT NOT NULL,
    asunto TEXT,
    plazo TEXT,
    intentos INTEGER NOT NULL,
    proximo INTEGER NOT NULL,
    caduca INTEGER NOT NULL,
    PRIMARY KEY (organo, cadena, n, miembro)
) STRICT;
";

/// El almacenamiento en dos ficheros de SQLite.
#[derive(Clone)]
pub struct Sqlite {
    con: Arc<Mutex<Connection>>,
}

impl Sqlite {
    /// Abre (o crea) los dos ficheros.
    pub fn abrir(registro: &Path, contenidos: &Path) -> Resultado<Sqlite> {
        if registro == contenidos {
            return Err(Error::Base(
                "el registro y los contenidos van en ficheros distintos".into(),
            ));
        }
        let con = Connection::open(registro).map_err(base)?;
        let ruta = contenidos
            .to_str()
            .ok_or_else(|| Error::Base("la ruta de los contenidos no es UTF-8".into()))?;
        con.execute("ATTACH DATABASE ?1 AS contenidos", [ruta]).map_err(base)?;
        for esquema in ["main", "contenidos"] {
            let modo: String = con
                .query_row(&format!("PRAGMA {esquema}.journal_mode = DELETE"), [], |r| r.get(0))
                .map_err(base)?;
            let borrado: i64 = con
                .query_row(&format!("PRAGMA {esquema}.secure_delete = ON"), [], |r| r.get(0))
                .map_err(base)?;
            if !modo.eq_ignore_ascii_case("delete") || borrado != 1 {
                return Err(Error::Base(format!(
                    "{esquema}: no se pudo poner el diario DELETE y secure_delete ({modo}, {borrado})"
                )));
            }
        }
        con.execute_batch("PRAGMA foreign_keys = ON;").map_err(base)?;
        con.execute_batch(ESQUEMA).map_err(base)?;
        Ok(Sqlite {
            con: Arc::new(Mutex::new(con)),
        })
    }

    /// Ejecuta `f` con la conexión, fuera del hilo asíncrono.
    async fn con<T, F>(&self, f: F) -> Resultado<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Resultado<T> + Send + 'static,
    {
        let con = Arc::clone(&self.con);
        tokio::task::spawn_blocking(move || {
            let mut guarda = con.lock().map_err(|_| Error::Base("conexión envenenada".into()))?;
            f(&mut guarda)
        })
        .await
        .map_err(base)?
    }

    /// Ejecuta una sentencia SQL tal cual, sin pasar por la interfaz. Solo
    /// para los tests: comprueban que la base de datos rechaza cambiar una
    /// cabecera.
    #[doc(hidden)]
    pub async fn sql_directo(&self, sql: &str) -> Resultado<usize> {
        let sql = sql.to_string();
        self.con(move |c| c.execute(&sql, []).map_err(base)).await
    }

    /// Las opciones con las que se compiló SQLite y su versión.
    pub async fn compilado(&self) -> Resultado<(String, Vec<String>)> {
        self.con(|c| {
            let version: String = c.query_row("SELECT sqlite_version()", [], |r| r.get(0)).map_err(base)?;
            let mut st = c.prepare("PRAGMA compile_options").map_err(base)?;
            let opciones = st
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(base)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(base)?;
            Ok((version, opciones))
        })
        .await
    }
}

fn ultima(tx: &rusqlite::Transaction<'_>, organo: &str, asunto: &str) -> Resultado<Option<Value>> {
    let existe: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM cadenas WHERE organo = ?1 AND asunto = ?2",
            params![organo, asunto],
            |r| r.get(0),
        )
        .optional()
        .map_err(base)?;
    if existe.is_none() {
        return Err(Error::NoExiste(format!("la cadena {organo}/{asunto}")));
    }
    tx.query_row(
        "SELECT n, tipo, fecha, anterior, contenido FROM cabeceras
         WHERE organo = ?1 AND asunto = ?2 ORDER BY n DESC LIMIT 1",
        params![organo, asunto],
        |r| fila_cabecera(organo, asunto, r),
    )
    .optional()
    .map_err(base)
}

fn fila_cabecera(organo: &str, asunto: &str, r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "organo": organo,
        "asunto": asunto_de_clave(asunto),
        "n": r.get::<_, i64>(0)?,
        "tipo": r.get::<_, String>(1)?,
        "fecha": r.get::<_, String>(2)?,
        "anterior": r.get::<_, Option<String>>(3)?,
        "contenido": r.get::<_, String>(4)?,
    }))
}

fn insertar(tx: &rusqlite::Transaction<'_>, cabecera: &Value, contenido: Option<(&Value, &[u8; 32])>) -> Resultado<()> {
    let s = |k: &str| cabecera.get(k).and_then(Value::as_str).map(str::to_string);
    let organo = s("organo").unwrap_or_default();
    let asunto = s("asunto").unwrap_or_default();
    let n = cabecera.get("n").and_then(Value::as_i64).unwrap_or(-1);
    tx.execute(
        "INSERT INTO cabeceras (organo, asunto, n, tipo, fecha, anterior, contenido)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![organo, asunto, n, s("tipo"), s("fecha"), s("anterior"), s("contenido")],
    )
    .map_err(base)?;
    if let Some((c, nonce)) = contenido {
        tx.execute(
            "INSERT INTO contenidos.contenidos (organo, asunto, n, contenido, nonce) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![organo, asunto, n, c.to_string(), nonce_hex(nonce)],
        )
        .map_err(base)?;
    }
    Ok(())
}

impl Almacen for Sqlite {
    async fn crear_cadena(
        &self,
        organo: &str,
        asunto: Option<&str>,
        reglas: Option<&ReglasExportadas>,
    ) -> Resultado<()> {
        let asunto = clave_asunto(asunto)?.to_string();
        if asunto.is_empty() != reglas.is_none() {
            return Err(Error::Cadena(
                "un asunto lleva sus reglas, y el registro del órgano no".into(),
            ));
        }
        let organo = organo.to_string();
        let reglas = reglas.cloned();
        self.con(move |c| {
            c.execute(
                "INSERT INTO cadenas (organo, asunto, reglas_fichero, reglas_yaml) VALUES (?1, ?2, ?3, ?4)",
                params![
                    organo,
                    asunto,
                    reglas.as_ref().map(|r| &r.fichero),
                    reglas.as_ref().map(|r| &r.yaml)
                ],
            )
            .map_err(|e| Error::Cadena(format!("la cadena {organo}/{asunto} no se puede crear: {e}")))?;
            Ok(())
        })
        .await
    }

    async fn anadir(
        &self,
        organo: &str,
        asunto: Option<&str>,
        tipo: &str,
        fecha: &str,
        contenido: &Value,
        nonce: &[u8; 32],
    ) -> Resultado<Value> {
        let clave = clave_asunto(asunto)?.to_string();
        let (organo, tipo, fecha, contenido, nonce) = (
            organo.to_string(),
            tipo.to_string(),
            fecha.to_string(),
            contenido.clone(),
            *nonce,
        );
        self.con(move |c| {
            let tx = c
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(base)?;
            let previa = ultima(&tx, &organo, &clave)?;
            let asunto = asunto_de_clave(&clave);
            let cabecera = nueva_cabecera(
                &organo,
                asunto.as_deref(),
                previa.as_ref(),
                &tipo,
                &fecha,
                &contenido,
                &nonce,
            )?;
            insertar(&tx, &cabecera, Some((&contenido, &nonce)))?;
            tx.commit().map_err(base)?;
            Ok(cabecera)
        })
        .await
    }

    async fn anadir_hecha(&self, cabecera: &Value, contenido: Option<(&Value, &[u8; 32])>) -> Resultado<()> {
        let cabecera = cabecera.clone();
        let contenido = contenido.map(|(c, n)| (c.clone(), *n));
        self.con(move |c| {
            let organo = cabecera
                .get("organo")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let asunto = cabecera.get("asunto").and_then(Value::as_str);
            let clave = clave_asunto(asunto)?.to_string();
            let tx = c
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(base)?;
            let previa = ultima(&tx, &organo, &clave)?;
            let par = contenido.as_ref().map(|(c, n)| (c, n));
            comprobar_hecha(&organo, asunto, previa.as_ref(), &cabecera, par)?;
            insertar(&tx, &cabecera, par)?;
            tx.commit().map_err(base)
        })
        .await
    }

    async fn guardar_sello(&self, organo: &str, asunto: Option<&str>, sello: &Value) -> Resultado<()> {
        let clave = clave_asunto(asunto)?.to_string();
        let (fase, hasta) = clave_sello(sello)?;
        let (organo, sello) = (organo.to_string(), sello.to_string());
        self.con(move |c| {
            let tx = c
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(base)?;
            let ultima_n: Option<i64> = ultima(&tx, &organo, &clave)?.and_then(|u| u.get("n").and_then(Value::as_i64));
            if ultima_n.is_none_or(|u| hasta > u) || hasta < 0 {
                return Err(Error::Cadena(format!(
                    "el sello llega a la entrada {hasta}, que no existe"
                )));
            }
            tx.execute(
                "INSERT INTO sellos (organo, asunto, fase, hasta_n, orden, sello)
                 VALUES (?1, ?2, ?3, ?4,
                   (SELECT COALESCE(MAX(orden), -1) + 1 FROM sellos WHERE organo = ?1 AND asunto = ?2), ?5)
                 ON CONFLICT (organo, asunto, fase, hasta_n) DO UPDATE SET sello = excluded.sello",
                params![organo, clave, fase, hasta, sello],
            )
            .map_err(base)?;
            tx.commit().map_err(base)
        })
        .await
    }

    async fn exportar(&self, organo: &str, asunto: Option<&str>) -> Resultado<Value> {
        let clave = clave_asunto(asunto)?.to_string();
        let organo = organo.to_string();
        self.con(move |c| {
            let tx = c.transaction().map_err(base)?;
            let reglas: Option<(Option<String>, Option<String>)> = tx
                .query_row(
                    "SELECT reglas_fichero, reglas_yaml FROM cadenas WHERE organo = ?1 AND asunto = ?2",
                    params![organo, clave],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(base)?;
            let Some((fichero, yaml)) = reglas else {
                return Err(Error::NoExiste(format!("la cadena {organo}/{clave}")));
            };
            let reglas = fichero
                .zip(yaml)
                .map(|(fichero, yaml)| ReglasExportadas { fichero, yaml });
            let mut st = tx
                .prepare(
                    "SELECT h.n, h.tipo, h.fecha, h.anterior, h.contenido, c.contenido, c.nonce
                     FROM cabeceras h LEFT JOIN contenidos.contenidos c
                       ON c.organo = h.organo AND c.asunto = h.asunto AND c.n = h.n
                     WHERE h.organo = ?1 AND h.asunto = ?2 ORDER BY h.n",
                )
                .map_err(base)?;
            let filas = st
                .query_map(params![organo, clave], |r| {
                    Ok((
                        fila_cabecera(&organo, &clave, r)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                    ))
                })
                .map_err(base)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(base)?;
            let mut entradas = Vec::new();
            for (cabecera, contenido, nonce) in filas {
                let par = match (contenido, nonce) {
                    (Some(c), Some(n)) => Some((json_guardado(&c)?, n)),
                    _ => None,
                };
                entradas.push((cabecera, par));
            }
            let mut st = tx
                .prepare("SELECT sello FROM sellos WHERE organo = ?1 AND asunto = ?2 ORDER BY orden")
                .map_err(base)?;
            let sellos = st
                .query_map(params![organo, clave], |r| r.get::<_, String>(0))
                .map_err(base)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(base)?
                .iter()
                .map(|s| json_guardado(s))
                .collect::<Resultado<Vec<_>>>()?;
            let asunto = asunto_de_clave(&clave);
            Ok(montar_exportacion(&organo, asunto.as_deref(), reglas, entradas, sellos))
        })
        .await
    }

    async fn asuntos(&self, organo: &str) -> Resultado<Vec<String>> {
        let organo = organo.to_string();
        self.con(move |c| {
            let mut st = c
                .prepare("SELECT asunto FROM cadenas WHERE organo = ?1 AND asunto <> '' ORDER BY asunto")
                .map_err(base)?;
            st.query_map(params![organo], |r| r.get(0))
                .map_err(base)?
                .collect::<Result<Vec<String>, _>>()
                .map_err(base)
        })
        .await
    }

    async fn con_contenido(&self) -> Resultado<Vec<ConContenido>> {
        self.con(|c| {
            let mut st = c
                .prepare(
                    "SELECT h.organo, h.asunto, h.n, h.tipo, h.fecha
                     FROM contenidos.contenidos c JOIN cabeceras h
                       ON c.organo = h.organo AND c.asunto = h.asunto AND c.n = h.n
                     ORDER BY h.organo, h.asunto, h.n",
                )
                .map_err(base)?;
            st.query_map([], |r| {
                Ok(ConContenido {
                    organo: r.get(0)?,
                    asunto: asunto_de_clave(&r.get::<_, String>(1)?),
                    n: r.get(2)?,
                    tipo: r.get(3)?,
                    fecha: r.get(4)?,
                })
            })
            .map_err(base)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(base)
        })
        .await
    }

    async fn borrar_contenido(&self, organo: &str, asunto: Option<&str>, n: i64) -> Resultado<bool> {
        let clave = clave_asunto(asunto)?.to_string();
        let organo = organo.to_string();
        self.con(move |c| {
            let borradas = c
                .execute(
                    "DELETE FROM contenidos.contenidos WHERE organo = ?1 AND asunto = ?2 AND n = ?3",
                    params![organo, clave, n],
                )
                .map_err(base)?;
            Ok(borradas > 0)
        })
        .await
    }

    async fn guardar_borrador(&self, organo: &str, borrador: &Value) -> Resultado<()> {
        let organo = organo.to_string();
        let texto = borrador.to_string();
        self.con(move |c| {
            c.execute(
                "INSERT INTO contenidos.borradores (organo, borrador) VALUES (?1, ?2)
                 ON CONFLICT (organo) DO UPDATE SET borrador = excluded.borrador",
                params![organo, texto],
            )
            .map_err(base)?;
            Ok(())
        })
        .await
    }

    async fn borrador(&self, organo: &str) -> Resultado<Option<Value>> {
        let organo = organo.to_string();
        self.con(move |c| {
            let texto: Option<String> = c
                .query_row(
                    "SELECT borrador FROM contenidos.borradores WHERE organo = ?1",
                    params![organo],
                    |f| f.get(0),
                )
                .optional()
                .map_err(base)?;
            texto.as_deref().map(json_guardado).transpose()
        })
        .await
    }

    async fn borrar_borrador(&self, organo: &str) -> Resultado<()> {
        let organo = organo.to_string();
        self.con(move |c| {
            c.execute("DELETE FROM contenidos.borradores WHERE organo = ?1", params![organo])
                .map_err(base)?;
            Ok(())
        })
        .await
    }

    async fn guardar_en_el_libro(&self, organo: &str, asunto: &str, fecha: &str, acta: &Value) -> Resultado<bool> {
        let (organo, asunto, fecha, texto) = (
            organo.to_string(),
            asunto.to_string(),
            fecha.to_string(),
            acta.to_string(),
        );
        self.con(move |c| {
            let guardadas = c
                .execute(
                    "INSERT INTO contenidos.libro (organo, asunto, fecha, acta) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT (organo, asunto) DO NOTHING",
                    params![organo, asunto, fecha, texto],
                )
                .map_err(base)?;
            Ok(guardadas > 0)
        })
        .await
    }

    async fn libro(&self, organo: &str) -> Resultado<Vec<Value>> {
        let organo = organo.to_string();
        self.con(move |c| {
            let mut st = c
                .prepare("SELECT acta FROM contenidos.libro WHERE organo = ?1 ORDER BY fecha, asunto")
                .map_err(base)?;
            let textos = st
                .query_map(params![organo], |f| f.get::<_, String>(0))
                .map_err(base)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(base)?;
            textos.iter().map(|t| json_guardado(t)).collect()
        })
        .await
    }

    async fn en_el_libro(&self, organo: &str, asunto: &str) -> Resultado<Option<Value>> {
        let (organo, asunto) = (organo.to_string(), asunto.to_string());
        self.con(move |c| {
            let texto: Option<String> = c
                .query_row(
                    "SELECT acta FROM contenidos.libro WHERE organo = ?1 AND asunto = ?2",
                    params![organo, asunto],
                    |f| f.get(0),
                )
                .optional()
                .map_err(base)?;
            texto.as_deref().map(json_guardado).transpose()
        })
        .await
    }

    async fn indice_del_libro(&self) -> Resultado<Vec<EnElLibro>> {
        self.con(|c| {
            let mut st = c
                .prepare("SELECT organo, asunto, fecha FROM contenidos.libro ORDER BY organo, fecha, asunto")
                .map_err(base)?;
            st.query_map([], |f| {
                Ok(EnElLibro {
                    organo: f.get(0)?,
                    asunto: f.get(1)?,
                    fecha: f.get(2)?,
                })
            })
            .map_err(base)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(base)
        })
        .await
    }

    async fn borrar_del_libro(&self, organo: &str, asunto: &str) -> Resultado<bool> {
        let (organo, asunto) = (organo.to_string(), asunto.to_string());
        self.con(move |c| {
            let borradas = c
                .execute(
                    "DELETE FROM contenidos.libro WHERE organo = ?1 AND asunto = ?2",
                    params![organo, asunto],
                )
                .map_err(base)?;
            Ok(borradas > 0)
        })
        .await
    }

    async fn guardar_direccion(&self, organo: &str, miembro: &str, direccion: &str) -> Resultado<()> {
        let (organo, miembro, direccion) = (organo.to_string(), miembro.to_string(), direccion.to_string());
        self.con(move |c| {
            c.execute(
                "INSERT INTO contenidos.direcciones (organo, miembro, direccion) VALUES (?1, ?2, ?3)
                 ON CONFLICT (organo, miembro) DO UPDATE SET direccion = excluded.direccion",
                params![organo, miembro, direccion],
            )
            .map_err(base)?;
            Ok(())
        })
        .await
    }

    async fn direccion(&self, organo: &str, miembro: &str) -> Resultado<Option<String>> {
        let (organo, miembro) = (organo.to_string(), miembro.to_string());
        self.con(move |c| {
            c.query_row(
                "SELECT direccion FROM contenidos.direcciones WHERE organo = ?1 AND miembro = ?2",
                params![organo, miembro],
                |f| f.get(0),
            )
            .optional()
            .map_err(base)
        })
        .await
    }

    async fn borrar_direccion(&self, organo: &str, miembro: &str) -> Resultado<bool> {
        let (organo, miembro) = (organo.to_string(), miembro.to_string());
        self.con(move |c| {
            let tx = c
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(base)?;
            tx.execute(
                "DELETE FROM contenidos.avisos WHERE organo = ?1 AND miembro = ?2",
                params![organo, miembro],
            )
            .map_err(base)?;
            let borradas = tx
                .execute(
                    "DELETE FROM contenidos.direcciones WHERE organo = ?1 AND miembro = ?2",
                    params![organo, miembro],
                )
                .map_err(base)?;
            tx.commit().map_err(base)?;
            Ok(borradas > 0)
        })
        .await
    }

    async fn con_direccion(&self, organo: &str) -> Resultado<Vec<String>> {
        let organo = organo.to_string();
        self.con(move |c| {
            let mut st = c
                .prepare("SELECT miembro FROM contenidos.direcciones WHERE organo = ?1 ORDER BY miembro")
                .map_err(base)?;
            st.query_map(params![organo], |f| f.get(0))
                .map_err(base)?
                .collect::<Result<Vec<String>, _>>()
                .map_err(base)
        })
        .await
    }

    async fn enlazar_cuenta(&self, cuenta: &str, credencial: &str) -> Resultado<()> {
        let (cuenta, credencial) = (cuenta.to_string(), credencial.to_string());
        self.con(move |c| {
            let tx = c
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(base)?;
            tx.execute(
                "DELETE FROM contenidos.cuentas WHERE cuenta = ?1 OR credencial = ?2",
                params![cuenta, credencial],
            )
            .map_err(base)?;
            tx.execute(
                "INSERT INTO contenidos.cuentas (cuenta, credencial) VALUES (?1, ?2)",
                params![cuenta, credencial],
            )
            .map_err(base)?;
            tx.commit().map_err(base)
        })
        .await
    }

    async fn credencial_de_cuenta(&self, cuenta: &str) -> Resultado<Option<String>> {
        let cuenta = cuenta.to_string();
        self.con(move |c| {
            c.query_row(
                "SELECT credencial FROM contenidos.cuentas WHERE cuenta = ?1",
                params![cuenta],
                |f| f.get(0),
            )
            .optional()
            .map_err(base)
        })
        .await
    }

    async fn desenlazar_cuenta(&self, credencial: &str) -> Resultado<bool> {
        let credencial = credencial.to_string();
        self.con(move |c| {
            c.execute(
                "DELETE FROM contenidos.cuentas WHERE credencial = ?1",
                params![credencial],
            )
            .map(|n| n > 0)
            .map_err(base)
        })
        .await
    }

    async fn credenciales_enlazadas(&self) -> Resultado<Vec<String>> {
        self.con(move |c| {
            let mut st = c.prepare("SELECT credencial FROM contenidos.cuentas").map_err(base)?;
            st.query_map([], |f| f.get(0))
                .map_err(base)?
                .collect::<Result<Vec<String>, _>>()
                .map_err(base)
        })
        .await
    }

    async fn cursores_de_avisos(&self, organo: &str) -> Resultado<BTreeMap<String, i64>> {
        let organo = organo.to_string();
        self.con(move |c| {
            let mut st = c
                .prepare("SELECT cadena, n FROM contenidos.cursores_de_avisos WHERE organo = ?1")
                .map_err(base)?;
            st.query_map(params![organo], |f| Ok((f.get(0)?, f.get(1)?)))
                .map_err(base)?
                .collect::<Result<BTreeMap<String, i64>, _>>()
                .map_err(base)
        })
        .await
    }

    async fn encolar_avisos(&self, organo: &str, cursores: &BTreeMap<String, i64>, avisos: &[Aviso]) -> Resultado<()> {
        let (organo, cursores, avisos) = (organo.to_string(), cursores.clone(), avisos.to_vec());
        self.con(move |c| {
            let tx = c
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(base)?;
            for (cadena, n) in &cursores {
                tx.execute(
                    "INSERT INTO contenidos.cursores_de_avisos (organo, cadena, n) VALUES (?1, ?2, ?3)
                     ON CONFLICT (organo, cadena) DO UPDATE SET n = excluded.n",
                    params![organo, cadena, n],
                )
                .map_err(base)?;
            }
            for a in &avisos {
                tx.execute(
                    "INSERT OR REPLACE INTO contenidos.avisos
                       (organo, cadena, n, miembro, motivo, asunto, plazo, intentos, proximo, caduca)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        a.organo,
                        clave_asunto(a.cadena.as_deref())?,
                        a.n,
                        a.miembro,
                        a.motivo,
                        a.asunto,
                        a.plazo,
                        a.intentos,
                        a.proximo,
                        a.caduca
                    ],
                )
                .map_err(base)?;
            }
            tx.commit().map_err(base)
        })
        .await
    }

    async fn avisos_en_cola(&self) -> Resultado<Vec<Aviso>> {
        self.con(|c| {
            let mut st = c
                .prepare(
                    "SELECT organo, cadena, n, miembro, motivo, asunto, plazo, intentos, proximo, caduca
                     FROM contenidos.avisos ORDER BY proximo, organo, cadena, n, miembro",
                )
                .map_err(base)?;
            st.query_map([], |f| {
                Ok(Aviso {
                    organo: f.get(0)?,
                    cadena: asunto_de_clave(&f.get::<_, String>(1)?),
                    n: f.get(2)?,
                    miembro: f.get(3)?,
                    motivo: f.get(4)?,
                    asunto: f.get(5)?,
                    plazo: f.get(6)?,
                    intentos: f.get(7)?,
                    proximo: f.get(8)?,
                    caduca: f.get(9)?,
                })
            })
            .map_err(base)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(base)
        })
        .await
    }

    async fn aplazar_aviso(&self, aviso: &Aviso) -> Resultado<()> {
        let (a, cadena) = (aviso.clone(), clave_asunto(aviso.cadena.as_deref())?.to_string());
        self.con(move |c| {
            c.execute(
                "UPDATE contenidos.avisos SET intentos = ?1, proximo = ?2
                 WHERE organo = ?3 AND cadena = ?4 AND n = ?5 AND miembro = ?6 AND caduca = ?7",
                params![a.intentos, a.proximo, a.organo, cadena, a.n, a.miembro, a.caduca],
            )
            .map_err(base)?;
            Ok(())
        })
        .await
    }

    async fn quitar_aviso(&self, aviso: &Aviso) -> Resultado<()> {
        let (a, cadena) = (aviso.clone(), clave_asunto(aviso.cadena.as_deref())?.to_string());
        self.con(move |c| {
            c.execute(
                "DELETE FROM contenidos.avisos
                 WHERE organo = ?1 AND cadena = ?2 AND n = ?3 AND miembro = ?4 AND caduca = ?5",
                params![a.organo, cadena, a.n, a.miembro, a.caduca],
            )
            .map_err(base)?;
            Ok(())
        })
        .await
    }
}
