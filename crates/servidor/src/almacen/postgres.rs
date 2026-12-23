//! El almacenamiento en PostgreSQL (D24).
//!
//! Dos esquemas en una base de datos, con una sola transacción entre los dos:
//! - el del registro: las cadenas, las cabeceras y los sellos;
//! - el de los contenidos y sus nonces, que es lo que se borra (R17, D19).
//!
//! **El borrado.** En PostgreSQL, una fila borrada no desaparece del disco al
//! borrarla: sigue ahí hasta que un VACUUM reutiliza su espacio, y sigue en el
//! WAL y en las copias hasta que caducan
//! (<https://www.postgresql.org/docs/18/sql-vacuum.html>). La instancia
//! documenta cuánto guarda cada cosa. SQLite, en cambio, pone a cero lo que
//! borra.
//!
//! La conexión va sin TLS (D24): la base de datos tiene que estar en la misma
//! máquina o en una red privada.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use tokio::sync::Mutex;
use tokio_postgres::{Client, NoTls, Transaction};

use super::{
    Almacen, Aviso, ConContenido, EnElLibro, Error, ReglasExportadas, Resultado, asunto_de_clave, clave_asunto,
    clave_sello, comprobar_hecha, json_guardado, montar_exportacion, nonce_hex, nueva_cabecera,
};

/// El almacenamiento en PostgreSQL.
pub struct Postgres {
    cliente: Mutex<Client>,
    r: String,
    c: String,
}

/// Un error de PostgreSQL, con el mensaje del servidor cuando lo hay.
fn pg(e: tokio_postgres::Error) -> Error {
    match e.as_db_error() {
        Some(db) => Error::Base(format!("{}: {}", db.code().code(), db.message())),
        None => Error::Base(e.to_string()),
    }
}

fn identificador(nombre: &str) -> Resultado<&str> {
    let valido = nombre.len() <= 63
        && nombre.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && nombre
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if valido {
        Ok(nombre)
    } else {
        Err(Error::Base(format!("nombre de esquema no válido: {nombre:?}")))
    }
}

impl Postgres {
    /// Se conecta y crea, si no existen, los esquemas `registro` y `contenidos`.
    pub async fn conectar(url: &str) -> Resultado<Postgres> {
        Postgres::conectar_con_esquemas(url, "registro", "contenidos").await
    }

    /// Como [`Postgres::conectar`], con otros nombres de esquema. Los tests usan
    /// uno nuevo en cada prueba.
    pub async fn conectar_con_esquemas(url: &str, registro: &str, contenidos: &str) -> Resultado<Postgres> {
        let (r, c) = (identificador(registro)?, identificador(contenidos)?);
        if r == c {
            return Err(Error::Base(
                "el registro y los contenidos van en esquemas distintos".into(),
            ));
        }
        let (cliente, conexion) = tokio_postgres::connect(url, NoTls).await.map_err(pg)?;
        tokio::spawn(async move {
            // Si la conexión se cae, la siguiente operación da el error.
            let _ = conexion.await;
        });
        let esquema = format!(
            "
CREATE SCHEMA IF NOT EXISTS {r};
CREATE SCHEMA IF NOT EXISTS {c};
CREATE TABLE IF NOT EXISTS {r}.cadenas (
    organo TEXT NOT NULL,
    asunto TEXT NOT NULL,
    reglas_fichero TEXT,
    reglas_yaml TEXT,
    PRIMARY KEY (organo, asunto)
);
CREATE TABLE IF NOT EXISTS {r}.cabeceras (
    organo TEXT NOT NULL,
    asunto TEXT NOT NULL,
    n BIGINT NOT NULL,
    tipo TEXT NOT NULL,
    fecha TEXT NOT NULL,
    anterior TEXT,
    contenido TEXT NOT NULL,
    PRIMARY KEY (organo, asunto, n),
    FOREIGN KEY (organo, asunto) REFERENCES {r}.cadenas (organo, asunto)
);
CREATE OR REPLACE FUNCTION {r}.no_cambian() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'las cabeceras y las cadenas no se cambian ni se borran (D24)'; END $$;
CREATE OR REPLACE TRIGGER cabeceras_no_cambian BEFORE UPDATE OR DELETE ON {r}.cabeceras
    FOR EACH ROW EXECUTE FUNCTION {r}.no_cambian();
CREATE OR REPLACE TRIGGER cabeceras_no_se_vacian BEFORE TRUNCATE ON {r}.cabeceras
    FOR EACH STATEMENT EXECUTE FUNCTION {r}.no_cambian();
CREATE OR REPLACE TRIGGER cadenas_no_se_borran BEFORE DELETE ON {r}.cadenas
    FOR EACH ROW EXECUTE FUNCTION {r}.no_cambian();
CREATE TABLE IF NOT EXISTS {r}.sellos (
    organo TEXT NOT NULL,
    asunto TEXT NOT NULL,
    fase TEXT NOT NULL,
    hasta_n BIGINT NOT NULL,
    orden BIGINT NOT NULL,
    sello TEXT NOT NULL,
    PRIMARY KEY (organo, asunto, fase, hasta_n)
);
CREATE TABLE IF NOT EXISTS {c}.contenidos (
    organo TEXT NOT NULL,
    asunto TEXT NOT NULL,
    n BIGINT NOT NULL,
    contenido TEXT NOT NULL,
    nonce TEXT NOT NULL,
    PRIMARY KEY (organo, asunto, n)
);
CREATE TABLE IF NOT EXISTS {c}.borradores (
    organo TEXT NOT NULL PRIMARY KEY,
    borrador TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS {c}.libro (
    organo TEXT NOT NULL,
    asunto TEXT NOT NULL,
    fecha TEXT NOT NULL,
    acta TEXT NOT NULL,
    PRIMARY KEY (organo, asunto)
);
CREATE TABLE IF NOT EXISTS {c}.direcciones (
    organo TEXT NOT NULL,
    miembro TEXT NOT NULL,
    direccion TEXT NOT NULL,
    PRIMARY KEY (organo, miembro)
);
CREATE TABLE IF NOT EXISTS {c}.cuentas (
    cuenta TEXT PRIMARY KEY,
    credencial TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS {c}.cursores_de_avisos (
    organo TEXT NOT NULL,
    cadena TEXT NOT NULL,
    n BIGINT NOT NULL,
    PRIMARY KEY (organo, cadena)
);
CREATE TABLE IF NOT EXISTS {c}.avisos (
    organo TEXT NOT NULL,
    cadena TEXT NOT NULL,
    n BIGINT NOT NULL,
    miembro TEXT NOT NULL,
    motivo TEXT NOT NULL,
    asunto TEXT,
    plazo TEXT,
    intentos BIGINT NOT NULL,
    proximo BIGINT NOT NULL,
    caduca BIGINT NOT NULL,
    PRIMARY KEY (organo, cadena, n, miembro)
);
"
        );
        cliente.batch_execute(&esquema).await.map_err(pg)?;
        Ok(Postgres {
            cliente: Mutex::new(cliente),
            r: r.to_string(),
            c: c.to_string(),
        })
    }

    /// Ejecuta una sentencia SQL tal cual, sin pasar por la interfaz. Solo
    /// para los tests. `{r}` y `{c}` se sustituyen por los esquemas.
    #[doc(hidden)]
    pub async fn sql_directo(&self, sql: &str) -> Resultado<u64> {
        let sql = sql.replace("{r}", &self.r).replace("{c}", &self.c);
        self.cliente.lock().await.execute(&sql, &[]).await.map_err(pg)
    }

    /// Borra los dos esquemas. Solo para los tests.
    #[doc(hidden)]
    pub async fn borrar_esquemas(&self) -> Resultado<()> {
        let sql = format!("DROP SCHEMA {} CASCADE; DROP SCHEMA {} CASCADE;", self.r, self.c);
        self.cliente.lock().await.batch_execute(&sql).await.map_err(pg)
    }

    async fn ultima(&self, tx: &Transaction<'_>, organo: &str, asunto: &str) -> Resultado<Option<Value>> {
        let r = &self.r;
        // Bloquea la cadena: dos entradas a la vez no cogen el mismo número.
        let existe = tx
            .query_opt(
                &format!("SELECT 1 FROM {r}.cadenas WHERE organo = $1 AND asunto = $2 FOR UPDATE"),
                &[&organo, &asunto],
            )
            .await
            .map_err(pg)?;
        if existe.is_none() {
            return Err(Error::NoExiste(format!("la cadena {organo}/{asunto}")));
        }
        let fila = tx
            .query_opt(
                &format!(
                    "SELECT n, tipo, fecha, anterior, contenido FROM {r}.cabeceras
                     WHERE organo = $1 AND asunto = $2 ORDER BY n DESC LIMIT 1"
                ),
                &[&organo, &asunto],
            )
            .await
            .map_err(pg)?;
        Ok(fila.map(|f| fila_cabecera(organo, asunto, &f)))
    }

    async fn insertar(
        &self,
        tx: &Transaction<'_>,
        cabecera: &Value,
        contenido: Option<(&Value, &[u8; 32])>,
    ) -> Resultado<()> {
        let s = |k: &str| cabecera.get(k).and_then(Value::as_str).map(str::to_string);
        let organo = s("organo").unwrap_or_default();
        let asunto = s("asunto").unwrap_or_default();
        let n = cabecera.get("n").and_then(Value::as_i64).unwrap_or(-1);
        tx.execute(
            &format!(
                "INSERT INTO {}.cabeceras (organo, asunto, n, tipo, fecha, anterior, contenido)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
                self.r
            ),
            &[
                &organo,
                &asunto,
                &n,
                &s("tipo"),
                &s("fecha"),
                &s("anterior"),
                &s("contenido"),
            ],
        )
        .await
        .map_err(pg)?;
        if let Some((c, nonce)) = contenido {
            tx.execute(
                &format!(
                    "INSERT INTO {}.contenidos (organo, asunto, n, contenido, nonce) VALUES ($1, $2, $3, $4, $5)",
                    self.c
                ),
                &[&organo, &asunto, &n, &c.to_string(), &nonce_hex(nonce)],
            )
            .await
            .map_err(pg)?;
        }
        Ok(())
    }
}

fn fila_cabecera(organo: &str, asunto: &str, f: &tokio_postgres::Row) -> Value {
    json!({
        "organo": organo,
        "asunto": asunto_de_clave(asunto),
        "n": f.get::<_, i64>(0),
        "tipo": f.get::<_, String>(1),
        "fecha": f.get::<_, String>(2),
        "anterior": f.get::<_, Option<String>>(3),
        "contenido": f.get::<_, String>(4),
    })
}

impl Almacen for Postgres {
    async fn crear_cadena(
        &self,
        organo: &str,
        asunto: Option<&str>,
        reglas: Option<&ReglasExportadas>,
    ) -> Resultado<()> {
        let asunto = clave_asunto(asunto)?;
        if asunto.is_empty() != reglas.is_none() {
            return Err(Error::Cadena(
                "un asunto lleva sus reglas, y el registro del órgano no".into(),
            ));
        }
        let fichero = reglas.map(|r| r.fichero.as_str());
        let yaml = reglas.map(|r| r.yaml.as_str());
        self.cliente
            .lock()
            .await
            .execute(
                &format!(
                    "INSERT INTO {}.cadenas (organo, asunto, reglas_fichero, reglas_yaml) VALUES ($1, $2, $3, $4)",
                    self.r
                ),
                &[&organo, &asunto, &fichero, &yaml],
            )
            .await
            .map_err(|e| Error::Cadena(format!("la cadena {organo}/{asunto} no se puede crear: {}", pg(e))))?;
        Ok(())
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
        let clave = clave_asunto(asunto)?;
        let mut cliente = self.cliente.lock().await;
        let tx = cliente.transaction().await.map_err(pg)?;
        let previa = self.ultima(&tx, organo, clave).await?;
        let cabecera = nueva_cabecera(organo, asunto, previa.as_ref(), tipo, fecha, contenido, nonce)?;
        self.insertar(&tx, &cabecera, Some((contenido, nonce))).await?;
        tx.commit().await.map_err(pg)?;
        Ok(cabecera)
    }

    async fn anadir_hecha(&self, cabecera: &Value, contenido: Option<(&Value, &[u8; 32])>) -> Resultado<()> {
        let organo = cabecera.get("organo").and_then(Value::as_str).unwrap_or_default();
        let asunto = cabecera.get("asunto").and_then(Value::as_str);
        let clave = clave_asunto(asunto)?;
        let mut cliente = self.cliente.lock().await;
        let tx = cliente.transaction().await.map_err(pg)?;
        let previa = self.ultima(&tx, organo, clave).await?;
        comprobar_hecha(organo, asunto, previa.as_ref(), cabecera, contenido)?;
        self.insertar(&tx, cabecera, contenido).await?;
        tx.commit().await.map_err(pg)
    }

    async fn guardar_sello(&self, organo: &str, asunto: Option<&str>, sello: &Value) -> Resultado<()> {
        let clave = clave_asunto(asunto)?;
        let (fase, hasta) = clave_sello(sello)?;
        let mut cliente = self.cliente.lock().await;
        let tx = cliente.transaction().await.map_err(pg)?;
        let ultima_n = self
            .ultima(&tx, organo, clave)
            .await?
            .and_then(|u| u.get("n").and_then(Value::as_i64));
        if ultima_n.is_none_or(|u| hasta > u) || hasta < 0 {
            return Err(Error::Cadena(format!(
                "el sello llega a la entrada {hasta}, que no existe"
            )));
        }
        let r = &self.r;
        tx.execute(
            &format!(
                "INSERT INTO {r}.sellos (organo, asunto, fase, hasta_n, orden, sello)
                 VALUES ($1, $2, $3, $4,
                   (SELECT COALESCE(MAX(orden), -1) + 1 FROM {r}.sellos WHERE organo = $1 AND asunto = $2), $5)
                 ON CONFLICT (organo, asunto, fase, hasta_n) DO UPDATE SET sello = excluded.sello"
            ),
            &[&organo, &clave, &fase, &hasta, &sello.to_string()],
        )
        .await
        .map_err(pg)?;
        tx.commit().await.map_err(pg)
    }

    async fn exportar(&self, organo: &str, asunto: Option<&str>) -> Resultado<Value> {
        let clave = clave_asunto(asunto)?;
        let (r, c) = (&self.r, &self.c);
        let mut cliente = self.cliente.lock().await;
        // Una sola instantánea para las tres consultas.
        let tx = cliente
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(pg)?;
        let Some(fila) = tx
            .query_opt(
                &format!("SELECT reglas_fichero, reglas_yaml FROM {r}.cadenas WHERE organo = $1 AND asunto = $2"),
                &[&organo, &clave],
            )
            .await
            .map_err(pg)?
        else {
            return Err(Error::NoExiste(format!("la cadena {organo}/{clave}")));
        };
        let reglas = fila
            .get::<_, Option<String>>(0)
            .zip(fila.get::<_, Option<String>>(1))
            .map(|(fichero, yaml)| ReglasExportadas { fichero, yaml });
        let filas = tx
            .query(
                &format!(
                    "SELECT h.n, h.tipo, h.fecha, h.anterior, h.contenido, c.contenido, c.nonce
                     FROM {r}.cabeceras h LEFT JOIN {c}.contenidos c
                       ON c.organo = h.organo AND c.asunto = h.asunto AND c.n = h.n
                     WHERE h.organo = $1 AND h.asunto = $2 ORDER BY h.n"
                ),
                &[&organo, &clave],
            )
            .await
            .map_err(pg)?;
        let mut entradas = Vec::new();
        for f in &filas {
            let par = match (f.get::<_, Option<String>>(5), f.get::<_, Option<String>>(6)) {
                (Some(cont), Some(n)) => Some((json_guardado(&cont)?, n)),
                _ => None,
            };
            entradas.push((fila_cabecera(organo, clave, f), par));
        }
        let sellos = tx
            .query(
                &format!("SELECT sello FROM {r}.sellos WHERE organo = $1 AND asunto = $2 ORDER BY orden"),
                &[&organo, &clave],
            )
            .await
            .map_err(pg)?
            .iter()
            .map(|f| json_guardado(&f.get::<_, String>(0)))
            .collect::<Resultado<Vec<_>>>()?;
        tx.commit().await.map_err(pg)?;
        Ok(montar_exportacion(organo, asunto, reglas, entradas, sellos))
    }

    async fn asuntos(&self, organo: &str) -> Resultado<Vec<String>> {
        let r = &self.r;
        let filas = self
            .cliente
            .lock()
            .await
            .query(
                &format!("SELECT asunto FROM {r}.cadenas WHERE organo = $1 AND asunto <> '' ORDER BY asunto"),
                &[&organo],
            )
            .await
            .map_err(pg)?;
        Ok(filas.iter().map(|f| f.get(0)).collect())
    }

    async fn con_contenido(&self) -> Resultado<Vec<ConContenido>> {
        let (r, c) = (&self.r, &self.c);
        let filas = self
            .cliente
            .lock()
            .await
            .query(
                &format!(
                    "SELECT h.organo, h.asunto, h.n, h.tipo, h.fecha
                     FROM {c}.contenidos c JOIN {r}.cabeceras h
                       ON c.organo = h.organo AND c.asunto = h.asunto AND c.n = h.n
                     ORDER BY h.organo, h.asunto, h.n"
                ),
                &[],
            )
            .await
            .map_err(pg)?;
        Ok(filas
            .iter()
            .map(|f| ConContenido {
                organo: f.get(0),
                asunto: asunto_de_clave(&f.get::<_, String>(1)),
                n: f.get(2),
                tipo: f.get(3),
                fecha: f.get(4),
            })
            .collect())
    }

    async fn borrar_contenido(&self, organo: &str, asunto: Option<&str>, n: i64) -> Resultado<bool> {
        let clave = clave_asunto(asunto)?;
        let borradas = self
            .cliente
            .lock()
            .await
            .execute(
                &format!(
                    "DELETE FROM {}.contenidos WHERE organo = $1 AND asunto = $2 AND n = $3",
                    self.c
                ),
                &[&organo, &clave, &n],
            )
            .await
            .map_err(pg)?;
        Ok(borradas > 0)
    }

    async fn guardar_borrador(&self, organo: &str, borrador: &Value) -> Resultado<()> {
        let texto = borrador.to_string();
        self.cliente
            .lock()
            .await
            .execute(
                &format!(
                    "INSERT INTO {}.borradores (organo, borrador) VALUES ($1, $2)
                     ON CONFLICT (organo) DO UPDATE SET borrador = EXCLUDED.borrador",
                    self.c
                ),
                &[&organo, &texto],
            )
            .await
            .map_err(pg)?;
        Ok(())
    }

    async fn borrador(&self, organo: &str) -> Resultado<Option<Value>> {
        let fila = self
            .cliente
            .lock()
            .await
            .query_opt(
                &format!("SELECT borrador FROM {}.borradores WHERE organo = $1", self.c),
                &[&organo],
            )
            .await
            .map_err(pg)?;
        fila.map(|f| json_guardado(&f.get::<_, String>(0))).transpose()
    }

    async fn borrar_borrador(&self, organo: &str) -> Resultado<()> {
        self.cliente
            .lock()
            .await
            .execute(
                &format!("DELETE FROM {}.borradores WHERE organo = $1", self.c),
                &[&organo],
            )
            .await
            .map_err(pg)?;
        Ok(())
    }

    async fn guardar_en_el_libro(&self, organo: &str, asunto: &str, fecha: &str, acta: &Value) -> Resultado<bool> {
        let texto = acta.to_string();
        let guardadas = self
            .cliente
            .lock()
            .await
            .execute(
                &format!(
                    "INSERT INTO {}.libro (organo, asunto, fecha, acta) VALUES ($1, $2, $3, $4)
                     ON CONFLICT (organo, asunto) DO NOTHING",
                    self.c
                ),
                &[&organo, &asunto, &fecha, &texto],
            )
            .await
            .map_err(pg)?;
        Ok(guardadas > 0)
    }

    async fn libro(&self, organo: &str) -> Resultado<Vec<Value>> {
        let filas = self
            .cliente
            .lock()
            .await
            .query(
                &format!(
                    "SELECT acta FROM {}.libro WHERE organo = $1 ORDER BY fecha, asunto",
                    self.c
                ),
                &[&organo],
            )
            .await
            .map_err(pg)?;
        filas.iter().map(|f| json_guardado(&f.get::<_, String>(0))).collect()
    }

    async fn en_el_libro(&self, organo: &str, asunto: &str) -> Resultado<Option<Value>> {
        let fila = self
            .cliente
            .lock()
            .await
            .query_opt(
                &format!("SELECT acta FROM {}.libro WHERE organo = $1 AND asunto = $2", self.c),
                &[&organo, &asunto],
            )
            .await
            .map_err(pg)?;
        fila.map(|f| json_guardado(&f.get::<_, String>(0))).transpose()
    }

    async fn indice_del_libro(&self) -> Resultado<Vec<EnElLibro>> {
        let filas = self
            .cliente
            .lock()
            .await
            .query(
                &format!(
                    "SELECT organo, asunto, fecha FROM {}.libro ORDER BY organo, fecha, asunto",
                    self.c
                ),
                &[],
            )
            .await
            .map_err(pg)?;
        Ok(filas
            .iter()
            .map(|f| EnElLibro {
                organo: f.get(0),
                asunto: f.get(1),
                fecha: f.get(2),
            })
            .collect())
    }

    async fn borrar_del_libro(&self, organo: &str, asunto: &str) -> Resultado<bool> {
        let borradas = self
            .cliente
            .lock()
            .await
            .execute(
                &format!("DELETE FROM {}.libro WHERE organo = $1 AND asunto = $2", self.c),
                &[&organo, &asunto],
            )
            .await
            .map_err(pg)?;
        Ok(borradas > 0)
    }

    async fn guardar_direccion(&self, organo: &str, miembro: &str, direccion: &str) -> Resultado<()> {
        self.cliente
            .lock()
            .await
            .execute(
                &format!(
                    "INSERT INTO {}.direcciones (organo, miembro, direccion) VALUES ($1, $2, $3)
                     ON CONFLICT (organo, miembro) DO UPDATE SET direccion = EXCLUDED.direccion",
                    self.c
                ),
                &[&organo, &miembro, &direccion],
            )
            .await
            .map_err(pg)?;
        Ok(())
    }

    async fn direccion(&self, organo: &str, miembro: &str) -> Resultado<Option<String>> {
        let fila = self
            .cliente
            .lock()
            .await
            .query_opt(
                &format!(
                    "SELECT direccion FROM {}.direcciones WHERE organo = $1 AND miembro = $2",
                    self.c
                ),
                &[&organo, &miembro],
            )
            .await
            .map_err(pg)?;
        Ok(fila.map(|f| f.get(0)))
    }

    async fn borrar_direccion(&self, organo: &str, miembro: &str) -> Resultado<bool> {
        let c = &self.c;
        let mut cliente = self.cliente.lock().await;
        let tx = cliente.transaction().await.map_err(pg)?;
        tx.execute(
            &format!("DELETE FROM {c}.avisos WHERE organo = $1 AND miembro = $2"),
            &[&organo, &miembro],
        )
        .await
        .map_err(pg)?;
        let borradas = tx
            .execute(
                &format!("DELETE FROM {c}.direcciones WHERE organo = $1 AND miembro = $2"),
                &[&organo, &miembro],
            )
            .await
            .map_err(pg)?;
        tx.commit().await.map_err(pg)?;
        Ok(borradas > 0)
    }

    async fn con_direccion(&self, organo: &str) -> Resultado<Vec<String>> {
        let filas = self
            .cliente
            .lock()
            .await
            .query(
                &format!("SELECT miembro FROM {}.direcciones WHERE organo = $1", self.c),
                &[&organo],
            )
            .await
            .map_err(pg)?;
        // El orden, el de los bytes, como en SQLite: el de la base depende de
        // su configuración regional.
        let mut miembros: Vec<String> = filas.iter().map(|f| f.get(0)).collect();
        miembros.sort();
        Ok(miembros)
    }

    async fn enlazar_cuenta(&self, cuenta: &str, credencial: &str) -> Resultado<()> {
        let c = &self.c;
        let mut cliente = self.cliente.lock().await;
        let tx = cliente.transaction().await.map_err(pg)?;
        tx.execute(
            &format!("DELETE FROM {c}.cuentas WHERE cuenta = $1 OR credencial = $2"),
            &[&cuenta, &credencial],
        )
        .await
        .map_err(pg)?;
        tx.execute(
            &format!("INSERT INTO {c}.cuentas (cuenta, credencial) VALUES ($1, $2)"),
            &[&cuenta, &credencial],
        )
        .await
        .map_err(pg)?;
        tx.commit().await.map_err(pg)
    }

    async fn credencial_de_cuenta(&self, cuenta: &str) -> Resultado<Option<String>> {
        let fila = self
            .cliente
            .lock()
            .await
            .query_opt(
                &format!("SELECT credencial FROM {}.cuentas WHERE cuenta = $1", self.c),
                &[&cuenta],
            )
            .await
            .map_err(pg)?;
        Ok(fila.map(|f| f.get(0)))
    }

    async fn desenlazar_cuenta(&self, credencial: &str) -> Resultado<bool> {
        let borradas = self
            .cliente
            .lock()
            .await
            .execute(
                &format!("DELETE FROM {}.cuentas WHERE credencial = $1", self.c),
                &[&credencial],
            )
            .await
            .map_err(pg)?;
        Ok(borradas > 0)
    }

    async fn credenciales_enlazadas(&self) -> Resultado<Vec<String>> {
        let filas = self
            .cliente
            .lock()
            .await
            .query(&format!("SELECT credencial FROM {}.cuentas", self.c), &[])
            .await
            .map_err(pg)?;
        Ok(filas.iter().map(|f| f.get(0)).collect())
    }

    async fn cursores_de_avisos(&self, organo: &str) -> Resultado<BTreeMap<String, i64>> {
        let filas = self
            .cliente
            .lock()
            .await
            .query(
                &format!("SELECT cadena, n FROM {}.cursores_de_avisos WHERE organo = $1", self.c),
                &[&organo],
            )
            .await
            .map_err(pg)?;
        Ok(filas.iter().map(|f| (f.get(0), f.get(1))).collect())
    }

    async fn encolar_avisos(&self, organo: &str, cursores: &BTreeMap<String, i64>, avisos: &[Aviso]) -> Resultado<()> {
        let c = &self.c;
        let mut cliente = self.cliente.lock().await;
        let tx = cliente.transaction().await.map_err(pg)?;
        for (cadena, n) in cursores {
            tx.execute(
                &format!(
                    "INSERT INTO {c}.cursores_de_avisos (organo, cadena, n) VALUES ($1, $2, $3)
                     ON CONFLICT (organo, cadena) DO UPDATE SET n = EXCLUDED.n"
                ),
                &[&organo, cadena, n],
            )
            .await
            .map_err(pg)?;
        }
        for a in avisos {
            tx.execute(
                &format!(
                    "INSERT INTO {c}.avisos
                       (organo, cadena, n, miembro, motivo, asunto, plazo, intentos, proximo, caduca)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                     ON CONFLICT (organo, cadena, n, miembro) DO UPDATE SET
                       motivo = EXCLUDED.motivo, asunto = EXCLUDED.asunto, plazo = EXCLUDED.plazo,
                       intentos = EXCLUDED.intentos, proximo = EXCLUDED.proximo, caduca = EXCLUDED.caduca"
                ),
                &[
                    &a.organo,
                    &clave_asunto(a.cadena.as_deref())?,
                    &a.n,
                    &a.miembro,
                    &a.motivo,
                    &a.asunto,
                    &a.plazo,
                    &a.intentos,
                    &a.proximo,
                    &a.caduca,
                ],
            )
            .await
            .map_err(pg)?;
        }
        tx.commit().await.map_err(pg)
    }

    async fn avisos_en_cola(&self) -> Resultado<Vec<Aviso>> {
        let filas = self
            .cliente
            .lock()
            .await
            .query(
                &format!(
                    "SELECT organo, cadena, n, miembro, motivo, asunto, plazo, intentos, proximo, caduca
                     FROM {}.avisos ORDER BY proximo, organo, cadena, n, miembro",
                    self.c
                ),
                &[],
            )
            .await
            .map_err(pg)?;
        Ok(filas
            .iter()
            .map(|f| Aviso {
                organo: f.get(0),
                cadena: asunto_de_clave(&f.get::<_, String>(1)),
                n: f.get(2),
                miembro: f.get(3),
                motivo: f.get(4),
                asunto: f.get(5),
                plazo: f.get(6),
                intentos: f.get(7),
                proximo: f.get(8),
                caduca: f.get(9),
            })
            .collect())
    }

    async fn aplazar_aviso(&self, a: &Aviso) -> Resultado<()> {
        let cadena = clave_asunto(a.cadena.as_deref())?;
        self.cliente
            .lock()
            .await
            .execute(
                &format!(
                    "UPDATE {}.avisos SET intentos = $1, proximo = $2
                     WHERE organo = $3 AND cadena = $4 AND n = $5 AND miembro = $6 AND caduca = $7",
                    self.c
                ),
                &[&a.intentos, &a.proximo, &a.organo, &cadena, &a.n, &a.miembro, &a.caduca],
            )
            .await
            .map_err(pg)?;
        Ok(())
    }

    async fn quitar_aviso(&self, a: &Aviso) -> Resultado<()> {
        let cadena = clave_asunto(a.cadena.as_deref())?;
        self.cliente
            .lock()
            .await
            .execute(
                &format!(
                    "DELETE FROM {}.avisos
                     WHERE organo = $1 AND cadena = $2 AND n = $3 AND miembro = $4 AND caduca = $5",
                    self.c
                ),
                &[&a.organo, &cadena, &a.n, &a.miembro, &a.caduca],
            )
            .await
            .map_err(pg)?;
        Ok(())
    }
}
