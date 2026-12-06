//! Fechas y duraciones: las del registro y las de las reglas.
//!
//! - Las fechas son RFC 3339 en UTC, como `2026-03-05T11:00:00Z`: es el único
//!   formato de fecha del registro (`docs/registro/README.md`, «Formato común»).
//! - Las duraciones son ISO 8601 en semanas, días, horas, minutos o segundos,
//!   como `PT72H` o `P3D`. No hay meses ni años, porque no tienen una duración
//!   fija (`docs/modelo-de-reglas/README.md`, «Principios»).

/// Segundos desde 1970 de una fecha RFC 3339 en UTC, como `2026-03-05T11:00:00Z`.
pub fn fecha_unix(texto: &str) -> Option<i64> {
    let b = texto.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z'
    {
        return None;
    }
    let num = |desde: usize, hasta: usize| -> Option<i64> {
        let s = texto.get(desde..hasta)?;
        if !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    let (anio, mes, dia) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hora, minuto, segundo) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let bisiesto = (anio % 4 == 0 && anio % 100 != 0) || anio % 400 == 0;
    let dias_mes = [
        31,
        if bisiesto { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&mes) || dia < 1 || hora > 23 || minuto > 59 || segundo > 59 {
        return None;
    }
    if dia > dias_mes[usize::try_from(mes - 1).ok()?] {
        return None;
    }
    // Días desde 1970-01-01 (algoritmo de los días civiles de Howard Hinnant).
    let a = if mes <= 2 { anio - 1 } else { anio };
    let era = a.div_euclid(400);
    let yoe = a - era * 400;
    let m = if mes > 2 { mes - 3 } else { mes + 9 };
    let doy = (153 * m + 2) / 5 + dia - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let dias = era * 146_097 + doe - 719_468;
    Some(dias * 86_400 + hora * 3600 + minuto * 60 + segundo)
}

/// Segundos de una duración ISO 8601 con semanas, días, horas, minutos o
/// segundos, como `PT72H`, `P3D` o `P1DT12H`. `None` si no tiene esa forma o
/// no cabe en un `i64`.
pub fn duracion_segundos(texto: &str) -> Option<i64> {
    let resto = texto.strip_prefix('P')?;
    let (fecha, hora) = match resto.split_once('T') {
        Some((f, h)) => (f, Some(h)),
        None => (resto, None),
    };
    let mut total: i64 = 0;
    let mut alguno = false;
    let mut leer = |parte: &str, unidades: &[(u8, i64)]| -> Option<()> {
        let mut numero = String::new();
        let mut siguiente = 0;
        for c in parte.bytes() {
            if c.is_ascii_digit() {
                numero.push(char::from(c));
                continue;
            }
            // Cada unidad, una vez y en orden.
            let pos = unidades[siguiente..].iter().position(|(u, _)| *u == c)? + siguiente;
            if numero.is_empty() {
                return None;
            }
            let n: i64 = numero.parse().ok()?;
            total = total.checked_add(n.checked_mul(unidades[pos].1)?)?;
            numero.clear();
            siguiente = pos + 1;
            alguno = true;
        }
        numero.is_empty().then_some(())
    };
    leer(fecha, &[(b'W', 604_800), (b'D', 86_400)])?;
    if let Some(h) = hora {
        if h.is_empty() {
            return None;
        }
        leer(h, &[(b'H', 3600), (b'M', 60), (b'S', 1)])?;
    }
    alguno.then_some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fechas() {
        assert_eq!(fecha_unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(fecha_unix("2026-03-05T11:00:00Z"), Some(1_772_708_400));
        assert_eq!(fecha_unix("2024-02-29T00:00:00Z"), Some(1_709_164_800));
        for mala in [
            "2026-02-29T00:00:00Z",
            "2026-03-05T11:00:00",
            "2026-03-05 11:00:00Z",
            "2026-13-01T00:00:00Z",
        ] {
            assert_eq!(fecha_unix(mala), None, "{mala}");
        }
    }

    #[test]
    fn duraciones() {
        for (texto, segundos) in [
            ("PT72H", 72 * 3600),
            ("P3D", 3 * 86_400),
            ("P2W", 14 * 86_400),
            ("P1DT12H", 36 * 3600),
            ("PT1H30M15S", 5415),
            ("P0D", 0),
            ("P1W2DT3H4M5S", 604_800 + 2 * 86_400 + 3 * 3600 + 4 * 60 + 5),
        ] {
            assert_eq!(duracion_segundos(texto), Some(segundos), "{texto}");
        }
        for mala in [
            "",
            "P",
            "PT",
            "P1M",
            "P1Y",
            "3D",
            "P1H",
            "PT1D",
            "P1D2W",
            "PT1H1H",
            "P1DT",
            "PD",
            "P-1D",
            "P1.5D",
            "P99999999999999999999D",
        ] {
            assert_eq!(duracion_segundos(mala), None, "{mala}");
        }
    }
}
