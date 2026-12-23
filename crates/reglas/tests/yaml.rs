//! Cómo se lee el YAML de unas reglas. El servidor y el verificador tienen que
//! leer lo mismo del mismo fichero, también dentro de años: estos casos fijan
//! la lectura, para que un cambio de versión de la biblioteca (serde-saphyr)
//! no la cambie sin que se vea.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use serde_json::{Value, json};
use votaciones_reglas::leer_yaml;

#[test]
fn lo_que_usan_las_reglas_se_lee_siempre_igual() {
    let casos: [(&str, Value); 14] = [
        ("a: 16", json!({"a": 16})),
        ("a: \"16\"", json!({"a": "16"})),
        ("a: PT72H", json!({"a": "PT72H"})),
        ("a: 2026-12-23", json!({"a": "2026-12-23"})),
        ("a: ~", json!({"a": null})),
        ("a:", json!({"a": null})),
        ("a: true", json!({"a": true})),
        // Los booleanos de YAML 1.1 valen como valor; como clave, son texto.
        ("a: yes\nb: off", json!({"a": true, "b": false})),
        ("yes: 1\nno: 2", json!({"yes": 1, "no": 2})),
        ("a: {b: 1, c: [1, 2]}", json!({"a": {"b": 1, "c": [1, 2]}})),
        ("a: |\n  x\n  y", json!({"a": "x\ny\n"})),
        ("a: >\n  x\n  y", json!({"a": "x y\n"})),
        (
            "a: &x {b: 1}\nc:\n  <<: *x\n  d: 2",
            json!({"a": {"b": 1}, "c": {"b": 1, "d": 2}}),
        ),
        ("a: !!str 5\nb: !!int \"5\"", json!({"a": "5", "b": 5})),
    ];
    for (yaml, esperado) in casos {
        assert_eq!(leer_yaml(yaml).unwrap(), esperado, "{yaml:?}");
    }
}

/// Lo que cambió con serde-saphyr 3: una etiqueta local (`!str`, con una sola
/// admiración) no fuerza el tipo, un `!!null` con texto no vale, y un entero
/// que no cabe no se redondea.
#[test]
fn las_etiquetas_locales_y_los_numeros_que_no_caben() {
    assert_eq!(leer_yaml("a: !str 5").unwrap(), json!({"a": 5}));
    assert_eq!(leer_yaml("a: !int \"5\"").unwrap(), json!({"a": "5"}));
    assert!(leer_yaml("a: !!null foo").is_err());
    assert!(leer_yaml("a: 123456789012345678901234567890").is_err());
}

#[test]
fn lo_ambiguo_no_se_lee() {
    for yaml in ["a: 1\na: 2", "---\na: 1\n---\nb: 2", "a: .inf", "~: 1", "? [1, 2]\n: 3"] {
        assert!(leer_yaml(yaml).is_err(), "{yaml:?}");
    }
}
