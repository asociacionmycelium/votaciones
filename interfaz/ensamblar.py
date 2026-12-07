#!/usr/bin/env python3
"""Arma la página de verificación sin conexión en un solo fichero (D30).

Junta en un único <script type="module"> el pegamento de wasm-bindgen,
verificar/verificacion.js y verificar/pagina.js, y mete el .wasm en base64 en
un bloque de datos que no se ejecuta. La CSP de la página lleva el hash del
script y del estilo, y no deja conectarse a nada.

La salida es determinista: los mismos ficheros de entrada dan los mismos bytes.
Solo usa la biblioteca estándar de Python.

Uso: ensamblar.py <raíz del repositorio>
Lee target/wasm/web (de crates/wasm/construir.sh) y escribe en target/interfaz:
verificar.html, votaciones_wasm_bg.wasm y SHA256SUMS.
"""

import base64
import hashlib
import re
import shutil
import sys
from pathlib import Path

# Las líneas de import que se quitan, con lo que importa cada una y de dónde.
IMPORTS = {
    "votaciones-wasm": "pegamento",
    "./verificacion.js": "verificacion",
}
RE_IMPORT = re.compile(r'^import \{ ([\w$, ]+) \} from "([^"]+)";\n', re.MULTILINE)
# Las declaraciones de primer nivel: empiezan en la columna 0.
RE_DECLARACION = re.compile(
    r"^(?:export\s+)?(?:async\s+)?(?:function\*?|class|const|let|var)\s+([A-Za-z_$][\w$]*)((?:\s*,\s*[A-Za-z_$][\w$]*)*)",
    re.MULTILINE,
)
RE_HUECO = re.compile(r"\{\{([A-Z_]+)\}\}")


def falla(mensaje: str) -> None:
    print(f"ensamblar.py: {mensaje}", file=sys.stderr)
    sys.exit(1)


def leer_texto(ruta: Path) -> str:
    with open(ruta, encoding="utf-8", newline="") as f:
        texto = f.read()
    if "\r" in texto:
        falla(f"{ruta}: tiene retornos de carro; los ficheros van con LF")
    return texto


def sha256(datos: bytes) -> str:
    return hashlib.sha256(datos).hexdigest()


def csp_hash(texto: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(texto.encode("utf-8")).digest()).decode("ascii")


def nombres(codigo: str) -> list[str]:
    encontrados = []
    for m in RE_DECLARACION.finditer(codigo):
        encontrados.append(m.group(1))
        encontrados += [n.strip() for n in m.group(2).split(",") if n.strip()]
    return encontrados


def main() -> None:
    if len(sys.argv) != 2:
        falla("uso: ensamblar.py <raíz del repositorio>")
    raiz = Path(sys.argv[1]).resolve()
    web = raiz / "target/wasm/web"
    fuente = raiz / "interfaz/verificar"
    salida = raiz / "target/interfaz"

    wasm = (web / "votaciones_wasm_bg.wasm").read_bytes()
    partes = {
        "pegamento": leer_texto(web / "votaciones_wasm.js"),
        "verificacion": leer_texto(fuente / "verificacion.js"),
        "pagina": leer_texto(fuente / "pagina.js"),
    }

    # Solo pagina.js importa, y solo de los dos sitios que se juntan aquí.
    importados = {}
    for m in RE_IMPORT.finditer(partes["pagina"]):
        origen = IMPORTS.get(m.group(2))
        if origen is None:
            falla(f"pagina.js importa de «{m.group(2)}», que no se junta en la página")
        importados[origen] = [n.strip() for n in m.group(1).split(",")]
    if set(importados) != set(IMPORTS.values()):
        falla("pagina.js tiene que importar del pegamento y de verificacion.js, con «import { … } from \"…\";»")
    partes["pagina"] = RE_IMPORT.sub("", partes["pagina"])
    for nombre, codigo in partes.items():
        if re.search(r"^\s*import\s", codigo, re.MULTILINE):
            falla(f"{nombre}: queda un import que no se sabe quitar")

    # Los tres van en el mismo módulo: ningún nombre de primer nivel se repite,
    # y lo que pagina.js importaba tiene que estar declarado donde decía.
    declarados = {nombre: nombres(codigo) for nombre, codigo in partes.items()}
    vistos: dict[str, str] = {}
    for parte, lista in declarados.items():
        for n in lista:
            if n in vistos:
                falla(f"«{n}» se declara en {vistos[n]} y en {parte}: cámbiale el nombre")
            vistos[n] = parte
    for origen, lista in importados.items():
        for n in lista:
            if vistos.get(n) != origen:
                falla(f"pagina.js importa «{n}» de {origen}, pero no está declarado allí")

    modulo = "\n".join(partes[p].rstrip("\n") + "\n" for p in ("pegamento", "verificacion", "pagina"))
    modulo = "\n" + modulo
    if re.search(r"</script", modulo, re.IGNORECASE):
        falla("el código tiene «</script»: rompería la página")

    plantilla = leer_texto(fuente / "pagina.html")
    estilo = re.search(r"<style>(.*?)</style>", plantilla, re.DOTALL)
    if estilo is None or plantilla.count("<style>") != 1:
        falla("pagina.html tiene que tener un solo <style>")
    if re.search(r'\s(?:src|href|action|srcset)\s*=|url\(|@import', plantilla, re.IGNORECASE):
        falla("pagina.html no puede cargar nada de fuera")

    version = re.search(r'^version = "([^"]+)"$', leer_texto(raiz / "Cargo.toml"), re.MULTILINE)
    if version is None:
        falla("no encuentro la versión del espacio de trabajo en Cargo.toml")

    b64 = base64.b64encode(wasm).decode("ascii")
    huecos = {
        "CSP": "; ".join(
            [
                "default-src 'none'",
                f"script-src '{csp_hash(modulo)}' 'wasm-unsafe-eval'",
                f"style-src '{csp_hash(estilo.group(1))}'",
                "base-uri 'none'",
                "form-action 'none'",
            ]
        ),
        "VERSION": version.group(1),
        "SHA_NUCLEO": sha256(wasm),
        "NUCLEO": "\n" + "\n".join(b64[i : i + 120] for i in range(0, len(b64), 120)) + "\n",
        "MODULO": modulo,
    }
    usados = RE_HUECO.findall(plantilla)
    if sorted(usados) != sorted(huecos):
        falla(f"pagina.html tiene que tener cada hueco una vez: {sorted(huecos)}; tiene {sorted(usados)}")
    html = RE_HUECO.sub(lambda m: huecos[m.group(1)], plantilla).encode("utf-8")

    salida.mkdir(parents=True, exist_ok=True)
    (salida / "verificar.html").write_bytes(html)
    shutil.copyfile(web / "votaciones_wasm_bg.wasm", salida / "votaciones_wasm_bg.wasm")
    sumas = f"{sha256(wasm)}  votaciones_wasm_bg.wasm\n{sha256(html)}  verificar.html\n"
    (salida / "SHA256SUMS").write_text(sumas, encoding="ascii", newline="\n")
    sys.stdout.write(sumas)


if __name__ == "__main__":
    main()
