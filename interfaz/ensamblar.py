#!/usr/bin/env python3
"""Arma las páginas de la interfaz, cada una en un solo fichero (D30, D31).

Para cada página junta en un único <script type="module"> el pegamento de
wasm-bindgen y sus ficheros de JavaScript, y mete el .wasm en base64 en un
bloque de datos que no se ejecuta. La CSP de la página lleva el hash del script
y del estilo:
- verificar.html, la página de verificación sin conexión, no se conecta a nada;
- firmar.html, la página que firma con passkey, solo se conecta a su origen.

La salida es determinista: los mismos ficheros de entrada dan los mismos bytes.
Solo usa la biblioteca estándar de Python.

Uso: ensamblar.py <raíz del repositorio>
Lee target/wasm/web (de crates/wasm/construir.sh) y escribe en target/interfaz:
verificar.html, firmar.html, votaciones_wasm_bg.wasm y SHA256SUMS.
"""

import base64
import hashlib
import re
import shutil
import sys
from pathlib import Path

# Cada página: sus partes en el orden en que van en el módulo, con el fichero de
# cada una (relativo a la raíz; el pegamento sale de target/wasm/web); los
# imports de pagina.js, con la parte de la que importa cada uno; su plantilla, y
# lo que añade a la CSP. Solo pagina.js importa. Con "estilo", el estilo común
# (D64) va en el sitio de ESTILO_COMUN, dentro del <style> de la plantilla.
PAGINAS = {
    "verificar": {
        "partes": {
            "verificacion": "interfaz/verificar/verificacion.js",
            "pagina": "interfaz/verificar/pagina.js",
        },
        "imports": {
            "votaciones-wasm": "pegamento",
            "./verificacion.js": "verificacion",
        },
        "plantilla": "interfaz/verificar/pagina.html",
        "estilo": "interfaz/estilo.css",
        "csp": [],
    },
    "firmar": {
        "partes": {
            "verificacion": "interfaz/verificar/verificacion.js",
            "firma": "interfaz/firmar/firma.js",
            "pagina": "interfaz/firmar/pagina.js",
        },
        "imports": {
            "votaciones-wasm": "pegamento",
            "../verificar/verificacion.js": "verificacion",
            "./firma.js": "firma",
        },
        "plantilla": "interfaz/firmar/pagina.html",
        "estilo": "interfaz/estilo.css",
        "csp": ["connect-src 'self'"],
    },
}
# Un import por sentencia, en una línea o en varias.
RE_IMPORT = re.compile(r'^import \{([\w$,\s]+)\} from "([^"]+)";\n', re.MULTILINE)
# Las declaraciones de primer nivel: empiezan en la columna 0.
RE_DECLARACION = re.compile(
    r"^(?:export\s+)?(?:async\s+)?(?:function\*?|class|const|let|var)\s+([A-Za-z_$][\w$]*)((?:\s*,\s*[A-Za-z_$][\w$]*)*)",
    re.MULTILINE,
)
RE_HUECO = re.compile(r"\{\{([A-Z_]+)\}\}")
# El sitio del estilo común en el <style> de una plantilla.
ESTILO_COMUN = "/* ESTILO_COMUN */"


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


def armar(raiz: Path, nombre: str, pagina: dict, wasm: bytes, pegamento: str, version: str) -> bytes:
    partes = {"pegamento": pegamento}
    for parte, ruta in pagina["partes"].items():
        partes[parte] = leer_texto(raiz / ruta)

    # Solo pagina.js importa, y solo de las partes que se juntan aquí.
    importados = {}
    for m in RE_IMPORT.finditer(partes["pagina"]):
        origen = pagina["imports"].get(m.group(2))
        if origen is None:
            falla(f"{nombre}/pagina.js importa de «{m.group(2)}», que no se junta en la página")
        importados[origen] = [n.strip() for n in m.group(1).split(",") if n.strip()]
    if set(importados) != set(pagina["imports"].values()):
        falla(f"{nombre}/pagina.js tiene que importar de {sorted(pagina['imports'])}, con «import {{ … }} from \"…\";»")
    partes["pagina"] = RE_IMPORT.sub("", partes["pagina"])
    for parte, codigo in partes.items():
        if re.search(r"^\s*import\s", codigo, re.MULTILINE):
            falla(f"{nombre}: {parte}: queda un import que no se sabe quitar")

    # Todos van en el mismo módulo: ningún nombre de primer nivel se repite, y
    # lo que pagina.js importaba tiene que estar declarado donde decía.
    declarados = {parte: nombres(codigo) for parte, codigo in partes.items()}
    vistos: dict[str, str] = {}
    for parte, lista in declarados.items():
        for n in lista:
            if n in vistos:
                falla(f"{nombre}: «{n}» se declara en {vistos[n]} y en {parte}: cámbiale el nombre")
            vistos[n] = parte
    for origen, lista in importados.items():
        for n in lista:
            if vistos.get(n) != origen:
                falla(f"{nombre}/pagina.js importa «{n}» de {origen}, pero no está declarado allí")

    modulo = "\n".join(partes[p].rstrip("\n") + "\n" for p in partes)
    modulo = "\n" + modulo
    if re.search(r"</script", modulo, re.IGNORECASE):
        falla(f"{nombre}: el código tiene «</script»: rompería la página")

    plantilla = leer_texto(raiz / pagina["plantilla"])
    if "estilo" in pagina:
        if plantilla.count(ESTILO_COMUN) != 1:
            falla(f"{pagina['plantilla']} tiene que tener «{ESTILO_COMUN}» una vez, dentro de su <style>")
        comun = leer_texto(raiz / pagina["estilo"])
        if "</style" in comun.lower():
            falla(f"{pagina['estilo']} tiene «</style»: rompería la página")
        plantilla = plantilla.replace(ESTILO_COMUN, comun.rstrip("\n"))
    elif ESTILO_COMUN in plantilla:
        falla(f"{pagina['plantilla']} pide el estilo común y su página no lo da")
    estilo = re.search(r"<style>(.*?)</style>", plantilla, re.DOTALL)
    if estilo is None or plantilla.count("<style>") != 1:
        falla(f"{pagina['plantilla']} tiene que tener un solo <style>")
    if re.search(r'\s(?:src|href|action|srcset)\s*=|url\(|@import', plantilla, re.IGNORECASE):
        falla(f"{pagina['plantilla']} no puede cargar nada de fuera")

    b64 = base64.b64encode(wasm).decode("ascii")
    huecos = {
        "CSP": "; ".join(
            [
                "default-src 'none'",
                f"script-src '{csp_hash(modulo)}' 'wasm-unsafe-eval'",
                f"style-src '{csp_hash(estilo.group(1))}'",
                *pagina["csp"],
                "base-uri 'none'",
                "form-action 'none'",
            ]
        ),
        "VERSION": version,
        "SHA_NUCLEO": sha256(wasm),
        "NUCLEO": "\n" + "\n".join(b64[i : i + 120] for i in range(0, len(b64), 120)) + "\n",
        "MODULO": modulo,
    }
    usados = RE_HUECO.findall(plantilla)
    if sorted(usados) != sorted(huecos):
        falla(f"{pagina['plantilla']} tiene que tener cada hueco una vez: {sorted(huecos)}; tiene {sorted(usados)}")
    return RE_HUECO.sub(lambda m: huecos[m.group(1)], plantilla).encode("utf-8")


def main() -> None:
    if len(sys.argv) != 2:
        falla("uso: ensamblar.py <raíz del repositorio>")
    raiz = Path(sys.argv[1]).resolve()
    web = raiz / "target/wasm/web"
    salida = raiz / "target/interfaz"

    wasm = (web / "votaciones_wasm_bg.wasm").read_bytes()
    pegamento = leer_texto(web / "votaciones_wasm.js")
    version = re.search(r'^version = "([^"]+)"$', leer_texto(raiz / "Cargo.toml"), re.MULTILINE)
    if version is None:
        falla("no encuentro la versión del espacio de trabajo en Cargo.toml")

    salida.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(web / "votaciones_wasm_bg.wasm", salida / "votaciones_wasm_bg.wasm")
    sumas = f"{sha256(wasm)}  votaciones_wasm_bg.wasm\n"
    for nombre, pagina in PAGINAS.items():
        html = armar(raiz, nombre, pagina, wasm, pegamento, version.group(1))
        (salida / f"{nombre}.html").write_bytes(html)
        sumas += f"{sha256(html)}  {nombre}.html\n"
    (salida / "SHA256SUMS").write_text(sumas, encoding="ascii", newline="\n")
    sys.stdout.write(sumas)


if __name__ == "__main__":
    main()
