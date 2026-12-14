#!/usr/bin/env python3
"""Los casos automáticos de /validar-qa (D36): la Fase 0 y lo que solo puede
romper el despliegue. Ver ../casos.md.

    python3 -B .claude/skills/validar-qa/scripts/dev.py vX.Y.Z --claves ~/.config/votaciones/validacion-dev.json

Lee del clúster con kubectl (solo lectura, más un port-forward que cierra al
acabar), de GHCR con `docker buildx imagetools` y de la instancia por su origen,
que sale del fichero de claves. Escribe una línea por caso en stdout, sin la
dirección de dev ni nombres de nodo: se copia tal cual al informe. El detalle de
un error va a stderr y no se copia.

Sale con 0 si todo es ✔, 1 si hay algún ✖ y 2 si la Fase 0 corta.
Sin dependencias: solo la biblioteca estándar.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

IMAGEN = "ghcr.io/asociacionmycelium/votaciones-servidor"
NAMESPACE = "votaciones-dev"
RAIZ = Path(__file__).resolve().parents[4]
# Las mismas rutas que filtra .github/workflows/imagen.yml y que usa release-dev.
RUTAS_IMAGEN = [
    "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo", ".dockerignore", "crates",
    "interfaz", "docs/modelo-de-reglas", "imagen", ".github/workflows/imagen.yml",
]

resultados: list[tuple[str, bool, str]] = []


def caso(id_: str, bien: bool, detalle: str) -> bool:
    resultados.append((id_, bien, detalle))
    print(f"| {id_} | {'✔' if bien else '✖'} | {detalle} |", flush=True)
    return bien


def orden(*args: str, entrada: str | None = None) -> str:
    r = subprocess.run(args, capture_output=True, text=True, input=entrada, check=False)
    if r.returncode != 0:
        print(f"[{' '.join(args[:3])}…] {r.stderr.strip()}", file=sys.stderr)
        raise RuntimeError(f"falló {args[0]} {args[1] if len(args) > 1 else ''}".strip())
    return r.stdout


def kubectl_json(*args: str) -> dict:
    return json.loads(orden("kubectl", *args, "-o", "json"))


def digest_de(etiqueta: str) -> str:
    salida = orden("docker", "buildx", "imagetools", "inspect", f"{IMAGEN}:{etiqueta}", "--format", "{{json .Manifest}}")
    return json.loads(salida)["digest"]


class Respuesta:
    def __init__(self, estado: int, cabeceras, cuerpo: bytes):
        self.estado = estado
        self.cabeceras = cabeceras
        self.cuerpo = cuerpo


class SinRedireccion(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # noqa: D401 - se quiere ver la redirección
        return None


ABRIR = urllib.request.build_opener(SinRedireccion)


def pedir(url: str, metodo: str = "GET", cabeceras: dict | None = None, cuerpo: bytes | None = None) -> Respuesta:
    peticion = urllib.request.Request(url, method=metodo, headers={"user-agent": "validar-qa", **(cabeceras or {})}, data=cuerpo)
    try:
        with ABRIR.open(peticion, timeout=30) as r:
            return Respuesta(r.status, r.headers, r.read())
    except urllib.error.HTTPError as e:
        return Respuesta(e.code, e.headers, e.read())


def puerto_libre() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("version")
    p.add_argument("--claves", required=True, type=Path)
    args = p.parse_args()
    version = args.version
    if not re.fullmatch(r"v\d+\.\d+\.\d+", version):
        print("versión no válida: se espera vX.Y.Z", file=sys.stderr)
        return 2
    claves = json.loads(args.claves.expanduser().read_text())
    origen = str(claves.get("origen") or "").rstrip("/")
    organo = claves.get("organo")
    if not origen.startswith("https://") or not organo:
        print("el fichero de claves no tiene un origen https o el órgano (claves.mjs origen …)", file=sys.stderr)
        return 2

    print("| Caso | | Detalle |\n|---|---|---|")

    # --- Fase 0: contra qué se valida. Cualquier ✖ corta. ----------------------
    try:
        despliegues = [
            d for d in kubectl_json("-n", NAMESPACE, "get", "deployments")["items"]
            if any(c["image"].startswith(IMAGEN) for c in d["spec"]["template"]["spec"]["containers"])
        ]
        if len(despliegues) != 1:
            caso("F0a", False, f"{len(despliegues)} Deployments con la imagen en {NAMESPACE}, se espera 1")
            return 2
        dep = despliegues[0]
        imagen = next(c["image"] for c in dep["spec"]["template"]["spec"]["containers"] if c["image"].startswith(IMAGEN))
        m = re.fullmatch(re.escape(IMAGEN) + r":(v\d+\.\d+\.\d+)@(sha256:[0-9a-f]{64})", imagen)
        if not m or m.group(1) != version:
            caso("F0a", False, f"el Deployment corre `{imagen.removeprefix(IMAGEN)}`, no `:{version}@sha256:…`")
            return 2
        digest = m.group(2)
        caso("F0a", True, f"el Deployment corre `{version}@{digest[:19]}…`, fijado por digest")

        en_ghcr = digest_de(version)
        if not caso("F0b", en_ghcr == digest, f"GHCR `{version}` → `{en_ghcr[:19]}…`"):
            return 2

        pods = [
            q for q in kubectl_json("-n", NAMESPACE, "get", "pods")["items"]
            if any(c["image"] == imagen for c in q["spec"]["containers"]) and q["status"].get("phase") == "Running"
        ]
        listos = [q for q in pods if all(c.get("ready") for c in q["status"].get("containerStatuses", []))]
        reinicios = sum(c.get("restartCount", 0) for q in pods for c in q["status"].get("containerStatuses", []))
        arqs = sorted({kubectl_json("get", "node", q["spec"]["nodeName"])["status"]["nodeInfo"]["architecture"] for q in listos})
        if not caso("F0c", len(pods) == 1 and len(listos) == 1, f"{len(listos)} de {len(pods)} pods listos con esa imagen, {reinicios} reinicios, {','.join(arqs) or '—'}"):
            return 2

        apps = [
            a for a in kubectl_json("get", "applications.argoproj.io", "-A")["items"]
            if a["spec"].get("destination", {}).get("namespace") == NAMESPACE
        ]
        estados = [f"{a['status'].get('sync', {}).get('status')}/{a['status'].get('health', {}).get('status')}" for a in apps]
        if not caso("F0d", len(apps) == 1 and estados == ["Synced/Healthy"], f"Application de ArgoCD: {', '.join(estados) or 'ninguna'}"):
            return 2

        # Como release-dev: el commit más reciente con sha-<7> en GHCR desde el que no ha
        # cambiado nada de lo que entra en la imagen.
        commit_tag = orden("git", "-C", str(RAIZ), "rev-list", "-n1", version).strip()
        commit_img, de_commit = "", ""
        for c in orden("git", "-C", str(RAIZ), "rev-list", "--max-count=200", commit_tag).split():
            if subprocess.run(["git", "-C", str(RAIZ), "diff", "--quiet", c, commit_tag, "--", *RUTAS_IMAGEN], check=False).returncode != 0:
                break
            try:
                de_commit = digest_de(f"sha-{c[:7]}")
            except RuntimeError:
                continue
            commit_img = c
            break
        if not caso("F0e", bool(commit_img) and de_commit == digest,
                    f"la etiqueta git `{version}` ({commit_tag[:7]}) tiene la imagen `sha-{commit_img[:7] or '?'}`, con ese digest"):
            return 2
    except (RuntimeError, KeyError, StopIteration, json.JSONDecodeError) as e:
        print(f"Fase 0: {e!r}", file=sys.stderr)
        caso("F0", False, "la Fase 0 no se pudo ejercer (detalle en stderr)")
        return 2

    sumas = dict(
        reversed(l.split("  ", 1))
        for l in orden("git", "-C", str(RAIZ), "show", f"{version}:interfaz/SHA256SUMS").strip().splitlines()
    )

    # --- La página a través del proxy, comparada con la del pod. -------------
    ruta_pagina = f"/firmar?organo={organo}"
    fuera = pedir(origen + ruta_pagina)
    hash_fuera = hashlib.sha256(fuera.cuerpo).hexdigest()
    caso("S1", fuera.estado == 200 and hash_fuera == sumas.get("firmar.html"),
         f"`/firmar` por el origen: {fuera.estado}, SHA-256 `{hash_fuera[:16]}…` {'=' if hash_fuera == sumas.get('firmar.html') else '≠'} SHA256SUMS de {version}")
    # Repr-Digest solo va en la página sin comprimir (D56). Un proxy que pide
    # brotli al origen y la descomprime la entrega sin él: eso vale. Si llega,
    # tiene que ser el del cuerpo.
    repr_esperado = f"sha-256=:{base64.b64encode(hashlib.sha256(fuera.cuerpo).digest()).decode()}:"
    repr_fuera = fuera.cabeceras.get("repr-digest")
    caso("S2", repr_fuera in (None, repr_esperado),
         "`Repr-Digest` del cuerpo que llega" if repr_fuera else "sin `Repr-Digest` (el proxy la pide comprimida al origen)")
    cache = fuera.cabeceras.get("cache-control", "")
    caso("S3", "no-cache" in cache and "no-transform" in cache, f"`Cache-Control: {cache}`")

    puerto = puerto_libre()
    reenvio = subprocess.Popen(
        ["kubectl", "-n", NAMESPACE, "port-forward", f"deployment/{dep['metadata']['name']}", f"{puerto}:8080"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        dentro = None
        for _ in range(40):
            try:
                dentro = pedir(f"http://127.0.0.1:{puerto}{ruta_pagina}")
                break
            except OSError:
                time.sleep(0.25)
        if dentro is None:
            caso("S4", False, "el port-forward al pod no responde")
        else:
            iguales = [h for h in ("content-security-policy", "cache-control", "content-type") if fuera.cabeceras.get(h) != dentro.cabeceras.get(h)]
            # Repr-Digest puede faltar fuera (S2); si llega, es el del pod.
            if fuera.cabeceras.get("repr-digest") not in (None, dentro.cabeceras.get("repr-digest")):
                iguales.append("repr-digest")
            caso("S4", dentro.cuerpo == fuera.cuerpo and not iguales,
                 "el proxy no cambia la página ni sus cabeceras (CSP, Cache-Control, Content-Type y, si llega, Repr-Digest)"
                 if not iguales and dentro.cuerpo == fuera.cuerpo else f"el proxy cambia: {', '.join(iguales) or 'el cuerpo'}")

            # La página comprimida (D56), como la pide un navegador: el proxy
            # la pasa tal cual, sin Repr-Digest. urllib no decodifica: lo que se
            # lee es lo que llega.
            pide = {"accept-encoding": "br, gzip"}
            cfuera = pedir(origen + ruta_pagina, cabeceras=pide)
            cdentro = pedir(f"http://127.0.0.1:{puerto}{ruta_pagina}", cabeceras=pide)
            codificacion = (cfuera.cabeceras.get("content-encoding") or "").lower()
            problemas = []
            if codificacion not in ("br", "gzip"):
                problemas.append(f"llega sin comprimir ({codificacion or 'sin Content-Encoding'})")
            if cfuera.cabeceras.get("repr-digest") is not None:
                problemas.append("lleva Repr-Digest")
            if "accept-encoding" not in (cfuera.cabeceras.get("vary") or "").lower():
                problemas.append("falta Vary: Accept-Encoding")
            if codificacion == "gzip" and hashlib.sha256(gzip.decompress(cfuera.cuerpo)).hexdigest() != sumas.get("firmar.html"):
                problemas.append("lo decodificado no es la página publicada")
            if codificacion == (cdentro.cabeceras.get("content-encoding") or "").lower() and cfuera.cuerpo != cdentro.cuerpo:
                problemas.append("el proxy cambia los bytes comprimidos")
            caso("S10", cfuera.estado == 200 and not problemas,
                 f"`/firmar` comprimida por el proxy: `Content-Encoding: {codificacion}`, {len(cfuera.cuerpo)} bytes de {len(fuera.cuerpo)}, "
                 f"sin `Repr-Digest` (el pod da `{cdentro.cabeceras.get('content-encoding')}`)"
                 if not problemas else "; ".join(problemas))

        # --- La API, la sesión y el Origin, por el proxy. --------------------
        sin = pedir(f"{origen}/v1/organos/{organo}")
        caso("S5", sin.estado == 401, f"la API sin sesión: {sin.estado}")
        reto = pedir(f"{origen}/v1/sesion/reto", "POST", {"origin": origen})
        try:
            nonce = json.loads(reto.cuerpo).get("nonce", "")
        except json.JSONDecodeError:
            nonce = ""
        caso("S6", reto.estado == 200 and len(nonce) > 20, f"el reto de sesión con el `Origin` de la instancia: {reto.estado}")
        ajeno = pedir(f"{origen}/v1/organos/{organo}/asuntos/QA-ORIGEN/propuesta", "POST",
                      {"origin": "https://otro.invalid", "content-type": "application/json"}, b"{}")
        caso("S7", ajeno.estado == 403, f"una escritura con otro `Origin`: {ajeno.estado} (401 diría que el proxy quita el `Origin`)")

        # --- El pod. ---------------------------------------------------------
        spec = dep["spec"]["template"]["spec"]
        cont = next(c for c in spec["containers"] if c["image"] == imagen)
        sc = {**spec.get("securityContext", {}), **cont.get("securityContext", {})}
        problemas = []
        if sc.get("runAsUser", 65532) != 65532 or sc.get("runAsNonRoot") is not True:
            problemas.append("no corre como 65532 sin root")
        if sc.get("readOnlyRootFilesystem") is not True:
            problemas.append("raíz escribible")
        if sc.get("allowPrivilegeEscalation") is not False:
            problemas.append("puede escalar privilegios")
        if "ALL" not in (sc.get("capabilities", {}).get("drop") or []):
            problemas.append("no quita las capacidades")
        if dep["spec"].get("replicas") != 1 or dep["spec"].get("strategy", {}).get("type") != "Recreate":
            problemas.append("no es una réplica con Recreate")
        caso("S8", not problemas, "; ".join(problemas) or "65532 sin root, raíz de solo lectura, sin escalada ni capacidades, 1 réplica con Recreate")

        volumenes = {v["name"]: v for v in spec.get("volumes", [])}
        montajes = {m["mountPath"]: m["name"] for m in cont.get("volumeMounts", [])}
        datos = volumenes.get(montajes.get("/datos", ""), {})
        secretos = volumenes.get(montajes.get("/secretos", ""), {})
        bien = "persistentVolumeClaim" in datos and (secretos.get("emptyDir", {}).get("medium") == "Memory" or "secret" in secretos)
        caso("S9", bien, "`/datos` en un PVC y la clave fuera de él (secreto, o `emptyDir` en memoria)" if bien else "`/datos` no es un PVC o la clave no va aparte")

        # --- Logs: los datos de quien llega no se guardan (R17). P1. ----------
        marca = uuid.uuid4().hex
        pedir(f"{origen}/firmar?organo={organo}&q=qa-{marca}", cabeceras={
            "x-forwarded-for": "198.51.100.77", "user-agent": f"qa-agente-{marca}", "referer": f"https://qa-{marca}.invalid/"})
        time.sleep(2)
        logs = orden("kubectl", "-n", NAMESPACE, "logs", f"deployment/{dep['metadata']['name']}", "--since=2m")
        caso("L1", marca not in logs and "198.51.100.77" not in logs, "el log del pod no guarda ni la IP, ni el User-Agent, ni el Referer, ni la query de una petición (P1)")
    finally:
        reenvio.terminate()
        reenvio.wait(timeout=10)

    return 0 if all(b for _, b, _ in resultados) else 1


if __name__ == "__main__":
    sys.exit(main())
