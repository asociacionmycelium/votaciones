#!/usr/bin/env python3
"""Ejemplo del registro de un asunto (docs/registro/README.md).

Genera y comprueba la exportación del asunto A-1 en dos variantes del
escenario de referencia (docs/escenarios/acuerdo-de-referencia.md):
- V1: por escrito, sin oposición;
- V2: M2 se opone, el asunto pasa a sesión y se vota en ella (D23).

Todo es inventado. Las claves, los certificados y los valores secretos salen
de semillas de prueba publicadas aquí, para que el ejemplo se pueda
reproducir byte a byte. NO SON SECRETOS: nunca se usan fuera de este ejemplo.

Uso:
  registro_ejemplo.py generar [--salida DIR]    escribe v1-a1.json, v2-a1.json, sus actas
                                                y confianza-de-prueba.json
  registro_ejemplo.py comprobar [EXPORTACION] [--acta FICHERO]
                                                verificador de nivel 1; sin argumentos,
                                                comprueba los dos ejemplos
  registro_ejemplo.py manipular [--salida DIR]  cambia el ejemplo de varias formas
                                                y comprueba que cada cambio se detecta;
                                                con --salida, escribe cada caso como
                                                vector de test para otras implementaciones

Necesita Python 3.11 o posterior, la biblioteca `cryptography` y el programa
`openssl` (para las firmas con certificado).
"""
from __future__ import annotations

import argparse
import base64
import copy
import datetime as dt
import hashlib
import hmac
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

AQUI = Path(__file__).resolve().parent
REGLAS = AQUI.parent.parent / "modelo-de-reglas" / "ejemplos" / "junta-de-prueba-a.yaml"
CONFIANZA = "confianza-de-prueba.json"


def escribir_json(ruta: Path, obj) -> None:
    ruta.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

# ---------------------------------------------------------------------------
# Formato común (README, «Formato común»)
# ---------------------------------------------------------------------------

ETIQUETA_ENTRADA = "votaciones/v1/entrada"
ETIQUETA_CONTENIDO = "votaciones/v1/contenido"
ETIQUETA_ACTO = "votaciones/v1/acto"
ETIQUETA_SELLO = "votaciones/v1/sello"


def jcs(obj) -> bytes:
    """JSON canónico: el subconjunto de JCS (RFC 8785) que usa el registro.

    Claves ASCII ordenadas, sin espacios, UTF-8 y sin números decimales. Con esas
    restricciones, la salida coincide con la de cualquier implementación de JCS.
    """
    def revisar(x):
        if isinstance(x, float):
            raise ValueError("el registro no admite números decimales")
        if isinstance(x, dict):
            for k, v in x.items():
                if not k.isascii():
                    raise ValueError(f"clave no ASCII: {k!r}")
                revisar(v)
        elif isinstance(x, list):
            for v in x:
                revisar(v)
    revisar(obj)
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def h(etiqueta: str, *partes: bytes) -> bytes:
    """SHA-256 con separación de dominio: etiqueta ASCII, un byte 0 y los datos."""
    return hashlib.sha256(etiqueta.encode() + b"\x00" + b"".join(partes)).digest()


def sha256_hex(datos: bytes) -> str:
    return hashlib.sha256(datos).hexdigest()


def b64u(datos: bytes) -> str:
    return base64.urlsafe_b64encode(datos).rstrip(b"=").decode()


def de_b64u(texto: str) -> bytes:
    return base64.urlsafe_b64decode(texto + "=" * (-len(texto) % 4))


def hash_entrada(cabecera: dict) -> str:
    return h(ETIQUETA_ENTRADA, jcs(cabecera)).hex()


def compromiso_contenido(nonce: bytes, contenido: dict) -> str:
    return h(ETIQUETA_CONTENIDO, nonce, jcs(contenido)).hex()


def huella_acto(acto: dict) -> bytes:
    return h(ETIQUETA_ACTO, jcs(acto))


def compromiso_sello(nonce: bytes, cabeza: str) -> str:
    return h(ETIQUETA_SELLO, nonce, bytes.fromhex(cabeza)).hex()


# ---------------------------------------------------------------------------
# Material de prueba derivado de semillas publicadas (solo para el ejemplo)
# ---------------------------------------------------------------------------

SEMILLA = b"votaciones/ejemplo/semilla-publica-de-prueba"


def flujo(etiqueta: str):
    """Bytes deterministas para una etiqueta: HMAC-SHA256 en modo contador."""
    clave = hmac.new(SEMILLA, etiqueta.encode(), hashlib.sha256).digest()
    contador = 0
    while True:
        yield from hmac.new(clave, contador.to_bytes(8, "big"), hashlib.sha256).digest()
        contador += 1


def bytes_de(etiqueta: str, n: int) -> bytes:
    f = flujo(etiqueta)
    return bytes(next(f) for _ in range(n))


def clave_ec(etiqueta: str) -> ec.EllipticCurvePrivateKey:
    orden = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    escalar = int.from_bytes(bytes_de(etiqueta, 40), "big") % (orden - 1) + 1
    return ec.derive_private_key(escalar, ec.SECP256R1())


def _es_primo(n: int, f) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(40):
        a = int.from_bytes(bytes(next(f) for _ in range(len(str(n)))), "big") % (n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def clave_rsa(etiqueta: str, bits: int = 2048) -> rsa.RSAPrivateKey:
    """Par RSA determinista. Solo sirve para que el ejemplo sea reproducible."""
    e = 65537
    f = flujo(etiqueta)

    def primo() -> int:
        while True:
            c = int.from_bytes(bytes(next(f) for _ in range(bits // 16)), "big")
            c |= (1 << (bits // 2 - 1)) | (1 << (bits // 2 - 2)) | 1
            if (c - 1) % e and _es_primo(c, f):
                return c

    p, q = primo(), primo()
    n = p * q
    d = pow(e, -1, (p - 1) * (q - 1))
    return rsa.RSAPrivateNumbers(
        p, q, d,
        rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q), rsa.rsa_crt_iqmp(p, q),
        rsa.RSAPublicNumbers(e, n),
    ).private_key()


def certificado(nombre: str, clave, emisor: str, clave_emisor, serie: int, ca: bool) -> x509.Certificate:
    desde = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    b = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nombre)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, emisor)]))
        .public_key(clave.public_key())
        .serial_number(serie)
        .not_valid_before(desde)
        .not_valid_after(desde + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not ca, content_commitment=not ca, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
    )
    return b.sign(clave_emisor, hashes.SHA256())


NOMBRE_AC = "AC de prueba (ejemplo, no es real)"


def ac_de_prueba() -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    """Autoridad de certificación inventada. Hace de «lista de confianza» del ejemplo."""
    clave = clave_rsa("ac")
    return certificado(NOMBRE_AC, clave, NOMBRE_AC, clave, 1, ca=True), clave


# ---------------------------------------------------------------------------
# Firmas de los actos (README, «Actos firmados»)
# ---------------------------------------------------------------------------

ORIGEN = "https://votaciones.example"
RP_ID = "votaciones.example"


def spki(clave) -> str:
    return b64u(clave.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


def firmar_webauthn(acto: dict, clave: ec.EllipticCurvePrivateKey, id_credencial: str, contador: int) -> dict:
    """Construye la aserción que daría un navegador con `challenge = huella del acto`."""
    client_data = json.dumps(
        {"type": "webauthn.get", "challenge": b64u(huella_acto(acto)), "origin": ORIGEN, "crossOrigin": False},
        separators=(",", ":"),
    ).encode()
    flags = 0x01 | 0x04  # UP (presencia) y UV (verificación de la persona)
    auth_data = hashlib.sha256(RP_ID.encode()).digest() + bytes([flags]) + contador.to_bytes(4, "big")
    firma = clave.sign(auth_data + hashlib.sha256(client_data).digest(),
                       ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    return {
        "metodo": "webauthn",
        "credencial": id_credencial,
        "authenticator_data": b64u(auth_data),
        "client_data_json": b64u(client_data),
        "firma": b64u(firma),
    }


def firmar_certificado(acto: dict, cert: x509.Certificate, clave: rsa.RSAPrivateKey) -> dict:
    """CMS separado sobre JCS(acto). En producción, CAdES-B hecho por la aplicación de firma."""
    cms = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(jcs(acto))
        .add_signer(cert, clave, hashes.SHA256())
        .sign(serialization.Encoding.DER,
              [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.NoAttributes])
    )
    return {"metodo": "certificado", "cms": b64u(cms)}


# ---------------------------------------------------------------------------
# generar
# ---------------------------------------------------------------------------

DIA0 = dt.datetime(2026, 3, 2, 9, 0, tzinfo=dt.timezone.utc)


def fecha(dias: int, horas: int = 0, minutos: int = 0) -> str:
    return (DIA0 + dt.timedelta(days=dias, hours=horas, minutes=minutos)).strftime("%Y-%m-%dT%H:%M:%SZ")


TEXTO_V1 = ("Contratar un servicio de alojamiento web gestionado para la web de la "
            "asociación, por un máximo de 15 euros al mes, durante un año.")
TEXTO_V2 = TEXTO_V1[:-1] + (", con copias de seguridad diarias y servidores en la Unión Europea.")
COMENTARIO_M2 = ("Propongo una enmienda: exigir copias de seguridad diarias y que los "
                 "servidores estén en la Unión Europea.")


class Material:
    """Las claves, el censo y la AC del ejemplo: los mismos en todas las variantes."""

    def __init__(self) -> None:
        self.ac_cert, self.ac_clave = ac_de_prueba()
        self.claves = {m: clave_ec(f"webauthn/{m}") for m in ("M1", "M2")}
        self.credenciales = {m: b64u(bytes_de(f"credencial/{m}", 16)) for m in ("M1", "M2")}
        self.clave_m3 = clave_rsa("certificado/M3")
        self.cert_m3 = certificado("M3 (miembro inventado)", self.clave_m3, NOMBRE_AC, self.ac_clave, 1001, ca=False)
        self.reglas_yaml = REGLAS.read_text(encoding="utf-8")
        self.censo = [
            {"miembro": "M1", "cargo": "presidencia", "voto": True, "credenciales": [
                {"metodo": "webauthn", "id": self.credenciales["M1"], "alg": "ES256",
                 "clave_publica": spki(self.claves["M1"])}]},
            {"miembro": "M2", "cargo": "secretaria", "voto": True, "credenciales": [
                {"metodo": "webauthn", "id": self.credenciales["M2"], "alg": "ES256",
                 "clave_publica": spki(self.claves["M2"])}]},
            {"miembro": "M3", "cargo": "tesoreria", "voto": True, "credenciales": [
                {"metodo": "certificado", "certificado": b64u(self.cert_m3.public_bytes(serialization.Encoding.DER))}]},
        ]


class Asunto:
    """El registro de un asunto mientras se construye.

    `prefijo` separa los nonces de cada variante. La V1 no lleva prefijo, para
    que su exportación siga igual byte a byte.
    """

    def __init__(self, mat: Material, prefijo: str = "") -> None:
        self.mat = mat
        self.prefijo = prefijo
        self.contadores = {"M1": 0, "M2": 0}
        self.entradas: list[dict] = []
        self.sellos: list[dict] = []
        self.base = {"formato": ETIQUETA_ACTO, "organo": "junta_de_prueba", "asunto": "A-1"}
        self.h_apertura = ""

    def firmar(self, acto: dict) -> dict:
        m = acto["miembro"]
        if m == "M3":
            return firmar_certificado(acto, self.mat.cert_m3, self.mat.clave_m3)
        self.contadores[m] += 1
        return firmar_webauthn(acto, self.mat.claves[m], self.mat.credenciales[m], self.contadores[m])

    def anadir(self, tipo: str, cuando: str, contenido: dict) -> str:
        n = len(self.entradas)
        nonce = bytes_de(f"{self.prefijo}nonce/entrada/{n}", 32)
        cabecera = {
            "organo": "junta_de_prueba", "asunto": "A-1", "n": n, "tipo": tipo, "fecha": cuando,
            "anterior": hash_entrada(self.entradas[-1]["cabecera"]) if self.entradas else None,
            "contenido": compromiso_contenido(nonce, contenido),
        }
        self.entradas.append({"cabecera": cabecera, "contenido": contenido, "nonce": nonce.hex()})
        return hash_entrada(cabecera)

    def cabeza(self) -> str:
        # La cabeza del registro que la interfaz enseña a quien va a firmar (D18)
        return hash_entrada(self.entradas[-1]["cabecera"])

    def acto(self, tipo: str, cuando: str, campos: dict) -> str:
        """Un acto firmado por `campos["miembro"]`, que vio la cabeza actual.

        Los campos van en el orden en que se dan (el JSON del ejemplo lo conserva).
        """
        acto = {**self.base, "tipo": tipo, "apertura": self.h_apertura, "cabeza": self.cabeza(),
                **campos, "fecha": cuando}
        return self.anadir(tipo, cuando, {"acto": acto, "firma": self.firmar(acto)})

    def sellar(self, fase: str, cuando: str) -> dict:
        cabeza = self.cabeza()
        nonce = bytes_de(f"{self.prefijo}nonce/sello/{fase}", 32)
        sello = {
            "fase": fase, "fecha": cuando, "hasta_n": len(self.entradas) - 1, "cabeza": cabeza,
            "nonce": nonce.hex(), "compromiso": compromiso_sello(nonce, cabeza),
            "pruebas": [{"servicio": "opentimestamps", "prueba": None,
                         "nota": "no sellado en el ejemplo: no se envía nada a servicios públicos"}],
        }
        self.sellos.append(sello)
        return sello

    def abrir(self, cuando: str, **campos) -> None:
        """La apertura, firmada por quien abre (M1)."""
        acto = {**self.base, "tipo": "apertura", "miembro": "M1", "fecha": cuando,
                "asunto_detalle": {"tipo_de_asunto": "acuerdo",
                                   "titulo": "Contratar un servicio de alojamiento para la web de la asociación"},
                **campos,
                "reglas": {"fichero": REGLAS.name, "sha256": sha256_hex(self.mat.reglas_yaml.encode()),
                           "version_esquema": 1},
                "instancia": {"origen": ORIGEN, "rp_id": RP_ID},
                "deliberacion": {"herramienta": "loomio", "hilo": "threads/41"},
                "censo": self.mat.censo}
        self.h_apertura = self.anadir("apertura", cuando, {"acto": acto, "firma": self.firmar(acto)})

    def version(self, version: str, texto: str, cuando: str) -> str:
        """Una versión de la propuesta que la capa lee de la deliberación (D10)."""
        return self.anadir("version_propuesta", cuando, {
            "version": version, "texto": texto, "sha256_texto": sha256_hex(texto.encode()),
            "origen": {"herramienta": "loomio", "recurso": "polls/7", "leido": cuando}})

    def cerrar_con_acta(self, cierre: dict, cuando: str, plantilla: str, **datos_acta) -> str:
        """El cierre, el acta y sus dos firmas: la levanta M2 y la visa M1. Devuelve el acta."""
        self.anadir("cierre", cuando, cierre)
        sello_cierre = self.sellar("cierre", desplazar(cuando, minutos=1))
        acta = plantilla.format(cabeza=sello_cierre["cabeza"], compromiso=sello_cierre["compromiso"], **datos_acta)
        sha_acta = sha256_hex(acta.encode())
        self.anadir("acta", desplazar(cuando, horas=1), {"sha256_acta": sha_acta, "cierre_cabeza": sello_cierre["cabeza"]})
        for m, papel, horas in (("M2", "levanta", 2), ("M1", "visa", 3)):
            self.acto("firma_acta", desplazar(cuando, horas=horas),
                      {"sha256_acta": sha_acta, "papel": papel, "miembro": m})
        self.sellar("acta_visada", desplazar(cuando, horas=3, minutos=1))
        return acta

    def exportacion(self) -> dict:
        return {
            "formato": "votaciones/v1/exportacion",
            "nota": "Ejemplo con datos inventados. Claves y valores secretos derivados de semillas publicadas: no son secretos.",
            "organo": "junta_de_prueba", "asunto": "A-1",
            "reglas": {"fichero": REGLAS.name, "yaml": self.mat.reglas_yaml},
            "entradas": self.entradas,
            "sellos": self.sellos,
        }


def desplazar(fecha_rfc: str, horas: int = 0, minutos: int = 0) -> str:
    f = dt.datetime.strptime(fecha_rfc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    return (f + dt.timedelta(hours=horas, minutes=minutos)).strftime("%Y-%m-%dT%H:%M:%SZ")


def variante_v1(mat: Material) -> tuple[dict, str]:
    """V1: sin oposición, por escrito; el acuerdo se adopta."""
    a = Asunto(mat)
    # 0. Apertura
    a.abrir(fecha(0), modalidad="procedimiento_escrito",
            calendario={"deliberacion_hasta": fecha(3), "votacion_hasta": fecha(5)})
    a.sellar("apertura", fecha(0, minutos=1))

    # 1-3. Lo que la capa lee de la deliberación (D10)
    a.version("v1", TEXTO_V1, fecha(0, minutos=5))
    a.anadir("lectura_deliberacion", fecha(1, horas=1), {
        "origen": {"herramienta": "loomio", "recurso": "threads/41/items", "leido": fecha(1, horas=1)},
        "elementos": [{"id": "comments/5", "tipo": "comentario", "autor": "M2", "fecha": fecha(1, minutos=30),
                       "texto": COMENTARIO_M2, "sha256_texto": sha256_hex(COMENTARIO_M2.encode())}]})
    h_v2 = a.version("v2", TEXTO_V2, fecha(2, horas=1))

    # 4. Apertura de la votación: fija el texto
    a.anadir("apertura_votacion", fecha(3), {
        "ronda": 1, "version": "v2", "entrada_version": h_v2, "sha256_texto": sha256_hex(TEXTO_V2.encode()),
        "hasta": fecha(5), "oposiciones_en_plazo": 0})
    a.sellar("apertura_votacion", fecha(3, minutos=1))

    # 5-7. Votos firmados
    votos = [a.acto("voto", cuando, {"ronda": 1, "sha256_texto": sha256_hex(TEXTO_V2.encode()),
                                     "miembro": m, "opcion": opcion})
             for m, opcion, cuando in (("M1", "a_favor", fecha(3, horas=2)),
                                       ("M2", "a_favor", fecha(4, horas=1)),
                                       ("M3", "en_contra", fecha(4, horas=5)))]

    # 8-11. Cierre (el resultado se recalcula en el nivel 2), acta y sus firmas
    acta = a.cerrar_con_acta({
        "ronda": 1, "votos": votos,
        "recuento": {"a_favor": 2, "en_contra": 1, "abstencion": 0},
        "quorum": {"base": 3, "asistentes": 3, "cumple": True},
        "mayoria": {"cumple": True},
        "resultado": "adoptado"}, fecha(5), ACTA_PLANTILLA, ultimo_voto=fecha(4, horas=5))
    return a.exportacion(), acta


def variante_v2(mat: Material) -> tuple[dict, str]:
    """V2: M2 se opone, el asunto pasa a sesión y se adopta en ella. M3 no asiste."""
    a = Asunto(mat, prefijo="v2/")
    # 0-1. Apertura por escrito y la propuesta
    a.abrir(fecha(0), modalidad="procedimiento_escrito",
            calendario={"deliberacion_hasta": fecha(3), "votacion_hasta": fecha(5)})
    a.sellar("apertura", fecha(0, minutos=1))
    h_v1 = a.version("v1", TEXTO_V1, fecha(0, minutos=5))

    # 2-3. M2 se opone, y el procedimiento escrito termina: el asunto pasa a sesión
    h_oposicion = a.acto("oposicion", fecha(1, horas=1), {"miembro": "M2"})
    a.anadir("fin_procedimiento_escrito", fecha(1, horas=1, minutos=5),
             {"efecto": "pasa_a_sesion", "oposiciones": [h_oposicion]})
    a.sellar("fin_procedimiento_escrito", fecha(1, horas=1, minutos=6))

    # 4. La Presidencia convoca una sesión telemática con más de 72 horas de antelación
    sesion = fecha(4, horas=9)
    h_convocatoria = a.acto("convocatoria", fecha(1, horas=2), {
        "miembro": "M1", "forma": "telematica", "primera": sesion, "canales": ["plataforma", "correo_electronico"]})

    # 5-6. Asisten M1 y M2; M3 no
    for m, minuto in (("M1", 0), ("M2", 1)):
        a.acto("asistencia", desplazar(sesion, minutos=minuto), {"convocatoria": h_convocatoria, "miembro": m})

    # 7. Apertura de la votación en sesión, en primera convocatoria
    a.anadir("apertura_votacion", desplazar(sesion, minutos=10), {
        "ronda": 1, "version": "v1", "entrada_version": h_v1, "sha256_texto": sha256_hex(TEXTO_V1.encode()),
        "convocatoria": "primera"})
    a.sellar("apertura_votacion", desplazar(sesion, minutos=11))

    # 8-9. Votos
    votos = [a.acto("voto", desplazar(sesion, minutos=minuto), {
        "ronda": 1, "sha256_texto": sha256_hex(TEXTO_V1.encode()), "miembro": m, "opcion": "a_favor"})
             for m, minuto in (("M1", 15), ("M2", 16))]

    # 10-13. Cierre, acta y sus firmas
    acta = a.cerrar_con_acta({
        "ronda": 1, "votos": votos,
        "recuento": {"a_favor": 2, "en_contra": 0, "abstencion": 0},
        "quorum": {"base": 3, "asistentes": 2, "cumple": True},
        "mayoria": {"cumple": True},
        "resultado": "adoptado"}, desplazar(sesion, minutos=30), ACTA_PLANTILLA_V2,
        convocatoria=fecha(1, horas=2), sesion=sesion, ultimo_voto=desplazar(sesion, minutos=16))
    return a.exportacion(), acta


VARIANTES = {
    "v1": (variante_v1, "v1-a1.json", "v1-a1-acta.txt"),
    "v2": (variante_v2, "v2-a1.json", "v2-a1-acta.txt"),
}


def generar(salida: Path) -> None:
    mat = Material()
    salida.mkdir(parents=True, exist_ok=True)
    for construir, fichero, fichero_acta in VARIANTES.values():
        exportacion, acta = construir(mat)
        escribir_json(salida / fichero, exportacion)
        (salida / fichero_acta).write_text(acta, encoding="utf-8")
        print(f"escrito {salida / fichero} y {salida / fichero_acta}")
    # El ancla de confianza va aparte de la exportación: quien verifica no la toma
    # de lo que le da el servidor. En producción es la Lista de confianza de la UE.
    confianza = {
        "formato": "votaciones/v1/confianza",
        "nota": "AC inventada para el ejemplo. No es real ni sirve fuera de él.",
        "certificados": [b64u(mat.ac_cert.public_bytes(serialization.Encoding.DER))],
    }
    escribir_json(salida / CONFIANZA, confianza)
    print(f"escrito {salida / CONFIANZA}")


ACTA_PLANTILLA = """\
Acta del acuerdo A-1 · Junta de prueba · Asociación de Ejemplo
(Ejemplo con datos inventados.)

Sistema seguido: procedimiento escrito y sin sesión. Ningún miembro se opuso
  al procedimiento dentro del plazo (días 0 a 3).
Asunto: contratar un servicio de alojamiento para la web de la asociación.
Propuesta votada: versión v2 (entrada 3 del registro).
Votos (nominal):
  M1, Presidencia: a favor
  M2, Secretaría: a favor
  M3, Tesorería: en contra
Exclusiones por conflicto de intereses: ninguna.
Quórum: 3 de 3 miembros con derecho a voto.
Resultado: acuerdo adoptado por mayoría (2 a favor, 1 en contra).
Fecha del último voto: {ultimo_voto}.
Levanta el acta: la Secretaría (M2). Visto bueno: la Presidencia (M1).
Integridad: registro {cabeza} · sello {compromiso}
"""

ACTA_PLANTILLA_V2 = """\
Acta del acuerdo A-1 · Junta de prueba · Asociación de Ejemplo
(Ejemplo con datos inventados.)

Sistema seguido: sesión telemática. El asunto se abrió por procedimiento escrito;
  M2 se opuso dentro del plazo y el asunto pasó a sesión.
Convocatoria: la Presidencia (M1), el {convocatoria}, para el {sesion}, en primera
  convocatoria.
Asunto: contratar un servicio de alojamiento para la web de la asociación.
Propuesta votada: versión v1 (entrada 1 del registro).
Asistentes: M1, Presidencia; M2, Secretaría. No asiste: M3, Tesorería.
Votos (nominal):
  M1, Presidencia: a favor
  M2, Secretaría: a favor
Exclusiones por conflicto de intereses: ninguna.
Oposiciones al procedimiento escrito: M2.
Quórum: 2 de 3 miembros con derecho a voto.
Resultado: acuerdo adoptado por mayoría (2 a favor, 0 en contra).
Fecha del último voto: {ultimo_voto}.
Levanta el acta: la Secretaría (M2). Visto bueno: la Presidencia (M1).
Integridad: registro {cabeza} · sello {compromiso}
"""


# ---------------------------------------------------------------------------
# comprobar: verificador de nivel 1 (README, «Verificación»)
# ---------------------------------------------------------------------------

class Fallo(Exception):
    pass


def verificar_webauthn(acto: dict, firma: dict, cred: dict, instancia: dict) -> None:
    client_data_bytes = de_b64u(firma["client_data_json"])
    client_data = json.loads(client_data_bytes)
    auth_data = de_b64u(firma["authenticator_data"])
    if client_data.get("type") != "webauthn.get":
        raise Fallo("clientDataJSON no es de tipo webauthn.get")
    if client_data.get("challenge") != b64u(huella_acto(acto)):
        raise Fallo("el challenge no es la huella del acto")
    if client_data.get("origin") != instancia["origen"]:
        raise Fallo("origen distinto del de la apertura")
    if auth_data[:32] != hashlib.sha256(instancia["rp_id"].encode()).digest():
        raise Fallo("rpIdHash distinto del de la apertura")
    if auth_data[32] & 0x05 != 0x05:
        raise Fallo("faltan las banderas UP y UV")
    if cred["alg"] != "ES256":
        raise Fallo(f"algoritmo no soportado por este ejemplo: {cred['alg']}")
    clave = serialization.load_der_public_key(de_b64u(cred["clave_publica"]))
    try:
        clave.verify(de_b64u(firma["firma"]), auth_data + hashlib.sha256(client_data_bytes).digest(),
                     ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise Fallo("firma WebAuthn no válida") from None


def verificar_certificado(acto: dict, firma: dict, cred: dict, ac_pem: bytes) -> None:
    """Firma CMS con `openssl cms -verify`: firma, cadena hasta la AC y firmante del censo."""
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "acto.json").write_bytes(jcs(acto))
        (d / "firma.der").write_bytes(de_b64u(firma["cms"]))
        (d / "ac.pem").write_bytes(ac_pem)
        r = subprocess.run(
            ["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", d / "firma.der",
             "-content", d / "acto.json", "-CAfile", d / "ac.pem", "-purpose", "any",
             "-attime", "1780000000", "-signer", d / "firmante.pem", "-out", d / "salida"],
            capture_output=True, text=True)
        if r.returncode != 0:
            raise Fallo("firma con certificado no válida: " + r.stderr.strip().splitlines()[-1])
        firmante = x509.load_pem_x509_certificate((d / "firmante.pem").read_bytes())
    if firmante.public_bytes(serialization.Encoding.DER) != de_b64u(cred["certificado"]):
        raise Fallo("el certificado firmante no es el del censo")


def comprobar(ruta: Path, acta: Path | None, silencioso: bool = False) -> list[str]:
    exp = json.loads(ruta.read_text(encoding="utf-8"))
    return comprobar_exportacion(exp, acta.read_bytes() if acta else None, silencioso)


def comprobar_exportacion(exp: dict, acta: bytes | None, silencioso: bool = False) -> list[str]:
    fallos: list[str] = []
    avisos: list[str] = []
    ok = (lambda m: None) if silencioso else (lambda m: print(f"  ok  {m}"))

    def falla(m):
        fallos.append(m)
        if not silencioso:
            print(f"  MAL {m}")

    if exp.get("formato") != "votaciones/v1/exportacion":
        falla("formato de exportación desconocido")
        return fallos
    entradas = exp["entradas"]
    ac_pem = ac_de_prueba()[0].public_bytes(serialization.Encoding.PEM)

    # 1 y 2. Compromisos de contenido y cadena
    cabezas: list[str] = []
    for i, e in enumerate(entradas):
        c = e["cabecera"]
        if c["n"] != i or c["asunto"] != exp["asunto"] or c["organo"] != exp["organo"]:
            falla(f"entrada {i}: número, asunto u órgano no cuadran")
        anterior = cabezas[-1] if cabezas else None
        if c["anterior"] != anterior:
            falla(f"entrada {i}: no se encadena con la anterior")
        if e["contenido"] is None:
            avisos.append(f"entrada {i} ({c['tipo']}): contenido borrado; solo se comprueba la cadena")
        elif compromiso_contenido(bytes.fromhex(e["nonce"]), e["contenido"]) != c["contenido"]:
            falla(f"entrada {i} ({c['tipo']}): el contenido no coincide con su compromiso")
        cabezas.append(hash_entrada(c))
    ok(f"cadena y compromisos de {len(entradas)} entradas")

    # 3. Reglas aplicadas (D9)
    apertura = entradas[0]
    if apertura["cabecera"]["tipo"] != "apertura" or apertura["contenido"] is None:
        falla("la primera entrada no es una apertura legible")
        return fallos
    a = apertura["contenido"]["acto"]
    if sha256_hex(exp["reglas"]["yaml"].encode()) != a["reglas"]["sha256"]:
        falla("las reglas de la exportación no son las de la apertura")
    else:
        ok(f"reglas: {a['reglas']['fichero']}, versión de esquema {a['reglas']['version_esquema']}"
           " (la validación contra el esquema la hace el workflow modelo-de-reglas)")
    censo = {m["miembro"]: m for m in a["censo"]}
    h_apertura = cabezas[0]

    # 4 y 5. Actos firmados
    rondas: dict[int, str] = {}
    rondas_desde: dict[int, int] = {}  # ronda -> entrada de su apertura_votacion
    ultima_acta = -1
    votos_validos: dict[str, dict] = {}
    oposiciones_validas: dict[str, int] = {}  # hash de la entrada -> número
    convocatorias: dict[str, int] = {}  # hash de la entrada -> número (D23)
    for i, e in enumerate(entradas):
        tipo = e["cabecera"]["tipo"]
        if e["contenido"] is None:
            continue
        if tipo == "apertura_votacion":
            rondas[e["contenido"]["ronda"]] = e["contenido"]["sha256_texto"]
            rondas_desde[e["contenido"]["ronda"]] = i
        if tipo == "acta":
            ultima_acta = i
        if "acto" not in e["contenido"]:
            continue
        acto, firma = e["contenido"]["acto"], e["contenido"]["firma"]
        try:
            if acto.get("formato") != ETIQUETA_ACTO or acto["tipo"] != tipo:
                raise Fallo("el acto no es del tipo de la entrada")
            if acto["asunto"] != exp["asunto"] or acto["organo"] != exp["organo"]:
                raise Fallo("el acto es de otro asunto")
            if tipo != "apertura" and acto.get("apertura") != h_apertura:
                raise Fallo("el acto no apunta a la apertura de este asunto")
            if tipo != "apertura":
                # D18: la cabeza que vio quien firma es la de una entrada anterior de esta cadena
                if acto.get("cabeza") not in cabezas[:i]:
                    raise Fallo("la cabeza que vio quien firma no es la de una entrada anterior del registro")
                vista = cabezas.index(acto["cabeza"])
                if tipo == "voto" and vista < rondas_desde.get(acto["ronda"], i):
                    raise Fallo("quien vota no vio la apertura de su ronda")
                if tipo == "firma_acta" and vista < ultima_acta:
                    raise Fallo("quien firma el acta no vio su entrada")
                if tipo in ("asistencia", "retirada", "delegacion"):
                    if acto.get("convocatoria") not in convocatorias:
                        raise Fallo("el acto no apunta a una convocatoria anterior del registro")
                    if vista < convocatorias[acto["convocatoria"]]:
                        raise Fallo("quien firma no vio su convocatoria")
            miembro = censo.get(acto["miembro"])
            if miembro is None:
                raise Fallo("quien firma no está en el censo")
            creds = [c for c in miembro["credenciales"] if c["metodo"] == firma["metodo"]]
            if firma["metodo"] == "webauthn":
                creds = [c for c in creds if c["id"] == firma["credencial"]]
                if not creds:
                    raise Fallo("credencial que no está en el censo")
                verificar_webauthn(acto, firma, creds[0], a["instancia"])
            elif firma["metodo"] == "certificado":
                if not creds:
                    raise Fallo("el miembro no tiene certificado en el censo")
                verificar_certificado(acto, firma, creds[0], ac_pem)
            else:
                raise Fallo(f"método de firma desconocido: {firma['metodo']}")
            if tipo == "voto":
                if not miembro["voto"]:
                    raise Fallo("vota quien no tiene voto")
                if rondas.get(acto["ronda"]) != acto["sha256_texto"]:
                    raise Fallo("el voto no es sobre el texto fijado en su ronda")
                votos_validos[cabezas[i]] = acto
            if tipo == "delegacion":
                if not miembro["voto"]:
                    raise Fallo("delega quien no tiene voto")
                if acto.get("en") not in censo:
                    raise Fallo("delega en quien no está en el censo")
            if tipo == "oposicion":
                oposiciones_validas[cabezas[i]] = i
            if tipo == "convocatoria":
                convocatorias[cabezas[i]] = i
            ok(f"entrada {i} ({tipo}): firma de {acto['miembro']} con {firma['metodo']}")
        except Fallo as ex:
            falla(f"entrada {i} ({tipo}): {ex}")

    # El fin del procedimiento escrito cita oposiciones válidas y anteriores (D23)
    for i, e in enumerate(entradas):
        if e["cabecera"]["tipo"] != "fin_procedimiento_escrito" or e["contenido"] is None:
            continue
        if any(oposiciones_validas.get(ho, i) >= i for ho in e["contenido"]["oposiciones"]):
            falla(f"entrada {i} (fin_procedimiento_escrito): cita una oposición que no es válida o no existe")
        else:
            ok(f"entrada {i} (fin_procedimiento_escrito): {e['contenido']['efecto']}; "
               "cita oposiciones firmadas y anteriores")

    # 6. Recuento del cierre
    for i, e in enumerate(entradas):
        if e["cabecera"]["tipo"] != "cierre" or e["contenido"] is None:
            continue
        cierre = e["contenido"]
        ultimo: dict[str, dict] = {}
        for hv in cierre["votos"]:
            if hv not in votos_validos:
                falla(f"cierre {i}: cuenta un voto que no es válido o no existe")
                continue
            v = votos_validos[hv]
            if v["ronda"] == cierre["ronda"]:
                ultimo[v["miembro"]] = v  # si se permite cambiar el voto, vale el último
        omitidos = [hv for hv, v in votos_validos.items()
                    if v["ronda"] == cierre["ronda"] and cabezas.index(hv) < i and hv not in cierre["votos"]]
        if omitidos:
            falla(f"cierre {i}: deja fuera votos válidos de la ronda")
        recuento = {"a_favor": 0, "en_contra": 0, "abstencion": 0}
        for v in ultimo.values():
            recuento[v["opcion"]] += 1
        if recuento != cierre["recuento"]:
            falla(f"cierre {i}: el recuento no cuadra con los votos firmados")
        else:
            ok(f"cierre {i}: recuento {recuento} (el resultado se recalcula en el nivel 2)")

    # 8. Sellos: el compromiso corresponde a la cabeza de la cadena
    for s in exp["sellos"]:
        n = s["hasta_n"]
        if n >= len(cabezas) or cabezas[n] != s["cabeza"]:
            falla(f"sello {s['fase']}: la cabeza no es la de la entrada {n}")
        elif compromiso_sello(bytes.fromhex(s["nonce"]), s["cabeza"]) != s["compromiso"]:
            falla(f"sello {s['fase']}: el compromiso no corresponde a la cabeza")
        else:
            ok(f"sello {s['fase']}: compromiso de la cabeza en la entrada {n}")
        for p in s["pruebas"]:
            if p["prueba"] is None:
                avisos.append(f"sello {s['fase']}: sin prueba de {p['servicio']} ({p.get('nota', '')})")

    # 7. Acta
    if acta is not None:
        actas = [e for e in entradas if e["cabecera"]["tipo"] == "acta" and e["contenido"]]
        if not actas or actas[-1]["contenido"]["sha256_acta"] != sha256_hex(acta):
            falla("el acta no es la del registro")
        else:
            m = re.search(r"Integridad: registro ([0-9a-f]{64}) · sello ([0-9a-f]{64})", acta.decode())
            sellos = {(s["cabeza"], s["compromiso"]) for s in exp["sellos"]}
            if not m or (m[1], m[2]) not in sellos:
                falla("la línea «Integridad» del acta no corresponde a un sello del registro")
            else:
                ok("acta: coincide con el registro y con el sello del cierre")
        firmas = {e["contenido"]["acto"]["papel"] for e in entradas
                  if e["cabecera"]["tipo"] == "firma_acta" and e["contenido"]
                  and e["contenido"]["acto"]["sha256_acta"] == sha256_hex(acta)}
        ok(f"acta firmada: {', '.join(sorted(firmas)) or 'sin firmas'}")

    if not silencioso:
        for av in avisos:
            print(f"  --  {av}")
        print("RESULTADO:", "MAL" if fallos else "OK (nivel 1; sin comprobar en red las pruebas de sello)")
    return fallos


# ---------------------------------------------------------------------------
# manipular: cada cambio tiene que detectarse
# ---------------------------------------------------------------------------

def manipular(salida: Path | None = None) -> int:
    originales = {v: json.loads((AQUI / f).read_text(encoding="utf-8")) for v, (_, f, _) in VARIANTES.items()}
    actas = {v: (AQUI / a).read_bytes() for v, (_, _, a) in VARIANTES.items()}

    def recomprometer(exp, i):
        e = exp["entradas"][i]
        e["cabecera"]["contenido"] = compromiso_contenido(bytes.fromhex(e["nonce"]), e["contenido"])

    def reencadenar(exp, desde):
        ent = exp["entradas"]
        for j in range(max(desde, 1), len(ent)):
            ent[j]["cabecera"]["anterior"] = hash_entrada(ent[j - 1]["cabecera"])

    def renumerar(exp):
        for j, e in enumerate(exp["entradas"]):
            e["cabecera"]["n"] = j

    def resellar(exp):
        # como si se rehiciera antes de sellar
        for s in exp["sellos"]:
            s["cabeza"] = hash_entrada(exp["entradas"][s["hasta_n"]]["cabecera"])
            s["compromiso"] = compromiso_sello(bytes.fromhex(s["nonce"]), s["cabeza"])

    def truncar(exp, hasta):
        """El asunto va por la entrada `hasta`: quita lo de después y sus sellos."""
        exp["entradas"] = exp["entradas"][:hasta + 1]
        exp["sellos"] = [s for s in exp["sellos"] if s["hasta_n"] <= hasta]

    def idx(exp, tipo, k=0):
        return [i for i, e in enumerate(exp["entradas"]) if e["cabecera"]["tipo"] == tipo][k]

    casos = {}

    def caso(clave, nombre, original="v1"):
        def registrar(f):
            casos[clave] = (nombre, original, f)
            return f
        return registrar

    # Una función de caso devuelve, si hace falta, {"sin_acta": True} y, para los de
    # nivel 2, {"nivel": 2, "primer_fallo": ...}: el script no tiene nivel 2 y el
    # primer fallo lo da el verificador en Rust (crates/registro).

    @caso("voto-cambiado", "cambiar el sentido de un voto sin más")
    def _(exp):
        exp["entradas"][idx(exp, "voto", 2)]["contenido"]["acto"]["opcion"] = "a_favor"

    @caso("voto-passkey-recomprometido", "cambiar un voto con passkey y rehacer su compromiso y la cadena (como haría el administrador)")
    def _(exp):
        i = idx(exp, "voto", 0)
        exp["entradas"][i]["contenido"]["acto"]["opcion"] = "en_contra"
        recomprometer(exp, i)
        reencadenar(exp, i + 1)

    @caso("voto-certificado-recomprometido", "cambiar un voto con certificado y rehacer todo")
    def _(exp):
        i = idx(exp, "voto", 2)
        exp["entradas"][i]["contenido"]["acto"]["fecha"] = fecha(4, horas=6)
        recomprometer(exp, i)
        reencadenar(exp, i + 1)

    @caso("voto-quitado", "quitar un voto del registro")
    def _(exp):
        i = idx(exp, "voto", 2)
        del exp["entradas"][i]
        renumerar(exp)

    @caso("recuento-inflado", "inflar el recuento del cierre y rehacer la cadena")
    def _(exp):
        i = idx(exp, "cierre")
        exp["entradas"][i]["contenido"]["recuento"] = {"a_favor": 3, "en_contra": 0, "abstencion": 0}
        recomprometer(exp, i)
        reencadenar(exp, i + 1)

    @caso("texto-votado-cambiado", "cambiar el texto de la versión votada después de votar")
    def _(exp):
        i = idx(exp, "version_propuesta", 1)
        exp["entradas"][i]["contenido"]["texto"] = TEXTO_V1
        exp["entradas"][i]["contenido"]["sha256_texto"] = sha256_hex(TEXTO_V1.encode())
        recomprometer(exp, i)
        j = idx(exp, "apertura_votacion")
        exp["entradas"][j]["contenido"]["sha256_texto"] = sha256_hex(TEXTO_V1.encode())
        recomprometer(exp, j)
        reencadenar(exp, i + 1)

    @caso("reglas-cambiadas", "cambiar las reglas aplicadas")
    def _(exp):
        exp["reglas"]["yaml"] = exp["reglas"]["yaml"].replace('"1/2"', '"2/3"', 1)

    @caso("comentario-cambiado", "cambiar un comentario leído y rehacer la cadena")
    def _(exp):
        i = idx(exp, "lectura_deliberacion")
        exp["entradas"][i]["contenido"]["elementos"][0]["texto"] += " (cambiado)"
        recomprometer(exp, i)
        reencadenar(exp, i + 1)

    @caso("comentario-cambiado-sin-acta", "con el asunto en curso, sin acta: cambiar un comentario leído y rehacer la cadena y los sellos")
    def _(exp):
        # El asunto va por los votos: todavía no hay cierre, acta ni sus sellos.
        truncar(exp, idx(exp, "cierre") - 1)
        i = idx(exp, "lectura_deliberacion")
        exp["entradas"][i]["contenido"]["elementos"][0]["texto"] += " (cambiado)"
        recomprometer(exp, i)
        reencadenar(exp, i + 1)
        j = idx(exp, "apertura_votacion")
        v = idx(exp, "version_propuesta", 1)
        exp["entradas"][j]["contenido"]["entrada_version"] = hash_entrada(exp["entradas"][v]["cabecera"])
        recomprometer(exp, j)
        reencadenar(exp, j + 1)
        resellar(exp)
        return {"sin_acta": True}

    @caso("v2-asistencia-con-firma-ajena", "en sesión: añadir la asistencia de quien no asistió, con la firma de otro, y rehacer la cadena", "v2")
    def _(exp):
        i = idx(exp, "asistencia", 1)
        falsa = copy.deepcopy(exp["entradas"][i])
        falsa["contenido"]["acto"]["miembro"] = "M3"
        exp["entradas"].insert(i + 1, falsa)
        renumerar(exp)
        recomprometer(exp, i + 1)
        reencadenar(exp, i + 1)

    @caso("v2-quorum-con-un-ausente", "en sesión, sin acta: contar en el quórum a quien no firmó su asistencia", "v2")
    def _(exp):
        i = idx(exp, "cierre")
        truncar(exp, i)
        exp["entradas"][i]["contenido"]["quorum"]["asistentes"] = 3
        recomprometer(exp, i)
        resellar(exp)
        return {"sin_acta": True, "nivel": 2,
                "primer_fallo": f"cierre {i}: nivel 2: según las reglas, el quórum es 2 de 3 y se cumple"}

    @caso("v2-votacion-antes-de-la-hora", "en sesión, sin acta: abrir la votación antes de la hora convocada", "v2")
    def _(exp):
        j = idx(exp, "apertura_votacion")
        truncar(exp, j)
        exp["entradas"][j]["cabecera"]["fecha"] = fecha(4, horas=8)
        resellar(exp)
        return {"sin_acta": True, "nivel": 2,
                "primer_fallo": "nivel 2: plazos: la ronda 1 se abre antes de la hora convocada"}

    @caso("v2-votacion-pese-a-la-oposicion", "abrir la votación por escrito pese a la oposición, sin terminar el procedimiento", "v2")
    def _(exp):
        truncar(exp, idx(exp, "fin_procedimiento_escrito") - 1)
        v = idx(exp, "version_propuesta")
        contenido = {"ronda": 1, "version": "v1", "entrada_version": hash_entrada(exp["entradas"][v]["cabecera"]),
                     "sha256_texto": sha256_hex(TEXTO_V1.encode()), "hasta": fecha(5), "oposiciones_en_plazo": 0}
        n = len(exp["entradas"])
        nonce = bytes_de(f"v2/manipulacion/nonce/entrada/{n}", 32)
        exp["entradas"].append({"cabecera": {
            "organo": "junta_de_prueba", "asunto": "A-1", "n": n, "tipo": "apertura_votacion", "fecha": fecha(3),
            "anterior": hash_entrada(exp["entradas"][-1]["cabecera"]),
            "contenido": compromiso_contenido(nonce, contenido)}, "contenido": contenido, "nonce": nonce.hex()})
        return {"nivel": 2, "sin_acta": True,
                "primer_fallo": "nivel 2: plazos: las oposiciones en plazo (1) llegan al mínimo (1): "
                                "no se puede abrir la votación"}

    errores = 0
    print("Comprobación de los originales:")
    for v, exp in originales.items():
        if comprobar_exportacion(copy.deepcopy(exp), actas[v], silencioso=True):
            print(f"  MAL {VARIANTES[v][1]} no verifica")
            return 1
        print(f"  ok  {VARIANTES[v][1]} verifica")
    print("Manipulaciones (todas tienen que detectarse):")
    indice = []
    if salida is not None:
        salida.mkdir(parents=True, exist_ok=True)
    for k, (clave, (nombre, original, f)) in enumerate(casos.items(), start=1):
        exp = copy.deepcopy(originales[original])
        meta = f(exp) or {}
        sin_acta = meta.get("sin_acta", False)
        nivel = meta.get("nivel", 1)
        fallos = comprobar_exportacion(exp, None if sin_acta else actas[original], silencioso=True)
        if nivel == 1:
            # El primer fallo, sin el detalle de openssl: otra implementación tiene que dar el mismo.
            primero = re.sub(r"^(.*firma con certificado no válida): .*$", r"\1", fallos[0]) if fallos else None
            if fallos:
                print(f"  ok  {nombre}: {fallos[0]}")
            else:
                print(f"  MAL {nombre}: NO se detecta")
                errores += 1
        else:
            # De nivel 2: la integridad está bien, y lo detecta el motor de reglas.
            primero = meta["primer_fallo"]
            if fallos:
                print(f"  MAL {nombre}: el nivel 1 lo detecta ({fallos[0]}); el caso tiene que ser de nivel 2")
                errores += 1
            else:
                print(f"  ok  {nombre}: pasa el nivel 1; nivel 2 (verificador en Rust): {primero}")
        if salida is not None:
            fichero = f"{k:02d}-{clave}.json"
            escribir_json(salida / fichero, exp)
            indice.append({"fichero": fichero, "descripcion": nombre, "original": VARIANTES[original][1],
                           "acta": None if sin_acta else VARIANTES[original][2], "nivel": nivel,
                           "primer_fallo": primero})
    if salida is not None:
        escribir_json(salida / "indice.json", {
            "formato": "votaciones/v1/vectores_manipulacion",
            "nota": "Cada fichero es la exportación «original» manipulada. Un verificador tiene que rechazarlos "
                    "todos, y el primer fallo que da tiene que ser «primer_fallo». Los de nivel 1 los detecta la "
                    "integridad; los de nivel 2, el motor de reglas (el resultado y los plazos), y el script de "
                    "referencia, que solo hace el nivel 1, no los comprueba.",
            "casos": indice,
        })
        print(f"escritos {len(indice)} casos en {salida}")
    print("RESULTADO:", "MAL" if errores else "OK")
    return 1 if errores else 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="orden", required=True)
    g = sub.add_parser("generar")
    g.add_argument("--salida", type=Path, default=AQUI)
    c = sub.add_parser("comprobar")
    c.add_argument("exportacion", type=Path, nargs="?", default=None)
    c.add_argument("--acta", type=Path, default=None)
    m = sub.add_parser("manipular")
    m.add_argument("--salida", type=Path, default=None)
    a = p.parse_args()
    if a.orden == "generar":
        generar(a.salida)
        return 0
    if a.orden == "comprobar":
        if a.exportacion is not None:
            return 1 if comprobar(a.exportacion, a.acta) else 0
        # Sin exportación: los ejemplos, cada uno con su acta.
        mal = False
        for _, fichero, fichero_acta in VARIANTES.values():
            print(f"{fichero}:")
            mal |= bool(comprobar(AQUI / fichero, AQUI / fichero_acta))
        return 1 if mal else 0
    return manipular(a.salida)


if __name__ == "__main__":
    sys.exit(main())
