#!/usr/bin/env python3
"""Ejemplo del registro de un asunto (docs/registro/README.md).

Genera y comprueba la exportación del asunto A-1 en dieciocho variantes, las cuatro
primeras del escenario de referencia (docs/escenarios/acuerdo-de-referencia.md):
- V1: por escrito, sin oposición;
- V2: M2 se opone, el asunto pasa a sesión y se vota en ella (D23);
- V3: por escrito, como V1, con altas y bajas de credenciales (D25, D37): M3 da
  de alta una passkey antes de abrir el asunto, y M1 sustituye la suya con el
  asunto abierto;
- V4: como V3, con cambios de composición (D42) y la rotación de la clave de la
  instancia (D43): entra M4 antes de abrir, M5 sustituye a M2 en la Secretaría
  con el asunto abierto, y la instancia rota su clave;
- V5: un asunto del que solo se da cuenta (`dar_cuenta`, que no se vota), por
  escrito y sin oposición: termina sin votación (D46);
- V6: como V1, y M3 visa el acta porque, con el asunto abierto, el registro del
  órgano le da la Presidencia (D50);
- V7: como V1, y con el asunto abierto el cargo que da fe pasa a la Presidencia (D51);
- V8: como V1, con la passkey de M2 en EdDSA (Ed25519) desde la constitución (D53);
- V9: como V1, con M3 firmando con un certificado ECDSA P-384 (D54);
- V10: como V1, con M3 firmando en CAdES-B (D55);
- V11: como V1, con unas reglas con el voto de bloqueo, y M2 bloquea (D57);
- V12: como V5, con unas reglas que piden el acuse de lectura: M1 y M3 lo firman
  y M2 no (D59);
- V13: como V1, y M2 vota dos veces con unas reglas que no lo permiten (D67);
- V14: como V1, y M3 declara un conflicto de intereses después de votar (D69);
- V15: en una sesión presencial, con dos miembros que entran sin credencial (D68);
- V16: en una sesión presencial, con votos en papel que registra M2 y confirma M1 (D68);
- V17: en sesión, con el voto de M3, que no asiste, firmado por M1, en quien delegó (D71);
- V18: en sesión, con I1, que no es miembro del órgano, como votante invitado (D72).

Cada variante tiene también el registro del órgano (D15): la constitución, con
la clave de la instancia, las altas y bajas de credenciales de V3 y V4, los
cambios de composición de V4 y V6, la rotación de la clave de V4, y el asunto abierto y
cerrado. Y los recibos (D17):
uno, firmado por la instancia con ML-DSA-87, por cada acto firmado del asunto.

Todo es inventado. Las claves, los certificados y los valores secretos salen
de semillas de prueba publicadas aquí, para que el ejemplo se pueda
reproducir byte a byte. NO SON SECRETOS: nunca se usan fuera de este ejemplo.

Uso:
  registro_ejemplo.py generar [--salida DIR]    escribe v1-a1.json a v18-a1.json,
                                                sus actas, sus registros del órgano
                                                (vN-organo.json), sus recibos
                                                (vN-a1-recibos.json) y confianza-de-prueba.json
  registro_ejemplo.py comprobar [EXPORTACION] [--acta FICHERO] [--organo FICHERO]
                                [--recibos FICHERO]
                                                verificador de nivel 1; sin argumentos,
                                                comprueba los dieciocho ejemplos con su acta,
                                                su registro del órgano y sus recibos
  registro_ejemplo.py manipular [--salida DIR]  cambia el ejemplo de varias formas
                                                y comprueba que cada cambio se detecta;
                                                con --salida, escribe cada caso como
                                                vector de test para otras implementaciones

Necesita Python 3.11 o posterior, la biblioteca `cryptography` y el programa
`openssl` (para las firmas con certificado). `generar` y `manipular` necesitan
también `dilithium-py`, que firma los recibos de forma determinista (D32):
`cryptography` no lo hace, y el ejemplo tiene que salir igual byte a byte.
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
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey, MLDSA87PublicKey
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

AQUI = Path(__file__).resolve().parent
REGLAS = AQUI.parent.parent / "modelo-de-reglas" / "ejemplos" / "junta-de-prueba-a.yaml"
REGLAS_CON_INVITADOS = REGLAS.with_name("junta-de-prueba-con-invitados.yaml")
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


# El orden de cada curva y cuántos bytes de la semilla se toman para la clave.
CURVAS = {
    "P-256": (ec.SECP256R1, 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551, 40),
    "P-384": (ec.SECP384R1, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
              56),
    # De P-521 basta una cota por debajo del orden: solo la usa la autoprueba de D54.
    "P-521": (ec.SECP521R1, 2**520, 74),
}


def clave_ec(etiqueta: str, curva: str = "P-256") -> ec.EllipticCurvePrivateKey:
    """Una clave ECDSA determinista: la de una passkey ES256 o, con otra curva, la de un certificado (D54)."""
    tipo, orden, n = CURVAS[curva]
    escalar = int.from_bytes(bytes_de(etiqueta, n), "big") % (orden - 1) + 1
    return ec.derive_private_key(escalar, tipo())


def clave_ed25519(etiqueta: str) -> Ed25519PrivateKey:
    """Una passkey EdDSA (Ed25519, D53): su semilla de 32 bytes sale de la etiqueta."""
    return Ed25519PrivateKey.from_private_bytes(bytes_de(etiqueta, 32))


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
    """Un certificado del ejemplo, firmado con SHA-256. Con una clave ECDSA, la firma es determinista
    (RFC 6979), para que salga igual byte a byte."""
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
    if isinstance(clave_emisor, ec.EllipticCurvePrivateKey):
        return b.sign(clave_emisor, hashes.SHA256(), ecdsa_deterministic=True)
    return b.sign(clave_emisor, hashes.SHA256())


NOMBRE_AC = "AC de prueba (ejemplo, no es real)"
NOMBRE_AC_ECDSA = "AC de prueba ECDSA (ejemplo, no es real)"


def ac_de_prueba() -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    """Autoridad de certificación inventada. Hace de «lista de confianza» del ejemplo."""
    clave = clave_rsa("ac")
    return certificado(NOMBRE_AC, clave, NOMBRE_AC, clave, 1, ca=True), clave


def ac_ecdsa_de_prueba() -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    """La segunda AC inventada, con una clave ECDSA P-256 (D54). Emite el certificado P-384 de M3 en V9."""
    clave = clave_ec("ac-ecdsa")
    return certificado(NOMBRE_AC_ECDSA, clave, NOMBRE_AC_ECDSA, clave, 1, ca=True), clave


def anclas_pem() -> bytes:
    """Las dos AC del ejemplo, en PEM: la «lista de confianza» con la que comprueba `openssl`."""
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (ac_de_prueba()[0], ac_ecdsa_de_prueba()[0]))


# ---------------------------------------------------------------------------
# Firmas de los actos (README, «Actos firmados»)
# ---------------------------------------------------------------------------

ORIGEN = "https://votaciones.example"
RP_ID = "votaciones.example"


def spki(clave) -> str:
    return b64u(clave.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


def firmar_webauthn(acto: dict, clave: ec.EllipticCurvePrivateKey | Ed25519PrivateKey, id_credencial: str,
                    contador: int) -> dict:
    """Construye la aserción que daría un navegador con `challenge = huella del acto`.

    Con ES256, la firma ECDSA en DER; con EdDSA (Ed25519), los 64 bytes de la firma (D53).
    """
    client_data = json.dumps(
        {"type": "webauthn.get", "challenge": b64u(huella_acto(acto)), "origin": ORIGEN, "crossOrigin": False},
        separators=(",", ":"),
    ).encode()
    flags = 0x01 | 0x04  # UP (presencia) y UV (verificación de la persona)
    auth_data = hashlib.sha256(RP_ID.encode()).digest() + bytes([flags]) + contador.to_bytes(4, "big")
    mensaje = auth_data + hashlib.sha256(client_data).digest()
    if isinstance(clave, Ed25519PrivateKey):
        firma = clave.sign(mensaje)
    else:
        firma = clave.sign(mensaje, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    return {
        "metodo": "webauthn",
        "credencial": id_credencial,
        "authenticator_data": b64u(auth_data),
        "client_data_json": b64u(client_data),
        "firma": b64u(firma),
    }


# DER mínimo para la firma CMS con ECDSA, que `cryptography` firmaría con un k aleatorio.
OID_DATA = bytes.fromhex("2a864886f70d010701")
OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")
OID_SHA1 = bytes.fromhex("2b0e03021a")
OID_SHA256 = bytes.fromhex("608648016503040201")
OID_SHA384 = bytes.fromhex("608648016503040202")
OID_RSA = bytes.fromhex("2a864886f70d010101")
OID_SHA256_RSA = bytes.fromhex("2a864886f70d01010b")
OID_SHA384_RSA = bytes.fromhex("2a864886f70d01010c")
OID_ECDSA_SHA256 = bytes.fromhex("2a8648ce3d040302")
OID_ECDSA_SHA384 = bytes.fromhex("2a8648ce3d040303")
OID_SHA512 = bytes.fromhex("608648016503040203")
# Los atributos firmados de CAdES-B (RFC 5652, §11; RFC 5035; D55)
OID_CONTENT_TYPE = bytes.fromhex("2a864886f70d010903")
OID_MESSAGE_DIGEST = bytes.fromhex("2a864886f70d010904")
OID_SIGNING_TIME = bytes.fromhex("2a864886f70d010905")
OID_SIGNING_CERTIFICATE = bytes.fromhex("2a864886f70d010910020c")
OID_SIGNING_CERTIFICATE_V2 = bytes.fromhex("2a864886f70d010910022f")


def der(etiqueta: int, contenido: bytes) -> bytes:
    n = len(contenido)
    largo = bytes([n]) if n < 0x80 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([etiqueta]) + largo + contenido


def der_entero(v: int) -> bytes:
    return der(0x02, v.to_bytes(v.bit_length() // 8 + 1, "big"))


def der_leer(b: bytes) -> list[tuple[int, bytes]]:
    """Los elementos DER seguidos de `b`: (etiqueta, contenido)."""
    elementos, i = [], 0
    while i < len(b):
        etiqueta, n = b[i], b[i + 1]
        i += 2
        if n & 0x80:
            k = n & 0x7F
            n = int.from_bytes(b[i:i + k], "big")
            i += k
        elementos.append((etiqueta, b[i:i + n]))
        i += n
    return elementos


def atributos_cades(contenido: bytes, cert: x509.Certificate, fecha_acto: str,
                     content_type: bytes = OID_DATA, referido: x509.Certificate | None = None,
                     con_sha1: bool = False) -> list[tuple[bytes, bytes]]:
    """Los atributos firmados de una firma CAdES-B (D55): content-type, message-digest (SHA-256),
    signing-time (la fecha del acto, en UTCTime) y signing-certificate-v2, con el resumen SHA-256
    del certificado y sin issuerSerial, como recomienda ETSI EN 319 122-1. Para las manipulaciones,
    `content_type` cambia el tipo, `referido` es el certificado al que apunta y `con_sha1` pone
    signing-certificate (ESS, SHA-1) en lugar del v2."""
    referido = referido or cert
    cert_der = referido.public_bytes(serialization.Encoding.DER)
    cuando = dt.datetime.fromisoformat(fecha_acto.replace("Z", "+00:00"))
    if con_sha1:
        certificado_firmante = (OID_SIGNING_CERTIFICATE,
                                der(0x30, der(0x30, der(0x30, der(0x04, hashlib.sha1(cert_der).digest())))))
    else:
        certificado_firmante = (OID_SIGNING_CERTIFICATE_V2,
                                der(0x30, der(0x30, der(0x30, der(0x04, hashlib.sha256(cert_der).digest())))))
    return [
        (OID_CONTENT_TYPE, der(0x06, content_type)),
        (OID_MESSAGE_DIGEST, der(0x04, hashlib.sha256(contenido).digest())),
        (OID_SIGNING_TIME, der(0x17, cuando.strftime("%y%m%d%H%M%SZ").encode())),
        certificado_firmante,
    ]


def cms_armado(contenido: bytes, cert: x509.Certificate, clave: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
               oid_resumen: bytes | None = None, firma: bytes | None = None,
               atributos: list[tuple[bytes, bytes]] | None = None) -> bytes:
    """CMS separado (RFC 5652) armado en DER, con firma determinista: ECDSA con RFC 6979 (D54),
    SHA-256 con P-256 y SHA-384 con P-384, o RSA PKCS#1 v1.5 con SHA-256. Con `atributos`,
    (OID, valor en DER), la firma va sobre su SET en DER, ordenado (CAdES-B, D55). `oid_resumen`
    y `firma` cambian lo que dicen, para las manipulaciones."""
    if isinstance(clave, rsa.RSAPrivateKey):
        resumen, oid, oid_firma = hashes.SHA256(), OID_SHA256, OID_SHA256_RSA
    elif isinstance(clave.curve, ec.SECP384R1):
        resumen, oid, oid_firma = hashes.SHA384(), OID_SHA384, OID_ECDSA_SHA384
    else:
        resumen, oid, oid_firma = hashes.SHA256(), OID_SHA256, OID_ECDSA_SHA256
    firmados = b""
    if atributos is not None:
        firmados = b"".join(sorted(der(0x30, der(0x06, o) + der(0x31, v)) for o, v in atributos))
    if firma is None:
        datos_firmados = der(0x31, firmados) if atributos is not None else contenido
        if isinstance(clave, rsa.RSAPrivateKey):
            firma = clave.sign(datos_firmados, padding.PKCS1v15(), resumen)
        else:
            firma = clave.sign(datos_firmados, ec.ECDSA(resumen, deterministic_signing=True))
    alg_resumen = der(0x30, der(0x06, oid_resumen or oid))
    firmante = der(0x30, b"".join([
        der_entero(1),
        der(0x30, cert.issuer.public_bytes() + der_entero(cert.serial_number)),
        alg_resumen,
        der(0xA0, firmados) if atributos is not None else b"",
        der(0x30, der(0x06, oid_firma)),
        der(0x04, firma),
    ]))
    datos = der(0x30, b"".join([
        der_entero(1),
        der(0x31, alg_resumen),
        der(0x30, der(0x06, OID_DATA)),
        der(0xA0, cert.public_bytes(serialization.Encoding.DER)),
        der(0x31, firmante),
    ]))
    return der(0x30, der(0x06, OID_SIGNED_DATA) + der(0xA0, datos))


def firmar_certificado(acto: dict, cert: x509.Certificate,
                       clave: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey, cades: bool = False) -> dict:
    """CMS separado sobre JCS(acto). Con `cades`, con los atributos firmados de CAdES-B (V10, D55),
    la que hace la aplicación de firma en producción."""
    if cades:
        atributos = atributos_cades(jcs(acto), cert, acto["fecha"])
        return {"metodo": "certificado", "cms": b64u(cms_armado(jcs(acto), cert, clave, atributos=atributos))}
    if isinstance(clave, ec.EllipticCurvePrivateKey):
        return {"metodo": "certificado", "cms": b64u(cms_armado(jcs(acto), cert, clave))}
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


def instante(texto: str) -> dt.datetime:
    """Una fecha del formato común (RFC 3339 en UTC, sin fracciones)."""
    return dt.datetime.strptime(texto, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


TEXTO_V1 = ("Contratar un servicio de alojamiento web gestionado para la web de la "
            "asociación, por un máximo de 15 euros al mes, durante un año.")
TEXTO_V2 = TEXTO_V1[:-1] + (", con copias de seguridad diarias y servidores en la Unión Europea.")
COMENTARIO_M2 = ("Propongo una enmienda: exigir copias de seguridad diarias y que los "
                 "servidores estén en la Unión Europea.")
# V5: un asunto del que solo se da cuenta (D46)
TITULO_INFORME = "Informe de la Tesorería sobre las cuentas del primer trimestre"
INFORME_V1 = ("La Tesorería informa de que en el primer trimestre la asociación ingresó 420 euros "
              "en cuotas y gastó 95 euros en el dominio y el alojamiento de la web.")
INFORME_V2 = INFORME_V1[:-1] + ". El saldo a 31 de marzo es de 1.210 euros."
COMENTARIO_INFORME = "¿Podéis añadir el saldo a final del trimestre?"


class Material:
    """Las claves, el censo y la AC del ejemplo: los mismos en todas las variantes."""

    def __init__(self) -> None:
        self.ac_cert, self.ac_clave = ac_de_prueba()
        self.ac_ecdsa_cert, self.ac_ecdsa_clave = ac_ecdsa_de_prueba()
        # Las passkeys: la de M1 y la de M2 del censo, las que se dan de alta en V3 (D37)
        # y las de quienes entran en V4 (D42); y las de los votantes invitados de V18 (D72)
        passkeys = ("M1", "M2", "M1-nueva", "M3-passkey", "M4", "M5", "I1", "I1-nueva", "I2")
        self.claves = {m: clave_ec(f"webauthn/{m}") for m in passkeys}
        self.credenciales = {m: b64u(bytes_de(f"credencial/{m}", 16)) for m in passkeys}
        # La passkey EdDSA de M2 en V8 (D53)
        self.claves["M2-ed25519"] = clave_ed25519("webauthn/M2-ed25519")
        self.credenciales["M2-ed25519"] = b64u(bytes_de("credencial/M2-ed25519", 16))
        self.clave_m3 = clave_rsa("certificado/M3")
        self.cert_m3 = certificado("M3 (miembro inventado)", self.clave_m3, NOMBRE_AC, self.ac_clave, 1001, ca=False)
        # El certificado ECDSA P-384 de M3 en V9, de la AC ECDSA (D54)
        self.clave_m3_ecdsa = clave_ec("certificado/M3-p384", "P-384")
        self.cert_m3_ecdsa = certificado("M3 (miembro inventado)", self.clave_m3_ecdsa, NOMBRE_AC_ECDSA,
                                         self.ac_ecdsa_clave, 1002, ca=False)
        # Si M3 firma en CAdES-B, con atributos firmados (V10, D55)
        self.cades = False
        self.reglas_yaml = REGLAS.read_text(encoding="utf-8")
        self.reglas_fichero = REGLAS.name
        # La clave de la instancia (D17, D32). cryptography la saca de la semilla y
        # verifica; dilithium-py firma de forma determinista (`firmar_recibo`).
        # La segunda es la de la rotación de V4 (D43).
        self.semillas_instancia = [bytes_de("instancia/ml-dsa-87", 32), bytes_de("instancia/ml-dsa-87/2", 32)]
        self.claves_instancia = []
        for semilla in self.semillas_instancia:
            publica = MLDSA87PrivateKey.from_seed_bytes(semilla).public_key().public_bytes_raw()
            self.claves_instancia.append({"id": sha256_hex(publica), "alg": "ML-DSA-87", "clave_publica": b64u(publica)})
        self.clave_instancia = self.claves_instancia[0]
        self._privadas_instancia: dict[int, bytes] = {}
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

    def firmar(self, acto: dict, m: str, contadores: dict[str, int], con: str | None = None) -> dict:
        """La firma de `m` sobre el acto: passkey (M1 y M2) o certificado (M3).

        `con` es otra passkey de `m`, de las que se dan de alta en V3.
        """
        if con is None and m == "M3":
            return firmar_certificado(acto, self.cert_m3, self.clave_m3, cades=self.cades)
        k = con or m
        contadores[k] = contadores.get(k, 0) + 1
        return firmar_webauthn(acto, self.claves[k], self.credenciales[k], contadores[k])

    def passkey(self, nombre: str) -> dict:
        """La credencial pública de una passkey, como va en la composición y en un alta."""
        alg = "EdDSA" if isinstance(self.claves[nombre], Ed25519PrivateKey) else "ES256"
        return {"metodo": "webauthn", "id": self.credenciales[nombre], "alg": alg,
                "clave_publica": spki(self.claves[nombre])}

    def con_ed25519(self, miembro: str) -> Material:
        """El mismo material, con la passkey EdDSA de `miembro` en lugar de la ES256 (V8, D53)."""
        otro = copy.copy(self)
        otro.claves = {**self.claves, miembro: self.claves[f"{miembro}-ed25519"]}
        otro.credenciales = {**self.credenciales, miembro: self.credenciales[f"{miembro}-ed25519"]}
        otro.censo = [{**m, "credenciales": [otro.passkey(miembro)]} if m["miembro"] == miembro else m
                      for m in self.censo]
        return otro

    def con_certificado_ecdsa(self) -> Material:
        """El mismo material, con el certificado ECDSA P-384 de M3 en lugar del RSA (V9, D54)."""
        otro = copy.copy(self)
        otro.cert_m3, otro.clave_m3 = self.cert_m3_ecdsa, self.clave_m3_ecdsa
        cred = {"metodo": "certificado", "certificado": b64u(otro.cert_m3.public_bytes(serialization.Encoding.DER))}
        otro.censo = [{**m, "credenciales": [cred]} if m["miembro"] == "M3" else m for m in self.censo]
        return otro

    def con_cades(self) -> Material:
        """El mismo material, con M3 firmando en CAdES-B, con atributos firmados (V10, D55)."""
        otro = copy.copy(self)
        otro.cades = True
        return otro

    def con_bloqueo(self) -> Material:
        """El mismo material, con unas reglas que admiten el bloqueo y lo cuentan como en contra (V11, D57).

        Salen de las de siempre: el bloqueo en `voto.opciones` y `bloqueo_cuenta_como`.
        """
        otro = copy.copy(self)
        sin = "  opciones: [a_favor, en_contra, abstencion]\n"
        assert self.reglas_yaml.count(sin) == 1
        otro.reglas_yaml = (
            f"# Variante de {REGLAS.name} con el voto de bloqueo (D57), que saca registro_ejemplo.py.\n"
            + self.reglas_yaml.replace(sin, "  opciones: [a_favor, en_contra, abstencion, bloqueo]\n"
                                            "  bloqueo_cuenta_como: en_contra\n"))
        otro.reglas_fichero = REGLAS.name.replace(".yaml", "-con-bloqueo.yaml")
        return otro

    def con_acuse(self) -> Material:
        """El mismo material, con unas reglas que piden el acuse de lectura en `dar_cuenta` (V12, D59)."""
        otro = copy.copy(self)
        sin = "  dar_cuenta: { se_vota: false }\n"
        assert self.reglas_yaml.count(sin) == 1
        otro.reglas_yaml = (
            f"# Variante de {REGLAS.name} con el acuse de lectura (D59), que saca registro_ejemplo.py.\n"
            + self.reglas_yaml.replace(sin, "  dar_cuenta: { se_vota: false, acuse: true }\n"))
        otro.reglas_fichero = REGLAS.name.replace(".yaml", "-con-acuse.yaml")
        return otro

    def con_cambio_de_voto(self) -> Material:
        """El mismo material, con unas reglas que permiten cambiar el voto hasta el cierre (D67)."""
        otro = copy.copy(self)
        sin = "  se_puede_cambiar_hasta_el_cierre: false\n"
        assert self.reglas_yaml.count(sin) == 1
        otro.reglas_yaml = (
            f"# Variante de {REGLAS.name} con el cambio de voto (R7), que saca registro_ejemplo.py.\n"
            + self.reglas_yaml.replace(sin, "  se_puede_cambiar_hasta_el_cierre: true\n"))
        otro.reglas_fichero = REGLAS.name.replace(".yaml", "-con-cambio-de-voto.yaml")
        return otro

    def con_conflicto_que_deja_votar(self) -> Material:
        """El mismo material, con unas reglas en las que un conflicto excluye de deliberar y no de votar (D69)."""
        otro = copy.copy(self)
        sin = "  excluye_de: [deliberacion, votacion]\n"
        assert self.reglas_yaml.count(sin) == 1
        otro.reglas_yaml = (
            f"# Variante de {REGLAS.name} en la que quien declara un conflicto vota (R5), que saca registro_ejemplo.py.\n"
            + self.reglas_yaml.replace(sin, "  excluye_de: [deliberacion]\n"))
        otro.reglas_fichero = REGLAS.name.replace(".yaml", "-con-conflicto-que-deja-votar.yaml")
        return otro

    def con_votos_fuera(self) -> Material:
        """El mismo material, con unas reglas que admiten votos fuera de la plataforma (D68) y M4 sin credencial.

        El órgano se reúne también en persona. M4 está en la composición desde la
        constitución, con `"credenciales": []`.
        """
        otro = copy.copy(self)
        yaml = self.reglas_yaml
        for sin, con in (
                ("cargos: [presidencia, secretaria, tesoreria]\n",
                 "cargos: [presidencia, secretaria, tesoreria, vocalia]\n"),
                ("  sesion: [telematica]\n", "  sesion: [presencial, telematica, mixta]\n"),
                ("  se_puede_cambiar_hasta_el_cierre: false\n",
                 "  se_puede_cambiar_hasta_el_cierre: false\n"
                 "  fuera_de_la_plataforma:\n"
                 "    medios: [papel, mano_alzada]\n"
                 "    registra: { cargo: secretaria }\n"
                 "    confirma: { cargo: presidencia }\n")):
            assert yaml.count(sin) == 1
            yaml = yaml.replace(sin, con)
        otro.reglas_yaml = (
            f"# Variante de {REGLAS.name} con votos fuera de la plataforma (D68), que saca registro_ejemplo.py.\n" + yaml)
        otro.reglas_fichero = REGLAS.name.replace(".yaml", "-con-votos-fuera.yaml")
        otro.censo = [*self.censo, {"miembro": "M4", "cargo": "vocalia", "voto": True, "credenciales": []}]
        return otro

    def con_delegacion(self, maximo: int = 1, *, cambio_de_voto: bool = False) -> Material:
        """El mismo material, con unas reglas que admiten delegar el voto (R8, D71).

        Sirve también sobre `con_votos_fuera`, para tener las dos opciones a la vez.
        """
        otro = copy.copy(self)
        sin = "delegacion:\n  permitida: false\n"
        assert self.reglas_yaml.count(sin) == 1
        yaml = self.reglas_yaml.replace(
            sin, "delegacion:\n  permitida: true\n  en: miembros_con_voto\n"
                 f"  maximo_por_persona: {maximo}\n  constancia: firma_electronica\n  alcance: por_reunion\n")
        if cambio_de_voto:
            yaml = yaml.replace("  se_puede_cambiar_hasta_el_cierre: false\n",
                                "  se_puede_cambiar_hasta_el_cierre: true\n")
        otro.reglas_yaml = (
            f"# Variante de {REGLAS.name} con la delegación de voto (R8), que saca registro_ejemplo.py.\n" + yaml)
        otro.reglas_fichero = REGLAS.name.replace(".yaml", "-con-delegacion.yaml")
        return otro

    def con_invitados(self, *cambios: tuple[str, str]) -> Material:
        """El mismo material, con las reglas de ejemplo que admiten votantes invitados (D72).

        `cambios` son pares de textos, el que está en las reglas y el que lo sustituye, para una manipulación.
        """
        otro = copy.copy(self)
        otro.reglas_yaml = REGLAS_CON_INVITADOS.read_text(encoding="utf-8")
        otro.reglas_fichero = REGLAS_CON_INVITADOS.name
        for sin, con in cambios:
            assert otro.reglas_yaml.count(sin) == 1
            otro.reglas_yaml = otro.reglas_yaml.replace(sin, con)
        return otro

    def firmar_recibo(self, recibo: dict, clave: int = 0) -> dict:
        """El recibo firmado por la instancia: ML-DSA-87 puro, contexto vacío, sobre JCS(recibo).

        `clave` es cuál de las claves de la instancia firma: la primera, o la de la rotación de V4.
        """
        from dilithium_py.ml_dsa import ML_DSA_87  # solo para generar el ejemplo (D32)

        publica = de_b64u(self.claves_instancia[clave]["clave_publica"])
        if clave not in self._privadas_instancia:
            pk, self._privadas_instancia[clave] = ML_DSA_87.key_derive(self.semillas_instancia[clave])
            if pk != publica:
                raise RuntimeError("dilithium-py y cryptography no dan la misma clave desde la semilla")
        firma = ML_DSA_87.sign(self._privadas_instancia[clave], jcs(recibo), deterministic=True)
        MLDSA87PublicKey.from_public_bytes(publica).verify(firma, jcs(recibo))  # cryptography la verifica
        return {"recibo": recibo, "firma": b64u(firma)}

    def censo_con_credencial_colada(self) -> list[dict]:
        """El censo con una passkey de M2 que el registro del órgano no tiene (para una manipulación)."""
        censo = copy.deepcopy(self.censo)
        colada = clave_ec("webauthn/colada")
        censo[1]["credenciales"].append({"metodo": "webauthn", "id": b64u(bytes_de("credencial/colada", 16)),
                                         "alg": "ES256", "clave_publica": spki(colada)})
        return censo


class Organo:
    """El registro del órgano (D15) mientras se construye.

    Tiene la constitución, firmada por todos los miembros y con la clave de la
    instancia, las altas y bajas de credenciales (D37), los cambios de
    composición (D42), la rotación de la clave de la instancia (D43) y una
    entrada por cada asunto que se abre y que se cierra. Se sella cada entrada.
    """

    def __init__(self, mat: Material, prefijo: str = "") -> None:
        self.mat = mat
        self.prefijo = prefijo
        self.contadores = {"M1": 0, "M2": 0}
        self.entradas: list[dict] = []
        self.sellos: list[dict] = []
        # Los miembros, en orden, y las credenciales activas de cada uno (D37, D42)
        self.miembros = [dict(m) for m in mat.censo]
        self.activas = {m["miembro"]: list(m["credenciales"]) for m in mat.censo}

    def anadir(self, tipo: str, cuando: str, contenido: dict) -> None:
        n = len(self.entradas)
        nonce = bytes_de(f"{self.prefijo}organo/nonce/entrada/{n}", 32)
        cabecera = {
            "organo": "junta_de_prueba", "asunto": None, "n": n, "tipo": tipo, "fecha": cuando,
            "anterior": hash_entrada(self.entradas[-1]["cabecera"]) if self.entradas else None,
            "contenido": compromiso_contenido(nonce, contenido),
        }
        self.entradas.append({"cabecera": cabecera, "contenido": contenido, "nonce": nonce.hex()})
        # Se sella cada entrada (D15)
        cabeza = hash_entrada(cabecera)
        nonce_sello = bytes_de(f"{self.prefijo}organo/nonce/sello/{n}", 32)
        self.sellos.append({
            "fase": tipo, "fecha": desplazar(cuando, minutos=1), "hasta_n": n, "cabeza": cabeza,
            "nonce": nonce_sello.hex(), "compromiso": compromiso_sello(nonce_sello, cabeza),
            "pruebas": [{"servicio": "opentimestamps", "prueba": None,
                         "nota": "no sellado en el ejemplo: no se envía nada a servicios públicos"}],
        })

    def posicion(self) -> dict:
        """La posición del registro que cita la apertura de un asunto: número y cabeza."""
        return {"n": len(self.entradas) - 1, "cabeza": hash_entrada(self.entradas[-1]["cabecera"])}

    def constituir(self, cuando: str, firma_ademas: str | None = None) -> None:
        """La constitución, firmada por cada miembro que tiene credencial (D16, D68).

        `firma_ademas` es un miembro sin credencial que la firma también, para una manipulación.
        """
        acto = {"formato": ETIQUETA_ACTO, "organo": "junta_de_prueba", "asunto": None, "tipo": "constitucion",
                "fecha": cuando, "instancia": {"origen": ORIGEN, "rp_id": RP_ID}, "composicion": self.mat.censo,
                "clave_instancia": self.mat.clave_instancia}
        firmas = [{"miembro": m["miembro"], "firma": self.mat.firmar(acto, m["miembro"], self.contadores)}
                  for m in self.mat.censo if m["credenciales"] or m["miembro"] == firma_ademas]
        self.anadir("constitucion", cuando, {"acto": acto, "firmas": firmas})

    def composicion(self) -> list[dict]:
        """El estado del registro: la composición con las credenciales activas (D37)."""
        return [{**m, "credenciales": list(self.activas[m["miembro"]])} for m in self.miembros]

    def alta(self, miembro: str, passkey: str, da_fe: str, cuando: str) -> dict:
        """El alta de una passkey de `miembro`: la firman ella y `da_fe` (D16, D37). Devuelve el contenido."""
        credencial = self.mat.passkey(passkey)
        acto = {"formato": ETIQUETA_ACTO, "organo": "junta_de_prueba", "asunto": None, "tipo": "alta_credencial",
                "cabeza": hash_entrada(self.entradas[-1]["cabecera"]), "miembro": miembro,
                "credencial": credencial, "fecha": cuando}
        firmas = [{"miembro": miembro, "firma": self.mat.firmar(acto, miembro, self.contadores, con=passkey)},
                  {"miembro": da_fe, "firma": self.mat.firmar(acto, da_fe, self.contadores)}]
        contenido = {"acto": acto, "firmas": firmas}
        self.anadir("alta_credencial", cuando, contenido)
        if miembro in self.activas:
            self.activas[miembro].append(credencial)
        return contenido

    def baja(self, miembro: str, passkey: str, motivo: str, firmante: str, con: str | None, cuando: str) -> dict:
        """La baja de una passkey de `miembro`, firmada por `firmante` (D37). Devuelve el contenido."""
        credencial = self.mat.passkey(passkey)
        acto = {"formato": ETIQUETA_ACTO, "organo": "junta_de_prueba", "asunto": None, "tipo": "baja_credencial",
                "cabeza": hash_entrada(self.entradas[-1]["cabecera"]), "miembro": miembro,
                "credencial": credencial, "motivo": motivo, "fecha": cuando}
        contenido = {"acto": acto, "firmas": [
            {"miembro": firmante, "firma": self.mat.firmar(acto, firmante, self.contadores, con=con)}]}
        self.anadir("baja_credencial", cuando, contenido)
        # De quien ya no está (D75), el estado del registro no cambia
        if miembro in self.activas:
            self.activas[miembro] = [c for c in self.activas[miembro] if c != credencial]
        return contenido

    def cambiar(self, cambios: list[dict], da_fe: str, cuando: str, firma_de_quien_entra: bool = True) -> dict:
        """Un cambio de composición (D42): lo firman quien entra, con su passkey, y `da_fe`.

        Quien entra sin `credencial` no firma (D68).
        Un cambio `{"da_fe", "antes"}` cambia el cargo que da fe (D51), sin tocar a
        ningún miembro. `firma_de_quien_entra` en falso quita la firma de quien
        entra, para una manipulación.
        """
        acto = {"formato": ETIQUETA_ACTO, "organo": "junta_de_prueba", "asunto": None, "tipo": "composicion",
                "cabeza": hash_entrada(self.entradas[-1]["cabecera"]), "cambios": cambios, "fecha": cuando}
        firmas = [{"miembro": c["entra"], "firma": self.mat.firmar(acto, c["entra"], self.contadores)}
                  for c in cambios if "credencial" in c and firma_de_quien_entra]
        firmas.append({"miembro": da_fe, "firma": self.mat.firmar(acto, da_fe, self.contadores)})
        contenido = {"acto": acto, "firmas": firmas}
        self.anadir("composicion", cuando, contenido)
        for c in cambios:
            if "entra" in c:
                credenciales = [c["credencial"]] if "credencial" in c else []
                self.miembros.append({"miembro": c["entra"], "cargo": c["cargo"], "voto": c["voto"],
                                      "credenciales": credenciales})
                self.activas[c["entra"]] = list(credenciales)
            elif "sale" in c:
                self.miembros = [m for m in self.miembros if m["miembro"] != c["sale"]]
                del self.activas[c["sale"]]
            elif "cambia" in c:
                m = next(m for m in self.miembros if m["miembro"] == c["cambia"])
                m["cargo"], m["voto"] = c["cargo"], c["voto"]
        return contenido

    def invitar(self, cambios: list[dict], da_fe: str, cuando: str, firman: tuple | None = None,
                con: dict[str, str] | None = None, **campos) -> dict:
        """Las invitaciones y sus retiradas (D72): las firman cada invitado, con su passkey, y `da_fe`.

        Los invitados no entran en la composición; sus credenciales, sí en `activas`. Para las manipulaciones,
        `firman` son quienes firman en lugar de los invitados; `con`, la passkey de cada uno; y `campos`, los del acto.
        """
        acto = {"formato": ETIQUETA_ACTO, "organo": "junta_de_prueba", "asunto": None, "tipo": "invitados",
                "cabeza": hash_entrada(self.entradas[-1]["cabecera"]), "cambios": cambios, "fecha": cuando, **campos}
        if firman is None:
            firman = tuple(c["invita"] for c in cambios if "invita" in c)
        contenido = {"acto": acto, "firmas": [
            {"miembro": m, "firma": self.mat.firmar(acto, m, self.contadores, con=(con or {}).get(m))}
            for m in (*firman, da_fe)]}
        self.anadir("invitados", cuando, contenido)
        for c in cambios:
            if "invita" in c:
                self.activas[c["invita"]] = [c["credencial"]]
            elif "retira" in c and not any(m["miembro"] == c["retira"] for m in self.miembros):
                self.activas.pop(c["retira"], None)
        return contenido

    def invitacion(self, miembro: str, passkey: str | None = None) -> dict:
        return {"invita": miembro, "credencial": self.mat.passkey(passkey or miembro)}

    def invitados(self, *quienes: str) -> list[dict]:
        """Los votantes invitados de una apertura, tal como están ahora en el registro (D72).

        Quien no está va con su primera passkey, para una manipulación.
        """
        return [{"miembro": m, "credenciales": list(self.activas.get(m) or [self.mat.passkey(m)])} for m in quienes]

    def rotar_clave(self, clave: dict, motivo: str, firmante: str, cuando: str) -> None:
        """La rotación de la clave de la instancia (D43), firmada por `firmante`."""
        acto = {"formato": ETIQUETA_ACTO, "organo": "junta_de_prueba", "asunto": None, "tipo": "clave_instancia",
                "cabeza": hash_entrada(self.entradas[-1]["cabecera"]), "clave_instancia": clave,
                "motivo": motivo, "fecha": cuando}
        self.anadir("clave_instancia", cuando, {"acto": acto, "firmas": [
            {"miembro": firmante, "firma": self.mat.firmar(acto, firmante, self.contadores)}]})

    def asunto_abierto(self, asunto: str, h_apertura: str, cuando: str) -> None:
        numero = 1 + sum(1 for e in self.entradas if e["cabecera"]["tipo"] == "asunto_abierto")
        self.anadir("asunto_abierto", cuando, {"asunto": asunto, "numero": numero, "apertura": h_apertura})

    def asunto_cerrado(self, asunto: str, cabeza: str, cuando: str) -> None:
        self.anadir("asunto_cerrado", cuando, {"asunto": asunto, "cabeza": cabeza})

    def exportacion(self) -> dict:
        return {
            "formato": "votaciones/v1/exportacion_organo",
            "nota": "Ejemplo con datos inventados. Claves y valores secretos derivados de semillas publicadas: no son secretos.",
            "organo": "junta_de_prueba",
            "entradas": self.entradas,
            "sellos": self.sellos,
        }


class Asunto:
    """El registro de un asunto mientras se construye.

    `prefijo` separa los nonces de cada variante. La V1 no lleva prefijo.
    """

    def __init__(self, mat: Material, prefijo: str = "") -> None:
        self.mat = mat
        self.prefijo = prefijo
        self.contadores = {"M1": 0, "M2": 0}
        self.entradas: list[dict] = []
        self.sellos: list[dict] = []
        self.base = {"formato": ETIQUETA_ACTO, "organo": "junta_de_prueba", "asunto": "A-1"}
        self.h_apertura = ""
        self.recibos: list[dict] = []
        # La passkey con la que firma cada miembro, si no es la del censo (V3)
        self.con: dict[str, str] = {}
        # La clave de la instancia con la que se firman los recibos: cambia con la rotación (V4, D43)
        self.clave = 0

    def firmar(self, acto: dict) -> dict:
        return self.mat.firmar(acto, acto["miembro"], self.contadores, con=self.con.get(acto["miembro"]))

    def credencial(self, contenido_organo: dict, posicion: dict, cuando: str) -> None:
        """La copia de un alta o una baja del registro del órgano, con su posición (D25, D37)."""
        self.anadir("credencial", cuando, {"registro_organo": posicion, **copy.deepcopy(contenido_organo)})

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

    def recibir(self, acto: dict) -> None:
        """El recibo que da la instancia al aceptar el acto de la última entrada (D17), un segundo después."""
        cabecera = self.entradas[-1]["cabecera"]
        self.recibos.append(self.mat.firmar_recibo({
            "formato": "votaciones/v1/recibo", "organo": "junta_de_prueba", "asunto": "A-1",
            "n": cabecera["n"], "cabeza": hash_entrada(cabecera), "huella_acto": huella_acto(acto).hex(),
            "fecha": desplazar(cabecera["fecha"], segundos=1),
            "clave": self.mat.claves_instancia[self.clave]["id"]}, self.clave))

    def acto(self, tipo: str, cuando: str, campos: dict) -> str:
        """Un acto firmado por `campos["miembro"]`, que vio la cabeza actual.

        Los campos van en el orden en que se dan (el JSON del ejemplo lo conserva).
        """
        acto = {**self.base, "tipo": tipo, "apertura": self.h_apertura, "cabeza": self.cabeza(),
                **campos, "fecha": cuando}
        h_entrada = self.anadir(tipo, cuando, {"acto": acto, "firma": self.firmar(acto)})
        self.recibir(acto)
        return h_entrada

    def registrado(self, cuando: str, campos: dict, firman: tuple = ("M2", "M1"), altera=None) -> str:
        """Lo que registra y confirma en la sesión quien firma por otros (D68): un acto con dos firmas y un recibo.

        `altera` cambia el contenido ya firmado, para una manipulación.
        """
        acto = {**self.base, "tipo": "registrado_en_sesion", "apertura": self.h_apertura, "cabeza": self.cabeza(),
                **campos, "fecha": cuando}
        contenido = {"acto": acto, "firmas": [
            {"miembro": m, "firma": self.mat.firmar(acto, m, self.contadores, con=self.con.get(m))} for m in firman]}
        if altera is not None:
            altera(contenido)
        h_entrada = self.anadir("registrado_en_sesion", cuando, contenido)
        self.recibir(acto)
        return h_entrada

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

    def abrir(self, cuando: str, registro_organo: dict, censo: list[dict] | None = None, **campos) -> None:
        """La apertura, firmada por quien abre (M1), en una posición del registro del órgano."""
        acto = {**self.base, "tipo": "apertura", "miembro": "M1", "fecha": cuando,
                "asunto_detalle": {"tipo_de_asunto": "acuerdo",
                                   "titulo": "Contratar un servicio de alojamiento para la web de la asociación"},
                **campos,
                "reglas": {"fichero": self.mat.reglas_fichero, "sha256": sha256_hex(self.mat.reglas_yaml.encode()),
                           "version_esquema": 1},
                "instancia": {"origen": ORIGEN, "rp_id": RP_ID},
                "deliberacion": {"herramienta": "loomio", "hilo": "threads/41"},
                "registro_organo": registro_organo,
                "censo": self.mat.censo if censo is None else censo}
        self.h_apertura = self.anadir("apertura", cuando, {"acto": acto, "firma": self.firmar(acto)})
        self.recibir(acto)

    def version(self, version: str, texto: str, cuando: str) -> str:
        """Una versión de la propuesta que la capa lee de la deliberación (D10)."""
        return self.anadir("version_propuesta", cuando, {
            "version": version, "texto": texto, "sha256_texto": sha256_hex(texto.encode()),
            "origen": {"herramienta": "loomio", "recurso": "polls/7", "leido": cuando}})

    def cerrar_con_acta(self, cierre: dict, cuando: str, plantilla: str,
                        firmas_acta: tuple = (("M2", "levanta", 2), ("M1", "visa", 3)), **datos_acta) -> str:
        """El cierre, el acta y sus dos firmas: la levanta M2 y la visa M1. Devuelve el acta.

        Una firma de `firmas_acta` puede llevar un cuarto elemento: la posición del
        registro del órgano que cita (D50).
        """
        self.anadir("cierre", cuando, cierre)
        sello_cierre = self.sellar("cierre", desplazar(cuando, minutos=1))
        acta = plantilla.format(cabeza=sello_cierre["cabeza"], compromiso=sello_cierre["compromiso"], **datos_acta)
        sha_acta = sha256_hex(acta.encode())
        self.anadir("acta", desplazar(cuando, horas=1), {"sha256_acta": sha_acta, "cierre_cabeza": sello_cierre["cabeza"]})
        for m, papel, horas, *cita in firmas_acta:
            self.acto("firma_acta", desplazar(cuando, horas=horas),
                      {"sha256_acta": sha_acta, "papel": papel, "miembro": m,
                       **({"registro_organo": cita[0]} if cita else {})})
        self.sellar("acta_visada", desplazar(cuando, horas=3, minutos=1))
        return acta

    def terminar_sin_votacion(self, h_version: str, version: str, texto: str, cuando: str, plantilla: str,
                              **datos_acta) -> str:
        """El fin sin votación de un asunto que no se vota (D46), el acta y sus dos firmas. Devuelve el acta."""
        self.anadir("fin_sin_votacion", cuando, {
            "version": version, "entrada_version": h_version, "sha256_texto": sha256_hex(texto.encode())})
        sello_fin = self.sellar("fin_sin_votacion", desplazar(cuando, minutos=1))
        acta = plantilla.format(cabeza=sello_fin["cabeza"], compromiso=sello_fin["compromiso"], **datos_acta)
        sha_acta = sha256_hex(acta.encode())
        self.anadir("acta", desplazar(cuando, horas=1), {"sha256_acta": sha_acta, "cierre_cabeza": sello_fin["cabeza"]})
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
            "reglas": {"fichero": self.mat.reglas_fichero, "yaml": self.mat.reglas_yaml},
            "entradas": self.entradas,
            "sellos": self.sellos,
        }

    def exportacion_recibos(self) -> dict:
        """Los recibos de todos los actos firmados del asunto, juntos (cada miembro guarda los suyos)."""
        return {
            "formato": "votaciones/v1/recibos",
            "nota": "Ejemplo con datos inventados. La clave de la instancia sale de una semilla publicada: no es secreta.",
            "organo": "junta_de_prueba", "asunto": "A-1",
            "recibos": self.recibos,
        }


def desplazar(fecha_rfc: str, horas: int = 0, minutos: int = 0, segundos: int = 0) -> str:
    f = instante(fecha_rfc)
    return (f + dt.timedelta(hours=horas, minutes=minutos, seconds=segundos)).strftime("%Y-%m-%dT%H:%M:%SZ")


def constituido(mat: Material, prefijo: str = "") -> Organo:
    """El registro del órgano con su constitución, el día antes de abrir el asunto."""
    o = Organo(mat, prefijo)
    o.constituir(fecha(-1))
    return o


V1_VOTOS = (("M1", "a_favor"), ("M2", "a_favor"), ("M3", "en_contra"))
V1_CIERRE = {"recuento": {"a_favor": 2, "en_contra": 1, "abstencion": 0},
             "quorum": {"base": 3, "asistentes": 3, "cumple": True},
             "mayoria": {"cumple": True},
             "resultado": "adoptado"}


def variante_v1(mat: Material, censo: list[dict] | None = None,
                registro_organo: dict | None = None, tipo_de_asunto: str = "acuerdo",
                firmas_acta: tuple | None = None, prefijo: str = "",
                votos_de: tuple = V1_VOTOS, cierre: dict | None = None,
                plantilla: str | None = None, voto_repetido: tuple | None = None,
                conflicto: str | None = None) -> tuple[dict, str, dict, dict]:
    """V1: sin oposición, por escrito; el acuerdo se adopta.

    `censo`, `registro_organo` y `tipo_de_asunto` cambian lo que cita la apertura, y `firmas_acta` quién firma el
    acta y con qué papel, para las manipulaciones. `prefijo` separa los nonces de otra variante que sigue a V1 (V8).
    `votos_de` (miembro y opción, en el orden de V1), `cierre` (sin la ronda ni los votos) y `plantilla` (la del
    acta) cambian la votación (V11). `voto_repetido` (miembro y opción) es otro voto de quien ya votó, después de
    los tres (V13). `conflicto` es el miembro que declara un conflicto de intereses después de votar (V14).
    """
    o = constituido(mat, prefijo)
    a = Asunto(mat, prefijo)
    # 0. Apertura, en la posición del registro del órgano después de su constitución
    detalle = {} if tipo_de_asunto == "acuerdo" else {"asunto_detalle": {
        "tipo_de_asunto": tipo_de_asunto,
        "titulo": "Contratar un servicio de alojamiento para la web de la asociación"}}
    a.abrir(fecha(0), registro_organo or o.posicion(), censo, **detalle, modalidad="procedimiento_escrito",
            calendario={"deliberacion_hasta": fecha(3), "votacion_hasta": fecha(5)})
    a.sellar("apertura", fecha(0, minutos=1))
    o.asunto_abierto("A-1", a.h_apertura, fecha(0, minutos=2))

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
             for (m, opcion), cuando in zip(votos_de, (fecha(3, horas=2), fecha(4, horas=1), fecha(4, horas=5)),
                                           strict=True)]
    if voto_repetido is not None:
        m, opcion = voto_repetido
        votos.append(a.acto("voto", fecha(4, horas=7), {"ronda": 1, "sha256_texto": sha256_hex(TEXTO_V2.encode()),
                                                        "miembro": m, "opcion": opcion}))
    if conflicto is not None:
        a.acto("conflicto", fecha(4, horas=7), {"miembro": conflicto})

    # 8-11. Cierre (el resultado se recalcula en el nivel 2), acta y sus firmas
    acta = a.cerrar_con_acta({
        "ronda": 1, "votos": votos, **(V1_CIERRE if cierre is None else cierre)},
        fecha(5), ACTA_PLANTILLA if plantilla is None else plantilla,
        ultimo_voto=fecha(4, horas=5 if conflicto is None else 1),
        **({} if firmas_acta is None else {"firmas_acta": firmas_acta}))
    o.asunto_cerrado("A-1", a.sellos[-1]["cabeza"], desplazar(a.sellos[-1]["fecha"], minutos=1))
    return a.exportacion(), acta, o.exportacion(), a.exportacion_recibos()


def variante_v2(mat: Material) -> tuple[dict, str, dict, dict]:
    """V2: M2 se opone, el asunto pasa a sesión y se adopta en ella. M3 no asiste."""
    o = constituido(mat, prefijo="v2/")
    a = Asunto(mat, prefijo="v2/")
    # 0-1. Apertura por escrito y la propuesta
    a.abrir(fecha(0), o.posicion(), modalidad="procedimiento_escrito",
            calendario={"deliberacion_hasta": fecha(3), "votacion_hasta": fecha(5)})
    a.sellar("apertura", fecha(0, minutos=1))
    o.asunto_abierto("A-1", a.h_apertura, fecha(0, minutos=2))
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
    o.asunto_cerrado("A-1", a.sellos[-1]["cabeza"], desplazar(a.sellos[-1]["fecha"], minutos=1))
    return a.exportacion(), acta, o.exportacion(), a.exportacion_recibos()


def variante_v3(mat: Material, da_fe_del_alta: str = "M2", copiar_baja: bool = True,
                voto_m1_con_la_original: bool = False) -> tuple[dict, str, dict, dict]:
    """V3: como V1, con altas y bajas de credenciales (D25, D37).

    M3, que firma con certificado, da de alta una passkey antes de abrir el
    asunto, y el censo ya la lleva. Con el asunto abierto, M1 da de alta una
    passkey nueva y da de baja la suya, firmando la baja con la nueva: cada una
    se copia al asunto. M1 vota y visa el acta con la nueva, y M3 vota con su
    passkey. Los parámetros cambian lo que hace el servidor, para las
    manipulaciones.
    """
    o = constituido(mat, prefijo="v3/")
    # La Secretaría (M2, el cargo de credenciales.da_fe en las reglas) da fe del alta
    o.alta("M3", "M3-passkey", "M2", fecha(-1, horas=2))
    a = Asunto(mat, prefijo="v3/")
    a.con["M3"] = "M3-passkey"
    # 0. Apertura: el censo es el estado del registro del órgano, con la passkey de M3
    a.abrir(fecha(0), o.posicion(), o.composicion(), modalidad="procedimiento_escrito",
            calendario={"deliberacion_hasta": fecha(3), "votacion_hasta": fecha(5)})
    a.sellar("apertura", fecha(0, minutos=1))
    o.asunto_abierto("A-1", a.h_apertura, fecha(0, minutos=2))

    # 1-3. Lo que la capa lee de la deliberación (D10)
    a.version("v1", TEXTO_V1, fecha(0, minutos=5))
    a.anadir("lectura_deliberacion", fecha(1, horas=1), {
        "origen": {"herramienta": "loomio", "recurso": "threads/41/items", "leido": fecha(1, horas=1)},
        "elementos": [{"id": "comments/5", "tipo": "comentario", "autor": "M2", "fecha": fecha(1, minutos=30),
                       "texto": COMENTARIO_M2, "sha256_texto": sha256_hex(COMENTARIO_M2.encode())}]})
    h_v2 = a.version("v2", TEXTO_V2, fecha(2, horas=1))

    # 4-5. M1 sustituye su passkey con el asunto abierto: el alta y la baja se copian al asunto
    alta = o.alta("M1", "M1-nueva", da_fe_del_alta, fecha(2, horas=3))
    a.credencial(alta, o.posicion(), fecha(2, horas=3, minutos=1))
    baja = o.baja("M1", "M1", "sustitucion", "M1", "M1-nueva", fecha(2, horas=4))
    if copiar_baja:
        a.credencial(baja, o.posicion(), fecha(2, horas=4, minutos=1))

    # 6. Apertura de la votación: fija el texto
    a.anadir("apertura_votacion", fecha(3), {
        "ronda": 1, "version": "v2", "entrada_version": h_v2, "sha256_texto": sha256_hex(TEXTO_V2.encode()),
        "hasta": fecha(5), "oposiciones_en_plazo": 0})
    a.sellar("apertura_votacion", fecha(3, minutos=1))

    # 7-9. Votos firmados: M1 con su passkey nueva y M3 con la suya
    a.con["M1"] = "M1" if voto_m1_con_la_original else "M1-nueva"
    votos = [a.acto("voto", cuando, {"ronda": 1, "sha256_texto": sha256_hex(TEXTO_V2.encode()),
                                     "miembro": m, "opcion": opcion})
             for m, opcion, cuando in (("M1", "a_favor", fecha(3, horas=2)),
                                       ("M2", "a_favor", fecha(4, horas=1)),
                                       ("M3", "en_contra", fecha(4, horas=5)))]
    a.con["M1"] = "M1-nueva"

    # 10-13. Cierre, acta y sus firmas
    acta = a.cerrar_con_acta({
        "ronda": 1, "votos": votos,
        "recuento": {"a_favor": 2, "en_contra": 1, "abstencion": 0},
        "quorum": {"base": 3, "asistentes": 3, "cumple": True},
        "mayoria": {"cumple": True},
        "resultado": "adoptado"}, fecha(5), ACTA_PLANTILLA, ultimo_voto=fecha(4, horas=5))
    o.asunto_cerrado("A-1", a.sellos[-1]["cabeza"], desplazar(a.sellos[-1]["fecha"], minutos=1))
    return a.exportacion(), acta, o.exportacion(), a.exportacion_recibos()


def variante_v4(mat: Material, da_fe_de_la_entrada: str = "M2", firma_de_quien_entra: bool = True,
                cubrir_la_secretaria: bool = True, firma_de_la_rotacion: str = "M5") -> tuple[dict, str, dict, dict]:
    """V4: como V3, con cambios de composición (D42) y la rotación de la clave de la instancia (D43).

    Antes de abrir el asunto, M3 deja la Tesorería y entra M4. Con el asunto
    abierto, M2 deja la Secretaría y entra M5: el asunto sigue con su censo, y
    M2 vota y levanta el acta en él. M1 sustituye su passkey: da fe M5, que no
    está en el censo del asunto, y el alta y la baja se copian al asunto. La
    instancia rota su clave, con la firma de M5, y los recibos de después van
    con la clave nueva. Los parámetros cambian lo que firma cada uno, para las
    manipulaciones.
    """
    o = constituido(mat, prefijo="v4/")
    # La Secretaría (M2, el cargo de credenciales.da_fe en las reglas) da fe de quien entra
    o.cambiar([{"sale": "M3"}, {"entra": "M4", "cargo": "tesoreria", "voto": True, "credencial": mat.passkey("M4")}],
              da_fe_de_la_entrada, fecha(-1, horas=2), firma_de_quien_entra)
    a = Asunto(mat, prefijo="v4/")
    # 0. Apertura: el censo es el estado del registro del órgano, con M4 y sin M3
    a.abrir(fecha(0), o.posicion(), o.composicion(), modalidad="procedimiento_escrito",
            calendario={"deliberacion_hasta": fecha(3), "votacion_hasta": fecha(5)})
    a.sellar("apertura", fecha(0, minutos=1))
    o.asunto_abierto("A-1", a.h_apertura, fecha(0, minutos=2))

    # 1-3. Lo que la capa lee de la deliberación (D10)
    a.version("v1", TEXTO_V1, fecha(0, minutos=5))
    a.anadir("lectura_deliberacion", fecha(1, horas=1), {
        "origen": {"herramienta": "loomio", "recurso": "threads/41/items", "leido": fecha(1, horas=1)},
        "elementos": [{"id": "comments/5", "tipo": "comentario", "autor": "M2", "fecha": fecha(1, minutos=30),
                       "texto": COMENTARIO_M2, "sha256_texto": sha256_hex(COMENTARIO_M2.encode())}]})
    h_v2 = a.version("v2", TEXTO_V2, fecha(2, horas=1))

    # Con el asunto abierto, M2 deja la Secretaría a M5, que firma al entrar; M2 entrega
    # el puesto con su firma. No se copia al asunto (D42).
    cambios = [{"sale": "M2"}]
    if cubrir_la_secretaria:
        cambios.append({"entra": "M5", "cargo": "secretaria", "voto": True, "credencial": mat.passkey("M5")})
    o.cambiar(cambios, "M2", fecha(2, horas=2))

    # 4-5. M1 sustituye su passkey: da fe M5, que no está en el censo del asunto. Se copian al asunto
    alta = o.alta("M1", "M1-nueva", "M5", fecha(2, horas=3))
    a.credencial(alta, o.posicion(), fecha(2, horas=3, minutos=1))
    baja = o.baja("M1", "M1", "sustitucion", "M1", "M1-nueva", fecha(2, horas=4))
    a.credencial(baja, o.posicion(), fecha(2, horas=4, minutos=1))

    # La instancia rota su clave; los recibos de después van con la nueva (D43)
    o.rotar_clave(mat.claves_instancia[1], "rotacion", firma_de_la_rotacion, fecha(2, horas=5))
    a.clave = 1

    # 6. Apertura de la votación: fija el texto
    a.anadir("apertura_votacion", fecha(3), {
        "ronda": 1, "version": "v2", "entrada_version": h_v2, "sha256_texto": sha256_hex(TEXTO_V2.encode()),
        "hasta": fecha(5), "oposiciones_en_plazo": 0})
    a.sellar("apertura_votacion", fecha(3, minutos=1))

    # 7-9. Votos firmados: M1 con su passkey nueva, M2 aunque ya no esté en el órgano, y M4
    a.con["M1"] = "M1-nueva"
    votos = [a.acto("voto", cuando, {"ronda": 1, "sha256_texto": sha256_hex(TEXTO_V2.encode()),
                                     "miembro": m, "opcion": opcion})
             for m, opcion, cuando in (("M1", "a_favor", fecha(3, horas=2)),
                                       ("M2", "a_favor", fecha(4, horas=1)),
                                       ("M4", "en_contra", fecha(4, horas=5)))]

    # 10-13. Cierre, acta y sus firmas: la levanta M2, la Secretaría del censo del asunto
    acta = a.cerrar_con_acta({
        "ronda": 1, "votos": votos,
        "recuento": {"a_favor": 2, "en_contra": 1, "abstencion": 0},
        "quorum": {"base": 3, "asistentes": 3, "cumple": True},
        "mayoria": {"cumple": True},
        "resultado": "adoptado"}, fecha(5), ACTA_PLANTILLA_V4, ultimo_voto=fecha(4, horas=5))
    o.asunto_cerrado("A-1", a.sellos[-1]["cabeza"], desplazar(a.sellos[-1]["fecha"], minutos=1))
    return a.exportacion(), acta, o.exportacion(), a.exportacion_recibos()


def variante_v5(mat: Material, version_del_fin: str = "v2",
                fin: str | None = None, acuses: tuple = (), plantilla: str | None = None,
                prefijo: str = "v5/") -> tuple[dict, str, dict, dict]:
    """V5: un asunto del que solo se da cuenta (`dar_cuenta`, que no se vota), por escrito y sin oposición (D46).

    La capa lee dos versiones del informe y, en `deliberacion_hasta`, termina el
    asunto sin votación con la última; después, el acta y sus firmas.
    `version_del_fin` y `fin` cambian la versión que fija el fin y su fecha, para
    las manipulaciones. `acuses` son los acuses de lectura de V12 (D59): (miembro,
    versión que cita, fecha, campos que cambian), cada uno detrás de su versión.
    """
    o = constituido(mat, prefijo=prefijo)
    a = Asunto(mat, prefijo=prefijo)
    textos = {"v1": INFORME_V1, "v2": INFORME_V2}
    h_versiones: dict[str, str] = {}

    def acusar(version: str) -> None:
        for m, cita, cuando, cambios in acuses:
            if cita == version:
                cambios = dict(cambios)
                if cambios.pop("vio_antes_de_la_version", False):
                    # La cabeza que vio quien acusa es la de antes de la versión que cita
                    j = next(j for j, e in enumerate(a.entradas) if hash_entrada(e["cabecera"]) == h_versiones[cita])
                    cambios["cabeza"] = hash_entrada(a.entradas[j - 1]["cabecera"])
                a.acto("enterado", cuando, {"entrada_version": h_versiones[cita], "version": cita,
                                            "sha256_texto": sha256_hex(textos[cita].encode()),
                                            "miembro": m, **cambios})

    # 0. Apertura: el calendario solo lleva el fin de la deliberación
    a.abrir(fecha(0), o.posicion(), asunto_detalle={"tipo_de_asunto": "dar_cuenta", "titulo": TITULO_INFORME},
            modalidad="procedimiento_escrito", calendario={"deliberacion_hasta": fecha(3)})
    a.sellar("apertura", fecha(0, minutos=1))
    o.asunto_abierto("A-1", a.h_apertura, fecha(0, minutos=2))

    # 1-3. Lo que la capa lee de la deliberación (D10)
    h_v1 = h_versiones["v1"] = a.version("v1", INFORME_V1, fecha(0, minutos=5))
    acusar("v1")
    a.anadir("lectura_deliberacion", fecha(1, horas=1), {
        "origen": {"herramienta": "loomio", "recurso": "threads/41/items", "leido": fecha(1, horas=1)},
        "elementos": [{"id": "comments/5", "tipo": "comentario", "autor": "M2", "fecha": fecha(1, minutos=30),
                       "texto": COMENTARIO_INFORME, "sha256_texto": sha256_hex(COMENTARIO_INFORME.encode())}]})
    h_v2 = h_versiones["v2"] = a.version("v2", INFORME_V2, fecha(2, horas=1))
    acusar("v2")

    # 4-7. El fin sin votación, con la última versión; el acta y sus firmas
    h, texto = (h_v2, INFORME_V2) if version_del_fin == "v2" else (h_v1, INFORME_V1)
    acta = a.terminar_sin_votacion(h, version_del_fin, texto, fin or fecha(3), plantilla or ACTA_PLANTILLA_V5)
    o.asunto_cerrado("A-1", a.sellos[-1]["cabeza"], desplazar(a.sellos[-1]["fecha"], minutos=1))
    return a.exportacion(), acta, o.exportacion(), a.exportacion_recibos()


def variante_v6(mat: Material, cita: str = "cambio") -> tuple[dict, str, dict, dict]:
    """V6: como V1, y la Presidencia la sustituye M3 para el visto bueno del acta (D50).

    Con el asunto abierto, un cambio de composición da la Presidencia a M3 y la
    Tesorería a M1. El asunto sigue con su censo (D42), y M3 visa el acta citando
    la posición del registro del órgano de ese cambio. `cita` cambia la posición
    que cita, para las manipulaciones: `antes` (la de antes del cambio),
    `otra_cabeza` (con una cabeza que no es la suya) o `fuera` (una que no existe).
    """
    o = constituido(mat, prefijo="v6/")
    a = Asunto(mat, prefijo="v6/")
    # 0. Apertura, en la posición del registro del órgano después de su constitución
    a.abrir(fecha(0), o.posicion(), modalidad="procedimiento_escrito",
            calendario={"deliberacion_hasta": fecha(3), "votacion_hasta": fecha(5)})
    a.sellar("apertura", fecha(0, minutos=1))
    o.asunto_abierto("A-1", a.h_apertura, fecha(0, minutos=2))
    antes = o.posicion()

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

    # Con el acta escrita, M1 no puede visarla: la Secretaría (M2, que da fe) registra que M3
    # pasa a la Presidencia y M1 a la Tesorería. No se copia al asunto (D42).
    o.cambiar([{"cambia": "M3", "cargo": "presidencia", "voto": True},
               {"cambia": "M1", "cargo": "tesoreria", "voto": True}], "M2", fecha(5, horas=1, minutos=30))
    posicion = {"cambio": o.posicion(), "antes": antes,
                "otra_cabeza": {"n": o.posicion()["n"], "cabeza": antes["cabeza"]},
                "fuera": {"n": o.posicion()["n"] + 10, "cabeza": o.posicion()["cabeza"]}}[cita]

    # 8-11. Cierre, acta y sus firmas: la levanta M2 y la visa M3, con el cargo del registro del órgano
    acta = a.cerrar_con_acta({
        "ronda": 1, "votos": votos,
        "recuento": {"a_favor": 2, "en_contra": 1, "abstencion": 0},
        "quorum": {"base": 3, "asistentes": 3, "cumple": True},
        "mayoria": {"cumple": True},
        "resultado": "adoptado"}, fecha(5), ACTA_PLANTILLA, ultimo_voto=fecha(4, horas=5),
        firmas_acta=(("M2", "levanta", 2), ("M3", "visa", 3, posicion)))
    o.asunto_cerrado("A-1", a.sellos[-1]["cabeza"], desplazar(a.sellos[-1]["fecha"], minutos=1))
    return a.exportacion(), acta, o.exportacion(), a.exportacion_recibos()


def variante_v7(mat: Material, firma_del_cambio: str = "M2", antes: str = "secretaria",
                nuevo: str = "presidencia", da_fe_del_alta: str = "M1",
                cambio_antes_de_abrir: bool = False) -> tuple[dict, str, dict, dict]:
    """V7: como V1, y con el asunto abierto el cargo que da fe pasa a la Presidencia (D51).

    Con el asunto abierto, la Secretaría (M2, que da fe) registra en un cambio de
    composición que el cargo que da fe pasa de la Secretaría a la Presidencia,
    como tras una reforma de los estatutos. El cambio no se copia al asunto (D42),
    cuyas reglas siguen diciendo la Secretaría. Después, M3 da de alta una
    passkey con la firma de M1, de la Presidencia: el alta se copia al asunto, y
    M3 vota con ella. Los parámetros cambian el registro, para las manipulaciones.
    """
    o = constituido(mat, prefijo="v7/")
    cambio = [{"da_fe": nuevo, "antes": antes}]
    if cambio_antes_de_abrir:
        o.cambiar(cambio, firma_del_cambio, fecha(-1, horas=2))
    a = Asunto(mat, prefijo="v7/")
    # 0. Apertura, en la posición del registro del órgano de ese momento
    a.abrir(fecha(0), o.posicion(), modalidad="procedimiento_escrito",
            calendario={"deliberacion_hasta": fecha(3), "votacion_hasta": fecha(5)})
    a.sellar("apertura", fecha(0, minutos=1))
    o.asunto_abierto("A-1", a.h_apertura, fecha(0, minutos=2))

    # 1-3. Lo que la capa lee de la deliberación (D10)
    a.version("v1", TEXTO_V1, fecha(0, minutos=5))
    a.anadir("lectura_deliberacion", fecha(1, horas=1), {
        "origen": {"herramienta": "loomio", "recurso": "threads/41/items", "leido": fecha(1, horas=1)},
        "elementos": [{"id": "comments/5", "tipo": "comentario", "autor": "M2", "fecha": fecha(1, minutos=30),
                       "texto": COMENTARIO_M2, "sha256_texto": sha256_hex(COMENTARIO_M2.encode())}]})
    h_v2 = a.version("v2", TEXTO_V2, fecha(2, horas=1))

    # La Secretaría registra que el cargo que da fe pasa a la Presidencia. No se copia al asunto (D42).
    if not cambio_antes_de_abrir:
        o.cambiar(cambio, firma_del_cambio, fecha(2, horas=2))

    # 4. M3 da de alta una passkey con la firma de la Presidencia: se copia al asunto
    alta = o.alta("M3", "M3-passkey", da_fe_del_alta, fecha(2, horas=3))
    a.credencial(alta, o.posicion(), fecha(2, horas=3, minutos=1))

    # 5. Apertura de la votación: fija el texto
    a.anadir("apertura_votacion", fecha(3), {
        "ronda": 1, "version": "v2", "entrada_version": h_v2, "sha256_texto": sha256_hex(TEXTO_V2.encode()),
        "hasta": fecha(5), "oposiciones_en_plazo": 0})
    a.sellar("apertura_votacion", fecha(3, minutos=1))

    # 6-8. Votos firmados: M3 con su passkey nueva
    a.con["M3"] = "M3-passkey"
    votos = [a.acto("voto", cuando, {"ronda": 1, "sha256_texto": sha256_hex(TEXTO_V2.encode()),
                                     "miembro": m, "opcion": opcion})
             for m, opcion, cuando in (("M1", "a_favor", fecha(3, horas=2)),
                                       ("M2", "a_favor", fecha(4, horas=1)),
                                       ("M3", "en_contra", fecha(4, horas=5)))]

    # 9-12. Cierre, acta y sus firmas
    acta = a.cerrar_con_acta({
        "ronda": 1, "votos": votos,
        "recuento": {"a_favor": 2, "en_contra": 1, "abstencion": 0},
        "quorum": {"base": 3, "asistentes": 3, "cumple": True},
        "mayoria": {"cumple": True},
        "resultado": "adoptado"}, fecha(5), ACTA_PLANTILLA, ultimo_voto=fecha(4, horas=5))
    o.asunto_cerrado("A-1", a.sellos[-1]["cabeza"], desplazar(a.sellos[-1]["fecha"], minutos=1))
    return a.exportacion(), acta, o.exportacion(), a.exportacion_recibos()


def variante_v8(mat: Material) -> tuple[dict, str, dict, dict]:
    """V8: como V1, con la passkey de M2 en EdDSA (Ed25519) desde la constitución (D53).

    M2 firma con ella la constitución, su voto y el acta, que levanta.
    """
    return variante_v1(mat.con_ed25519("M2"), prefijo="v8/")


def variante_v9(mat: Material) -> tuple[dict, str, dict, dict]:
    """V9: como V1, con M3 firmando con un certificado ECDSA P-384 desde la constitución (D54).

    Lo emite la AC ECDSA (P-256). M3 firma con él la constitución y su voto, con SHA-384.
    """
    return variante_v1(mat.con_certificado_ecdsa(), prefijo="v9/")


def variante_v10(mat: Material) -> tuple[dict, str, dict, dict]:
    """V10: como V1, con M3 firmando en CAdES-B, con atributos firmados, desde la constitución (D55).

    Con su certificado RSA de siempre: content-type, message-digest, signing-time y
    signing-certificate-v2. M3 firma así la constitución y su voto.
    """
    return variante_v1(mat.con_cades(), prefijo="v10/")


def variante_v11(mat: Material) -> tuple[dict, str, dict, dict]:
    """V11: como V1, con unas reglas que admiten el bloqueo y lo cuentan como en contra (D57).

    M1 vota a favor, M2 bloquea y M3 vota en contra. El recuento lleva el bloqueo aparte; contado como
    en contra, la propuesta se rechaza (como abstención, habría empate).
    """
    return variante_v1(mat.con_bloqueo(), prefijo="v11/",
                       votos_de=(("M1", "a_favor"), ("M2", "bloqueo"), ("M3", "en_contra")),
                       cierre={"recuento": {"a_favor": 1, "en_contra": 1, "abstencion": 0, "bloqueo": 1},
                               "quorum": {"base": 3, "asistentes": 3, "cumple": True},
                               "mayoria": {"cumple": False},
                               "resultado": "rechazado"},
                       plantilla=ACTA_PLANTILLA_V11)


# Los acuses de lectura de V12 (D59): M1 acusa la versión v1 y después la v2, M3 la v2 y M2 ninguna.
V12_ACUSES = (("M1", "v1", fecha(0, horas=2), {}),
              ("M1", "v2", fecha(2, horas=3), {}),
              ("M3", "v2", fecha(2, horas=5), {}))


def variante_v12(mat: Material, acuses: tuple = V12_ACUSES) -> tuple[dict, str, dict, dict]:
    """V12: como V5, con unas reglas que piden el acuse de lectura (D59).

    M1 firma el acuse de la versión v1 y, cuando llega la v2, el de la v2; M3 el de la
    v2, y M2 ninguno. El fin llega igual, y el acta dice quién firmó el acuse de la v2.
    `acuses` los cambia, para las manipulaciones.
    """
    return variante_v5(mat.con_acuse(), acuses=acuses, plantilla=ACTA_PLANTILLA_V12, prefijo="v12/")


def variante_v13(mat: Material) -> tuple[dict, str, dict, dict]:
    """V13: como V1, con un segundo voto de M2 que las reglas no permiten (D67).

    M2 vota a favor y, después de los tres votos, en contra. Las reglas no permiten cambiar el voto: vale
    el primero y el acuerdo se adopta (con el segundo, se rechazaría). El cierre cita los cuatro votos, y el
    verificador avisa del repetido.
    """
    return variante_v1(mat, prefijo="v13/", voto_repetido=("M2", "en_contra"))



V14_CIERRE = {"recuento": {"a_favor": 2, "en_contra": 0, "abstencion": 0},
              "quorum": {"base": 2, "asistentes": 2, "cumple": True},
              "mayoria": {"cumple": True},
              "resultado": "adoptado"}


def variante_v14(mat: Material) -> tuple[dict, str, dict, dict]:
    """V14: como V1, y M3 declara un conflicto de intereses después de votar (D69).

    Las reglas excluyen de la votación a quien lo declara, y la votación sigue abierta: el voto de M3 no
    cuenta. El cierre cita los tres votos y cuenta dos, y el verificador avisa del que no cuenta.
    """
    return variante_v1(mat, prefijo="v14/", conflicto="M3", cierre=V14_CIERRE, plantilla=ACTA_PLANTILLA_V14)


def variante_v15(mat: Material, cambio: list[dict] | None = None, firma_de_mas: bool = False,
                 firma_ademas: str | None = None) -> tuple[dict, str, dict, dict]:
    """V15: un órgano con miembros sin credencial, en una sesión presencial (D68).

    M4 está en la constitución sin credencial: no la firma, y lo respaldan las firmas de los demás. Después entra
    M5, también sin credencial, con la firma de M2, que da fe. El asunto se abre en sesión. Con el asunto abierto,
    M4 da de alta su primera passkey, que se copia al asunto, y desde entonces firma: asiste y vota. M5 no asiste, y
    cuenta en la base del quórum.

    `cambio` son los cambios de la entrada de M5, `firma_de_mas` hace que M5 la firme con una passkey que no da, y
    `firma_ademas` es quien firma la constitución sin tener credencial, para las manipulaciones.
    """
    mat = mat.con_votos_fuera()
    o = Organo(mat, "v15/")
    o.constituir(fecha(-1), firma_ademas)
    o.cambiar([{"entra": "M5", "cargo": "vocalia", "voto": True}] if cambio is None else cambio,
              "M2", fecha(-1, horas=2))
    if firma_de_mas:
        contenido = o.entradas.pop()["contenido"]
        o.sellos.pop()
        contenido["firmas"].insert(0, {"miembro": "M5", "firma": mat.firmar(contenido["acto"], "M5", o.contadores)})
        o.anadir("composicion", fecha(-1, horas=2), contenido)
    a = Asunto(mat, "v15/")
    # 0-2. Apertura en sesión, la propuesta y la convocatoria de una sesión presencial
    a.abrir(fecha(0), o.posicion(), o.composicion(), modalidad="sesion")
    a.sellar("apertura", fecha(0, minutos=1))
    o.asunto_abierto("A-1", a.h_apertura, fecha(0, minutos=2))
    h_v1 = a.version("v1", TEXTO_V1, fecha(0, minutos=5))
    sesion = fecha(4, horas=9)
    h_convocatoria = a.acto("convocatoria", fecha(0, horas=1), {
        "miembro": "M1", "forma": "presencial", "primera": sesion, "canales": ["plataforma", "correo_electronico"]})

    # 3. M4 da de alta su primera passkey, con la firma de M2, que da fe
    alta = o.alta("M4", "M4", "M2", fecha(1))
    a.credencial(alta, o.posicion(), fecha(1, minutos=1))

    # 4-7. Asisten M1, M2, M3 y M4; M5 no
    asisten = ("M1", "M2", "M3", "M4")
    for minuto, m in enumerate(asisten):
        a.acto("asistencia", desplazar(sesion, minutos=minuto), {"convocatoria": h_convocatoria, "miembro": m})

    # 8. Apertura de la votación en sesión, en primera convocatoria
    a.anadir("apertura_votacion", desplazar(sesion, minutos=10), {
        "ronda": 1, "version": "v1", "entrada_version": h_v1, "sha256_texto": sha256_hex(TEXTO_V1.encode()),
        "convocatoria": "primera"})
    a.sellar("apertura_votacion", desplazar(sesion, minutos=11))

    # 9-12. Votos
    votos = [a.acto("voto", desplazar(sesion, minutos=15 + k), {
        "ronda": 1, "sha256_texto": sha256_hex(TEXTO_V1.encode()), "miembro": m,
        "opcion": "en_contra" if m == "M3" else "a_favor"}) for k, m in enumerate(asisten)]

    # 13-16. Cierre, acta y sus firmas
    acta = a.cerrar_con_acta({
        "ronda": 1, "votos": votos,
        "recuento": {"a_favor": 3, "en_contra": 1, "abstencion": 0},
        "quorum": {"base": 5, "asistentes": 4, "cumple": True},
        "mayoria": {"cumple": True},
        "resultado": "adoptado"}, desplazar(sesion, minutos=30), ACTA_PLANTILLA_V15,
        convocatoria=fecha(0, horas=1), sesion=sesion, ultimo_voto=desplazar(sesion, minutos=18))
    o.asunto_cerrado("A-1", a.sellos[-1]["cabeza"], desplazar(a.sellos[-1]["fecha"], minutos=1))
    return a.exportacion(), acta, o.exportacion(), a.exportacion_recibos()


V16_CIERRE = {
    "ronda": 1, "recuento": {"a_favor": 3, "en_contra": 1, "abstencion": 0},
    "quorum": {"base": 4, "asistentes": 4, "cumple": True}, "mayoria": {"cumple": True},
    "resultado": "adoptado", "registrados": 1}


def variante_v16(mat: Material, *, forma: str = "presencial", asisten: tuple = ("M1", "M2"),
                 registra_asistencia: tuple = ("M3", "M4"), otra_convocatoria: bool = False, antes_de_abrir=None,
                 votos: tuple = (("M3", "a_favor"), ("M4", "a_favor")), campos: dict | None = None,
                 quita: tuple = (), firman: tuple = ("M2", "M1"), altera=None, m3_vota: bool = True,
                 tras_los_votos=None, con_reglas: Material | None = None, cierre: dict | None = None,
                 omite_registrados: bool = False, voto_m1_con: str | None = None) -> tuple[dict, str, dict, dict]:
    """V16: una sesión presencial con votos en papel, que registra M2 y confirma M1 (D68).

    M4 no tiene credencial y M3 no trae la suya. M2, de la Secretaría, registra la asistencia y el voto de los dos,
    y M1, de la Presidencia, lo confirma. Se equivocan con el voto de M3, que antes del cierre firma el suyo, en
    contra: vale el que firma. De los cuatro votos que cuentan, uno está registrado, el de M4.

    Los parámetros cambian algo para las manipulaciones: `campos` y `quita`, los del acto con los votos; `altera`, su
    contenido después de firmarlo; `antes_de_abrir` y `tras_los_votos` añaden entradas, y `voto_m1_con` es la passkey con la que vota M1.
    """
    mat = con_reglas or mat.con_votos_fuera()
    o = constituido(mat, "v16/")
    a = Asunto(mat, "v16/")
    # 0-2. Apertura en sesión, la propuesta y la convocatoria
    a.abrir(fecha(0), o.posicion(), o.composicion(), modalidad="sesion")
    a.sellar("apertura", fecha(0, minutos=1))
    o.asunto_abierto("A-1", a.h_apertura, fecha(0, minutos=2))
    h_v1 = a.version("v1", TEXTO_V1, fecha(0, minutos=5))
    sesion = fecha(4, horas=9)
    ctx = {"sesion": sesion, "organo": o, "mat": mat}

    def convocar(horas: int) -> str:
        return a.acto("convocatoria", fecha(0, horas=horas), {
            "miembro": "M1", "forma": forma, "primera": sesion, "canales": ["plataforma", "correo_electronico"]})

    ctx["convocatoria"] = h_convocatoria = convocar(1)
    if otra_convocatoria:
        ctx["anterior"], ctx["convocatoria"] = h_convocatoria, convocar(2)
        h_convocatoria = ctx["convocatoria"]

    # 3-5. M1 y M2 firman su asistencia, y registran la de M3 y M4
    for minuto, m in enumerate(asisten):
        a.acto("asistencia", desplazar(sesion, minutos=minuto), {"convocatoria": h_convocatoria, "miembro": m})
        if otra_convocatoria:
            a.acto("asistencia", desplazar(sesion, minutos=minuto),
                   {"convocatoria": ctx["anterior"], "miembro": m})
    if registra_asistencia:
        a.registrado(desplazar(sesion, minutos=5), {
            "convocatoria": h_convocatoria, "que": "asistencia", "miembros": list(registra_asistencia)})
    if antes_de_abrir is not None:
        antes_de_abrir(a, ctx)

    # 6. Apertura de la votación
    ctx["antes_de_la_ronda"] = a.cabeza()
    a.anadir("apertura_votacion", desplazar(sesion, minutos=10), {
        "ronda": 1, "version": "v1", "entrada_version": h_v1, "sha256_texto": sha256_hex(TEXTO_V1.encode()),
        "convocatoria": "primera"})
    a.sellar("apertura_votacion", desplazar(sesion, minutos=11))

    # 7-10. Votan M1 y M2, registran los votos en papel de M3 y M4, y M3 firma el suyo
    def votar(m: str, opcion: str, minuto: int) -> str:
        return a.acto("voto", desplazar(sesion, minutos=minuto), {
            "ronda": 1, "sha256_texto": sha256_hex(TEXTO_V1.encode()), "miembro": m, "opcion": opcion})

    if voto_m1_con:
        a.con["M1"] = voto_m1_con
    ctx["votos"] = [votar("M1", "a_favor", 15), votar("M2", "a_favor", 16)]
    a.con.pop("M1", None)
    del_acto = {"convocatoria": h_convocatoria, "que": "voto", "medio": "papel", "ronda": 1,
                "sha256_texto": sha256_hex(TEXTO_V1.encode()),
                "votos": [{"miembro": m, "opcion": opcion} for m, opcion in votos],
                **{k: v(ctx) if callable(v) else v for k, v in (campos or {}).items()}}
    ctx["votos"].append(a.registrado(desplazar(sesion, minutos=18),
                                     {k: v for k, v in del_acto.items() if k not in quita}, firman, altera))
    if m3_vota:
        ctx["votos"].append(votar("M3", "en_contra", 20))
    if tras_los_votos is not None:
        tras_los_votos(a, ctx)

    # 11-14. Cierre, acta y sus firmas
    citados = [v for v in ctx["votos"] if not (omite_registrados and v == ctx["votos"][2])]
    acta = a.cerrar_con_acta({"votos": citados, **(V16_CIERRE if cierre is None else cierre)},
                             desplazar(sesion, minutos=30), ACTA_PLANTILLA_V16,
                             convocatoria=fecha(0, horas=1), sesion=sesion, ultimo_voto=desplazar(sesion, minutos=20))
    o.asunto_cerrado("A-1", a.sellos[-1]["cabeza"], desplazar(a.sellos[-1]["fecha"], minutos=1))
    return a.exportacion(), acta, o.exportacion(), a.exportacion_recibos()


V17_CIERRE = {
    "ronda": 1, "recuento": {"a_favor": 2, "en_contra": 1, "abstencion": 0},
    "quorum": {"base": 3, "asistentes": 3, "cumple": True}, "mayoria": {"cumple": True},
    "resultado": "adoptado"}


def variante_v17(mat: Material, *, con_reglas: Material | None = None, delegan: tuple = (("M3", "M1"),),
                 asisten: tuple = ("M1", "M2"), otra_convocatoria: bool = False, antes_de_abrir=None,
                 votos: tuple = (("M1", "a_favor"), ("M2", "en_contra")),
                 delegados: tuple = (("M1", "M3", "a_favor"),), campos: dict | None = None, tras_los_votos=None,
                 cierre: dict | None = None, omite: tuple = ()) -> tuple[dict, str, dict, dict]:
    """V17: una sesión en la que M1 vota en nombre de M3, que no asiste y delegó en él (D71).

    M3 firma su delegación antes de la sesión. M1 vota a favor y M2 en contra, y el voto de M3, a favor, lo firma
    M1 citando la delegación: decide el resultado.

    Los parámetros cambian algo para las manipulaciones: `delegan` y `delegados`, quién delega en quién y qué votos
    delegados hay; `campos`, los de esos votos; `antes_de_abrir` y `tras_los_votos` añaden entradas, y `omite` son
    las posiciones de los votos que el cierre no cita.
    """
    mat = con_reglas or mat.con_delegacion()
    o = constituido(mat, "v17/")
    a = Asunto(mat, "v17/")
    # 0-2. Apertura en sesión, la propuesta y la convocatoria
    a.abrir(fecha(0), o.posicion(), o.composicion(), modalidad="sesion")
    a.sellar("apertura", fecha(0, minutos=1))
    o.asunto_abierto("A-1", a.h_apertura, fecha(0, minutos=2))
    h_v1 = a.version("v1", TEXTO_V1, fecha(0, minutos=5))
    sesion = fecha(4, horas=9)

    def convocar(horas: int) -> str:
        return a.acto("convocatoria", fecha(0, horas=horas), {
            "miembro": "M1", "forma": "telematica", "primera": sesion, "canales": ["plataforma", "correo_electronico"]})

    ctx = {"sesion": sesion, "convocatoria": convocar(1), "delegaciones": {}}

    # 3. M3 delega en M1
    def delegar(de: str, en: str, cuando: str) -> str:
        ctx["delegaciones"][de] = a.acto("delegacion", cuando, {
            "convocatoria": ctx["convocatoria"], "en": en, "miembro": de})
        return ctx["delegaciones"][de]

    ctx["delegar"] = delegar
    for k, (de, en) in enumerate(delegan):
        delegar(de, en, fecha(1, minutos=k))
    if otra_convocatoria:
        ctx["convocatoria"] = convocar(30)

    # 4-5. Asisten M1 y M2
    for minuto, m in enumerate(asisten):
        a.acto("asistencia", desplazar(sesion, minutos=minuto), {"convocatoria": ctx["convocatoria"], "miembro": m})
    if antes_de_abrir is not None:
        antes_de_abrir(a, ctx)

    # 6. Apertura de la votación
    ctx["antes_de_la_ronda"] = a.cabeza()
    a.anadir("apertura_votacion", desplazar(sesion, minutos=10), {
        "ronda": 1, "version": "v1", "entrada_version": h_v1, "sha256_texto": sha256_hex(TEXTO_V1.encode()),
        "convocatoria": "primera"})
    a.sellar("apertura_votacion", desplazar(sesion, minutos=11))

    # 7-9. Votan M1 y M2, y M1 en nombre de M3
    def votar(m: str, opcion: str, minuto: int) -> str:
        ctx["votos"].append(a.acto("voto", desplazar(sesion, minutos=minuto), {
            "ronda": 1, "sha256_texto": sha256_hex(TEXTO_V1.encode()), "miembro": m, "opcion": opcion}))
        return ctx["votos"][-1]

    def votar_por(m: str, de: str, opcion: str, minuto: int, **otros) -> str:
        campos_del_voto = {
            "ronda": 1, "sha256_texto": sha256_hex(TEXTO_V1.encode()), "delegacion": ctx["delegaciones"].get(de, "0" * 64),
            "en_nombre_de": de, "miembro": m, "opcion": opcion, **otros}
        ctx["votos"].append(a.acto("voto_delegado", desplazar(sesion, minutos=minuto), campos_del_voto))
        return ctx["votos"][-1]

    ctx["votos"], ctx["votar"], ctx["votar_por"] = [], votar, votar_por
    for k, (m, opcion) in enumerate(votos):
        votar(m, opcion, 15 + k)
    otros = {k: v(ctx) if callable(v) else v for k, v in (campos or {}).items()}
    for k, (m, de, opcion) in enumerate(delegados):
        votar_por(m, de, opcion, 20 + k, **otros)
    if tras_los_votos is not None:
        tras_los_votos(a, ctx)

    # 10-13. Cierre, acta y sus firmas
    citados = [v for k, v in enumerate(ctx["votos"]) if k not in omite]
    acta = a.cerrar_con_acta({"votos": citados, **(V17_CIERRE if cierre is None else cierre)},
                             desplazar(sesion, minutos=30), ACTA_PLANTILLA_V17,
                             convocatoria=fecha(0, horas=1), sesion=sesion, ultimo_voto=desplazar(sesion, minutos=20))
    o.asunto_cerrado("A-1", a.sellos[-1]["cabeza"], desplazar(a.sellos[-1]["fecha"], minutos=1))
    return a.exportacion(), acta, o.exportacion(), a.exportacion_recibos()


V18_CIERRE = {
    "ronda": 1, "recuento": {"a_favor": 2, "en_contra": 1, "abstencion": 0},
    "quorum": {"base": 4, "asistentes": 3, "cumple": True}, "mayoria": {"cumple": True},
    "resultado": "adoptado"}


def invitan_a_i1_e_i2(o: Organo) -> None:
    """La Secretaría (M2) da fe de las credenciales de I1 y de I2, el día antes de abrir el asunto."""
    o.invitar([o.invitacion("I1"), o.invitacion("I2")], "M2", fecha(-1, horas=1))


def sustituye_i1(a: Asunto, o: Organo) -> None:
    """I1 sustituye su passkey con el asunto abierto: el alta y la baja se copian en él (D25, D37)."""
    for horas, hacer in ((1, lambda t: o.alta("I1", "I1-nueva", "M2", t)),
                         (2, lambda t: o.baja("I1", "I1", "sustitucion", "I1", "I1-nueva", t))):
        cuando = fecha(1, horas=horas)
        a.credencial(hacer(cuando), o.posicion(), desplazar(cuando, minutos=1))
    a.con["I1"] = "I1-nueva"


def variante_v18(mat: Material, *, con_reglas: Material | None = None, invitan=invitan_a_i1_e_i2, posicion=None,
                 invitados=lambda o: o.invitados("I1"), abre: str = "M1", solo_apertura: bool = False,
                 sustituye=sustituye_i1, antes_de_abrir=None, asisten: tuple = ("M1", "M2", "I1"),
                 votos: tuple = (("M1", "a_favor"), ("M2", "en_contra"), ("I1", "a_favor")), tras_los_votos=None,
                 cierre: dict | None = None, prefijo: str = "v18/") -> tuple[dict, str, dict, dict]:
    """V18: una sesión con un votante invitado, I1, que no es miembro del órgano (D72).

    La Secretaría (M2) da fe de las credenciales de I1 y de I2, y la Presidencia (M1) abre el asunto solo con I1. Con
    el asunto abierto, I1 sustituye su passkey y se retira la invitación de I2. M3 no asiste. M1 vota a favor y M2 en
    contra: decide el voto de I1, a favor.

    Los parámetros cambian algo para las manipulaciones: `invitan`, lo que hay en el registro del órgano antes de
    abrir; `posicion`, la que cita la apertura; `invitados`, el campo de la apertura, y `solo_apertura`, que el
    asunto no tenga nada más.
    """
    mat = con_reglas or mat.con_invitados()
    o = constituido(mat, prefijo)
    a = Asunto(mat, prefijo)
    invitan(o)
    # 0-2. Apertura en sesión, con I1; la propuesta y la convocatoria
    de_la_apertura = invitados(o)
    a.abrir(fecha(0), o.posicion() if posicion is None else posicion(o), o.composicion(), miembro=abre,
            modalidad="sesion", **({} if de_la_apertura is None else {"invitados": de_la_apertura}))
    a.sellar("apertura", fecha(0, minutos=1))
    o.asunto_abierto("A-1", a.h_apertura, fecha(0, minutos=2))
    if solo_apertura:
        return a.exportacion(), "", o.exportacion(), a.exportacion_recibos()
    h_v1 = a.version("v1", TEXTO_V1, fecha(0, minutos=5))
    sesion = fecha(4, horas=9)
    ctx = {"sesion": sesion, "organo": o, "convocatoria": a.acto("convocatoria", fecha(0, horas=1), {
        "miembro": "M1", "forma": "telematica", "primera": sesion, "canales": ["plataforma", "correo_electronico"]})}

    # 3-4. I1 sustituye su passkey. Retirar la invitación de I2 no cambia nada en el asunto
    sustituye(a, o)
    o.invitar([{"retira": "I2"}], "M2", fecha(2))

    # 5-7. Asisten M1, M2 e I1
    for minuto, m in enumerate(asisten):
        a.acto("asistencia", desplazar(sesion, minutos=minuto), {"convocatoria": ctx["convocatoria"], "miembro": m})
    if antes_de_abrir is not None:
        antes_de_abrir(a, ctx)

    # 8. Apertura de la votación
    a.anadir("apertura_votacion", desplazar(sesion, minutos=10), {
        "ronda": 1, "version": "v1", "entrada_version": h_v1, "sha256_texto": sha256_hex(TEXTO_V1.encode()),
        "convocatoria": "primera"})
    a.sellar("apertura_votacion", desplazar(sesion, minutos=11))

    # 9-11. Votan los tres
    ctx["votos"] = [a.acto("voto", desplazar(sesion, minutos=15 + k), {
        "ronda": 1, "sha256_texto": sha256_hex(TEXTO_V1.encode()), "miembro": m, "opcion": opcion})
        for k, (m, opcion) in enumerate(votos)]
    if tras_los_votos is not None:
        tras_los_votos(a, ctx)

    # 12-15. Cierre, acta y sus firmas
    acta = a.cerrar_con_acta({"votos": ctx["votos"], **(V18_CIERRE if cierre is None else cierre)},
                             desplazar(sesion, minutos=30), ACTA_PLANTILLA_V18,
                             convocatoria=fecha(0, horas=1), sesion=sesion, ultimo_voto=desplazar(sesion, minutos=17))
    o.asunto_cerrado("A-1", a.sellos[-1]["cabeza"], desplazar(a.sellos[-1]["fecha"], minutos=1))
    return a.exportacion(), acta, o.exportacion(), a.exportacion_recibos()


def bajas_de_quien_ya_no_esta(a: Asunto, o: Organo, copia_la_ultima: bool) -> None:
    """I1 y M3 añaden una passkey, se van, y después se da de baja una de cada uno (D75).

    La de I1 la firma I1 con la otra; la de M3, quien da fe (M2).
    """
    def copia(k: int, hacer) -> None:
        cuando = fecha(1, horas=k)
        a.credencial(hacer(cuando), o.posicion(), desplazar(cuando, minutos=1))

    copia(1, lambda t: o.alta("I1", "I1-nueva", "M2", t))
    copia(2, lambda t: o.alta("M3", "M3-passkey", "M2", t))
    o.invitar([{"retira": "I1"}], "M2", fecha(1, horas=3))
    o.cambiar([{"sale": "M3"}], "M2", fecha(1, horas=4))
    copia(5, lambda t: o.baja("I1", "I1", "robo", "I1", "I1-nueva", t))
    a.con["I1"] = "I1-nueva"
    ultima = o.baja("M3", "M3-passkey", "perdida", "M2", None, fecha(1, horas=6))
    if copia_la_ultima:
        a.credencial(ultima, o.posicion(), fecha(1, horas=6, minutos=1))


def variante_v19(mat: Material, *, copia_la_ultima: bool = True) -> tuple[dict, str, dict, dict]:
    """V19: V18, con I1 y M3 fuera del órgano mientras el asunto está abierto (D75).

    A I1 se le retira la invitación y M3 sale de la composición. Los dos siguen en el asunto, y se les da de baja
    una passkey después de irse. I1 asiste y vota con la que le queda. Sin `copia_la_ultima`, al asunto le falta
    la copia de la baja de M3, para una manipulación.
    """
    return variante_v18(mat, prefijo="v19/", sustituye=lambda a, o: bajas_de_quien_ya_no_esta(a, o, copia_la_ultima))


VARIANTES = {
    "v1": (variante_v1, "v1-a1.json", "v1-a1-acta.txt", "v1-organo.json", "v1-a1-recibos.json"),
    "v2": (variante_v2, "v2-a1.json", "v2-a1-acta.txt", "v2-organo.json", "v2-a1-recibos.json"),
    "v3": (variante_v3, "v3-a1.json", "v3-a1-acta.txt", "v3-organo.json", "v3-a1-recibos.json"),
    "v4": (variante_v4, "v4-a1.json", "v4-a1-acta.txt", "v4-organo.json", "v4-a1-recibos.json"),
    "v5": (variante_v5, "v5-a1.json", "v5-a1-acta.txt", "v5-organo.json", "v5-a1-recibos.json"),
    "v6": (variante_v6, "v6-a1.json", "v6-a1-acta.txt", "v6-organo.json", "v6-a1-recibos.json"),
    "v7": (variante_v7, "v7-a1.json", "v7-a1-acta.txt", "v7-organo.json", "v7-a1-recibos.json"),
    "v8": (variante_v8, "v8-a1.json", "v8-a1-acta.txt", "v8-organo.json", "v8-a1-recibos.json"),
    "v9": (variante_v9, "v9-a1.json", "v9-a1-acta.txt", "v9-organo.json", "v9-a1-recibos.json"),
    "v10": (variante_v10, "v10-a1.json", "v10-a1-acta.txt", "v10-organo.json", "v10-a1-recibos.json"),
    "v11": (variante_v11, "v11-a1.json", "v11-a1-acta.txt", "v11-organo.json", "v11-a1-recibos.json"),
    "v12": (variante_v12, "v12-a1.json", "v12-a1-acta.txt", "v12-organo.json", "v12-a1-recibos.json"),
    "v13": (variante_v13, "v13-a1.json", "v13-a1-acta.txt", "v13-organo.json", "v13-a1-recibos.json"),
    "v14": (variante_v14, "v14-a1.json", "v14-a1-acta.txt", "v14-organo.json", "v14-a1-recibos.json"),
    "v15": (variante_v15, "v15-a1.json", "v15-a1-acta.txt", "v15-organo.json", "v15-a1-recibos.json"),
    "v16": (variante_v16, "v16-a1.json", "v16-a1-acta.txt", "v16-organo.json", "v16-a1-recibos.json"),
    "v17": (variante_v17, "v17-a1.json", "v17-a1-acta.txt", "v17-organo.json", "v17-a1-recibos.json"),
    "v18": (variante_v18, "v18-a1.json", "v18-a1-acta.txt", "v18-organo.json", "v18-a1-recibos.json"),
    "v19": (variante_v19, "v19-a1.json", "v19-a1-acta.txt", "v19-organo.json", "v19-a1-recibos.json"),
}


def generar(salida: Path) -> None:
    mat = Material()
    salida.mkdir(parents=True, exist_ok=True)
    for construir, fichero, fichero_acta, fichero_organo, fichero_recibos in VARIANTES.values():
        exportacion, acta, organo, recibos = construir(mat)
        escribir_json(salida / fichero, exportacion)
        (salida / fichero_acta).write_text(acta, encoding="utf-8")
        escribir_json(salida / fichero_organo, organo)
        escribir_json(salida / fichero_recibos, recibos)
        print(f"escrito {salida / fichero}, {salida / fichero_acta}, {salida / fichero_organo} "
              f"y {salida / fichero_recibos}")
        if fichero == "v1-a1.json":
            # V1 después de borrar lo vencido, y el libro de actas con su acta (D47, D52).
            escribir_json(salida / LIBRO_V1, libro_de(exportacion, acta))
            escribir_json(salida / BORRADO_V1, borrar_contenidos(copy.deepcopy(exportacion)))
            print(f"escrito {salida / BORRADO_V1} y {salida / LIBRO_V1}")
    # El ancla de confianza va aparte de la exportación: quien verifica no la toma
    # de lo que le da el servidor. En producción es la Lista de confianza de la UE.
    confianza = {
        "formato": "votaciones/v1/confianza",
        "nota": "AC inventadas para el ejemplo. No son reales ni sirven fuera de él.",
        "certificados": [b64u(c.public_bytes(serialization.Encoding.DER)) for c in (mat.ac_cert, mat.ac_ecdsa_cert)],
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

ACTA_PLANTILLA_V11 = """\
Acta del acuerdo A-1 · Junta de prueba · Asociación de Ejemplo
(Ejemplo con datos inventados.)

Sistema seguido: procedimiento escrito y sin sesión. Ningún miembro se opuso
  al procedimiento dentro del plazo (días 0 a 3).
Asunto: contratar un servicio de alojamiento para la web de la asociación.
Propuesta votada: versión v2 (entrada 3 del registro).
Votos (nominal):
  M1, Presidencia: a favor
  M2, Secretaría: bloqueo
  M3, Tesorería: en contra
Recuento: 1 a favor, 1 en contra, 0 abstenciones y 1 bloqueo, que cuenta como en contra.
Exclusiones por conflicto de intereses: ninguna.
Quórum: 3 de 3 miembros con derecho a voto.
Resultado: propuesta rechazada (1 a favor, 2 en contra).
Fecha del último voto: {ultimo_voto}.
Levanta el acta: la Secretaría (M2). Visto bueno: la Presidencia (M1).
Integridad: registro {cabeza} · sello {compromiso}
"""

ACTA_PLANTILLA_V4 = """\
Acta del acuerdo A-1 · Junta de prueba · Asociación de Ejemplo
(Ejemplo con datos inventados.)

Sistema seguido: procedimiento escrito y sin sesión. Ningún miembro se opuso
  al procedimiento dentro del plazo (días 0 a 3).
Asunto: contratar un servicio de alojamiento para la web de la asociación.
Propuesta votada: versión v2 (entrada 3 del registro).
Votos (nominal), con el censo de la apertura:
  M1, Presidencia: a favor
  M2, Secretaría: a favor
  M4, Tesorería: en contra
Exclusiones por conflicto de intereses: ninguna.
Quórum: 3 de 3 miembros con derecho a voto.
Resultado: acuerdo adoptado por mayoría (2 a favor, 1 en contra).
Fecha del último voto: {ultimo_voto}.
Levanta el acta: la Secretaría del censo de la apertura (M2). Visto bueno: la Presidencia (M1).
Integridad: registro {cabeza} · sello {compromiso}
"""

ACTA_PLANTILLA_V5 = """\
Acta del asunto A-1 · Junta de prueba · Asociación de Ejemplo
(Ejemplo con datos inventados.)

Sistema seguido: procedimiento escrito y sin sesión. Ningún miembro se opuso
  al procedimiento dentro del plazo (días 0 a 3).
Asunto: informe de la Tesorería sobre las cuentas del primer trimestre.
Texto del que se da cuenta: versión v2 (entrada 3 del registro).
Votos: no aplica, porque el asunto no se vota.
Exclusiones por conflicto de intereses: ninguna.
Quórum: no aplica, porque el asunto no se vota.
Resultado: se da cuenta; el asunto no se vota.
Fecha del último voto: no aplica, porque el asunto no se vota.
Levanta el acta: la Secretaría (M2). Visto bueno: la Presidencia (M1).
Integridad: registro {cabeza} · sello {compromiso}
"""

ACTA_PLANTILLA_V12 = """\
Acta del asunto A-1 · Junta de prueba · Asociación de Ejemplo
(Ejemplo con datos inventados.)

Sistema seguido: procedimiento escrito y sin sesión. Ningún miembro se opuso
  al procedimiento dentro del plazo (días 0 a 3).
Asunto: informe de la Tesorería sobre las cuentas del primer trimestre.
Texto del que se da cuenta: versión v2 (entrada 4 del registro).
Acuse de lectura de la versión v2: M1, Presidencia; M3, Tesorería.
  Sin acuse: M2, Secretaría.
Votos: no aplica, porque el asunto no se vota.
Exclusiones por conflicto de intereses: ninguna.
Quórum: no aplica, porque el asunto no se vota.
Resultado: se da cuenta; el asunto no se vota.
Fecha del último voto: no aplica, porque el asunto no se vota.
Levanta el acta: la Secretaría (M2). Visto bueno: la Presidencia (M1).
Integridad: registro {cabeza} · sello {compromiso}
"""

ACTA_PLANTILLA_V14 = """\
Acta del acuerdo A-1 · Junta de prueba · Asociación de Ejemplo
(Ejemplo con datos inventados.)

Sistema seguido: procedimiento escrito y sin sesión. Ningún miembro se opuso
  al procedimiento dentro del plazo (días 0 a 3).
Asunto: contratar un servicio de alojamiento para la web de la asociación.
Propuesta votada: versión v2 (entrada 3 del registro).
Votos (nominal):
  M1, Presidencia: a favor
  M2, Secretaría: a favor
Exclusiones por conflicto de intereses: M3.
Quórum: 2 de 2 miembros con derecho a voto en el asunto.
Resultado: acuerdo adoptado por mayoría (2 a favor, 0 en contra).
Fecha del último voto: {ultimo_voto}.
Levanta el acta: la Secretaría (M2). Visto bueno: la Presidencia (M1).
Integridad: registro {cabeza} · sello {compromiso}
"""

ACTA_PLANTILLA_V15 = """\
Acta del acuerdo A-1 · Junta de prueba · Asociación de Ejemplo
(Ejemplo con datos inventados.)

Sistema seguido: sesión presencial.
Convocatoria: la Presidencia (M1), el {convocatoria}, para el {sesion}, en primera
  convocatoria.
Asunto: contratar un servicio de alojamiento para la web de la asociación.
Propuesta votada: versión v1 (entrada 1 del registro).
Asistentes: M1, Presidencia; M2, Secretaría; M3, Tesorería; M4, Vocalía.
  No asiste: M5, Vocalía.
Votos (nominal):
  M1, Presidencia: a favor
  M2, Secretaría: a favor
  M3, Tesorería: en contra
  M4, Vocalía: a favor
Exclusiones por conflicto de intereses: ninguna.
Quórum: 4 de 5 miembros con derecho a voto.
Resultado: acuerdo adoptado por mayoría (3 a favor, 1 en contra).
Fecha del último voto: {ultimo_voto}.
Levanta el acta: la Secretaría (M2). Visto bueno: la Presidencia (M1).
Integridad: registro {cabeza} · sello {compromiso}
"""

ACTA_PLANTILLA_V16 = """\
Acta del acuerdo A-1 · Junta de prueba · Asociación de Ejemplo
(Ejemplo con datos inventados.)

Sistema seguido: sesión presencial.
Convocatoria: la Presidencia (M1), el {convocatoria}, para el {sesion}, en primera
  convocatoria.
Asunto: contratar un servicio de alojamiento para la web de la asociación.
Propuesta votada: versión v1 (entrada 1 del registro).
Asistentes: M1, Presidencia; M2, Secretaría; M3, Tesorería; M4, Vocalía.
Votos (nominal):
  M1, Presidencia: a favor
  M2, Secretaría: a favor
  M3, Tesorería: en contra
  M4, Vocalía: a favor (en papel, registrado)
Votos registrados: 1, en papel. Lo registra la Secretaría (M2) y lo confirma la Presidencia (M1).
Exclusiones por conflicto de intereses: ninguna.
Quórum: 4 de 4 miembros con derecho a voto.
Resultado: acuerdo adoptado por mayoría (3 a favor, 1 en contra).
Fecha del último voto: {ultimo_voto}.
Levanta el acta: la Secretaría (M2). Visto bueno: la Presidencia (M1).
Integridad: registro {cabeza} · sello {compromiso}
"""

ACTA_PLANTILLA_V17 = """\
Acta del acuerdo A-1 · Junta de prueba · Asociación de Ejemplo
(Ejemplo con datos inventados.)

Sistema seguido: sesión telemática.
Convocatoria: la Presidencia (M1), el {convocatoria}, para el {sesion}, en primera
  convocatoria.
Asunto: contratar un servicio de alojamiento para la web de la asociación.
Propuesta votada: versión v1 (entrada 1 del registro).
Asistentes: M1, Presidencia; M2, Secretaría.
Representados: M3, Tesorería, por M1, Presidencia (delegación en la entrada 3 del registro).
Votos (nominal):
  M1, Presidencia: a favor
  M2, Secretaría: en contra
  M3, Tesorería: a favor (lo firma M1, Presidencia, en su nombre)
Exclusiones por conflicto de intereses: ninguna.
Quórum: 3 de 3 miembros con derecho a voto, presentes o representados.
Resultado: acuerdo adoptado por mayoría (2 a favor, 1 en contra).
Fecha del último voto: {ultimo_voto}.
Levanta el acta: la Secretaría (M2). Visto bueno: la Presidencia (M1).
Integridad: registro {cabeza} · sello {compromiso}
"""

ACTA_PLANTILLA_V18 = """\
Acta del acuerdo A-1 · Junta de prueba · Asociación de Ejemplo
(Ejemplo con datos inventados.)

Sistema seguido: sesión telemática.
Convocatoria: la Presidencia (M1), el {convocatoria}, para el {sesion}, en primera
  convocatoria.
Asunto: contratar un servicio de alojamiento para la web de la asociación.
Propuesta votada: versión v1 (entrada 1 del registro).
Votantes invitados, que no son miembros del órgano: I1.
Asistentes: M1, Presidencia; M2, Secretaría; I1, votante invitado. No asiste: M3, Tesorería.
Votos (nominal):
  M1, Presidencia: a favor
  M2, Secretaría: en contra
  I1, votante invitado: a favor
Exclusiones por conflicto de intereses: ninguna.
Quórum: 3 de 4 personas con derecho a voto: 3 miembros y 1 votante invitado.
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


# Ed25519 (RFC 8032, §5.1): solo para saber si un punto es de orden pequeño. OpenSSL acepta
# una clave así, con la que una firma vale para cualquier mensaje; el verificador en Rust
# (`verify_strict`) la rechaza, y el script hace lo mismo (D53).
ED_P = 2**255 - 19
ED_D = -121665 * pow(121666, ED_P - 2, ED_P) % ED_P


def _ed_punto(codificacion: bytes) -> tuple[int, int, int, int] | None:
    """El punto de una codificación de 32 bytes, con `y` reducida módulo p como curve25519-dalek."""
    y = int.from_bytes(codificacion, "little") & ((1 << 255) - 1)
    y %= ED_P
    signo = codificacion[31] >> 7
    x2 = (y * y - 1) * pow(ED_D * y * y + 1, ED_P - 2, ED_P) % ED_P
    x = pow(x2, (ED_P + 3) // 8, ED_P)
    if (x * x - x2) % ED_P != 0:
        x = x * pow(2, (ED_P - 1) // 4, ED_P) % ED_P
    if (x * x - x2) % ED_P != 0 or (x == 0 and signo == 1):
        return None
    if x & 1 != signo:
        x = ED_P - x
    return (x, y, 1, x * y % ED_P)


def _ed_doble(a: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = a
    pa, pb = (y1 - x1) * (y1 - x1) % ED_P, (y1 + x1) * (y1 + x1) % ED_P
    pc, pd = t1 * 2 * ED_D * t1 % ED_P, z1 * 2 * z1 % ED_P
    e, f, g, h = pb - pa, pd - pc, pd + pc, pb + pa
    return (e * f % ED_P, g * h % ED_P, f * g % ED_P, e * h % ED_P)


def ed25519_de_orden_pequeno(codificacion: bytes) -> bool:
    """El punto es de orden 1, 2, 4 u 8: por 8 da el neutro."""
    punto = _ed_punto(codificacion)
    if punto is None:
        return False
    for _ in range(3):
        punto = _ed_doble(punto)
    x, y, z, _ = punto
    return x % ED_P == 0 and (y - z) % ED_P == 0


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
    alg = cred["alg"]
    if alg not in ("ES256", "EdDSA"):
        raise Fallo(f"algoritmo no soportado por este ejemplo: {alg}")
    try:
        clave = serialization.load_der_public_key(de_b64u(cred["clave_publica"]))
    except ValueError:
        clave = None
    firma_bytes = de_b64u(firma["firma"])
    mensaje = auth_data + hashlib.sha256(client_data_bytes).digest()
    # El algoritmo de la credencial y el tipo de su clave tienen que cuadrar (D53).
    try:
        if alg == "EdDSA":
            if not isinstance(clave, Ed25519PublicKey):
                raise Fallo("la clave pública del censo no es Ed25519 en SPKI")
            if len(firma_bytes) != 64:
                raise Fallo("la firma WebAuthn no es Ed25519 (64 bytes)")
            if ed25519_de_orden_pequeno(clave.public_bytes_raw()) or ed25519_de_orden_pequeno(firma_bytes[:32]):
                raise InvalidSignature
            clave.verify(firma_bytes, mensaje)
        else:
            if not (isinstance(clave, ec.EllipticCurvePublicKey) and isinstance(clave.curve, ec.SECP256R1)):
                raise Fallo("la clave pública del censo no es P-256 en SPKI")
            clave.verify(firma_bytes, mensaje, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise Fallo("firma WebAuthn no válida") from None


CLAVE_NO_IMPLEMENTADA = "clave del certificado que este verificador no implementa (RSA, ECDSA con P-256 o P-384)"


def algoritmo_de_clave(cert: x509.Certificate) -> str:
    """RSA, ES256 (ECDSA con P-256, en cuestión: D21) o ECDSA-P384 (D54). Otra clave es un fallo."""
    clave = cert.public_key()
    if isinstance(clave, rsa.RSAPublicKey):
        return "RSA"
    if isinstance(clave, ec.EllipticCurvePublicKey) and isinstance(clave.curve, ec.SECP256R1):
        return "ES256"
    if isinstance(clave, ec.EllipticCurvePublicKey) and isinstance(clave.curve, ec.SECP384R1):
        return "ECDSA-P384"
    raise Fallo(CLAVE_NO_IMPLEMENTADA)


def comprobar_algoritmos_cms(cms: bytes, cert: x509.Certificate, contenido: bytes) -> None:
    """Lo que `openssl` aceptaría y el verificador en Rust no, en su orden: el resumen (SHA-256 o
    SHA-384), la clave del certificado del censo y el algoritmo de la firma, que tiene que cuadrar
    con los dos (D54); después, los atributos firmados de CAdES-B, si los hay (D55)."""
    try:
        [(_, info)] = der_leer(cms)
        [_, (_, datos)] = der_leer(info)
        [(_, signed_data)] = der_leer(datos)
        [(_, firmantes)] = [e for e in der_leer(signed_data) if e[0] == 0x31][-1:]
        [(_, firmante)] = der_leer(firmantes)
        partes = der_leer(firmante)
        atributos = next((c for e, c in partes if e == 0xA0), None)
        partes = [p for p in partes if p[0] != 0xA0]
        der_leer(partes[3][1])
    except (ValueError, IndexError):
        return  # no es el CMS que se espera: lo dice `openssl`
    oid_resumen = der_leer(partes[2][1])[0][1]
    oid_firma = der_leer(partes[3][1])[0][1]
    if oid_resumen not in (OID_SHA256, OID_SHA384):
        raise Fallo("la firma CMS no usa SHA-256 ni SHA-384")
    sha384 = oid_resumen == OID_SHA384
    admitidos = ({OID_RSA, OID_SHA384_RSA if sha384 else OID_SHA256_RSA} if algoritmo_de_clave(cert) == "RSA"
                 else {OID_ECDSA_SHA384 if sha384 else OID_ECDSA_SHA256})
    if oid_firma not in admitidos:
        raise Fallo("la firma CMS usa un algoritmo que este verificador no implementa")
    if atributos is not None:
        comprobar_atributos_cades(atributos, contenido, cert, sha384)


RESUMENES_DEL_CERTIFICADO = {OID_SHA256: hashlib.sha256, OID_SHA384: hashlib.sha384, OID_SHA512: hashlib.sha512}


def comprobar_atributos_cades(atributos: bytes, contenido: bytes, cert: x509.Certificate, sha384: bool) -> None:
    """Los atributos firmados de una firma CAdES-B (D55), en el orden del verificador en Rust.

    La firma sobre ellos y la cadena las comprueba después `openssl`. Los demás atributos
    (signing-time, la política de firma…) no se miran, e issuerSerial tampoco."""
    vistos: dict[bytes, list[list[tuple[int, bytes]]]] = {}
    for _, atributo in der_leer(atributos):
        (_, oid), (_, valores) = der_leer(atributo)
        vistos.setdefault(oid, []).append(der_leer(valores))
    for oid in (OID_CONTENT_TYPE, OID_MESSAGE_DIGEST, OID_SIGNING_CERTIFICATE, OID_SIGNING_CERTIFICATE_V2):
        if oid in vistos and (len(vistos[oid]) > 1 or len(vistos[oid][0]) != 1):
            raise Fallo("la firma CMS repite un atributo firmado o le da más de un valor")
    if OID_CONTENT_TYPE not in vistos or OID_MESSAGE_DIGEST not in vistos:
        raise Fallo("la firma CMS no lleva los atributos firmados content-type y message-digest")
    if vistos[OID_CONTENT_TYPE][0][0] != (0x06, OID_DATA):
        raise Fallo("el atributo content-type de la firma CMS no es id-data")
    resumen = (hashlib.sha384 if sha384 else hashlib.sha256)(contenido).digest()
    if vistos[OID_MESSAGE_DIGEST][0][0] != (0x04, resumen):
        raise Fallo("el atributo message-digest de la firma CMS no es el resumen del acto")
    if OID_SIGNING_CERTIFICATE in vistos:
        raise Fallo("la firma CMS usa signing-certificate con SHA-1: hace falta signing-certificate-v2")
    if OID_SIGNING_CERTIFICATE_V2 in vistos:
        no_es = "el atributo signing-certificate-v2 de la firma CMS no es el certificado del censo"
        try:
            [(etiqueta, valor)] = vistos[OID_SIGNING_CERTIFICATE_V2][0]
            (e_certs, certs), *_ = der_leer(valor)
            (e_id, id_cert), *_ = der_leer(certs)
            campos = der_leer(id_cert)
            if (etiqueta, e_certs, e_id) != (0x30, 0x30, 0x30):
                raise ValueError
            oid_hash = OID_SHA256
            if campos[0][0] == 0x30:  # hashAlgorithm, si no es el valor por defecto
                oid_hash = der_leer(campos[0][1])[0][1]
                campos = campos[1:]
            etiqueta_hash, hash_cert = campos[0]
        except (ValueError, IndexError):
            raise Fallo(no_es) from None
        if oid_hash not in RESUMENES_DEL_CERTIFICADO:
            raise Fallo("el atributo signing-certificate-v2 de la firma CMS no usa SHA-256, SHA-384 ni SHA-512")
        cert_der = cert.public_bytes(serialization.Encoding.DER)
        if (etiqueta_hash, hash_cert) != (0x04, RESUMENES_DEL_CERTIFICADO[oid_hash](cert_der).digest()):
            raise Fallo(no_es)


def verificar_certificado(acto: dict, firma: dict, cred: dict, ac_pem: bytes) -> None:
    """Firma CMS con `openssl cms -verify`: firma, cadena hasta la AC y firmante del censo.

    Antes, lo que `openssl` acepta y el verificador en Rust no (D54)."""
    comprobar_algoritmos_cms(de_b64u(firma["cms"]), x509.load_der_x509_certificate(de_b64u(cred["certificado"])),
                             jcs(acto))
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


def verificar_firma(acto: dict, firma: dict, miembro: dict, instancia: dict, ac_pem: bytes) -> None:
    """La firma de `miembro` sobre el acto, con una de sus credenciales."""
    creds = [c for c in miembro["credenciales"] if c["metodo"] == firma["metodo"]]
    if firma["metodo"] == "webauthn":
        creds = [c for c in creds if c["id"] == firma["credencial"]]
        if not creds:
            raise Fallo("credencial que no está en el censo")
        verificar_webauthn(acto, firma, creds[0], instancia)
    elif firma["metodo"] == "certificado":
        if not creds:
            raise Fallo("el miembro no tiene certificado en el censo")
        # Con varios certificados (un alta, D37), vale el que firma; si no, el fallo del primero.
        primero = None
        for cred in creds:
            try:
                verificar_certificado(acto, firma, cred, ac_pem)
                return
            except Fallo as ex:
                primero = primero or ex
        raise primero
    else:
        raise Fallo(f"método de firma desconocido: {firma['metodo']}")


TIPOS_CREDENCIAL = ("alta_credencial", "baja_credencial")
MOTIVOS_BAJA = ("perdida", "robo", "sustitucion")


def leer_da_fe(yaml: str) -> str | None:
    """El cargo de `credenciales.da_fe` de las reglas (D16, D37).

    El script no tiene un lector de YAML: solo entiende la forma
    `da_fe: { cargo: … }`, que es la de las reglas de ejemplo. El verificador en
    Rust lee las reglas con el motor.
    """
    m = re.search(r"^\s*da_fe:\s*\{\s*cargo:\s*([A-Za-z0-9_]+)\s*\}\s*$", yaml, re.M)
    return m[1] if m else None


def leer_cargos_del_acta(yaml: str) -> dict[str, str]:
    """El cargo de cada papel del acta (`levanta`, `visa`) de las reglas (R9, D50).

    Como `leer_da_fe`, solo entiende la forma `levanta: { cargo: … }` de las
    reglas de ejemplo, dentro del bloque `acta:`.
    """
    bloque = re.search(r"^acta:\n((?:[ \t]+.*\n?)*)", yaml, re.M)
    if not bloque:
        return {}
    return dict(re.findall(r"^\s*(levanta|visa):\s*\{\s*cargo:\s*([A-Za-z0-9_]+)\s*\}\s*$", bloque[1], re.M))


def leer_se_puede_cambiar_el_voto(yaml: str) -> bool:
    """Si las reglas permiten cambiar el voto hasta el cierre (R7, D67).

    Solo entiende la forma de las reglas de ejemplo. Si no encuentra el campo,
    que el esquema exige, True: vale el último voto, como en el verificador en
    Rust cuando no puede leer las reglas.
    """
    m = re.search(r"^\s*se_puede_cambiar_hasta_el_cierre:\s*(true|false)\s*(?:#.*)?$", yaml, re.M)
    return m is None or m[1] == "true"


def leer_conflicto_excluye_de_votar(yaml: str) -> bool:
    """Si las reglas excluyen de la votación a quien declara un conflicto de intereses (R5, D69).

    Solo entiende la forma de las reglas de ejemplo. Si no encuentra el campo,
    que el esquema exige, False, como el verificador en Rust sin reglas.
    """
    m = re.search(r"^\s*excluye_de:\s*\[([^\]]*)\]", yaml, re.M)
    return m is not None and "votacion" in [x.strip() for x in m[1].split(",")]


def leer_cargos_de_lo_registrado(yaml: str) -> list[str]:
    """Los cargos de quien registra y de quien confirma los votos fuera de la plataforma (D68), en ese orden.

    Solo entiende la forma `registra: { cargo: … }`. Vacía si las reglas no los admiten.
    """
    bloque = re.search(r"^  fuera_de_la_plataforma:\n((?:    .*\n?)*)", yaml, re.M)
    cargos = dict(re.findall(r"^\s*(registra|confirma):\s*\{\s*cargo:\s*([A-Za-z0-9_]+)\s*\}\s*$",
                             bloque[1] if bloque else "", re.M))
    return [cargos["registra"], cargos["confirma"]] if len(cargos) == 2 else []


def leer_delegacion(yaml: str) -> dict:
    """La delegación de voto de las reglas (R8): si se permite, en quién y cuántas puede recibir una persona.

    Solo entiende la forma de las reglas de ejemplo. Si no encuentra algo, no se permite.
    """
    bloque = re.search(r"^delegacion:\n((?:  .*\n)*)", yaml, re.M)
    campos = dict(re.findall(r"^  (\w+):\s*(\w+)\s*(?:#.*)?$", bloque[1] if bloque else "", re.M))
    return {"permitida": campos.get("permitida") == "true", "en": campos.get("en"),
            "maximo": int(campos["maximo_por_persona"]) if "maximo_por_persona" in campos else None}


def presentes_en(sesion: list[dict], convocatoria: str, antes_de: int, firmaron: set[str]) -> set[str]:
    """Quiénes asisten a una convocatoria justo antes de la entrada `antes_de` (D23).

    `sesion` son las asistencias y las retiradas, en el orden de la cadena. Lo que registraron otros no vale contra
    lo que firmó el titular: la retirada de quien está en `firmaron`, que firmó su voto en la ronda, ni la
    asistencia de quien firmó antes su retirada (D68).
    """
    presentes: set[str] = set()
    se_fueron: set[str] = set()
    for x in sesion:
        if x["convocatoria"] != convocatoria or x["i"] >= antes_de:
            continue
        m = x["miembro"]
        if x["registrado"]:
            if m in (se_fueron if x["entra"] else firmaron):
                continue
        elif x["entra"]:
            se_fueron.discard(m)
        else:
            se_fueron.add(m)
        (presentes.add if x["entra"] else presentes.discard)(m)
    return presentes


def delegaciones_sin_efecto(delegaciones: list[dict], r8: dict, censo: dict[str, dict], convocatoria: str,
                            antes_de: int, presentes: set[str]) -> dict[int, str | None]:
    """Cada delegación de una convocatoria anterior a la entrada `antes_de`, y por qué no cuenta (D70).

    De cada miembro manda la última. Si alguien recibe más del máximo, cuentan las primeras. `None` si cuenta.
    """
    todas = [d for d in delegaciones if d["convocatoria"] == convocatoria and d["i"] < antes_de]
    ultimas = {d["de"]: d["i"] for d in todas}
    recibidas: dict[str, int] = {}
    motivos: dict[int, str | None] = {}
    for d in todas:
        de, en = d["de"], d["en"]
        motivo = None
        if not r8["permitida"]:
            motivo = "las reglas no admiten la delegación de voto"
        elif de == en:
            motivo = "nadie delega en sí mismo"
        elif r8["en"] not in ("miembros_con_voto", "cualquier_miembro") or (
                r8["en"] == "miembros_con_voto" and not censo[en]["voto"]):
            motivo = f"{en} no puede recibir la delegación"
        elif ultimas[de] != d["i"]:
            motivo = f"{de} delegó después otra vez"
        elif de in presentes:
            motivo = f"{de} asiste"
        elif en not in presentes:
            motivo = f"{en} no asiste"
        elif r8["maximo"] is not None and recibidas.get(en, 0) >= r8["maximo"]:
            motivo = f"{en} ya recibe el máximo de delegaciones"
        else:
            recibidas[en] = recibidas.get(en, 0) + 1
        motivos[d["i"]] = motivo
    return motivos


CAMPOS_DE_LO_REGISTRADO = {"formato", "organo", "asunto", "tipo", "apertura", "cabeza", "convocatoria", "que", "fecha"}


def comprobar_registrado(contenido, exp: dict, a: dict, h_apertura: str, cabezas: list[str], censo: dict[str, dict],
                         activas: dict[str, list[dict]], dadas_de_baja: dict[str, set[str]],
                         convocatorias: dict[str, int], rondas: dict[int, str], rondas_desde: dict[int, int],
                         asisten: dict[tuple[str, str], bool], ac_pem: bytes) -> tuple[dict, list[str], list[str]]:
    """Una entrada `registrado_en_sesion` (D68): el acto, de quién es lo que registra y quiénes lo firman.

    `cabezas` son las de las entradas anteriores. `asisten` dice si cada miembro sigue en la sesión de cada
    convocatoria, según lo que ha firmado él.
    """
    acto = contenido.get("acto") if isinstance(contenido, dict) else None
    firmas = contenido.get("firmas") if isinstance(contenido, dict) else None
    if not isinstance(acto, dict) or not isinstance(firmas, list):
        raise Fallo("no lleva un acto y sus dos firmas")
    if acto.get("formato") != ETIQUETA_ACTO or acto.get("tipo") != "registrado_en_sesion":
        raise Fallo("el acto no es del tipo de la entrada")
    if acto.get("asunto") != exp["asunto"] or acto.get("organo") != exp["organo"]:
        raise Fallo("el acto es de otro asunto")
    if acto.get("apertura") != h_apertura:
        raise Fallo("el acto no apunta a la apertura de este asunto")
    if acto.get("cabeza") not in cabezas:
        raise Fallo("la cabeza que vio quien firma no es la de una entrada anterior del registro")
    vista = cabezas.index(acto["cabeza"])

    # La forma: justo los campos de lo que se registra
    que = acto.get("que")
    if que not in ("asistencia", "retirada", "conflicto", "voto"):
        raise Fallo("lo que registra no es una asistencia, una retirada, un conflicto ni votos")
    campos = CAMPOS_DE_LO_REGISTRADO | ({"medio", "ronda", "sha256_texto", "votos"} if que == "voto" else {"miembros"})
    if set(acto) - {"registro_organo"} != campos:
        raise Fallo(f"no lleva justo los campos de un acto que registra «{que}»")

    convocatoria = acto["convocatoria"]
    if not isinstance(convocatoria, str) or convocatoria not in convocatorias:
        raise Fallo("el acto no apunta a una convocatoria anterior del registro")
    if vista < convocatorias[convocatoria]:
        raise Fallo("quien firma no vio su convocatoria")

    # Con votos, sobre el texto de su ronda y en la sesión en la que se abrió
    if que == "voto":
        ronda = acto["ronda"]
        if not isinstance(ronda, int) or isinstance(ronda, bool) or vista < rondas_desde.get(ronda, len(cabezas)):
            raise Fallo("quien registra los votos no vio la apertura de su ronda")
        anteriores = [c for c in convocatorias.values() if c < rondas_desde[ronda]]
        if not anteriores or max(anteriores) != convocatorias[convocatoria]:
            raise Fallo("la convocatoria no es la de la sesión en la que se abrió la ronda")
        if rondas[ronda] != acto["sha256_texto"]:
            raise Fallo("los votos no son sobre el texto fijado en su ronda")
        votos = acto["votos"] if isinstance(acto["votos"], list) else []
        legibles = all(isinstance(v, dict) and set(v) == {"miembro", "opcion"} and isinstance(v["miembro"], str)
                       and isinstance(v["opcion"], str) for v in votos)
        miembros = [v["miembro"] for v in votos] if legibles else []
    else:
        miembros = acto["miembros"] if isinstance(acto["miembros"], list) else []
        if not all(isinstance(m, str) for m in miembros):
            miembros = []
    if not miembros:
        raise Fallo("la lista de miembros está vacía o no se puede leer")
    vistos: set[str] = set()
    for m in miembros:
        if m in vistos:
            raise Fallo(f"{m} está más de una vez en la lista")
        vistos.add(m)
        if m not in censo:
            raise Fallo(f"{m} está en la lista y no en el censo")
        if que == "voto" and censo[m].get("voto") is not True:
            raise Fallo(f"registra el voto de {m}, que no tiene voto")

    # Las dos firmas: de dos miembros que están en la sesión y no en la lista
    if len(firmas) != 2 or not all(isinstance(f, dict) and set(f) == {"miembro", "firma"}
                                   and isinstance(f["miembro"], str) for f in firmas):
        raise Fallo("lleva dos firmas: la de quien registra y la de quien confirma")
    registra, confirma = firmas[0]["miembro"], firmas[1]["miembro"]
    if registra == confirma:
        raise Fallo(f"{registra} registra y confirma: tienen que ser dos miembros")
    for f in firmas:
        m, firma = f["miembro"], f["firma"]
        if m not in censo:
            raise Fallo(f"{m} firma y no está en el censo")
        if m in vistos:
            raise Fallo(f"{m} firma y está en la lista: nadie registra lo suyo")
        if not asisten.get((m, convocatoria)):
            raise Fallo(f"{m} no ha firmado su asistencia a esa convocatoria, o ha firmado después su retirada")
        if firma.get("metodo") == "webauthn" and firma.get("credencial") in dadas_de_baja[m]:
            raise Fallo(f"firma de {m}: credencial dada de baja")
        try:
            verificar_firma(acto, firma, {**censo[m], "credenciales": activas[m]}, a["instancia"], ac_pem)
        except Fallo as ex:
            raise Fallo(f"firma de {m}: {ex}") from None
    return acto, miembros, [registra, confirma]


def comprobar_credencial(acto, firmas, tipo: str | None, organo: str, miembros: dict[str, dict],
                         activas: dict[str, list[dict]], instancia: dict, da_fe: str | None, ac_pem: bytes,
                         avisar, cabezas: list[str] | None = None, fuera_del_censo=None, otro_cargo=None,
                         invitados: dict[str, dict] | None = None, abre: str | None = None,
                         salieron: dict[str, list[dict]] | None = None) -> str:
    """Un alta o una baja de credencial (D37) con las credenciales activas; si vale, la aplica a `activas`.

    `tipo` es el de la entrada del registro del órgano, o None en la copia de un
    asunto. `cabezas` son las de las entradas anteriores del registro del
    órgano, si se tienen. Sin `da_fe`, avisa de que no comprueba el cargo.

    En la copia de un asunto, quien da fe puede no estar en su censo, porque
    entró en el órgano después de la apertura (D42). Su firma solo se comprueba
    con el registro del órgano (paso 9): se llama a `fuera_del_censo` con su
    seudónimo y no se comprueba aquí.

    En la copia de un asunto, quien da fe puede tener en el censo otro cargo que
    el de las reglas del asunto, porque el cargo que da fe cambió en el registro
    del órgano después de la apertura (D51). Su firma se comprueba, pero su cargo
    solo con el registro del órgano (paso 9): se llama a `otro_cargo` con su
    seudónimo.

    `invitados` son los votantes invitados (D72), con sus credenciales también en
    `activas`: las dan de alta y de baja como un miembro, y nunca dan fe. `abre` es
    quien abrió el asunto, en su copia: no da fe de la credencial de un invitado (D74).

    `salieron` son las credenciales que tenía activas quien ya no está en ninguna de
    las dos listas del registro del órgano: se pueden dar de baja, y no de alta (D75).
    """
    invitados = invitados or {}
    salieron = {} if salieron is None else salieron
    if (not isinstance(acto, dict) or acto.get("formato") != ETIQUETA_ACTO
            or acto.get("tipo") not in TIPOS_CREDENCIAL or (tipo is not None and acto["tipo"] != tipo)
            or acto.get("organo") != organo or "asunto" not in acto or acto["asunto"] is not None):
        raise Fallo("el acto no es un alta ni una baja de este órgano")
    if cabezas is not None and acto.get("cabeza") not in cabezas:
        raise Fallo("la cabeza que vio quien firma no es la de una entrada anterior del registro")
    m = acto.get("miembro")
    se_fue = m not in miembros and m not in invitados
    if se_fue and (acto["tipo"] != "baja_credencial" or m not in salieron):
        raise Fallo("el miembro no está en la composición")
    # De dónde se quita la credencial, en una baja
    suyas_en = salieron if se_fue else activas
    cred = acto.get("credencial")
    if not isinstance(cred, dict):
        raise Fallo("la credencial no se puede leer")
    activa = any(jcs(c) == jcs(cred) for c in suyas_en[m])
    # Un invitado no comparte credencial con nadie (D72)
    de_otro = any(jcs(c) == jcs(cred) for x, suyas in activas.items()
                  if x != m and (x in invitados or m in invitados) for c in suyas)
    if not isinstance(firmas, list):
        raise Fallo("«firmas» no es una lista")

    def firmante(f, propia: bool = False) -> str:
        """Un miembro o, si `propia`, también el invitado de la credencial."""
        s = f.get("miembro") if isinstance(f, dict) else None
        if s not in miembros and not (propia and s == m):
            raise Fallo(f"firma de {s}: no está en la composición")
        return s

    def firma_de(s: str, f: dict, credenciales: list[dict], que: str = "") -> None:
        try:
            persona = miembros.get(s) or invitados.get(s) or {"miembro": s}
            verificar_firma(acto, f["firma"], {**persona, "credenciales": credenciales}, instancia, ac_pem)
        except Fallo as ex:
            raise Fallo(f"firma de {s}{que}: {ex}") from None

    def fuera(f) -> str | None:
        """Quien da fe en la copia de un asunto, si no está en su censo (D42)."""
        s = f.get("miembro") if isinstance(f, dict) else None
        if (tipo is None and fuera_del_censo is not None and isinstance(s, str) and s not in miembros
                and s not in invitados):
            fuera_del_censo(s)
            return s
        return None

    if acto["tipo"] == "alta_credencial":
        if activa or de_otro:
            raise Fallo("la credencial ya está activa")
        if len(firmas) != 2:
            raise Fallo("un alta lleva dos firmas: la de la credencial nueva y la de quien da fe")
        if not isinstance(firmas[0], dict) or firmas[0].get("miembro") != m:
            raise Fallo("la primera firma no es la del miembro con la credencial nueva")
        firma_de(m, firmas[0], [cred], " con la credencial nueva")
        if (abre is not None and m in invitados and isinstance(firmas[1], dict)
                and firmas[1].get("miembro") == abre):
            raise Fallo(f"{abre} abrió el asunto y da fe de una credencial de {m}, votante invitado")
        if s := fuera(firmas[1]):
            activas[m].append(cred)
            return f"alta de una credencial de {m}, firmada con ella y por {s}, que no está en el censo"
        s = firmante(firmas[1])
        if da_fe is not None and miembros[s]["cargo"] != da_fe:
            if tipo is not None or otro_cargo is None:
                raise Fallo(f"firma de {s}: no tiene el cargo que da fe ({da_fe})")
            firma_de(s, firmas[1], activas[s])
            otro_cargo(s)
            activas[m].append(cred)
            return f"alta de una credencial de {m}, firmada con ella y por {s}, con otro cargo que el de las reglas"
        firma_de(s, firmas[1], activas[s])
        if da_fe is None:
            avisar(f"sin las reglas no se comprueba que {s} tenga el cargo que da fe")
        activas[m].append(cred)
        return f"alta de una credencial de {m}, firmada con ella y por {s}"
    if not activa:
        raise Fallo("la credencial no está activa")
    if acto.get("motivo") not in MOTIVOS_BAJA:
        raise Fallo("el motivo no es perdida, robo ni sustitucion")
    if len(firmas) != 1:
        raise Fallo("una baja lleva una firma")
    if s := fuera(firmas[0]):
        suyas_en[m] = [c for c in suyas_en[m] if jcs(c) != jcs(cred)]
        return f"baja de una credencial de {m} ({acto['motivo']}), firmada por {s}, que no está en el censo"
    s = firmante(firmas[0], propia=True)
    con_otro_cargo = s != m and da_fe is not None and miembros[s]["cargo"] != da_fe
    if con_otro_cargo and (tipo is not None or otro_cargo is None):
        raise Fallo(f"firma de {s}: no es el miembro ni tiene el cargo que da fe ({da_fe})")
    firma_de(s, firmas[0], [c for c in (suyas_en if s == m else activas)[s] if jcs(c) != jcs(cred)])
    if con_otro_cargo:
        otro_cargo(s)
        suyas_en[m] = [c for c in suyas_en[m] if jcs(c) != jcs(cred)]
        return (f"baja de una credencial de {m} ({acto['motivo']}), firmada por {s}, "
                "con otro cargo que el de las reglas")
    if s != m and da_fe is None:
        avisar(f"sin las reglas no se comprueba que {s} tenga el cargo que da fe")
    suyas_en[m] = [c for c in suyas_en[m] if jcs(c) != jcs(cred)]
    ya_no_esta = ", que ya no está en el órgano ni entre sus invitados" if se_fue else ""
    return f"baja de una credencial de {m}{ya_no_esta} ({acto['motivo']}), firmada por {s}"


ID = re.compile(r"[a-z][a-z0-9_]*")
MOTIVOS_CLAVE = ("rotacion", "compromiso")


def comprobar_composicion(acto, firmas, organo: str, miembros: dict[str, dict], activas: dict[str, list[dict]],
                          estuvieron: set[str], instancia: dict, da_fe: str | None, ac_pem: bytes, avisar,
                          cabezas: list[str]) -> tuple[str, str | None]:
    """Un cambio de composición del registro del órgano (D42); si vale, lo aplica a `miembros` y `activas`.

    `miembros` es un diccionario en el orden de la composición: los que entran
    van al final. `estuvieron` son los seudónimos que han estado alguna vez.
    `da_fe` es el cargo que da fe antes del cambio. Devuelve lo que se ha
    comprobado y el cargo nuevo que da fe, si el acto lo cambia (D51).
    """
    if (not isinstance(acto, dict) or acto.get("formato") != ETIQUETA_ACTO or acto.get("tipo") != "composicion"
            or acto.get("organo") != organo or "asunto" not in acto or acto["asunto"] is not None):
        raise Fallo("el acto no es un cambio de composición de este órgano")
    if acto.get("cabeza") not in cabezas:
        raise Fallo("la cabeza que vio quien firma no es la de una entrada anterior del registro")
    cambios = acto.get("cambios")
    if not isinstance(cambios, list) or not cambios:
        raise Fallo("«cambios» no es una lista con algún cambio")
    # El estado después del cambio, aplicado en orden
    nuevos = {m: dict(v) for m, v in miembros.items()}
    nuevas = {m: list(v) for m, v in activas.items()}
    vistos: set[str] = set()
    entran: list[tuple[str, dict]] = []
    sin_credencial: list[str] = []
    resumen = []
    nuevo_da_fe = None
    for c in cambios:
        claves = set(c) if isinstance(c, dict) else set()
        if "da_fe" in claves:
            if claves != {"da_fe", "antes"}:
                raise Fallo("el cambio del cargo que da fe no lleva justo da_fe y antes")
            if not all(isinstance(c[k], str) and ID.fullmatch(c[k]) for k in ("da_fe", "antes")):
                raise Fallo("el cargo que da fe no se puede leer")
            if nuevo_da_fe is not None:
                raise Fallo("el cargo que da fe cambia más de una vez en el cambio")
            if da_fe is not None and c["antes"] != da_fe:
                raise Fallo(f"el cargo que da fe antes del cambio es {da_fe}, no {c['antes']}")
            if c["da_fe"] == c["antes"]:
                raise Fallo("el cambio del cargo que da fe no cambia nada")
            nuevo_da_fe = c["da_fe"]
            resumen.append(f"el cargo que da fe pasa de {c['antes']} a {c['da_fe']}")
            continue
        m = next((c[k] for k in ("entra", "sale", "cambia") if k in claves), None)
        if not isinstance(m, str):
            raise Fallo("un cambio no es entra, sale ni cambia")
        if m in vistos:
            raise Fallo(f"{m} está más de una vez en el cambio")
        vistos.add(m)
        if "entra" in claves:
            if claves not in ({"entra", "cargo", "voto", "credencial"}, {"entra", "cargo", "voto"}):
                raise Fallo(f"la entrada de {m} no lleva justo cargo, voto y credencial")
            if m in estuvieron:
                raise Fallo(f"{m} ya está o estuvo en el órgano")
            if not isinstance(c["cargo"], str) or not ID.fullmatch(c["cargo"]) or not isinstance(c["voto"], bool):
                raise Fallo(f"el cargo o el voto de {m} no se pueden leer")
            if "credencial" not in claves:
                # No firma, y lo respalda quien da fe (D68)
                nuevos[m] = {"miembro": m, "cargo": c["cargo"], "voto": c["voto"], "credenciales": []}
                nuevas[m] = []
                sin_credencial.append(m)
                resumen.append(f"entra {m} ({c['cargo']}), sin credencial")
                continue
            cred = c["credencial"]
            if not isinstance(cred, dict):
                raise Fallo(f"la credencial de {m} no se puede leer")
            if any(jcs(x) == jcs(cred) for lista in nuevas.values() for x in lista):
                raise Fallo(f"la credencial de {m} ya está activa")
            nuevos[m] = {"miembro": m, "cargo": c["cargo"], "voto": c["voto"], "credenciales": [cred]}
            nuevas[m] = [cred]
            entran.append((m, cred))
            resumen.append(f"entra {m} ({c['cargo']})")
        elif "sale" in claves:
            if claves != {"sale"}:
                raise Fallo(f"la salida de {m} lleva algo más")
            if m not in nuevos:
                raise Fallo(f"{m} no está en la composición")
            del nuevos[m], nuevas[m]
            resumen.append(f"sale {m}")
        else:
            if claves != {"cambia", "cargo", "voto"}:
                raise Fallo(f"el cambio de {m} no lleva justo cargo y voto")
            if m not in nuevos:
                raise Fallo(f"{m} no está en la composición")
            if not isinstance(c["cargo"], str) or not ID.fullmatch(c["cargo"]) or not isinstance(c["voto"], bool):
                raise Fallo(f"el cargo o el voto de {m} no se pueden leer")
            if (c["cargo"], c["voto"]) == (nuevos[m]["cargo"], nuevos[m]["voto"]):
                raise Fallo(f"el cambio de {m} no cambia nada")
            nuevos[m] = {**nuevos[m], "cargo": c["cargo"], "voto": c["voto"]}
            resumen.append(f"cambia {m} ({c['cargo']}, {'con' if c['voto'] else 'sin'} voto)")

    # Las firmas: cada miembro que entra, con su credencial nueva, y al final quien da fe
    if not isinstance(firmas, list) or len(firmas) != len(entran) + 1:
        raise Fallo("un cambio de composición lleva la firma de cada miembro que entra y la de quien da fe")
    for f, (m, cred) in zip(firmas, entran):
        if not isinstance(f, dict) or f.get("miembro") != m:
            raise Fallo(f"falta la firma de {m}, que entra, en su sitio")
        try:
            verificar_firma(acto, f["firma"], nuevos[m], instancia, ac_pem)
        except Fallo as ex:
            raise Fallo(f"firma de {m} con la credencial nueva: {ex}") from None
    f = firmas[-1]
    s = f.get("miembro") if isinstance(f, dict) else None
    if s not in miembros:
        raise Fallo(f"firma de {s}: no está en la composición")
    if da_fe is not None and miembros[s]["cargo"] != da_fe:
        raise Fallo(f"firma de {s}: no tiene el cargo que da fe ({da_fe})")
    try:
        verificar_firma(acto, f["firma"], {**miembros[s], "credenciales": activas[s]}, instancia, ac_pem)
    except Fallo as ex:
        raise Fallo(f"firma de {s}: {ex}") from None
    if sin_credencial:
        avisar(f"{len(sin_credencial)} miembro(s) sin credencial ({', '.join(sin_credencial)}): "
               "los respalda solo la firma de quien da fe")
    despues = nuevo_da_fe if nuevo_da_fe is not None else da_fe
    if da_fe is None:
        avisar(f"sin las reglas no se comprueba que {s} tenga el cargo que da fe, ni que quede alguien con él")
    # Quien entra ahora sin credencial no puede dar fe de nada (D68)
    elif not any(v["cargo"] == despues and m not in sin_credencial for m, v in nuevos.items()):
        raise Fallo(f"después del cambio no queda ningún miembro con el cargo que da fe ({despues})")

    miembros.clear()
    miembros.update(nuevos)
    activas.clear()
    activas.update(nuevas)
    estuvieron.update(m for m, _ in entran)
    estuvieron.update(sin_credencial)
    return f"{', '.join(resumen)}; firmado por {' y '.join([m for m, _ in entran] + [s])}", nuevo_da_fe


def comprobar_invitados(acto, firmas, organo: str, miembros: dict[str, dict], invitados: dict[str, dict],
                        activas: dict[str, list[dict]], estuvieron: set[str], instancia: dict, da_fe: str | None,
                        ac_pem: bytes, avisar, cabezas: list[str]) -> tuple[str, str]:
    """Las invitaciones del registro del órgano (D72); si valen, las aplica a `invitados` y `activas`.

    Los invitados son una lista aparte de la composición: no tienen cargo, y estar
    en ella no les da voto en ningún asunto. `estuvieron` son los seudónimos que han
    estado alguna vez en cualquiera de las dos. Devuelve lo que se ha comprobado y
    quién da fe.
    """
    if (not isinstance(acto, dict) or acto.get("formato") != ETIQUETA_ACTO or acto.get("tipo") != "invitados"
            or acto.get("organo") != organo or "asunto" not in acto or acto["asunto"] is not None):
        raise Fallo("el acto no es de los invitados de este órgano")
    if acto.get("cabeza") not in cabezas:
        raise Fallo("la cabeza que vio quien firma no es la de una entrada anterior del registro")
    cambios = acto.get("cambios")
    if not isinstance(cambios, list) or not cambios:
        raise Fallo("«cambios» no es una lista con algún cambio")
    nuevos = dict(invitados)
    nuevas = {m: list(v) for m, v in activas.items()}
    vistos: set[str] = set()
    entran: list[tuple[str, dict]] = []
    resumen = []
    for c in cambios:
        claves = set(c) if isinstance(c, dict) else set()
        m = next((c[k] for k in ("invita", "retira") if k in claves), None)
        if not isinstance(m, str):
            raise Fallo("un cambio no es invita ni retira")
        if m in vistos:
            raise Fallo(f"{m} está más de una vez en el cambio")
        vistos.add(m)
        if "invita" in claves:
            if claves != {"invita", "credencial"}:
                raise Fallo(f"la invitación de {m} no lleva justo su credencial")
            if m in estuvieron:
                raise Fallo(f"{m} ya está o estuvo en el órgano o entre sus invitados")
            cred = c["credencial"]
            if not isinstance(cred, dict):
                raise Fallo(f"la credencial de {m} no se puede leer")
            if any(jcs(x) == jcs(cred) for lista in nuevas.values() for x in lista):
                raise Fallo(f"la credencial de {m} ya está activa")
            nuevos[m] = {"miembro": m}
            nuevas[m] = [cred]
            entran.append((m, cred))
            resumen.append(f"invita a {m}")
        else:
            if claves != {"retira"}:
                raise Fallo(f"la retirada de la invitación de {m} lleva algo más")
            if m not in nuevos:
                raise Fallo(f"{m} no está entre los invitados")
            del nuevos[m], nuevas[m]
            resumen.append(f"retira la invitación de {m}")

    # Las firmas: cada invitado, con su credencial nueva, y al final quien da fe
    if not isinstance(firmas, list) or len(firmas) != len(entran) + 1:
        raise Fallo("el acto lleva la firma de cada persona a la que invita y la de quien da fe")
    for f, (m, cred) in zip(firmas, entran):
        if not isinstance(f, dict) or f.get("miembro") != m:
            raise Fallo(f"falta la firma de {m}, a quien invita, en su sitio")
        try:
            verificar_firma(acto, f["firma"], {"miembro": m, "credenciales": [cred]}, instancia, ac_pem)
        except Fallo as ex:
            raise Fallo(f"firma de {m} con la credencial nueva: {ex}") from None
    f = firmas[-1]
    s = f.get("miembro") if isinstance(f, dict) else None
    if s not in miembros:
        raise Fallo(f"firma de {s}: no está en la composición")
    if da_fe is not None and miembros[s]["cargo"] != da_fe:
        raise Fallo(f"firma de {s}: no tiene el cargo que da fe ({da_fe})")
    try:
        verificar_firma(acto, f["firma"], {**miembros[s], "credenciales": activas[s]}, instancia, ac_pem)
    except Fallo as ex:
        raise Fallo(f"firma de {s}: {ex}") from None
    if da_fe is None:
        avisar(f"sin las reglas no se comprueba que {s} tenga el cargo que da fe")

    invitados.clear()
    invitados.update(nuevos)
    activas.clear()
    activas.update(nuevas)
    estuvieron.update(m for m, _ in entran)
    return f"{', '.join(resumen)}; firmado por {' y '.join([m for m, _ in entran] + [s])}", s


# Lo que puede firmar un votante invitado en un asunto (D72)
ACTOS_DE_UN_INVITADO = ("voto", "asistencia", "retirada", "conflicto")


def leer_invitados(a: dict, censo: dict[str, dict]) -> dict[str, dict]:
    """Los votantes invitados de la apertura (D72), cada uno con sus credenciales. Sin el campo, ninguno."""
    if "invitados" not in a:
        return {}
    if not isinstance(a["invitados"], list) or not a["invitados"]:
        raise Fallo("«invitados» no es una lista con algún votante invitado")
    invitados: dict[str, dict] = {}
    usadas = {jcs(c) for m in censo.values() for c in m["credenciales"]}
    for x in a["invitados"]:
        if (not isinstance(x, dict) or set(x) != {"miembro", "credenciales"} or not isinstance(x["miembro"], str)
                or not isinstance(x["credenciales"], list) or not x["credenciales"]
                or not all(isinstance(c, dict) for c in x["credenciales"])):
            raise Fallo("un votante invitado no lleva justo su seudónimo y sus credenciales")
        m = x["miembro"]
        if m in invitados:
            raise Fallo(f"{m} está más de una vez entre los invitados")
        if m in censo:
            raise Fallo(f"{m} está en el censo y también entre los invitados")
        for c in x["credenciales"]:
            if jcs(c) in usadas:
                raise Fallo(f"una credencial de {m}, votante invitado, está dos veces en la apertura")
            usadas.add(jcs(c))
        invitados[m] = x
    return invitados


def comprobar_rotacion(acto, firmas, organo: str, miembros: dict[str, dict], activas: dict[str, list[dict]],
                       ids: list[str], instancia: dict, da_fe: str | None, ac_pem: bytes, avisar,
                       cabezas: list[str]) -> tuple[MLDSA87PublicKey, str]:
    """La rotación de la clave de la instancia (D43). Devuelve la clave nueva y lo que se ha comprobado.

    `ids` son los de las claves que ya han estado en el registro.
    """
    if (not isinstance(acto, dict) or acto.get("formato") != ETIQUETA_ACTO or acto.get("tipo") != "clave_instancia"
            or acto.get("organo") != organo or "asunto" not in acto or acto["asunto"] is not None):
        raise Fallo("el acto no es una rotación de la clave de la instancia de este órgano")
    if acto.get("cabeza") not in cabezas:
        raise Fallo("la cabeza que vio quien firma no es la de una entrada anterior del registro")
    clave = leer_clave_instancia(acto)
    if acto["clave_instancia"]["id"] in ids:
        raise Fallo("la clave ya estuvo en el registro del órgano")
    if acto.get("motivo") not in MOTIVOS_CLAVE:
        raise Fallo("el motivo no es rotacion ni compromiso")
    if not isinstance(firmas, list) or len(firmas) != 1:
        raise Fallo("una rotación de la clave lleva una firma: la de quien da fe")
    f = firmas[0]
    s = f.get("miembro") if isinstance(f, dict) else None
    if s not in miembros:
        raise Fallo(f"firma de {s}: no está en la composición")
    if da_fe is not None and miembros[s]["cargo"] != da_fe:
        raise Fallo(f"firma de {s}: no tiene el cargo que da fe ({da_fe})")
    try:
        verificar_firma(acto, f["firma"], {**miembros[s], "credenciales": activas[s]}, instancia, ac_pem)
    except Fallo as ex:
        raise Fallo(f"firma de {s}: {ex}") from None
    if da_fe is None:
        avisar(f"sin las reglas no se comprueba que {s} tenga el cargo que da fe")
    return clave, f"clave de la instancia nueva ({acto['motivo']}), firmada por {s}"


def comprobar(ruta: Path, acta: Path | None, organo: Path | None = None, recibos: Path | None = None,
              silencioso: bool = False, libro: Path | None = None) -> list[str]:
    exp = json.loads(ruta.read_text(encoding="utf-8"))
    org = json.loads(organo.read_text(encoding="utf-8")) if organo else None
    rec = json.loads(recibos.read_text(encoding="utf-8")) if recibos else None
    lib = json.loads(libro.read_text(encoding="utf-8")) if libro else None
    return comprobar_exportacion(exp, acta.read_bytes() if acta else None, org, rec, silencioso, libro=lib)


AVISO_ACTA_BORRADA = "el acta no se puede cotejar: el contenido de su entrada está borrado"

FORMATO_LIBRO = "votaciones/v1/libro"
BORRADO_V1 = "v1-a1-borrado.json"
LIBRO_V1 = "v1-libro.json"


def libro_de(exp: dict, acta: str) -> dict:
    """El libro de actas del órgano con el acta visada del asunto (D47), como lo
    da la instancia (`crates/servidor/src/libro.rs`, `copia` y `con_sellos`): el
    texto, la entrada `acta` y las firmas de esa acta, con su contenido y su
    nonce, y los sellos del cierre (o del fin sin votación) y de `acta_visada`."""
    entradas = exp["entradas"]
    tipos = [e["cabecera"]["tipo"] for e in entradas]
    n_acta = max(i for i, t in enumerate(tipos) if t == "acta")
    sha = entradas[n_acta]["contenido"]["sha256_acta"]
    firmas = [e for e in entradas[n_acta + 1:]
              if e["cabecera"]["tipo"] == "firma_acta" and e["contenido"]["acto"]["sha256_acta"] == sha]
    n_fin = max(i for i, t in enumerate(tipos[:n_acta]) if t in ("cierre", "fin_sin_votacion"))
    sellos = [s for s in exp["sellos"]
              if (s["fase"] == "acta_visada" and s["hasta_n"] > n_acta)
              or (s["fase"] in ("cierre", "fin_sin_votacion") and s["hasta_n"] == n_fin)]
    visada = [s for s in sellos if s["fase"] == "acta_visada"][-1]
    detalle = entradas[0]["contenido"]["acto"].get("asunto_detalle") or {}
    return {
        "formato": FORMATO_LIBRO,
        "organo": exp["organo"],
        "actas": [{
            "asunto": exp["asunto"],
            "titulo": detalle.get("titulo"),
            "tipo_de_asunto": detalle.get("tipo_de_asunto"),
            "fecha": visada["fecha"],
            "sha256_acta": sha,
            "acta": acta,
            "entradas": copy.deepcopy([entradas[n_acta], *firmas]),
            "sellos": copy.deepcopy(sellos),
        }],
    }


def borrar_contenidos(exp: dict) -> dict:
    """El asunto después de borrar lo vencido (D39): todo el contenido, menos la
    apertura, que no se borra nunca. Las cabeceras y los sellos se quedan."""
    for e in exp["entradas"][1:]:
        e["contenido"] = None
        e["nonce"] = None
    return exp


def aplicar_libro(exp: dict, libro, acta: bytes | None, falla, ok) -> bytes | None:
    """El libro de actas (D52), antes del paso 1: coteja la copia del acta del
    asunto con las cabeceras de la exportación y, si cuadra, devuelve a la
    exportación el contenido borrado de sus entradas. Devuelve el texto del acta
    del libro si se puede usar en el paso 7."""
    if not isinstance(libro, dict) or libro.get("formato") != FORMATO_LIBRO:
        falla("libro de actas: formato desconocido")
        return None
    if libro.get("organo") != exp["organo"]:
        falla("libro de actas: es de otro órgano")
        return None
    actas = libro.get("actas")
    copia = next((c for c in actas if isinstance(c, dict) and c.get("asunto") == exp["asunto"]), None) \
        if isinstance(actas, list) else None
    if copia is None:
        falla(f"libro de actas: no tiene el acta del asunto {exp['asunto']}")
        return None
    entradas = exp["entradas"]
    propios: list[str] = []

    def mal(m):
        propios.append(m)
        falla(m)

    validas: dict[int, dict] = {}
    presentes: set[int] = set()
    for e in copia.get("entradas") if isinstance(copia.get("entradas"), list) else []:
        c = e.get("cabecera") if isinstance(e, dict) else None
        n = c.get("n") if isinstance(c, dict) else None
        if not isinstance(n, int) or isinstance(n, bool) or not 0 <= n < len(entradas) \
                or entradas[n]["cabecera"] != c:
            mal(f"libro de actas: la entrada {n if isinstance(n, int) else '?'} no es la de la exportación")
            continue
        presentes.add(n)
        contenido, nonce = e.get("contenido"), e.get("nonce")
        try:
            bien = contenido is not None and isinstance(nonce, str) \
                and compromiso_contenido(bytes.fromhex(nonce), contenido) == c["contenido"]
        except ValueError:
            bien = False
        if not bien:
            mal(f"libro de actas, entrada {n} ({c['tipo']}): el contenido no coincide con su compromiso")
            continue
        validas[n] = e
    tipos = [e["cabecera"]["tipo"] for e in entradas]
    actas_n = [i for i, t in enumerate(tipos) if t == "acta"]
    visadas = [s for s in exp["sellos"] if s.get("fase") == "acta_visada"]
    if not actas_n or not visadas or visadas[-1]["hasta_n"] <= actas_n[-1]:
        mal("libro de actas: el asunto no tiene el acta visada")
        return None
    n_acta, hasta = actas_n[-1], min(visadas[-1]["hasta_n"], len(entradas) - 1)
    hace_falta = [n_acta] + [j for j in range(n_acta + 1, hasta + 1) if tipos[j] == "firma_acta"]
    for j in hace_falta:
        if j not in presentes:
            mal(f"libro de actas: falta la entrada {j} ({tipos[j]})")
    texto = copia.get("acta")
    usable = None
    if n_acta in validas:
        sha = sha256_hex(texto.encode("utf-8")) if isinstance(texto, str) else None
        if sha is None or sha != copia.get("sha256_acta") or sha != validas[n_acta]["contenido"]["sha256_acta"]:
            mal("libro de actas: el texto del acta no es el de su entrada acta")
        else:
            usable = texto.encode("utf-8")
            if acta is not None and acta != usable:
                mal("libro de actas: el texto no es el del acta dada")
    for n, e in validas.items():
        if entradas[n]["contenido"] is None:
            entradas[n]["contenido"] = copy.deepcopy(e["contenido"])
            entradas[n]["nonce"] = e["nonce"]
    if not propios:
        ok(f"libro de actas: el acta de {exp['asunto']} y sus {len(hace_falta) - 1} firmas coinciden con la exportación")
    return usable


def comprobar_exportacion(exp: dict, acta: bytes | None, organo: dict | None = None,
                          recibos: dict | None = None, silencioso: bool = False,
                          avisos: list[str] | None = None, libro: dict | None = None) -> list[str]:
    """Devuelve los fallos. Si se da `avisos`, deja en ella los avisos. Si se da
    `libro`, el libro de actas del órgano (D52)."""
    fallos: list[str] = []
    avisos = [] if avisos is None else avisos
    ok = (lambda m: None) if silencioso else (lambda m: print(f"  ok  {m}"))

    def falla(m):
        fallos.append(m)
        if not silencioso:
            print(f"  MAL {m}")

    if exp.get("formato") != "votaciones/v1/exportacion":
        falla("formato de exportación desconocido")
        return fallos
    # El libro de actas (D52): devuelve el contenido borrado del acta y sus
    # firmas, y da el texto del acta si no se da aparte.
    if libro is not None:
        exp = copy.deepcopy(exp)
        texto_libro = aplicar_libro(exp, libro, acta, falla, ok)
        if acta is None:
            acta = texto_libro
    entradas = exp["entradas"]
    ac_pem = anclas_pem()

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
    da_fe = None
    cargos_del_acta = None
    cargos_de_lo_registrado: list[str] = []
    se_puede_cambiar = True
    conflicto_excluye = False
    r8 = None  # la delegación de voto (R8)
    if sha256_hex(exp["reglas"]["yaml"].encode()) != a["reglas"]["sha256"]:
        falla("las reglas de la exportación no son las de la apertura")
    else:
        da_fe = leer_da_fe(exp["reglas"]["yaml"])
        cargos_del_acta = leer_cargos_del_acta(exp["reglas"]["yaml"])
        cargos_de_lo_registrado = leer_cargos_de_lo_registrado(exp["reglas"]["yaml"])
        se_puede_cambiar = leer_se_puede_cambiar_el_voto(exp["reglas"]["yaml"])
        conflicto_excluye = leer_conflicto_excluye_de_votar(exp["reglas"]["yaml"])
        r8 = leer_delegacion(exp["reglas"]["yaml"])
        ok(f"reglas: {a['reglas']['fichero']}, versión de esquema {a['reglas']['version_esquema']}"
           " (la validación contra el esquema la hace el workflow modelo-de-reglas)")
    censo = {m["miembro"]: m for m in a["censo"]}
    h_apertura = cabezas[0]
    # Los votantes invitados (D72), aparte del censo
    invitados: dict[str, dict] = {}
    try:
        invitados = leer_invitados(a, censo)
    except Fallo as ex:
        falla(f"entrada 0 (apertura): {ex}")
    if invitados:
        avisos.append(f"el asunto tiene {len(invitados)} votante(s) invitado(s), que no son miembros del órgano "
                      f"({', '.join(invitados)})")

    # 4 y 5. Actos firmados
    rondas: dict[int, str] = {}
    rondas_desde: dict[int, int] = {}  # ronda -> entrada de su apertura_votacion
    ultima_acta = -1
    # Los votos válidos, en el orden de la cadena: su entrada, su ronda, de quién, qué, si los registraron otros (D68)
    # y, si los firma un representante, quién es y la entrada de su delegación (D71)
    votos_validos: list[dict] = []
    excluidos: dict[str, int] = {}  # quien declaró un conflicto que lo excluye de votar, y en qué entrada (D69)
    excluidos_por_otros: dict[str, int] = {}  # lo mismo, si el conflicto lo registraron otros (D68)
    asisten: dict[tuple[str, str], bool] = {}  # si cada miembro sigue en la sesión, según lo que ha firmado él (D68)
    oposiciones_validas: dict[str, int] = {}  # hash de la entrada -> número
    convocatorias: dict[str, int] = {}  # hash de la entrada -> número (D23)
    sesion: list[dict] = []  # las asistencias y las retiradas, también las registradas, en el orden de la cadena
    delegaciones: list[dict] = []  # las delegaciones válidas, en el orden de la cadena (D70)
    # Las versiones de la propuesta que puede citar un acuse de lectura (D59): hash de la entrada -> número
    versiones = {cabezas[j]: j for j, e in enumerate(entradas) if e["cabecera"]["tipo"] == "version_propuesta"}
    # Las credenciales activas de cada miembro, que cambian con las entradas `credencial` (D25, D37)
    activas = {m: list(v["credenciales"]) for m, v in (censo | invitados).items()}
    dadas_de_baja: dict[str, set[str]] = {m: set() for m in activas}
    posicion = a.get("registro_organo")
    ultima_copia = posicion["n"] if isinstance(posicion, dict) and isinstance(posicion.get("n"), int) else -1
    for i, e in enumerate(entradas):
        tipo = e["cabecera"]["tipo"]
        if e["contenido"] is None:
            continue
        if tipo == "apertura_votacion":
            rondas[e["contenido"]["ronda"]] = e["contenido"]["sha256_texto"]
            rondas_desde[e["contenido"]["ronda"]] = i
        if tipo == "acta":
            ultima_acta = i
        if tipo == "credencial":
            try:
                c = e["contenido"]
                p = c.get("registro_organo")
                k = p.get("n") if isinstance(p, dict) else None
                if not isinstance(k, int) or isinstance(k, bool) or k <= ultima_copia:
                    raise Fallo("la copia no es de una posición del registro del órgano posterior "
                                "a la que cita la apertura y a la copia anterior")
                ultima_copia = k
                def fuera_del_censo(s, i=i):
                    # Con el registro del órgano lo comprueba el paso 9, con el original (D42)
                    if organo is None:
                        avisos.append(f"entrada {i} (credencial): firma de {s}: no está en el censo del asunto; "
                                      "sin el registro del órgano no se comprueba")
                def otro_cargo(s, i=i):
                    # Con el registro del órgano lo comprueba el paso 9, con el original (D51)
                    if organo is None:
                        avisos.append(f"entrada {i} (credencial): firma de {s}: no tiene en el censo el cargo que "
                                      f"da fe en las reglas del asunto ({da_fe}); sin el registro del órgano no "
                                      "se comprueba")
                hecho = comprobar_credencial(
                    c.get("acto"), c.get("firmas"), None, exp["organo"], censo, activas, a["instancia"], da_fe,
                    ac_pem, lambda m, i=i: avisos.append(f"entrada {i} (credencial): {m}"),
                    fuera_del_censo=fuera_del_censo, otro_cargo=otro_cargo, invitados=invitados,
                    abre=a.get("miembro"))
                cred, m = c["acto"]["credencial"], c["acto"]["miembro"]
                if cred.get("metodo") == "webauthn":
                    if c["acto"]["tipo"] == "baja_credencial":
                        dadas_de_baja[m].add(cred.get("id"))
                    else:
                        dadas_de_baja[m].discard(cred.get("id"))
                ok(f"entrada {i} (credencial): {hecho}")
            except Fallo as ex:
                falla(f"entrada {i} (credencial): {ex}")
            continue
        if tipo == "registrado_en_sesion":
            try:
                acto, miembros, (registra, confirma) = comprobar_registrado(
                    e["contenido"], exp, a, h_apertura, cabezas[:i], censo, activas, dadas_de_baja, convocatorias,
                    rondas, rondas_desde, asisten, ac_pem)
                if acto["que"] == "voto":
                    votos_validos += [{"j": i, "ronda": acto["ronda"], "miembro": v["miembro"], "opcion": v["opcion"],
                                       "registrado": True, "por": None} for v in acto["votos"]]
                if acto["que"] in ("asistencia", "retirada"):
                    sesion += [{"i": i, "miembro": m, "convocatoria": acto["convocatoria"],
                                "entra": acto["que"] == "asistencia", "registrado": True} for m in miembros]
                if acto["que"] == "conflicto" and conflicto_excluye:
                    for m in miembros:
                        excluidos_por_otros.setdefault(m, i)
                ok(f"entrada {i} ({tipo}): {acto['que']} de {', '.join(miembros)}; "
                   f"registra {registra} y confirma {confirma}")
            except Fallo as ex:
                falla(f"entrada {i} ({tipo}): {ex}")
            continue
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
                if tipo in ("voto", "voto_delegado") and vista < rondas_desde.get(acto["ronda"], i):
                    raise Fallo("quien vota no vio la apertura de su ronda")
                if tipo == "firma_acta" and vista < ultima_acta:
                    raise Fallo("quien firma el acta no vio su entrada")
                if tipo == "enterado":
                    if versiones.get(acto.get("entrada_version"), i) >= i:
                        raise Fallo("el acuse no cita una versión anterior de la propuesta")
                    if vista < versiones[acto["entrada_version"]]:
                        raise Fallo("quien acusa no vio la versión que cita")
                if tipo in ("asistencia", "retirada", "delegacion"):
                    if acto.get("convocatoria") not in convocatorias:
                        raise Fallo("el acto no apunta a una convocatoria anterior del registro")
                    if vista < convocatorias[acto["convocatoria"]]:
                        raise Fallo("quien firma no vio su convocatoria")
            miembro = censo.get(acto["miembro"])
            if miembro is None and acto["miembro"] in invitados:
                if tipo not in ACTOS_DE_UN_INVITADO:
                    raise Fallo(f"{acto['miembro']} es un votante invitado y no puede firmar este acto")
                miembro = {**invitados[acto["miembro"]], "voto": True}
            if miembro is None:
                raise Fallo("quien firma no está en el censo")
            if firma.get("metodo") == "webauthn" and firma.get("credencial") in dadas_de_baja[acto["miembro"]]:
                raise Fallo("credencial dada de baja")
            verificar_firma(acto, firma, {**miembro, "credenciales": activas[acto["miembro"]]}, a["instancia"], ac_pem)
            if tipo == "voto":
                if not miembro["voto"]:
                    raise Fallo("vota quien no tiene voto")
                if rondas.get(acto["ronda"]) != acto["sha256_texto"]:
                    raise Fallo("el voto no es sobre el texto fijado en su ronda")
                votos_validos.append({"j": i, "ronda": acto["ronda"], "miembro": acto["miembro"],
                                      "opcion": acto["opcion"], "registrado": False, "por": None})
            if tipo == "voto_delegado":
                de = acto["en_nombre_de"]
                d = next((d for d in delegaciones if d["hash"] == acto.get("delegacion")), None)
                if d is None:
                    raise Fallo("el voto no cita una delegación anterior del registro")
                if (d["de"], d["en"]) != (de, acto["miembro"]):
                    raise Fallo(f"la delegación que cita no es de {de} en {acto['miembro']}")
                if rondas.get(acto["ronda"]) != acto["sha256_texto"]:
                    raise Fallo("el voto no es sobre el texto fijado en su ronda")
                votos_validos.append({"j": i, "ronda": acto["ronda"], "miembro": de, "opcion": acto["opcion"],
                                      "registrado": False, "por": acto["miembro"], "delegacion": d["i"]})
            if tipo == "enterado":
                citada = entradas[versiones[acto["entrada_version"]]]["contenido"]
                if citada is not None and any(k not in citada or citada[k] != acto.get(k)
                                              for k in ("version", "sha256_texto")):
                    raise Fallo("el acuse no es sobre el texto de la versión que cita")
            if tipo == "delegacion":
                if not miembro["voto"]:
                    raise Fallo("delega quien no tiene voto")
                if acto.get("en") not in censo:
                    raise Fallo("delega en quien no está en el censo")
                delegaciones.append({"i": i, "hash": cabezas[i], "de": acto["miembro"], "en": acto["en"],
                                     "convocatoria": acto["convocatoria"]})
            if tipo == "conflicto" and conflicto_excluye:
                excluidos.setdefault(acto["miembro"], i)
            if tipo in ("asistencia", "retirada"):
                asisten[(acto["miembro"], acto["convocatoria"])] = tipo == "asistencia"
                sesion.append({"i": i, "miembro": acto["miembro"], "convocatoria": acto["convocatoria"],
                               "entra": tipo == "asistencia", "registrado": False})
            if tipo == "oposicion":
                oposiciones_validas[cabezas[i]] = i
            if tipo == "convocatoria":
                convocatorias[cabezas[i]] = i
            por_otro = f" en nombre de {acto['en_nombre_de']}" if tipo == "voto_delegado" else ""
            ok(f"entrada {i} ({tipo}): firma de {acto['miembro']}{por_otro} con {firma['metodo']}")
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

    # El fin sin votación de un asunto que no se vota (D46): uno solo, sin
    # votaciones, votos ni cierres, con el texto de la última versión anterior.
    # Los acuses de lectura (D59), solo en un asunto sin votación y antes de su fin.
    tipos = [e["cabecera"]["tipo"] for e in entradas]
    termina_sin_votacion = "fin_sin_votacion" in tipos
    tiene_votacion = any(t in ("apertura_votacion", "voto", "cierre") for t in tipos)
    primer_fin_sin_votacion = None
    for i, e in enumerate(entradas):
        tipo = tipos[i]
        if termina_sin_votacion and tipo in ("apertura_votacion", "voto", "cierre"):
            falla(f"entrada {i} ({tipo}): el asunto termina sin votación")
        if tipo == "enterado":
            if tiene_votacion:
                falla(f"entrada {i} (enterado): el asunto tiene votación: no admite acuses de lectura")
            elif primer_fin_sin_votacion is not None:
                falla(f"entrada {i} (enterado): el asunto ya terminó sin votación")
        if tipo != "fin_sin_votacion":
            continue
        if primer_fin_sin_votacion is not None:
            falla(f"entrada {i} (fin_sin_votacion): el asunto ya terminó sin votación")
            continue
        primer_fin_sin_votacion = i
        fin = e["contenido"]
        if fin is None:
            continue
        version = next((j for j in range(i - 1, -1, -1) if tipos[j] == "version_propuesta"), None)
        de_la_version = entradas[version]["contenido"] if version is not None else None
        es_la_ultima = (version is not None and fin.get("entrada_version") == cabezas[version]
                        and (de_la_version is None
                             or all(k in de_la_version and de_la_version[k] == fin.get(k)
                                    for k in ("version", "sha256_texto"))))
        if es_la_ultima:
            ok(f"entrada {i} (fin_sin_votacion): se da cuenta de la versión {fin.get('version')}; "
               "el asunto termina sin votación")
        else:
            falla(f"entrada {i} (fin_sin_votacion): el texto no es el de la última versión de la propuesta")

    # 6. Recuento del cierre. Si las reglas no permiten cambiar el voto, vale el
    # primero de cada miembro en la ronda, y se avisa de los demás (D67). El orden
    # es el de la cadena, no el de la lista del cierre.
    # Lo que firma el titular va por delante de lo que firma su representante (D71), y
    # eso, de lo que registran otros (D68).
    def clase(v: dict) -> int:
        return 2 if v["registrado"] else 0 if v["por"] is None else 1

    def vale(votos: list[dict]) -> dict | None:
        """El voto que vale entre los de un miembro en una ronda, en el orden de la cadena."""
        de_la_clase = [v for v in votos if clase(v) == min(map(clase, votos))]
        return de_la_clase[-1 if se_puede_cambiar else 0] if de_la_clase else None

    def firmo(miembro: str, ronda: int, antes_de: int) -> dict | None:
        """El voto que vale de los que firmó un miembro en una ronda."""
        return vale([v for v in votos_validos if v["miembro"] == miembro and v["ronda"] == ronda
                     and v["j"] < antes_de and clase(v) == 0])

    def excluido_desde(miembro: str, ronda: int, i: int) -> int | None:
        """El conflicto por el que no cuenta en el cierre `i` ningún voto de un miembro (D69).

        El que registraron otros no vale en una ronda en la que el miembro firmó su voto (D68).
        """
        if excluidos.get(miembro, i) < i:
            return excluidos[miembro]
        if excluidos_por_otros.get(miembro, i) < i and firmo(miembro, ronda, i) is None:
            return excluidos_por_otros[miembro]
        return None

    def no_autoriza(v: dict, i: int) -> str | None:
        """Por qué no vale en el cierre `i` de su ronda la delegación que cita un voto delegado (D70, D71)."""
        abre = next((j for j in range(min(i, len(entradas)) - 1, -1, -1) if tipos[j] == "apertura_votacion"
                     and (entradas[j]["contenido"] or {}).get("ronda") == v["ronda"]), None)
        fin = next((j for j, t in enumerate(tipos) if t == "fin_procedimiento_escrito"
                    and entradas[j]["contenido"] is not None), None)
        if abre is None or (a.get("modalidad") == "procedimiento_escrito" and (fin is None or abre < fin)):
            return "la ronda no es de una sesión"
        convocatoria = next((h for h, j in sorted(convocatorias.items(), key=lambda x: -x[1]) if j < abre), None)
        if convocatoria is None:
            return "la ronda no tiene convocatoria"
        if v["delegacion"] > abre:
            return "la delegación es posterior a la apertura de la votación"
        if next(d for d in delegaciones if d["i"] == v["delegacion"])["convocatoria"] != convocatoria:
            return "la delegación es para otra convocatoria"
        firmaron = {x["miembro"] for x in votos_validos if clase(x) == 0 and x["ronda"] == v["ronda"] and x["j"] < i}
        presentes = presentes_en(sesion, convocatoria, abre, firmaron)
        return delegaciones_sin_efecto(delegaciones, r8, censo, convocatoria, abre, presentes)[v["delegacion"]]

    def sin_efecto(v: dict, i: int) -> str | None:
        """Por qué no cuenta en el cierre `i` de su ronda un voto delegado (D71). `None` si cuenta o no lo es.

        Sin unas reglas que se puedan leer, que ya es un fallo, cuentan todos.
        """
        if v["por"] is None or r8 is None:
            return None
        motivo = no_autoriza(v, i)
        if motivo is None and (desde := excluido_desde(v["por"], v["ronda"], i)) is not None:
            motivo = f"a {v['por']} lo excluye de la votación el conflicto de intereses de la entrada {desde}"
        return motivo

    def representado(miembro: str, ronda: int, antes_de: int) -> dict | None:
        """El voto que vale de los que firmaron por un miembro sus representantes en una ronda (D71)."""
        return vale([v for v in votos_validos if v["miembro"] == miembro and v["ronda"] == ronda
                     and v["j"] < antes_de and clase(v) == 1 and sin_efecto(v, antes_de) is None])

    def cerrada(ronda: int) -> int:
        return next((i for i, e in enumerate(entradas) if e["cabecera"]["tipo"] == "cierre"
                     and e["contenido"] is not None and e["contenido"]["ronda"] == ronda), len(entradas))

    if not se_puede_cambiar:
        primeros: dict[tuple[int, str, int], int] = {}
        for v in votos_validos:
            j, ronda, m = v["j"], v["ronda"], v["miembro"]
            if sin_efecto(v, cerrada(ronda)) is not None:
                continue  # de un voto delegado que no vale se avisa aparte (D71)
            primero = primeros.setdefault((ronda, m, clase(v)), j)
            if primero == j:
                continue
            if clase(v) == 1:
                if firmo(m, ronda, cerrada(ronda)) is None:
                    avisos.append(f"entrada {j} (voto_delegado): {v['por']} ya había votado en nombre de {m} en la "
                                  f"ronda {ronda} y las reglas no permiten cambiar el voto: vale el de la entrada "
                                  f"{primero}")
            elif clase(v) == 0:
                avisos.append(f"entrada {j} (voto): {m} ya había votado en la ronda {ronda} y las "
                              f"reglas no permiten cambiar el voto: vale el de la entrada {primero}")
            elif firmo(m, ronda, cerrada(ronda)) is None and representado(m, ronda, cerrada(ronda)) is None:
                avisos.append(f"entrada {j} (registrado_en_sesion): el voto de {m} ya estaba registrado en la ronda "
                              f"{ronda} y las reglas no permiten cambiar el voto: vale el de la entrada {primero}")
    # Los votos de quien declara un conflicto que lo excluye de la votación no cuentan
    # en una ronda que no se había cerrado, y se avisa (D69).
    for v in votos_validos:
        desde = excluido_desde(v["miembro"], v["ronda"], cerrada(v["ronda"]))
        if desde is not None:
            conflicto = ("declaró un conflicto de intereses" if excluidos.get(v["miembro"]) == desde
                         else "tiene un conflicto de intereses registrado")
            avisos.append(f"entrada {v['j']} ({entradas[v['j']]['cabecera']['tipo']}): {v['miembro']} {conflicto} en "
                          f"la entrada {desde} y las reglas lo excluyen de la votación: su voto no cuenta en "
                          f"la ronda {v['ronda']}")
    # Los votos delegados que no valen en su ronda no cuentan, y se avisa (D71)
    for v in votos_validos:
        motivo = sin_efecto(v, cerrada(v["ronda"]))
        if motivo is not None:
            avisos.append(f"entrada {v['j']} (voto_delegado): el voto de {v['por']} en nombre de {v['miembro']} no "
                          f"cuenta en la ronda {v['ronda']}: {motivo}")
    # Lo que votó un representante o registraron otros y no cuadra con lo que firmó el titular:
    # vale lo que firmó él antes del cierre, y se avisa (D68, D71)
    for v in votos_validos:
        hasta = cerrada(v["ronda"])
        f = firmo(v["miembro"], v["ronda"], hasta)
        if f is None and v["registrado"]:
            f = representado(v["miembro"], v["ronda"], hasta)
        if clase(v) == 0 or f is None or f["opcion"] == v["opcion"] or sin_efecto(v, hasta) is not None:
            continue
        que = f"el voto registrado de {v['miembro']}" if v["registrado"] else (
            f"el voto de {v['por']} en nombre de {v['miembro']}")
        cual = f"firmó en la entrada {f['j']}: vale el que firmó" if f["por"] is None else (
            f"firmó {f['por']} en su nombre en la entrada {f['j']}: vale el que firmó {f['por']}")
        avisos.append(f"entrada {v['j']} ({tipos[v['j']]}): {que} en la ronda {v['ronda']} no es el que {cual}")
    for m, r in excluidos_por_otros.items():
        for ronda in rondas:
            f = firmo(m, ronda, cerrada(ronda))
            if r < cerrada(ronda) and excluido_desde(m, ronda, cerrada(ronda)) is None and f is not None:
                avisos.append(f"entrada {r} (registrado_en_sesion): el conflicto de intereses registrado de {m} no lo "
                              f"excluye de la ronda {ronda}: firmó su voto en la entrada {f['j']}")
    for i, e in enumerate(entradas):
        if e["cabecera"]["tipo"] != "cierre" or e["contenido"] is None:
            continue
        cierre = e["contenido"]
        con_votos = {cabezas[v["j"]] for v in votos_validos}
        for hv in cierre["votos"]:
            if hv not in con_votos:
                falla(f"cierre {i}: cuenta un voto que no es válido o no existe")
        de_la_ronda = [v for v in votos_validos if v["ronda"] == cierre["ronda"]]
        citados = [v for v in de_la_ronda if cabezas[v["j"]] in cierre["votos"]
                   and excluido_desde(v["miembro"], v["ronda"], i) is None and sin_efecto(v, i) is None]
        valen = {m: vale([v for v in citados if v["miembro"] == m]) for m in {v["miembro"] for v in citados}}
        if any(v["j"] < i and cabezas[v["j"]] not in cierre["votos"] for v in de_la_ronda):
            falla(f"cierre {i}: deja fuera votos válidos de la ronda")
        # El bloqueo va aparte, y solo si hay alguno (D57).
        recuento = {"a_favor": 0, "en_contra": 0, "abstencion": 0}
        desconocidas = False
        for v in valen.values():
            if v["opcion"] == "bloqueo":
                recuento["bloqueo"] = recuento.get("bloqueo", 0) + 1
            elif v["opcion"] in recuento:
                recuento[v["opcion"]] += 1
            else:
                desconocidas = True
        if desconocidas:
            falla(f"cierre {i}: opción de voto que el nivel 1 no sabe contar")
        if recuento != cierre["recuento"]:
            falla(f"cierre {i}: el recuento no cuadra con los votos firmados")
        else:
            ok(f"cierre {i}: recuento {recuento} (el resultado se recalcula en el nivel 2)")
        delegados = sum(clase(v) == 1 for v in valen.values())
        if delegados:
            ok(f"cierre {i}: {delegados} de los votos que cuentan los firmó quien representa a su titular")
        # Los registrados van solo si hay alguno, como el bloqueo (D57, D68).
        registrados = sum(v["registrado"] for v in valen.values())
        dice = cierre.get("registrados", 0)
        if ("registrados" in cierre) != (registrados > 0) or isinstance(dice, bool) or dice != registrados:
            falla(f"cierre {i}: «registrados» no cuadra con los votos que cuentan y registraron otros ({registrados})")
        if registrados:
            avisos.append(f"cierre {i}: {registrados} de los votos que cuentan no los firmó su titular: los "
                          "registraron y confirmaron otros dos miembros")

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

    # 7. Acta. Si el contenido de su entrada está borrado por su plazo (D19, D39),
    # no se puede cotejar: se avisa y no se comprueba (#28).
    actas = [e for e in entradas if e["cabecera"]["tipo"] == "acta"]
    if acta is not None and actas and not actas[-1].get("contenido"):
        avisos.append(AVISO_ACTA_BORRADA)
    elif acta is not None:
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

    # 9 a 11. Con el registro del órgano
    if organo is None:
        avisos.append("sin el registro del órgano no se comprueban los pasos 9 y 10")
        if recibos is not None:
            avisos.append("sin el registro del órgano no se comprueban los recibos (paso 11)")
    else:
        comprobar_con_organo(exp, organo, a, cabezas, ac_pem, falla, ok, avisos, recibos, da_fe, cargos_del_acta,
                             cargos_de_lo_registrado, invitados)

    if not silencioso:
        for av in avisos:
            print(f"  --  {av}")
        print("RESULTADO:", "MAL" if fallos else "OK (nivel 1; sin comprobar en red las pruebas de sello)")
    return fallos


def acta_borrada_solo_avisa() -> bool:
    """V1 con el contenido de la entrada del acta borrado por su plazo (#28): con
    el acta, el verificador avisa y no falla. El de Rust da el mismo aviso
    (crates/registro/tests/vectores.rs)."""
    _, fichero, fichero_acta, _, _ = VARIANTES["v1"]
    exp = json.loads((AQUI / fichero).read_text(encoding="utf-8"))
    i = [e["cabecera"]["tipo"] for e in exp["entradas"]].index("acta")
    exp["entradas"][i]["contenido"] = None
    exp["entradas"][i]["nonce"] = None
    avisos: list[str] = []
    fallos = comprobar_exportacion(exp, (AQUI / fichero_acta).read_bytes(), silencioso=True, avisos=avisos)
    bien = not fallos and AVISO_ACTA_BORRADA in avisos
    print(f"{fichero} con el contenido del acta borrado: {'avisa y no falla' if bien else f'MAL: {fallos}'}")
    return bien


def clave_de_orden_pequeno_no_vale() -> bool:
    """El voto de M2 en V8 con una passkey EdDSA cuya clave es el punto neutro y una
    firma (R neutro, S = 0) que, sin la comprobación de D53, valdría para cualquier
    acto. El de Rust da el mismo fallo (crates/registro/tests/vectores.rs)."""
    _, fichero, _, _, _ = VARIANTES["v8"]
    exp = json.loads((AQUI / fichero).read_text(encoding="utf-8"))
    contenido = [e["contenido"] for e in exp["entradas"] if e["cabecera"]["tipo"] == "voto"][1]
    neutro = bytes([1]) + bytes(31)
    cred = {"metodo": "webauthn", "id": contenido["firma"]["credencial"], "alg": "EdDSA",
            "clave_publica": b64u(bytes.fromhex("302a300506032b6570032100") + neutro)}
    firma = {**contenido["firma"], "firma": b64u(neutro + bytes(32))}
    instancia = exp["entradas"][0]["contenido"]["acto"]["instancia"]
    try:
        verificar_webauthn(contenido["acto"], firma, cred, instancia)
        fallo = None
    except Fallo as ex:
        fallo = str(ex)
    bien = fallo == "firma WebAuthn no válida"
    print(f"{fichero} con una passkey EdDSA de orden pequeño: {'no vale' if bien else f'MAL: {fallo}'}")
    return bien


def certificado_p521_no_vale() -> bool:
    """El voto de M3 en V9 con un certificado de M3 de la misma AC y número de serie, pero con
    una clave P-521, que `openssl` aceptaría: el fallo de D54. El de Rust da el mismo
    (`algoritmo_de_clave` en crates/registro/tests/vectores.rs)."""
    _, fichero, _, _, _ = VARIANTES["v9"]
    exp = json.loads((AQUI / fichero).read_text(encoding="utf-8"))
    contenido = [e["contenido"] for e in exp["entradas"] if e["cabecera"]["tipo"] == "voto"][2]
    ac, ac_clave = ac_ecdsa_de_prueba()
    cert = certificado("M3 (miembro inventado)", clave_ec("certificado/M3-p521", "P-521"), NOMBRE_AC_ECDSA,
                       ac_clave, 1002, ca=False)
    cred = {"metodo": "certificado", "certificado": b64u(cert.public_bytes(serialization.Encoding.DER))}
    try:
        verificar_certificado(contenido["acto"], contenido["firma"], cred, anclas_pem())
        fallo = None
    except Fallo as ex:
        fallo = str(ex)
    bien = fallo == CLAVE_NO_IMPLEMENTADA
    print(f"{fichero} con un certificado P-521: {'no vale' if bien else f'MAL: {fallo}'}")
    return bien


def libro_coteja_el_acta_borrada() -> bool:
    """V1 con el contenido borrado y el libro de actas del órgano (D52): con el
    libro, el acta se coteja sin avisar; sin él, se avisa. El de Rust da lo
    mismo (crates/registro/tests/vectores.rs)."""
    _, _, _, fichero_organo, fichero_recibos = VARIANTES["v1"]
    exp = json.loads((AQUI / BORRADO_V1).read_text(encoding="utf-8"))
    libro = json.loads((AQUI / LIBRO_V1).read_text(encoding="utf-8"))
    organo = json.loads((AQUI / fichero_organo).read_text(encoding="utf-8"))
    recibos = json.loads((AQUI / fichero_recibos).read_text(encoding="utf-8"))
    avisos: list[str] = []
    fallos = comprobar_exportacion(exp, None, organo, recibos, silencioso=True, avisos=avisos, libro=libro)
    sin_libro: list[str] = []
    fallos_sin_libro = comprobar_exportacion(exp, (AQUI / VARIANTES["v1"][2]).read_bytes(), organo, recibos,
                                             silencioso=True, avisos=sin_libro)
    bien = (not fallos and AVISO_ACTA_BORRADA not in avisos
            and not fallos_sin_libro and AVISO_ACTA_BORRADA in sin_libro)
    print(f"{BORRADO_V1} con {LIBRO_V1}: {'coteja el acta' if bien else f'MAL: {fallos or fallos_sin_libro}'}")
    return bien


def leer_clave_instancia(acto: dict) -> MLDSA87PublicKey:
    """La clave de la instancia de la constitución (D17, D21): ML-DSA-87, con su id."""
    c = acto.get("clave_instancia")
    if not isinstance(c, dict):
        raise Fallo("falta la clave de la instancia")
    if c.get("alg") != "ML-DSA-87":
        raise Fallo("la clave de la instancia no es ML-DSA-87")
    try:
        publica = de_b64u(c["clave_publica"])
        clave = MLDSA87PublicKey.from_public_bytes(publica)
    except (KeyError, TypeError, ValueError):
        raise Fallo("la clave de la instancia no se puede leer") from None
    if c.get("id") != sha256_hex(publica):
        raise Fallo("el id de la clave de la instancia no es su SHA-256")
    return clave


def comprobar_recibos(exp: dict, cabezas: list[str], recibos: dict, claves: list[dict],
                      falla, ok, avisos: list[str]) -> None:
    """11. Cada recibo está firmado por la instancia y coincide con el registro (D17).

    `claves` son las de la instancia en el registro del órgano, con su vigencia
    (`desde`, `hasta`) y el motivo por el que se retiró (D43).
    """
    if recibos.get("formato") != "votaciones/v1/recibos":
        falla("recibos: formato desconocido")
        return
    if recibos.get("organo") != exp["organo"] or recibos.get("asunto") != exp["asunto"]:
        falla("recibos: son de otro asunto")
        return
    if not claves:
        falla("paso 11: el registro del órgano no tiene una clave de la instancia que se pueda leer")
        return
    for k, firmado in enumerate(recibos["recibos"]):
        try:
            r = firmado.get("recibo") if isinstance(firmado, dict) else None
            if (not isinstance(r, dict) or r.get("formato") != "votaciones/v1/recibo"
                    or r.get("organo") != exp["organo"] or r.get("asunto") != exp["asunto"]):
                raise Fallo("no es un recibo de este asunto")
            vigente = next((c for c in claves if c["id"] == r.get("clave")), None)
            if vigente is None:
                raise Fallo("su clave no es la de la instancia en el registro del órgano")
            try:
                antes = instante(r["fecha"]) < instante(vigente["desde"])
                despues = vigente["hasta"] is not None and instante(r["fecha"]) >= instante(vigente["hasta"])
            except (KeyError, TypeError, ValueError):
                raise Fallo("su fecha no se puede leer") from None
            if antes:
                raise Fallo("su fecha es anterior a la de la clave de la instancia")
            if despues:
                raise Fallo("su fecha es posterior a la rotación de su clave")
            try:
                vigente["clave"].verify(de_b64u(firmado["firma"]), jcs(r))
            except (InvalidSignature, KeyError, TypeError, ValueError):
                raise Fallo("la firma no vale") from None
            if vigente["retirada"] == "compromiso":
                avisos.append(f"paso 11, recibo {k}: su clave se rotó por compromiso; "
                              "quien la tenía pudo firmarlo")
            n = r.get("n")
            if not isinstance(n, int) or isinstance(n, bool) or not 0 <= n < len(cabezas):
                raise Fallo(f"el registro no llega a la entrada {n}")
            if r.get("cabeza") != cabezas[n]:
                raise Fallo(f"la cabeza de la entrada {n} no es la del recibo")
            e = exp["entradas"][n]
            tipo = e["cabecera"]["tipo"]
            if e["contenido"] is None:
                avisos.append(f"paso 11, recibo {k}: la entrada {n} ({tipo}) tiene el contenido borrado; "
                              "solo se comprueban su número y su cabeza")
                continue
            if "acto" not in e["contenido"]:
                raise Fallo(f"la entrada {n} ({tipo}) no es un acto firmado")
            if huella_acto(e["contenido"]["acto"]).hex() != r.get("huella_acto"):
                raise Fallo(f"el acto de la entrada {n} no es el del recibo")
            ok(f"paso 11, recibo {k}: entrada {n} ({tipo}), firmado con la clave de la instancia")
        except Fallo as ex:
            falla(f"paso 11, recibo {k}: {ex}")


def comprobar_con_organo(exp: dict, org: dict, a: dict, cabezas_asunto: list[str], ac_pem: bytes,
                         falla, ok, avisos: list[str], recibos: dict | None = None,
                         da_fe: str | None = None, cargos_del_acta: dict[str, str] | None = None,
                         cargos_de_lo_registrado: list[str] | None = None,
                         invitados_del_asunto: dict[str, dict] | None = None) -> None:
    """El registro del órgano (D15) y los pasos 9 a 11 con el asunto.

    `da_fe` es el cargo que da fe de las credenciales, de las reglas del asunto (D37):
    el de la posición que cita su apertura, el ancla de los cambios de ese cargo
    en el registro del órgano (D51). `cargos_del_acta`, el cargo de cada papel
    del acta (R9, D50); `None` sin reglas. `invitados_del_asunto`, los votantes
    invitados de la apertura (D72).
    """
    invitados_del_asunto = invitados_del_asunto or {}
    h_apertura = cabezas_asunto[0]
    if org.get("formato") != "votaciones/v1/exportacion_organo":
        falla("registro del órgano: formato desconocido")
        return
    if org["organo"] != exp["organo"]:
        falla("registro del órgano: es de otro órgano")
        return
    entradas = org["entradas"]

    # Compromisos y cadena, como en un asunto, con "asunto": null
    cabezas: list[str] = []
    for i, e in enumerate(entradas):
        c = e["cabecera"]
        if c["n"] != i or c["asunto"] is not None or c["organo"] != org["organo"]:
            falla(f"registro del órgano, entrada {i}: número, asunto u órgano no cuadran")
        anterior = cabezas[-1] if cabezas else None
        if c["anterior"] != anterior:
            falla(f"registro del órgano, entrada {i}: no se encadena con la anterior")
        if e["contenido"] is None:
            avisos.append(f"registro del órgano, entrada {i} ({c['tipo']}): contenido borrado; "
                          "solo se comprueba la cadena")
        elif compromiso_contenido(bytes.fromhex(e["nonce"]), e["contenido"]) != c["contenido"]:
            falla(f"registro del órgano, entrada {i} ({c['tipo']}): el contenido no coincide con su compromiso")
        cabezas.append(hash_entrada(c))
    ok(f"registro del órgano: cadena y compromisos de {len(entradas)} entradas")

    # La constitución, firmada por todos los miembros de su composición (D16)
    if not entradas or entradas[0]["cabecera"]["tipo"] != "constitucion" or entradas[0]["contenido"] is None:
        falla("registro del órgano: la primera entrada no es una constitución legible")
        return
    acto = entradas[0]["contenido"]["acto"]
    composicion = {m["miembro"]: m for m in acto["composicion"]}
    clave = None
    if (acto.get("formato") != ETIQUETA_ACTO or acto["tipo"] != "constitucion"
            or acto["organo"] != org["organo"] or acto["asunto"] is not None):
        falla("registro del órgano, entrada 0 (constitucion): el acto no es la constitución de este órgano")
    else:
        firmantes = set()
        for f in entradas[0]["contenido"]["firmas"]:
            m = f["miembro"]
            try:
                if m not in composicion:
                    raise Fallo("no está en la composición")
                if m in firmantes:
                    raise Fallo("firma dos veces")
                verificar_firma(acto, f["firma"], composicion[m], acto["instancia"], ac_pem)
                firmantes.add(m)
                ok(f"registro del órgano, entrada 0 (constitucion): firma de {m} con {f['firma']['metodo']}")
            except Fallo as ex:
                falla(f"registro del órgano, entrada 0 (constitucion): firma de {m}: {ex}")
        for m, datos in composicion.items():
            if m not in firmantes and datos["credenciales"]:
                falla(f"registro del órgano, entrada 0 (constitucion): falta la firma de {m}")
        try:
            clave = leer_clave_instancia(acto)
            ok("registro del órgano, entrada 0 (constitucion): clave de la instancia ML-DSA-87")
        except Fallo as ex:
            falla(f"registro del órgano, entrada 0 (constitucion): {ex}")

    # Las altas y bajas de credenciales (D37), los cambios de composición (D42), la
    # rotación de la clave (D43) y los asuntos, con número correlativo. Un tipo
    # desconocido es un fallo. `estados[i]` es el estado del registro en la entrada
    # i: la composición con las credenciales activas, en JCS.
    activas = {m["miembro"]: list(m["credenciales"]) for m in acto["composicion"]}
    estuvieron = set(composicion)
    # Los invitados (D72), aparte de la composición: sus credenciales van en `activas`,
    # y `fe` dice quién dio fe de cada una. `invitados_en[i]`, los de la entrada i.
    invitados: dict[str, dict] = {}
    fe: dict[tuple[str, bytes], str] = {}
    # Las credenciales que tenía activas cada uno al irse, para su baja (D75)
    salieron: dict[str, list[dict]] = {}
    # Las claves de la instancia, con su vigencia: desde la constitución y desde cada rotación
    claves = []
    if clave is not None:
        claves.append({"id": acto["clave_instancia"]["id"], "clave": clave, "desde": acto["fecha"],
                       "hasta": None, "retirada": None})

    def estado() -> bytes:
        return jcs([{**v, "credenciales": activas[m]} for m, v in composicion.items()])

    def estado_de_invitados() -> dict[str, tuple[bytes, set[str]]]:
        """Las credenciales activas de cada invitado, en JCS, y quiénes dieron fe de ellas."""
        return {m: (jcs(activas[m]), {fe[m, jcs(c)] for c in activas[m]}) for m in invitados}

    # El cargo que da fe en cada posición (D51): al principio, el de antes del primer
    # cambio, o el de las reglas si no hay ninguno; sin reglas, no se comprueba.
    vigente = da_fe
    if da_fe is not None:
        for e in entradas[1:]:
            if e["cabecera"]["tipo"] == "composicion" and isinstance(e["contenido"], dict):
                cambios = (e["contenido"].get("acto") or {}).get("cambios")
                primero = next((c.get("antes") for c in cambios if isinstance(c, dict) and "da_fe" in c), None) \
                    if isinstance(cambios, list) else None
                if isinstance(primero, str):
                    vigente = primero
                    break
    da_fe_en = [vigente]

    # Un miembro sin credencial no firma la constitución: lo respaldan las firmas
    # de los demás, y entre ellos tiene que haber quien dé fe (D68). Las reglas de
    # ese momento no están en el registro, así que se avisa.
    sin_firmar = [m["miembro"] for m in acto["composicion"] if not m["credenciales"]]
    if sin_firmar:
        prefijo = "registro del órgano, entrada 0 (constitucion)"
        avisos.append(f"{prefijo}: {len(sin_firmar)} miembro(s) sin credencial ({', '.join(sin_firmar)}): "
                      "los respaldan las firmas de los demás")
        con_credencial = [m for m in acto["composicion"] if m["credenciales"]]
        if not con_credencial:
            falla(f"{prefijo}: ningún miembro tiene una credencial con la que firmar")
        elif vigente is not None and not any(m["cargo"] == vigente for m in con_credencial):
            falla(f"{prefijo}: ningún miembro con credencial tiene el cargo que da fe ({vigente})")

    estados = [estado()]
    invitados_en = [estado_de_invitados()]
    abiertos = 0
    for i, e in enumerate(entradas[1:], start=1):
        tipo = e["cabecera"]["tipo"]
        if e["contenido"] is None:
            estados.append(estados[-1])
            invitados_en.append(invitados_en[-1])
            da_fe_en.append(vigente)
            continue
        if tipo == "asunto_abierto":
            abiertos += 1
            if e["contenido"]["numero"] != abiertos:
                falla(f"registro del órgano, entrada {i} (asunto_abierto): el número no es el siguiente")
        elif tipo in TIPOS_CREDENCIAL:
            prefijo = f"registro del órgano, entrada {i} ({tipo})"
            try:
                hecho = comprobar_credencial(
                    e["contenido"].get("acto"), e["contenido"].get("firmas"), tipo, org["organo"], composicion,
                    activas, acto["instancia"], vigente, ac_pem, lambda m, p=prefijo: avisos.append(f"{p}: {m}"),
                    cabezas[:i], invitados=invitados, salieron=salieron)
                de = e["contenido"]["acto"]["miembro"]
                if tipo == "alta_credencial" and de in invitados:
                    fe[de, jcs(e["contenido"]["acto"]["credencial"])] = e["contenido"]["firmas"][1]["miembro"]
                ok(f"{prefijo}: {hecho}")
            except Fallo as ex:
                falla(f"{prefijo}: {ex}")
        elif tipo == "composicion":
            prefijo = f"registro del órgano, entrada {i} ({tipo})"
            antes = dict(activas)
            try:
                hecho, nuevo = comprobar_composicion(
                    e["contenido"].get("acto"), e["contenido"].get("firmas"), org["organo"], composicion, activas,
                    estuvieron, acto["instancia"], vigente, ac_pem, lambda m, p=prefijo: avisos.append(f"{p}: {m}"),
                    cabezas[:i])
                if nuevo is not None and vigente is not None:
                    vigente = nuevo
                salieron |= {m: suyas for m, suyas in antes.items() if m not in activas}
                ok(f"{prefijo}: {hecho}")
            except Fallo as ex:
                falla(f"{prefijo}: {ex}")
        elif tipo == "invitados":
            prefijo = f"registro del órgano, entrada {i} ({tipo})"
            antes = dict(activas)
            try:
                hecho, quien = comprobar_invitados(
                    e["contenido"].get("acto"), e["contenido"].get("firmas"), org["organo"], composicion, invitados,
                    activas, estuvieron, acto["instancia"], vigente, ac_pem,
                    lambda m, p=prefijo: avisos.append(f"{p}: {m}"), cabezas[:i])
                fe |= {(c["invita"], jcs(c["credencial"])): quien
                       for c in e["contenido"]["acto"]["cambios"] if "invita" in c}
                salieron |= {m: suyas for m, suyas in antes.items() if m not in activas}
                ok(f"{prefijo}: {hecho}")
            except Fallo as ex:
                falla(f"{prefijo}: {ex}")
        elif tipo == "clave_instancia":
            prefijo = f"registro del órgano, entrada {i} ({tipo})"
            try:
                nueva, hecho = comprobar_rotacion(
                    e["contenido"].get("acto"), e["contenido"].get("firmas"), org["organo"], composicion, activas,
                    [k["id"] for k in claves], acto["instancia"], vigente, ac_pem,
                    lambda m, p=prefijo: avisos.append(f"{p}: {m}"), cabezas[:i])
                # La clave nueva vale desde la fecha de su entrada, y la anterior hasta ella
                desde = e["cabecera"]["fecha"]
                if claves:
                    claves[-1]["hasta"] = desde
                    claves[-1]["retirada"] = e["contenido"]["acto"]["motivo"]
                claves.append({"id": e["contenido"]["acto"]["clave_instancia"]["id"], "clave": nueva,
                               "desde": desde, "hasta": None, "retirada": None})
                ok(f"{prefijo}: {hecho}")
            except Fallo as ex:
                falla(f"{prefijo}: {ex}")
        elif tipo != "asunto_cerrado":
            falla(f"registro del órgano, entrada {i} ({tipo}): este tipo de entrada no se conoce")
        estados.append(estado())
        invitados_en.append(estado_de_invitados())
        da_fe_en.append(vigente)

    # El ancla (D51): en la posición que cita la apertura, el cargo que da fe es el de las reglas
    posicion = a.get("registro_organo")
    ancla = posicion.get("n") if isinstance(posicion, dict) else None
    if not (isinstance(ancla, int) and not isinstance(ancla, bool) and 0 <= ancla < len(entradas)):
        ancla = len(entradas) - 1
    if da_fe is not None and da_fe_en[ancla] != da_fe:
        falla(f"registro del órgano, entrada {ancla}: el cargo que da fe es {da_fe_en[ancla]}, "
              f"y en las reglas es {da_fe}")

    # Sellos del registro del órgano
    for s in org["sellos"]:
        n = s["hasta_n"]
        if n >= len(cabezas) or cabezas[n] != s["cabeza"]:
            falla(f"registro del órgano, sello {s['fase']}: la cabeza no es la de la entrada {n}")
        elif compromiso_sello(bytes.fromhex(s["nonce"]), s["cabeza"]) != s["compromiso"]:
            falla(f"registro del órgano, sello {s['fase']}: el compromiso no corresponde a la cabeza")
        else:
            ok(f"registro del órgano, sello {s['fase']}: compromiso de la cabeza en la entrada {n}")
        for p in s["pruebas"]:
            if p["prueba"] is None:
                avisos.append(f"registro del órgano, sello {s['fase']}: sin prueba de {p['servicio']} "
                              f"({p.get('nota', '')})")

    # 9. El censo de la apertura es la composición en la posición que cita (D16)
    posicion = a.get("registro_organo")
    n = None
    if not isinstance(posicion, dict):
        falla("paso 9: la apertura no cita el registro del órgano")
    elif not (isinstance(posicion.get("n"), int) and 0 <= posicion["n"] < len(entradas)):
        falla("paso 9: la apertura cita una posición que no está en el registro del órgano")
    elif posicion.get("cabeza") != cabezas[posicion["n"]]:
        falla("paso 9: la cabeza que cita la apertura no es la de esa posición del registro del órgano")
    else:
        n = posicion["n"]
        # El estado del registro en esa posición: la composición con sus altas y bajas (D37)
        if jcs(a["censo"]) != estados[n]:
            falla("paso 9: el censo de la apertura no es la composición del registro del órgano en esa posición")
        else:
            ok(f"paso 9: el censo es la composición del registro del órgano en su entrada {n}")
        # Cada votante invitado está en esa posición, tal como va en la apertura, y quien
        # abre no dio fe de ninguna de sus credenciales (D72)
        for m, x in invitados_del_asunto.items():
            if m not in invitados_en[n]:
                falla(f"paso 9: {m} no está entre los invitados del registro del órgano en esa posición")
                continue
            credenciales, dieron_fe = invitados_en[n][m]
            if jcs(x["credenciales"]) != credenciales:
                falla(f"paso 9: las credenciales de {m}, votante invitado, no son las del registro del órgano en esa "
                      "posición")
            elif a.get("miembro") in dieron_fe:
                falla(f"paso 9: {a['miembro']} abre el asunto y dio fe de una credencial de {m}, votante invitado")
            else:
                ok(f"paso 9: {m}, votante invitado, está en el registro del órgano en su entrada {n}, y quien abre "
                   "no dio fe de sus credenciales")

    def del_asunto(tipo):
        return [(i, e["contenido"]) for i, e in enumerate(entradas)
                if e["cabecera"]["tipo"] == tipo and e["contenido"] is not None
                and e["contenido"]["asunto"] == exp["asunto"]]

    # 9. Cada entrada `credencial` copia el acto y las firmas de su posición (D25), y no falta ninguna (D37)
    copiadas = set()
    for i, e in enumerate(exp["entradas"]):
        if e["cabecera"]["tipo"] != "credencial" or e["contenido"] is None:
            continue
        c = e["contenido"]
        p = c.get("registro_organo")
        k = p.get("n") if isinstance(p, dict) else None
        if (isinstance(k, int) and not isinstance(k, bool) and 0 <= k < len(entradas)
                and p.get("cabeza") == cabezas[k] and entradas[k]["contenido"] is not None
                and entradas[k]["cabecera"]["tipo"] in TIPOS_CREDENCIAL
                and jcs({"acto": c.get("acto"), "firmas": c.get("firmas")}) == jcs(entradas[k]["contenido"])):
            copiadas.add(k)
            ok(f"paso 9: la entrada {i} (credencial) copia la entrada {k} del registro del órgano")
        else:
            falla(f"paso 9: la entrada {i} (credencial) copia un acto que no está en el registro del órgano "
                  "en la posición que cita")
    cerrado = del_asunto("asunto_cerrado")
    # Solo se copian las altas y bajas de un miembro del censo del asunto (D42)
    # o de un votante invitado suyo (D72)
    del_censo = {m.get("miembro") for m in a["censo"] if isinstance(m, dict)} | set(invitados_del_asunto)
    if n is not None:
        hasta = cerrado[0][0] if len(cerrado) == 1 else len(entradas)
        for j in range(n + 1, hasta):
            tipo = entradas[j]["cabecera"]["tipo"]
            if tipo not in TIPOS_CREDENCIAL or j in copiadas:
                continue
            original = entradas[j]["contenido"]
            acto_j = original.get("acto") if isinstance(original, dict) else None
            if isinstance(acto_j, dict) and acto_j.get("miembro") not in del_censo:
                continue
            if len(cerrado) == 1:
                falla(f"paso 9: al asunto le falta la copia de la entrada {j} ({tipo}) del registro del órgano")
            else:
                avisos.append(f"paso 9: el asunto no tiene la copia de la entrada {j} ({tipo}) del registro "
                              "del órgano; su exportación puede ser anterior")

    # 9. Una firma del acta que cita el registro del órgano tiene en esa posición
    # el cargo de su papel (D50), y las dos de lo registrado en la sesión, el suyo (D68)
    cierre_en = cerrado[0][0] if len(cerrado) == 1 else None
    for i, e in enumerate(exp["entradas"]):
        tipo = e["cabecera"]["tipo"]
        if tipo not in ("firma_acta", "registrado_en_sesion") or e["contenido"] is None:
            continue
        acto_i = e["contenido"].get("acto") or {}
        p = acto_i.get("registro_organo")
        if p is None:
            continue
        k = p.get("n") if isinstance(p, dict) else None
        if not (isinstance(k, int) and not isinstance(k, bool) and 0 <= k < len(entradas)):
            falla(f"paso 9: la entrada {i} ({tipo}) cita una posición que no está en el registro del órgano")
            continue
        if p.get("cabeza") != cabezas[k]:
            falla(f"paso 9: la cabeza que cita la entrada {i} ({tipo}) no es la de esa posición del registro "
                  "del órgano")
            continue
        if n is not None and k < n:
            falla(f"paso 9: la entrada {i} ({tipo}) cita una posición del registro del órgano anterior a la que "
                  "cita la apertura")
            continue
        if cierre_en is not None and k >= cierre_en:
            falla(f"paso 9: la entrada {i} ({tipo}) cita una posición del registro del órgano en la que el "
                  "asunto ya está cerrado")
            continue
        if cargos_del_acta is None:
            avisos.append(f"paso 9: sin las reglas no se comprueba el cargo con el que firma la entrada {i} "
                          f"({tipo}) en la posición {k} del registro del órgano")
            continue
        # Quién firma y con qué cargo. Un papel que las reglas no tienen, o unas reglas
        # sin votos fuera de la plataforma, lo dice el nivel 2 (paso 16)
        if tipo == "firma_acta":
            pedido = cargos_del_acta.get(acto_i.get("papel", ""))
            pares = [] if pedido is None else [(acto_i.get("miembro", ""), pedido)]
        else:
            pares = [(f.get("miembro", ""), pedido)
                     for f, pedido in zip(e["contenido"].get("firmas") or [], cargos_de_lo_registrado or [])]
        for miembro, pedido in pares:
            cargo = next((x.get("cargo") for x in json.loads(estados[k]) if x.get("miembro") == miembro), None)
            if cargo == pedido:
                ok(f"paso 9: en la posición {k} del registro del órgano, {miembro} tiene el cargo con el que firma "
                   f"la entrada {i} ({tipo})")
            else:
                falla(f"paso 9: en la posición {k} del registro del órgano, {miembro} no tiene el cargo «{pedido}» "
                      f"con el que firma la entrada {i} ({tipo})")

    # 10. El asunto está en el registro del órgano, con el hash de su apertura (D15)
    abierto = del_asunto("asunto_abierto")
    if not abierto:
        falla("paso 10: el asunto no está en el registro del órgano")
    elif len(abierto) > 1:
        falla("paso 10: el asunto está más de una vez en el registro del órgano")
    elif abierto[0][1]["apertura"] != h_apertura:
        falla("paso 10: el registro del órgano abre el asunto con otra apertura")
    elif n is not None and abierto[0][0] <= n:
        falla("paso 10: el registro del órgano abre el asunto antes de la posición que cita su apertura")
    else:
        ok(f"paso 10: asunto número {abierto[0][1]['numero']} del registro del órgano, en su entrada {abierto[0][0]}")
    if len(cerrado) > 1:
        falla("paso 10: el registro del órgano cierra el asunto más de una vez")
    elif cerrado:
        if not exp["sellos"] or cerrado[0][1]["cabeza"] != exp["sellos"][-1]["cabeza"]:
            falla("paso 10: el registro del órgano cierra el asunto en una cabeza que no es la de su último sello")
        else:
            ok("paso 10: el registro del órgano cierra el asunto en su último sello")

    # 11. Los recibos que se aporten
    if recibos is not None:
        comprobar_recibos(exp, cabezas_asunto, recibos, claves, falla, ok, avisos)


# ---------------------------------------------------------------------------
# manipular: cada cambio tiene que detectarse
# ---------------------------------------------------------------------------

def manipular(salida: Path | None = None) -> int:
    originales = {v: json.loads((AQUI / f).read_text(encoding="utf-8")) for v, (_, f, _, _, _) in VARIANTES.items()}
    actas = {v: (AQUI / a).read_bytes() for v, (_, _, a, _, _) in VARIANTES.items()}
    organos = {v: json.loads((AQUI / o).read_text(encoding="utf-8")) for v, (_, _, _, o, _) in VARIANTES.items()}
    recibos = {v: json.loads((AQUI / r).read_text(encoding="utf-8")) for v, (_, _, _, _, r) in VARIANTES.items()}
    material: list[Material] = []

    def mat() -> Material:
        if not material:
            material.append(Material())
        return material[0]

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

    # Una función de caso devuelve, si hace falta, {"sin_acta": True}; para los de
    # nivel 2, {"nivel": 2, "primer_fallo": ...}: el script no tiene nivel 2 y el
    # primer fallo lo da el verificador en Rust (crates/registro). Los del registro
    # del órgano devuelven {"organo": ...}, con el registro del órgano que va con
    # el asunto; los demás se comprueban sin él. Los de los recibos devuelven
    # también {"recibos": ...}.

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

    @caso("asunto-oculto", "ocultar el asunto entero: quitarlo del registro del órgano y rehacer su cadena y sus sellos")
    def _(exp):
        org = copy.deepcopy(organos["v1"])
        quedan = [j for j, e in enumerate(org["entradas"]) if e["cabecera"]["tipo"] not in ("asunto_abierto", "asunto_cerrado")]
        org["entradas"] = [org["entradas"][j] for j in quedan]
        org["sellos"] = [dict(s, hasta_n=quedan.index(s["hasta_n"])) for s in org["sellos"] if s["hasta_n"] in quedan]
        renumerar(org)
        reencadenar(org, 1)
        resellar(org)
        return {"organo": org}

    @caso("censo-con-credencial-colada", "abrir el asunto con un censo que tiene una passkey de M2 que el registro del órgano no tiene")
    def _(exp):
        nuevo, _, org, _ = variante_v1(mat(), censo=mat().censo_con_credencial_colada())
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "organo": org}

    @caso("posicion-falsa", "abrir el asunto citando una cabeza que no es la del registro del órgano en esa posición")
    def _(exp):
        nuevo, _, org, _ = variante_v1(mat(), registro_organo={"n": 0, "cabeza": bytes_de("manipulacion/cabeza", 32).hex()})
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "organo": org}

    @caso("constitucion-sin-una-firma", "quitar de la constitución del órgano la firma de un miembro y rehacer su cadena")
    def _(exp):
        org = copy.deepcopy(organos["v1"])
        firmas = org["entradas"][0]["contenido"]["firmas"]
        firmas[:] = [f for f in firmas if f["miembro"] != "M3"]
        recomprometer(org, 0)
        reencadenar(org, 1)
        resellar(org)
        return {"organo": org}

    def recibo_de(v, exp, tipo, k=0):
        """La posición, en los recibos de la variante, del recibo de la k-ésima entrada de ese tipo."""
        n = idx(exp, tipo, k)
        return next(j for j, r in enumerate(recibos[v]["recibos"]) if r["recibo"]["n"] == n)

    @caso("recibo-de-otra-historia", "el servidor da a M3 un recibo de su voto, bien firmado, en otra historia: "
          "la cabeza de esa entrada no es la del registro que exporta")
    def _(exp):
        rec = copy.deepcopy(recibos["v1"])
        j = recibo_de("v1", exp, "voto", 2)
        r = rec["recibos"][j]["recibo"]
        # La misma entrada, con otra fecha: la cabeza que M3 vio aceptar es la de otra cadena.
        otra = dict(exp["entradas"][r["n"]]["cabecera"], fecha=fecha(4, horas=5, minutos=30))
        r["cabeza"] = hash_entrada(otra)
        rec["recibos"][j] = mat().firmar_recibo(r)
        return {"organo": organos["v1"], "recibos": rec}

    @caso("recibo-alterado", "M2 cambia el número de entrada del recibo de su oposición después de recibirlo, "
          "para acusar al servidor", "v2")
    def _(exp):
        rec = copy.deepcopy(recibos["v2"])
        rec["recibos"][recibo_de("v2", exp, "oposicion")]["recibo"]["n"] += 1
        return {"organo": organos["v2"], "recibos": rec}

    @caso("v3-credencial-colada-sin-alta", "quitar del registro del órgano el alta y la baja de M1 con el asunto "
          "abierto, para que nadie las vea, y rehacer su cadena y sus sellos: el asunto tiene una passkey de M1 "
          "sin alta en el registro del órgano", "v3")
    def _(exp):
        org = copy.deepcopy(organos["v3"])
        abierto = idx(org, "asunto_abierto")
        quedan = [j for j, e in enumerate(org["entradas"])
                  if not (j > abierto and e["cabecera"]["tipo"] in TIPOS_CREDENCIAL)]
        org["entradas"] = [org["entradas"][j] for j in quedan]
        org["sellos"] = [dict(s, hasta_n=quedan.index(s["hasta_n"])) for s in org["sellos"] if s["hasta_n"] in quedan]
        renumerar(org)
        reencadenar(org, 1)
        resellar(org)
        return {"organo": org}

    @caso("v3-voto-con-credencial-dada-de-baja", "el servidor acepta un voto de M1 firmado con la passkey que "
          "M1 dio de baja", "v3")
    def _(exp):
        nuevo, _, _, _ = variante_v3(mat(), voto_m1_con_la_original=True)
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True}

    @caso("v3-alta-sin-quien-da-fe", "el alta de la passkey nueva de M1 la firma M3, que no tiene el cargo que da fe",
          "v3")
    def _(exp):
        nuevo, _, org, _ = variante_v3(mat(), da_fe_del_alta="M3")
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "organo": org}

    @caso("v3-baja-ocultada-al-asunto", "el servidor guarda la baja de la passkey de M1 en el registro del órgano "
          "pero no la copia al asunto, y la passkey dada de baja sigue votando en él", "v3")
    def _(exp):
        nuevo, _, org, _ = variante_v3(mat(), copiar_baja=False, voto_m1_con_la_original=True)
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "organo": org}

    @caso("v4-composicion-sin-quien-da-fe", "la entrada de M4 la firma M1, que no tiene el cargo que da fe", "v4")
    def _(exp):
        nuevo, _, org, _ = variante_v4(mat(), da_fe_de_la_entrada="M1")
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "organo": org}

    @caso("v4-entra-sin-firmar", "M4 entra en el órgano sin firmar con su passkey: solo firma quien da fe", "v4")
    def _(exp):
        nuevo, _, org, _ = variante_v4(mat(), firma_de_quien_entra=False)
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "organo": org}

    @caso("v4-queda-sin-quien-da-fe", "M2 deja la Secretaría y nadie entra a cubrirla: el órgano se queda sin el "
          "cargo que da fe", "v4")
    def _(exp):
        nuevo, _, org, _ = variante_v4(mat(), cubrir_la_secretaria=False)
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "organo": org}

    @caso("v4-recibo-con-la-clave-rotada", "quien tiene la clave anterior de la instancia firma, con ella, un "
          "recibo del voto de M4, que es posterior a la rotación", "v4")
    def _(exp):
        rec = copy.deepcopy(recibos["v4"])
        j = recibo_de("v4", exp, "voto", 2)
        r = dict(rec["recibos"][j]["recibo"], clave=mat().claves_instancia[0]["id"])
        rec["recibos"][j] = mat().firmar_recibo(r, 0)
        return {"organo": organos["v4"], "recibos": rec}

    @caso("v4-rotacion-sin-quien-da-fe", "la rotación de la clave de la instancia la firma M1, que no tiene el "
          "cargo que da fe", "v4")
    def _(exp):
        nuevo, _, org, _ = variante_v4(mat(), firma_de_la_rotacion="M1")
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "organo": org}

    @caso("v5-votacion-colada", "abrir una votación después del fin sin votación de un asunto que no se vota", "v5")
    def _(exp):
        v = idx(exp, "version_propuesta", 1)
        contenido = {"ronda": 1, "version": "v2", "entrada_version": hash_entrada(exp["entradas"][v]["cabecera"]),
                     "sha256_texto": sha256_hex(INFORME_V2.encode()), "hasta": fecha(6), "oposiciones_en_plazo": 0}
        n = len(exp["entradas"])
        nonce = bytes_de(f"v5/manipulacion/nonce/entrada/{n}", 32)
        exp["entradas"].append({"cabecera": {
            "organo": "junta_de_prueba", "asunto": "A-1", "n": n, "tipo": "apertura_votacion", "fecha": fecha(4),
            "anterior": hash_entrada(exp["entradas"][-1]["cabecera"]),
            "contenido": compromiso_contenido(nonce, contenido)}, "contenido": contenido, "nonce": nonce.hex()})

    @caso("v5-texto-de-otra-version", "el fin sin votación fija la primera versión del informe, y no la última", "v5")
    def _(exp):
        nuevo, _, _, _ = variante_v5(mat(), version_del_fin="v1")
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True}

    @caso("votacion-en-un-asunto-que-no-se-vota", "abrir como «dar_cuenta», que no se vota, un asunto que se "
          "vota y se cierra con un resultado")
    def _(exp):
        nuevo, _, _, _ = variante_v1(mat(), tipo_de_asunto="dar_cuenta")
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "nivel": 2,
                "primer_fallo": "nivel 2: plazos: el tipo de asunto «dar_cuenta» no se vota: "
                                "no se abre ninguna votación"}

    @caso("v5-fin-antes-de-tiempo", "terminar sin votación antes de que acabe la deliberación mínima", "v5")
    def _(exp):
        nuevo, _, _, _ = variante_v5(mat(), fin=fecha(2, horas=12))
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "nivel": 2,
                "primer_fallo": "nivel 2: plazos: el asunto termina sin votación antes de que acabe "
                                "la deliberación mínima (P3D)"}

    @caso("acta-levantada-por-otro-cargo", "M3, que tiene la tesorería, levanta el acta en lugar de quien tiene la "
          "secretaría, que es el cargo que piden las reglas (R9)")
    def _(exp):
        nuevo, _, _, _ = variante_v1(mat(), firmas_acta=(("M3", "levanta", 2), ("M1", "visa", 3)))
        exp.clear()
        exp.update(nuevo)
        n = idx(exp, "firma_acta", 0)
        return {"nivel": 2, "primer_fallo": f"entrada {n} (firma_acta): nivel 2: M3 firma el acta como quien la "
                                            "levanta sin el cargo que piden las reglas («secretaria»)"}

    def v6_con_cita(exp, cita):
        nuevo, _, org, _ = variante_v6(mat(), cita=cita)
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "organo": org}

    @caso("v6-cita-sin-el-cargo", "M3 visa el acta citando la posición del registro del órgano de antes del cambio, "
          "en la que todavía no tiene la Presidencia", "v6")
    def _(exp):
        return v6_con_cita(exp, "antes")

    @caso("v6-cita-otra-cabeza", "M3 visa el acta citando la posición del cambio con la cabeza de otra entrada del "
          "registro del órgano", "v6")
    def _(exp):
        return v6_con_cita(exp, "otra_cabeza")

    @caso("v6-cita-fuera-del-registro", "M3 visa el acta citando una posición que no está en el registro del "
          "órgano", "v6")
    def _(exp):
        return v6_con_cita(exp, "fuera")

    def v7_con(exp, **cambios):
        nuevo, _, org, _ = variante_v7(mat(), **cambios)
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "organo": org}

    @caso("v7-cambio-sin-quien-da-fe", "el cambio del cargo que da fe lo firma M1, de la Presidencia, y no la "
          "Secretaría, que es la que da fe", "v7")
    def _(exp):
        return v7_con(exp, firma_del_cambio="M1")

    @caso("v7-cambio-desde-otro-cargo", "el cambio dice que antes daba fe la Tesorería, y lo firma M2, de la "
          "Secretaría", "v7")
    def _(exp):
        return v7_con(exp, antes="tesoreria")

    @caso("v7-alta-con-el-cargo-anterior", "después del cambio, el alta de la passkey de M3 la firma M2, de la "
          "Secretaría, que ya no da fe", "v7")
    def _(exp):
        return v7_con(exp, da_fe_del_alta="M2")

    @caso("v7-cargo-nuevo-sin-nadie", "el cargo que da fe pasa a la Vicepresidencia, que no tiene nadie", "v7")
    def _(exp):
        return v7_con(exp, nuevo="vicepresidencia")

    @caso("v7-reglas-sin-el-cambio", "el cambio va antes de la apertura, y las reglas del asunto siguen diciendo "
          "la Secretaría: no cuadran con el registro del órgano en la posición que cita", "v7")
    def _(exp):
        return v7_con(exp, cambio_antes_de_abrir=True)

    # El libro de actas (D52): el asunto con el contenido borrado y una copia del
    # libro manipulada. Sin acta aparte: el texto sale del libro.
    def con_libro(exp, cambiar):
        libro = libro_de(exp, actas["v1"].decode("utf-8"))
        cambiar(libro["actas"][0])
        borrar_contenidos(exp)
        return {"sin_acta": True, "libro": libro}

    @caso("libro-texto-cambiado", "el libro de actas trae el acta con una línea cambiada")
    def _(exp):
        def cambiar(copia):
            copia["acta"] = copia["acta"].replace("Resultado", "Resultado (corregido)", 1)
        return con_libro(exp, cambiar)

    @caso("libro-acta-rehecha", "el libro de actas trae otra acta, con su entrada rehecha y su compromiso "
          "también (como haría el administrador)")
    def _(exp):
        def cambiar(copia):
            copia["acta"] = copia["acta"].replace("Resultado", "Resultado (corregido)", 1)
            copia["sha256_acta"] = sha256_hex(copia["acta"].encode("utf-8"))
            e = copia["entradas"][0]
            e["contenido"]["sha256_acta"] = copia["sha256_acta"]
            e["cabecera"]["contenido"] = compromiso_contenido(bytes.fromhex(e["nonce"]), e["contenido"])
        return con_libro(exp, cambiar)

    @caso("libro-contenido-cambiado", "en el libro de actas, una firma del acta dice otro papel")
    def _(exp):
        def cambiar(copia):
            acto = copia["entradas"][1]["contenido"]["acto"]
            acto["papel"] = "visa" if acto["papel"] == "levanta" else "levanta"
        return con_libro(exp, cambiar)

    @caso("libro-sin-una-firma", "al libro de actas le falta una firma del acta")
    def _(exp):
        return con_libro(exp, lambda copia: copia["entradas"].pop())

    @caso("libro-de-otro-asunto", "el libro de actas trae el acta de otro asunto")
    def _(exp):
        def cambiar(copia):
            copia["asunto"] = "A-2"
        return con_libro(exp, cambiar)

    # Las passkeys EdDSA (D53): el voto de M2 en V8, con su firma Ed25519 cambiada y
    # la cadena rehecha (como haría el administrador).
    def v8_voto_de_m2(exp, cambiar):
        i = idx(exp, "voto", 1)
        firma = exp["entradas"][i]["contenido"]["firma"]
        firma["firma"] = b64u(cambiar(exp["entradas"][i]["contenido"]["acto"], firma, de_b64u(firma["firma"])))
        recomprometer(exp, i)
        reencadenar(exp, i + 1)

    @caso("v8-firma-eddsa-cambiada", "cambiar un byte de la firma Ed25519 del voto de M2 y rehacer la cadena", "v8")
    def _(exp):
        v8_voto_de_m2(exp, lambda acto, f, b: b[:10] + bytes([b[10] ^ 1]) + b[11:])

    @caso("v8-firma-eddsa-de-otra-clave", "el voto de M2 firmado con otra clave Ed25519, que no es la del censo "
          "(como haría el administrador)", "v8")
    def _(exp):
        otra = clave_ed25519("webauthn/de-quien-administra")
        v8_voto_de_m2(exp, lambda acto, f, b: otra.sign(
            de_b64u(f["authenticator_data"]) + hashlib.sha256(de_b64u(f["client_data_json"])).digest()))

    @caso("v8-firma-eddsa-maleable", "la firma Ed25519 del voto de M2 con S + L: otra codificación de la misma firma "
          "(maleable), que RFC 8032 obliga a rechazar", "v8")
    def _(exp):
        orden = 2**252 + 27742317777372353535851937790883648493
        v8_voto_de_m2(exp, lambda acto, f, b: b[:32] + (int.from_bytes(b[32:], "little") + orden).to_bytes(32, "little"))

    # Los certificados ECDSA (D54): el voto de M3 en V9, con su firma CMS cambiada y
    # la cadena rehecha (como haría el administrador).
    def v9_voto_de_m3(exp, **cambios):
        i = idx(exp, "voto", 2)
        m = mat().con_certificado_ecdsa()
        contenido = jcs(exp["entradas"][i]["contenido"]["acto"])
        clave = cambios.pop("clave", m.clave_m3)
        exp["entradas"][i]["contenido"]["firma"]["cms"] = b64u(cms_armado(contenido, m.cert_m3, clave, **cambios))
        recomprometer(exp, i)
        reencadenar(exp, i + 1)

    @caso("v9-firma-ecdsa-cambiada", "cambiar un byte de la firma ECDSA P-384 del voto de M3 y rehacer la cadena", "v9")
    def _(exp):
        m = mat().con_certificado_ecdsa()
        b = m.clave_m3.sign(jcs(exp["entradas"][idx(exp, "voto", 2)]["contenido"]["acto"]),
                            ec.ECDSA(hashes.SHA384(), deterministic_signing=True))
        v9_voto_de_m3(exp, firma=b[:20] + bytes([b[20] ^ 1]) + b[21:])

    @caso("v9-firma-ecdsa-de-otra-clave", "el voto de M3 firmado con otra clave P-384, que no es la de su certificado "
          "(como haría el administrador)", "v9")
    def _(exp):
        v9_voto_de_m3(exp, clave=clave_ec("certificado/de-quien-administra", "P-384"))

    @caso("v9-cms-con-sha1", "la firma CMS del voto de M3 dice que su resumen es SHA-1", "v9")
    def _(exp):
        v9_voto_de_m3(exp, oid_resumen=OID_SHA1)

    # La firma CAdES-B (D55): el voto de M3 en V10.
    @caso("v10-voto-cambiado-con-cades", "cambiar el voto de M3, firmado en CAdES-B, dejar su firma y rehacer la "
          "cadena: el message-digest ya no es el resumen del acto", "v10")
    def _(exp):
        i = idx(exp, "voto", 2)
        exp["entradas"][i]["contenido"]["acto"]["opcion"] = "a_favor"
        recomprometer(exp, i)
        reencadenar(exp, i + 1)

    def v10_voto_de_m3(exp, **cambios):
        """M3 firma su voto en CAdES-B con los atributos cambiados (`atributos_cades`)."""
        i = idx(exp, "voto", 2)
        m = mat()
        acto = exp["entradas"][i]["contenido"]["acto"]
        atributos = atributos_cades(jcs(acto), m.cert_m3, acto["fecha"], **cambios)
        exp["entradas"][i]["contenido"]["firma"]["cms"] = b64u(
            cms_armado(jcs(acto), m.cert_m3, m.clave_m3, atributos=atributos))
        recomprometer(exp, i)
        reencadenar(exp, i + 1)

    @caso("v10-signing-certificate-de-otro", "M3 firma su voto en CAdES-B con un signing-certificate-v2 que apunta "
          "a otro certificado suyo", "v10")
    def _(exp):
        v10_voto_de_m3(exp, referido=mat().cert_m3_ecdsa)

    @caso("v10-content-type-no-data", "M3 firma su voto en CAdES-B con un content-type que no es id-data", "v10")
    def _(exp):
        v10_voto_de_m3(exp, content_type=OID_SIGNED_DATA)

    @caso("v10-signing-certificate-v1", "M3 firma su voto en CAdES-B con signing-certificate, el de SHA-1, en lugar "
          "de signing-certificate-v2", "v10")
    def _(exp):
        v10_voto_de_m3(exp, con_sha1=True)

    # El voto de bloqueo (D57): el recuento lo lleva aparte, y solo si hay alguno.
    # El asunto se corta en el cierre, para que el primer fallo sea el recuento y no
    # las firmas del acta, que vieron otra cabeza.
    def con_recuento(exp, recuento):
        i = idx(exp, "cierre")
        exp["entradas"][i]["contenido"]["recuento"] = recuento
        recomprometer(exp, i)
        truncar(exp, i)
        return {"sin_acta": True}

    @caso("v11-bloqueo-sumado-en-contra", "el cierre de V11 suma el bloqueo de M2 a los votos en contra, sin "
          "llevarlo aparte, y se rehace la cadena", "v11")
    def _(exp):
        return con_recuento(exp, {"a_favor": 1, "en_contra": 2, "abstencion": 0})

    @caso("bloqueo-con-cero", "el cierre de V1 lleva un bloqueo con 0 votos, que ningún voto firmado tiene, y se "
          "rehace la cadena")
    def _(exp):
        return con_recuento(exp, {"a_favor": 2, "en_contra": 1, "abstencion": 0, "bloqueo": 0})

    @caso("bloqueo-sin-reglas", "M3 vota bloqueo en V1, cuyas reglas no tienen el bloqueo; el recuento cuadra con "
          "los votos firmados")
    def _(exp):
        nuevo, _, _, _ = variante_v1(mat(), votos_de=(("M1", "a_favor"), ("M2", "a_favor"), ("M3", "bloqueo")),
                                     cierre={**V1_CIERRE,
                                             "recuento": {"a_favor": 2, "en_contra": 0, "abstencion": 0,
                                                          "bloqueo": 1}})
        exp.clear()
        exp.update(nuevo)
        n = idx(exp, "cierre")
        return {"sin_acta": True, "nivel": 2,
                "primer_fallo": f"cierre {n}: nivel 2: M3 vota una opción que las reglas no tienen"}

    # El acuse de lectura (D59): antes del fin, de una versión que quien acusa vio,
    # con su texto, y solo en un asunto sin votación y cuyas reglas lo piden.
    @caso("v12-acuse-despues-del-fin", "con el asunto terminado sin votación, sin acta: añadir después del fin "
          "una copia del acuse de M3, con su firma, y rehacer la cadena", "v12")
    def _(exp):
        f = idx(exp, "fin_sin_votacion")
        copia = copy.deepcopy(exp["entradas"][idx(exp, "enterado", 2)])
        truncar(exp, f)
        copia["cabecera"]["fecha"] = desplazar(exp["entradas"][f]["cabecera"]["fecha"], minutos=30)
        exp["entradas"].append(copia)
        renumerar(exp)
        reencadenar(exp, f + 1)
        return {"sin_acta": True}

    @caso("v12-acuse-de-otro-texto", "M1 firma el acuse de la versión v1 con el SHA-256 del texto de la v2", "v12")
    def _(exp):
        acuses = ((*V12_ACUSES[0][:3], {"sha256_texto": sha256_hex(INFORME_V2.encode())}), *V12_ACUSES[1:])
        nuevo, _, _, _ = variante_v12(mat(), acuses=acuses)
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True}

    @caso("v12-acuse-sin-ver-la-version", "M3 firma el acuse de la versión v2 con la cabeza que había antes de "
          "esa versión", "v12")
    def _(exp):
        acuses = (*V12_ACUSES[:2], (*V12_ACUSES[2][:3], {"vio_antes_de_la_version": True}))
        nuevo, _, _, _ = variante_v12(mat(), acuses=acuses)
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True}

    @caso("v12-votacion-con-acuses", "con el asunto en curso, sin acta: abrir una votación en un asunto que ya "
          "tiene acuses de lectura", "v12")
    def _(exp):
        truncar(exp, idx(exp, "fin_sin_votacion") - 1)
        v = idx(exp, "version_propuesta", 1)
        contenido = {"ronda": 1, "version": "v2", "entrada_version": hash_entrada(exp["entradas"][v]["cabecera"]),
                     "sha256_texto": sha256_hex(INFORME_V2.encode()), "hasta": fecha(5), "oposiciones_en_plazo": 0}
        n = len(exp["entradas"])
        nonce = bytes_de(f"v12/manipulacion/nonce/entrada/{n}", 32)
        exp["entradas"].append({"cabecera": {
            "organo": "junta_de_prueba", "asunto": "A-1", "n": n, "tipo": "apertura_votacion", "fecha": fecha(3),
            "anterior": hash_entrada(exp["entradas"][-1]["cabecera"]),
            "contenido": compromiso_contenido(nonce, contenido)}, "contenido": contenido, "nonce": nonce.hex()})
        return {"sin_acta": True}

    @caso("v12-acuse-sin-reglas", "los acuses de V12 en un asunto cuyas reglas no piden el acuse de lectura",
          "v12")
    def _(exp):
        nuevo, _, _, _ = variante_v5(mat(), acuses=V12_ACUSES, plantilla=ACTA_PLANTILLA_V12, prefijo="v12/")
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "nivel": 2,
                "primer_fallo": "nivel 2: plazos: el tipo de asunto «dar_cuenta» no pide acuse de lectura"}

    # El voto repetido (D67): vale el primero, o el último si las reglas permiten cambiarlo,
    # y siempre en el orden de la cadena.
    @caso("v13-cuenta-el-voto-repetido", "el cierre de V13 cuenta el segundo voto de M2, que las reglas no "
          "permiten, en lugar del primero, y se rehace la cadena", "v13")
    def _(exp):
        return con_recuento(exp, {"a_favor": 1, "en_contra": 2, "abstencion": 0})

    @caso("cambio-de-voto-en-otro-orden", "con unas reglas que permiten cambiar el voto, M2 lo cambia a en "
          "contra; el cierre cita sus dos votos al revés y cuenta el primero")
    def _(exp):
        nuevo, _, _, _ = variante_v1(mat().con_cambio_de_voto(), voto_repetido=("M2", "en_contra"))
        exp.clear()
        exp.update(nuevo)
        votos = exp["entradas"][idx(exp, "cierre")]["contenido"]["votos"]
        votos[1], votos[3] = votos[3], votos[1]
        return con_recuento(exp, V1_CIERRE["recuento"])

    # El conflicto declarado después de votar (D69): el voto no cuenta si las reglas
    # excluyen de la votación, y cuenta si no.
    @caso("v14-cuenta-el-voto-de-un-excluido", "el cierre de V14 cuenta el voto de M3, que después declaró un "
          "conflicto que lo excluye de la votación, y se rehace la cadena", "v14")
    def _(exp):
        return con_recuento(exp, V1_CIERRE["recuento"])

    @caso("conflicto-que-no-excluye", "con unas reglas en las que un conflicto no excluye de la votación, el cierre "
          "deja sin contar el voto de M3, que lo declaró después de votar")
    def _(exp):
        nuevo, _, _, _ = variante_v1(mat().con_conflicto_que_deja_votar(), conflicto="M3")
        exp.clear()
        exp.update(nuevo)
        return con_recuento(exp, V14_CIERRE["recuento"])

    # Los miembros sin credencial (D68)
    def v15_con(exp, **cambios):
        nuevo, _, org, _ = variante_v15(mat(), **cambios)
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "organo": org}

    @caso("constitucion-sin-credencial-de-quien-da-fe", "M2, que tiene el cargo que da fe, está en la constitución "
          "sin credencial y no la firma: nadie que firme puede dar fe")
    def _(exp):
        otro = copy.copy(mat())
        otro.censo = [{**m, "credenciales": []} if m["miembro"] == "M2" else m for m in otro.censo]
        return {"sin_acta": True, "organo": constituido(otro).exportacion()}

    @caso("v15-firma-quien-no-tiene-credencial", "M4 firma la constitución con una passkey que la composición no "
          "lleva", "v15")
    def _(exp):
        return v15_con(exp, firma_ademas="M4")

    @caso("v15-entra-sin-credencial-y-firma", "M5 entra en el órgano sin dar su credencial, y el cambio lleva una "
          "firma suya", "v15")
    def _(exp):
        return v15_con(exp, firma_de_mas=True)

    @caso("v15-da-fe-quien-entra-sin-credencial", "M2 deja la Secretaría, y quien entra a cubrirla no tiene "
          "credencial: nadie podría dar fe", "v15")
    def _(exp):
        # El asunto es el de V15: el fallo es del registro del órgano.
        otro = mat().con_votos_fuera()
        o = Organo(otro, "v15/")
        o.constituir(fecha(-1))
        o.cambiar([{"sale": "M2"}, {"entra": "M5", "cargo": "secretaria", "voto": True}], "M2", fecha(-1, horas=2))
        return {"sin_acta": True, "organo": o.exportacion()}

    @caso("por-escrito-con-un-miembro-sin-credencial", "un asunto por escrito con M4, sin credencial, en su censo, y "
          "unas reglas que admiten votos fuera de la plataforma")
    def _(exp):
        nuevo, _, _, _ = variante_v1(mat().con_votos_fuera(), prefijo="v15/", cierre={
            **V1_CIERRE, "quorum": {"base": 4, "asistentes": 3, "cumple": True}})
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "nivel": 2,
                "primer_fallo": "nivel 2: el asunto se abre por escrito con miembros sin credencial en su censo (M4), "
                                "que no pueden oponerse ni votar"}

    # Lo registrado en la sesión (D68): V16 con el acto que registra los votos cambiado.
    def v16_con(exp, nivel_2=None, con_organo=False, **cambios):
        """`nivel_2` es el primer fallo de un caso que pasa el nivel 1."""
        nuevo, _, org, _ = variante_v16(mat(), **cambios)
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, **({"organo": org} if con_organo else {}),
                **({"nivel": 2, "primer_fallo": nivel_2} if nivel_2 else {})}

    def otro_acto(a, ctx, que, miembros, minuto, **campos):
        return a.registrado(desplazar(ctx["sesion"], minutos=minuto), {
            "convocatoria": ctx["convocatoria"], "que": que, "miembros": miembros, **campos})

    @caso("v16-una-sola-firma", "M2 registra los votos en papel y nadie los confirma", "v16")
    def _(exp):
        return v16_con(exp, firman=("M2",))

    @caso("v16-registra-y-confirma-la-misma", "M2 registra los votos en papel y los confirma también", "v16")
    def _(exp):
        return v16_con(exp, firman=("M2", "M2"))

    @caso("v16-confirma-quien-no-firmo-su-asistencia", "confirma los votos M3, que no ha firmado su asistencia: la "
          "registraron otros", "v16")
    def _(exp):
        return v16_con(exp, firman=("M2", "M3"), votos=(("M4", "a_favor"),))

    @caso("v16-confirma-quien-se-retiro", "confirma los votos M1, que firmó su retirada antes de la votación", "v16")
    def _(exp):
        def se_retira(a, ctx):
            a.acto("retirada", desplazar(ctx["sesion"], minutos=7),
                   {"convocatoria": ctx["convocatoria"], "miembro": "M1"})
        return v16_con(exp, antes_de_abrir=se_retira)

    @caso("v16-voto-de-quien-no-esta-en-el-censo", "registran un voto de M9, que no está en el censo", "v16")
    def _(exp):
        return v16_con(exp, votos=(("M4", "a_favor"), ("M9", "a_favor")))

    @caso("v16-miembro-repetido", "registran dos votos de M4 en la misma lista", "v16")
    def _(exp):
        return v16_con(exp, votos=(("M4", "a_favor"), ("M4", "en_contra")))

    @caso("v16-registra-su-propio-voto", "M1 confirma una lista en la que está su voto", "v16")
    def _(exp):
        return v16_con(exp, votos=(("M4", "a_favor"), ("M1", "a_favor")))

    @caso("v16-voto-de-quien-no-tiene-voto", "registran un voto de M4, que en este censo no tiene voto", "v16")
    def _(exp):
        otro = mat().con_votos_fuera()
        otro.censo = [{**m, "voto": m["miembro"] != "M4"} for m in otro.censo]
        return v16_con(exp, con_reglas=otro)

    @caso("v16-votos-de-otro-texto", "registran los votos con el SHA-256 de un texto que no es el de la ronda", "v16")
    def _(exp):
        return v16_con(exp, campos={"sha256_texto": sha256_hex(TEXTO_V2.encode())})

    @caso("v16-votos-sin-ver-la-ronda", "registran los votos con la cabeza que había antes de abrir la votación",
          "v16")
    def _(exp):
        return v16_con(exp, campos={"cabeza": lambda ctx: ctx["antes_de_la_ronda"]})

    @caso("v16-convocatoria-que-no-existe", "el acto con los votos cita una convocatoria que no está en el registro",
          "v16")
    def _(exp):
        return v16_con(exp, campos={"convocatoria": "0" * 64})

    @caso("v16-convocatoria-de-otra-sesion", "se convoca dos veces, y el acto con los votos cita la primera "
          "convocatoria, que no es la de la votación", "v16")
    def _(exp):
        return v16_con(exp, otra_convocatoria=True, campos={"convocatoria": lambda ctx: ctx["anterior"]})

    @caso("v16-votos-sin-medio", "el acto con los votos no dice por qué medio se emitieron", "v16")
    def _(exp):
        return v16_con(exp, quita=("medio",))

    @caso("v16-voto-cambiado-tras-las-firmas", "cambiar el voto registrado de M4 después de que M2 y M1 firmen, y "
          "rehacer la cadena", "v16")
    def _(exp):
        def altera(contenido):
            contenido["acto"] = copy.deepcopy(contenido["acto"])
            contenido["acto"]["votos"][1]["opcion"] = "en_contra"
        return v16_con(exp, altera=altera)

    @caso("v16-cuenta-el-voto-registrado", "el cierre cuenta el voto registrado de M3, a favor, en lugar del que "
          "firmó, en contra", "v16")
    def _(exp):
        return v16_con(exp, cierre={**V16_CIERRE, "registrados": 2,
                                    "recuento": {"a_favor": 4, "en_contra": 0, "abstencion": 0}})

    @caso("v16-omite-los-votos-registrados", "el cierre deja fuera la entrada con los votos registrados", "v16")
    def _(exp):
        return v16_con(exp, omite_registrados=True, cierre={
            **{k: v for k, v in V16_CIERRE.items() if k != "registrados"},
            "recuento": {"a_favor": 2, "en_contra": 1, "abstencion": 0}})

    @caso("v16-cierre-sin-registrados", "el cierre no dice que uno de los votos que cuenta está registrado", "v16")
    def _(exp):
        return v16_con(exp, cierre={k: v for k, v in V16_CIERRE.items() if k != "registrados"})

    @caso("registrados-con-cero", "el cierre de V1 lleva «registrados» con 0 votos, y se rehace la cadena")
    def _(exp):
        i = idx(exp, "cierre")
        exp["entradas"][i]["contenido"]["registrados"] = 0
        recomprometer(exp, i)
        truncar(exp, i)
        return {"sin_acta": True}

    @caso("v16-conflicto-registrado-contra-un-voto-firmado", "M2 y M1 registran un conflicto de intereses de M3, que "
          "firmó su voto, y el cierre deja de contarlo", "v16")
    def _(exp):
        return v16_con(exp, tras_los_votos=lambda a, ctx: otro_acto(a, ctx, "conflicto", ["M3"], 25), cierre={
            **V16_CIERRE, "recuento": {"a_favor": 3, "en_contra": 0, "abstencion": 0},
            "quorum": {"base": 3, "asistentes": 3, "cumple": True}})

    @caso("v16-voto-registrado-de-quien-declara-un-conflicto", "M3 no firma su voto y declara un conflicto de "
          "intereses después de que lo registren, y el cierre lo cuenta", "v16")
    def _(exp):
        def declara(a, ctx):
            a.acto("conflicto", desplazar(ctx["sesion"], minutos=25), {"miembro": "M3"})
        return v16_con(exp, m3_vota=False, tras_los_votos=declara, cierre={
            **V16_CIERRE, "registrados": 2, "recuento": {"a_favor": 4, "en_contra": 0, "abstencion": 0}})

    @caso("v16-conflicto-registrado-que-se-cuenta", "M2 y M1 registran un conflicto de intereses de M4, y el cierre "
          "cuenta su voto registrado", "v16")
    def _(exp):
        return v16_con(exp, tras_los_votos=lambda a, ctx: otro_acto(a, ctx, "conflicto", ["M4"], 25))

    @caso("v16-cargos-de-antes-del-cambio", "M3 pasa a la Presidencia y confirma los votos, pero el acto cita la "
          "posición del registro del órgano de antes del cambio", "v16")
    def _(exp):
        def cambia(a, ctx):
            ctx["antes_del_cambio"] = ctx["organo"].posicion()
            ctx["organo"].cambiar([{"cambia": "M1", "cargo": "tesoreria", "voto": True},
                                   {"cambia": "M3", "cargo": "presidencia", "voto": True}],
                                  "M2", desplazar(ctx["sesion"], minutos=6))
        return v16_con(exp, con_organo=True, asisten=("M1", "M2", "M3"), registra_asistencia=("M4",),
                       antes_de_abrir=cambia, firman=("M2", "M3"), votos=(("M4", "a_favor"),),
                       campos={"registro_organo": lambda ctx: ctx["antes_del_cambio"]})

    @caso("v16-reglas-sin-votos-fuera", "los votos registrados de V16 con unas reglas que no los admiten", "v16")
    def _(exp):
        otro = mat().con_votos_fuera()
        ini = otro.reglas_yaml.index("  fuera_de_la_plataforma:\n")
        fin = otro.reglas_yaml.index("    confirma: { cargo: presidencia }\n") + len("    confirma: { cargo: presidencia }\n")
        otro.reglas_yaml = otro.reglas_yaml[:ini] + otro.reglas_yaml[fin:]
        otro.reglas_fichero = REGLAS.name.replace(".yaml", "-presencial.yaml")
        return v16_con(exp, con_reglas=otro, nivel_2="entrada 5 (registrado_en_sesion): nivel 2: las reglas no "
                                                     "admiten votos fuera de la plataforma")

    @caso("v16-medio-que-las-reglas-no-admiten", "votos a mano alzada con unas reglas que solo admiten el papel", "v16")
    def _(exp):
        otro = mat().con_votos_fuera()
        otro.reglas_yaml = otro.reglas_yaml.replace("medios: [papel, mano_alzada]", "medios: [papel]")
        return v16_con(exp, con_reglas=otro, campos={"medio": "mano_alzada"},
                       nivel_2="entrada 9 (registrado_en_sesion): nivel 2: las reglas no admiten votos por el medio "
                               "«mano_alzada»")

    @caso("v16-sesion-telematica", "los votos registrados de V16 en una sesión telemática", "v16")
    def _(exp):
        return v16_con(exp, forma="telematica", nivel_2="entrada 5 (registrado_en_sesion): nivel 2: la sesión no es "
                                                        "presencial ni mixta")

    @caso("v16-confirma-sin-el-cargo", "confirma los votos M3, de la Tesorería, que no tiene el cargo que piden las "
          "reglas", "v16")
    def _(exp):
        return v16_con(exp, asisten=("M1", "M2", "M3"), registra_asistencia=("M4",), firman=("M2", "M3"),
                       votos=(("M4", "a_favor"),),
                       nivel_2="entrada 10 (registrado_en_sesion): nivel 2: M3 confirma sin el cargo que piden las "
                               "reglas («presidencia»)")

    @caso("v16-retirada-registrada-contra-un-voto-firmado", "M2 y M1 registran la retirada de M3, que después firma "
          "su voto, y el cierre no lo cuenta entre los asistentes", "v16")
    def _(exp):
        return v16_con(exp, antes_de_abrir=lambda a, ctx: otro_acto(a, ctx, "retirada", ["M3"], 7),
                       cierre={**V16_CIERRE, "quorum": {"base": 4, "asistentes": 3, "cumple": True}},
                       nivel_2="cierre 12: nivel 2: según las reglas, el quórum es 4 de 4 y se cumple")

    # Un campo del acto con los votos, cambiado antes de que M2 y M1 lo firmen.
    for clave, nombre, campos in (
            ("tipo", "el acto con los votos registrados dice que es de otro tipo", {"tipo": "voto"}),
            ("asunto", "el acto con los votos registrados es de otro asunto", {"asunto": "A-2"}),
            ("apertura", "el acto con los votos registrados apunta a otra apertura", {"apertura": "0" * 64}),
            ("cabeza", "el acto con los votos registrados lleva una cabeza que no es de este registro",
             {"cabeza": "0" * 64}),
            ("que", "el acto registra una oposición, que no se puede registrar por otro", {"que": "oposicion"}),
            ("lista-vacia", "el acto registra una lista de votos vacía", {"votos": []})):
        @caso(f"v16-registrado-con-otro-{clave}" if clave != "lista-vacia" else "v16-lista-vacia", nombre, "v16")
        def _(exp, campos=campos):
            return v16_con(exp, campos=campos)

    @caso("v16-registran-sin-ver-la-convocatoria", "registran la asistencia de M4 con la cabeza que había antes de "
          "la convocatoria", "v16")
    def _(exp):
        def registra(a, ctx):
            otro_acto(a, ctx, "asistencia", ["M4"], 6, cabeza=hash_entrada(a.entradas[1]["cabecera"]))
        return v16_con(exp, registra_asistencia=("M3",), antes_de_abrir=registra)

    @caso("v16-confirma-quien-no-esta-en-el-censo", "confirma los votos M5, que no está en el censo", "v16")
    def _(exp):
        return v16_con(exp, firman=("M2", "M5"))

    @caso("v16-confirma-con-una-credencial-dada-de-baja", "M1 sustituye su passkey con el asunto abierto, y confirma "
          "los votos con la que dio de baja", "v16")
    def _(exp):
        def sustituye(a, ctx):
            o = ctx["organo"]
            for minuto, hacer in ((6, lambda t: o.alta("M1", "M1-nueva", "M2", t)),
                                  (7, lambda t: o.baja("M1", "M1", "sustitucion", "M1", "M1-nueva", t))):
                cuando = desplazar(ctx["sesion"], minutos=minuto)
                a.credencial(hacer(cuando), o.posicion(), cuando)

        def con_la_nueva(a, ctx):
            a.con["M1"] = "M1-nueva"
        return v16_con(exp, antes_de_abrir=sustituye, voto_m1_con="M1-nueva", tras_los_votos=con_la_nueva)

    # Votar en nombre de quien delega (D71): V17 con algo cambiado.
    def v17_con(exp, recuento=None, **cambios):
        """`recuento` es el del cierre, que en estos casos cuenta un voto que no vale o deja sin contar uno que vale."""
        if recuento is not None:
            cambios["cierre"] = {**V17_CIERRE, "recuento": dict(zip(("a_favor", "en_contra", "abstencion"), recuento))}
        nuevo, _, _, _ = variante_v17(mat(), **cambios)
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True}

    def en_la_sesion(tipo, miembro, minuto):
        """Un acto de la sesión más, antes de abrir la votación o después de los votos."""
        def anade(a, ctx):
            convocatoria = {} if tipo == "conflicto" else {"convocatoria": ctx["convocatoria"]}
            a.acto(tipo, desplazar(ctx["sesion"], minutos=minuto), {**convocatoria, "miembro": miembro})
        return anade

    @caso("v17-sin-delegacion", "M1 vota en nombre de M3, que no ha delegado en nadie", "v17")
    def _(exp):
        return v17_con(exp, delegan=())

    @caso("v17-delegacion-en-otro", "M2 vota en nombre de M3 y cita su delegación, que es en M1", "v17")
    def _(exp):
        return v17_con(exp, delegados=(("M2", "M3", "a_favor"),))

    @caso("v17-delegacion-de-otro", "M1 vota en nombre de M2 y cita la delegación de M3", "v17")
    def _(exp):
        return v17_con(exp, delegados=(("M1", "M2", "a_favor"),), campos={
            "delegacion": lambda ctx: ctx["delegaciones"]["M3"]})

    @caso("v17-voto-delegado-de-otro-texto", "M1 vota en nombre de M3 con el SHA-256 de un texto que no es el de la "
          "ronda", "v17")
    def _(exp):
        return v17_con(exp, campos={"sha256_texto": sha256_hex(TEXTO_V2.encode())})

    @caso("v17-voto-delegado-sin-ver-la-ronda", "M1 vota en nombre de M3 con la cabeza que había antes de abrir la "
          "votación", "v17")
    def _(exp):
        return v17_con(exp, campos={"cabeza": lambda ctx: ctx["antes_de_la_ronda"]})

    @caso("v17-omite-el-voto-delegado", "el cierre no cita el voto que M1 firma en nombre de M3", "v17")
    def _(exp):
        return v17_con(exp, recuento=(1, 1, 0), omite=(2,))

    @caso("v17-cuenta-el-del-representante", "M3 firma su voto en contra después de que M1 vote en su nombre, y el "
          "cierre cuenta el de M1", "v17")
    def _(exp):
        return v17_con(exp, recuento=(2, 1, 0), tras_los_votos=lambda a, ctx: ctx["votar"]("M3", "en_contra", 25))

    @caso("v17-representante-con-conflicto", "M1 declara un conflicto que lo excluye de la votación, y el cierre "
          "cuenta el voto que firmó en nombre de M3", "v17")
    def _(exp):
        return v17_con(exp, recuento=(1, 1, 0), tras_los_votos=en_la_sesion("conflicto", "M1", 25))

    @caso("v17-delega-quien-asiste", "M3 delega en M1 y después asiste, y el cierre cuenta el voto que M1 firma en "
          "su nombre", "v17")
    def _(exp):
        return v17_con(exp, recuento=(2, 1, 0), antes_de_abrir=en_la_sesion("asistencia", "M3", 5))

    @caso("v17-representante-que-se-fue", "M1 se retira antes de abrirse la votación, y el cierre cuenta el voto que "
          "firma en nombre de M3", "v17")
    def _(exp):
        return v17_con(exp, recuento=(1, 1, 0), votos=(("M2", "en_contra"),),
                       antes_de_abrir=en_la_sesion("retirada", "M1", 5))

    @caso("v17-delegacion-para-otra-convocatoria", "se vuelve a convocar la sesión después de que M3 delegue, y el "
          "cierre cuenta el voto que M1 firma en su nombre", "v17")
    def _(exp):
        return v17_con(exp, recuento=(2, 1, 0), otra_convocatoria=True)

    @caso("v17-delegacion-tardia", "M3 delega con la votación abierta, y el cierre cuenta el voto que M1 firma en su "
          "nombre", "v17")
    def _(exp):
        def tarde(a, ctx):
            ctx["delegar"]("M3", "M1", desplazar(ctx["sesion"], minutos=24))
            ctx["votar_por"]("M1", "M3", "a_favor", 25)
        return v17_con(exp, recuento=(2, 1, 0), delegan=(), delegados=(), tras_los_votos=tarde)

    @caso("v17-mas-delegaciones-del-maximo", "M2 y M3 delegan en M1, las reglas permiten una por persona, y el cierre "
          "cuenta los dos votos que firma en su nombre", "v17")
    def _(exp):
        return v17_con(exp, recuento=(3, 0, 0), delegan=(("M2", "M1"), ("M3", "M1")), asisten=("M1",),
                       votos=(("M1", "a_favor"),), delegados=(("M1", "M2", "a_favor"), ("M1", "M3", "a_favor")))

    @caso("v17-cuenta-el-segundo-voto-delegado", "M1 vota dos veces en nombre de M3, las reglas no permiten cambiar "
          "el voto, y el cierre cuenta el segundo", "v17")
    def _(exp):
        return v17_con(exp, recuento=(1, 2, 0), delegados=(("M1", "M3", "a_favor"), ("M1", "M3", "en_contra")))

    @caso("v17-reglas-que-no-admiten-delegar", "V17 con unas reglas que no admiten la delegación, y el cierre cuenta "
          "el voto que M1 firma en nombre de M3", "v17")
    def _(exp):
        return v17_con(exp, recuento=(2, 1, 0), con_reglas=mat())

    @caso("v17-registrado-por-delante-del-representante", "registran en papel el voto de M3, en contra, M1 firma otro "
          "a favor en su nombre, y el cierre cuenta el registrado", "v17")
    def _(exp):
        def registran(a, ctx):
            ctx["votos"].append(a.registrado(desplazar(ctx["sesion"], minutos=25), {
                "convocatoria": ctx["convocatoria"], "que": "voto", "medio": "papel", "ronda": 1,
                "sha256_texto": sha256_hex(TEXTO_V1.encode()), "votos": [{"miembro": "M3", "opcion": "en_contra"}]}))
        return v17_con(exp, recuento=(1, 2, 0), con_reglas=mat().con_votos_fuera().con_delegacion(),
                       tras_los_votos=registran)

    # Los votantes invitados (D72): V18 con algo cambiado.
    def v18_con(exp, con_organo=False, nivel_2=None, **cambios):
        nuevo, _, organo, _ = variante_v18(mat(), **cambios)
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, **({"organo": organo} if con_organo else {}),
                **({} if nivel_2 is None else {"nivel": 2, "primer_fallo": nivel_2})}

    # El registro del órgano, con un asunto que solo está abierto.
    def v18_organo(exp, *hechos, **cambios):
        """`hechos` son actos del registro del órgano después de invitar a I1 e I2, cada uno a su hora."""
        def invitan(o):
            invitan_a_i1_e_i2(o)
            for k, hecho in enumerate(hechos):
                hecho(o, fecha(-1, horas=2 + k))
        return v18_con(exp, con_organo=True, **{"invitan": invitan, "solo_apertura": True, **cambios})

    def solo_i1(**cambios):
        """Solo se invita a I1, con algo cambiado en el acto o en sus firmas."""
        def invitan(o):
            o.invitar(**{"cambios": [o.invitacion("I1")], "da_fe": "M2", "cuando": fecha(-1, horas=1), **cambios})
        return invitan

    for clave, nombre, cambios in (
            ("sin-la-firma-del-invitado", "el acto invita a I1 y solo lo firma quien da fe", {"firman": ()}),
            ("firma-otra-persona", "en lugar de I1, a quien invita el acto, firma I2", {"firman": ("I2",)}),
            ("firma-con-otra-credencial", "I1 firma su invitación con una credencial que no es la del acto",
             {"con": {"I1": "I1-nueva"}}),
            ("da-fe-sin-el-cargo", "da fe de la invitación de I1 la Presidencia, que no es el cargo que da fe",
             {"da_fe": "M1"}),
            ("da-fe-el-invitado", "I1 da fe de su propia invitación", {"da_fe": "I1"}),
            ("sin-cambios", "un acto de los invitados sin ningún cambio", {"cambios": [], "firman": ()}),
            ("cambio-desconocido", "un cambio que ni invita ni retira", {"cambios": [{"entra": "I1"}], "firman": ()}),
            ("credencial-ilegible", "la credencial del invitado no es un objeto",
             {"cambios": [{"invita": "I1", "credencial": "I1"}]}),
            ("de-otro-organo", "el acto de los invitados es de otro órgano", {"organo": "otra_junta"}),
            ("cabeza-ajena", "el acto de los invitados lleva una cabeza que no es de este registro",
             {"cabeza": "0" * 64})):
        @caso(f"v18-invitacion-{clave}", nombre, "v18")
        def _(exp, cambios=cambios):
            return v18_organo(exp, invitan=solo_i1(**cambios), invitados=lambda o: None)

    @caso("v18-invitacion-con-cargo", "la invitación de I1 le da un cargo", "v18")
    def _(exp):
        return v18_organo(exp, invitan=lambda o: o.invitar([{**o.invitacion("I1"), "cargo": "tesoreria"}], "M2",
                                                           fecha(-1, horas=1)))

    @caso("v18-invitado-dos-veces-en-el-acto", "el mismo acto invita a I1 y retira su invitación", "v18")
    def _(exp):
        return v18_organo(exp, invitan=lambda o: o.invitar([o.invitacion("I1"), {"retira": "I1"}], "M2",
                                                           fecha(-1, horas=1)), invitados=lambda o: None)

    @caso("v18-invita-a-un-miembro", "se invita a M3, que es miembro del órgano", "v18")
    def _(exp):
        return v18_organo(exp, lambda o, t: o.invitar([o.invitacion("M3", "M3-passkey")], "M2", t))

    @caso("v18-vuelve-a-invitar", "se retira la invitación de I2 y se le invita otra vez con el mismo seudónimo", "v18")
    def _(exp):
        return v18_organo(exp, lambda o, t: o.invitar([{"retira": "I2"}], "M2", t),
                          lambda o, t: o.invitar([o.invitacion("I2")], "M2", t))

    @caso("v18-invitado-con-la-credencial-de-un-miembro", "se invita a I1 con la passkey de M2", "v18")
    def _(exp):
        return v18_organo(exp, invitan=lambda o: o.invitar([o.invitacion("I1", "M2")], "M2", fecha(-1, horas=1),
                                                           con={"I1": "M2"}), invitados=lambda o: None)

    @caso("v18-retira-a-quien-no-esta", "se retira la invitación de un miembro", "v18")
    def _(exp):
        return v18_organo(exp, lambda o, t: o.invitar([{"retira": "M3"}], "M2", t), invitados=lambda o: None)

    @caso("v18-retira-con-algo-mas", "la retirada de la invitación de I2 lleva un motivo", "v18")
    def _(exp):
        return v18_organo(exp, lambda o, t: o.invitar([{"retira": "I2", "motivo": "robo"}], "M2", t))

    @caso("v18-entra-con-el-seudonimo-de-un-invitado", "I2 entra en el órgano con el seudónimo de su invitación", "v18")
    def _(exp):
        return v18_organo(exp, lambda o, t: o.cambiar([{
            "entra": "I2", "cargo": "tesoreria", "voto": True, "credencial": o.mat.passkey("M4")}], "M2", t))

    @caso("v18-sale-un-invitado", "un cambio de composición da de baja a I2, que no es miembro", "v18")
    def _(exp):
        def sale(o, t):
            o.miembros.append({"miembro": "I2"})
            o.cambiar([{"sale": "I2"}], "M2", t)
        return v18_organo(exp, sale)

    @caso("v18-un-invitado-da-fe", "I1 da fe del alta de una credencial de M3", "v18")
    def _(exp):
        return v18_organo(exp, lambda o, t: o.alta("M3", "M3-passkey", "I1", t))

    @caso("v18-un-invitado-da-fe-de-lo-suyo", "I1 firma dos veces el alta de una credencial suya", "v18")
    def _(exp):
        return v18_organo(exp, lambda o, t: o.alta("I1", "I1-nueva", "I1", t))

    @caso("v18-alta-con-la-credencial-de-un-miembro", "se da de alta la passkey de M1 como credencial de I1", "v18")
    def _(exp):
        return v18_organo(exp, lambda o, t: o.alta("I1", "M1", "M2", t), invitados=lambda o: None)

    # La apertura, los pasos 4 y 5, y el paso 9
    for clave, nombre, invitados in (
            ("sin-nadie", "la apertura lleva una lista de invitados vacía", lambda o: []),
            ("con-cargo", "la apertura da un cargo a I1", lambda o: [{**o.invitados("I1")[0], "cargo": "tesoreria"}]),
            ("sin-credencial", "la apertura lleva a I1 sin ninguna credencial",
             lambda o: [{"miembro": "I1", "credenciales": []}]),
            ("repetido", "la apertura lleva a I1 dos veces", lambda o: o.invitados("I1", "I1")),
            ("que-es-miembro", "la apertura lleva a M3 en el censo y entre los invitados", lambda o: o.invitados("M3")),
            ("con-la-credencial-de-un-miembro", "la apertura lleva a I1 con la passkey de M2",
             lambda o: [{"miembro": "I1", "credenciales": [o.mat.passkey("M2")]}])):
        @caso(f"v18-apertura-invitado-{clave}", nombre, "v18")
        def _(exp, invitados=invitados):
            return v18_con(exp, invitados=invitados, solo_apertura=True)

    def de_i1(tipo, minuto, **campos):
        """Un acto más que firma I1 en la sesión."""
        return lambda a, ctx: a.acto(tipo, desplazar(ctx["sesion"], minutos=minuto), {**campos, "miembro": "I1"})

    @caso("v18-un-invitado-convoca", "I1 convoca otra sesión", "v18")
    def _(exp):
        return v18_con(exp, antes_de_abrir=de_i1("convocatoria", 5, forma="telematica", primera=fecha(8),
                                                 canales=["plataforma"]))

    @caso("v18-un-invitado-delega", "I1 delega su voto en M1", "v18")
    def _(exp):
        return v18_con(exp, antes_de_abrir=lambda a, ctx: de_i1(
            "delegacion", 5, convocatoria=ctx["convocatoria"], en="M1")(a, ctx))

    @caso("v18-delegan-en-un-invitado", "M3, que no asiste, delega su voto en I1", "v18")
    def _(exp):
        return v18_con(exp, antes_de_abrir=lambda a, ctx: a.acto("delegacion", desplazar(ctx["sesion"], minutos=5), {
            "convocatoria": ctx["convocatoria"], "en": "I1", "miembro": "M3"}))

    @caso("v18-registran-la-asistencia-de-un-invitado", "M2 y M1 registran la asistencia de I1, que no la firma", "v18")
    def _(exp):
        return v18_con(exp, asisten=("M1", "M2"), antes_de_abrir=lambda a, ctx: a.registrado(
            desplazar(ctx["sesion"], minutos=5), {
                "convocatoria": ctx["convocatoria"], "que": "asistencia", "miembros": ["I1"]}))

    @caso("v18-vota-quien-no-esta-en-el-asunto", "I2, invitado en el órgano y no en el asunto, vota", "v18")
    def _(exp):
        return v18_con(exp, votos=(("M1", "a_favor"), ("M2", "en_contra"), ("I2", "a_favor")))

    @caso("v18-invitado-con-la-credencial-dada-de-baja", "I1 firma con la passkey que sustituyó", "v18")
    def _(exp):
        def sustituye(a, o):
            sustituye_i1(a, o)
            del a.con["I1"]
        return v18_con(exp, sustituye=sustituye)

    def pasa_a_dar_fe(o, t):
        """El cargo que da fe pasa de la Secretaría a la Presidencia (D51)."""
        o.cambiar([{"da_fe": "presidencia", "antes": "secretaria"}], "M2", t)

    @caso("v18-quien-abrio-da-fe-de-otra-credencial", "con el asunto abierto, el cargo que da fe pasa a M1, que lo "
          "abrió, y M1 da fe de otra credencial de I1", "v18")
    def _(exp):
        def sustituye(a, o):
            pasa_a_dar_fe(o, fecha(1))
            a.credencial(o.alta("I1", "I1-nueva", "M1", fecha(1, horas=1)), o.posicion(), fecha(1, horas=1, minutos=1))
        return v18_con(exp, sustituye=sustituye)

    @caso("v18-invitado-que-no-esta-en-el-organo", "la apertura cita la posición del registro del órgano de antes de "
          "las invitaciones", "v18")
    def _(exp):
        return v18_organo(exp, posicion=lambda o: {"n": 0, "cabeza": hash_entrada(o.entradas[0]["cabecera"])})

    @caso("v18-invitado-con-otra-credencial", "la apertura lleva a I1 con una credencial que no está en el registro "
          "del órgano", "v18")
    def _(exp):
        return v18_organo(exp, invitados=lambda o: [{"miembro": "I1", "credenciales": [o.mat.passkey("I1-nueva")]}])

    @caso("v18-abre-quien-dio-fe", "M2 da fe de la credencial de I1, pasa a la Presidencia y abre el asunto", "v18")
    def _(exp):
        return v18_organo(exp, lambda o, t: o.cambiar([
            {"cambia": "M1", "cargo": "secretaria", "voto": True},
            {"cambia": "M2", "cargo": "presidencia", "voto": True}], "M2", t), abre="M2")

    @caso("v18-abre-quien-dio-fe-de-un-alta", "M2 da fe de otra credencial de I1, de quien dio fe M1, pasa a la "
          "Presidencia y abre el asunto", "v18")
    def _(exp):
        def cambian(de_m1, de_m2, da_fe):
            return lambda o, t: o.cambiar([{"cambia": "M1", "cargo": de_m1, "voto": True},
                                           {"cambia": "M2", "cargo": de_m2, "voto": True}], da_fe, t)

        def invitan(o):
            cambian("secretaria", "presidencia", "M2")(o, fecha(-1, horas=1))
            o.invitar([o.invitacion("I1")], "M1", fecha(-1, horas=2))
            cambian("presidencia", "secretaria", "M1")(o, fecha(-1, horas=3))
            o.alta("I1", "I1-nueva", "M2", fecha(-1, horas=4))
            cambian("secretaria", "presidencia", "M2")(o, fecha(-1, horas=5))
        return v18_organo(exp, invitan=invitan, abre="M2")

    @caso("v18-falta-la-copia-del-alta-de-un-invitado", "I1 da de alta otra passkey con el asunto abierto, y el asunto "
          "no tiene la copia", "v18")
    def _(exp):
        return v18_con(exp, con_organo=True, sustituye=lambda a, o: o.alta("I1", "I1-nueva", "M2", fecha(1)))

    # El nivel 2: lo que dicen las reglas
    @caso("v18-reglas-sin-invitados", "V18 con unas reglas que no admiten votantes invitados", "v18")
    def _(exp):
        return v18_con(exp, con_reglas=mat(), nivel_2="entrada 0 (apertura): nivel 2: las reglas no admiten votantes "
                                                      "invitados")

    @caso("v18-tipo-de-asunto-sin-invitados", "las reglas admiten invitados en otro tipo de asunto", "v18")
    def _(exp):
        return v18_con(exp, con_reglas=mat().con_invitados(
            ("  acuerdo: { se_vota: true }\n", "  acuerdo: { se_vota: true }\n  eleccion: { se_vota: true }\n"),
            ("tipos_de_asunto: [acuerdo]", "tipos_de_asunto: [eleccion]")),
            nivel_2="entrada 0 (apertura): nivel 2: las reglas no admiten votantes invitados en un asunto de tipo "
                    "«acuerdo»")

    @caso("v18-mas-invitados-del-maximo", "la apertura lleva a I1 y a I2, y las reglas admiten uno", "v18")
    def _(exp):
        return v18_con(exp, con_reglas=mat().con_invitados(("  maximo: 2\n", "  maximo: 1\n")), solo_apertura=True,
                       invitados=lambda o: o.invitados("I1", "I2"),
                       nivel_2="entrada 0 (apertura): nivel 2: el asunto tiene 2 votantes invitados, y las reglas "
                               "permiten 1")

    @caso("v18-abre-sin-el-cargo", "abre el asunto con I1 la Tesorería, que no es el cargo que añade invitados", "v18")
    def _(exp):
        return v18_con(exp, abre="M3", solo_apertura=True,
                       nivel_2="entrada 0 (apertura): nivel 2: M3 abre un asunto con votantes invitados sin el cargo "
                               "que piden las reglas («presidencia»)")

    # Un invitado puede firmar su retirada y declarar un conflicto: el acto vale, y el cierre no lo tiene en cuenta
    @caso("v18-cuenta-al-invitado-que-se-fue", "I1 se retira antes de abrirse la votación, no vota, y el cierre lo "
          "cuenta entre los asistentes", "v18")
    def _(exp):
        return v18_con(exp, antes_de_abrir=lambda a, ctx: de_i1(
            "retirada", 5, convocatoria=ctx["convocatoria"])(a, ctx), votos=(("M1", "a_favor"), ("M2", "a_favor")),
            cierre={**V18_CIERRE, "recuento": {"a_favor": 2, "en_contra": 0, "abstencion": 0}},
            nivel_2="cierre 12: nivel 2: según las reglas, el quórum es 2 de 4 y no se cumple; el resultado es "
                    "«sin_quorum», no «adoptado»")

    @caso("v18-cuenta-al-invitado-con-un-conflicto", "I1 declara un conflicto de intereses después de votar, y el "
          "cierre cuenta su voto", "v18")
    def _(exp):
        return v18_con(exp, tras_los_votos=de_i1("conflicto", 20))

    @caso("v18-decide-solo-el-invitado", "los tres miembros declaran un conflicto de intereses, y el acuerdo se adopta "
          "con el voto de I1", "v18")
    def _(exp):
        def declaran(a, ctx):
            for k, m in enumerate(("M1", "M2", "M3")):
                a.acto("conflicto", desplazar(ctx["sesion"], minutos=5 + k), {"miembro": m})
        return v18_con(exp, antes_de_abrir=declaran, votos=(("I1", "a_favor"),),
                       cierre={**V18_CIERRE, "recuento": {"a_favor": 1, "en_contra": 0, "abstencion": 0},
                               "quorum": {"base": 1, "asistentes": 1, "cumple": True}},
                       nivel_2="cierre 13: nivel 2: según las reglas, el resultado es «elevado», no «adoptado»")

    # La baja de quien ya no está (D75): el registro del órgano de V19 con otra baja, y un asunto que solo está
    # abierto, sin I1 ni M3.
    def se_van(o, t):
        o.alta("I1", "I1-nueva", "M2", t)
        o.alta("M3", "M3-passkey", "M2", desplazar(t, minutos=5))
        o.invitar([{"retira": "I1"}], "M2", desplazar(t, minutos=10))
        o.cambiar([{"sale": "M3"}], "M2", desplazar(t, minutos=15))

    def dos_veces(o, t):
        o.baja("I1", "I1", "robo", "M2", None, t)
        return o.baja("I1", "I1", "robo", "M2", None, desplazar(t, minutos=10))

    for clave, nombre, hecho in (
            ("credencial-que-no-tenia", "se da de baja a I1, que ya no está invitado, una passkey que no era suya",
             lambda o, t: o.baja("I1", "I2", "robo", "M2", None, t)),
            ("dos-veces", "la misma passkey de I1, que ya no está invitado, se da de baja dos veces", dos_veces),
            ("firma-sin-el-cargo", "firma la baja de la passkey de I1, que ya no está invitado, la Presidencia",
             lambda o, t: o.baja("I1", "I1", "robo", "M1", None, t)),
            ("firma-con-la-que-se-quita", "I1, que ya no está invitado, firma la baja con la passkey que se quita",
             lambda o, t: o.baja("I1", "I1", "robo", "I1", None, t)),
            ("firma-otro-que-ya-no-esta", "la baja de la passkey de I1, que ya no está invitado, la firma M3, que "
             "salió", lambda o, t: o.baja("I1", "I1", "robo", "M3", "M3-passkey", t)),
            ("de-quien-no-estuvo", "se da de baja una passkey de I3, que no estuvo nunca en el registro del órgano",
             lambda o, t: o.baja("I3", "I1", "robo", "M2", None, t)),
            ("alta", "se da de alta una passkey a M3, que ya salió del órgano",
             lambda o, t: o.alta("M3", "M4", "M2", t))):
        @caso(f"v19-{clave}", nombre, "v19")
        def _(exp, hecho=hecho):
            return v18_organo(exp, se_van, hecho, invitados=lambda o: None, prefijo="v19/")

    @caso("v19-baja-sin-copiar", "el asunto no tiene la copia de la baja de la passkey de M3, que ya salió", "v19")
    def _(exp):
        nuevo, _, organo, _ = variante_v19(mat(), copia_la_ultima=False)
        exp.clear()
        exp.update(nuevo)
        return {"sin_acta": True, "organo": organo}

    errores = 0
    print("Comprobación de los originales:")
    for v, exp in originales.items():
        if comprobar_exportacion(copy.deepcopy(exp), actas[v], organos[v], recibos[v], silencioso=True):
            print(f"  MAL {VARIANTES[v][1]} no verifica con {VARIANTES[v][3]} y {VARIANTES[v][4]}")
            return 1
        print(f"  ok  {VARIANTES[v][1]} verifica con {VARIANTES[v][3]} y {VARIANTES[v][4]}")
    print("Manipulaciones (todas tienen que detectarse):")
    indice = []
    if salida is not None:
        salida.mkdir(parents=True, exist_ok=True)
    for k, (clave, (nombre, original, f)) in enumerate(casos.items(), start=1):
        exp = copy.deepcopy(originales[original])
        meta = f(exp) or {}
        sin_acta = meta.get("sin_acta", False)
        nivel = meta.get("nivel", 1)
        organo = meta.get("organo")
        rec = meta.get("recibos")
        libro = meta.get("libro")
        fallos = comprobar_exportacion(exp, None if sin_acta else actas[original], organo, rec, silencioso=True,
                                       libro=libro)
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
            fichero_organo = fichero_recibos = None
            if organo is not None:
                fichero_organo = f"{k:02d}-{clave}-organo.json"
                escribir_json(salida / fichero_organo, organo)
            if rec is not None:
                fichero_recibos = f"{k:02d}-{clave}-recibos.json"
                escribir_json(salida / fichero_recibos, rec)
            fichero_libro = None
            if libro is not None:
                fichero_libro = f"{k:02d}-{clave}-libro.json"
                escribir_json(salida / fichero_libro, libro)
            indice.append({"fichero": fichero, "descripcion": nombre, "original": VARIANTES[original][1],
                           "acta": None if sin_acta else VARIANTES[original][2], "organo": fichero_organo,
                           "recibos": fichero_recibos, "libro": fichero_libro, "nivel": nivel,
                           "primer_fallo": primero})
    if salida is not None:
        escribir_json(salida / "indice.json", {
            "formato": "votaciones/v1/vectores_manipulacion",
            "nota": "Cada fichero es la exportación «original» manipulada. Un verificador tiene que rechazarlos "
                    "todos, y el primer fallo que da tiene que ser «primer_fallo». Los de nivel 1 los detecta la "
                    "integridad; los de nivel 2, el motor de reglas (el resultado y los plazos), y el script de "
                    "referencia, que solo hace el nivel 1, no los comprueba. Si «organo» no es null, el caso se "
                    "verifica con ese registro del órgano (pasos 9 y 10), que está en este mismo directorio; si "
                    "es null, sin registro del órgano. Si «recibos» no es null, también con esos recibos (paso 11). "
                    "Si «libro» no es null, con ese libro de actas (D52).",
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
    c.add_argument("--organo", type=Path, default=None)
    c.add_argument("--recibos", type=Path, default=None)
    c.add_argument("--libro", type=Path, default=None)
    m = sub.add_parser("manipular")
    m.add_argument("--salida", type=Path, default=None)
    a = p.parse_args()
    if a.orden == "generar":
        generar(a.salida)
        return 0
    if a.orden == "comprobar":
        if a.exportacion is not None:
            return 1 if comprobar(a.exportacion, a.acta, a.organo, a.recibos, libro=a.libro) else 0
        # Sin exportación: los ejemplos, cada uno con su acta, su registro del órgano y sus recibos.
        mal = False
        for _, fichero, fichero_acta, fichero_organo, fichero_recibos in VARIANTES.values():
            print(f"{fichero} con {fichero_organo} y {fichero_recibos}:")
            mal |= bool(comprobar(AQUI / fichero, AQUI / fichero_acta, AQUI / fichero_organo,
                                  AQUI / fichero_recibos))
        mal |= not acta_borrada_solo_avisa()
        mal |= not libro_coteja_el_acta_borrada()
        mal |= not clave_de_orden_pequeno_no_vale()
        mal |= not certificado_p521_no_vale()
        return 1 if mal else 0
    return manipular(a.salida)


if __name__ == "__main__":
    sys.exit(main())
