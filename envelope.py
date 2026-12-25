#!/usr/bin/env python3
"""Cifrado de sobre híbrido: datos en S3, KEK en OpenBao on-prem.

El primer segmento del nombre del objeto es su dominio y elige la KEK:
clientes/factura.pdf usa la KEK "clientes". No se lee de los metadatos porque
esos los controla la nube.
"""
import argparse
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BUCKET = os.environ.get("BUCKET", "boveda")
NONCE = 12
# ponytail: el fichero entero va en memoria; para más tamaño, AEAD por bloques (STREAM).
MAX_SIZE = 256 * 1024 * 1024


class EnvelopeError(Exception):
    pass


def kek_for(name):
    domain, _, path = name.partition("/")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", domain) or not path:
        raise EnvelopeError(f"nombre no válido: {name!r} (formato: dominio/ruta)")
    return domain


def aad(name):
    # Ata el cifrado a su sitio: mover o intercambiar objetos rompe la autenticación.
    return json.dumps(["envelope-v1", BUCKET, name]).encode()


def transit(operation, kek, **body):
    addr = os.environ.get("BAO_ADDR", "http://127.0.0.1:8200")
    url = urllib.parse.urlsplit(addr)
    if url.scheme != "https" and url.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise EnvelopeError("BAO_ADDR debe usar https: por ahí viaja la DEK en claro")
    request = urllib.request.Request(
        f"{addr.rstrip('/')}/v1/transit/{operation}/{kek}",
        data=json.dumps(body).encode(),
        headers={"X-Vault-Token": os.environ.get("BAO_TOKEN", "")},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.load(response)["data"]
    except urllib.error.HTTPError as error:
        detail = error.read().decode(errors="replace").strip()
        raise EnvelopeError(f"OpenBao rechaza {operation}/{kek}: {error.code} {detail}") from error
    except OSError as error:
        raise EnvelopeError(f"OpenBao no responde: {error}") from error


def s3_client():
    return boto3.client(
        "s3",
        endpoint_url=os.environ.get("AWS_ENDPOINT_URL", "http://127.0.0.1:8333"),
        region_name=os.environ.get("AWS_REGION", "us-east-1"),
        config=Config(s3={"addressing_style": "path"}),
    )


def wrapped_dek(response, name):
    try:
        return response["Metadata"]["dek"]
    except KeyError:
        raise EnvelopeError(f"{name}: no tiene DEK envuelta") from None


def put(s3, name, data):
    kek = kek_for(name)
    if len(data) > MAX_SIZE:
        raise EnvelopeError(f"{name}: supera el máximo de {MAX_SIZE} bytes")
    dek = transit("datakey/plaintext", kek)
    nonce = os.urandom(NONCE)
    sealed = nonce + AESGCM(base64.b64decode(dek["plaintext"])).encrypt(nonce, data, aad(name))
    # Datos y DEK envuelta van en el mismo PUT: nunca queda uno sin la otra.
    s3.put_object(Bucket=BUCKET, Key=name, Body=sealed, Metadata={"dek": dek["ciphertext"]})


def get(s3, name):
    kek = kek_for(name)
    response = s3.get_object(Bucket=BUCKET, Key=name)
    dek = transit("decrypt", kek, ciphertext=wrapped_dek(response, name))["plaintext"]
    sealed = response["Body"].read()
    try:
        return AESGCM(base64.b64decode(dek)).decrypt(sealed[:NONCE], sealed[NONCE:], aad(name))
    except (InvalidTag, ValueError) as error:
        raise EnvelopeError(f"{name}: manipulado o movido de sitio") from error


def rewrap(s3, domain):
    """Reenvuelve las DEK con la última KEK. No descarga datos ni ve ninguna DEK."""
    kek_for(f"{domain}/x")
    count = 0
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=BUCKET, Prefix=f"{domain}/"):
        for item in page.get("Contents", []):
            name = item["Key"]
            head = s3.head_object(Bucket=BUCKET, Key=name)
            new = transit("rewrap", domain, ciphertext=wrapped_dek(head, name))["ciphertext"]
            # IfMatch: si alguien reescribe el objeto entre medias, falla en vez de pisarlo.
            # ponytail: CopyObject admite hasta 5 GB, muy por encima de MAX_SIZE.
            s3.copy_object(
                Bucket=BUCKET, Key=name, CopySource={"Bucket": BUCKET, "Key": name},
                CopySourceIfMatch=head["ETag"], Metadata={"dek": new}, MetadataDirective="REPLACE",
            )
            count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description="Cifrado de sobre: datos en S3, KEK on-prem")
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("put", help="cifra y sube un fichero")
    p.add_argument("file")
    p.add_argument("name", help="dominio/ruta")
    p = commands.add_parser("get", help="descarga, verifica y descifra")
    p.add_argument("name", help="dominio/ruta")
    p.add_argument("file", help="destino; no puede existir")
    p = commands.add_parser("rewrap", help="reenvuelve las DEK de un dominio tras rotar su KEK")
    p.add_argument("domain")
    args = parser.parse_args()

    try:
        s3 = s3_client()
        if args.command == "put":
            with open(args.file, "rb") as source:
                put(s3, args.name, source.read(MAX_SIZE + 1))
        elif args.command == "get":
            data = get(s3, args.name)
            with os.fdopen(os.open(args.file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
                out.write(data)
        else:
            print(f"{rewrap(s3, args.domain)} DEK reenvueltas")
    except (EnvelopeError, ClientError, BotoCoreError, OSError) as error:
        sys.exit(f"error: {error}")


if __name__ == "__main__":
    main()
