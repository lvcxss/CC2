#!/usr/bin/env python3
"""Verify that authenticated users see separate record collections."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import secrets
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


def totp(secret_b32: str) -> str:
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    step = int(time.time()) // 30
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{number:06d}"


class Client:
    def __init__(self, base: str, ca: Path):
        self.base = base.rstrip("/")
        self.context = ssl.create_default_context(cafile=str(ca))

    def request(self, method: str, path: str, body: dict | None = None, token: str | None = None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            request.add_header("Content-Type", "application/json")
        if token:
            request.add_header("Authorization", "Bearer " + token)
        try:
            with urllib.request.urlopen(request, context=self.context, timeout=15) as response:
                return response.status, response.read().decode("utf-8")
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode("utf-8", errors="replace")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="https://192.168.122.10")
    parser.add_argument("--ca", default=str(Path(__file__).resolve().parents[2] / "docs/cc-lab-root-ca.crt"))
    args = parser.parse_args()
    ca = Path(args.ca)
    if not ca.is_file():
        print(f"ERRO: CA não encontrada: {ca}", file=sys.stderr)
        return 2

    client = Client(args.base, ca)
    results: list[bool] = []

    def check(description: str, ok: bool, detail: str = "") -> None:
        results.append(ok)
        print(f"[{'OK' if ok else 'FALHA'}] {description}" + (f" — {detail}" if detail else ""))

    nonce = secrets.token_hex(4)
    users: dict[str, dict[str, str]] = {}

    for label in ("alice", "bob"):
        email = f"owner-{label}-{nonce}@lab.cc.internal"
        password = "Pa55-" + secrets.token_urlsafe(16)
        status, body = client.request("POST", "/auth/register", {"email": email, "password": password})
        if status != 201:
            print(f"[FALHA] registo de {label}: HTTP {status} {body[:180]}")
            return 1
        registration = json.loads(body)
        secret = urllib.parse.parse_qs(urllib.parse.urlparse(registration["totp_uri"]).query)["secret"][0]
        users[label] = {"id": registration["id"], "email": email, "password": password, "secret": secret}
        check(f"criação da conta {label}", True, f"HTTP {status}")

    tokens: dict[str, str] = {}
    for label, user in users.items():
        status, body = client.request("POST", "/auth/login", {
            "email": user["email"], "password": user["password"], "totp": totp(user["secret"]),
        })
        if status != 200:
            print(f"[FALHA] login de {label}: HTTP {status} {body[:180]}")
            return 1
        tokens[label] = json.loads(body)["access_token"]
        check(f"login MFA de {label}", True, "HTTP 200; JWT omitido")

    alice_marker = f"ALICE-PRIVATE-{nonce}"
    status, body = client.request("POST", "/records", {
        "title": f"registo privado {nonce}", "content": alice_marker,
    }, tokens["alice"])
    if status != 201:
        print(f"[FALHA] criação do registo de Alice: HTTP {status} {body[:180]}")
        return 1
    check("Alice cria um registo confidencial", True, "HTTP 201")

    status, body = client.request("GET", "/records", token=tokens["bob"])
    if status != 200:
        print(f"[FALHA] Bob lista os seus registos: HTTP {status} {body[:180]}")
        return 1
    check("Bob não vê o registo de Alice", alice_marker not in body,
          "HTTP 200; coleção filtrada pelo utilizador autenticado")

    print(f"\nResultado: {sum(results)}/{len(results)} verificações conforme esperado")
    return 0 if all(results) else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, urllib.error.URLError) as exc:
        print(f"ERRO: teste incompleto: {exc}", file=sys.stderr)
        raise SystemExit(2)
