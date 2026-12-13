#!/usr/bin/env python3
"""Testes de ponta a ponta do serviço Web, a partir do host (cliente externo).

    python3 infra/waf/test-web.py [ssh_config]

Percurso: host -> vm-fw (DNAT 192.168.122.10:443) -> WAF (TLS 1.3, CRS) -> API (TLS 1.3)
-> PostgreSQL (TLS 1.3). Só usa a biblioteca padrão; o TOTP é calculado aqui (RFC 6238).
Os segredos TOTP e as sessões não são escritos na saída.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.join(os.path.dirname(__file__), "..", "..", "docs", "cc-lab-root-ca.crt")
HOST = "192.168.122.10"
BASE = f"https://{HOST}"
SSH = ["ssh", "-F", sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/.ssh/config"), "-n"]

ctx = ssl.create_default_context(cafile=ROOT)
results = []


def http(method, path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
            return r.status, dict(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode(errors="replace")


def check(desc, expected, got, detail=""):
    ok = got == expected
    results.append(ok)
    print(f"[{'OK' if ok else 'FALHA'}] {desc}\n    esperado {expected}, obtido {got}" + (f"\n    > {detail}" if detail else ""))


def totp(secret_b32, step=None):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    step = int(time.time()) // 30 if step is None else step
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def short(text, n=110):
    text = " ".join(text.split())
    return text if len(text) <= n else text[:n] + "…"


print(f"# Testes Web de ponta a ponta (cliente: host -> {BASE}) — {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")

print("\n## TLS no WAF")
with socket.create_connection((HOST, 443), timeout=5) as raw, ctx.wrap_socket(raw, server_hostname=HOST) as tls:
    cert = tls.getpeercert()
    check("TLS 1.3 com certificado válido para o IP público", "TLSv1.3", tls.version(),
          f"{tls.cipher()[0]}; sujeito {dict(x[0] for x in cert['subject'])['commonName']}; SAN {cert['subjectAltName']}")
ctx12 = ssl.create_default_context(cafile=ROOT)
ctx12.maximum_version = ssl.TLSVersion.TLSv1_2
try:
    with socket.create_connection((HOST, 443), timeout=5) as raw, ctx12.wrap_socket(raw, server_hostname=HOST):
        got = "ACEITE"
except ssl.SSLError as e:
    got, err = "RECUSADO", e.reason
check("TLS 1.2 é recusado", "RECUSADO", got, err if got == "RECUSADO" else "")
status, headers, _ = http("GET", "/health")
check("Cabeçalho HSTS presente", True, "Strict-Transport-Security" in headers, headers.get("Strict-Transport-Security", ""))
for port in (8000, 5432):
    try:
        socket.create_connection((HOST, port), timeout=3).close()
        got = "ACESSÍVEL"
    except OSError:
        got = "INACESSÍVEL"
    check(f"API/BD não acessíveis diretamente do exterior (porta {port})", "INACESSÍVEL", got)

print("\n## Registo e autenticação com 2 fatores")
email = f"aluno-{secrets.token_hex(3)}@lab.cc.internal"
password = "Pa55-" + secrets.token_urlsafe(12)
status, _, body = http("POST", "/auth/register", {"email": email, "password": password})
secret = urllib.parse.parse_qs(urllib.parse.urlparse(json.loads(body)["totp_uri"]).query)["secret"][0]
check("Registo devolve o URI TOTP para a aplicação autenticadora", 201, status,
      "URI TOTP recebido e omitido")
status, _, body = http("POST", "/auth/register", {"email": email, "password": "curta"})
check("Palavra-passe com menos de 12 caracteres é recusada", 422, status)

status, _, body = http("POST", "/auth/login", {"email": email, "password": password})
check("Login só com palavra-passe (fator TOTP em falta)", 401, status, short(body))
status, _, body = http("POST", "/auth/login", {"email": email, "password": password + "x", "totp": totp(secret)})
check("Login com palavra-passe errada e TOTP correto", 401, status, short(body))
wrong = totp(secret, int(time.time()) // 30 + 7)
status, _, body = http("POST", "/auth/login", {"email": email, "password": password, "totp": wrong})
check("Login com palavra-passe correta e TOTP errado", 401, status, short(body))
code = totp(secret)
status, _, body = http("POST", "/auth/login", {"email": email, "password": password, "totp": code})
token = json.loads(body).get("access_token") if status == 200 else None
check("Login com palavra-passe e TOTP corretos emite a sessão (JWT)", 200, status,
      short(body.replace(token, "<jwt omitido>")) if token else short(body))
status, _, body = http("POST", "/auth/login", {"email": email, "password": password, "totp": code})
check("Reutilização do mesmo código TOTP é recusada", 401, status, short(body))

print("\n## Recursos protegidos")
status, _, body = http("GET", "/records")
check("Pedido direto a recurso protegido sem sessão", 401, status, short(body))
status, _, body = http("POST", "/records", {"title": "Nota cifrada", "content": "Conteúdo confidencial do laboratório"}, token)
check("Escrita: criar registo com sessão válida", 201, status, short(body))
status, _, body = http("GET", "/records", token=token)
check("Leitura: listar registos (decifrados pela API)", 200, status, short(body))
status, _, body = http("GET", "/me", token=token)
check("Leitura: perfil com email decifrado", 200, status, short(body))

print("\n## Bloqueio após 5 falhas")
email2 = f"bloqueio-{secrets.token_hex(3)}@lab.cc.internal"
password2 = "Pa55-" + secrets.token_urlsafe(12)
_, _, body = http("POST", "/auth/register", {"email": email2, "password": password2})
secret2 = urllib.parse.parse_qs(urllib.parse.urlparse(json.loads(body)["totp_uri"]).query)["secret"][0]
codes = [http("POST", "/auth/login", {"email": email2, "password": "errada-123456", "totp": "000000"})[0] for _ in range(5)]
status, _, body = http("POST", "/auth/login", {"email": email2, "password": password2, "totp": totp(secret2)})
check("6.ª tentativa (mesmo com credenciais corretas) bloqueada 15 min", 429, status, f"anteriores: {codes}; {short(body)}")

print("\n## Na BD: dados guardados cifrados e registo de auditoria (consulta como postgres na vm-db)")
sql = (
    "select 'email_enc=' || encode(substr(email_enc, 1, 12), 'hex') || '… (' || length(email_enc) || ' bytes), "
    "email_idx=' || encode(substr(email_idx, 1, 8), 'hex') || '…, password_hash=' || substr(password_hash, 1, 30) || '…' "
    "from app.users order by created_at desc limit 1; "
    "select 'content_enc=' || encode(substr(content_enc, 1, 12), 'hex') || '… (' || length(content_enc) || ' bytes)' "
    "from app.records order by created_at desc limit 1; "
    "select ts::time(0) || '  ' || rpad(action, 24) || coalesce(host(source_ip), '-') from app.audit_log order by id desc limit 14"
)
out = subprocess.run(SSH + ["vm-db", f'sudo -u postgres psql -X -At -d cc -c "{sql}"'], capture_output=True, text=True)
print("\n".join("    " + line for line in out.stdout.strip().splitlines()[::-1][::-1]))

print(f"\nResultado: {sum(results)}/{len(results)} testes conforme esperado")
sys.exit(0 if all(results) else 1)
