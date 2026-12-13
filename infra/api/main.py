"""API do laboratório de CC (vm-core), atrás do WAF.

Políticas do relatório 1 aplicadas aqui:
- login com 2 fatores: palavra-passe (Argon2id) + TOTP (RFC 6238), sessão só depois
  dos dois; código TOTP não reutilizável; bloqueio temporário após 5 falhas;
- dados sensíveis cifrados na aplicação com AES-256-GCM (email, segredo TOTP, conteúdo
  dos registos) e índice cego HMAC-SHA-256 para procurar pelo email sem o decifrar;
- sessão com JWT HS256 de 15 minutos;
- PostgreSQL só por TLS com validação do certificado e do nome (verify-full);
- o próprio Uvicorn só aceita TLS 1.3.
"""

import hashlib
import hmac
import os
import secrets
import ssl
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pyotp
import uvicorn
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field

SECRETS = Path(os.environ.get("CC_SECRETS", "/run/secrets"))
TLS = Path(os.environ.get("CC_TLS", "/tls"))


def _secret(name: str) -> bytes:
    return (SECRETS / name).read_text().strip().encode()


def _key(name: str) -> bytes:
    key = bytes.fromhex(_secret(name).decode())
    if len(key) != 32:
        raise RuntimeError(f"{name}: a chave deve ter 256 bits")
    return key


ENC_KEY = _key("enc.key")  # AES-256-GCM
IDX_KEY = _key("idx.key")  # HMAC-SHA-256 (índice cego do email)
JWT_KEY = _key("jwt.key")  # HMAC-SHA-256 (assinatura das sessões)
ISSUER, AUDIENCE = "cc-lab-api", "cc-lab"
SESSION = timedelta(minutes=15)
MAX_FAILS, LOCK = 5, timedelta(minutes=15)

# Argon2id com os parâmetros do relatório 1 (m = 64 MiB, t = 3, p = 4)
ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16)
DUMMY_HASH = ph.hash(secrets.token_urlsafe(16))  # iguala o tempo quando o email não existe

pool = ConnectionPool(
    "host={h} dbname=cc user=cc_app sslmode=verify-full sslrootcert={r} connect_timeout=5".format(
        h=os.environ.get("PGHOST", "db.lab.cc.internal"), r=TLS / "root.crt"
    ),
    kwargs={"password": _secret("db-cc_app.pass").decode()},
    min_size=1,
    max_size=5,
    open=False,
)


@asynccontextmanager
async def lifespan(_app):
    pool.open()
    yield
    pool.close()


app = FastAPI(title="CC Lab API", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


# --- criptografia ------------------------------------------------------------------

def seal(plain: bytes, aad: bytes) -> bytes:
    """AES-256-GCM: nonce aleatório de 96 bits || texto cifrado || etiqueta de 128 bits."""
    nonce = os.urandom(12)
    return nonce + AESGCM(ENC_KEY).encrypt(nonce, plain, aad)


def unseal(blob: bytes, aad: bytes) -> bytes:
    return AESGCM(ENC_KEY).decrypt(blob[:12], blob[12:], aad)


def norm_email(email: str) -> str:
    return email.strip().lower()


def email_index(email: str) -> bytes:
    return hmac.new(IDX_KEY, email.encode(), hashlib.sha256).digest()


# O AAD liga cada valor cifrado à sua coluna (e ao dono), impedindo trocá-los entre linhas.
AAD_EMAIL = b"users.email_enc"


def aad_totp(user_id) -> bytes:
    return b"users.totp_secret_enc:" + str(user_id).encode()


def aad_record(owner_id) -> bytes:
    return b"records.content_enc:" + str(owner_id).encode()


# --- modelos -------------------------------------------------------------------------

class Register(BaseModel):
    email: str = Field(max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(min_length=12, max_length=128)


class Login(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=128)
    totp: str | None = Field(default=None, max_length=6)


class RecordIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    content: str = Field(min_length=1, max_length=10_000)


# --- auxiliares ----------------------------------------------------------------------

def client_ip(request: Request) -> str | None:
    # Com proxy_headers, o Uvicorn usa X-Forwarded-For só quando o pedido vem do WAF.
    return request.client.host if request.client else None


def audit(cur, action: str, user_id, ip) -> None:
    # cc_app só tem INSERT em audit_log (sem RETURNING, que exigiria SELECT)
    cur.execute("insert into audit_log (user_id, action, source_ip) values (%s, %s, %s)", (user_id, action, ip))


INVALID = HTTPException(status_code=401, detail="credenciais inválidas")
bearer = HTTPBearer(auto_error=False)


def current_user(cred: HTTPAuthorizationCredentials | None = Depends(bearer)) -> uuid.UUID:
    if cred is None:
        raise HTTPException(401, "sessão em falta", headers={"WWW-Authenticate": "Bearer"})
    try:
        claims = jwt.decode(
            cred.credentials, JWT_KEY, algorithms=["HS256"], issuer=ISSUER, audience=AUDIENCE,
            options={"require": ["exp", "iat", "sub", "jti"]},
        )
    except jwt.PyJWTError:
        raise HTTPException(401, "sessão inválida ou expirada", headers={"WWW-Authenticate": "Bearer"})
    return uuid.UUID(claims["sub"])


def totp_step(secret_b32: str, code: str | None) -> int | None:
    """Devolve o passo de 30 s em que o código é válido (janela de ±1 passo), ou None."""
    if not code or not code.isdigit() or len(code) != 6:
        return None
    totp, now = pyotp.TOTP(secret_b32), int(time.time()) // 30
    for step in (now - 1, now, now + 1):
        if hmac.compare_digest(totp.at(step * 30), code):
            return step
    return None


# --- rotas ---------------------------------------------------------------------------

@app.get("/health")
def health():
    with pool.connection() as conn:
        conn.execute("select 1").fetchone()
    return {"status": "ok"}


@app.post("/auth/register", status_code=201)
def register(body: Register, request: Request):
    email = norm_email(body.email)
    user_id = uuid.uuid4()
    totp_secret = pyotp.random_base32()
    with pool.connection() as conn, conn.cursor() as cur:
        cur.execute(
            "insert into users (id, email_enc, email_idx, password_hash, totp_secret_enc)"
            " values (%s, %s, %s, %s, %s) on conflict (email_idx) do nothing returning id",
            (user_id, seal(email.encode(), AAD_EMAIL), email_index(email), ph.hash(body.password),
             seal(totp_secret.encode(), aad_totp(user_id))),
        )
        if cur.fetchone() is None:
            raise HTTPException(409, "email já registado")
        audit(cur, "register", user_id, client_ip(request))
    # O segredo TOTP só é mostrado uma vez, para registar na aplicação autenticadora.
    uri = pyotp.TOTP(totp_secret).provisioning_uri(name=email, issuer_name="CC Lab")
    return {"id": str(user_id), "totp_uri": uri}


@app.post("/auth/login")
def login(body: Login, request: Request):
    ip = client_ip(request)
    email = norm_email(body.email)
    now = datetime.now(timezone.utc)
    with pool.connection() as conn, conn.cursor() as cur:
        cur.execute(
            "select id, password_hash, totp_secret_enc, totp_last_step, locked_until, failed_logins"
            " from users where email_idx = %s for update",
            (email_index(email),),
        )
        row = cur.fetchone()
        if row is None:
            try:
                ph.verify(DUMMY_HASH, body.password)
            except VerificationError:
                pass
            audit(cur, "login_fail_unknown_user", None, ip)
            conn.commit()
            raise INVALID
        user_id, phash, totp_enc, last_step, locked_until, fails = row

        if locked_until and locked_until > now:
            audit(cur, "login_locked", user_id, ip)
            conn.commit()
            raise HTTPException(429, "conta bloqueada temporariamente")

        try:
            password_ok = ph.verify(phash, body.password)
        except (VerificationError, InvalidHashError):
            password_ok = False
        step = totp_step(unseal(totp_enc, aad_totp(user_id)).decode(), body.totp) if totp_enc else None
        totp_ok = step is not None and (last_step is None or step > last_step)

        if not (password_ok and totp_ok):
            if not password_ok:
                reason = "password"
            elif not body.totp:
                reason = "totp_missing"
            elif step is not None:
                reason = "totp_replay"
            else:
                reason = "totp_invalid"
            fails += 1
            lock = now + LOCK if fails >= MAX_FAILS else None
            cur.execute(
                "update users set failed_logins = %s, locked_until = %s where id = %s",
                (0 if lock else fails, lock, user_id),
            )
            audit(cur, f"login_fail_{reason}", user_id, ip)
            conn.commit()
            raise INVALID

        cur.execute(
            "update users set failed_logins = 0, locked_until = null, totp_last_step = %s where id = %s",
            (step, user_id),
        )
        audit(cur, "login_ok", user_id, ip)

    claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": str(user_id), "jti": secrets.token_hex(8),
              "iat": now, "exp": now + SESSION}
    return {"access_token": jwt.encode(claims, JWT_KEY, algorithm="HS256"), "token_type": "bearer",
            "expires_in": int(SESSION.total_seconds())}


@app.get("/me")
def me(user_id: uuid.UUID = Depends(current_user)):
    with pool.connection() as conn:
        row = conn.execute("select email_enc, created_at from users where id = %s", (user_id,)).fetchone()
    if row is None:
        raise HTTPException(401, "sessão inválida")
    return {"id": str(user_id), "email": unseal(row[0], AAD_EMAIL).decode(), "created_at": row[1]}


@app.post("/records", status_code=201)
def create_record(body: RecordIn, request: Request, user_id: uuid.UUID = Depends(current_user)):
    with pool.connection() as conn, conn.cursor() as cur:
        cur.execute(
            "insert into records (owner_id, title, content_enc) values (%s, %s, %s) returning id, created_at",
            (user_id, body.title, seal(body.content.encode(), aad_record(user_id))),
        )
        record_id, created = cur.fetchone()
        audit(cur, "record_create", user_id, client_ip(request))
    return {"id": str(record_id), "title": body.title, "created_at": created}


@app.get("/records")
def list_records(user_id: uuid.UUID = Depends(current_user)):
    with pool.connection() as conn:
        rows = conn.execute(
            "select id, title, content_enc, created_at from records where owner_id = %s"
            " order by created_at desc limit 50",
            (user_id,),
        ).fetchall()
    return [
        {"id": str(r[0]), "title": r[1], "content": unseal(r[2], aad_record(user_id)).decode(), "created_at": r[3]}
        for r in rows
    ]


if __name__ == "__main__":
    config = uvicorn.Config(
        app, host="0.0.0.0", port=8000,
        ssl_certfile=str(TLS / "fullchain.pem"), ssl_keyfile=str(TLS / "server.key"),
        proxy_headers=True, forwarded_allow_ips=os.environ.get("CC_TRUSTED_PROXY", "172.28.10.10"),
        server_header=False,
    )
    config.load()
    config.ssl.minimum_version = ssl.TLSVersion.TLSv1_3  # o Uvicorn não tem opção para isto
    uvicorn.Server(config).run()
