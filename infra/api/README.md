# API (vm-core)

FastAPI + Uvicorn num contentor (`python:3.13-slim`, utilizador 10001, sistema de ficheiros só de leitura, sem capacidades). A porta 8000 só aceita TLS 1.3 e a vm-fw só deixa a vm-edge (WAF) chegar a ela.

| Rota | Sessão | Função |
|---|---|---|
| `GET /health` | não | `SELECT 1` na BD (percurso completo) |
| `POST /auth/register` | não | cria a conta e devolve uma vez o URI TOTP (`otpauth://`) |
| `POST /auth/login` | não | palavra-passe + TOTP → JWT de 15 min |
| `GET /me` | sim | perfil com o email decifrado |
| `POST /records` | sim | escrita: cria um registo (conteúdo cifrado) |
| `GET /records` | sim | leitura: lista os registos do utilizador |

Mecanismos criptográficos:

| Dado | Mecanismo | Chave |
|---|---|---|
| Palavra-passe | Argon2id, m = 64 MiB, t = 3, p = 4, sal de 128 bits | — |
| Email, segredo TOTP, conteúdo dos registos | AES-256-GCM, nonce aleatório de 96 bits, AAD com a coluna, mais o ID do utilizador para TOTP ou do proprietário para o conteúdo | `enc.key` |
| Índice do email (pesquisa sem decifrar) | HMAC-SHA-256 | `idx.key` |
| Sessão | JWT HS256 (HMAC-SHA-256), `exp` 15 min, `iss`/`aud`, só `alg=HS256` | `jwt.key` |
| Segundo fator | TOTP RFC 6238 (HMAC-SHA-1, 6 dígitos, 30 s, janela ±1), sem reutilização do mesmo passo | segredo por utilizador |
| BD | TLS 1.3, `sslmode=verify-full`, SCRAM-SHA-256 com o perfil `cc_app` | `db-cc_app.pass` |

As chaves de 256 bits são geradas no host em `secrets/api/` (fora do git) e montadas só de leitura em `/run/secrets` (dono 10001, modo 0400); nunca ficam na imagem nem na BD. Após 5 falhas o login fica bloqueado 15 min; todas as tentativas ficam em `audit_log` com o IP real do cliente (o Uvicorn só aceita `X-Forwarded-For` do WAF).

```bash
infra/api/deploy.sh      # chaves, certificado (CSR gerado na vm-core), imagem e contentor
```
