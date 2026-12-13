# Base de dados (vm-db)

PostgreSQL 17.12 do Debian 13, instalado na própria VM (o relatório 1 previa a versão 18; a 17 é a versão suportada pela distribuição e tem as mesmas funcionalidades de TLS, SCRAM e permissões usadas aqui).

| Ficheiro | Destino | Política |
|---|---|---|
| `cc.conf` | `/etc/postgresql/17/main/conf.d/` | escuta só em 172.28.30.10 e localhost; `ssl = on`, `ssl_min_protocol_version = TLSv1.3`; `password_encryption = scram-sha-256`; registo de ligações |
| `pg_hba.conf` | `/etc/postgresql/17/main/` | `hostssl` + `scram-sha-256` só para `cc_app`/`cc_reader`, só da vm-core e só na base `cc`; `hostnossl`, outras origens e o superutilizador pela rede: `reject` |
| `schema.sql` | executado como `postgres` | perfis e tabelas do relatório 1 (tabela 4) com permissões mínimas |

Perfis:

| Perfil | Pode | Não pode |
|---|---|---|
| `cc_owner` (sem login) | dono do esquema `app` e das tabelas | entrar |
| `cc_app` (API, escrita) | `SELECT`, `INSERT`, `UPDATE` em `users` e `records`; `INSERT` em `audit_log` | apagar, ler/alterar `audit_log`, criar ou apagar tabelas |
| `cc_reader` (leitura) | `SELECT` em `records` | escrever; ler `users` |

A chave TLS (ECDSA P-256) é gerada na vm-db e nunca sai de lá: a vm-pki só assina o pedido (CSR). O cliente valida a cadeia e o nome com `sslmode=verify-full` e a raiz `~/.postgresql/root.crt`. As palavras-passe dos perfis são geradas em `secrets/` (ignorado pelo git) e guardadas no servidor como verificadores SCRAM-SHA-256.

## Instalar e testar (a partir do host)

```bash
infra/db/deploy.sh          # pacotes, certificado, configuração, perfis e tabelas
infra/db/test-db.sh         # 18 testes a partir da vm-core
```

O teste precisa, na vm-core, de `postgresql-client`, de `~/.postgresql/root.crt` (obtido em `http://ca.lab.cc.internal/root.crt` e comparado com a impressão digital SHA-256 na vm-pki) e de `~/.pgpass` com as palavras-passe de `secrets/`.
