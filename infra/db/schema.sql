-- Base de dados, perfis e tabelas do laboratório de CC (relatório 1, tabela 4).
-- Executar como postgres com as variáveis app_pw e reader_pw definidas (deploy.sh).
-- Idempotente: pode ser corrido de novo para repor as permissões.
\set ON_ERROR_STOP on

-- Perfis: cc_owner é dono dos objetos e não entra; cc_app escreve; cc_reader só lê.
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'cc_owner')  THEN CREATE ROLE cc_owner NOLOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'cc_app')    THEN CREATE ROLE cc_app LOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'cc_reader') THEN CREATE ROLE cc_reader LOGIN; END IF;
END $$;

SET password_encryption = 'scram-sha-256';
ALTER ROLE cc_app    NOSUPERUSER NOCREATEDB NOCREATEROLE CONNECTION LIMIT 20 PASSWORD :'app_pw';
ALTER ROLE cc_reader NOSUPERUSER NOCREATEDB NOCREATEROLE CONNECTION LIMIT 5  PASSWORD :'reader_pw';

SELECT 'CREATE DATABASE cc OWNER cc_owner'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'cc') \gexec
REVOKE ALL ON DATABASE cc FROM PUBLIC;
GRANT CONNECT ON DATABASE cc TO cc_app, cc_reader;

\connect cc
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS app AUTHORIZATION cc_owner;
REVOKE ALL ON SCHEMA app FROM PUBLIC;

SET ROLE cc_owner;

-- email_enc: AES-256-GCM (nonce || texto cifrado || tag), cifrado pela API
-- email_idx: HMAC-SHA-256 do email normalizado, para pesquisa sem decifrar
-- password_hash: Argon2id; totp_secret_enc: segredo TOTP cifrado com AES-256-GCM
CREATE TABLE IF NOT EXISTS app.users (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email_enc       bytea       NOT NULL,
  email_idx       bytea       NOT NULL UNIQUE,
  password_hash   text        NOT NULL,
  totp_secret_enc bytea,
  role            text        NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
  created_at      timestamptz NOT NULL DEFAULT now(),
  failed_logins   integer     NOT NULL DEFAULT 0
);

-- content_enc: AES-256-GCM com nonce aleatório por linha
CREATE TABLE IF NOT EXISTS app.records (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id    uuid        NOT NULL REFERENCES app.users (id),
  title       text        NOT NULL CHECK (length(title) <= 200),
  content_enc bytea       NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

-- Registo de auditoria: a aplicação só pode acrescentar linhas
CREATE TABLE IF NOT EXISTS app.audit_log (
  id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id   uuid,
  action    text        NOT NULL,
  source_ip inet,
  ts        timestamptz NOT NULL DEFAULT now()
);

-- Colunas usadas pelo login com 2 fatores: último passo TOTP aceite (impede reutilizar
-- o mesmo código) e bloqueio temporário após falhas repetidas.
ALTER TABLE app.users ADD COLUMN IF NOT EXISTS totp_last_step bigint;
ALTER TABLE app.users ADD COLUMN IF NOT EXISTS locked_until timestamptz;

RESET ROLE;

-- Permissões mínimas (relatório 1, secção 4.2)
GRANT USAGE ON SCHEMA app TO cc_app, cc_reader;
REVOKE ALL ON ALL TABLES IN SCHEMA app FROM cc_app, cc_reader;
GRANT SELECT, INSERT, UPDATE ON app.users, app.records TO cc_app;
GRANT INSERT ON app.audit_log TO cc_app;
GRANT SELECT ON app.records TO cc_reader;

ALTER ROLE cc_app    IN DATABASE cc SET search_path = app;
ALTER ROLE cc_reader IN DATABASE cc SET search_path = app;
