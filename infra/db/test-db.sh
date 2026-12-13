#!/usr/bin/env bash
# Testes das políticas do PostgreSQL (vm-db), executados a partir da vm-core (cliente real).
#   infra/db/test-db.sh [ssh_config]
# Requer na vm-core: postgresql-client, ~/.postgresql/root.crt e ~/.pgpass (ver README).
set -uo pipefail
C=${1:-$HOME/.ssh/config}

ssh -F "$C" vm-core 'bash -s' <<'REMOTE'
B="host=db.lab.cc.internal dbname=cc sslmode=verify-full"
n=0; ok=0
t() { # DESCRIÇÃO ESPERADO(ACEITE|RECUSADO) CONNINFO SQL
  local out rc got
  # Mesmo com permissões incorretas, as alterações do ensaio são revertidas.
  out=$(psql "$3" -X -At -v ON_ERROR_STOP=1 -c "BEGIN; $4; ROLLBACK;" 2>&1); rc=$?
  [ $rc -eq 0 ] && got=ACEITE || got=RECUSADO
  n=$((n+1)); [ "$got" = "$2" ] && { ok=$((ok+1)); r=OK; } || r=FALHA
  printf '\n[%s] %s\n    esperado %s, obtido %s\n    $ psql "%s" -c "%s"\n' "$r" "$1" "$2" "$got" "$3" "$4"
  echo "$out" | head -3 | sed 's/^/    > /'
}
echo "# Testes do PostgreSQL (cliente vm-core -> db.lab.cc.internal:5432) — $(date -u +%FT%TZ)"

echo; echo "## TLS e autenticação"
t "Ligação TLS com validação do certificado e do nome (verify-full)" ACEITE "$B user=cc_app" \
  "select 'tls='||ssl||' '||version||' '||cipher||' '||bits||' bits' from pg_stat_ssl where pid = pg_backend_pid()"
t "Ligação sem TLS (sslmode=disable) é rejeitada pelo pg_hba" RECUSADO \
  "host=db.lab.cc.internal dbname=cc user=cc_app sslmode=disable" "select 1"
t "TLS 1.2 é rejeitado (ssl_min_protocol_version = TLSv1.3)" RECUSADO \
  "$B user=cc_app ssl_max_protocol_version=TLSv1.2" "select 1"
t "Nome do servidor diferente do certificado (ligação por IP) é rejeitado" RECUSADO \
  "host=172.28.30.10 dbname=cc user=cc_app sslmode=verify-full" "select 1"
t "Palavra-passe errada (SCRAM-SHA-256)" RECUSADO \
  "$B user=cc_app password=errada passfile=/dev/null" "select 1"
t "Perfil da aplicação noutra base (postgres) não está no pg_hba" RECUSADO \
  "host=db.lab.cc.internal dbname=postgres user=cc_app sslmode=verify-full" "select 1"
t "Superutilizador postgres pela rede é rejeitado" RECUSADO \
  "$B user=postgres passfile=/dev/null" "select 1"

echo; echo "## Autorização: cc_app (escrita) — SELECT/INSERT/UPDATE em users e records, só INSERT em audit_log"
t "cc_app cria um utilizador e um registo" ACEITE "$B user=cc_app" \
  "with u as (insert into users (email_enc, email_idx, password_hash) values ('\\x00', decode(md5(random()::text), 'hex'), 'argon2id-teste') returning id) insert into records (owner_id, title, content_enc) select id, 'teste', '\\x01' from u returning id"
t "cc_app acrescenta ao registo de auditoria" ACEITE "$B user=cc_app" \
  "insert into audit_log (action, source_ip) values ('teste', '172.28.20.10')"
t "cc_app não lê o registo de auditoria" RECUSADO "$B user=cc_app" "select count(*) from audit_log"
t "cc_app não altera o registo de auditoria" RECUSADO "$B user=cc_app" "update audit_log set action = 'apagado'"
t "cc_app não apaga registos" RECUSADO "$B user=cc_app" "delete from records"
t "cc_app não apaga tabelas" RECUSADO "$B user=cc_app" "drop table records"
t "cc_app não cria tabelas" RECUSADO "$B user=cc_app" "create table x (id int)"

echo; echo "## Autorização: cc_reader (só leitura de records)"
t "cc_reader lê records" ACEITE "$B user=cc_reader" "select count(*) || ' registos' from records"
t "cc_reader não escreve em records" RECUSADO "$B user=cc_reader" \
  "insert into records (owner_id, title, content_enc) select owner_id, 'x', '\\x00' from records limit 1"
t "cc_reader não altera records" RECUSADO "$B user=cc_reader" "update records set title = 'x'"
t "cc_reader não lê users (palavras-passe, emails)" RECUSADO "$B user=cc_reader" "select * from users"

echo; echo "Resultado: $ok/$n testes conforme esperado"
REMOTE

echo; echo "## Na vm-db: palavras-passe guardadas como verificadores SCRAM-SHA-256"
ssh -F "$C" -n vm-db "sudo -u postgres psql -X -At -c \"select rolname || ': ' || split_part(rolpassword, '\$', 1) || ' (iterações ' || split_part(split_part(rolpassword, '\$', 2), ':', 1) || ')' from pg_authid where rolname like 'cc_%' and rolpassword is not null\""
echo; echo "## Na vm-db: ligações recusadas no registo do PostgreSQL"
ssh -F "$C" -n vm-db "sudo grep -hE 'FATAL' /var/log/postgresql/postgresql-17-main.log | tail -6 | cut -c1-220"
