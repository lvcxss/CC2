#!/usr/bin/env bash
# Instala e configura o PostgreSQL na vm-db a partir do host (idempotente).
#   infra/db/deploy.sh [ssh_config]
# 1. abre temporariamente a saída da vm-db e instala o PostgreSQL 17 (Debian 13)
# 2. gera a chave TLS na vm-db; a vm-pki só assina o pedido (CSR)
# 3. aplica cc.conf e pg_hba.conf e cria perfis/tabelas (schema.sql)
# As palavras-passe dos perfis ficam em secrets/ (ignorado pelo git).
set -euo pipefail
cd "$(dirname "$0")/../.."
C=${1:-$HOME/.ssh/config}
s() { ssh -F "$C" "$@"; }
TLS=/etc/postgresql/tls

echo "== 1. pacotes"
if ! s vm-db 'command -v psql >/dev/null'; then
  s vm-fw 'sudo fw-egress open vm-db 20m >/dev/null'
  s vm-db 'sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q postgresql >/dev/null'
  s vm-fw 'sudo fw-egress close vm-db >/dev/null'
fi
s vm-db 'psql --version'

echo "== 2. certificado TLS (chave gerada na vm-db)"
if ! s vm-db "sudo test -f $TLS/fullchain.pem"; then
  csr=$(s vm-db "sudo install -d -o postgres -g postgres -m 0700 $TLS &&
    sudo -u postgres sh -c 'umask 077; [ -f $TLS/server.key ] || openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $TLS/server.key;
    openssl req -new -key $TLS/server.key -subj \"/O=CC Lab/CN=db.lab.cc.internal\"'")
  # Um certificado anterior para db (emitido com chave gerada na CA) é substituído.
  s vm-pki 'sudo test -f /srv/pki/issued/db/cert.pem && sudo pki revoke db superseded >/dev/null 2>&1 || true'
  echo "$csr" | s vm-pki 'umask 077; cat > /tmp/db.csr && sudo CSR=/tmp/db.csr pki issue server db >/dev/null; rm -f /tmp/db.csr'
  s vm-pki 'sudo cat /srv/pki/issued/db/fullchain.pem' | s vm-db "sudo -u postgres sh -c 'umask 077; cat > $TLS/fullchain.pem'"
fi
s vm-db "sudo -u postgres openssl x509 -in $TLS/fullchain.pem -noout -subject -serial -enddate"

echo "== 3. configuração"
tar -cf - -C infra/db cc.conf pg_hba.conf | s vm-db 'mkdir -p /tmp/db && tar -x -C /tmp/db &&
  sudo install -o postgres -g postgres -m 0640 /tmp/db/cc.conf /etc/postgresql/17/main/conf.d/cc.conf &&
  sudo install -o postgres -g postgres -m 0640 /tmp/db/pg_hba.conf /etc/postgresql/17/main/pg_hba.conf &&
  sudo systemctl restart postgresql@17-main && sudo -u postgres psql -Atc "show ssl; show ssl_min_protocol_version; show listen_addresses"'

echo "== 4. perfis e tabelas"
install -d -m 0700 secrets
for r in cc_app cc_reader; do
  file="secrets/db-$r.pass"
  if [ ! -s "$file" ]; then
    password=$(openssl rand -hex 24)
    (umask 077; printf '%s\n' "$password" > "$file")
  fi
  if ! grep -q '[^[:space:]]' "$file"; then
    echo "Credencial vazia em $file; deploy interrompido." >&2
    exit 1
  fi
done
{ printf "\\set app_pw '%s'\n\\set reader_pw '%s'\n" "$(cat secrets/db-cc_app.pass)" "$(cat secrets/db-cc_reader.pass)"
  cat infra/db/schema.sql; } | s vm-db 'sudo -u postgres psql -q -X -f -'
s vm-db "sudo -u postgres psql -X -d cc -c '\\dp app.*'"
