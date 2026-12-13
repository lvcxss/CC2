#!/usr/bin/env bash
# Instala a API na vm-core a partir do host (idempotente).
#   infra/api/deploy.sh [ssh_config]
# Pré-requisito: infra/db/deploy.sh (perfil cc_app e secrets/db-cc_app.pass).
set -euo pipefail
cd "$(dirname "$0")/../.."
C=${1:-$HOME/.ssh/config}
s() { ssh -F "$C" "$@"; }
ETC=/etc/cc/api
UID_API=10001

echo "== 1. chaves da aplicação (secrets/api, fora do git)"
install -d -m 0700 secrets/api
for k in enc idx jwt; do
  [ -f "secrets/api/$k.key" ] || (umask 077; openssl rand -hex 32 > "secrets/api/$k.key")
done
s -n vm-core "sudo install -d -o $UID_API -g $UID_API -m 0500 $ETC/tls $ETC/secrets"
tar -cf - -C secrets/api enc.key idx.key jwt.key -C .. db-cc_app.pass | s vm-core "sudo tar --no-same-owner -x -C $ETC/secrets &&
  sudo sh -c 'chown $UID_API:$UID_API $ETC/secrets/* && chmod 0400 $ETC/secrets/* && ls $ETC/secrets'"

echo "== 2. certificado TLS api.lab.cc.internal (chave gerada na vm-core)"
if ! s -n vm-core "sudo test -f $ETC/tls/fullchain.pem"; then
  csr=$(s -n vm-core "sudo sh -c 'umask 077; [ -f $ETC/tls/server.key ] || openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $ETC/tls/server.key;
    chown $UID_API:$UID_API $ETC/tls/server.key; chmod 0400 $ETC/tls/server.key;
    openssl req -new -key $ETC/tls/server.key -subj \"/O=CC Lab/CN=api.lab.cc.internal\"'")
  s -n vm-pki 'sudo test -f /srv/pki/issued/api/cert.pem && sudo pki revoke api superseded >/dev/null 2>&1 || true'
  echo "$csr" | s vm-pki 'umask 077; cat > /tmp/api.csr && sudo CSR=/tmp/api.csr pki issue server api >/dev/null 2>&1; rm -f /tmp/api.csr'
  s -n vm-pki 'sudo cat /srv/pki/issued/api/fullchain.pem' | s vm-core "sudo sh -c 'cat > $ETC/tls/fullchain.pem'"
fi
s -n vm-pki 'cat /srv/pki/public/root.crt' | s vm-core "sudo sh -c 'cat > $ETC/tls/root.crt'"
s -n vm-core "sudo sh -c 'chown $UID_API:$UID_API $ETC/tls/* && chmod 0444 $ETC/tls/*.pem $ETC/tls/root.crt' &&
  sudo openssl x509 -in $ETC/tls/fullchain.pem -noout -subject -serial -enddate"

echo "== 3. imagem e contentor"
tar -cf - -C infra/api Dockerfile requirements.txt main.py compose.yaml |
  s vm-core 'sudo install -d -m 0755 /opt/cc/api && sudo tar --no-same-owner -x -C /opt/cc/api'
s -n vm-fw 'sudo fw-egress open vm-core 20m >/dev/null'
s -n vm-core 'cd /opt/cc/api && sudo docker compose up -d --build --quiet-pull 2>&1 | tail -3'
s -n vm-fw 'sudo fw-egress close vm-core >/dev/null'

echo "== 4. verificação a partir da vm-edge (único cliente permitido)"
for i in $(seq 15); do
  s vm-edge 'curl -fsS --max-time 5 --cacert /dev/stdin https://api.lab.cc.internal:8000/health' \
    < <(s -n vm-pki 'cat /srv/pki/public/root.crt') && { echo; exit 0; }
  sleep 2
done
s -n vm-core 'cd /opt/cc/api && sudo docker compose logs --tail 20'
exit 1
