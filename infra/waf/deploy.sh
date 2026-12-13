#!/usr/bin/env bash
# Instala o WAF na vm-edge a partir do host (idempotente).
#   infra/waf/deploy.sh [ssh_config]
set -euo pipefail
cd "$(dirname "$0")/../.."
C=${1:-$HOME/.ssh/config}
s() { ssh -F "$C" "$@"; }
ETC=/etc/cc/waf
UID_NGINX=101   # utilizador nginx da imagem owasp/modsecurity-crs:nginx-alpine

echo "== 1. certificado TLS waf.lab.cc.internal + IP público (chave gerada na vm-edge)"
s -n vm-edge "sudo install -d -o $UID_NGINX -g $UID_NGINX -m 0500 $ETC/tls"
if ! s -n vm-edge "sudo test -f $ETC/tls/fullchain.pem"; then
  csr=$(s -n vm-edge "sudo sh -c 'umask 077; [ -f $ETC/tls/server.key ] || openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $ETC/tls/server.key;
    openssl req -new -key $ETC/tls/server.key -subj \"/O=CC Lab/CN=waf.lab.cc.internal\"'")
  s -n vm-pki 'sudo test -f /srv/pki/issued/waf/cert.pem && sudo pki revoke waf superseded >/dev/null 2>&1 || true'
  echo "$csr" | s vm-pki 'umask 077; cat > /tmp/waf.csr && sudo CSR=/tmp/waf.csr pki issue server waf IP:192.168.122.10 >/dev/null 2>&1; rm -f /tmp/waf.csr'
  s -n vm-pki 'sudo cat /srv/pki/issued/waf/fullchain.pem' | s vm-edge "sudo sh -c 'cat > $ETC/tls/fullchain.pem'"
fi
s -n vm-pki 'cat /srv/pki/public/root.crt' | s vm-edge "sudo sh -c 'cat > $ETC/tls/root.crt'"
s -n vm-edge "sudo sh -c 'chown $UID_NGINX:$UID_NGINX $ETC/tls/*; chmod 0400 $ETC/tls/server.key; chmod 0444 $ETC/tls/*.pem $ETC/tls/root.crt' &&
  sudo openssl x509 -in $ETC/tls/fullchain.pem -noout -subject -serial -ext subjectAltName"

echo "== 2. contentor"
tar -cf - -C infra/waf compose.yaml security-headers.conf |
  s vm-edge 'sudo install -d -m 0755 /opt/cc/waf && sudo tar --no-same-owner -x -C /opt/cc/waf'
if ! s -n vm-edge 'sudo docker image inspect owasp/modsecurity-crs:nginx-alpine >/dev/null 2>&1'; then
  s -n vm-fw 'sudo fw-egress open vm-edge 20m >/dev/null'
  s -n vm-edge 'sudo docker pull -q owasp/modsecurity-crs:nginx-alpine'
  s -n vm-fw 'sudo fw-egress close vm-edge >/dev/null'
fi
s -n vm-edge 'cd /opt/cc/waf && sudo docker compose up -d --force-recreate 2>&1 | tail -2'

echo "== 3. verificação a partir do host (cliente externo)"
s -n vm-pki 'cat /srv/pki/public/root.crt' > docs/cc-lab-root-ca.crt
for i in $(seq 20); do
  curl -fsS --max-time 5 --cacert docs/cc-lab-root-ca.crt https://192.168.122.10/health && { echo; exit 0; }
  sleep 2
done
s -n vm-edge 'cd /opt/cc/waf && sudo docker compose logs --tail 30'
exit 1
