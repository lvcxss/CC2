#!/usr/bin/env bash
# Instala o servidor OpenVPN na vm-edge e prepara os clientes no host (idempotente).
#   infra/vpn/deploy.sh [ssh_config]
# Segredos no host em secrets/vpn/ (fora do git): tc.key, <utilizador>.pass,
# <utilizador>.totp e clients/<dispositivo>/{client.key,client.crt}.
set -euo pipefail
cd "$(dirname "$0")/../.."
C=${1:-$HOME/.ssh/config}
s() { ssh -F "$C" "$@"; }
SRV=/etc/openvpn/server
USERS=(aluno bob)
DEVICES=(aluno-portatil aluno-perdido bob-portatil)
install -d -m 0700 secrets/vpn secrets/vpn/clients

echo "== 0. dependências"
if ! s -n vm-edge 'test -x /usr/sbin/openvpn && command -v google-authenticator >/dev/null'; then
  s vm-fw 'sudo fw-egress open vm-edge 20m >/dev/null'
  if ! s vm-edge 'sudo apt-get update -qq && sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openvpn libpam-google-authenticator'; then
    s vm-fw 'sudo fw-egress close vm-edge >/dev/null'
    echo "Não foi possível instalar dependências VPN na vm-edge; egress temporário fechado." >&2
    exit 1
  fi
  s vm-fw 'sudo fw-egress close vm-edge >/dev/null'
fi

echo "== 1. certificado do servidor vpn.lab.cc.internal (chave gerada na vm-edge)"
s -n vm-edge "sudo install -d -m 0755 $SRV && sudo install -d -m 0700 /etc/openvpn/totp"
if ! s -n vm-edge "sudo test -f $SRV/server.crt"; then
  csr=$(s -n vm-edge "sudo sh -c 'umask 077; [ -f $SRV/server.key ] || openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $SRV/server.key;
    openssl req -new -key $SRV/server.key -subj \"/O=CC Lab/CN=vpn.lab.cc.internal\"'")
  s -n vm-pki 'sudo test -f /srv/pki/issued/vpn/cert.pem && sudo pki revoke vpn superseded >/dev/null 2>&1 || true'
  echo "$csr" | s vm-pki 'umask 077; cat > /tmp/vpn.csr && sudo CSR=/tmp/vpn.csr pki issue server vpn >/dev/null 2>&1; rm -f /tmp/vpn.csr'
  s -n vm-pki 'sudo cat /srv/pki/issued/vpn/cert.pem' | s vm-edge "sudo sh -c 'cat > $SRV/server.crt'"
fi
s -n vm-pki 'cat /srv/pki/public/chain.pem' | s vm-edge "sudo sh -c 'cat > $SRV/chain.pem'"
s -n vm-pki 'cat /srv/pki/public/int.pem' | s vm-edge "sudo sh -c 'cat > $SRV/int.pem'"
s -n vm-pki 'cat /srv/pki/public/chain.pem' > secrets/vpn/chain.pem

echo "== 2. chave tls-crypt (gerada na vm-edge, copiada para os clientes)"
s -n vm-edge "sudo test -f $SRV/tc.key || sudo /usr/sbin/openvpn --genkey tls-crypt $SRV/tc.key"
s -n vm-edge "sudo cat $SRV/tc.key" | (umask 077; cat > secrets/vpn/tc.key)

echo "== 3. configuração, scripts e serviços"
tar -cf - -C infra/vpn server.conf pam-openvpn ocsp-verify.sh client-connect.sh crl-update.sh \
    crl-update.service crl-update.timer vpn-forward.service |
  s vm-edge "mkdir -p /tmp/vpn && tar -x -C /tmp/vpn && cd /tmp/vpn &&
    sudo install -m 0644 server.conf $SRV/server.conf &&
    sudo install -m 0755 ocsp-verify.sh client-connect.sh $SRV/ &&
    sudo install -m 0644 pam-openvpn /etc/pam.d/openvpn &&
    sudo install -m 0755 crl-update.sh /usr/local/sbin/crl-update &&
    sudo install -m 0644 crl-update.service crl-update.timer vpn-forward.service /etc/systemd/system/ &&
    sudo chmod 0600 $SRV/server.key $SRV/tc.key && sudo chmod 0644 $SRV/server.crt $SRV/chain.pem $SRV/int.pem &&
    sudo systemctl daemon-reload && sudo /usr/local/sbin/crl-update &&
    sudo systemctl enable --now vpn-forward.service crl-update.timer >/dev/null 2>&1"

echo "== 4. utilizadores VPN (palavra-passe >= 14 caracteres + TOTP com segredo novo)"
for u in "${USERS[@]}"; do
  if [ ! -s "secrets/vpn/$u.pass" ]; then
    (umask 077; openssl rand -base64 24 | tr -d '\n' > "secrets/vpn/$u.pass")
  fi
  if [ ! -s "secrets/vpn/$u.pass" ]; then
    echo "Password vazia para $u em secrets/vpn/$u.pass; deploy interrompido." >&2
    exit 1
  fi
  s -n vm-edge "id $u >/dev/null 2>&1 || sudo useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin $u"
  printf '%s:%s\n' "$u" "$(cat "secrets/vpn/$u.pass")" | s vm-edge 'sudo chpasswd'
  if ! s -n vm-edge "sudo test -f /etc/openvpn/totp/$u"; then
    # TOTP RFC 6238, 30 s, janela de 3 códigos, sem reutilização, máx. 3 tentativas em 30 s
    s -n vm-edge "sudo google-authenticator --time-based --disallow-reuse --force --rate-limit=3 --rate-time=30 \
      --window-size=3 --qr-mode=NONE --quiet --secret=/etc/openvpn/totp/$u && sudo chmod 0400 /etc/openvpn/totp/$u"
  fi
  s -n vm-edge "sudo head -1 /etc/openvpn/totp/$u" | (umask 077; cat > "secrets/vpn/$u.totp")
  echo "$u: conta e TOTP prontos"
done

echo "== 5. certificados dos dispositivos (chave gerada no cliente, CN = <utilizador>-<dispositivo>)"
for d in "${DEVICES[@]}"; do
  dir=secrets/vpn/clients/$d
  install -d -m 0700 "$dir"
  [ -f "$dir/client.key" ] || (umask 077; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/client.key")
  if [ ! -f "$dir/client.crt" ]; then
    openssl req -new -key "$dir/client.key" -subj "/O=CC Lab/CN=$d" |
      s vm-pki "umask 077; cat > /tmp/$d.csr && sudo CSR=/tmp/$d.csr pki issue client $d >/dev/null 2>&1; rm -f /tmp/$d.csr"
    s -n vm-pki "sudo cat /srv/pki/issued/$d/cert.pem" > "$dir/client.crt"
  fi
  cp infra/vpn/client.conf secrets/vpn/chain.pem secrets/vpn/tc.key "$dir/"
  echo "$d: $(openssl x509 -in "$dir/client.crt" -noout -subject -serial | tr '\n' ' ')"
done
# O certificado antigo "aluno" (chave gerada na CA) deixa de ser usado
s -n vm-pki 'sudo test -f /srv/pki/issued/aluno/cert.pem && sudo pki revoke aluno superseded >/dev/null 2>&1 || true'

echo "== 6. arranque"
s -n vm-edge 'sudo systemctl enable openvpn-server@server >/dev/null 2>&1; sudo systemctl restart openvpn-server@server; sleep 2;
  systemctl is-active openvpn-server@server; sudo journalctl -u openvpn-server@server -n 4 --no-pager -o cat'
