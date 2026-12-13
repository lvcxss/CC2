#!/usr/bin/env bash
# Testes da política da vm-fw a partir do host. Precisa dos Host vm-* no ~/.ssh/config
# e de serviços (ou ouvintes temporários) nas portas testadas.
# uso: infra/fw/test-fw.sh [ssh_config] [--live]
# --live usa os serviços em execução; a VPN valida UDP/1194 na sua própria suite.
set -uo pipefail
C=${1:-$HOME/.ssh/config}
MODE=${2:-}
if [ -n "$MODE" ] && [ "$MODE" != "--live" ]; then
  echo "Uso: $0 [ssh_config] [--live]" >&2
  exit 2
fi
n=0
ok=0
egress_opened=0
close_test_egress() {
  if [ "$egress_opened" -eq 1 ]; then
    ssh -F "$C" -n vm-fw 'sudo -n fw-egress close vm-core'
  fi
}
trap close_test_egress EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
DEBIP=$(getent ahostsv4 deb.debian.org | head -1 | cut -d" " -f1)   # destino "Internet"
if [ -z "$DEBIP" ]; then
  echo "Falhou a resolução de deb.debian.org no host." >&2
  exit 2
fi
probe='p() { timeout 3 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; case $? in 0) r=PERMITIDO;; 124) r=BLOQUEADO;; *) r=RECUSADO;; esac; printf "%-9s" $r; }'
row() { # ORIGEM_VM DESTINO PORTA ESPERADO DESCRIÇÃO
  local got
  if [ "$1" = host ]; then got=$(bash -c "$probe; p $2 $3")
  else got=$(ssh -F "$C" -n "$1" "bash -c '$probe; p $2 $3'"); fi
  got=$(echo "$got")
  n=$((n+1))
  if [ "$got" = "$4" ]; then
    ok=$((ok+1))
  fi
  printf "%-8s -> %-15s %-9s esperado %-9s obtido %-9s %s  %s\n" "$1" "$2" "tcp/$3" "$4" "$got" "$([ "$got" = "$4" ] && echo OK || echo FALHA)" "$5"
}
echo "# Testes da política nftables (vm-fw) — $(date -u +%FT%TZ)"
echo "## Cliente externo (host 192.168.122.1) -> endereço público 192.168.122.10"
row host 192.168.122.10 443  PERMITIDO "HTTPS publicado (DNAT -> vm-edge)"
row host 192.168.122.10 8000 BLOQUEADO "API não publicada"
row host 192.168.122.10 5432 BLOQUEADO "BD não publicada"
row host 192.168.122.10 8888 BLOQUEADO "OCSP não publicado na Internet"
row host 192.168.122.10 22   PERMITIDO "SSH de administração na vm-fw (só a partir do host)"
if [ "$MODE" = "--live" ]; then
  echo "UDP/1194: verificar com infra/vpn/test-vpn.py (handshake OpenVPN autenticado)."
else
  got=$(python3 -c 'import socket;s=socket.socket(type=socket.SOCK_DGRAM);s.settimeout(3);s.sendto(b"x",("192.168.122.10",1194));print("PERMITIDO" if s.recv(100).startswith(b"ok") else "?")' 2>/dev/null || echo BLOQUEADO)
  n=$((n+1))
  [ "$got" = PERMITIDO ] && ok=$((ok+1))
  printf "%-8s -> %-15s %-9s esperado %-9s obtido %-9s %s  %s\n" host 192.168.122.10 udp/1194 PERMITIDO "$got" "$([ "$got" = PERMITIDO ] && echo OK || echo FALHA)" "OpenVPN publicado (DNAT -> vm-edge)"
  echo "## Origem preservada pelo DNAT (resposta do serviço na vm-edge)"
  echo "\$ nc 192.168.122.10 443  ->  $(timeout 3 bash -c 'exec 3<>/dev/tcp/192.168.122.10/443; cat <&3')"
fi
echo "## Entre zonas"
row vm-edge 172.28.20.10 8000 PERMITIDO "waf -> api"
row vm-edge 172.28.30.10 5432 BLOQUEADO "DMZ comprometida não chega à BD"
row vm-edge 172.28.40.10 8888 PERMITIDO "OCSP para a VPN/WAF"
row vm-core 172.28.30.10 5432 PERMITIDO "api -> db"
row vm-core 172.28.40.10 80   PERMITIDO "CRL para a API"
row vm-core 172.28.10.10 443  BLOQUEADO "zona interna não inicia ligações à DMZ"
row vm-db   172.28.20.10 8000 BLOQUEADO "BD não inicia ligações"
row vm-db   172.28.40.10 8888 BLOQUEADO "BD não precisa de OCSP"
row vm-pki  172.28.30.10 5432 BLOQUEADO "PKI isolada da BD"
echo "## Saída para a Internet (conjunto egress vazio)"
row vm-core "$DEBIP" 443 BLOQUEADO "HTTPS para a Internet fechado"
row vm-db   "$DEBIP" 80  BLOQUEADO "HTTP para a Internet fechado"
echo "## Abertura temporária com fw-egress"
echo "\$ sudo fw-egress open vm-core 10m"
egress_opened=1
ssh -F "$C" -n vm-fw 'sudo -n fw-egress open vm-core 10m' || exit 1
row vm-core "$DEBIP" 443 PERMITIDO "HTTPS aberto só para a vm-core, 10 min"
row vm-db   "$DEBIP" 443 BLOQUEADO "as outras VMs continuam fechadas"
echo "\$ sudo fw-egress close vm-core"
close_test_egress || exit 1
egress_opened=0
row vm-core "$DEBIP" 443 BLOQUEADO "fechado de novo"
echo "## Registo das tentativas bloqueadas (journal da vm-fw)"
ssh -F "$C" -n vm-fw 'sudo journalctl -k --since "-10 min" --no-pager -o short | grep -E "fw-(fwd|in)-drop" | grep -E "DPT=(5432|8000|8888)" | tail -4 | sed -E "s/ MAC=[^ ]+//"'
echo "## Contadores e conjuntos"
ssh -F "$C" -n vm-fw 'sudo nft list set inet filter blocklist | grep -E "set|type|flags"; sudo nft list set inet filter egress | grep -E "set|type|flags"'

printf "\nResultado: %s/%s testes conforme esperado\n" "$ok" "$n"
[ "$ok" -eq "$n" ]
