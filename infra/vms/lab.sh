#!/usr/bin/env bash
# Cria (ou remove) as 5 VMs e as 4 redes isoladas do laboratório de CC em libvirt/KVM.
#
#   sudo ./infra/vms/lab.sh up        # redes + VMs (idempotente: salta o que já existe)
#   sudo ./infra/vms/lab.sh down      # apaga VMs, discos e redes do laboratório
#   ./infra/vms/lab.sh render DIR     # só gera os ficheiros cloud-init em DIR (para rever)
#
# O acesso SSH usa uma chave pública local. A palavra-passe de consola
# é opcional e deve ser fornecida pelo operador através de CONSOLE_PASSWORD.
#
# Topologia (relatório do projeto 1, secção 3):
#   vm-fw    wan (rede "default", NAT)  + .1 em net_dmz, net_int, net_db, net_pki
#   vm-edge  172.28.10.10  net_dmz   (WAF em contentor e OpenVPN nativo)
#   vm-core  172.28.20.10  net_int   (contentor api)
#   vm-db    172.28.30.10  net_db    (PostgreSQL nativo)
#   vm-pki   172.28.40.10  net_pki   (CA nativa + contentor ocsp)
# As redes isoladas não têm IP no host: todo o tráfego passa pela vm-fw.
set -euo pipefail

POOL=${POOL:-/var/lib/libvirt/images/cc-lab}
IMAGE_URL=${IMAGE_URL:-https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2}
BASE=$POOL/debian-13-base.qcow2
DISK_SIZE=${DISK_SIZE:-10G}
DOMAIN=lab.cc.internal
# Palavra-passe do utilizador cc, só para a consola do virt-manager (o SSH aceita só a chave).
CONSOLE_PASSWORD=${CONSOLE_PASSWORD:-}
export LIBVIRT_DEFAULT_URI=qemu:///system

# nome  memória(MiB)  vCPUs  índice-MAC  zona  IP           pacotes extra
VMS=(
  "vm-fw   512  1 01 -   -            nftables tcpdump"
  "vm-edge 1024 1 02 dmz 172.28.10.10 docker.io docker-compose tcpdump"
  "vm-core 1024 1 03 int 172.28.20.10 docker.io docker-compose"
  "vm-db   1024 1 04 db  172.28.30.10 -"
  "vm-pki  768  1 05 pki 172.28.40.10 docker.io docker-compose openssl"
)
# zona -> sub-rede /24 (prefixo)
declare -A ZONE_NET=([dmz]=172.28.10 [int]=172.28.20 [db]=172.28.30 [pki]=172.28.40)
ZONES=(dmz int db pki)
# índice da placa da vm-fw em cada zona (wan = 0)
declare -A ZONE_NIC=([dmz]=1 [int]=2 [db]=3 [pki]=4)

mac() { printf '52:54:00:cc:%s:%02x' "$1" "$2"; }

ssh_key() {
  local user=${SUDO_USER:-$USER} home key algorithm encoded
  home=$(getent passwd "$user" | cut -d: -f6)
  local candidates=("$home/.ssh/id_ed25519.pub" "$home/.ssh/id_ecdsa.pub" "$home/.ssh/id_rsa.pub")
  if [ -n "${SSH_PUBKEY:-}" ]; then
    candidates=("$SSH_PUBKEY")
  fi
  for key in "${candidates[@]}"; do
    [ -r "$key" ] || continue
    read -r algorithm encoded _ < "$key" || continue
    case "$algorithm" in
      ssh-ed25519|ssh-rsa|ecdsa-sha2-*|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com) ;;
      *) continue ;;
    esac
    if [[ "$encoded" =~ ^[A-Za-z0-9+/]+={0,2}$ ]] && ssh-keygen -lf "$key" >/dev/null 2>&1; then
      printf '%s %s\n' "$algorithm" "$encoded"
      return
    fi
  done
  echo "Sem chave pública SSH válida. Define SSH_PUBKEY com o caminho de um ficheiro .pub." >&2
  exit 1
}

# Endereço do router/DNS da rede "default" do libvirt (ex.: 192.168.122.1)
default_gw() {
  virsh net-dumpxml default | grep -oP "<ip address='\K[0-9.]+" | head -n1
}

hosts_file() {
  cat <<EOF
127.0.0.1 localhost
127.0.1.1 $1.$DOMAIN $1
::1 localhost ip6-localhost ip6-loopback
# Laboratório de CC: nomes de serviço validados nos certificados (relatório 1, tabela 8)
172.28.10.1  fw.$DOMAIN fw
172.28.10.10 vm-edge.$DOMAIN waf.$DOMAIN vpn.$DOMAIN
172.28.20.10 vm-core.$DOMAIN api.$DOMAIN siem.$DOMAIN ssh.$DOMAIN
172.28.30.10 vm-db.$DOMAIN db.$DOMAIN
172.28.40.10 vm-pki.$DOMAIN ca.$DOMAIN ocsp.$DOMAIN
EOF
}

indent() { sed "s/^/$(printf '%*s' "$1" '')/"; }

# Ruleset de arranque da vm-fw: bloqueio por omissão, só deixa as VMs internas sair
# para a Internet (instalar pacotes) com NAT. A política final (DNAT 443/1194, fluxos
# entre zonas da tabela 9) substitui este ficheiro na etapa da firewall.
fw_nftables() {
  cat <<'EOF'
#!/usr/sbin/nft -f
flush ruleset

table inet filter {
  chain input {
    type filter hook input priority filter; policy drop;
    ct state established,related accept
    ct state invalid drop
    iif lo accept
    meta l4proto { icmp, ipv6-icmp } accept
    iifname "wan" tcp dport 22 accept comment "admin a partir do host"
  }

  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    ct state invalid drop
    iifname { "dmz", "int", "db", "pki" } oifname "wan" accept comment "arranque: atualizacoes das VMs"
    log prefix "fw-drop " level info
  }

  chain output {
    type filter hook output priority filter; policy accept;
  }
}

table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "wan" masquerade
  }
}
EOF
}

bootstrap_script() {
  cat <<'EOF'
#!/bin/sh
# Espera pela Internet (as VMs internas dependem da vm-fw) e instala os pacotes.
set -u
# As VMs não têm rota IPv6: forçar IPv4 evita esperas e falhas no apt.
echo 'Acquire::ForceIPv4 "true";' > /etc/apt/apt.conf.d/99force-ipv4
for i in $(seq 90); do
  if apt-get update -q --error-on=any; then break; fi
  echo "lab-bootstrap: sem rede, nova tentativa ($i)"; sleep 10
done
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -q -o Dpkg::Options::=--force-confold curl ca-certificates "$@"
if getent group docker >/dev/null; then usermod -aG docker cc; fi
if [ -f /etc/nftables.conf ] && command -v nft >/dev/null; then
  systemctl enable --now nftables
  nft -f /etc/nftables.conf
fi
touch /var/lib/lab-bootstrap.done
echo "lab-bootstrap: concluído"
EOF
}

# render_seed NOME ÍNDICE ZONA IP PACOTES... -> ficheiros em $SEED/NOME/
render_seed() {
  local name=$1 idx=$2 zone=$3 ip=$4; shift 4
  local pkgs=("$@") dir=$SEED/$name key gw hash=""
  [ "${pkgs[0]:-}" = - ] && pkgs=()
  key=$(ssh_key); gw=$GW
  if [ -n "$CONSOLE_PASSWORD" ]; then
    hash=$(printf '%s\n' "$CONSOLE_PASSWORD" | openssl passwd -6 -stdin)
  fi
  install -d -m 0700 "$dir"

  printf 'instance-id: %s-1\nlocal-hostname: %s\n' "$name" "$name" > "$dir/meta-data"

  {
    echo "#cloud-config"
    echo "hostname: $name"
    echo "fqdn: $name.$DOMAIN"
    echo "manage_etc_hosts: false"
    echo "ssh_pwauth: false"
    echo "users:"
    echo "  - name: cc"
    echo "    groups: [sudo]"
    echo "    shell: /bin/bash"
    echo "    sudo: ALL=(ALL) NOPASSWD:ALL"
    if [ -n "$CONSOLE_PASSWORD" ]; then
      echo "    lock_passwd: false"
      echo "    passwd: '$hash'"
    else
      echo "    lock_passwd: true"
    fi
    echo "    ssh_authorized_keys:"
    echo "      - $key"
    echo "write_files:"
    echo "  - path: /etc/hosts"
    echo "    content: |"
    hosts_file "$name" | indent 6
    echo "  - path: /usr/local/sbin/lab-bootstrap"
    echo "    permissions: '0755'"
    echo "    content: |"
    bootstrap_script | indent 6
    if [ "$name" = vm-fw ]; then
      echo "  - path: /etc/sysctl.d/90-router.conf"
      echo "    content: |"
      echo "      net.ipv4.ip_forward = 1"
      echo "  - path: /etc/nftables.conf"
      echo "    permissions: '0600'"
      echo "    content: |"
      fw_nftables | indent 6
    fi
    echo "runcmd:"
    if [ "$name" = vm-fw ]; then echo "  - [sysctl, --system]"; fi
    printf '  - [/usr/local/sbin/lab-bootstrap'
    for p in "${pkgs[@]}"; do printf ', %s' "$p"; done
    echo ']'
  } > "$dir/user-data"

  {
    echo "version: 2"
    echo "ethernets:"
    if [ "$name" = vm-fw ]; then
      echo "  wan:"
      echo "    match: {macaddress: '$(mac "$idx" 0)'}"
      echo "    set-name: wan"
      echo "    dhcp4: true"
      local z
      for z in "${ZONES[@]}"; do
        echo "  $z:"
        echo "    match: {macaddress: '$(mac "$idx" "${ZONE_NIC[$z]}")'}"
        echo "    set-name: $z"
        echo "    addresses: [${ZONE_NET[$z]}.1/24]"
        if [ "$z" = dmz ]; then echo "    routes: [{to: 10.8.0.0/24, via: 172.28.10.10}]"; fi
      done
    else
      echo "  $zone:"
      echo "    match: {macaddress: '$(mac "$idx" 1)'}"
      echo "    set-name: $zone"
      echo "    addresses: [$ip/24]"
      echo "    routes: [{to: default, via: ${ZONE_NET[$zone]}.1}]"
      echo "    nameservers: {addresses: [$gw], search: [$DOMAIN]}"
    fi
  } > "$dir/network-config"
}

render_all() {
  local line
  for line in "${VMS[@]}"; do
    # shellcheck disable=SC2086
    set -- $line
    render_seed "$1" "$4" "$5" "$6" "${@:7}"
  done
}

create_networks() {
  local z xml
  virsh net-info default >/dev/null 2>&1 || { echo "Falta a rede libvirt 'default'." >&2; exit 1; }
  virsh net-start default >/dev/null 2>&1 || true
  virsh net-autostart default >/dev/null
  for z in "${ZONES[@]}"; do
    if virsh net-info "net_$z" >/dev/null 2>&1; then
      echo "rede net_$z já existe"
    else
      # Sem <forward> nem <ip>: um switch L2 isolado, sem endereço no host.
      xml=$(mktemp)
      printf "<network>\n  <name>net_%s</name>\n  <bridge name='virbr-cc-%s' stp='on' delay='0'/>\n</network>\n" "$z" "$z" > "$xml"
      virsh net-define "$xml" >/dev/null && rm -f "$xml"
      echo "rede net_$z criada"
    fi
    virsh net-start "net_$z" >/dev/null 2>&1 || true
    virsh net-autostart "net_$z" >/dev/null
  done
  # IP fixo da vm-fw na rede default: é o "endereço público" do laboratório.
  local fw_ip=${GW%.*}.10
  if ! virsh net-dumpxml default | grep -q "$(mac 01 0)"; then
    virsh net-update default add ip-dhcp-host \
      "<host mac='$(mac 01 0)' name='vm-fw' ip='$fw_ip'/>" --live --config >/dev/null
  fi
  echo "vm-fw terá o endereço externo $fw_ip"
}

fetch_base() {
  mkdir -p "$POOL"
  if [ ! -f "$BASE" ]; then
    echo "A descarregar a imagem Debian 13…"
    curl -fL --retry 3 -o "$BASE.part" "$IMAGE_URL"
    mv "$BASE.part" "$BASE"
  fi
}

osinfo() {
  if virt-install --osinfo list 2>/dev/null | grep -qw debian13; then echo debian13
  else echo linux2022; fi
}

create_vm() {
  local name=$1 mem=$2 cpus=$3 idx=$4 zone=$5
  local disk=$POOL/$name.qcow2 net=() z
  if virsh dominfo "$name" >/dev/null 2>&1; then echo "$name já existe"; return; fi
  if [ -e "$disk" ]; then
    echo "Existe um disco sem domínio definido em $disk. Confirma a origem e guarda-o antes de repetir o arranque." >&2
    return 1
  fi
  qemu-img create -q -f qcow2 -F qcow2 -b "$BASE" "$disk" "$DISK_SIZE"
  if [ "$name" = vm-fw ]; then
    net+=(--network "network=default,model=virtio,mac=$(mac "$idx" 0)")
    for z in "${ZONES[@]}"; do
      net+=(--network "network=net_$z,model=virtio,mac=$(mac "$idx" "${ZONE_NIC[$z]}")")
    done
  else
    net+=(--network "network=net_$zone,model=virtio,mac=$(mac "$idx" 1)")
  fi
  virt-install --name "$name" --memory "$mem" --vcpus "$cpus" \
    --osinfo "$OSINFO" --import --disk "path=$disk,bus=virtio" \
    "${net[@]}" \
    --cloud-init "user-data=$SEED/$name/user-data,meta-data=$SEED/$name/meta-data,network-config=$SEED/$name/network-config" \
    --graphics spice --noautoconsole >/dev/null
  echo "$name criada"
}

up() {
  local cmd line
  for cmd in virsh virt-install qemu-img curl openssl ssh-keygen; do
    command -v "$cmd" >/dev/null || { echo "Falta $cmd no host de virtualização." >&2; exit 1; }
  done
  GW=$(default_gw)
  SEED=$POOL/seed
  OSINFO=$(osinfo)
  # virt-install usa este diretório para o suporte de arranque do cloud-init.
  mkdir -p /var/lib/libvirt/boot
  create_networks
  fetch_base
  render_all
  for line in "${VMS[@]}"; do
    # shellcheck disable=SC2086
    set -- $line
    create_vm "$1" "$2" "$3" "$4" "$5"
  done
  local fw_ip=${GW%.*}.10
  cat <<EOF

Feito. A primeira inicialização demora 2–5 minutos (as VMs internas esperam pela vm-fw).
Acrescenta ao teu ~/.ssh/config:

Host vm-fw
  HostName $fw_ip
  User cc
Host vm-edge vm-core vm-db vm-pki
  User cc
  ProxyJump vm-fw
Host vm-edge
  HostName 172.28.10.10
Host vm-core
  HostName 172.28.20.10
Host vm-db
  HostName 172.28.30.10
Host vm-pki
  HostName 172.28.40.10

Verificar: ssh vm-core 'cloud-init status --wait; test -f /var/lib/lab-bootstrap.done && echo pronto'
EOF
}

down() {
  local line z
  for line in "${VMS[@]}"; do
    # shellcheck disable=SC2086
    set -- $line
    if virsh dominfo "$1" >/dev/null 2>&1; then
      virsh destroy "$1" >/dev/null 2>&1 || true
      virsh undefine "$1" --remove-all-storage --nvram >/dev/null 2>&1 \
        || virsh undefine "$1" --remove-all-storage >/dev/null
      echo "$1 removida"
    fi
  done
  for z in "${ZONES[@]}"; do
    if virsh net-info "net_$z" >/dev/null 2>&1; then
      virsh net-destroy "net_$z" >/dev/null 2>&1 || true
      virsh net-undefine "net_$z" >/dev/null
      echo "rede net_$z removida"
    fi
  done
  virsh net-dumpxml default | grep -q "$(mac 01 0)" && virsh net-update default delete ip-dhcp-host \
    "<host mac='$(mac 01 0)'/>" --live --config >/dev/null || true
  rm -rf "$POOL/seed"
  echo "A imagem base fica em $BASE (apagar à mão se quiseres)."
}

case ${1:-} in
  up|down)
    if [ "$(id -u)" -ne 0 ]; then exec sudo --preserve-env=SSH_PUBKEY,POOL,DISK_SIZE,CONSOLE_PASSWORD "$0" "$@"; fi
    "$1" ;;
  render)
    [ -n "${2:-}" ] || { echo "uso: $0 render DIR" >&2; exit 2; }
    SEED=$2; GW=${GW:-192.168.122.1}; render_all; echo "Ficheiros em $SEED" ;;
  *)
    sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
