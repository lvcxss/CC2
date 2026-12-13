# Firewall (vm-fw)

`nftables.conf` implementa a tabela 9 do relatório 1 com bloqueio por omissão em `input` e `forward`:

| Origem | Destino | Porta | Finalidade |
|---|---|---|---|
| Internet (`wan`) | vm-edge (DNAT de 192.168.122.10) | TCP 443 | HTTPS → waf |
| Internet (`wan`) | vm-edge (DNAT) | UDP 1194 | OpenVPN |
| vm-edge | vm-core | TCP 8000 | waf → api (HTTPS) |
| vm-core | vm-db | TCP 5432 | api → PostgreSQL (TLS) |
| vm-edge, vm-core | vm-pki | TCP 80, 8888 | CRL/AIA e OCSP |
| pool VPN 10.8.0.0/24 | vm-core | TCP 22 | administração por VPN |
| pool VPN | quatro redes internas | ICMP echo-request | diagnóstico |
| VMs internas | Internet | UDP 123, DNS para o libvirt | NTP (TOTP) e resolução de nomes |
| conjunto `egress` | Internet | TCP 80, 443 | atualizações, só com `fw-egress` |
| host 192.168.122.1 | vm-fw | TCP 22 | administração (jump host) |

Para o teste VPN executado no próprio host contra o IP WAN `192.168.122.10`, o
`postrouting` faz SNAT apenas desse fluxo para `172.28.10.1`. Isto força a resposta
a regressar pela `vm-fw`, onde o conntrack restaura o endereço e a porta públicos
esperados pelo cliente. Clientes externos continuam a chegar à `vm-edge` com o
endereço de origem preservado.

O conjunto `blocklist` (com tempo de expiração) é descartado antes do conntrack e fica pronto para o fail2ban. Os descartes são registados com limite de frequência no journal com os prefixos `fw-fwd-drop` e `fw-in-drop`.

## Instalar (a partir do host)

```bash
tar -C infra/fw -cf - nftables.conf fw-egress | ssh vm-fw 'mkdir -p /tmp/fw && tar -x -C /tmp/fw &&
  sudo nft -c -f /tmp/fw/nftables.conf &&
  (sudo test -e /etc/nftables.conf.bootstrap || sudo cp -a /etc/nftables.conf /etc/nftables.conf.bootstrap) &&
  sudo systemd-run --unit=fw-rollback --on-active=120 /usr/sbin/nft -f /etc/nftables.conf.bootstrap &&
  sudo install -m 0600 /tmp/fw/nftables.conf /etc/nftables.conf &&
  sudo install -m 0755 /tmp/fw/fw-egress /usr/local/sbin/ && sudo nft -f /etc/nftables.conf'
ssh vm-fw sudo systemctl stop fw-rollback.timer   # só se a nova ligação SSH funcionar
```

## Utilização

```bash
ssh vm-fw sudo fw-egress open vm-core 2h     # permitir apt/docker pull temporariamente
ssh vm-fw sudo fw-egress close all
ssh vm-fw sudo nft add element inet filter blocklist '{ 192.168.122.50 timeout 1h }'
bash infra/fw/test-fw.sh "$HOME/.ssh/config" --live
```

## Verificar com os serviços em execução

Executar `bash infra/fw/test-fw.sh "$HOME/.ssh/config" --live` para as 19
verificações TCP do cenário final. O acesso UDP/1194 é exercitado pela
ligação autenticada em `infra/vpn/test-vpn.py`. Sem `--live`, mantém-se o modo
com o recetor UDP temporário que responde `ok`.

O script imprime o total, devolve código diferente de zero se uma verificação
falhar e tenta fechar a autorização temporária de saída ao terminar.
O conjunto de saída deve começar sem autorizações para as duas VMs testadas.
O [guião de verificação final](../../docs/validacao.md) reúne a sequência
completa, incluindo preparação dos certificados e integridade.
