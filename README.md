# Assignment 02 — Communications and Cybersecurity

Implementação de cinco serviços num laboratório com cinco VMs Debian 13 sobre KVM/libvirt. A firewall encaminha o tráfego entre zonas. O serviço Web inclui o WAF e a API. A PKI inclui a CA, a publicação de CRLs e o responder OCSP.

| Componente | Onde corre | Guia |
|---|---|---|
| Firewall | `vm-fw` | [nftables e encaminhamento](infra/fw/README.md) |
| PKI | `vm-pki` | [Ciclo de vida dos certificados, CRL e OCSP](infra/pki/README.md) |
| PostgreSQL | `vm-db` | [TLS e permissões SQL](infra/db/README.md) |
| Web | WAF em `vm-edge`, API em `vm-core` | [WAF](infra/waf/README.md) · [API](infra/api/README.md) |
| VPN | `vm-edge` | [OpenVPN, certificados de dispositivo e TOTP](infra/vpn/README.md) |

```mermaid
flowchart LR
    Client["Cliente do laboratório"] -->|"HTTPS 443 / OpenVPN 1194"| FW["vm-fw"]
    FW --> EDGE["vm-edge · WAF e VPN"]
    EDGE -->|"HTTPS 8000"| APP["vm-core · API"]
    APP -->|"PostgreSQL sobre TLS 5432"| DB["vm-db"]
    EDGE -->|"CRL e OCSP"| PKI["vm-pki"]
```

As setas representam os fluxos entre serviços. O encaminhamento entre redes das VMs passa pela firewall.

## Instalar

Usa um host Linux com KVM, libvirt, `virt-install`, `qemu-img`, OpenSSH, OpenSSL, Bash e Python 3. O cenário usa a rede NAT `default` do libvirt em `192.168.122.0/24`. A interface WAN de `vm-fw` recebe `192.168.122.10`. Corre o laboratório numa rede privada com espaço para os discos das VMs. O Docker é necessário no host para os testes VPN e nas VMs indicadas para os serviços em contentor.

1. Cria ou escolhe uma chave SSH tua e executa `SSH_PUBKEY="$HOME/.ssh/id_ed25519.pub" ./infra/vms/lab.sh up`. Adiciona a configuração SSH que o script apresenta. A autenticação usa a tua chave. Se precisares de login por palavra-passe na consola, define `CONSOLE_PASSWORD` localmente antes de criar as VMs.
2. Aguarda que o cloud-init termine em cada VM. Confirma que os aliases respondem por SSH e que `sudo docker compose version` funciona em `vm-pki`, `vm-core` e `vm-edge`.
3. Aplica a política de [firewall](infra/fw/README.md). Abre uma janela de saída para `vm-pki` enquanto instalas a [PKI](infra/pki/README.md), incluindo o build do responder OCSP. Fecha a janela ao terminar.
4. A partir da raiz do repositório, executa os scripts abaixo pela ordem indicada. O deploy do WAF recolhe o certificado público da CA da tua instalação para `docs/cc-lab-root-ca.crt`.

```bash
./infra/db/deploy.sh
./infra/api/deploy.sh
./infra/waf/deploy.sh
./infra/vpn/deploy.sh
```

A instalação gera as chaves e credenciais no laboratório. Os scripts usam `secrets/` para o material que precisa de ficar no host de administração. Cada implantação cria a sua própria CA. O acesso SSH usa os aliases das VMs e as chaves locais do operador.

## Validar

O [guia de validação](docs/validacao.md) reúne a verificação de estado, a preparação da base de dados e do cliente VPN, os comandos dos testes e os efeitos das operações de revogação. O [guia de integridade](infra/integrity/README.md) descreve a configuração e verificação das referências HMAC. Os resultados novos podem ser guardados em `docs/evidencias/`, ignorado pelo Git.

## Resultados

O [resumo público das evidências](docs/resultados/README.md) acompanha a secção 6 do relatório e inclui o CSV original do benchmark PostgreSQL.
