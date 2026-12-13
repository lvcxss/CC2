# VPN (OpenVPN na vm-edge)

Acesso remoto para administração: certificado do dispositivo + palavra-passe + TOTP.
Publicado em `192.168.122.10:1194/udp` (DNAT na vm-fw para 172.28.10.10).

| Ficheiro | Instalado em | Função |
|---|---|---|
| `server.conf` | `/etc/openvpn/server/server.conf` | TLS 1.3, `X25519MLKEM768:X25519`, `tls-crypt`, AES-256-GCM, `reneg-sec 3600`, CRL + OCSP, PAM |
| `pam-openvpn` | `/etc/pam.d/openvpn` | `pam_google_authenticator` (`forward_pass`) seguido de `pam_unix` |
| `ocsp-verify.sh` | `/etc/openvpn/server/` | `tls-verify`: consulta OCSP do certificado do cliente; falha fechada |
| `client-connect.sh` | `/etc/openvpn/server/` | só aceita o certificado `CN=<utilizador>-<dispositivo>` do utilizador autenticado |
| `crl-update.sh` + `crl-update.{service,timer}` | `/usr/local/sbin/crl-update` | descarrega as CRL (emissora e raiz) do CDP a cada 15 min e só as instala se a assinatura for válida |
| `vpn-forward.service` | systemd | permite o encaminhamento `tun0` ↔ `dmz` (a política fica na vm-fw) |
| `client.conf`, `client/Dockerfile` | host | perfil e imagem do cliente (`cc-vpn-client`) |
| `deploy.sh` | host | instala tudo (idempotente) |
| `test-vpn.py` | host | 18 verificações de ligação e políticas |

## Instalação

```sh
infra/vpn/deploy.sh [ssh_config]
```

- A chave do servidor é gerada na vm-edge e as chaves dos dispositivos no host; a CA só assina os CSR.
- Contas `aluno` e `bob`: utilizadores de sistema sem shell; palavra-passe em `secrets/vpn/<u>.pass`,
  segredo TOTP em `/etc/openvpn/totp/<u>` (0400) e cópia em `secrets/vpn/<u>.totp` para configurar a app.
- Dispositivos em `secrets/vpn/clients/<dispositivo>/` (`aluno-portatil`, `aluno-perdido`, `bob-portatil`).

## Ligar

Introduz a palavra-passe seguida do código TOTP de seis dígitos.

```sh
docker build -t cc-vpn-client infra/vpn/client
docker run --rm -it --network host --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$PWD/secrets/vpn/clients/aluno-portatil:/vpn:ro,Z" cc-vpn-client --config client.conf
```

`--network host`: a libvirt rejeita tráfego encaminhado de outras bridges (docker0); `:Z` por causa do SELinux.
Também funciona com `openvpn --config client.conf` diretamente no host.

## Testes

```sh
python3 infra/vpn/test-vpn.py [ssh_config]   # ~6 min (espera por códigos TOTP novos)
```

O teste revoga `aluno-perdido`. Antes de repetir, seguir a secção VPN do
[guião de verificação final](../../docs/validacao.md), que prepara
um certificado ativo e sincroniza a cópia do cliente.

A suite verifica os certificados antes de começar. A recusa por OCSP e a
recusa por CRL são contadas apenas quando os logs identificam o mecanismo.
O temporizador CRL é suspenso durante esse ensaio e o seu estado é reposto
no fim. O responder OCSP é reiniciado num bloco de reposição.

## Revogar um dispositivo

```sh
ssh vm-pki sudo pki revoke <dispositivo> keyCompromise   # OCSP passa a revoked de imediato
ssh vm-edge sudo crl-update                              # opcional: o timer faz isto a cada 15 min
```
