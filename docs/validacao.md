# Validação do laboratório

Executa estes comandos a partir da raiz do repositório no host de administração. Os aliases SSH e os serviços devem estar configurados como indicado no [README](../README.md).

## Estado inicial

```bash
for vm in vm-fw vm-edge vm-core vm-db vm-pki; do
  ssh -n "$vm" 'hostname && sudo -n true'
done
curl --fail --show-error --silent --cacert docs/cc-lab-root-ca.crt https://192.168.122.10/health
ssh -n vm-pki 'sudo -n pki verify db'
```

Espera HTTP 200 no endpoint de saúde e estado OCSP `good` para o certificado da BD. Com a rede levantada, compara a impressão digital da CA local com a da autoridade recém-instalada.

```bash
openssl x509 -in docs/cc-lab-root-ca.crt -noout -fingerprint -sha256
ssh -n vm-pki 'openssl x509 -in /srv/pki/public/root.crt -noout -fingerprint -sha256'
```

## Firewall, PostgreSQL e Web

```bash
bash infra/fw/test-fw.sh "$HOME/.ssh/config" --live
bash infra/db/test-db.sh "$HOME/.ssh/config"
python3 infra/waf/test-web.py "$HOME/.ssh/config"
bash infra/waf/test-security-headers.sh
python3 infra/waf/test-owner-isolation.py
```

Antes da suite SQL, a `vm-core` precisa do cliente PostgreSQL, da CA local e dos dois logins de teste. Se o cliente faltar, instala `postgresql-client` nessa VM durante uma janela de saída autorizada com `fw-egress`. Com os dois ficheiros de credenciais gerados pelo deploy da base de dados, prepara os ficheiros do utilizador de administração na `vm-core`:

```bash
ssh -n vm-core 'install -d -m 0700 ~/.postgresql'
scp docs/cc-lab-root-ca.crt vm-core:.postgresql/root.crt
(
  set -e
  for role in cc_app cc_reader; do
    printf 'db.lab.cc.internal:5432:cc:%s:%s\n' "$role" "$(cat "secrets/db-$role.pass")"
  done
) | ssh vm-core 'umask 077; install -m 0600 /dev/stdin ~/.pgpass'
```

Guarda credenciais já existentes em `~/.pgpass` antes de o substituir. As operações de escrita da suite SQL usam transações com rollback. Os testes Web criam contas e registos no laboratório. A firewall verifica UDP/1194 pela suite VPN.

## VPN

```bash
docker build -t cc-vpn-client infra/vpn/client
python3 infra/vpn/test-vpn.py "$HOME/.ssh/config"
```

O ensaio precisa dos certificados locais de `aluno-portatil` e `aluno-perdido` ativos na CA à partida. A execução altera temporariamente a disponibilidade do responder OCSP e revoga apenas o certificado de teste `aluno-perdido`. Este ensaio destina-se ao cenário isolado.

Para repetir depois de uma revogação, emite um novo certificado a partir da chave privada já guardada no host e atualiza o ficheiro do cliente. Executa em Bash:

```bash
(
  set -euo pipefail
  device_dir=secrets/vpn/clients/aluno-perdido
  temp_dir=$(mktemp -d)
  trap 'rm -rf "$temp_dir"' EXIT
  openssl req -new -key "$device_dir/client.key" \
    -subj '/O=CC Lab/CN=aluno-perdido' -out "$temp_dir/client.csr"
  ssh vm-pki '
    set -eu
    csr=$(mktemp)
    trap '\''rm -f "$csr"'\'' EXIT
    cat > "$csr"
    sudo -n env CSR="$csr" pki issue client aluno-perdido
    sudo -n pki verify aluno-perdido
  ' < "$temp_dir/client.csr"
  ssh -n vm-pki 'sudo -n cat /srv/pki/issued/aluno-perdido/cert.pem' > "$temp_dir/client.crt"
  openssl pkey -in "$device_dir/client.key" -pubout -out "$temp_dir/key.pub"
  openssl x509 -in "$temp_dir/client.crt" -noout -pubkey > "$temp_dir/cert.pub"
  cmp "$temp_dir/key.pub" "$temp_dir/cert.pub"
  install -m 0644 "$temp_dir/client.crt" "$device_dir/client.crt"
)
```

O comando de emissão aplica-se a um dispositivo sem certificado ativo. Se já existir um certificado ativo na CA, confirma que corresponde à chave local e sincroniza só o certificado.

## Sessão, integridade e desempenho

O teste interativo de sessão aceita uma conta Web de laboratório inscrita num autenticador. Aguarda o tempo de vida anunciado pelo servidor e confirma a recusa da sessão expirada.

```bash
python3 infra/waf/test-session-expiry.py
```

Usa o [procedimento de integridade](../infra/integrity/README.md) para criar as referências HMAC da tua implantação e verificar a configuração após os testes. A emissão e a revogação alteram os índices da CA. Revê essas alterações antes de atualizar a referência da `vm-pki`.

Em condições isoladas e com os pré-requisitos da base de dados configurados, o benchmark pode repetir a medição de ligação e consulta. Ativa uma exceção temporária e limitada na política da base de dados durante a comparação, conforme descrito no [guia do benchmark](../infra/integrity/README.md#9-medição-de-desempenho-postgresql-com-tls-vs-sem-tls).

```bash
bash infra/db/run-postgres-benchmark.sh "$HOME/.ssh/config" 50
```
