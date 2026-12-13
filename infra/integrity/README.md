# Verificação de integridade das configurações (HMAC-SHA-256)

Este diretório contém um verificador HMAC-SHA-256, os manifestos por VM e o procedimento de instalação. O verificador compara o conteúdo dos ficheiros reais com uma baseline autenticada. A chave HMAC é mantida no computador de administração e enviada por `stdin` através de SSH; não é instalada nas VMs.

## 1. O que está protegido

| VM | Configurações/artefactos incluídos |
|---|---|
| `vm-fw` | `/etc/nftables.conf`, `/etc/sysctl.d/90-router.conf` |
| `vm-edge` | OpenVPN, scripts de validação OCSP e binding, PAM, unidades systemd, script de atualização CRL, compose do WAF e cabeçalhos HTTP |
| `vm-core` | Dockerfile, dependências, compose e código da API |
| `vm-db` | `cc.conf` e `pg_hba.conf` do PostgreSQL |
| `vm-pki` | configuração/script da CA, nginx/compose, configurações OpenSSL em runtime, índice da CA raiz, índice da CA intermédia e cópia do índice lida pelo OCSP |

Os manifestos são intencionalmente específicos de cada VM. Se a implantação mudar caminhos, atualiza o manifesto antes de criar a baseline. Não removas silenciosamente uma entrada só porque um ficheiro não existe: confirma primeiro se a configuração deixou mesmo de ser usada.

## 2. Instalação

Executar no computador de administração, na raiz do repositório. A configuração SSH deve reconhecer `vm-fw`, `vm-edge`, `vm-core`, `vm-db` e `vm-pki`.

```bash
# Instalar o verificador e o manifesto correto em cada VM.
for vm in vm-fw vm-edge vm-core vm-db vm-pki; do
  scp -F "$HOME/.ssh/config" infra/integrity/integrity.py "$vm:/tmp/cc-integrity.py"
  scp -F "$HOME/.ssh/config" "infra/integrity/manifests/$vm.txt" "$vm:/tmp/cc-integrity.manifest"
  ssh -F "$HOME/.ssh/config" "$vm" \
    'sudo -n install -d -o root -g root -m 0700 /etc/cc-integrity /var/lib/cc-integrity &&
     sudo -n install -o root -g root -m 0755 /tmp/cc-integrity.py /usr/local/sbin/cc-integrity &&
     sudo -n install -o root -g root -m 0400 /tmp/cc-integrity.manifest /etc/cc-integrity/manifest.txt &&
     rm -f /tmp/cc-integrity.py /tmp/cc-integrity.manifest &&
     sudo -n /usr/local/sbin/cc-integrity self-test'
done
```

A instalação termina com um self-test em cada VM. O self-test usa ficheiros temporários e não modifica a configuração real.

## 3. Criar uma chave externa por VM

A chave fica no computador de administração, fora do repositório e fora das VMs. Usa uma chave independente por máquina:

```bash
install -d -m 0700 "$HOME/.cc-integrity"
for vm in vm-fw vm-edge vm-core vm-db vm-pki; do
  test -s "$HOME/.cc-integrity/$vm.key" || openssl rand -out "$HOME/.cc-integrity/$vm.key" 32
  chmod 0600 "$HOME/.cc-integrity/$vm.key"
done
```

Faz uma cópia de segurança offline destas cinco chaves. Não as coloques em `infra/`, `secrets/`, numa imagem Docker ou numa VM protegida. Perder uma chave significa que a baseline antiga deixa de poder ser autenticada; nesse caso, investiga e cria uma nova chave/baseline num processo administrativo controlado.

## 4. Criar a baseline inicial

Só executar depois de terminar a implantação e confirmar manualmente que as configurações estão corretas. A baseline representa o estado de confiança inicial.

```bash
for vm in vm-fw vm-edge vm-core vm-db vm-pki; do
  ssh -F "$HOME/.ssh/config" "$vm" \
    'sudo -n /usr/local/sbin/cc-integrity init --key - \
      --manifest /etc/cc-integrity/manifest.txt \
      --baseline /var/lib/cc-integrity/baseline.json \
      --root / --reason "baseline inicial apos validacao da implantacao"' \
    < "$HOME/.cc-integrity/$vm.key"
done
```

O comando `init` recusa sobrescrever uma baseline existente. A chave atravessa o SSH em `stdin`; não é escrita em disco na VM.

## 5. Verificar a integridade

Executar a partir do computador de administração:

```bash
for vm in vm-fw vm-edge vm-core vm-db vm-pki; do
  echo "===== $vm ====="
  ssh -F "$HOME/.ssh/config" "$vm" \
    'sudo -n /usr/local/sbin/cc-integrity verify --key - \
      --manifest /etc/cc-integrity/manifest.txt \
      --baseline /var/lib/cc-integrity/baseline.json --root /' \
    < "$HOME/.cc-integrity/$vm.key"
done
```

Resultado esperado: `[OK]` em todos os caminhos e `Resultado: OK`. Guarda a saída como evidência, por exemplo:

```bash
mkdir -p docs/evidencias
{ date -u +%FT%TZ; for vm in vm-fw vm-edge vm-core vm-db vm-pki; do
    echo "===== $vm ====="
    ssh -F "$HOME/.ssh/config" "$vm" \
      'sudo -n /usr/local/sbin/cc-integrity verify --key - --manifest /etc/cc-integrity/manifest.txt --baseline /var/lib/cc-integrity/baseline.json --root /' \
      < "$HOME/.cc-integrity/$vm.key"
  done; } | tee docs/evidencias/integridade-configuracoes.txt
```

O comando termina com código diferente de zero se a baseline, o manifesto ou algum ficheiro não puder ser autenticado/verificado.

## 6. Demonstrar deteção de uma alteração controlada

Não adulteres a configuração ativa de um serviço para fazer a demonstração. Faz o ensaio numa cópia temporária de um ficheiro real. Exemplo na `vm-fw`:

```bash
ssh -F "$HOME/.ssh/config" vm-fw 'sudo -n bash -s' <<'REMOTE'
set -euo pipefail
D=/tmp/cc-integrity-demo
rm -rf "$D"
install -d -m 0700 "$D/etc"
install -m 0600 /etc/nftables.conf "$D/etc/nftables.conf"
printf '%s\n' 'etc/nftables.conf' > "$D/manifest.txt"
REMOTE
```

Para a demonstração isolada, envia a chave de `vm-fw` e executa no caminho temporário:

```bash
ssh -F "$HOME/.ssh/config" vm-fw \
  'sudo -n /usr/local/sbin/cc-integrity init --key - --manifest /tmp/cc-integrity-demo/manifest.txt --baseline /tmp/cc-integrity-demo/baseline.json --root /tmp/cc-integrity-demo --reason "teste controlado em copia"' \
  < "$HOME/.cc-integrity/vm-fw.key"

ssh -F "$HOME/.ssh/config" vm-fw \
  "sudo -n sh -c 'echo tampered >> /tmp/cc-integrity-demo/etc/nftables.conf'"

# Esperado: o verificador assinala [ALTERADO] e devolve código 1.
if ssh -F "$HOME/.ssh/config" vm-fw \
  'sudo -n /usr/local/sbin/cc-integrity verify --key - --manifest /tmp/cc-integrity-demo/manifest.txt --baseline /tmp/cc-integrity-demo/baseline.json --root /tmp/cc-integrity-demo' \
  < "$HOME/.cc-integrity/vm-fw.key"; then
  echo "FALHA: a alteração não foi detetada"
else
  echo "[OK] alteração temporária detetada"
fi

# Restaurar a cópia e confirmar novamente a integridade.
ssh -F "$HOME/.ssh/config" vm-fw 'sudo -n install -m 0600 /etc/nftables.conf /tmp/cc-integrity-demo/etc/nftables.conf'
ssh -F "$HOME/.ssh/config" vm-fw \
  'sudo -n /usr/local/sbin/cc-integrity verify --key - --manifest /tmp/cc-integrity-demo/manifest.txt --baseline /tmp/cc-integrity-demo/baseline.json --root /tmp/cc-integrity-demo' \
  < "$HOME/.cc-integrity/vm-fw.key"
```

Esperado: o primeiro `verify` deteta a alteração; depois de voltar a copiar o original, o segundo `verify` passa. O mesmo padrão pode ser repetido com cópias de `server.conf`, `security-headers.conf`, `cc.conf` e `int/index.txt`, sem alterar os ficheiros usados pelos serviços.

## 7. Atualizar a baseline após uma alteração legítima

Uma emissão ou revogação altera legitimamente `srv/pki/int/index.txt` e a cópia `srv/pki/ocsp/index.txt`. Por isso, depois de uma operação PKI aprovada:

1. Regista a operação (`pki issue`, `pki renew` ou `pki revoke`) e o certificado afetado.
2. Verifica a cadeia, CRL e OCSP com `sudo pki verify NOME` e confirma o estado esperado.
3. Revê o diff/estado dos ficheiros protegidos. Não atualizes a baseline se houver alterações inesperadas.
4. Atualiza só a baseline da VM afetada, com uma justificação concreta:

```bash
ssh -F "$HOME/.ssh/config" vm-pki \
  'sudo -n /usr/local/sbin/cc-integrity update --key - \
    --manifest /etc/cc-integrity/manifest.txt \
    --baseline /var/lib/cc-integrity/baseline.json --root / \
    --reason "emissao do certificado web-2026 e sincronizacao do indice OCSP" --yes' \
  < "$HOME/.cc-integrity/vm-pki.key"
```

5. Volta a executar `verify` em todas as VMs. A baseline é atualizada apenas na `vm-pki`; as restantes devem continuar válidas.

`update` não deve ser usado para fazer desaparecer um alerta sem investigação. A opção `--yes` é apropriada apenas quando a alteração foi previamente revista e autorizada.

## 8. Testes Web/BD adicionais

### Isolamento entre utilizadores

Na máquina de administração, com a CA pública em `docs/cc-lab-root-ca.crt`:

```bash
python3 infra/waf/test-owner-isolation.py
```

O teste cria duas contas de laboratório com palavra-passe e TOTP, cria um registo de Alice e confirma que a coleção de Bob não contém esse registo.

### Cabeçalhos HTTP de segurança

```bash
bash infra/waf/test-security-headers.sh
```

Verifica HSTS, `X-Content-Type-Options`, `X-Frame-Options` e `Referrer-Policy`.

## 9. Medição de desempenho PostgreSQL: com TLS vs sem TLS

O ensaio não desativa TLS no servidor: acrescenta temporariamente uma única regra `hostnossl` para a origem `172.28.20.10/32`, base `cc` e utilizador `cc_app`. O TLS continua disponível durante todo o ensaio. O script faz backup de `pg_hba.conf`, adiciona a regra, mede, repõe o ficheiro original e confirma que plaintext voltou a ser recusado.

Pré-condições:

- A API/cliente `vm-core` consegue ligar à BD com `cc_app` e `~/.pgpass`.
- `~/.postgresql/root.crt` em `vm-core` contém a CA usada para validar `db.lab.cc.internal`.
- A configuração final atual rejeita ligações sem TLS.
- Não executar este benchmark com a rede exposta a clientes externos. A regra temporária só aceita a IP da `vm-core`.

Executar na máquina de administração:

```bash
bash infra/db/run-postgres-benchmark.sh "$HOME/.ssh/config" 50
```

O resultado fica em:

- `docs/evidencias/postgres-performance.csv` — todas as medições;
- `docs/evidencias/postgres-performance.txt` — resumo, medianas e verificações de reposição.

Cada amostra inicia um novo processo `psql`, abre uma ligação, autentica com o mesmo utilizador, executa uma consulta a `pg_stat_ssl` e fecha. A ordem TLS/plaintext é alternada para reduzir o viés de ordem. A medição inclui o arranque local de `psql`, pelo que deve ser descrita como tempo de abertura da ligação + autenticação + consulta de confirmação, e não como latência TLS isolada.

Se o processo for interrompido ou o SSH falhar, verifica na `vm-db` se existe `/root/pg_hba.conf.cc2-benchmark.bak`. Se existir, repõe imediatamente:

```bash
sudo cp -a /root/pg_hba.conf.cc2-benchmark.bak /etc/postgresql/17/main/pg_hba.conf
sudo pg_ctlcluster 17 main reload
sudo rm -f /root/pg_hba.conf.cc2-benchmark.bak
```

Depois confirma de `vm-core` que `PGSSLMODE=verify-full psql ... -c 'select 1'` funciona e `PGSSLMODE=disable psql ... -c 'select 1'` falha.

## 10. Verificação de certificados e referência da vm-pki

A correção já faz parte de `infra/pki/pki`. O comando `verify` exige cadeia e CRL válidas,
resposta OCSP autenticada e estado `good` do certificado consultado. A consulta
tem um limite de 15 segundos. O verificador da VPN é um programa independente.

O ficheiro instalado em `/opt/pki/pki` faz parte do manifesto. Antes de instalar uma
nova versão, comparar a revisão local e a instalada, confirmar a referência anterior
e guardar o resultado dos testes da nova versão. Após a substituição, rever a
diferença esperada e seguir a secção 7. Uma verificação com erros de rede, um nome
inexistente ou uma CRL expirada não demonstra uma revogação. Guardar o diagnóstico
completo junto do código de saída.
