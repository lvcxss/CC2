# PKI (vm-pki)

CA raiz RSA-4096/SHA-384 (chave cifrada com AES-256, só usada para assinar a intermédia e a sua CRL), CA intermédia RSA-4096/SHA-384 que emite certificados ECDSA P-256 para os serviços, CRL e responder OCSP delegado.

| Caminho | Dono / modo | Conteúdo |
|---|---|---|
| `/srv/pki/root`, `/srv/pki/int` | `ca` 0700 | chaves, índice, séries, CRL |
| `/srv/pki/issued/NOME` | `ca` 0700 | chave, pedido e certificado de cada serviço |
| `/srv/pki/ocsp` | `ca` 0700 | cópia do índice e chave do responder (montado só de leitura no contentor) |
| `/srv/pki/public` | `ca` 0755 | `root.crt`, `int.crt` (DER), `chain.pem`, `int.crl`, `root.crl`, `crls.pem` |

Serviços (contentores, `compose.yaml`): `http` (nginx) publica TCP 80 (CDP e AIA) e TCP 8888 (OCSP), e encaminha para `ocsp` (`openssl ocsp`), que não é publicado. O responder do OpenSSL atende um pedido de cada vez e, sem nginx, uma única ligação TCP sem pedido bloqueava-o indefinidamente.

## Instalar e iniciar

A partir do diretório do repositório, no host:

```bash
tar -C infra/pki -cf - pki root.cnf int.cnf compose.yaml nginx.conf ocsp \
  | ssh vm-pki 'sudo install -d -m 0755 /opt/pki && sudo tar --no-same-owner -x -C /opt/pki && sudo ln -sf /opt/pki/pki /usr/local/sbin/pki'
ssh -t vm-pki sudo pki setup      # pede a palavra-passe da chave da raiz
```

## Utilização (na vm-pki)

```bash
sudo pki issue server waf IP:192.168.122.10   # CN/SAN waf.lab.cc.internal (+ extras)
sudo pki issue client aluno                   # utilizador da VPN
sudo CSR=/tmp/db.csr pki issue server db      # assinar um pedido gerado no serviço
sudo pki verify waf                           # cadeia + CRL + OCSP
sudo pki revoke teste keyCompromise
sudo pki renew api                            # nova emissão, anterior revogado (superseded)
sudo pki list
```

Copiar para um serviço (a partir do host):

```bash
ssh vm-pki sudo pki export waf | ssh vm-edge 'sudo install -d -m 0700 /etc/cc/tls/waf && sudo tar -x -C /etc/cc/tls/waf'
```

## Resultado de verify e validade das listas

Na versão revista, `pki verify NOME` devolve 0 apenas quando a cadeia e as CRL são válidas e a resposta OCSP autenticada indica `good` para esse certificado. Um código diferente de zero requer leitura do diagnóstico para distinguir revogação, indisponibilidade, expiração e erros de configuração. O [guia de validação](../../docs/validacao.md) descreve as verificações a executar no laboratório.

A CRL da CA emissora tem validade de sete dias. A CA volta a publicá-la após revogação ou por pedido do operador. A renovação manual deve ocorrer antes de `nextUpdate`, mesmo se não existirem revogações. O temporizador da VPN transfere as listas existentes a cada 15 minutos. Não emite novas listas.
