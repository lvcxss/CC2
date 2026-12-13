#!/bin/sh
# Atualiza as CRL (CA emissora e raiz) a partir do ponto de distribuição (CDP) e só as
# instala se as assinaturas forem válidas. O OpenVPN relê o ficheiro quando este muda.
set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
for ca in int root; do
  curl -fsS --max-time 10 "http://ca.lab.cc.internal/$ca.crl" | openssl crl -inform DER -out "$dir/$ca.pem"
  openssl crl -in "$dir/$ca.pem" -noout -CAfile /etc/openvpn/server/chain.pem 2>&1 | grep -q 'verify OK'
done
cat "$dir/int.pem" "$dir/root.pem" > "$dir/crl.pem"
install -m 0644 "$dir/crl.pem" /etc/openvpn/server/crl.pem
echo "CRL atualizadas: emissora $(openssl crl -in "$dir/int.pem" -noout -lastupdate | cut -d= -f2), raiz $(openssl crl -in "$dir/root.pem" -noout -lastupdate | cut -d= -f2)"
