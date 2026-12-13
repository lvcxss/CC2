#!/bin/sh
# tls-verify do OpenVPN: $1 = profundidade na cadeia, $2 = sujeito.
# Consulta o OCSP para o certificado do cliente (profundidade 0). Falha fechada: se o
# responder não responder, a resposta não for verificável ou o estado não for "good",
# a ligação é recusada.
[ "$1" = 0 ] || exit 0
if [ -z "${peer_cert:-}" ] || [ ! -r "$peer_cert" ]; then
  echo "ocsp-verify: certificado do cliente não exportado" >&2
  exit 1
fi
out=$(/usr/bin/openssl ocsp -issuer /etc/openvpn/server/int.pem -cert "$peer_cert" \
  -CAfile /etc/openvpn/server/chain.pem -url http://ocsp.lab.cc.internal:8888 -timeout 15 2>&1)
verified=no; good=no
case $out in *"Response verify OK"*) verified=yes ;; esac
case $out in *": good"*) good=yes ;; esac
if [ $verified = yes ] && [ $good = yes ]; then
  echo "ocsp-verify: $2: good" >&2
  exit 0
fi
echo "ocsp-verify: recusado $2: $(echo "$out" | /usr/bin/tr '\n' ' ')" >&2
exit 1
