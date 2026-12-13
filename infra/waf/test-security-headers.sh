#!/usr/bin/env bash
# Verifica os cabeçalhos configurados em infra/waf/security-headers.conf.
set -euo pipefail
cd "$(dirname "$0")/../.."
CA=${1:-docs/cc-lab-root-ca.crt}
URL=${2:-https://192.168.122.10/health}
headers=$(mktemp)
trap 'rm -f "$headers"' EXIT
curl --fail --silent --show-error --cacert "$CA" -D "$headers" -o /dev/null "$URL"
check() {
  local name=$1
  if grep -Eiq "^${name}:" "$headers"; then
    printf '[OK] %s\n' "$name"
  else
    printf '[FALHA] cabeçalho em falta: %s\n' "$name" >&2
    return 1
  fi
}
check 'Strict-Transport-Security'
check 'X-Content-Type-Options'
check 'X-Frame-Options'
check 'Referrer-Policy'
echo 'Todos os cabeçalhos esperados foram encontrados.'
