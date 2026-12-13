#!/usr/bin/env bash
# Orchestrates a temporary, source-restricted hostnossl test and restores pg_hba.conf.
# Usage: infra/db/run-postgres-benchmark.sh [ssh_config] [samples]
set -euo pipefail
cd "$(dirname "$0")/../.."
C=${1:-$HOME/.ssh/config}
SAMPLES=${2:-50}
BACKUP=/root/pg_hba.conf.cc2-benchmark.bak
PG_HBA=/etc/postgresql/17/main/pg_hba.conf
CSV=docs/evidencias/postgres-performance.csv
LOG=docs/evidencias/postgres-performance.txt
changed=0

ssh_vm() { ssh -F "$C" "$@"; }
restore_db() {
  if [ "$changed" -eq 1 ]; then
    echo "== A repor pg_hba.conf na vm-db"
    ssh_vm vm-db "sudo -n bash -s" <<REMOTE
set -euo pipefail
if [ -f '$BACKUP' ]; then
  cp -a '$BACKUP' '$PG_HBA'
  pg_ctlcluster 17 main reload
  rm -f '$BACKUP'
else
  echo 'Cópia de segurança não encontrada; não havia ficheiro a repor.'
fi
REMOTE
    changed=0
  fi
}
trap 'restore_db || echo "ERRO: restaura manualmente $BACKUP em vm-db" >&2' EXIT
trap 'restore_db || echo "ERRO: restaura manualmente $BACKUP em vm-db" >&2; exit 130' INT TERM

if ! [[ "$SAMPLES" =~ ^[0-9]+$ ]] || [ "$SAMPLES" -lt 10 ]; then
  echo "Usa pelo menos 10 amostras por cenário (recomendado: 50)." >&2
  exit 2
fi

mkdir -p docs/evidencias

echo "== 1. Verificação inicial: sem TLS deve ser recusado"
if ssh_vm vm-core 'PGSSLMODE=disable psql -X -Atqc "select 1" -h db.lab.cc.internal -p 5432 -U cc_app -d cc' >/tmp/cc2-no-tls-before.txt 2>&1; then
  echo "FALHA: ligação sem TLS já está a ser aceite antes do ensaio." >&2
  cat /tmp/cc2-no-tls-before.txt >&2
  exit 1
else
  echo "[OK] ligação sem TLS recusada antes do ensaio"
fi

if ssh_vm vm-db "sudo -n test ! -e '$BACKUP'"; then :; else
  echo "Existe uma cópia de segurança anterior ($BACKUP); verifica-a antes de continuar." >&2
  exit 1
fi

echo "== 2. Cópia de segurança e regra temporária limitada a vm-core/cc_app"
changed=1
ssh_vm vm-db "sudo -n bash -s" <<REMOTE
set -euo pipefail
cp -a '$PG_HBA' '$BACKUP'
python3 - '$PG_HBA' <<'PY'
from pathlib import Path
import re, sys
p = Path(sys.argv[1])
text = p.read_text()
rule = 'hostnossl cc cc_app 172.28.20.10/32 scram-sha-256'
if rule in text:
    raise SystemExit('A regra temporária já existe; abortar para evitar duplicação.')
pattern = re.compile(r'^(hostnossl\s+all\s+all\s+0\.0\.0\.0/0\s+reject\s*)$', re.M)
if not pattern.search(text):
    raise SystemExit('Não foi encontrada a regra hostnossl global esperada; nenhum ajuste aplicado.')
text = pattern.sub(lambda match: rule + "\n" + match.group(1), text, count=1)
p.write_text(text)
PY
pg_ctlcluster 17 main reload
REMOTE

# Confirm both connection modes work before starting the timer.
echo "== 3. Validação da regra temporária"
ssh_vm vm-core 'PGSSLMODE=verify-full psql -X -Atqc "select ssl from pg_stat_ssl where pid=pg_backend_pid()" -h db.lab.cc.internal -p 5432 -U cc_app -d cc'
ssh_vm vm-core 'PGSSLMODE=disable psql -X -Atqc "select ssl from pg_stat_ssl where pid=pg_backend_pid()" -h db.lab.cc.internal -p 5432 -U cc_app -d cc'

echo "== 4. Benchmark: $SAMPLES ligações novas por cenário"
scp -F "$C" infra/db/bench-postgres-tls.py vm-core:/tmp/cc2-bench-postgres-tls.py
set -o pipefail
ssh_vm vm-core "python3 /tmp/cc2-bench-postgres-tls.py --samples '$SAMPLES' --output /tmp/postgres-performance.csv" | tee "$LOG"
scp -F "$C" vm-core:/tmp/postgres-performance.csv "$CSV"

restore_db

echo "== 5. Verificação final: TLS continua aceite e plaintext voltou a ser recusado"
ssh_vm vm-core 'PGSSLMODE=verify-full psql -X -Atqc "select ssl::text || chr(124) || version from pg_stat_ssl where pid=pg_backend_pid()" -h db.lab.cc.internal -p 5432 -U cc_app -d cc'
if ssh_vm vm-core 'PGSSLMODE=disable psql -X -Atqc "select 1" -h db.lab.cc.internal -p 5432 -U cc_app -d cc' > /tmp/cc2-no-tls-after.txt 2>&1; then
  echo "FALHA: ligação sem TLS continua a ser aceite após restaurar a política." >&2
  cat /tmp/cc2-no-tls-after.txt >&2
  exit 1
else
  echo "[OK] ligação sem TLS recusada após restaurar a política" | tee -a "$LOG"
fi

echo "Evidências: $CSV e $LOG"
