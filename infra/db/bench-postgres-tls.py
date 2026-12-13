#!/usr/bin/env python3
"""Measure fresh PostgreSQL connection time with TLS and without TLS.

Run on vm-core after temporarily permitting one hostnossl rule for cc_app.
The script does not change PostgreSQL configuration. It checks pg_stat_ssl on
each connection and writes one CSV row per measurement.
"""

from __future__ import annotations

import argparse
import csv
import os
import random
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

QUERY = "SELECT ssl::text || '|' || COALESCE(version, '') || '|' || COALESCE(cipher, '') FROM pg_stat_ssl WHERE pid = pg_backend_pid();"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=50, help="número de medições por cenário (por omissão: 50)")
    parser.add_argument("--warmup", type=int, default=5, help="ligações descartadas por cenário (por omissão: 5)")
    parser.add_argument("--host", default=os.environ.get("PGHOST", "db.lab.cc.internal"))
    parser.add_argument("--port", default=os.environ.get("PGPORT", "5432"))
    parser.add_argument("--database", default=os.environ.get("PGDATABASE", "cc"))
    parser.add_argument("--user", default=os.environ.get("PGUSER", "cc_app"))
    parser.add_argument("--root-cert", default=os.environ.get("PGSSLROOTCERT", str(Path.home() / ".postgresql/root.crt")))
    parser.add_argument("--output", default="postgres-tls-benchmark.csv")
    args = parser.parse_args()

    if args.samples < 10:
        parser.error("usa pelo menos 10 medições por cenário; recomendado: 50 ou 100")
    if not shutil.which("psql"):
        print("ERRO: psql não está instalado.", file=sys.stderr)
        return 2
    root_cert = Path(args.root_cert)
    if not root_cert.is_file():
        print(f"ERRO: certificado raiz não encontrado: {root_cert}", file=sys.stderr)
        return 2

    base_env = os.environ.copy()
    base_env.update({
        "PGHOST": args.host,
        "PGPORT": str(args.port),
        "PGDATABASE": args.database,
        "PGUSER": args.user,
        "PGSSLROOTCERT": str(root_cert),
        "PGCONNECT_TIMEOUT": "5",
        "PGAPPNAME": "cc-postgres-performance-test",
    })

    def one_connection(mode: str) -> tuple[float, str]:
        env = base_env.copy()
        env["PGSSLMODE"] = "verify-full" if mode == "TLS" else "disable"
        start = time.perf_counter_ns()
        result = subprocess.run(
            ["psql", "-X", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-c", QUERY],
            env=env, text=True, capture_output=True, timeout=15,
        )
        elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip().splitlines()
            raise RuntimeError(f"ligação {mode} falhou: {' | '.join(detail[:3])}")
        observed = result.stdout.strip()
        parts = observed.split("|")
        if len(parts) != 3:
            raise RuntimeError(f"resposta inesperada de pg_stat_ssl: {observed!r}")
        ssl_flag, version, cipher = parts
        # PostgreSQL prints boolean::text as "true"/"false" (not psql's
        # abbreviated display values "t"/"f").
        expected_ssl = "true" if mode == "TLS" else "false"
        if ssl_flag != expected_ssl:
            raise RuntimeError(f"cenário {mode}: pg_stat_ssl indicou ssl={ssl_flag!r}, esperado {expected_ssl!r}")
        if mode == "TLS" and version != "TLSv1.3":
            raise RuntimeError(f"cenário TLS negociou {version!r}, esperado TLSv1.3")
        return elapsed_ms, observed

    print(f"Cliente: {args.host}:{args.port}/{args.database}, utilizador {args.user}")
    print(f"Amostras: {args.samples} por cenário; warm-up: {args.warmup} por cenário")
    print("Autenticação: a mesma conta SCRAM; o ficheiro .pgpass não é mostrado.")

    try:
        for mode in ("TLS", "PLAINTEXT"):
            for _ in range(args.warmup):
                one_connection(mode)

        rows: list[dict[str, str | int | float]] = []
        for sample in range(1, args.samples + 1):
            order = ("TLS", "PLAINTEXT") if sample % 2 else ("PLAINTEXT", "TLS")
            for mode in order:
                elapsed_ms, observed = one_connection(mode)
                rows.append({
                    "sample": sample,
                    "mode": mode,
                    "elapsed_ms": f"{elapsed_ms:.3f}",
                    "pg_stat_ssl": observed,
                })
                print(f"{sample:03d} {mode:9s} {elapsed_ms:9.3f} ms  {observed}")
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        print("Confirma a regra temporária hostnossl e a autenticação .pgpass.", file=sys.stderr)
        return 1

    output = Path(args.output)
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["sample", "mode", "elapsed_ms", "pg_stat_ssl"])
        writer.writeheader()
        writer.writerows(rows)

    tls = [float(row["elapsed_ms"]) for row in rows if row["mode"] == "TLS"]
    plain = [float(row["elapsed_ms"]) for row in rows if row["mode"] == "PLAINTEXT"]
    median_tls = statistics.median(tls)
    median_plain = statistics.median(plain)
    difference = median_tls - median_plain
    percentage = (difference / median_plain * 100) if median_plain else float("nan")

    print("\n=== Resumo ===")
    print(f"Mediana TLS 1.3:       {median_tls:.3f} ms")
    print(f"Mediana sem TLS:       {median_plain:.3f} ms")
    print(f"Diferença absoluta:    {difference:+.3f} ms")
    print(f"Diferença percentual:  {percentage:+.2f}% (face ao cenário sem TLS)")
    print(f"CSV: {output.resolve()}")
    print("Nota: cada medição inclui arranque do cliente psql, ligação, autenticação e SELECT de confirmação.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
