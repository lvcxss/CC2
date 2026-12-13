#!/usr/bin/env python3
"""HMAC-SHA-256 integrity checker for the CC lab configuration files.

The HMAC key can be read from a file or from stdin (use --key -). Using stdin
allows the administration workstation to retain the key and pass it over SSH
without storing it on the target VM.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import stat
import sys
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any

VERSION = 1
DOMAIN_FILE = b"CC-LAB-CONFIG-FILE-v1\0"
DOMAIN_MANIFEST = b"CC-LAB-MANIFEST-v1\0"
DOMAIN_BASELINE = b"CC-LAB-BASELINE-v1\0"


class IntegrityError(Exception):
    pass


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def read_key(key_arg: str) -> bytes:
    if key_arg == "-":
        key = sys.stdin.buffer.read(4097)
        if len(key) > 4096:
            raise IntegrityError("a chave recebida por stdin é demasiado grande")
    else:
        key_path = Path(key_arg)
        if key_path.is_symlink() or not key_path.is_file():
            raise IntegrityError(f"ficheiro de chave inválido: {key_path}")
        mode = stat.S_IMODE(key_path.stat().st_mode)
        if mode & 0o077:
            raise IntegrityError(f"permissões inseguras na chave {key_path}: {mode:04o}; usar chmod 0600")
        key = key_path.read_bytes()
    if len(key) < 32:
        raise IntegrityError("a chave HMAC tem de ter pelo menos 32 bytes (256 bits)")
    return key


def load_manifest(manifest_path: Path) -> tuple[bytes, list[str]]:
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise IntegrityError(f"manifesto inexistente ou inválido: {manifest_path}")
    raw = manifest_path.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IntegrityError("o manifesto não está codificado em UTF-8") from exc

    entries: list[str] = []
    seen: set[str] = set()
    for number, line in enumerate(text.splitlines(), start=1):
        value = line.split("#", 1)[0].strip()
        if not value:
            continue
        p = PurePosixPath(value)
        if p.is_absolute() or value in {".", ".."} or ".." in p.parts:
            raise IntegrityError(f"caminho não permitido no manifesto, linha {number}: {value}")
        normal = str(p)
        if normal in seen:
            raise IntegrityError(f"caminho repetido no manifesto, linha {number}: {normal}")
        seen.add(normal)
        entries.append(normal)
    if not entries:
        raise IntegrityError("o manifesto não contém ficheiros")
    return raw, entries


def file_hmac(key: bytes, root: Path, relative_path: str) -> str:
    target = root / relative_path
    try:
        before = target.lstat()
    except FileNotFoundError as exc:
        raise IntegrityError(f"ficheiro em falta: {target}") from exc
    if stat.S_ISLNK(before.st_mode):
        raise IntegrityError(f"não são aceites links simbólicos: {target}")
    if not stat.S_ISREG(before.st_mode):
        raise IntegrityError(f"não é um ficheiro regular: {target}")

    mac = hmac.new(key, digestmod=hashlib.sha256)
    mac.update(DOMAIN_FILE)
    mac.update(relative_path.encode("utf-8"))
    mac.update(b"\0")
    with target.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            mac.update(chunk)
    after = target.lstat()
    if (before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
        raise IntegrityError(f"o ficheiro mudou durante a verificação: {target}")
    return mac.hexdigest()


def manifest_mac(key: bytes, raw_manifest: bytes) -> str:
    return hmac.new(key, DOMAIN_MANIFEST + raw_manifest, hashlib.sha256).hexdigest()


def baseline_signature(key: bytes, payload: dict[str, Any]) -> str:
    return hmac.new(key, DOMAIN_BASELINE + canonical_json(payload), hashlib.sha256).hexdigest()


def collect(key: bytes, root: Path, manifest_path: Path, reason: str) -> dict[str, Any]:
    raw_manifest, entries = load_manifest(manifest_path)
    hashes: dict[str, str] = {}
    failures: list[str] = []
    for relative in entries:
        try:
            hashes[relative] = file_hmac(key, root, relative)
        except IntegrityError as exc:
            failures.append(str(exc))
    if failures:
        raise IntegrityError("\n".join(failures))
    payload: dict[str, Any] = {
        "version": VERSION,
        "created_utc": utc_now(),
        "reason": reason,
        "manifest_hmac": manifest_mac(key, raw_manifest),
        "files": dict(sorted(hashes.items())),
    }
    return payload


def write_baseline(path: Path, key: bytes, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    document = dict(payload)
    document["signature"] = baseline_signature(key, payload)
    encoded = json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8") + b"\n"

    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
        os.chmod(path, 0o600)
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
        raise


def read_and_authenticate_baseline(path: Path, key: bytes) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise IntegrityError(f"baseline em falta ou inválida: {path}")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise IntegrityError(f"não foi possível ler a baseline: {exc}") from exc
    if not isinstance(document, dict) or document.get("version") != VERSION:
        raise IntegrityError("formato ou versão da baseline não suportado")
    signature = document.get("signature")
    payload = {k: v for k, v in document.items() if k != "signature"}
    expected = baseline_signature(key, payload)
    if not isinstance(signature, str) or not hmac.compare_digest(signature, expected):
        raise IntegrityError("assinatura HMAC da baseline inválida; a baseline pode ter sido alterada")
    if not isinstance(payload.get("files"), dict):
        raise IntegrityError("estrutura de ficheiros inválida na baseline")
    return payload


def verify(key: bytes, root: Path, manifest_path: Path, baseline_path: Path) -> bool:
    baseline = read_and_authenticate_baseline(baseline_path, key)
    raw_manifest, entries = load_manifest(manifest_path)
    current_manifest_mac = manifest_mac(key, raw_manifest)
    if not hmac.compare_digest(str(baseline.get("manifest_hmac", "")), current_manifest_mac):
        raise IntegrityError("o manifesto mudou desde a criação da baseline; revisão administrativa necessária")

    expected_files: dict[str, str] = baseline["files"]
    current_set = set(entries)
    expected_set = set(expected_files)
    if current_set != expected_set:
        missing_from_manifest = sorted(expected_set - current_set)
        added_to_manifest = sorted(current_set - expected_set)
        raise IntegrityError(
            "o conjunto de ficheiros do manifesto difere da baseline; "
            f"removidos={missing_from_manifest}, adicionados={added_to_manifest}"
        )

    changed = 0
    for relative in entries:
        try:
            current = file_hmac(key, root, relative)
        except IntegrityError as exc:
            print(f"[FALHA] {relative}: {exc}")
            changed += 1
            continue
        if hmac.compare_digest(current, expected_files[relative]):
            print(f"[OK]     {relative}")
        else:
            print(f"[ALTERADO] {relative}")
            changed += 1
    if changed:
        print(f"\nResultado: FALHA — {changed} ficheiro(s) diferente(s) ou em falta.")
        return False
    print(f"\nResultado: OK — {len(entries)} ficheiro(s) íntegro(s).")
    print(f"Baseline criada: {baseline.get('created_utc', 'desconhecida')} | Motivo: {baseline.get('reason', '-')}")
    return True


def command_init(args: argparse.Namespace) -> int:
    key = read_key(args.key)
    baseline = Path(args.baseline)
    if baseline.exists() or baseline.is_symlink():
        raise IntegrityError(f"já existe uma baseline em {baseline}; usa update apenas após revisão")
    payload = collect(key, Path(args.root), Path(args.manifest), args.reason)
    write_baseline(baseline, key, payload)
    print(f"Baseline inicial criada: {baseline}")
    print(f"Ficheiros protegidos: {len(payload['files'])}")
    print(f"Motivo: {args.reason}")
    return 0


def command_verify(args: argparse.Namespace) -> int:
    key = read_key(args.key)
    return 0 if verify(key, Path(args.root), Path(args.manifest), Path(args.baseline)) else 1


def command_update(args: argparse.Namespace) -> int:
    key = read_key(args.key)
    baseline = Path(args.baseline)
    # Exigir baseline válida antes de a substituir evita usar update como init disfarçado.
    read_and_authenticate_baseline(baseline, key)
    if not args.yes:
        answer = input("Confirma que as alterações foram revistas e são autorizadas? Escreve UPDATE: ")
        if answer != "UPDATE":
            print("Atualização cancelada.")
            return 2
    payload = collect(key, Path(args.root), Path(args.manifest), args.reason)
    write_baseline(baseline, key, payload)
    print(f"Baseline atualizada: {baseline}")
    print(f"Ficheiros protegidos: {len(payload['files'])}")
    print(f"Motivo: {args.reason}")
    return 0


def self_test() -> int:
    import tempfile

    with tempfile.TemporaryDirectory(prefix="cc-integrity-test-") as temp:
        root = Path(temp)
        (root / "etc").mkdir()
        (root / "etc/example.conf").write_text("mode=secure\n", encoding="utf-8")
        manifest = root / "manifest.txt"
        manifest.write_text("etc/example.conf\n", encoding="utf-8")
        baseline = root / "state/baseline.json"
        key = secrets.token_bytes(32)

        payload = collect(key, root, manifest, "self-test baseline")
        write_baseline(baseline, key, payload)
        print("[OK] criação de baseline")
        assert verify(key, root, manifest, baseline)
        print("[OK] verificação sem alterações")

        (root / "etc/example.conf").write_text("mode=weakened\n", encoding="utf-8")
        assert not verify(key, root, manifest, baseline)
        print("[OK] deteção de alteração")

        (root / "etc/example.conf").write_text("mode=secure\n", encoding="utf-8")
        assert verify(key, root, manifest, baseline)
        print("[OK] deteção revertida após restauro do original")

        (root / "etc/example.conf").write_text("mode=approved-change\n", encoding="utf-8")
        payload = collect(key, root, manifest, "self-test atualização autorizada")
        write_baseline(baseline, key, payload)
        assert verify(key, root, manifest, baseline)
        print("[OK] atualização controlada da baseline")

        doc = json.loads(baseline.read_text(encoding="utf-8"))
        doc["reason"] = "tampered"
        baseline.write_text(json.dumps(doc), encoding="utf-8")
        try:
            read_and_authenticate_baseline(baseline, key)
        except IntegrityError:
            print("[OK] deteção de baseline adulterada")
        else:
            raise AssertionError("baseline adulterada não foi detetada")

    print("\nSelf-test concluído com sucesso.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Verifica integridade de configurações com HMAC-SHA-256.")
    sub = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--key", required=True, help="ficheiro de chave ou '-' para ler a chave de stdin")
    common.add_argument("--manifest", required=True, help="manifesto de caminhos relativos à raiz")
    common.add_argument("--baseline", required=True, help="ficheiro JSON de referência, protegido por HMAC")
    common.add_argument("--root", default="/", help="raiz dos caminhos (por omissão: /)")

    init = sub.add_parser("init", parents=[common], help="cria a baseline inicial")
    init.add_argument("--reason", default="baseline inicial após instalação")
    verify_parser = sub.add_parser("verify", parents=[common], help="compara os ficheiros com a baseline")
    update = sub.add_parser("update", parents=[common], help="atualiza a baseline após alterações autorizadas")
    update.add_argument("--reason", required=True, help="justificação da alteração aprovada")
    update.add_argument("--yes", action="store_true", help="não pedir confirmação interativa")
    sub.add_parser("self-test", help="executa testes internos sem tocar no sistema")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "self-test":
        return self_test()
    try:
        if args.command == "init":
            return command_init(args)
        if args.command == "verify":
            return command_verify(args)
        if args.command == "update":
            return command_update(args)
    except (IntegrityError, OSError, ValueError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 2
    parser.error("comando desconhecido")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
