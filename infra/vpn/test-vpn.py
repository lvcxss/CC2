#!/usr/bin/env python3
"""Testes da VPN a partir do host (road warrior num contentor com o cliente OpenVPN).

    python3 infra/vpn/test-vpn.py [ssh_config]

Requer: imagem cc-vpn-client (docker build -t cc-vpn-client infra/vpn/client) e os
ficheiros de infra/vpn/deploy.sh em secrets/vpn/. Muda um fator de cada vez. Os segredos
(palavras-passe, TOTP, chaves) só são usados aqui e nunca são escritos na saída.
Demora alguns minutos: cada tentativa espera por um novo código TOTP (sem reutilização e
no máximo 3 tentativas por 30 s, como configurado no pam_google_authenticator).
"""

import base64
import hashlib
import hmac
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SEC = os.path.join(REPO, "secrets", "vpn")
SSH = ["ssh", "-F", sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/.ssh/config"), "-n"]
IMAGE = "cc-vpn-client"
results = []
workdirs = {}


def sh(*cmd, check=False):
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def ssh(host, cmd):
    return sh(*SSH, host, cmd, check=True).stdout


def read(path):
    with open(path) as f:
        return f.read().strip()


def totp(user, step):
    secret = read(os.path.join(SEC, f"{user}.totp"))
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    d = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = d[-1] & 0x0F
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


# Começa num passo novo: um código usado antes deste teste não pode ser reutilizado
last_step = {u: int(time.time()) // 30 for u in ("aluno", "bob")}


def fresh_step(user):
    """Espera por um passo TOTP ainda não usado por este utilizador."""
    while int(time.time()) // 30 <= last_step.get(user, 0):
        time.sleep(1)
    step = int(time.time()) // 30
    if 30 - time.time() % 30 < 4:  # evita códigos prestes a expirar
        time.sleep(30 - time.time() % 30 + 0.5)
        step = int(time.time()) // 30
    last_step[user] = step
    return step


def check(desc, expected, got, lines=()):
    ok = got == expected
    results.append(ok)
    print(f"\n[{'OK' if ok else 'FALHA'}] {desc}\n    esperado {expected}, obtido {got}")
    for line in lines:
        print(f"    > {line}")


def server_log(since, patterns):
    out = ssh("vm-edge", f"sudo journalctl -u openvpn-server@server --since @{int(since)} -o cat --no-pager")
    return [l.strip() for l in out.splitlines() if any(p in l for p in patterns)]


def connect(device, user, password_mode="ok", totp_mode="ok", extra=(), drop_tls_crypt=False, keep=False, wait=25):
    """Liga o cliente; devolve (resultado, linhas relevantes do cliente, nome do contentor, início)."""
    work = tempfile.mkdtemp(prefix="vpn-")
    os.chmod(work, 0o700)
    for f in ("client.conf", "client.crt", "client.key", "chain.pem", "tc.key"):
        shutil.copy(os.path.join(SEC, "clients", device, f), work)
    if drop_tls_crypt:
        conf = os.path.join(work, "client.conf")
        lines = [l for l in open(conf) if not l.startswith("tls-crypt")]
        open(conf, "w").writelines(lines)
    step = fresh_step(user)
    password = read(os.path.join(SEC, f"{user}.pass"))
    if password_mode == "wrong":
        password = password[:-1] + ("x" if password[-1] != "x" else "y")
    code = {"ok": totp(user, step), "wrong": totp(user, step + 9), "missing": ""}[totp_mode]
    with open(os.path.join(work, "creds"), "w") as f:
        f.write(f"{user}\n{password}{code}\n")
    os.chmod(os.path.join(work, "creds"), 0o600)
    name = f"vpn-test-{os.getpid()}-{int(time.time())}"
    start = time.time()
    # Rede do host: o portátil é o road warrior (a libvirt rejeita tráfego encaminhado de
    # outras bridges, como a docker0). A interface ccvpn0 desaparece ao remover o contentor.
    sh("docker", "run", "-d", "--name", name, "--network", "host", "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun",
       "-v", f"{work}:/vpn:ro,Z", IMAGE, "--config", "client.conf", "--auth-user-pass", "creds",
       "--hand-window", "20", "--dev", "ccvpn0", "--dev-type", "tun", *extra, check=True)
    outcome, log = "RECUSADO", ""
    while time.time() - start < wait:
        log = sh("docker", "logs", name).stdout + sh("docker", "logs", name).stderr
        if "Initialization Sequence Completed" in log:
            outcome = "LIGADO"
            break
        if "AUTH_FAILED" in log or "Exiting due to fatal error" in log:
            break
        time.sleep(1)
    log = sh("docker", "logs", name).stdout
    keys = ("Initialization Sequence Completed", "AUTH_FAILED", "Control Channel", "Data Channel",
            "VERIFY OK", "VERIFY ERROR", "TLS Error", "TLS handshake failed", "PUSH_REPLY", "TLS key negotiation")
    lines = [l.split(" ", 2)[-1][:170] for l in log.splitlines() if any(k in l for k in keys)]
    if not keep or outcome != "LIGADO":
        sh("docker", "rm", "-f", name)
        name = None
        shutil.rmtree(work, ignore_errors=True)
    else:
        workdirs[name] = work  # o contentor usa /vpn como diretório de trabalho
    return outcome, lines, name, start


def stop(name):
    sh("docker", "rm", "-f", name)
    shutil.rmtree(workdirs.pop(name, ""), ignore_errors=True)


def exec_in(name, cmd):
    r = sh("docker", "exec", name, "sh", "-c", cmd)
    return (r.stdout + r.stderr).strip()


# Confirmar o estado de partida antes de alterar serviços ou consumir códigos TOTP.
for device in ("aluno-portatil", "aluno-perdido"):
    local_cert = os.path.join(SEC, "clients", device, "client.crt")
    local_fingerprint = sh(
        "openssl", "x509", "-in", local_cert, "-noout", "-fingerprint", "-sha256", check=True,
    ).stdout.strip()
    remote = sh(*SSH, "vm-pki",
                f"timeout 20 sudo -n pki verify {device} && sudo -n openssl x509 "
                f"-in /srv/pki/issued/{device}/cert.pem -noout -fingerprint -sha256")
    remote_fingerprint = remote.stdout.strip().splitlines()[-1:]
    if remote.returncode != 0 or remote_fingerprint != [local_fingerprint]:
        print(remote.stdout, end="")
        print(remote.stderr, end="", file=sys.stderr)
        raise SystemExit(
            f"Preparação necessária para {device}: confirmar certificado ativo e cópia local. "
            "Para aluno-perdido, seguir a secção VPN de docs/validacao.md."
        )

print(f"# Testes da VPN (cliente no host -> 192.168.122.10:1194/udp) — {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")
ssh("vm-edge", "sudo /usr/local/sbin/crl-update >/dev/null")

print("\n## 1. Certificado válido + palavra-passe + TOTP (renegociação forçada a cada 40 s)")
outcome, lines, name, start = connect("aluno-portatil", "aluno", extra=("--reneg-sec", "40"), keep=True)
check("Ligação com os três fatores corretos", "LIGADO", outcome, lines)
if name:
    print("\n    Servidor (vm-edge):")
    for l in server_log(start, ("Control Channel", "Data Channel", "ocsp-verify", "PAM", "peer info", "MULTI_sva", "TLS: Username")):
        print(f"    | {l}")
    print("\n    Conectividade a partir do cliente (política da vm-fw para a pool VPN):")
    print("    $ ip -br addr show ccvpn0  ->  " + exec_in(name, "ip -br addr show ccvpn0"))
    print("    $ ip route | grep ccvpn0   ->  " + " | ".join(exec_in(name, "ip route | grep ccvpn0").splitlines()))
    probes = [
        ("ping -c2 -W2 10.8.0.1", "ping ao servidor VPN", True),
        ("ping -c2 -W2 172.28.20.10", "ping à vm-core", True),
        ("nc -z -w3 172.28.20.10 22", "SSH na vm-core (administração)", True),
        ("nc -z -w3 172.28.20.10 8000", "API diretamente (só o WAF pode)", False),
        ("nc -z -w3 172.28.30.10 5432", "PostgreSQL (só a API pode)", False),
        ("nc -z -w3 172.28.40.10 8888", "OCSP (só serviços)", False),
    ]
    for cmd, desc, allowed in probes:
        r = sh("docker", "exec", name, "sh", "-c", cmd + " >/dev/null 2>&1").returncode == 0
        check(f"VPN -> {desc}", "PERMITIDO" if allowed else "BLOQUEADO", "PERMITIDO" if r else "BLOQUEADO")

    print("\n    Captura na interface externa da vm-fw durante um ping pela VPN (conteúdo cifrado):")
    cap = subprocess.Popen(SSH + ["vm-fw", "sudo timeout 10 /usr/bin/tcpdump -ni wan -c 4 -X udp port 1194 2>/dev/null"],
                           stdout=subprocess.PIPE, text=True)
    time.sleep(2)
    exec_in(name, "ping -c3 -p 434c41524f2d5345435245544f 172.28.20.10")  # padrão "CLARO-SECRETO" em ASCII
    capture = cap.communicate()[0]
    for l in capture.splitlines()[:12]:
        print(f"    | {l[:110]}")
    check("O padrão em claro do ping não aparece na captura", False, "CLARO-SECRETO" in capture.replace("\n", ""))

    print("\n    Renegociação com TOTP ativo (código não reutilizável): esperar 95 s com tráfego…")
    t0 = time.time()
    lost = 0
    while time.time() - t0 < 95:
        if sh("docker", "exec", name, "ping", "-c1", "-W2", "10.8.0.1").returncode != 0:
            lost += 1
        time.sleep(5)
    clog = sh("docker", "logs", name).stdout
    resets = clog.count("TLS: soft reset")
    srv = server_log(t0, ("soft reset", "auth-token", "Data Channel", "Control Channel", "AUTH_FAILED"))
    for l in srv[:8]:
        print(f"    | {l}")
    check(f"Sessão sobrevive a renegociações ({resets} no cliente, {lost} pings perdidos)", True,
          resets >= 2 and lost == 0 and not any("AUTH_FAILED" in l for l in srv))
    stop(name)

print("\n## 2. Um fator errado de cada vez (certificado válido aluno-portatil)")
for desc, kw in [
    ("Palavra-passe errada, TOTP correto", {"password_mode": "wrong"}),
    ("Palavra-passe correta, TOTP errado", {"totp_mode": "wrong"}),
    ("Palavra-passe correta, sem TOTP", {"totp_mode": "missing"}),
]:
    outcome, lines, _, start = connect("aluno-portatil", "aluno", **kw)
    check(desc, "RECUSADO", outcome, lines[-2:] + server_log(start, ("PAM", "AUTH_FAILED", "authentication failed"))[:3])

outcome, lines, _, start = connect("aluno-portatil", "bob")
check("Credenciais corretas de bob com o certificado de aluno", "RECUSADO", outcome,
      lines[-1:] + server_log(start, ("client-connect",)))

outcome, lines, _, start = connect("aluno-portatil", "aluno", drop_tls_crypt=True, wait=30)
check("Cliente sem a chave tls-crypt (o servidor não responde)", "RECUSADO", outcome, lines[-2:])

print("\n## 3. Estado do certificado: OCSP indisponível e certificado revogado")
ssh("vm-pki", "sudo docker stop pki-ocsp-1 >/dev/null")
try:
    outcome, lines, _, start = connect("aluno-portatil", "aluno")
finally:
    ssh("vm-pki", "sudo docker start pki-ocsp-1 >/dev/null")
check("Responder OCSP parado: a ligação é recusada (falha fechada)", "RECUSADO", outcome,
      server_log(start, ("ocsp-verify", "TLS_ERROR", "VERIFY")))

# `docker start` só confirma que o container foi criado; o OpenSSL responder e o
# proxy nginx ainda podem demorar a aceitar uma consulta OCSP. Aguarda uma resposta
# verificável antes do teste seguinte, que espera que o certificado ainda esteja válido.
for _ in range(30):
    ready = sh(*SSH, "vm-pki", "sudo -n pki verify aluno-portatil")
    if ready.returncode == 0:
        break
    time.sleep(1)
else:
    raise SystemExit("OCSP não ficou pronto após reiniciar o container")

# Manter a CRL estável enquanto se verifica a recusa pelo OCSP.
timer_was_active = sh(*SSH, "vm-edge", "systemctl is-active --quiet crl-update.timer").returncode == 0
try:
    if timer_was_active:
        ssh("vm-edge", "sudo -n systemctl stop crl-update.timer")
    ssh("vm-edge", "timeout 30 bash -c 'while systemctl is-active --quiet crl-update.service; do sleep 1; done'")
    outcome, lines, _, _ = connect("aluno-perdido", "aluno")
    check("Dispositivo aluno-perdido antes da revogação", "LIGADO", outcome, lines[-1:])
    if outcome != "LIGADO":
        raise SystemExit("Ensaio de revogação incompleto: o controlo positivo não ligou.")

    print("    $ sudo pki revoke aluno-perdido keyCompromise (CRL local ainda anterior)")
    ssh("vm-pki", "sudo pki revoke aluno-perdido keyCompromise >/dev/null")
    outcome, lines, _, start = connect("aluno-perdido", "aluno")
    rejection = server_log(start, ("ocsp-verify", "VERIFY"))
    ocsp_revoked = any("ocsp-verify:" in line and "revoked" in line for line in rejection)
    check("Certificado revogado, CRL local desatualizada: recusado pelo OCSP", True,
          outcome == "RECUSADO" and ocsp_revoked, rejection)

    print("    $ sudo crl-update (vm-edge) -> " + ssh("vm-edge", "sudo /usr/local/sbin/crl-update").strip())
    outcome, lines, _, start = connect("aluno-perdido", "aluno")
    rejection = server_log(start, ("VERIFY", "CRL", "ocsp-verify"))
    crl_revoked = any("VERIFY ERROR:" in line and "certificate revoked" in line for line in rejection)
    check("Certificado revogado, CRL atualizada: recusado já na verificação da CRL", True,
          outcome == "RECUSADO" and crl_revoked, rejection)
finally:
    if timer_was_active:
        ssh("vm-edge", "sudo -n systemctl start crl-update.timer")

print(f"\nResultado: {sum(results)}/{len(results)} testes conforme esperado")
sys.exit(0 if all(results) else 1)
