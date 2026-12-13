"""Check the expiry of a session issued to the operator's own lab account."""
import getpass
import json
import ssl
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

BASE = "https://192.168.122.10"
CA = Path(__file__).resolve().parents[2] / "docs/cc-lab-root-ca.crt"


def run():
    context = ssl.create_default_context(cafile=str(CA))
    print("Email da tua conta Web de laboratório: ", end="", file=sys.stderr, flush=True)
    email = input().strip()
    login = {"email": email, "password": getpass.getpass("Palavra-passe: "),
             "totp": getpass.getpass("TOTP atual: ")}
    request = Request(BASE + "/auth/login", data=json.dumps(login).encode(),
                      headers={"Content-Type": "application/json"})
    with urlopen(request, context=context, timeout=15) as response:
        session = json.load(response)
    lifetime = int(session["expires_in"])
    request = Request(BASE + "/me", headers={"Authorization": "Bearer " + session["access_token"]})

    for phase in ("controlo", "após expiração"):
        try:
            with urlopen(request, context=context, timeout=15) as response:
                status = response.status
                if phase == "controlo" and json.load(response).get("email", "").casefold() != email.strip().casefold():
                    sys.exit("Inconclusivo: o controlo não confirmou a conta.")
        except HTTPError as error:
            status = error.code
            if phase == "após expiração" and status == 401:
                detail = json.load(error).get("detail")
                if detail != "sessão inválida ou expirada":
                    sys.exit("Inconclusivo: a recusa não corresponde ao diagnóstico da API.")
        print(datetime.now(timezone.utc).isoformat(), phase, "GET /me HTTP", status, flush=True)
        if phase == "controlo":
            if status != 200:
                sys.exit("Controlo falhou.")
            print(f"Validade anunciada: {lifetime} s. A aguardar com o mesmo token.", flush=True)
            time.sleep(lifetime + 5)
        elif status != 401:
            sys.exit("Resultado diferente da recusa esperada (401).")


if __name__ == "__main__":
    try:
        run()
    except (OSError, URLError, ValueError, KeyError) as error:
        sys.exit(f"Ensaio incompleto: {error}")
