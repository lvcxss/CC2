"""Regista uma conta Web do laboratório e apresenta a chave de inscrição TOTP."""
import getpass
import json
from pathlib import Path
import ssl
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

ca = Path(__file__).resolve().parents[2] / "docs/cc-lab-root-ca.crt"
email = input("Email da nova conta: ").strip()
password = getpass.getpass("Nova palavra-passe (12 a 128 caracteres): ")
if not 12 <= len(password) <= 128:
    sys.exit("A API exige uma palavra-passe com 12 a 128 caracteres.")
if getpass.getpass("Confirma a palavra-passe: ") != password:
    sys.exit("As palavras-passe são diferentes.")

request = Request("https://192.168.122.10/auth/register",
                  data=json.dumps({"email": email, "password": password}).encode(),
                  headers={"Content-Type": "application/json"})
try:
    with urlopen(request, context=ssl.create_default_context(cafile=str(ca)), timeout=15) as response:
        uri = json.load(response)["totp_uri"]
except HTTPError as error:
    if error.code == 409:
        sys.exit("Este email já está registado. Para uma nova inscrição usa outro email.")
    sys.exit(f"O registo falhou com HTTP {error.code}.")
except (OSError, URLError) as error:
    sys.exit(f"Falha ao contactar a API: {error}")

key = parse_qs(urlsplit(uri).query)["secret"][0]
print(f"Conta criada. No autenticador, adiciona CC Lab ({email}) como TOTP baseado no tempo.")
print(f"Chave de configuração: {key}")
