# WAF (vm-edge)

`owasp/modsecurity-crs:nginx-alpine` (nginx 1.30 + ModSecurity v3 + OWASP CRS 4) em modo de bloqueio, paranoia 1, limiar de anomalia 5, métodos `GET HEAD POST`.

- Cliente → WAF: TLS 1.3 em TCP 443 (DNAT da vm-fw), certificado `waf.lab.cc.internal` + `IP:192.168.122.10` com chave gerada na vm-edge; HSTS, `nosniff`, `X-Frame-Options: DENY`.
- WAF → API: HTTPS TLS 1.3 para `api.lab.cc.internal:8000`, com `proxy_ssl_verify on` contra a raiz do laboratório (profundidade 2) e verificação do nome.
- O IP do cliente chega à API em `X-Forwarded-For` e fica no registo de auditoria.

```bash
infra/waf/deploy.sh                 # certificado, contentor e teste a partir do host
python3 infra/waf/test-web.py       # 17 verificações de TLS, autenticação e operações Web
```

Nota: os pedidos por IP disparam a regra 920350 do CRS ("Host header is a numeric IP address", 3 pontos, só aviso). Com o nome `waf.lab.cc.internal` no `/etc/hosts` do cliente o aviso desaparece.
