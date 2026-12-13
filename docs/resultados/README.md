# Evidências públicas

Resultados do laboratório descrito na secção 6 do relatório. A tabela resume os registos das execuções de 2 e 12 de dezembro de 2026. **F**, **D**, **W**, **V** e **P** correspondem aos identificadores das evidências no relatório.

| Área | Registo de 2 dez. | Verificação de 12 dez. |
|---|---:|---|
| Firewall (F) | 20/20 | 19/19 em modo live. A ligação OpenVPN confirmou UDP/1194 na suite VPN. |
| PostgreSQL (D) | 18/18 | 18/18. TLS 1.3 aceite, ligação sem TLS e TLS 1.2 recusados, permissões confirmadas. |
| Web (W) | 24/24 | 24/24 na suite usada no relatório, quatro cabeçalhos presentes, 9/9 verificações de isolamento. |
| VPN (V) | 18/18 | 18/18 no reteste com um certificado novo. |
| PKI (P) | Ciclo de vida observado na CA | Certificado da BD validado. Emissão e revogação de um certificado VPN verificadas com OCSP e CRL. |

Os totais pertencem às suites usadas para recolher a evidência do relatório. A versão pública disponibiliza verificações funcionais de TLS, autenticação e autorização. Os ficheiros e números de linha citados no relatório referem-se aos registos originais. Esta página reúne os resultados que podem acompanhar o código público.

## VPN e revogação

O último teste arrancou às 18:02:29 UTC de 12 de dezembro. Um cliente autorizado estabeleceu o túnel, negociou TLS 1.3 no canal de controlo e usou AES-256-GCM no canal de dados. Duas renegociações concluíram sem perda nos pings do ensaio.

O certificado de dispositivo de teste com série `0x100C` foi aceite antes da revogação. Antes de atualizar a CRL local, o servidor registou uma resposta OCSP autenticada com estado `revoked`. Após a atualização, a biblioteca de validação recusou a mesma série pela CRL.

## Web, identidade e sessão

Na comparação de 7 de dezembro, a ligação com identidade correspondente devolveu HTTP 200. No segundo caso, o cliente rejeitou a divergência entre o hostname e os nomes do certificado antes do pedido HTTP. A captura WAN mostrou o SNI, endereços, tamanhos e tempos. Na observação relatada, a procura no fluxo reconstruído não encontrou o caminho, o marcador ou a resposta em texto simples.

Em 12 de dezembro, a verificação de expiração do JWT devolveu HTTP 200 às 15:49:19 UTC e HTTP 401 às 16:04:24 UTC. Entre as duas verificações passaram cerca de 905 segundos, face a um prazo anunciado de 900 segundos.

## Integridade

A verificação de 11 de dezembro encontrou 28/28 ficheiros de configuração de acordo com as referências HMAC. Uma alteração numa cópia temporária da configuração da firewall produziu uma diferença. A verificação voltou a passar após a reposição da cópia.

## Desempenho PostgreSQL

O [CSV](postgres-performance.csv) contém as 100 medições originais de 11 de dezembro, 50 por modo. Cada amostra inclui o arranque do cliente, uma ligação nova, a autenticação e a consulta de confirmação. A origem, a base de dados e a conta foram iguais nos dois modos. O ensaio alternou a ordem e restaurou a política de TLS no fim.

| Medida | Sem TLS | TLS 1.3 |
|---|---:|---:|
| Mediana | 37,488 ms | 42,118 ms |
| Intervalo interquartil | 0,785 ms | 1,020 ms |
| Percentil 95 | 38,304 ms | 42,696 ms |

A diferença entre as medianas foi 4,6295 ms, cerca de 12,35%. Os quantis usam interpolação linear entre as observações ordenadas. A mediana TLS do CSV, 42,1175 ms, está arredondada na tabela.
