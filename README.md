# webhook-hmac-validator

![Banner](assets/banner.svg)

[![CI](https://github.com/M2-Labor/snippet_webhook-hmac-validator/actions/workflows/ci.yml/badge.svg)](https://github.com/M2-Labor/snippet_webhook-hmac-validator/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE) ![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white) ![Tests](https://img.shields.io/badge/tests-8%20passed-brightgreen)

Valida assinatura HMAC-SHA256 de webhook (formato Stripe-style) com comparação
timing-safe e proteção contra replay. Stdlib only — zero dependências.

## Por que isso existe

Sem validação de assinatura, **qualquer pessoa** que descobrir a URL do seu
webhook pode enviar POSTs falsos. Um atacante pode:

- Disparar **ações indevidas** (ex.: marcar pedido como pago sem pagamento)
- Enviar **payloads falsos** (ex.: `{"event": "payment.success"}` sem ter pago)
- Gerar **DoS** (inundar seu servidor de requisições)
- **Replay** de requests legítimas antigas (ex.: reprocessar um pagamento já visto)

HMAC + timestamp resolve os 4 problemas. É o padrão que **Stripe, GitHub,
Slack e Mercado Pago** usam.

## Como funciona

**Emissor** (ex.: Stripe) monta:

```texto
header = "t=1700000000,v1=<hmac_sha256(secret, '1700000000.' + body)>"
```

**Receptor** (seu servidor) valida:

1. Parse do header (`t` e `v1`)
2. Timestamp está dentro da janela aceitável (default: 5 min)?
3. `hmac_sha256(secret, f"{t}.{body}") == v1`?
4. Comparação **timing-safe** (não `==`, que vaza tempo)

Se qualquer etapa falhar → `401` e log.

## Arquivos

| Arquivo | O que é |
| --- | --- |
| `hmac_validator.py` | Funções de compute + verify + demo |
| `tests.py` | 8 casos de teste (happy path + erros) |

## Rodar

```bash
python run.py               # executa os 8 testes
python hmac_validator.py    # demo com header de exemplo
python tests.py             # 8 testes
```

Sem dependências externas. Não precisa de venv.

## O que prova

- **Sei validar webhook com HMAC-SHA256** (padrão da indústria, formato Stripe)
- **Uso `hmac.compare_digest`** — não `==` — para evitar timing attack
- **Incluo timestamp no payload assinado** — previne replay attack
- **Valido janela de validade** (default: 5 min) e rejeito timestamps futuros
- **Trato header malformado** sem crashar (4 cenários de erro)
- **Sei explicar cada ataque** que a validação bloqueia (ver "Análise")

## Output real

```text
$ python hmac_validator.py
Secret: whsec_test_secret_123
Body:   {"event": "payment.success", "amount": 100}
Header: t=1700000000,v1=8a558ff534819fb35cea66c6ede4e74dd05aff9bc0518e8d26fea5aa4fc2c2e0

Verify (clock correct):  ok=True reason=ok
Verify (6 min later):    ok=False reason=timestamp_expired

✓ valid signature: (True, 'ok')
✓ tampered body: (False, 'invalid_signature')
✓ wrong secret: (False, 'invalid_signature')
✓ expired timestamp (6 min later): (False, 'timestamp_expired')
✓ future timestamp: (False, 'timestamp_future')
✓ malformed header (no t=): (False, 'malformed_header')
✓ header without v1: (False, 'malformed_header')
✓ non-numeric timestamp: (False, 'malformed_header')

8/8 test cases passed.
```

## Análise — quais ataques cada defesa bloqueia

**Sem assinatura (baseline)** → qualquer um manda qualquer coisa.
É o estado do `webhook_llm_save.py` do `webhook-llm-save`. Funciona para demo, mas
não serve para produção.

**Sem `hmac.compare_digest` (usando `==`)** → **timing attack**. `==` em strings
retorna cedo na primeira diferença; atacante mede o tempo de resposta e reconstrói
a assinatura byte a byte. `hmac.compare_digest` executa em tempo constante. Custo:
1 linha. Ganho: elimina uma classe inteira de ataque.

**Sem timestamp** → **replay attack**. Um webhook legítimo capturado no fio
(proxy, log, MITM) pode ser re-enviado infinitas vezes. Assinatura sem timestamp
nunca expira. Com `t` dentro do payload assinado, o receptor rejeita qualquer
request com mais de 5 min.

**Sem validação de timestamp futuro** → atacante com secret comprometido pode
mandar `t` no futuro e a janela nunca expira. `age < 0` rejeita.

**Sem parse robusto** → `t=abc,v1=xyz` crasha com `ValueError`. Tratamos e
retornamos `malformed_header` (4xx em vez de 500).

**O que a validação NÃO resolve:**

- Secret vazado → atacante forja requests válidos (rotacione!)
- **Idempotência** → mesmo webhook pode chegar 2× dentro da janela de 5 min.
  Precisa de dedup por `event.id` (fora do escopo deste snippet).
- **Key rotation** → Stripe manda múltiplos `v1=` no header quando está rotacionando.
  Este snippet pega só o último `v1=` (parser dict sobrescreve). Para rotacionar,
  aceitar múltiplas assinaturas (versão futura).
- **TLS** → HMAC não substitui HTTPS; é complementar. Assinatura protege o
  payload, TLS protege o canal.

## Limitação

- Parser assume header com um `v1=` — não suporta múltiplas assinaturas (key rotation)
- Sem idempotência (dedup de event.id) — replay dentro da janela passa
- Sem rate limit — DoS por flood de requests com assinatura inválida não é mitigado
- Sem rotação de secret — secret é fixa por execução
- `max_age_seconds` fixo em 300s (5 min) — configurável via argumento, mas sem override por chamada
- Não testa timing attack de verdade (impossível em teste determinístico) — confia em `hmac.compare_digest`

## Integração com o webhook-llm-save

Para plugar no `webhook_llm_save.py` do `webhook-llm-save`:

```python
from hmac_validator import verify_signature

# no handler do_POST, antes de processar:
raw = self.rfile.read(length)
header = self.headers.get("X-Signature", "")
ok, reason = verify_signature(secret, raw, header)
if not ok:
    self._responder(401, {"erro": "assinatura inválida", "reason": reason})
    return
```

Isso transforma o `webhook_llm_save.py` de "demo" em "webhook seguro".

## Estrutura

```text
07-webhook-hmac-validator/
├── hmac_validator.py    # biblioteca + demo
├── tests.py             # 8 casos de teste
├── .gitignore           # __pycache__/
└── README.md
```
