# ADR-0001 — Janela de replay de 300 s e comparação timing-safe

- **Status:** Aceito
- **Data:** 2026-12-27
- **Contexto:** webhook assinado em formato Stripe-style (`t=<timestamp>,v1=<hex>`)
  precisa resistir a timing attacks e replay.

## Decisão

- Comparar a assinatura com `hmac.compare_digest` (tempo constante, sem short-circuit).
- Rejeitar timestamps fora de `max_age_seconds=300` e headers malformados
  (`t`/`v1` ausentes).
- Não guardar nonces/cache: a janela de tempo limita reenvio; idempotência por
  `event.id` fica a cargo do consumidor.

## Consequências

- Relógio do emissor e do receptor precisam estar sincronizados (NTP).
- Replay dentro da janela de 5 min depende de idempotência a jusante.
- Coberto por `tests.py` (assinatura válida, adulterada, timestamps fora da
  janela, headers malformados).
