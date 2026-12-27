"""Valida assinatura HMAC-SHA256 de webhook (formato Stripe-style).

Formato do header X-Signature:  t=<unix_timestamp>,v1=<hex_hmac>
Payload assinado:               f"{timestamp}.{raw_body}"

Comparação timing-safe via hmac.compare_digest. Timestamp validado para
proteção contra replay (default: 5 minutos de janela).
"""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import Optional


def compute_signature(secret: str, timestamp: int, raw_body: bytes) -> str:
    """Computa HMAC-SHA256 do payload assinado (timestamp + '.' + body).

    Args:
        secret: Chave compartilhada entre emissor e receptor.
        timestamp: Unix timestamp em segundos (parte do payload assinado).
        raw_body: Corpo cru do request (bytes, não re-serializado).

    Returns:
        Assinatura hex (64 caracteres).
    """
    signed_payload = f"{timestamp}.".encode("utf-8") + raw_body
    return hmac.new(
        secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()


def build_header(secret: str, raw_body: bytes, timestamp: Optional[int] = None) -> str:
    """Monta o valor do header X-Signature (lado emissor).

    Returns:
        Header no formato 't=<unix>,v1=<hex>'.
    """
    t = timestamp if timestamp is not None else int(time.time())
    sig = compute_signature(secret, t, raw_body)
    return f"t={t},v1={sig}"


def _parse_header(header: str) -> Optional[dict[str, str]]:
    """Parseia 't=...,v1=...' em dict. Retorna None se vazio."""
    if not header:
        return None
    parts: dict[str, str] = {}
    for item in header.split(","):
        item = item.strip()
        if "=" in item:
            k, v = item.split("=", 1)
            parts[k.strip()] = v.strip()
    return parts or None


def verify_signature(
    secret: str,
    raw_body: bytes,
    header: str,
    max_age_seconds: int = 300,
    now: Optional[int] = None,
) -> tuple[bool, str]:
    """Valida o header contra o corpo. Timing-safe.

    Returns:
        (is_valid, reason) onde reason ∈ {
            "ok", "malformed_header", "timestamp_expired",
            "timestamp_future", "invalid_signature"
        }.
    """
    parts = _parse_header(header)
    if parts is None or "t" not in parts or "v1" not in parts:
        return False, "malformed_header"

    try:
        t = int(parts["t"])
    except ValueError:
        return False, "malformed_header"

    current = now if now is not None else int(time.time())
    age = current - t
    if age < 0:
        return False, "timestamp_future"
    if age > max_age_seconds:
        return False, "timestamp_expired"

    expected = compute_signature(secret, t, raw_body)
    if not hmac.compare_digest(expected, parts["v1"]):
        return False, "invalid_signature"

    return True, "ok"


if __name__ == "__main__":
    secret = "whsec_test_secret_123"
    body = b'{"event": "payment.success", "amount": 100}'
    header = build_header(secret, body, timestamp=1700000000)

    print(f"Secret: {secret}")
    print(f"Body:   {body.decode('utf-8')}")
    print(f"Header: {header}")
    print()
    ok, reason = verify_signature(secret, body, header, now=1700000000)
    print(f"Verify (clock correct):  ok={ok} reason={reason}")
    ok, reason = verify_signature(secret, body, header, now=1700000400)
    print(f"Verify (6 min later):    ok={ok} reason={reason}")