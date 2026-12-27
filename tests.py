"""Testes para hmac_validator: 8 casos cobrindo caminho felizes e de erro."""

import sys

import hmac_validator as hv


def main() -> int:
    secret = "whsec_test_secret_123"
    body = b'{"event": "payment.success", "amount": 100}'
    now = 1700000000
    header = hv.build_header(secret, body, timestamp=now)

    cases = [
        ("valid signature",
         lambda: hv.verify_signature(secret, body, header, now=now),
         (True, "ok")),
        ("tampered body",
         lambda: hv.verify_signature(secret, body + b" ", header, now=now),
         (False, "invalid_signature")),
        ("wrong secret",
         lambda: hv.verify_signature("wrong", body, header, now=now),
         (False, "invalid_signature")),
        ("expired timestamp (6 min later)",
         lambda: hv.verify_signature(secret, body, header, now=now + 360),
         (False, "timestamp_expired")),
        ("future timestamp",
         lambda: hv.verify_signature(secret, body, header, now=now - 10),
         (False, "timestamp_future")),
        ("malformed header (no t=)",
         lambda: hv.verify_signature(secret, body, "garbage", now=now),
         (False, "malformed_header")),
        ("header without v1",
         lambda: hv.verify_signature(secret, body, f"t={now}", now=now),
         (False, "malformed_header")),
        ("non-numeric timestamp",
         lambda: hv.verify_signature(secret, body, "t=abc,v1=xyz", now=now),
         (False, "malformed_header")),
    ]

    passed = 0
    for name, fn, expected in cases:
        result = fn()
        ok = result == expected
        status = "✓" if ok else "✗"
        print(f"{status} {name}: {result}")
        passed += ok

    print()
    print(f"{passed}/{len(cases)} test cases passed.")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())