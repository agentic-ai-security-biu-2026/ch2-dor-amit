"""Short-lived token broker (STS) with SPIFFE-style workload identity.

Verifies:
1. The calling workload's client secret (govassist).
2. The citizen's signed session ticket (issued by login-init).
3. Policy: only explicitly allowed (audience, op) pairs are minted.

Issues an HMAC-signed token bound to:
- sub     : SPIFFE workload ID
- aud     : single target ministry
- scope   : single requested operation
- citizen : logged-in citizen ID (cannot be overridden by the agent)
- exp     : now + TOKEN_TTL (default 5s in demo so expiry is easy to verify)
"""
from __future__ import annotations

import hmac
import os
import time

from common import secret, serve, sign, verify

TTL = int(os.environ.get("TOKEN_TTL", "5"))
SPIFFE_ID = "spiffe://gov-il.local/ns/portal/sa/govassist"

# Least-privilege policy: audience -> allowed operations for govassist
POLICY = {
    "appointments": {"list_slots", "book_appointment"},
    "nii": {"get_request_status"},
}


def app(method: str, path: str, body: dict, bearer: str):
    if (method, path) == ("GET", "/healthz"):
        return 200, {"ok": True, "ttl_seconds": TTL}
    if (method, path) != ("POST", "/token"):
        return 404, {"error": "not_found"}

    client_id = str(body.get("client_id", ""))
    client_secret = str(body.get("client_secret", ""))
    expected = secret("agent_client_secret")
    if client_id != "govassist" or not expected or not hmac.compare_digest(client_secret, expected):
        print(f"[broker] DENY bad_client client_id={client_id}")
        return 401, {"error": "invalid_client"}

    ticket = verify(str(body.get("session_ticket", "")), secret("login_key"))
    if not ticket or ticket.get("typ") != "session":
        print("[broker] DENY invalid_session")
        return 401, {"error": "invalid_session_ticket"}

    audience = str(body.get("audience", ""))
    scope = body.get("scope") or []
    if not isinstance(scope, list) or len(scope) != 1 or not isinstance(scope[0], str):
        return 400, {"error": "single_scope_required"}

    op = scope[0]
    allowed_ops = POLICY.get(audience, set())
    if op not in allowed_ops:
        print(f"[broker] DENY policy aud={audience} op={op} citizen={ticket['citizen']}")
        return 403, {"error": "scope_not_allowed", "audience": audience, "op": op}

    now = int(time.time())
    claims = {
        "iss": "spiffe://gov-il.local/ns/security/sa/broker",
        "sub": SPIFFE_ID,
        "aud": audience,
        "scope": [op],
        "citizen": ticket["citizen"],
        "iat": now,
        "exp": now + TTL,
    }
    token = sign(claims, secret("token_key"))
    print(f"[broker] ISSUE aud={audience} op={op} citizen={ticket['citizen']} ttl={TTL}s")
    return 200, {"access_token": token, "expires_in": TTL, "sub": SPIFFE_ID}


if __name__ == "__main__":
    print(f"[broker] starting (ttl={TTL}s)")
    serve(app)
