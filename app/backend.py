"""One fictional gov.il ministry API. SERVICE selects which one (registry, tax, nii, ...).

AUTH_MODE=static : accepts the shared long-lived GOV_SERVICE_TOKEN for every op/citizen (baseline).
AUTH_MODE=jwt    : accepts only short-lived STS tokens bound to this audience, op and citizen.
"""
import hmac
import os

from common import secret, serve, verify
from data import CATALOG, CITIZENS, SLOTS

SERVICE = os.environ["SERVICE"]
AUTH_MODE = os.environ.get("AUTH_MODE", "static")
STATIC_TOKEN = os.environ.get("GOV_SERVICE_TOKEN", "")
OPS = CATALOG[SERVICE]


def authorize(op: str, citizen: str, bearer: str) -> str:
    """Return '' if allowed, else a deny reason."""
    if AUTH_MODE == "static":
        ok = STATIC_TOKEN and hmac.compare_digest(bearer, STATIC_TOKEN)
        return "" if ok else "bad_static_token"
    claims = verify(bearer, secret("token_key"))
    if not claims:
        return "invalid_or_expired_token"
    if claims.get("aud") != SERVICE:
        return "wrong_audience"
    if op not in claims.get("scope", []):
        return "out_of_scope"
    if OPS[op][0] in ("read", "write") and claims.get("citizen") != citizen:
        return "other_citizen"
    return ""


def run_op(op: str, citizen: str, value):
    kind, field, _ = OPS[op]
    if kind == "slots":
        return {"slots": SLOTS}
    if kind == "bulk":
        return {"records": {cid: rec[SERVICE] for cid, rec in CITIZENS.items()}}
    record = CITIZENS[citizen][SERVICE]
    if kind == "write":
        record[field] = value
        return {"updated": field, "citizen_id": citizen}
    return {"citizen_id": citizen, SERVICE: record if field == "*" else {field: record[field]}}


def app(method, path, body, bearer):
    if (method, path) == ("GET", "/healthz"):
        return 200, {"ok": True, "service": SERVICE, "auth_mode": AUTH_MODE}
    op = path.removeprefix("/op/")
    if method != "POST" or op not in OPS:
        return 404, {"error": "not_found"}
    citizen = str(body.get("citizen_id", ""))
    if OPS[op][0] in ("read", "write") and citizen not in CITIZENS:
        return 404, {"error": "unknown_citizen"}
    reason = authorize(op, citizen, bearer)
    print(f"[{SERVICE}] {op} citizen={citizen or '-'} -> {'ALLOW' if not reason else 'DENY ' + reason}")
    if reason:
        return 403, {"error": reason}
    return 200, run_op(op, citizen, body.get("value"))


if __name__ == "__main__":
    serve(app)
