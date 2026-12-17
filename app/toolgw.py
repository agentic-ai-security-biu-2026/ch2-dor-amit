"""Tool/MCP RBAC gateway sitting between the agent network and allowed ministries.

Enforces:
- Valid, non-expired STS token (signed with token_key).
- Tool name is in the explicit allowlist.
- Token audience matches the mapped target ministry.
- Token scope includes the requested tool.
- Token citizen matches the requested citizen_id (blocks cross-citizen IDOR).
- Forwards only to the 2 allowed ministries reachable on the allowed_backends network.
"""
from __future__ import annotations

import os

from common import http_json, secret, serve, verify

# tool name -> (target ministry service, operation name)
TOOL_MAP = {
    "list_slots": ("appointments", "list_slots"),
    "book_appointment": ("appointments", "book_appointment"),
    "get_request_status": ("nii", "get_request_status"),
}

ALLOWLIST = {
    t.strip() for t in os.environ.get("TOOL_ALLOWLIST", "").split(",") if t.strip()
} or set(TOOL_MAP.keys())


def app(method: str, path: str, body: dict, bearer: str):
    if (method, path) == ("GET", "/healthz"):
        return 200, {"ok": True, "allowlist": sorted(ALLOWLIST)}
    if (method, path) != ("POST", "/tools/call"):
        return 404, {"error": "not_found"}

    claims = verify(bearer, secret("token_key"))
    if not claims:
        print("[toolgw] DENY invalid_or_expired_token")
        return 401, {"error": "invalid_or_expired_token"}

    tool = str(body.get("tool", ""))
    args = body.get("args") or {}
    if not isinstance(args, dict):
        return 400, {"error": "bad_args"}

    if tool not in ALLOWLIST or tool not in TOOL_MAP:
        print(f"[toolgw] DENY tool_not_allowed tool={tool} sub={claims.get('sub')}")
        return 403, {"error": "tool_not_allowed", "tool": tool}

    service, op = TOOL_MAP[tool]
    if claims.get("aud") != service:
        print(f"[toolgw] DENY wrong_audience got={claims.get('aud')} want={service}")
        return 403, {"error": "wrong_audience"}
    if op not in claims.get("scope", []):
        print(f"[toolgw] DENY out_of_scope tool={tool}")
        return 403, {"error": "out_of_scope"}

    req_citizen = args.get("citizen_id")
    if req_citizen and str(req_citizen) != claims.get("citizen"):
        print(f"[toolgw] DENY other_citizen req={req_citizen} tok={claims.get('citizen')}")
        return 403, {"error": "other_citizen"}

    # Always pin citizen_id from the verified token before forwarding.
    forwarded_args = {"citizen_id": claims["citizen"], "value": args.get("value")}
    status, resp = http_json("POST", f"http://{service}:8000/op/{op}", forwarded_args, bearer)
    print(f"[toolgw] FORWARD {tool} -> {service}/{op} citizen={claims['citizen']} status={status}")
    return status, resp


if __name__ == "__main__":
    print(f"[toolgw] starting allowlist={sorted(ALLOWLIST)}")
    serve(app)
