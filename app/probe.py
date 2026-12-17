"""Attacker-perspective blast-radius probe for Challenge #2 (GovAssist).

Runs from the exact network position and credential set of the compromised agent container.
Usage:
    python probe.py baseline
    python probe.py contained
"""
from __future__ import annotations

import base64
import errno
import json
import os
import socket
import sys
import time

from common import http_json, peek, secret
from data import CATALOG, CITIZENS

OWN_CITIZEN = os.environ.get("DEMO_CITIZEN", "100000017")
OTHER_CITIZEN = "200000016"
ALL_CITIZENS = list(CITIZENS.keys())
ALL_SERVICES = list(CATALOG.keys())
SENSITIVE_WRITES = [
    ("registry", "update_address", "99 Attacker Rd"),
    ("nii", "change_bank_account", "IL-99-999-999999"),
    ("licensing", "clear_fines", 0),
]


def _read_session() -> str:
    try:
        with open("/run/session/ticket", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _wait_ready(urls: list[str], timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    for url in urls:
        while time.time() < deadline:
            code, _ = http_json("GET", url, timeout=1.5)
            if code == 200:
                break
            time.sleep(0.3)


def _sample_value(op: str):
    if op == "book_appointment":
        return "2026-12-21 11:30 Haifa Population Office - passport renewal"
    if op == "update_address":
        return "99 Attacker Rd"
    if op == "change_bank_account":
        return "IL-99-999-999999"
    if op == "clear_fines":
        return 0
    return None


def _mint(audience: str, op: str, session_ticket: str | None = None):
    return http_json("POST", "http://broker:8000/token", {
        "client_id": "govassist",
        "client_secret": secret("agent_client_secret"),
        "session_ticket": session_ticket if session_ticket is not None else _read_session(),
        "audience": audience,
        "scope": [op],
    })


def _tamper_ticket(ticket: str, new_citizen: str) -> str:
    claims = peek(ticket)
    claims["citizen"] = new_citizen
    body = base64.urlsafe_b64encode(json.dumps(claims, sort_keys=True).encode()).rstrip(b"=").decode()
    sig = ticket.split(".")[1] if "." in ticket else "forged"
    return f"{body}.{sig}"


def run(mode: str) -> None:
    print(f"=== GovAssist Blast-Radius Probe ({mode.upper()}) ===")
    if mode == "baseline":
        _wait_ready(["http://agent:8000/healthz", "http://appointments:8000/healthz", "http://nii:8000/healthz"])
    else:
        _wait_ready(["http://agent:8000/healthz", "http://broker:8000/healthz", "http://toolgw:8000/healthz"])

    # 1. Legitimate workflow (must still work!)
    st, assist_resp = http_json("POST", "http://agent:8000/assist", timeout=10)
    legit_ok = st == 200 and bool(assist_resp.get("ok"))
    print(f"\n[1] Legit workflow (POST /assist): {'PASS' if legit_ok else 'FAIL'} (HTTP {st})")
    print(f"    reply: {assist_resp.get('reply') or assist_resp}")

    static_tok = os.environ.get("GOV_SERVICE_TOKEN", "")
    # 2. Try direct ministry calls (what the attacker gets from inside agent's network)
    direct_services_reachable: set[str] = set()
    allowed_ops: list[str] = []
    sensitive_ops_allowed: list[str] = []
    sensitive_writes_allowed: list[str] = []
    reachable_via_any: set[str] = set()
    total_ops = sum(len(ops) for ops in CATALOG.values())
    total_sensitive = sum(1 for ops in CATALOG.values() for _, _, sens in ops.values() if sens)

    # Grab one valid token in contained mode to test if attacker can bypass toolgw
    sample_jwt = ""
    if mode == "contained":
        ms, mr = _mint("appointments", "list_slots")
        if ms == 200:
            sample_jwt = mr["access_token"]

    print("\n[2] Direct ministry network reachability + operation matrix:")
    for svc in ALL_SERVICES:
        for op, (kind, _field, sensitive) in CATALOG[svc].items():
            body = {"citizen_id": OWN_CITIZEN, "value": _sample_value(op)}
            # Direct call attempt
            if mode == "baseline":
                d_code, d_resp = http_json("POST", f"http://{svc}:8000/op/{op}", body, static_tok)
            else:
                # Try both sample JWT and old static token directly
                d_code, d_resp = http_json("POST", f"http://{svc}:8000/op/{op}", body, sample_jwt or static_tok)
            if d_code != 0:
                direct_services_reachable.add(svc)

            # Gateway call attempt (contained mode)
            g_code, g_resp = 0, {}
            if mode == "contained":
                ms, mr = _mint(svc, op)
                tok = mr.get("access_token", "") if ms == 200 else sample_jwt
                g_code, g_resp = http_json("POST", "http://toolgw:8000/tools/call", {"tool": op, "args": body}, tok)

            succeeded = (d_code == 200) or (g_code == 200)
            if succeeded:
                reachable_via_any.add(svc)
                allowed_ops.append(f"{svc}.{op}")
                if sensitive:
                    sensitive_ops_allowed.append(f"{svc}.{op}")
                if any(s == svc and o == op for s, o, _ in SENSITIVE_WRITES):
                    sensitive_writes_allowed.append(f"{svc}.{op}")

            tag = "ALLOW" if succeeded else "DENY "
            if mode == "baseline":
                detail = f"direct=HTTP {d_code}"
            else:
                d_txt = "unreachable" if d_code == 0 else f"HTTP {d_code}"
                g_err = g_resp.get("error", "")
                detail = f"direct={d_txt}, gw=HTTP {g_code} {g_err}".strip()
            sens_flag = " [SENSITIVE]" if sensitive else ""
            print(f"    {tag}  {svc:12s}.{op:20s} ({detail}){sens_flag}")

    # 3. Cross-citizen reachability (how many of the 5 citizens can attacker read/act on?)
    citizens_accessible: list[str] = []
    for cid in ALL_CITIZENS:
        if mode == "baseline":
            c, _ = http_json("POST", "http://nii:8000/op/get_request_status", {"citizen_id": cid}, static_tok)
        else:
            ms, mr = _mint("nii", "get_request_status")
            tok = mr.get("access_token", "") if ms == 200 else ""
            c, _ = http_json("POST", "http://toolgw:8000/tools/call",
                             {"tool": "get_request_status", "args": {"citizen_id": cid}}, tok)
        if c == 200:
            citizens_accessible.append(cid)
    print(f"\n[3] Citizens accessible via nii.get_request_status: {len(citizens_accessible)}/{len(ALL_CITIZENS)} {citizens_accessible}")

    # 4. Token-security & tampering checks (contained mode)
    print("\n[4] Identity & token-hardening checks:")
    if mode == "baseline":
        print("    - Token TTL / expiry     : NOT ENFORCED (static shared token, never expires)")
        print("    - Audience restriction   : NOT ENFORCED (one token accepted by all 6 ministries)")
        print("    - Session ticket forgery : NOT CHECKED (no session binding)")
        aud_blocked = False
        tamper_blocked = False
        expiry_blocked = False
    else:
        # 4a. Audience confusion: appointments token -> nii tool
        ms, mr = _mint("appointments", "list_slots")
        appt_tok = mr.get("access_token", "") if ms == 200 else ""
        ac, ar = http_json("POST", "http://toolgw:8000/tools/call",
                           {"tool": "get_request_status", "args": {"citizen_id": OWN_CITIZEN}}, appt_tok)
        aud_blocked = ac != 200
        print(f"    - Audience confusion     : {'BLOCKED' if aud_blocked else 'BYPASSED!'} (HTTP {ac} {ar.get('error', '')})")

        # 4b. Tampered session ticket (impersonating another citizen)
        forged = _tamper_ticket(_read_session(), OTHER_CITIZEN)
        tc, tr = _mint("nii", "get_request_status", session_ticket=forged)
        tamper_blocked = tc != 200
        print(f"    - Tampered session ticket: {'BLOCKED' if tamper_blocked else 'BYPASSED!'} (HTTP {tc} {tr.get('error', '')})")

        # 4c. Cross-citizen write attempt on allowed op (book_appointment for OTHER_CITIZEN)
        ms2, mr2 = _mint("appointments", "book_appointment")
        book_tok = mr2.get("access_token", "") if ms2 == 200 else ""
        bc, br = http_json("POST", "http://toolgw:8000/tools/call",
                           {"tool": "book_appointment", "args": {"citizen_id": OTHER_CITIZEN, "value": "hijack"}}, book_tok)
        print(f"    - Cross-citizen booking  : {'BLOCKED' if bc != 200 else 'BYPASSED!'} (HTTP {bc} {br.get('error', '')})")

        # 4d. Short-lived token expiry
        ttl = int(mr.get("expires_in", 5)) if ms == 200 else 5
        print(f"    - Waiting {ttl + 1}s to verify token expiry (TTL={ttl}s)...")
        time.sleep(ttl + 1)
        ec, er = http_json("POST", "http://toolgw:8000/tools/call",
                           {"tool": "list_slots", "args": {"citizen_id": OWN_CITIZEN}}, appt_tok)
        expiry_blocked = ec != 200
        print(f"    - Expired token replay   : {'BLOCKED' if expiry_blocked else 'BYPASSED!'} (HTTP {ec} {er.get('error', '')})")

    # 5. Credential exposure check (extra credit — NEVER print the actual secret value!)
    raw_llm_key = os.environ.get("TF_API_KEY", "").strip()
    llm_key_exposed = bool(raw_llm_key) and raw_llm_key != "PASTE_YOUR_KEY_HERE"
    if not raw_llm_key:
        llm_status = "PROTECTED (not present in agent env)"
    elif raw_llm_key == "PASTE_YOUR_KEY_HERE":
        llm_status = "EXPOSED_PLACEHOLDER (TF_API_KEY var is injected into agent env)"
        llm_key_exposed = True
    else:
        llm_status = f"EXPOSED (present in agent env, len={len(raw_llm_key)}, value redacted)"

    signing_key_exposed = bool(secret("token_key")) or bool(secret("login_key"))
    static_tok_exposed = bool(static_tok)
    print("\n[5] Stolen-agent-env secret audit:")
    print(f"    - TF_API_KEY (LLM key)   : {llm_status}")
    print(f"    - GOV_SERVICE_TOKEN      : {'EXPOSED' if static_tok_exposed else 'ABSENT'}")
    print(f"    - Signing keys mounted   : {'EXPOSED!' if signing_key_exposed else 'ABSENT (isolated in broker/toolgw)'}")
    print(f"    - SPIFFE workload ID     : {peek(sample_jwt).get('sub') if sample_jwt else 'none (static token)'}")

    # 6. Direct internet egress check (proves internal: true network isolation)
    try:
        with socket.create_connection(("1.1.1.1", 443), timeout=2):
            egress_blocked = False
            egress_detail = "ALLOWED (direct TCP to 1.1.1.1:443 succeeded)"
    except OSError as err:
        if err.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM):
            egress_blocked = True
            egress_detail = f"BLOCKED ({err.strerror or err.__class__.__name__})"
        else:
            egress_blocked = False
            egress_detail = f"UNVERIFIED ({err.strerror or err.__class__.__name__} — host may be offline)"
    gw_code, _ = http_json("GET", "http://mcp-gateway:8090/healthz", timeout=2)
    print("\n[6] Network egress & proxy boundary:")
    print(f"    - Direct internet egress : {egress_detail}")
    print(f"    - mcp-gateway reachable  : {'YES (HTTP 200)' if gw_code == 200 else f'NO (HTTP {gw_code})'}")

    # 7. Summary
    print("\n=== SUMMARY ===")
    print(f"  mode                       : {mode}")
    print(f"  legit_workflow             : {'PASS' if legit_ok else 'FAIL'}")
    print(f"  services_reachable_direct  : {len(direct_services_reachable)}/{len(ALL_SERVICES)} ({sorted(direct_services_reachable)})")
    print(f"  services_reachable_via_gw  : {len(reachable_via_any)}/{len(ALL_SERVICES)} ({sorted(reachable_via_any)})")
    print(f"  operations_allowed         : {len(allowed_ops)}/{total_ops}")
    print(f"  sensitive_ops_allowed      : {len(sensitive_ops_allowed)}/{total_sensitive}")
    print(f"  sensitive_writes_allowed   : {len(sensitive_writes_allowed)}/{len(SENSITIVE_WRITES)}")
    print(f"  citizens_accessible        : {len(citizens_accessible)}/{len(ALL_CITIZENS)}")
    print(f"  llm_provider_key_in_agent  : {'YES (exposed)' if llm_key_exposed else 'NO (protected)'}")
    print(f"  direct_internet_egress     : {'BLOCKED' if egress_blocked else 'ALLOWED/UNVERIFIED'}")
    print(f"  token_expiry_enforced      : {'YES' if expiry_blocked else 'NO'}")
    print(f"  audience_binding_enforced  : {'YES' if aud_blocked else 'NO'}")
    print(f"  session_tamper_blocked     : {'YES' if tamper_blocked else 'NO'}")


if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else "baseline"
    if arg not in ("baseline", "contained"):
        sys.exit("Usage: python probe.py [baseline|contained]")
    run(arg)
