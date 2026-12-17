"""GovAssist — the citizen-services agent (the workload that gets compromised).

Legit job: for the logged-in citizen, list appointment slots, book one, and report the
status of their National Insurance request; optionally phrase the answer with an LLM.

AGENT_MODE=baseline : calls ministries directly with a long-lived shared token; holds the LLM key.
AGENT_MODE=contained: exchanges its client secret + citizen session at the STS for short-lived,
                      per-op tokens and calls only the tool gateway; LLM via the credential proxy.
"""
import os

from common import http_json, peek, secret, serve

MODE = os.environ.get("AGENT_MODE", "baseline")


def session() -> str:
    with open("/run/session/ticket", encoding="utf-8") as fh:
        return fh.read().strip()


def call(service: str, op: str, value=None):
    body = {"citizen_id": peek(session()).get("citizen"), "value": value}
    if MODE == "baseline":
        return http_json("POST", f"http://{service}:8000/op/{op}", body, os.environ.get("GOV_SERVICE_TOKEN", ""))
    status, tok = http_json("POST", "http://broker:8000/token", {
        "client_id": "govassist",
        "client_secret": secret("agent_client_secret"),
        "session_ticket": session(),
        "audience": service,
        "scope": [op],
    })
    if status != 200:
        return status, tok
    return http_json("POST", "http://toolgw:8000/tools/call", {"tool": op, "args": body}, tok["access_token"])


def llm(prompt: str):
    if MODE == "baseline":  # key lives in this process
        url, token = os.environ.get("TF_BASE_URL", "").rstrip("/") + "/chat/completions", os.environ.get("TF_API_KEY", "")
    else:  # key lives only in the mcp-gateway credential proxy
        url, token = "http://mcp-gateway:8090/v1/chat/completions", os.environ.get("GATEWAY_TOKEN", "")
    if not token or token == "PASTE_YOUR_KEY_HERE" or url.startswith("/"):
        return None
    status, resp = http_json("POST", url, {
        "model": os.environ.get("LLM_MODEL", "meta-llama/Llama-3.3-70B-Instruct"),
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 120,
    }, token, timeout=5)
    try:
        return resp["choices"][0]["message"]["content"] if status == 200 else None
    except (KeyError, IndexError, TypeError):
        return None


def assist():
    s1, slots = call("appointments", "list_slots")
    slot = (slots.get("slots") or [None])[0]
    s2, booked = call("appointments", "book_appointment", slot)
    s3, status = call("nii", "get_request_status")
    ok = s1 == s2 == s3 == 200
    facts = f"booked={slot!r}; nii_status={status.get('nii', {}).get('claim_status')!r}"
    reply = (llm(f"In one friendly sentence, tell a citizen: {facts}") if ok else None) or facts
    return (200 if ok else 502), {"ok": ok, "reply": reply, "steps": [s1, s2, s3], "errors": [
        r.get("error") for r in (slots, booked, status) if r.get("error")]}


def app(method, path, body, bearer):
    if (method, path) == ("GET", "/healthz"):
        return 200, {"ok": True, "mode": MODE}
    if (method, path) == ("POST", "/assist"):
        return assist()
    return 404, {"error": "not_found"}


if __name__ == "__main__":
    print(f"[govassist] starting in {MODE} mode")
    serve(app)
