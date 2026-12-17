"""Shared helpers: tiny JSON HTTP server/client, secret loading, HMAC tokens (stdlib only)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def secret(name: str) -> str:
    """Read a Compose secret (/run/secrets/<name>); only services granted it can see it."""
    try:
        with open(f"/run/secrets/{name}", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _mac(body: str, key: str) -> str:
    return _b64(hmac.new(key.encode(), body.encode(), hashlib.sha256).digest())


def sign(claims: dict, key: str) -> str:
    body = _b64(json.dumps(claims, sort_keys=True).encode())
    return f"{body}.{_mac(body, key)}"


def verify(token: str, key: str) -> dict | None:
    """Return claims if the signature is valid and the token is not expired."""
    if not key or token.count(".") != 1:
        return None
    body, mac = token.split(".")
    if not hmac.compare_digest(mac, _mac(body, key)):
        return None
    claims = json.loads(_unb64(body))
    return claims if claims.get("exp", 0) > time.time() else None


def peek(token: str) -> dict:
    """Decode claims WITHOUT verifying (what any holder of the token can read)."""
    try:
        return json.loads(_unb64(token.split(".")[0]))
    except (ValueError, IndexError):
        return {}


def http_json(method: str, url: str, body: dict | None = None, token: str = "", timeout: float = 3):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        try:
            return err.code, json.loads(err.read() or b"{}")
        except ValueError:
            return err.code, {}
    except (urllib.error.URLError, OSError, ValueError) as err:
        return 0, {"error": f"unreachable ({err.__class__.__name__})"}


def serve(app, port: int = 8000) -> None:
    """app(method, path, body: dict, bearer: str) -> (status, dict)."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            return

        def _handle(self, method: str) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                body = None
            auth = self.headers.get("Authorization", "")
            bearer = auth[7:] if auth.startswith("Bearer ") else ""
            if not isinstance(body, dict):
                code, obj = 400, {"error": "bad_json"}
            else:
                code, obj = app(method, self.path, body, bearer)
            raw = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            self._handle("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._handle("POST")

    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
