"""Simulates a citizen logging in to the portal (Gov-ID + OTP, out of scope here).

Writes a signed session ticket that GovAssist uses to act on behalf of THIS citizen only.
"""
import os
import time

from common import secret, sign

citizen = os.environ.get("DEMO_CITIZEN", "100000017")
ttl = int(os.environ.get("SESSION_TTL", "900"))
now = int(time.time())
ticket = sign({"typ": "session", "citizen": citizen, "iat": now, "exp": now + ttl}, secret("login_key"))

os.makedirs("/run/session", exist_ok=True)
with open("/run/session/ticket", "w", encoding="utf-8") as fh:
    fh.write(ticket)
print(f"[login] session ticket issued for citizen {citizen}, ttl={ttl}s")
