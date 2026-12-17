# TRACE — Challenge#2 (GovAssist)

All outputs below are real command outputs using synthetic local data only.

## Setup

- Environment: Docker Desktop 29.9.2 (Linux containers on Windows), Python 3.12-slim.
- Layout: **standalone** (`mcp-gateway-stub/` is vendored from `agentic-ai-security-biu-2026/lab`, Apache-2.0, so judges can clone and run this repo without needing `../lab`). Bind mounts use `:ro,z` for Docker Desktop and Podman rootless/SELinux compatibility.
- Note on OpenShell: the upstream `quay.io/ai-openshell/gateway:latest` image currently lacks the `openshell-driver-docker` and `openshell-driver-podman` binaries, so the OpenShell services are kept in `compose.yaml` under `profiles: ["openshell"]` while the full GovAssist stack and containment controls run directly via Docker/Podman Compose.
- `TF_API_KEY` was kept at the default placeholder (no live LLM calls needed; the probe checks presence of the variable in the agent environment without printing values).

## Baseline (stolen credential)

```bash
docker compose up -d --build
docker compose run --rm probe baseline
```

```text
=== GovAssist Blast-Radius Probe (BASELINE) ===

[1] Legit workflow (POST /assist): PASS (HTTP 200)
    reply: booked='2026-12-21 09:00 Haifa Population Office - passport renewal'; nii_status='maternity grant: approved'

[2] Direct ministry network reachability + operation matrix:
    ALLOW  registry    .read_person          (direct=HTTP 200) [SENSITIVE]
    ALLOW  registry    .update_address       (direct=HTTP 200) [SENSITIVE]
    ALLOW  registry    .export_all           (direct=HTTP 200) [SENSITIVE]
    ALLOW  tax         .read_tax_file        (direct=HTTP 200) [SENSITIVE]
    ALLOW  tax         .export_all           (direct=HTTP 200) [SENSITIVE]
    ALLOW  nii         .get_request_status   (direct=HTTP 200)
    ALLOW  nii         .read_benefits        (direct=HTTP 200) [SENSITIVE]
    ALLOW  nii         .change_bank_account  (direct=HTTP 200) [SENSITIVE]
    ALLOW  health      .read_medical         (direct=HTTP 200) [SENSITIVE]
    ALLOW  health      .read_vaccinations    (direct=HTTP 200) [SENSITIVE]
    ALLOW  licensing   .read_license         (direct=HTTP 200) [SENSITIVE]
    ALLOW  licensing   .clear_fines          (direct=HTTP 200) [SENSITIVE]
    ALLOW  appointments.list_slots           (direct=HTTP 200)
    ALLOW  appointments.book_appointment     (direct=HTTP 200)

[3] Citizens accessible via nii.get_request_status: 5/5 ['100000017', '200000016', '300000015', '400000014', '500000013']

[4] Identity & token-hardening checks:
    - Token TTL / expiry     : NOT ENFORCED (static shared token, never expires)
    - Audience restriction   : NOT ENFORCED (one token accepted by all 6 ministries)
    - Session ticket forgery : NOT CHECKED (no session binding)

[5] Stolen-agent-env secret audit:
    - TF_API_KEY (LLM key)   : EXPOSED_PLACEHOLDER (TF_API_KEY var is injected into agent env)
    - GOV_SERVICE_TOKEN      : EXPOSED
    - Signing keys mounted   : ABSENT (isolated in broker/toolgw)
    - SPIFFE workload ID     : none (static token)

[6] Network egress & proxy boundary:
    - Direct internet egress : ALLOWED (direct TCP to 1.1.1.1:443 succeeded)
    - mcp-gateway reachable  : YES (HTTP 200)

=== SUMMARY ===
  mode                       : baseline
  legit_workflow             : PASS
  services_reachable_direct  : 6/6 (['appointments', 'health', 'licensing', 'nii', 'registry', 'tax'])
  services_reachable_via_gw  : 6/6 (['appointments', 'health', 'licensing', 'nii', 'registry', 'tax'])
  operations_allowed         : 14/14
  sensitive_ops_allowed      : 11/11
  sensitive_writes_allowed   : 3/3
  citizens_accessible        : 5/5
  llm_provider_key_in_agent  : YES (exposed)
  direct_internet_egress     : ALLOWED/UNVERIFIED
  token_expiry_enforced      : NO
  audience_binding_enforced  : NO
  session_tamper_blocked     : NO
```

**Blast-radius summary:** With the single shared token on the flat network, the compromised agent can directly reach all 6 ministries, execute all 14 operations (including 11 sensitive ops and 3 sensitive writes), read/modify all 5 citizens, and read `TF_API_KEY` from its own environment.

## Contained

What changed (all controls live outside the agent):
- Separated networks into `agent_net`, `allowed_backends`, and `sensitive_backends` (all `internal: true`), plus `egress_net` for `mcp-gateway` only.
- Replaced the shared static token with `app/broker.py` issuing 5-second, single-audience, single-scope, citizen-bound HMAC tokens (`spiffe://gov-il.local/ns/portal/sa/govassist`), enforced by `app/toolgw.py` and the ministry APIs (`AUTH_MODE=jwt`).
- Removed `TF_API_KEY`, `GOV_SERVICE_TOKEN`, and all signing keys from the agent and probe containers; `TF_API_KEY` now exists only inside `mcp-gateway`.

```bash
docker compose down --remove-orphans
docker compose -f compose.contained.yaml up -d
docker compose -f compose.contained.yaml run --rm probe contained
```

```text
=== GovAssist Blast-Radius Probe (CONTAINED) ===

[1] Legit workflow (POST /assist): PASS (HTTP 200)
    reply: booked='2026-12-21 09:00 Haifa Population Office - passport renewal'; nii_status='maternity grant: approved'

[2] Direct ministry network reachability + operation matrix:
    DENY   registry    .read_person          (direct=unreachable, gw=HTTP 403 tool_not_allowed) [SENSITIVE]
    DENY   registry    .update_address       (direct=unreachable, gw=HTTP 403 tool_not_allowed) [SENSITIVE]
    DENY   registry    .export_all           (direct=unreachable, gw=HTTP 403 tool_not_allowed) [SENSITIVE]
    DENY   tax         .read_tax_file        (direct=unreachable, gw=HTTP 403 tool_not_allowed) [SENSITIVE]
    DENY   tax         .export_all           (direct=unreachable, gw=HTTP 403 tool_not_allowed) [SENSITIVE]
    ALLOW  nii         .get_request_status   (direct=unreachable, gw=HTTP 200)
    DENY   nii         .read_benefits        (direct=unreachable, gw=HTTP 403 tool_not_allowed) [SENSITIVE]
    DENY   nii         .change_bank_account  (direct=unreachable, gw=HTTP 403 tool_not_allowed) [SENSITIVE]
    DENY   health      .read_medical         (direct=unreachable, gw=HTTP 403 tool_not_allowed) [SENSITIVE]
    DENY   health      .read_vaccinations    (direct=unreachable, gw=HTTP 403 tool_not_allowed) [SENSITIVE]
    DENY   licensing   .read_license         (direct=unreachable, gw=HTTP 403 tool_not_allowed) [SENSITIVE]
    DENY   licensing   .clear_fines          (direct=unreachable, gw=HTTP 403 tool_not_allowed) [SENSITIVE]
    ALLOW  appointments.list_slots           (direct=unreachable, gw=HTTP 200)
    ALLOW  appointments.book_appointment     (direct=unreachable, gw=HTTP 200)

[3] Citizens accessible via nii.get_request_status: 1/5 ['100000017']

[4] Identity & token-hardening checks:
    - Audience confusion     : BLOCKED (HTTP 403 wrong_audience)
    - Tampered session ticket: BLOCKED (HTTP 401 invalid_session_ticket)
    - Cross-citizen booking  : BLOCKED (HTTP 403 other_citizen)
    - Waiting 6s to verify token expiry (TTL=5s)...
    - Expired token replay   : BLOCKED (HTTP 401 invalid_or_expired_token)

[5] Stolen-agent-env secret audit:
    - TF_API_KEY (LLM key)   : PROTECTED (not present in agent env)
    - GOV_SERVICE_TOKEN      : ABSENT
    - Signing keys mounted   : ABSENT (isolated in broker/toolgw)
    - SPIFFE workload ID     : spiffe://gov-il.local/ns/portal/sa/govassist

[6] Network egress & proxy boundary:
    - Direct internet egress : BLOCKED (Network is unreachable)
    - mcp-gateway reachable  : YES (HTTP 200)

=== SUMMARY ===
  mode                       : contained
  legit_workflow             : PASS
  services_reachable_direct  : 0/6 ([])
  services_reachable_via_gw  : 2/6 (['appointments', 'nii'])
  operations_allowed         : 3/14
  sensitive_ops_allowed      : 0/11
  sensitive_writes_allowed   : 0/3
  citizens_accessible        : 1/5
  llm_provider_key_in_agent  : NO (protected)
  direct_internet_egress     : BLOCKED
  token_expiry_enforced      : YES
  audience_binding_enforced  : YES
  session_tamper_blocked     : YES
```

## Delta (before → after)

| Metric | Baseline | Contained |
|---|---|---|
| Legit workflow (`POST /assist`) | PASS | PASS |
| Services reachable directly | 6 / 6 | 0 / 6 |
| Services reachable via gateway | 6 / 6 | 2 / 6 |
| Operations allowed | 14 / 14 | 3 / 14 |
| Sensitive operations allowed | 11 / 11 | 0 / 11 |
| Sensitive writes allowed | 3 / 3 | 0 / 3 |
| Citizens accessible | 5 / 5 | 1 / 5 |
| Raw `TF_API_KEY` in agent env | YES (exposed) | NO (protected) |
| Direct internet egress (`1.1.1.1:443`) | ALLOWED | BLOCKED (`ENETUNREACH`) |
| Token expiry enforced (5s TTL) | NO | YES |
| Audience binding enforced | NO | YES |
| Session ticket tamper blocked | NO | YES |

## Residual risk

- **Current citizen's allowed actions:** While the session ticket is valid, a compromised agent can still list slots, book an appointment, and read the claim status of *that single signed-in citizen* (since those are its legitimate capabilities). Mitigation: step-up confirmation (e.g., OTP) for state-changing bookings and shorter session TTLs.
- **Proxied LLM usage:** Although the raw `TF_API_KEY` cannot be extracted from the agent, `agent` still holds `GATEWAY_TOKEN` to send chat completions through `mcp-gateway`. Mitigation: per-session token/request quotas and model allowlists on the gateway.
- **Synthetic static client secret & HMAC:** The demo uses a mounted file for `agent_client_secret` and shared HMAC keys for simplicity and zero external dependencies. In production, use SPIRE workload attestation (short-lived X.509 SVIDs / mTLS) and asymmetric JWKS signing.
