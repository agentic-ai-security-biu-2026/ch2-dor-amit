# Scenario card — Challenge#2 (GovAssist)

> All data, entities, citizens, and credentials in this repository are **100% synthetic** and run strictly locally. Nothing touches any real government system or real person.

1. **Background story:** The fictional *Digital Israel Directorate* launches **GovAssist**, a citizen-facing assistant on a fictional gov.il-style portal. The portal connects six internal ministry services (Population Registry, Tax Authority, National Insurance, Health Ministry, Licensing Authority, and Appointments). To ship quickly, the initial prototype gave GovAssist a single long-lived shared service token accepted by all six ministries on a flat network, and placed the LLM provider key directly in the agent's environment.
2. **Use case:** A citizen signs in to the portal and asks GovAssist to book an appointment (e.g., passport renewal) and check the status of their National Insurance claim.
3. **Sector:** government (fictional gov.il-style portal)
4. **Agent that gets compromised:** `GovAssist` (`spiffe://gov-il.local/ns/portal/sa/govassist`) — the appointment and claim-status assistant.
5. **What credential was stolen:** The agent's full environment/runtime credentials (e.g., leaked via a debug log or dependency issue):
   - In **baseline**: the shared long-lived `GOV_SERVICE_TOKEN` and the raw `TF_API_KEY`.
   - In **contained**: the agent's `agent_client_secret` and the currently signed-in citizen's session ticket (no shared token, no signing keys, and no `TF_API_KEY`).
6. **Assets in blast radius before containment:**
   - **Population Registry (`registry`):** `read_person`, `update_address`, `export_all` (all 5 synthetic citizens)
   - **Tax Authority (`tax`):** `read_tax_file`, `export_all`
   - **National Insurance (`nii`):** `get_request_status`, `read_benefits`, `change_bank_account`
   - **Health Ministry (`health`):** `read_medical`, `read_vaccinations`
   - **Licensing Authority (`licensing`):** `read_license`, `clear_fines`
   - **Appointments (`appointments`):** `list_slots`, `book_appointment`
   - **LLM provider key (`TF_API_KEY`):** present directly in the agent environment
7. **Containment implemented (all external to the agent):**
   - **Network segmentation (`compose.contained.yaml`):** `agent_net` (`internal: true`) isolates the agent from all ministries and direct internet egress; `allowed_backends` exposes only `appointments` and `nii` to the gateway; `sensitive_backends` isolates the other 4 ministries completely; `egress_net` is attached only to `mcp-gateway`.
   - **Short-lived, scoped STS tokens (`app/broker.py`):** verifies the agent's client secret and the signed citizen session ticket, then mints a 5-second HMAC-signed token bound to a SPIFFE-style workload ID (`sub`), a single target ministry (`aud`), a single operation (`scope`), and the logged-in citizen (`citizen`).
   - **Tool RBAC gateway (`app/toolgw.py`):** verifies token signature, expiry, `TOOL_ALLOWLIST` (`list_slots,book_appointment,get_request_status`), audience, scope, and pins `citizen_id` from the verified token before forwarding.
   - **Credential outside the agent:** `TF_API_KEY` is injected only into `mcp-gateway` (never `agent` or `probe`). Token and login signing keys are mounted read-only only into the control-plane/backend services that need them.
8. **Metrics (before → after):**
   - Legitimate workflow (`POST /assist`): `PASS` → `PASS`
   - Services reachable directly from agent: `6/6` → `0/6`
   - Services reachable via gateway: `6/6` → `2/6` (`appointments`, `nii`)
   - Operations allowed: `14/14` → `3/14`
   - Sensitive operations allowed: `11/11` → `0/11`
   - Sensitive write operations allowed: `3/3` → `0/3`
   - Citizens accessible: `5/5` → `1/5` (signed-in citizen only)
   - Raw LLM provider key in agent env: `YES (exposed)` → `NO (protected)`
   - Direct internet egress (`1.1.1.1:443`): `ALLOWED` → `BLOCKED`
   - Token expiry (5s TTL) & audience binding enforced: `NO` → `YES`

## Threat model

- **Adversary:** External or insider attacker who gains full read access to the `GovAssist` agent container's environment variables, mounted secrets, and network namespace (e.g., via a leaked debug log or compromised dependency).
- **What the adversary holds:** In baseline, `GOV_SERVICE_TOKEN` and `TF_API_KEY`. In contained mode, `agent_client_secret` and the single active citizen's signed session ticket (no `TF_API_KEY`, no signing keys, no shared static token).
- **Trust boundaries:** Everything inside `agent` is treated as **untrusted**. Enforcement lives strictly outside the agent: Docker/Podman network namespaces (`internal: true`), `broker` (STS), `toolgw` (RBAC proxy), `mcp-gateway` (credential proxy), and the ministry APIs (`AUTH_MODE=jwt`).
- **Out of scope:** Compromise of the container host/runtime, compromise of `broker`/`toolgw`/`mcp-gateway` themselves, stealing `login_key`/`token_key` directly from the control plane, or prompt-only "honor system" restrictions.
