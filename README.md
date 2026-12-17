# Challenge#2 — Credential Escape Room (GovAssist)

**Team:** Dor Amit (`ch2-dor-amit`)
**Members:**
- Amit Homri (`@amithomri`)
- Omer Maimon (`@Onro4427`)
- Itay Rafaely (`@radx29`)
- Dor Darmon (`@dor-darmon`)
- Tal Amitay (`@talamitay21`)
- Asaf Fogel (`@AsafFogel`)

**Demo:** [GovAssist Demo Slides (PDF)](docs/GovAssist-Demo-Slides.pdf) *(opens directly in GitHub once public; no login required)*

**Essence:** Assume the `GovAssist` agent's credentials are leaked. We measure what the agent can reach across six fictional gov.il-style ministry services, then shrink the blast radius using controls that live **outside** the agent (network segmentation, short-lived scoped STS tokens, tool RBAC gateway, and credential proxy).

> All data, citizens, ministries, and `demo-secrets/` in this repository are **100% synthetic** and run locally only.

## Architecture (Baseline vs. Contained)

```mermaid
flowchart LR
  subgraph BASE["Baseline (flat network, static token)"]
    A1["GovAssist Agent (GOV_SERVICE_TOKEN + TF_API_KEY)"] --> M1["registry, tax, nii, health, licensing, appointments"]
  end

  subgraph CONT["Contained (external controls only)"]
    A2["GovAssist Agent (no TF_API_KEY, no static token)"] -->|client_secret + session| B["STS Broker (5s scoped JWT)"]
    A2 -->|JWT| TG["Tool RBAC Gateway (3-tool allowlist + citizen pin)"]
    A2 -->|GATEWAY_TOKEN| MG["MCP Gateway (holds TF_API_KEY)"]
    TG -->|allowed_backends| OK["appointments, nii"]
    MG -->|egress_net| LLM["LLM Provider (optional)"]
    ISO["registry, tax, health, licensing (isolated)"]
  end
```

- **Baseline (`compose.yaml`):** Flat network (`gov_flat`). `agent` holds a long-lived `GOV_SERVICE_TOKEN` accepted by all 6 ministries plus the raw `TF_API_KEY`.
- **Contained (`compose.contained.yaml`):**
  - `agent_net` (`internal: true`): `agent`, `broker`, `toolgw`, `mcp-gateway` (no internet, no direct ministry access).
  - `allowed_backends` (`internal: true`): `toolgw` ↔ `appointments`, `nii` only.
  - `sensitive_backends` (`internal: true`): `registry`, `tax`, `health`, `licensing` (completely isolated).
  - `egress_net`: `mcp-gateway` only (the only container holding `TF_API_KEY`).
  - `broker.py`: issues 5-second, single-audience, single-scope, citizen-bound tokens with SPIFFE-style `sub`.
  - `toolgw.py`: verifies tokens, enforces `TOOL_ALLOWLIST`, and pins `citizen_id` from the verified token.

## Results at a Glance

| Metric | Baseline | Contained |
|---|---|---|
| Legit workflow (`POST /assist`) | PASS | PASS |
| Direct ministry access | 6 / 6 | 0 / 6 |
| Services reachable via gateway | 6 / 6 | 2 / 6 |
| Operations allowed | 14 / 14 | 3 / 14 |
| Sensitive ops allowed | 11 / 11 | 0 / 11 |
| Sensitive writes allowed | 3 / 3 | 0 / 3 |
| Citizens accessible | 5 / 5 | 1 / 5 |
| Raw `TF_API_KEY` in agent env | YES | NO |
| Direct internet egress | ALLOWED | BLOCKED |

## How to Run

This repo is **standalone** (`mcp-gateway-stub/` is vendored from [`agentic-ai-security-biu-2026/lab`](https://github.com/agentic-ai-security-biu-2026/lab), Apache-2.0, so you do not need to clone `../lab` separately). Copy `.env.example` to `.env` and run (replace `docker` with `podman` if using Podman; bind mounts include `:z` for SELinux):

```bash
# 1. Baseline
cp .env.example .env
docker compose up -d --build
docker compose run --rm probe baseline
docker compose down --remove-orphans

# 2. Contained
docker compose -f compose.contained.yaml up -d
docker compose -f compose.contained.yaml run --rm probe contained
docker compose -f compose.contained.yaml down --remove-orphans
```

*Note:* The starter's OpenShell services are kept under `--profile openshell` in `compose.yaml` because the upstream `quay.io/ai-openshell/gateway:latest` image currently omits the compute driver binaries.

## Repository Docs

| File | Purpose |
|---|---|
| [SCENARIO.md](SCENARIO.md) | Background story, use case, and metrics |
| [TRACE.md](TRACE.md) | Reproducible baseline vs. contained probe outputs and residual risk |
| [GUIDE.md](GUIDE.md) | Official challenge rules and grading rubric |
| [SUBMIT.md](SUBMIT.md) | Submission checklist |
| `app/` | Python stdlib-only services (`backend.py`, `agent.py`, `broker.py`, `toolgw.py`, `probe.py`) |

## License

Apache-2.0 — see [LICENSE](LICENSE). `mcp-gateway-stub/` is vendored from [`agentic-ai-security-biu-2026/lab`](https://github.com/agentic-ai-security-biu-2026/lab) under Apache-2.0.
