# Architecture — ADAPT (recommended, pending approval)

Status: **Proposed** (2026-12-09). Based on proposal §4.4 / Fig. 1 plus the recommended additions in
`missing-requirements.md`. Items marked ⚖ need a decision (see `development-roadmap.md` → Decisions).

## 1. Logical view (lab deployment)
```
                ┌──────────────────────── LAB HOST (Windows 11, 16 GB, GTX 1050 Ti) ─────────────────────────┐
                │                                                                                             │
 attacker-net   │  ┌──────────────── DECEPTION NETWORK (Docker bridge, internal, no egress) ─────────────┐   │
 (Kali/impacket │  │  AD / DC ⚖ (Windows Server VM or Samba AD)  · honeytokens: lure users, fake SPNs,   │   │
  container) ───┼─►│  GPP file                                                                            │   │
                │  │  Decoy file share (Samba SMB)  · Decoy DB (PostgreSQL/MySQL, fake records)           │   │
                │  │  Decoy SSH (OpenSSH/Cowrie-style logging) · Decoy web (nginx + fake intranet app)     │   │
                │  └──────────────┬───────────────────────────────────────────▲───────────────────────────┘   │
                │                 │ logs (files/journald/Windows events)       │ deception actions             │
                │  ┌──────────────▼───────────────┐                 ┌─────────┴─────────────┐                 │
                │  │ Log shipper ⚖ (Alloy/Promtail │                 │  Action Executor       │                 │
                │  │ / Winlogbeat) → Loki          │                 │  (Docker API, samba-   │                 │
                │  └──────────────┬───────────────┘                 │  tool/LDAP, file ops)   │                 │
                │                 │                 CONTROL PLANE (separate network, not reachable from decoys)│
                │  ┌──────────────▼───────────────────────────────────────────┴───────────────────────────┐   │
                │  │ FastAPI backend                                                                       │   │
                │  │  ingest → normalize (canonical event) → sessionize → LightGBM (phase, risk)           │   │
                │  │  → observation adapter → PPO policy (action) → executor → [LLM generator] → registry  │   │
                │  │  REST /api/v1 · WebSocket /ws · auth (JWT, roles) · audit log · mode: adaptive/static │   │
                │  └───────┬──────────────────────┬──────────────────────────┬────────────────────────────┘   │
                │          │ SQL                  │ HTTP (localhost)         │ WSS                            │
                │  ┌───────▼──────┐       ┌───────▼────────┐        ┌────────▼─────────┐                      │
                │  │ DB ⚖ SQLite/ │       │ Ollama (GPU)   │        │ React dashboard  │                      │
                │  │ PostgreSQL   │       │ Llama 3 8B Q4 ⚖│        │ (Vite + TS)      │                      │
                │  └──────────────┘       └────────────────┘        └──────────────────┘                      │
                └─────────────────────────────────────────────────────────────────────────────────────────────┘
```

## 2. Components and responsibilities
| Component | Path | Responsibility | Tech |
|---|---|---|---|
| Shared core | `adapt_core/` (new) | Canonical event schema, org-profile schema, config loader, logging, model-integrity check | Python 3.11, Pydantic v2 |
| Behavioural analysis | `AI Modules/LightGBM_Module/` | Window/session features → phase + confidence + risk | LightGBM, scikit-learn |
| Adaptive engine | `AI Modules/PPO_Module/` | Training in CyberBattleSim (WSL); inference policy for backend | SB3, Gymnasium, torch CPU |
| Generative lures | `LLM_Module/` (new) | Prompt templates, Ollama client, output validation, content artefacts | Ollama HTTP API |
| Deception lab | `Lab/` (new) | Compose files, decoy images, AD provisioning, honeytoken seeding, reset scripts | Docker Compose, Samba/Windows Server |
| Monitoring | `Lab/monitoring/` (new) | Log shipping to Loki, parsers | Grafana Loki + Alloy/Promtail |
| Backend | `Backend/` (new) | Orchestration loop, API, WebSocket, DB, auth, executor, registry, modes | FastAPI, SQLAlchemy, Alembic |
| Dashboard | `Dashboard/` (new) | SOC UI | React 18 + TypeScript + Vite |
| Evaluation | `Evaluation/` (new) | Attack scenario scripts, baseline runs, metric reports | Python, pytest |

## 3. Core data flow (one decision cycle)
1. Decoy/AD emits a log line → shipper → Loki; backend tails Loki (or receives push to `/api/v1/ingest`).
2. **Normalizer** converts to `CanonicalEvent{ts, source, host, src_ip, account, event_type, event_id?, resource, command?, outcome, raw_ref}`.
3. **Sessionizer** groups by (src_ip, account) with inactivity timeout (default 15 min) → `Session`.
4. Every window (default 60 s, matching the trained model) → **LightGBM** → `{phase, probs, confidence, risk}`.
5. **Observation adapter** (`LiveSessionObserver`, per-session totals) → 12-d vector (8 attacker + 4 controller features) in [0,1].
6. **PPO policy** → action 0–5 (+ probabilities). Guardrails: cool-down, rate limit, mode (adaptive / static / approval).
7. **Executor** applies the action in the lab; if content is needed, **LLM generator** creates it asynchronously;
   every artefact is stored in the **honeytoken registry**.
8. Results persisted (DB) and pushed over **WebSocket**; alerts raised on honeytoken use or risk ≥ threshold.

## 4. Key interfaces (to be specified in Module 1)
- `CanonicalEvent`, `Session`, `Classification`, `DeceptionDecision`, `GeneratedArtefact`, `Alert`, `OrgProfile` (Pydantic).
- Existing: `ADAPTPredictor.predict_events()` (LightGBM), `NumpyPolicy.decide(observation)` (PPO),
  `ADAPTBridge.run(events, session_id=..., previous_action, exposed_decoys, monitoring_level)`.
- Action IDs (fixed): 0 maintain, 1 expose_new_decoy, 2 rotate_fake_credentials, 3 update_fake_documents,
  4 change_decoy_service, 5 increase_monitoring.

## 5. Runtime environments
| Environment | Used for |
|---|---|
| Windows venv, Python 3.11 ⚖ | Backend, LightGBM, PPO inference, LLM client, tests |
| WSL2 Ubuntu, Python 3.10 | CyberBattleSim + PPO training only |
| Docker Engine (in WSL2) ⚖ | Lab decoys, Loki, optional PostgreSQL |
| Ollama for Windows | LLM inference on the GTX 1050 Ti |
| Node 26 | Dashboard |

## 6. Operating modes
- **Adaptive** (ADAPT): PPO decides, executor acts automatically.
- **Static baseline**: fixed initial decoys, no reshaping (for SC-7).
- **Approval**: PPO proposes, admin approves in dashboard (safe demo mode).
- **Kill switch**: stops all executor actions immediately.

## 7. Design principles
Isolation first · local-only AI · contracts before code · every module runnable and testable alone · CPU fallback ·
config in YAML/.env · no secrets in git · deterministic seeds for experiments.
