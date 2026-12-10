# Missing Requirements

Three clearly separated categories. **Nothing in B or C is in scope until the user approves it.**
- **A — Original proposal requirements** (summary; full list in `proposal-analysis.md`)
- **B — Recommended additions** (needed for a complete, secure, testable project; do *not* change project scope —
  they make stated requirements implementable or verifiable)
- **C — Optional future improvements** (scope-changing; not planned)

## A. From the original proposal
FR-01…FR-16 and SC-1…SC-8 in `proposal-analysis.md`: org profile, AD honeytokens, containerised decoys, fake
shares/DB/docs, centralized logging, monitoring, LightGBM, PPO, Ollama+Llama 3, dynamic redeployment, FastAPI +
WebSockets backend, React dashboard, controlled attacks in lab, static-baseline comparison.

## B. Recommended additions

### B1. Architecture & data contracts
| ID | Addition | Why it is needed |
|---|---|---|
| B1.1 | **Canonical telemetry event schema** (one JSON schema for Windows/Samba AD events, SSH/web/DB/SMB decoy logs) + normalizers | LightGBM is trained on Windows event IDs; Docker decoys emit Linux/app logs. Without normalization the classifier cannot consume lab telemetry (FR-06, FR-08). |
| B1.2 | **Session model**: how events are grouped into attacker sessions (source IP + account + time gap) | Dashboard "sessions" (SC-6) and session-level classification (SC-3) need a definition. |
| B1.3 | **Deception action executor**: maps each PPO action to concrete lab operations (expose decoy, rotate honeytoken creds, plant documents, change decoy service, raise log verbosity) | PPO currently acts only inside CyberBattleSim; FR-11 / SC-4 need real effects. |
| B1.4 | **Observation adapter (sim-to-lab)**: builds the 12-d PPO observation from live telemetry + controller state, identical in meaning to the simulator's | Policy trained in simulation must see the same feature semantics live. |
| B1.5 | **Honeytoken registry**: every generated/planted credential, SPN, document and decoy is registered; any use of one raises a high-confidence alert | Turns LLM output into detection signals; required for SC-2 ground truth. |
| B1.6 | **Static baseline mode**: same lab with adaptation disabled (fixed decoys, action 0 forever) | SC-7 comparison must use identical infrastructure. |

### B2. Database & storage
| ID | Addition |
|---|---|
| B2.1 | Relational DB for sessions, events (index), classifications, actions, generated artefacts, alerts, users, audit log. SQLAlchemy 2 + Alembic migrations. SQLite for dev; PostgreSQL optional (decision D-05). |
| B2.2 | Raw logs stay in Loki; DB stores references + derived data. Retention policy for lab data. |
| B2.3 | Model registry: version, SHA-256, training report per model file. |

### B3. APIs
| ID | Addition |
|---|---|
| B3.1 | Versioned REST API (`/api/v1`) with OpenAPI spec; endpoints for ingestion, sessions, alerts, actions, decoys, org profile, generation, health, metrics. |
| B3.2 | WebSocket channel for live events/alerts with authenticated connections. |
| B3.3 | Consistent error model, pagination, request IDs. |

### B4. Authentication & authorization
| ID | Addition |
|---|---|
| B4.1 | Dashboard login: username + password (Argon2id hash), short-lived JWT access token + refresh, logout. |
| B4.2 | Roles: `admin` (config, mode switch, kill switch), `analyst` (read, acknowledge alerts), `ingest` (API key for log shipper only). |
| B4.3 | Audit log of logins, config changes, every deception action (who/what/when). |

### B5. ML evaluation
| ID | Addition |
|---|---|
| B5.1 | **Explicit label taxonomy** for behavioural classes (proposal names recon, credential access, lateral movement; code uses 4 classes). |
| B5.2 | **SC-3 test set (decided 2026-12-10):** no self-made datasets. Training *and* the ≥80 % test use public datasets only (held-out, session-grouped test split). Scripted attacks in the deception network are used for demonstration and the static-baseline comparison, not as a dataset. Confirm wording with supervisor. |
| B5.3 | Metrics beyond accuracy: balanced accuracy, macro-F1, per-class recall, confusion matrix, session-level accuracy; grouped CV (no session leakage). |
| B5.4 | Risk score definition (e.g. phase severity × confidence × honeytoken hit) with documented thresholds. |
| B5.5 | PPO evaluation: mean episode reward, engagement steps, info gain, detection rate vs. random & fixed baselines, per attacker profile, ≥10 seeds. |
| B5.6 | LLM content evaluation rubric: relevance to org profile/attacker interest, realism (1–5 by both team members), format validity, uniqueness, generation latency. |
| B5.7 | **Engagement/intelligence metrics for SC-7**: dwell time in deception, number of decoy interactions, distinct decoys touched, distinct TTPs observed, honeytoken uses, time-to-first-detection. |

### B6. Security of the platform itself
| ID | Addition |
|---|---|
| B6.1 | Threat model (STRIDE) of ADAPT; attacker is *expected* inside the deception VLAN. |
| B6.2 | Container hardening: non-root, no `--privileged`, cap-drop ALL, read-only FS where possible, no Docker socket in decoys, resource limits, default-deny egress. |
| B6.3 | Network isolation tests: deception network cannot reach control plane, host, or internet. |
| B6.4 | **Prompt-injection defence**: attacker-controlled strings (filenames, commands) never go raw into LLM prompts; only structured, whitelisted features. |
| B6.5 | **Output safety**: LLM output validated (schema, length, no real secrets/PII, no executable content). |
| B6.6 | Dashboard XSS defence: attacker-typed commands are rendered as escaped text only. |
| B6.7 | Telemetry-poisoning guardrails: rate limits on actions, action cool-downs, human-approval mode, kill switch. |
| B6.8 | Secrets in `.env` (git-ignored), `.env.example` committed; pre-commit secret scan. |
| B6.9 | Model file integrity (SHA-256) before `joblib.load` / `PPO.load`. |

### B7. UI/UX
| ID | Addition |
|---|---|
| B7.1 | Views: Overview, Sessions (list + timeline), Alerts, Deception State (decoys/honeytokens), Actions log, Org Profile, Settings (mode: adaptive/static/approval). |
| B7.2 | Wireframes approved before implementation; accessible colours; works at 1366×768 (lab laptops). |

### B8. Deployment & operations
| ID | Addition |
|---|---|
| B8.1 | Docker Compose profiles: `core` (backend, db, Loki), `lab` (decoys, AD), `llm` (Ollama), `dashboard`. |
| B8.2 | **RAM/VRAM budget** per profile for the 16 GB / 4 GB machine (see `ml-plan.md`). |
| B8.3 | One-command start/stop scripts, health checks, reset-lab script for repeatable experiments. |

### B9. Performance targets (proposed numbers — need approval)
| Metric | Target |
|---|---|
| Event ingestion → classification → alert on dashboard | ≤ 5 s (p95) |
| LightGBM inference per window | ≤ 50 ms |
| PPO decision | ≤ 20 ms |
| LLM generation (async, not blocking alerts) | ≤ 60 s per artefact (8B), ≤ 20 s (3B) |
| Sustained ingestion | ≥ 50 events/s |

### B10. Documentation & reproducibility
API reference (OpenAPI), lab build guide, attack-scenario playbooks, evaluation protocol, user manual, model cards,
fixed seeds, pinned dependencies, `history.md` per directory.

### B11. Repository hygiene (from initialization)
Restore root `.gitignore`; untrack `__pycache__` and the 18.8 MB `train_full_out.txt`; remove hardcoded
`/home/Khan` and `D:\Final Year project` paths; keep datasets out of git.

## C. Optional future improvements (not planned; scope change)
- Interactive LLM-driven shell responses on SSH decoys (LLMHoney-style).
- Online / continual RL fine-tuning on live data.
- Sigma-rule / MITRE ATT&CK auto-mapping and threat-intel export (STIX/TAXII).
- SIEM integration (Splunk/Wazuh), email/Slack alerting.
- Multi-tenant org profiles, Kubernetes deployment.
- LLM fine-tuning (LoRA) on deception content.
- SHAP explanations of classifications in the dashboard.
