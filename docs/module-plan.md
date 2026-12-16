# Module Plan

Work proceeds **one module at a time**: plan → approval → implement → test → fix → verify → docs + `history.md` →
report → wait for approval. The next module never starts automatically.
Owners follow proposal §5 (H = Habib, S = Sawaira); the assistant implements whichever module is authorized.
Effort is in person-days (pd) for one developer; estimates include tests and docs.

Dependency order:
```
M0 → M1 → M2 ─┐
          M3 ─┼→ M5 → M8 → M9 → M10 → M11
          M4 ─┘     ↑
          M6 → M7 ──┘
```
M2/M3/M4 depend only on M1; M6/M7 (lab track) depend only on M0 and can be done by the other team member in parallel.

### The four main components (agreed 2026-12-10) → modules
| Component | Modules | Notes |
|---|---|---|
| 1. AI modules (LightGBM, PPO, Llama 3) | M2, M3, M4 | Trained/evaluated on **public datasets only** (Mordor, EVTX-ATTACK-SAMPLES, attack_data, EVTX-to-MITRE, CyberBattleSim); Llama 3 is pre-trained, not trained by us |
| 2. Seeding scripts | M6 (initial seeding), M8 (re-seeding on PPO actions) | Fill the deception network from the org profile: fake AD users, SPN service accounts, GPP password lure, shares, documents, DB records; Llama 3 output used when re-seeding |
| 3. Deception VLAN (the lab / deception network) | M6, M7, M8 | Isolated Docker network with decoys, logging and attacker container. **Kept in scope.** It runs and demonstrates the trained models; no dataset is recorded from it |
| 4. Dashboard | M5 (backend), M9 (React UI) | Integrates all components; live view of sessions, alerts and actions |

M0, M1 (foundation, shared contracts), M10 (evaluation) and M11 (hardening + final package) support all four.
**Final package:** one-command install & run (Docker Compose + setup script) starting the deception VLAN, seeding,
AI services, backend and dashboard together — delivered in M11.

---

## M0 — Foundation & Environment  (S+H · 2–3 pd)
**Purpose:** a reproducible, clean base so every later module can be run and tested.
**Features:** root `.gitignore`; untrack caches/large logs; Python 3.11 venv (Windows); WSL2 + Ubuntu + Python 3.10 +
CyberBattleSim; Docker Engine in WSL2; `requirements/*.txt` pinned; `.env.example`; `pyproject.toml` with
ruff + pytest config; `Datasets/` (raw) + `data/` (processed) layout, both git-ignored (ADR-017); dataset acquisition; remove hardcoded paths in scripts.
**Technologies:** Python 3.11/3.10, pip/venv, WSL2, Docker Engine, Git.
**Dependencies:** user approvals for installs (Python 3.11, WSL2, Docker, packages) and git changes.
**Steps:** 1) approve installs; 2) install & verify; 3) hygiene changes (approval for untracking/deleting);
4) download datasets to git-ignored `Datasets/` (ADR-017; `data/` holds processed files); 5) run existing LightGBM + PPO tests as baseline.
**Outputs:** working envs, `docs/setup.md` updated, baseline test report.
**Done when:** `pytest` runs for both modules (results recorded, failures logged as issues); `git status` shows no
tracked caches; no absolute user paths in code.

## M1 — Shared Core & Contracts  (S · 3 pd)
**Purpose:** single source of truth for data shapes used by every module.
**Features:** `adapt_core/` package: `CanonicalEvent`, `Session`, `Classification`, `DeceptionDecision`,
`GeneratedArtefact`, `Alert`, `OrgProfile` (Pydantic v2); YAML config loader with env overrides; structured logging;
SHA-256 model-integrity helper; sample org profile `config/org_profile.example.yaml`; mapping table Windows Event ID /
Samba / SSH / web / DB log → canonical `event_type`.
**Technologies:** Pydantic v2, PyYAML, pytest.
**Dependencies:** M0.
**Steps:** draft schemas → review with user → implement → property/validation tests → docs.
**Outputs:** `adapt_core/`, `docs/data-contracts.md`.
**Done when:** 100 % of schemas have validation tests (valid + invalid cases); both existing modules can import the package.

## M2 — Behavioural Analysis (LightGBM)  (S · 5–7 pd)
**Purpose:** classify attacker behaviour/intent and risk (FR-08, SC-3).
**Features:** reproduce current model; fix label taxonomy (decision D-08); accept `CanonicalEvent` windows; improve
balanced performance (class weighting, feature review, session-grouped CV, threshold tuning); defined risk score;
model card; versioned artefacts + hashes; `predict` API ≤ 50 ms.
**Technologies:** LightGBM, scikit-learn, pandas (CPU).
**Dependencies:** M0 datasets, M1 schemas. Public datasets only (no self-made data); SC-3 is measured on a held-out public test split.
**Steps:** reproduce report → error analysis (confusion matrix) → improvements one at a time (each logged) →
**training runs need approval** → write new model files (never overwrite) → update predictor + tests.
**Outputs:** new model version, training report, `ml-documentation.md` update.
**Done when:** grouped-CV accuracy ≥ 0.80 **and** macro-F1 ≥ 0.65 on public data; predictor tests pass; latency target met.

## M3 — Adaptive Engine (PPO)  (S · 4–5 pd)
**Purpose:** choose deception actions (FR-09, SC-4).
**Features:** reproduce tests and evaluation in WSL; verify the 12-d observation contract against `bridge.py`;
**observation adapter** from live session state; inference wrapper usable from Windows backend (SB3 + CPU torch, no
CyberBattleSim); behaviour-pattern demo showing different action distributions per attacker profile; optional
retraining only if evaluation fails (approval).
**Technologies:** SB3, Gymnasium, torch CPU, CyberBattleSim (WSL).
**Dependencies:** M0 (WSL), M1.
**Outputs:** evaluation report (PPO vs random vs fixed, ≥10 seeds, per profile), adapter module.
**Done when:** PPO mean reward > both baselines with non-overlapping 95 % CI on ≥2 profiles; action distribution
differs between ≥2 attacker profiles (SC-4 evidence); inference ≤ 20 ms.

## M4 — Generative Lures (Ollama + Llama 3)  (S · 4–5 pd)
**Purpose:** generate org-specific deceptive content (FR-10, SC-5).
**Features:** `LLM_Module/`: Ollama client (timeouts, retries), prompt templates per artefact type (document,
filename, credential, DB records, email), inputs = `OrgProfile` + structured attacker-interest features only
(no raw attacker strings), JSON-schema output validation, synthetic-credential policy (format + entropy, tagged in
registry), caching, model switch 8B ↔ 3B fallback.
**Technologies:** Ollama, `httpx`, Pydantic, Jinja2 templates.
**Dependencies:** M1; Ollama install (approval); model download (~4.7 GB, approval).
**Outputs:** generator library + CLI, sample artefacts, evaluation rubric results.
**Done when:** ≥95 % of generations pass schema validation; mean relevance score ≥4/5 on 20 samples rated by the team;
p95 latency within target; works with LLM offline (graceful error).

## M5 — Backend Core (FastAPI)  (S · 7–9 pd)
**Purpose:** orchestrate the loop and serve the dashboard (FR-12, FR-14).
**Features:** `/api/v1` (ingest, sessions, events, classifications, actions, decoys, alerts, org-profile, generate,
health); WebSocket `/ws`; SQLAlchemy + Alembic; auth (Argon2id, JWT, roles, API key for ingest); audit log;
orchestrator (normalize → sessionize → LightGBM → adapter → PPO → executor interface → LLM async); modes
adaptive/static/approval + kill switch; rate limits, CORS allow-list; **event replay tool** (feeds dataset events so the
loop works before the lab exists).
**Technologies:** FastAPI, Uvicorn, SQLAlchemy 2, Alembic, python-jose/PyJWT, argon2-cffi, slowapi.
**Dependencies:** M1–M4 (executor stubbed until M8). **DB schema needs approval.**
**Outputs:** running API with OpenAPI docs, replay demo.
**Done when:** API/DB tests ≥ 85 % line coverage of `Backend/app`; replayed attack produces classification → action →
alert end-to-end; auth tests (no token → 401, wrong role → 403) pass; p95 ingest→alert ≤ 5 s on replay.

## M6 — Deception Lab Infrastructure  (H · 8–10 pd)
**Purpose:** realistic, isolated enterprise-style environment (FR-02/03/04, SC-1, NFR-01).
**Features:** AD domain (decision D-03) with OUs from org profile; honeytokens (lure users, fake SPNs for Kerberoasting,
GPP file with fake cpassword); decoy file share, decoy DB with fake records, decoy SSH and web; attacker container
(Kali tools) on a separate network that can reach only decoys; Compose profiles; reset script; container hardening.
**Technologies:** Docker Compose, Samba AD / Windows Server eval, OpenSSH, nginx, PostgreSQL/MySQL, PowerShell/samba-tool.
**Dependencies:** M0 (WSL2/Docker). Independent of AI modules.
**Outputs:** `Lab/` compose stack, provisioning scripts, lab guide.
**Done when:** ≥3 resource categories deployed (SC-1); isolation tests pass (decoy → internet/host/control-plane blocked);
scripted Kerberoast/spray/enumeration from attacker container succeed against decoys only; one-command reset ≤ 5 min.

## M7 — Monitoring & Telemetry  (H · 4–5 pd)
**Purpose:** centralized, complete interaction logging (FR-05/06, SC-2).
**Features:** log shipper (Alloy or Promtail ⚖) + Loki; parsers for AD auth/Kerberos events, SMB access, SSH auth &
commands, web access, DB queries; normalizers → `CanonicalEvent`; push/pull into backend `/ingest`; ground-truth
scenario logger for coverage measurement.
**Technologies:** Grafana Loki, Alloy/Promtail, (Winlogbeat if Windows Server), Python normalizers.
**Dependencies:** M1, M6; M5 for ingestion endpoint.
**Done when:** every interaction in a scripted scenario appears as a canonical event (**100 % coverage, SC-2**);
end-to-end lag ≤ 3 s; normalizer unit tests for every log type.

## M8 — Action Executor & Honeytoken Registry  (S+H · 5–6 pd)
**Purpose:** dynamic deployment/reshaping in the real lab (FR-11, SC-4).
**Features:** executor implementing actions 1–5 against the lab (start/expose decoy container, rotate AD lure
passwords & SPNs, plant/replace LLM documents in shares, swap decoy service/port, raise logging level); idempotent,
reversible, audited; registry of every artefact; alert on any honeytoken use.
**Dependencies:** M4, M5, M6, M7. **Execution against lab requires approval.**
**Done when:** each action has an integration test that verifies the lab state change and its audit record; rollback works;
honeytoken use raises an alert within 5 s.

## M9 — Admin Dashboard (React)  (S · 8–9 pd)
**Purpose:** SOC view (FR-13, SC-6).
**Features:** login; Overview (KPIs, live feed); Sessions list + timeline; Alerts (ack); Deception state (decoys,
honeytokens, generated content); Actions log + approval queue; Org profile editor; Settings (mode, kill switch); live
WebSocket updates; role-aware UI; escaped rendering of attacker strings.
**Technologies:** React 18, TypeScript, Vite, React Router, TanStack Query, a charting lib, Vitest + Testing Library, Playwright.
**Dependencies:** M5 (API). Wireframes need approval.
**Done when:** all SC-6 items visible in a replay demo; component tests pass; Playwright smoke (login → session → alert)
passes; no `dangerouslySetInnerHTML`.

## M10 — Attack Scenarios & Evaluation  (S+H · 6–8 pd)
**Purpose:** prove success criteria (SC-1, SC-2, SC-3, SC-4, SC-6, SC-7).
**Features:** scripted scenarios (≥4: AD enumeration, password spraying, Kerberoasting, lateral movement/SMB, data
theft) run from the attacker container inside the deception network; live classification of each scenario shown on the
dashboard (demonstration only — no dataset is recorded and no model is retrained on lab data); LightGBM's SC-3 result
is the held-out public test-set result from M2; ADAPT vs static baseline runs (≥5 repeats each); metrics report.
**Dependencies:** M2–M9.
**Done when:** evaluation report with all SC metrics, statistical comparison, and raw results archived.

## M11 — Hardening, Security Testing & Final Delivery  (S+H · 5–6 pd)
**Purpose:** security assurance and deliverables (SC-8).
**Features:** threat-model review; dependency audit (`pip-audit`, `npm audit`); auth/API negative tests; isolation
re-test; prompt-injection tests; final docs (user manual, API, lab guide, model cards); demo script + video; slides.
**Dependencies:** all. **Security scans require approval.**
**Done when:** no open High/Critical findings; all docs complete; demo runs from clean start using documented steps.

---

## Effort summary
| Module | pd (range) | Proposed window |
|---|---|---|
| M0 Foundation | 2–3 | Dec wk 2 |
| M1 Core contracts | 3 | Dec wk 2–3 |
| M2 LightGBM | 5–7 | Dec wk 3–4 |
| M3 PPO | 4–5 | Dec wk 4 – Jan wk 1 |
| M4 LLM | 4–5 | Jan wk 1–2 |
| M5 Backend | 7–9 | Jan wk 2–4 |
| M6 Lab | 8–10 | Dec–Jan (parallel, H) |
| M7 Monitoring | 4–5 | Jan wk 3–4 (H) |
| M8 Executor | 5–6 | Feb wk 1–2 |
| M9 Dashboard | 8–9 | Feb wk 1–3 |
| M10 Evaluation | 6–8 | Feb wk 4 – Mar wk 2 |
| M11 Hardening & delivery | 5–6 | Mar wk 2–4 |
| **Total** | **61–76 pd** | ≈ 16 calendar weeks available (2026-12-09 → 2027-03-31) |
With two people working in parallel tracks this fits, with roughly 2–3 weeks of buffer. With one developer it does **not**
fit without cutting scope (see risks in `development-roadmap.md`).
