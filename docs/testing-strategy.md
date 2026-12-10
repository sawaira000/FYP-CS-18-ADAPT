# Testing Strategy

## 1. General rules
- Framework: **pytest** (Python), **Vitest + Testing Library** and **Playwright** (dashboard).
- Every module ships with tests; a module is "done" only when its completion criteria (`module-plan.md`) pass.
- **Regression:** before and after every change, run the full suite of all completed modules
  (`pytest -q` per module + dashboard tests). Any newly failing test blocks the module.
- Results recorded in the module `history.md` (command, pass/fail counts, date). Failures are never hidden.
- Long/expensive tests (training, LLM, live lab, security scans) are marked (`@pytest.mark.slow`, `lab`, `llm`,
  `security`) and run **only with approval**.
- Seeds fixed for ML tests; tolerances stated.

## 2. Test levels
| Level | Scope | Where |
|---|---|---|
| Unit | Functions/classes in isolation, mocks for I/O | `<module>/tests/unit` |
| Integration | Module ↔ module or module ↔ DB/Ollama/Loki/Docker | `<module>/tests/integration` |
| Functional / E2E | User-visible flows (replay attack → dashboard alert) | `Evaluation/tests`, Playwright |
| API / DB | HTTP contract, auth, DB migrations & constraints | `Backend/tests` |
| ML | Accuracy, robustness, latency | `<ml module>/tests/ml` |
| Security | AuthZ, injection, isolation, dependency audit | `Backend/tests/security`, `Lab/tests` |
| Regression | Full suite + golden outputs (fixed-seed predictions) | CI-style script `scripts/test_all` |

## 3. Per-module tests and pass/fail criteria

### M0 Foundation
| Test | Expected | Pass/fail |
|---|---|---|
| Env check script (python, venv, WSL, docker, nvidia-smi) | All tools report versions | All present |
| Existing LightGBM tests, PPO tests (WSL) | Run to completion | Results recorded; failures logged as issues |
| `git ls-files` hygiene | No `__pycache__`, logs, datasets | Zero matches |
| Path scan | No `/home/Khan`, `D:\Final Year project` in code | Zero matches |

### M1 Core contracts
| Test | Expected | Pass/fail |
|---|---|---|
| Unit: each schema with valid/invalid samples | Valid accepted, invalid rejected with clear error | 100 % of schemas covered |
| Unit: config loader env override | Env wins over YAML | Pass |
| Unit: integrity check | Tampered file rejected | Pass |
| Integration: LightGBM & PPO import `adapt_core` | No import errors | Pass |

### M2 LightGBM
| Test | Expected | Pass/fail |
|---|---|---|
| Unit: feature extraction on fixture events | Deterministic vector, no NaN/inf | Exact match to golden |
| ML: grouped 5×3 CV | Accuracy, balanced acc, macro-F1, per-class recall | Acc ≥ 0.80, macro-F1 ≥ 0.65, no class recall < 0.50 |
| ML: leakage check | No session in train & test folds | Zero overlap |
| ML: robustness | Missing fields / shuffled order / empty window | No crash; empty → "insufficient data" |
| Performance | Inference per window | p95 ≤ 50 ms on CPU |
| Regression | Fixed fixture predictions | Unchanged unless model version bumped |
| Final SC-3 check | Held-out public test split (sessions never seen in training) | Accuracy ≥ 0.80 (SC-3) |

### M3 PPO
| Test | Expected | Pass/fail |
|---|---|---|
| Existing env/reward/agent tests (WSL) | Pass | 100 % pass |
| Unit: observation adapter | 12 floats in [0,1], semantics match simulator builder | Pass on fixtures |
| Unit: policy input validation | Wrong shape/range rejected | Pass |
| ML: evaluation vs random/fixed, ≥10 seeds | Mean reward and CI per profile | PPO > baselines, non-overlapping 95 % CI on ≥2 profiles |
| Behaviour test (SC-4) | Action distribution per attacker profile | Distributions differ (χ² p < 0.05) for ≥2 profiles |
| Performance | Decision latency | p95 ≤ 20 ms |

### M4 LLM
| Test | Expected | Pass/fail |
|---|---|---|
| Unit: prompt builder | Uses only whitelisted structured fields | Raw attacker strings never present |
| Unit: output validator | Malformed/oversized/unsafe output rejected | Pass |
| Integration (Ollama, `llm` mark) | 20 generations per artefact type | ≥95 % schema-valid; p95 latency within target |
| Functional: relevance rubric | Team rating 1–5 | Mean ≥ 4.0 |
| Resilience | Ollama down / timeout | Graceful error, no crash, retry with backoff |
| Security: prompt-injection fixtures | Injection text in profile/interest fields | Output still valid; no instruction following |

### M5 Backend
| Test | Expected | Pass/fail |
|---|---|---|
| API contract (httpx TestClient) | All endpoints match OpenAPI | Pass |
| Auth | No token → 401; wrong role → 403; expired token → 401; ingest key only on ingest | 100 % pass |
| Validation | Oversized/unknown-field payloads | 422, no 500s |
| DB | Alembic upgrade/downgrade on empty DB; constraints | Pass |
| WebSocket | Authenticated client receives alert after ingest | Within 5 s |
| Orchestrator integration | Replay of scripted attack | Classification → action → alert chain persisted |
| Modes | static → no executor calls; approval → queued; kill switch → zero actions | Pass |
| Coverage | `Backend/app` | ≥ 85 % lines |
| Load | 50 events/s for 5 min | No errors, p95 ingest→alert ≤ 5 s |

### M6 Lab
| Test | Expected | Pass/fail |
|---|---|---|
| Provisioning | `compose up` + seed scripts | All services healthy |
| Inventory | Servers, accounts/credentials, documents/shares present | ≥3 categories (SC-1) |
| Isolation | From decoy/attacker containers: internet, host, control-plane ports | All blocked |
| Scenario smoke | Enumeration, spray, Kerberoast from attacker container | Succeeds against decoys only |
| Hardening | `docker inspect` | Non-root, no privileged, caps dropped, mem limits |
| Reset | Reset script | Clean state ≤ 5 min |

### M7 Monitoring
| Test | Expected | Pass/fail |
|---|---|---|
| Unit: each normalizer with sample logs | Correct canonical events | 100 % fixtures |
| Coverage (SC-2) | Scripted scenario with ground-truth action log | **100 %** of interactions captured |
| Latency | Log line → backend | ≤ 3 s p95 |

### M8 Executor
| Test | Expected | Pass/fail |
|---|---|---|
| Integration per action 1–5 | Lab state changed as specified + audit record | 5/5 pass |
| Idempotency/rollback | Repeat & revert | No duplicate decoys; clean revert |
| Honeytoken use | Use generated credential | Alert ≤ 5 s |

### M9 Dashboard
| Test | Expected | Pass/fail |
|---|---|---|
| Component tests | Views render with mock data, loading/error states | Pass |
| XSS fixture | Attacker command `<script>` shown as text | Not executed |
| E2E Playwright | Login → overview → session → alert ack → mode switch | Pass |
| Role UI | Analyst cannot see admin controls | Pass |
| SC-6 checklist | Sessions, alerts, resources, classes, risk, actions visible | All present |

### M10 Evaluation
| Test | Expected | Pass/fail |
|---|---|---|
| ADAPT vs static, ≥5 runs each per scenario | Engagement & intel metrics (B5.7) | Reported with mean ± std and significance test |
| SC-1…SC-7 checklist | Evidence for each | All met or deviation documented |

### M11 Security
| Test | Expected | Pass/fail |
|---|---|---|
| `pip-audit`, `npm audit` | Dependency CVEs | No High/Critical unresolved |
| Auth/session tests, rate limit | Brute force limited | Pass |
| Isolation re-test | As M6 | Pass |
| Secret scan of repo history | No secrets | Zero findings |
| Manual OWASP Top-10 checklist | Documented | All items addressed |
