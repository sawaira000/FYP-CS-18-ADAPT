# Development Roadmap

Status: **Proposed — awaiting approval** (2026-12-09). Supersedes the provisional table in `roadmap.md`.
Hard deadline: final demo/report by end of March 2027 (≈16 weeks from today).

## 1. Step-by-step implementation sequence
| # | Step | Module | Gate (needs user approval before) |
|---|---|---|---|
| 1 | Approve this plan + decisions D-01…D-12 | — | ✅ required |
| 2 | Confirm status of Habib's lab track (anything built outside the repo?) | — | answer required |
| 3 | Install Python 3.11 venv; pin requirements | M0 | install |
| 4 | Install WSL2 + Ubuntu + Python 3.10 + CyberBattleSim | M0 | install, admin |
| 5 | Install Docker Engine in WSL2 | M0 | install, admin |
| 6 | Repo hygiene (.gitignore, untrack caches/log, fix paths) | M0 | file deletion + commit |
| 7 | Download datasets into git-ignored `Datasets/` (ADR-017) | M0 | external access |
| 8 | Run existing tests → baseline report | M0 | — |
| 9 | `adapt_core` schemas + org profile + event mapping | M1 | schema review |
| 10 | LightGBM reproduce → improve → new model version | M2 | each training run |
| 11 | PPO reproduce tests/eval → observation adapter → inference wrapper | M3 | any retraining |
| 12 | Install Ollama + pull model; build generator + validation | M4 | install, 4.7 GB download |
| 13 | Backend: DB schema, auth, API, orchestrator, replay tool | M5 | DB schema |
| 14 | Lab: AD + honeytokens + decoys + isolation (parallel track) | M6 | lab VM/images, attack tools |
| 15 | Monitoring: shipper + Loki + normalizers + ingestion | M7 | — |
| 16 | Executor + honeytoken registry against live lab | M8 | first live execution |
| 17 | Dashboard wireframes → implementation | M9 | wireframes |
| 18 | Attack scenarios in the deception network, ADAPT vs static evaluation | M10 | attack runs (own lab only) |
| 19 | Security testing, hardening, final docs, demo, slides | M11 | security scans |

## 2. Timeline (calendar)
| Period | Track S (AI/backend/UI) | Track H (lab/monitoring) |
|---|---|---|
| Dec 9 – Dec 20 | M0, M1 | M0, start M6 |
| Dec 21 – Jan 3 | M2, M3 | M6 |
| Jan 4 – Jan 17 | M4, start M5 | M6 finish, M7 |
| Jan 18 – Jan 31 | M5 | M7, start M8 |
| Feb 1 – Feb 21 | M9 | M8, isolation tests |
| Feb 22 – Mar 14 | M10 (both) | M10 (both) |
| Mar 15 – Mar 31 | M11, report, demo | M11, report, demo |
Milestones: **MS1** core contracts + both ML modules verified (Jan 3) · **MS2** replay end-to-end through backend
(Jan 31) · **MS3** live lab loop with dashboard (Feb 21) · **MS4** evaluation complete (Mar 14) · **MS5** final demo (Mar 31).

## 3. Decisions requiring approval
| ID | Decision | Recommendation | Alternatives |
|---|---|---|---|
| D-01 | Approve module order M0→M11, one at a time | As in `module-plan.md` | — |
| D-02 | Python runtimes | Windows venv **Python 3.11** for backend/LightGBM/inference; WSL **3.10** only for CyberBattleSim training | Everything in WSL/Docker |
| D-03 | AD implementation | **Samba AD in Docker** (≈0.5 GB RAM) + normalization layer | Windows Server 2022 eval VM (≈4 GB RAM; native 4624/4769 events, closer to Mordor training data) |
| D-04 | Container runtime | **Docker Engine inside WSL2** (lighter, no Desktop licence question) | Docker Desktop |
| D-05 | Database | **SQLite** + SQLAlchemy/Alembic (zero-ops; swap later) | PostgreSQL container |
| D-06 | Logging stack | **Grafana Loki + Grafana Alloy** (Promtail is deprecated by Grafana in favour of Alloy) | Promtail (as in proposal), Elastic (≈4 GB+ RAM — not recommended on 16 GB) |
| D-07 | LLM model | **Llama 3 8B Q4 primary** (proposal fidelity, async generation) + **3B fallback** in config | 3B only (faster, lower quality) |
| D-08 | Behavioural label taxonomy | 5 classes: reconnaissance/discovery, credential_access, lateral_movement, privilege_escalation/persistence, other_post_exploitation (+ `benign` only if lab benign data recorded) | Keep current 4-class `adapt4` |
| D-09 | Online learning | **No online RL** in the live loop; PPO trained offline, frozen at runtime | Continual learning (future work) |
| D-10 | Default runtime mode for demo | **Approval mode** available; adaptive mode for evaluation runs | Adaptive only |
| D-11 | Accept recommended additions B1–B11 | Accept B1–B8, B10, B11; B9 numeric targets as proposed | Accept subset |
| D-12 | Dashboard stack | React 18 + **TypeScript** + Vite | Plain JavaScript |

## 4. Risks
| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Lab track (Oct–Jan per proposal) not started in repo | High | High | Confirm status now; Samba-in-Docker keeps M6 small; replay tool lets M5/M9 proceed without lab |
| LightGBM < 80 % on the held-out public test set, or weak on live deception-network logs (domain shift) | High | High | Canonical event features, class balancing, grouped CV on public data only; report balanced metrics honestly |
| Sim-to-lab gap for PPO | Medium | High | Observation adapter with identical semantics; SC-4 demonstrated by action distributions per behaviour |
| 16 GB RAM insufficient when lab + LLM + backend run together | Medium | High | RAM budget per compose profile; Samba AD; Loki not Elastic; generate content before/between attack phases; 3B fallback |
| Llama 3 8B too slow on 4 GB VRAM | Medium | Medium | Async generation + cache + 3B fallback |
| WSL2/Docker install issues on Enterprise-managed Windows | Medium | High | Do M0 first; fallback: Docker on a second machine/VM |
| Hallucinated / unsafe LLM output | Medium | Medium | Schema validation, filters, templates |
| Attacker pivots from decoys to host | Low | High | Internal Docker networks, no egress, hardening, isolation tests |
| Schedule overrun | Medium | High | One module at a time with strict DoD; cut list: approval mode, DB records decoy, email artefacts |

## 5. Hardware limitations (summary — details in `ml-plan.md`)
GTX 1050 Ti 4 GB (Pascal) → only quantized LLM inference on GPU; LightGBM/PPO on CPU; no GPU training planned.
16 GB RAM is the real bottleneck for running lab + LLM + backend simultaneously.
