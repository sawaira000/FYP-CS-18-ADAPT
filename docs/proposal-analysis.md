# Proposal Analysis — ADAPT (FYP-CS-18)

Source: `ADAPT_FYP_Proposal.pdf` (Namal University, 07 Oct 2026, 16 pages). Analyzed 2026-12-09.
Type: Industrial · Research & Development · Cybersecurity + AI · Period: Oct 2026 – Mar 2027.
Team: Sawaira Tabbasum (AI/backend/dashboard track), Habib-Ur-Rehman (lab/deception/monitoring track). Supervisor: Sir Shahzad Arif.

## 1. Problem and aim
Attackers with valid credentials move through Active Directory (AD) environments undetected; static honeypots are
recognizable. **Aim:** design, build and evaluate ADAPT, an autonomous, adaptive deception platform in an isolated
enterprise-style lab that detects and analyses attacker behaviour and reshapes the deception environment.

Research gaps claimed (§3): AD/identity-layer deception, static content, host-level behavioural analysis,
local/real-time AI, integrated adaptive loop.

## 2. Objectives (§4.1)
| ID | Objective |
|---|---|
| O1 | Integrated, realistic, isolated enterprise-style deception service |
| O2 | Detect and analyse attacker behaviour/intent; give the admin meaningful security information |
| O3 | Environment adapts to observed behaviour (not static) |
| O4 | Generate realistic, context-relevant deceptive resources dynamically |
| O5 | Evaluate via controlled attack scenarios vs. a static deception baseline |

## 3. Functional requirements (from scope §4.2 and methodology §4.4)
| ID | Requirement | Source |
|---|---|---|
| FR-01 | Configurable **organisation profile** (departments, naming conventions, asset types) | §4.2 |
| FR-02 | **AD deception**: fake users, service accounts, credentials, honeytokens (fake SPNs, lure users, GPP files) | §4.2, §6 |
| FR-03 | **Deception network**: virtualised/containerised decoy servers & services (decoy DC, file share, database, web/SSH) | §4.2, §4.4.3 |
| FR-04 | Fake file shares, databases, documents, network resources | §4.2 |
| FR-05 | **Centralized collection and storage** of security/interaction logs (Elastic or Loki) | §4.2, §4.4.4 |
| FR-06 | Monitor login attempts, file access, resource searches, movement between decoys; capture source IP, resource, commands, auth attempts, session, timestamp | §4.2, §4.4.4 |
| FR-07 | Detect AD enumeration, password spraying, Kerberoasting, lateral movement | §4.4.2 |
| FR-08 | **LightGBM** behavioural analysis: patterns, intent, risk level | §4.4.5 |
| FR-09 | **PPO** adaptation engine; reward = engagement + information gain | §4.4.6 |
| FR-10 | **Local Ollama + Llama 3 (8B)** generation of documents, filenames, credentials, records, emails from org profile + attacker interest | §4.4.7, §6.1 |
| FR-11 | **Dynamic deployment / reshaping** of generated decoys into the isolated environment | §4.4.8 |
| FR-12 | **Backend** linking monitoring, AI, deception and dashboard (FastAPI + WebSockets) | §4.2, §6 |
| FR-13 | **Web admin dashboard** (React): sessions, alerts, accessed resources, classifications, risk, adaptive actions, system status, real-time alerts | §4.3, §4.4.9 |
| FR-14 | Continuous feedback loop: activity → telemetry → analysis → decision → generation → deployment | §4.4.10 |
| FR-15 | Controlled attack simulations **only inside the authorised lab** | §4.2 |
| FR-16 | Comparison of ADAPT vs. **static deception baseline** | §4.2, §4.3 |

## 4. Non-functional requirements (stated or implied)
| ID | Requirement | Stated? |
|---|---|---|
| NFR-01 | Isolation: deception VLAN has no route to real data; production isolated | Stated (§4.4.3, Fig. 1) |
| NFR-02 | Local AI: no data leaves the environment (no cloud LLM) | Stated (§3.4) |
| NFR-03 | Real-time operation and alerts | Stated, **no numeric target** |
| NFR-04 | Configurability (org profile) | Stated |
| NFR-05 | Proof-of-concept scale | Stated (§4.2) |
| NFR-06 | Performance, availability, security of the platform itself, usability | **Not stated** → see missing-requirements.md |

## 5. Success criteria (§4.3) — measurable acceptance tests
| ID | Criterion | Measurable? |
|---|---|---|
| SC-1 | ≥3 categories of deceptive resources deployed: servers, accounts/credentials, documents/shares | Yes |
| SC-2 | Monitoring records **100 %** of interactions with those resources in controlled scenarios | Yes (needs ground-truth scenario log) |
| SC-3 | LightGBM ≥ **80 % classification accuracy** on the **controlled attacker-session dataset** | Yes, but dataset & label set undefined |
| SC-4 | PPO modifies the environment in response to ≥ **2 different attacker behavioural patterns** | Yes |
| SC-5 | Llama 3 generates relevant content from org profile + attacker interest | Needs a relevance rubric |
| SC-6 | Dashboard shows sessions, alerts, accessed resources, classifications, risk, adaptive actions in a live demo | Yes |
| SC-7 | ADAPT vs. static baseline: differences in attacker engagement and intelligence collection | Metrics undefined |
| SC-8 | Prototype, documentation, test results, final demo accepted by supervisor | Process |

## 6. ML algorithms, datasets, technologies
| Component | Algorithm / Tool | Data |
|---|---|---|
| Behavioural analysis | LightGBM + scikit-learn | Mordor (OTRF Security-Datasets) — Windows security telemetry |
| Adaptive engine | PPO (Stable-Baselines3, Gymnasium) | CyberBattleSim (Microsoft) simulation |
| Generative lures | Ollama + Llama 3 8B, prompt-based (no fine-tuning) | Org profile + deception state |
| Languages | Python, TypeScript/JavaScript | |
| Containers | Docker, Docker Compose | |
| AD lab | Windows Server or Samba AD | |
| Logging | Promtail + Grafana Loki, or Elastic Stack | |
| Backend | FastAPI + WebSockets | |
| Dashboard | React.js | |

## 7. Cybersecurity requirements in the proposal
- Isolated deception VLAN; management plane (ADAPT control plane) separate (Fig. 1).
- Honeytokens planted in the real AD (fake SPN / lure users) — **in our lab, the "real" AD is a lab AD too**.
- Attack simulation only within the authorised laboratory.
- Local processing of sensitive telemetry.
- Security/isolation testing (Feb 2027, Habib).
Not addressed: authentication/authorization of the platform, hardening of decoys against breakout, prompt-injection
via attacker-controlled data, telemetry poisoning of the ML/RL loop, audit logging, secrets management.

## 8. Inputs, outputs, deliverables
- **Inputs:** org profile (config), telemetry from decoys/AD (auth events, file access, commands, network
  connections), attacker activity generated by controlled scenarios.
- **Outputs:** behavioural class + risk per session, deception action per decision step, generated decoy content,
  deployed decoy changes, alerts, dashboard views, evaluation report (ADAPT vs. static).
- **Deliverables:** working prototype, trained models, documentation, testing results, dissertation contribution,
  final presentation and live demo (Mar 2027).

## 9. Existing implementation vs. proposal (as of 2026-12-09)
| Proposal item | Repo state | Gap |
|---|---|---|
| LightGBM module | Trained on Mordor + EVTX + attack_data + EVTX-to-MITRE; 4 classes; CV acc **75.9 %** | Below SC-3; trained on public data, not the "controlled attacker-session dataset" |
| PPO module | Trained in CyberBattleSim (6 actions, 12-d obs), 2 runs | Simulation only; no executor for the real lab |
| LLM module | — | Not started |
| AD lab, honeytokens, decoys (Habib, Oct–Jan) | **Nothing in repo** | Status unknown — must confirm |
| Monitoring/logging (Jan) | — | Not started |
| Backend, dashboard | — | Not started; `AI Modules/LightGBM_Module/bridge.py` already combines LightGBM→PPO |

## 10. Inconsistencies found in the proposal (documentation fixes, no scope change)
1. **Reference numbering mismatch:** in-text [2] = Wang et al. (ML honeynet), but reference list [2] = Malhotra
   (LLMHoney); in-text [3]/[4]/[5] are also shifted. Reference list [5] is *HoneyGPT* (Wang et al., 2024), a
   different paper from "Research on Dynamic Honeynet Technology Based on ML" discussed in the text.
2. Tools table says LightGBM "analyzes **terminal logs**"; datasets section says **Windows security telemetry** (Mordor).
   The lab will produce both kinds → needs one canonical event schema.
3. Fig. 2 caption says "one-year timeline"; the chart spans Oct 2026 – Mar 2027 (6 months).
4. §4.4.10 says ADAPT "continuously **learns**" — PPO is trained offline; online learning in a live loop is not
   planned and would be risky (see decisions D-09).
5. SC-3 names a "controlled attacker-session dataset" that is not defined anywhere else in the proposal.
6. Exact label set for "behavioural patterns / intent" is never listed (code uses 4 classes; older overview used 7).
