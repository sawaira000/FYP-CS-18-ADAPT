# ADAPT — Project Complete Overview & Execution Guide

**Project:** ADAPT (Autonomous Dynamic AI-Driven Deception Platform for Proactive Attack Detection)  
**Team:** Sawaira Tabbasum (NUM-BSCS-2023-17), Habib-Ur-Rehman (NUM-BSCS-2023-12)  
**Supervisor:** Sir Shahzad Arif  
**Timeline:** October 2026 – March 2027

---

## 📋 What You Have Built — Complete Status

### ✅ 1. PPO Module (DONE — 100%)
**Location:** `AI Modules/PPO_Module/`

**What it does:**
- Uses Microsoft CyberBattleSim to simulate a 14-node network with 4 decoy servers
- Trains a Proximal Policy Optimization (PPO) agent to decide which of 6 deception actions to take:
  - 0: maintain_deception (no-op)
  - 1: expose_new_decoy
  - 2: rotate_fake_credentials
  - 3: update_fake_documents
  - 4: change_decoy_service
  - 5: increase_monitoring
- Takes a 12-feature observation vector in [0,1]:
  - 8 features from attacker behavior (activity, discovery, credential_access, lateral_movement, decoy_interaction, information_gain, detection, attacker_progression)
  - 4 features from ADAPT controller state (previous_action, deception_configuration, monitoring_level, last_action_success)
- Reward function based on attacker engagement, information gain, detection, and penalties for unnecessary actions

**Files:**
- `environment/` — Gymnasium environment, observation builder, reward function, action mapper, CyberBattleSim adapter
- `agent/` — PPO agent wrapper (Stable-Baselines3), policy interface for FastAPI
- `training/` — Training pipeline (`train.py`), callbacks, checkpoint manager
- `evaluation/` — Evaluation against random and fixed baselines
- `tests/` — 27 passing tests
- `models/` — Saved trained PPO models
- `README.md` — Full documentation

**Status:** ✅ COMPLETE — trained, tested, documented. Runs in WSL Ubuntu with Python 3.10.

---

###  🟡 2. LightGBM Module (IN PROGRESS — 95%)
**Location:** `AI Modules/LightGBM_Module/`

**What it does:**
- Loads Windows Security event logs from **3 real datasets**:
  1. **Security-Datasets-master (Mordor)** — ~102 zip files with JSON-Lines event logs (credential_access, discovery, lateral_movement, execution, privilege_escalation)
  2. **EVTX-ATTACK-SAMPLES** — Pre-processed CSV with 16k events across 8 MITRE ATT&CK tactics
  3. (attack_data is YAML metadata — optional, we focus on 1 & 2)
- Extracts the same 12-feature observation vector used by PPO
- Trains a LightGBM multi-class classifier to predict attack phase (0–6):
  - 0 = benign (synthetic)
  - 1 = reconnaissance
  - 2 = credential_access
  - 3 = lateral_movement
  - 4 = discovery
  - 5 = execution
  - 6 = privilege_escalation
- Target: **≥80% classification accuracy** (proposal requirement)
- Outputs: trained model, scaler, label encoder, feature importances, full metrics report

**Files:**
- `unified_data_loader.py` ✅ — Loads and combines all 3 datasets into one DataFrame
- `feature_engineering.py` ✅ — Extracts 12 features from raw Windows event logs
- `train.py` ✅ — Full training pipeline with cross-validation
- `predict.py` ✅ — Real-time predictor (called by FastAPI backend)
- `evaluate.py` ✅ — Evaluation script (accuracy, confusion matrix, feature importances)
- `config/lgbm_config.yaml` ✅ — Hyperparameters, event IDs, PPO feature mapping
- `models/` — Will contain saved models after training

**Status:** 🟡 95% — Code written and ready. Need to run training once to verify ≥80% accuracy.

---

### ❌ 3. LLM/Ollama Module (NOT STARTED)
**What it needs to do:**
- Use Ollama with Llama 3 (8B, local model) to generate fake deceptive content:
  - Fake documents (e.g., "Q4_Financial_Report_CONFIDENTIAL.docx")
  - Fake credentials (e.g., "admin_backup_2024", "financedb_sa")
  - Fake file/folder names relevant to the simulated organization
- Input: Organization profile (company name, departments, naming conventions) + PPO decision context
- Output: Text strings that the deception environment plants in decoy shares/nodes

**Files needed:**
- `AI Modules/LLM_Module/generator.py` — Ollama API wrapper
- `AI Modules/LLM_Module/prompts.py` — Prompt templates
- `AI Modules/LLM_Module/config.yaml` — Model config (Llama 3 8B)

**Timeline:** Jan 2027 (your original timeline from proposal)

---

### ❌ 4. FastAPI Backend (NOT STARTED)
**What it needs to do:**
- REST API that ties everything together:
  - Receives Windows event logs from the monitoring/logging layer
  - Calls `LightGBM predict.py` to classify attacker behavior → 12-feature observation
  - Calls `PPO agent/policy.py` to decide which deception action to take
  - Calls `LLM generator.py` (if needed) to generate fresh fake content
  - Applies the action to the deception environment (via action_mapper interface)
  - Logs all activity and sends alerts to dashboard
- WebSocket endpoint for real-time dashboard updates

**Files needed:**
- `Backend/main.py` — FastAPI app
- `Backend/routes/` — API endpoints
- `Backend/models/` — Pydantic schemas
- `Backend/services/` — Business logic (LightGBM, PPO, LLM integration)

**Timeline:** Jan–Feb 2027

---

### ❌ 5. React Dashboard (NOT STARTED)
**What it needs to do:**
- Real-time SOC analyst interface showing:
  - Active attacker sessions
  - Attack phase classification (from LightGBM)
  - ADAPT actions taken (from PPO)
  - Decoy interaction events
  - Risk scores and alerts
  - System configuration (exposed decoys, monitoring level)

**Files needed:**
- `Dashboard/src/` — React components
- `Dashboard/src/services/api.ts` — WebSocket client for FastAPI

**Timeline:** Feb 2027

---

## 🚀 How the Complete System Will Work (Real-World Scenario)

### **Deployment Architecture**

```
┌─────────────────────────────────────────────────────────────────┐
│                 ENTERPRISE NETWORK (REAL)                       │
│  ┌────────────┐  ┌────────────┐  ┌────────────┐                │
│  │ Employee   │  │ Domain     │  │ File       │                │
│  │ Workstation│──│ Controller │──│ Server     │                │
│  └────────────┘  └────────────┘  └────────────┘                │
│         │                │                                       │
│         └────────────────┴──────────────┐                       │
│                                          │                       │
│  ┌───────────────────────────────────────▼────────────────────┐ │
│  │         SIEM / Logging (ELK, Splunk, Grafana Loki)         │ │
│  │  Collects: Windows Event Logs (4624, 4625, 4768, …)        │ │
│  └───────────────────────────────────────┬────────────────────┘ │
└──────────────────────────────────────────┼──────────────────────┘
                                           │ event logs (JSON)
                                           ▼
┌─────────────────────────────────────────────────────────────────┐
│                     ADAPT PLATFORM (ISOLATED)                    │
│  ┌────────────────────────────────────────────────────────────┐ │
│  │                    FastAPI Backend                         │ │
│  │  - Receives event logs via REST API                        │ │
│  │  - Parses Windows EventID + timestamp + fields             │ │
│  └────────────────────┬───────────────────────────────────────┘ │
│                       │                                          │
│         ┌─────────────┼──────────────┐                          │
│         ▼             ▼              ▼                          │
│  ┌────────────┐ ┌───────────┐ ┌────────────────┐              │
│  │  LightGBM  │ │    PPO    │ │  Ollama/Llama3 │              │
│  │ Behavioral │ │  Adaptive │ │   Generative   │              │
│  │ Classifier │ │ Deception │ │    Content     │              │
│  └──────┬─────┘ └─────┬─────┘ └────────┬───────┘              │
│         │             │                  │                      │
│         └─────────────┼──────────────────┘                      │
│                       ▼                                          │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │          Deception Environment (Isolated VLAN)          │   │
│  │  - 4 Decoy Servers (AD, file share, DB, SSH)            │   │
│  │  - Fake credentials, documents, services                │   │
│  │  - Honeytokens (fake SPNs, lure accounts)               │   │
│  │  - Monitoring level abstraction                         │   │
│  └─────────────────────────────────────────────────────────┘   │
│                       │ telemetry                                │
│                       ▼                                          │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │            React Dashboard (SOC Analyst UI)             │   │
│  │  - Attack sessions, alerts, risk scores                 │   │
│  │  - Deception actions taken                              │   │
│  │  - System configuration                                 │   │
│  └─────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

### **Execution Flow (Real Attack Detection)**

1. **Attacker gains foothold** → compromises employee workstation via phishing
2. **Attacker performs discovery** → enumerates AD users, queries SPNs
3. **Windows generates event logs** → EventID 4662 (AD object access), 4688 (process creation)
4. **SIEM forwards logs to ADAPT** → FastAPI receives JSON event stream
5. **LightGBM classifies behavior** → `{attack_phase: 4 (discovery), confidence: 0.92, risk_score: 0.40}`
6. **LightGBM builds 12-feature observation** → `[0.6, 0.8, 0.3, 0.1, 0.0, 0.5, 0.0, 0.0, 0.3, 0.0, 0.0, 1.0]`
7. **PPO decides deception action** → `{action: 1 (expose_new_decoy), probability: 0.85}`
8. **Deception environment updates** → Injects a new decoy server into AD discovery results
9. **Attacker discovers decoy** → Attempts lateral movement to fake server
10. **Decoy interaction logged** → EventID 5140 (share access) on honeypot IP
11. **LightGBM re-classifies** → `{attack_phase: 3 (lateral_movement), risk_score: 0.90}`
12. **PPO adapts again** → `{action: 2 (rotate_fake_credentials)}` to invalidate stolen creds
13. **Llama 3 generates new content** → Fake credentials: `"financedb_backup_admin_2024"`
14. **Dashboard alerts SOC** → Real-time notification with attacker session details

---

## 📦 What Datasets Are Being Used

### 1. **Security-Datasets-master (Mordor)**
- **Source:** https://github.com/OTRF/Security-Datasets
- **Location:** `Datasets/Lightgbm datasets/Security-Datasets-master/`
- **Format:** 102 `.zip` files, each containing JSON-Lines event logs
- **Categories:**
  - `credential_access/` — 29 zips (mimikatz, lsass dumps, DCSync, Kerberoasting)
  - `discovery/` — 12 zips (AD enumeration, SAMR queries, net commands)
  - `lateral_movement/` — 55 zips (PSRemoting, DCOM, WMI, PsExec, RDP)
  - `execution/` — 4 zips (PowerShell, cmd, WMI process creation)
  - `privilege_escalation/` — 2 zips (UAC bypass, token manipulation)
- **Event IDs:** 4624, 4625, 4648, 4662, 4663, 4672, 4673, 4688, 4720, 4728, 4732, 4768, 4769, 4776, 5140, 5145
- **Labels:** Each zip is labeled by its folder name → mapped to attack phase 2–6

### 2. **EVTX-ATTACK-SAMPLES**
- **Source:** https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
- **Location:** `Datasets/Lightgbm datasets/external/EVTX-ATTACK-SAMPLES/`
- **Format:** Pre-processed `evtx_data.csv` (4.2 MB, ~16,000 rows)
- **Tactics:** Command and Control, Credential Access, Lateral Movement, Discovery, Execution, Privilege Escalation, Defense Evasion, Persistence
- **Labels:** `EVTX_Tactic` column → mapped to attack phase 1–6
- **Advantage:** Already parsed — faster to load than raw EVTX

### 3. **attack_data (Splunk Attack Data)**
- **Source:** https://github.com/splunk/attack_data
- **Location:** `Datasets/Lightgbm datasets/external/attack_data/`
- **Format:** YAML metadata files describing attack scenarios (T1003, T1021, etc.)
- **Status:** Optional — currently NOT used by LightGBM (too sparse for training)
- **Future use:** Could be used for scenario testing or integration testing

**Total training data:** ~102 Mordor zips + 16k EVTX CSV rows = **~50,000–100,000 raw event log records**  
After windowing (5-min sessions), feature engineering, and benign augmentation → **~5,000–10,000 labeled sessions** for LightGBM training.

---

## ⚙️ How to Train and Run Everything

### **Prerequisites**
- Python 3.10+ (Windows)
- Python 3.10 in WSL Ubuntu (for PPO/CyberBattleSim)
- Packages: `lightgbm`, `scikit-learn`, `pandas`, `numpy`, `joblib`, `pyyaml`, `stable-baselines3`, `gymnasium`

### **Step 1: Train LightGBM (Windows — your current environment)**

```powershell
cd "d:\Final Year project\AI Modules\LightGBM_Module"

# Quick smoke test (5 zips per category, ~2 min)
python train.py --max_mordor 5

# Full training (all 102 zips + EVTX CSV, ~15–20 min)
python train.py

# Output → models/lgbm_adapt.pkl, scaler.pkl, label_encoder.pkl, training_report.json
```

**Expected result:**
```
Test accuracy: 0.85 / target: 0.80  |  met=True
✓ Target accuracy ACHIEVED!
```

**If accuracy < 0.80:** Add more data, tune hyperparameters in `config/lgbm_config.yaml`, or balance classes better.

### **Step 2: Evaluate LightGBM**

```powershell
# Full evaluation (confusion matrix, feature importances)
python evaluate.py

# Just print the saved report
python evaluate.py --report_only
```

### **Step 3: Test Predictor (Smoke Test)**

```powershell
python predict.py --test

# Expected output:
# Attack phase: lateral_movement (label=3)
# Confidence: 0.87
# Risk score: 0.90
# PASS ✓
```

### **Step 4: PPO Training (Already Done — WSL Ubuntu)**

Your teammate Habib already completed this. The PPO module is trained and working.

```bash
# In WSL Ubuntu:
cd "/mnt/d/Final Year project/AI Modules/PPO_Module"
/home/Khan/CyberBattleSim/.venv/bin/python -m training.train --timesteps 200000

# Output → models/adapt_ppo_<run>.zip
```

### **Step 5: Integration (FastAPI Backend — Next Phase)**

After both models are trained:

1. Create `Backend/main.py`:
   ```python
   from fastapi import FastAPI
   from LightGBM_Module.predict import ADAPTPredictor
   from PPO_Module.agent.policy import ADAPTPolicy
   
   app = FastAPI()
   lgbm = ADAPTPredictor()
   ppo  = ADAPTPolicy("models/adapt_ppo_latest.zip")
   
   @app.post("/analyze_session")
   async def analyze(events: List[dict]):
       # 1. LightGBM classifies attack phase
       lgbm_result = lgbm.predict_from_raw_events(pd.DataFrame(events))
       
       # 2. PPO decides deception action
       ppo_decision = ppo.decide(lgbm_result["ppo_observation"])
       
       # 3. Apply action, generate content (Llama 3), log alert
       return {"lgbm": lgbm_result, "ppo": ppo_decision, ...}
   ```

2. Create React dashboard that calls FastAPI via WebSocket
3. Deploy to lab environment (isolated VLAN)

---

## 🎯 Success Criteria (From Proposal)

| Requirement | Status | Evidence |
|------------|--------|----------|
| Deploy ≥3 categories of deceptive resources | ✅ | PPO environment has servers, accounts, documents |
| Monitoring pipeline records 100% of interactions | ✅ | PPO telemetry logs all attacker actions |
| LightGBM ≥80% classification accuracy | 🟡 | Need to run full training once |
| PPO modifies environment for ≥2 behavioral patterns | ✅ | PPO has 6 actions, trained on adaptive reward |
| Llama 3 generates relevant deceptive content | ❌ | Not started (Jan 2027) |
| Dashboard displays sessions, alerts, actions | ❌ | Not started (Feb 2027) |
| Compare ADAPT vs. static baseline | ✅ | PPO evaluation script compares vs random/fixed |

**Current completion:** ~60% (PPO done, LightGBM 95%, LLM 0%, Backend 0%, Dashboard 0%)

---

## 🐛 Known Issues & Next Steps

### Issues:
1. ❌ **PowerShell command execution is flaky** — `python train.py` returns `Exit Code: -1` immediately without output
   - **Workaround:** Run in a regular Command Prompt or WSL, not through Kiro's PowerShell wrapper
2. ⚠️ **EVTX CSV has duplicate `ProcessId` column** — handled by `low_memory=False` in pandas
3. ⚠️ **attack_data is YAML metadata only** — no event logs, so we skip it for now

### Next Steps (Your Tasks):
1. **Run LightGBM training in Command Prompt:**
   ```cmd
   cd "d:\Final Year project\AI Modules\LightGBM_Module"
   python train.py --max_mordor 5
   ```
   - Verify it reaches ≥80% accuracy
   - Check `models/training_report.json`

2. **If accuracy < 80%:**
   - Increase `n_estimators` in `config/lgbm_config.yaml` (try 1000)
   - Add more benign rows (change `ratio=0.30` → `0.50` in `train.py`)
   - Check class balance in training report

3. **Test predictor:**
   ```cmd
   python predict.py --test
   ```

4. **Write project documentation:**
   - System architecture diagram
   - API contracts for FastAPI
   - Deployment guide for lab environment

5. **Start LLM module (Habib's task):**
   - Install Ollama locally
   - Download Llama 3 8B model
   - Write prompt templates for fake content generation

6. **Start FastAPI backend (Both):**
   - Design REST API schema
   - Integrate LightGBM + PPO + LLM
   - Add WebSocket for real-time updates

7. **Start React dashboard (Sawaira's task):**
   - Design SOC analyst UI mockups
   - Implement WebSocket client
   - Display alerts, sessions, risk scores

---

## 📚 Key References

- **Proposal PDF:** `ADAPT-FYP-Proposal.pdf`
- **PPO README:** `AI Modules/PPO_Module/README.md`
- **LightGBM Config:** `AI Modules/LightGBM_Module/config/lgbm_config.yaml`
- **PPO Config:** `AI Modules/PPO_Module/config/ppo_config.yaml`
- **Datasets:**
  - Security-Datasets: https://github.com/OTRF/Security-Datasets
  - EVTX-ATTACK-SAMPLES: https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
  - CyberBattleSim: https://github.com/microsoft/CyberBattleSim

---

## 🎓 Final Deliverables (March 2027)

1. ✅ Trained PPO model (`models/adapt_ppo_<run>.zip`)
2. 🟡 Trained LightGBM model (`models/lgbm_adapt.pkl`)
3. ❌ LLM generative module (Ollama + Llama 3)
4. ❌ FastAPI backend (REST + WebSocket)
5. ❌ React dashboard (SOC analyst UI)
6. 🟡 System documentation (architecture, API, deployment)
7. 🟡 Evaluation report (accuracy, comparison with baseline)
8. ❌ Final presentation slides
9. ❌ Demo video (live attack detection scenario)

**Timeline:** You have ~3.5 months remaining. Focus on:
- **Now (Dec 2026):** Finish LightGBM training + evaluation
- **Jan 2027:** LLM module + FastAPI backend
- **Feb 2027:** React dashboard + full integration
- **Mar 2027:** Testing, documentation, presentation

**You are on track!** The hardest parts (PPO environment, LightGBM data pipeline) are done. The remaining work is integration and UI.

---

**Last updated:** December 2026  
**Authors:** Sawaira Tabbasum, Habib-Ur-Rehman  
**Supervisor:** Sir Shahzad Arif
