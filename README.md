<div align="center">

# 🛡️ ADAPT

### Autonomous Dynamic AI-Driven Deception Platform for Proactive Attack Detection

*An adaptive cyber-deception platform that watches attackers inside a decoy enterprise network,
understands their behaviour with machine learning, and reshapes the deception in real time.*

![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11-3776AB?logo=python&logoColor=white)
![LightGBM](https://img.shields.io/badge/ML-LightGBM-2E8B57)
![PPO](https://img.shields.io/badge/RL-PPO%20(Stable--Baselines3)-8A2BE2)
![Ollama](https://img.shields.io/badge/LLM-Ollama%20%2B%20Llama%203-000000)
![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/Dashboard-React%20%2B%20TS-61DAFB?logo=react&logoColor=black)
![Status](https://img.shields.io/badge/status-in%20development-orange)

**Final Year Project FYP-CS-18 · BS Computer Science · Namal University Mianwali · Oct 2026 – Mar 2027**

</div>

---

## 📑 Contents
- [About](#-about)
- [How it works](#-how-it-works)
- [Project status](#-project-status)
- [Repository structure](#-repository-structure)
- [Getting started](#-getting-started)
- [Documentation](#-documentation)
- [Roadmap](#-roadmap)
- [Security & ethics](#-security--ethics)
- [Team](#-team)

---

## 📌 About

Attackers who steal valid credentials can move through an **Active Directory** network while looking like normal
users. Honeypots help, but static decoys are easy to recognise. **ADAPT** builds an isolated, enterprise-style
deception environment that **adapts** to the attacker:

| Capability | Technology |
|---|---|
| 🎯 Identity-layer deception — fake users, service accounts (SPNs), GPP files, honeytokens | Samba AD / Windows Server |
| 🖥️ Decoy servers, file shares, database, web & SSH services | Docker, Docker Compose |
| 📡 Centralized monitoring of every interaction | Grafana Loki |
| 🧠 Behavioural analysis — attack phase, intent and risk score | **LightGBM** |
| ♟️ Adaptive decisions — which deception move to make next | **PPO** (Stable-Baselines3, CyberBattleSim) |
| ✍️ Fresh, organisation-specific fake documents & credentials | **Ollama + Llama 3** (local, no cloud) |
| 📊 Real-time SOC dashboard and alerts | FastAPI + WebSockets, React |

## ⚙️ How it works

```mermaid
flowchart LR
    A[🕵️ Attacker in<br/>decoy network] --> B[📡 Logs &<br/>telemetry]
    B --> C[🧠 LightGBM<br/>phase + risk]
    C --> D[♟️ PPO<br/>deception action]
    D --> E[✍️ Llama 3<br/>fake content]
    E --> F[🔁 Decoys<br/>reshaped]
    F --> A
    C --> G[📊 Dashboard<br/>alerts]
    D --> G
```

**PPO deception actions:** `0` maintain · `1` expose new decoy · `2` rotate fake credentials ·
`3` update fake documents · `4` change decoy service · `5` increase monitoring

## 📈 Project status

| Module | Status | Notes |
|---|---|---|
| LightGBM behavioural classifier | 🟡 Trained | CV accuracy **75.9 %** — target ≥ 80 % (improvement planned) |
| PPO adaptive engine | 🟢 Trained | 2 runs (300k steps) in CyberBattleSim |
| LLM generative lures | ⚪ Planned | Jan 2027 |
| FastAPI backend | ⚪ Planned | Jan 2027 |
| Deception lab & monitoring | ⚪ Planned | Dec 2026 – Jan 2027 |
| React dashboard | ⚪ Planned | Feb 2027 |
| Evaluation vs static baseline | ⚪ Planned | Feb – Mar 2027 |

## 🗂️ Repository structure

```
FYP-CS-18-ADAPT/
├── AI Modules/
│   ├── LightGBM_Module/     # Behavioural analysis: data loading, features, training, prediction
│   └── PPO_Module/          # Adaptive engine: Gymnasium env, PPO agent, training, evaluation
├── docs/                    # Architecture, plans, decisions, security, ML docs, module guide (PDF)
├── Datasets/                # Local only (git-ignored, ≈22 GB) — see docs/datasets.md
├── CLAUDE.md                # Engineering rules for the AI coding assistant
├── history.md               # Project change log
└── README.md
```
Planned: `LLM_Module/`, `Backend/`, `Dashboard/`, `Lab/`, `Evaluation/` — see the [module plan](docs/module-plan.md).

## 🚀 Getting started

> Full instructions: [docs/setup.md](docs/setup.md) · Datasets: [docs/datasets.md](docs/datasets.md)

**LightGBM (Windows, Python 3.11)**
```powershell
cd "AI Modules/LightGBM_Module"
pip install lightgbm scikit-learn pandas numpy joblib pyyaml pytest
python predict.py --test          # smoke test with the trained model
python train.py --max_mordor 5    # quick training run (needs datasets)
```

**PPO (WSL Ubuntu, Python 3.10 + CyberBattleSim)**
```bash
cd "AI Modules/PPO_Module"
pip install -r requirements.txt
python -m pytest tests
python -m evaluation.evaluate     # PPO vs random / fixed baselines
```

## 📚 Documentation

| Document | What it covers |
|---|---|
| 📘 [Module Guide (PDF)](docs/ADAPT_Modules_Guide.pdf) | Plain-language summary of every module |
| [Proposal analysis](docs/proposal-analysis.md) | Objectives, requirements, success criteria |
| [Missing requirements](docs/missing-requirements.md) | Recommended additions vs. original scope |
| [Architecture](docs/architecture.md) | Components, data flow, operating modes |
| [Module plan](docs/module-plan.md) | M0–M11: steps, outputs, completion criteria |
| [Development roadmap](docs/development-roadmap.md) | Timeline, milestones, decisions, risks |
| [Testing strategy](docs/testing-strategy.md) | Unit → E2E, ML and security tests with pass/fail criteria |
| [Security plan](docs/security-plan.md) · [Security rules](docs/security.md) | Threat model (STRIDE) and controls |
| [ML plan](docs/ml-plan.md) · [ML documentation](docs/ml-documentation.md) | Models, hardware fit, results |
| [Setup](docs/setup.md) · [Datasets](docs/datasets.md) · [Environment report](docs/environment-report.md) | Getting a working environment |
| [Decisions](docs/decisions.md) · [Known issues](docs/known-issues.md) | ADRs and open problems |
| [Original project overview](docs/PROJECT_OVERVIEW.md) | Earlier overview (partly outdated) |

## 🗺️ Roadmap

| Milestone | Target |
|---|---|
| MS1 — Shared contracts + both ML modules verified | Jan 3, 2027 |
| MS2 — End-to-end loop through backend (event replay) | Jan 31, 2027 |
| MS3 — Live lab loop with dashboard | Feb 21, 2027 |
| MS4 — Evaluation vs static baseline complete | Mar 14, 2027 |
| MS5 — Final demo & report | Mar 31, 2027 |

## 🔒 Security & ethics

- All attack simulations run **only** inside the team's isolated lab — never against real or third-party systems.
- All AI runs **locally**; no telemetry leaves the environment.
- Generated credentials and documents are **synthetic** and registered as honeytokens.
- No secrets in the repository — configuration uses `.env` files (git-ignored).

## 👥 Team

| Member | Role |
|---|---|
| **Sawaira Tabbasum** (NUM-BSCS-2023-17) | AI architecture, LightGBM, PPO, LLM, backend & dashboard |
| **Habib-Ur-Rehman** (NUM-BSCS-2023-12) | AD lab, honeytokens, decoy infrastructure, monitoring, isolation testing |
| **Sir Shahzad Arif** | Supervisor |

<div align="center">
<sub>Department of Computer Science · Namal University Mianwali</sub>
</div>
