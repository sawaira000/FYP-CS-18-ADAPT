# ADAPT progress report: Module M0 and work done

Dec 10, 2026 · @Habib Ur Rehman

## Summary

Module M0 (Foundation & Environment) is complete. Both existing AI modules now run and pass all their tests on our own PC: **LightGBM 11/11** and **PPO 33/33**. The machine is ready for the next modules: separate Python environments, WSL2 Ubuntu, Docker for the deception network, and all public datasets in place.

| Area | Status | Result |
| --- | --- | --- |
| LightGBM behaviour classifier | Trained (first version) | 75.9 % cross-validated accuracy, 4 classes; target is 80 % (Module M2) |
| PPO deception agent | Trained in simulator | 2 runs, best 300,000 steps on CPU; 33/33 tests pass |
| Python environments and libraries | Done | Python 3.11 on Windows, Python 3.10 in Ubuntu; exact versions pinned |
| WSL2 + Ubuntu 22.04 | Done | Linux environment for CyberBattleSim and the deception network |
| Docker Engine + Compose | Done | Ready to run the decoy containers of the deception network |
| Public datasets | Done | 5 datasets downloaded, organised and verified readable |
| Project plan and repository | Done | 12-module plan, roadmap, GitHub repository with documentation |

Work follows a 12-module plan (M0–M11) from December 2026 to the final demo on 31 March 2027. All models are trained and tested on **public datasets only**.

## AI modules

Two of the three AI modules already exist and are trained. Both were tested again on our PC in Module M0 and pass every test. The third (Llama 3 content generation) is built in Module M4.

### 1. LightGBM: attacker behaviour classifier

**Purpose:** reads Windows security logs from an attacker's session and says what the attacker is doing (discovery, credential access, lateral movement or post-exploitation). This tells the deception engine how to react.

| Item | Value |
| --- | --- |
| Training data | 1,180 attack sessions from 4 public datasets, cut into 2,791 one-minute windows |
| Inputs | 47 behaviour features (logons, Kerberos, process, PowerShell, Sysmon events) + 600-term process vocabulary |
| Classes | 4: discovery, credential access, lateral movement, post-exploitation |
| Accuracy (cross-validated) | 75.9 % per window, 72.5 % per session |
| Balanced accuracy / macro-F1 | 49.3 % / 0.53 |
| Tests on our PC | 11 / 11 passed |

**Level:** first trained version. It is below the proposal target of **80 %**. The main cause is class imbalance: 1,974 post-exploitation windows against only 208 lateral-movement windows. Rebalancing, tuning and a fifth class are planned for **Module M2**.

### 2. PPO: adaptive deception agent

**Purpose:** decides how to change the deception environment while an attacker is active. It chooses one of 6 actions: maintain, expose a new decoy, rotate fake credentials, update fake documents, change a decoy service, or increase monitoring.

| Item | Value |
| --- | --- |
| Training environment | Microsoft CyberBattleSim network simulation with 4 added decoy nodes |
| Training runs (CPU) | 200,000 steps (24 min) and 300,000 steps (57 min) |
| Observation / actions | 12 state features / 6 deception actions |
| Tests on our PC | 33 / 33 passed |

Evaluation of the 200,000-step model (30 episodes) against two baselines:

| Policy | Mean reward | Detections per episode | Decoy interaction rate |
| --- | --- | --- | --- |
| **PPO (ours)** | **119.9 ± 27.7** | **74.3** | **1.24** |
| Fixed playbook | 86.6 ± 22.3 | 55.8 | 0.94 |
| Random | 67.6 ± 25.1 | 52.6 | 0.89 |

**Level:** trained and beats both baselines (about 38 % more reward and 33 % more detections than the fixed playbook). Limitation: it mostly uses 3 of the 6 actions, because the simulated attacker behaves randomly. **Module M3** adds attacker profiles and connects it to real log data.

### 3. Llama 3: deceptive content generator

**Purpose:** generates realistic fake documents, credentials and records for the decoys. Not started; planned for **Module M4** (runs locally through Ollama on our 4 GB GPU).

## Development environment (Module M0)

The PC now has everything the project needs to build, train and test its parts, and every step is written down in `docs/setup.md` so a teammate can reproduce it.

| What was set up | Version | Why we need it |
| --- | --- | --- |
| Python environment on Windows (`.venv`) | Python 3.11.9 | Runs LightGBM and later the FastAPI backend. Python 3.15 on the PC is too new for ML libraries |
| ML libraries | LightGBM 4.7, scikit-learn 1.9, pandas 3.1, NumPy 2.4, python-evtx 0.8, pytest 9.2 | Training, feature extraction from Windows event logs, and automated tests |
| Visual C++ runtime | 2015–2022 (x64) | Required by LightGBM on Windows |
| WSL2 + Ubuntu 22.04 (user `namal`) | WSL 3.0.5 | A real Linux system inside Windows. CyberBattleSim only runs on Linux, and the deception network runs here |
| PPO environment in Ubuntu | Python 3.10.12, PyTorch 2.14 (CPU), Stable-Baselines3 2.3.2, Gymnasium 0.29.1 | Trains and tests the PPO agent inside CyberBattleSim |
| Docker Engine + Docker Compose | 29.10.1 / 5.8.1 | Runs the deception network (the lab): decoy domain controller, file share, database, SSH/web services and the attacker machine as isolated containers |
| Pinned versions (`requirements/`) | 4 files | Everyone installs exactly the same library versions, so results can be repeated |

PPO and LightGBM run on the CPU by design; the 4 GB GPU is kept for the Llama 3 model in Module M4.

## Datasets

All five public datasets are on the PC, organised in one `Datasets/` folder and checked: the training code finds and reads every one of them. We do not create our own datasets; training and testing use these public sources only.

| Dataset | Source | Used for | Sessions used in training |
| --- | --- | --- | --- |
| Mordor (Security-Datasets) | [OTRF](https://github.com/OTRF/Security-Datasets) | LightGBM: recorded real attacks on Windows/AD (165 files, 124.5 MB) | 112 |
| EVTX-ATTACK-SAMPLES | [sbousseaden](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | LightGBM: Windows event logs of attack techniques | 249 |
| EVTX-to-MITRE-Attack | [mdecrevoisier](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) | LightGBM: logs mapped to MITRE ATT&CK techniques | 277 |
| Splunk attack\_data | [Splunk](https://github.com/splunk/attack_data) | LightGBM: large set of attack technique captures | 542 |
| CyberBattleSim | [Microsoft](https://github.com/microsoft/CyberBattleSim) | PPO: simulated enterprise network for training the agent | simulator |

Total size is about 22 GB, so the datasets stay on the PC and are not uploaded to GitHub; `docs/datasets.md` explains how to download each one. The raw logs are parsed, cut into one-minute windows and turned into features by the LightGBM data pipeline; label and class-balance improvements are part of Module M2.

## Project organisation and plan

The project is organised around four main components, built through 12 modules, with all work tracked in a public GitHub repository ([sawaira000/FYP-CS-18-ADAPT](https://github.com/sawaira000/FYP-CS-18-ADAPT)).

| Component | Modules | What it is |
| --- | --- | --- |
| 1. AI modules | M2, M3, M4 | LightGBM (behaviour), PPO (deception decisions), Llama 3 (fake content) |
| 2. Seeding scripts | M6, M8 | Fill the deception network with fake AD users, service accounts, credentials, shares and documents; re-seed when PPO acts |
| 3. Deception VLAN (lab) | M6, M7, M8 | Isolated Docker network with decoys, central logging and an attacker container |
| 4. Dashboard | M5, M9 | FastAPI backend that connects everything + React dashboard for live sessions, alerts and actions |

The final package will install and start the whole system with one command (Module M11).

**Documents prepared:** proposal analysis, architecture, module plan, 16-week development roadmap (PDF), modules guide (PDF), testing strategy, security plan, ML plan, datasets guide and setup guide. Every change is logged in `history.md` files and every decision in `docs/decisions.md`.

**Scope decisions taken:**

- Models are trained and tested on public datasets only.
- The deception network (lab) stays fully in scope; it runs and demonstrates the trained models.
- Active Directory is planned as Samba AD in Docker to fit our 16 GB RAM.

## Next steps and points for discussion

The next module is **M1: Shared Core & Data Contracts** (14–20 December): one common data format for logs, sessions, classifications and decisions, so all parts of ADAPT can talk to each other. In parallel, the deception network design (Module M6) starts.

| Milestone | Date | What will be shown |
| --- | --- | --- |
| MS1 | 3 January 2027 | Shared formats done; LightGBM and PPO verified |
| MS2 | 31 January 2027 | Full loop working on replayed attack logs; lab and logging built |
| MS3 | 21 February 2027 | Live attack in the lab, ADAPT adapts, dashboard shows it |
| MS4 | 14 March 2027 | ADAPT compared with a static (non-adaptive) setup |
| MS5 | 31 March 2027 | Final system, documents, demo video and slides |

**Points to confirm with the supervisor:**

1. Success criterion SC-3 says 80 % accuracy on a "controlled attacker-session dataset". Since we use public datasets only, we propose measuring it on a held-out test portion of the public datasets.
2. Using Samba AD in Docker instead of a Windows Server VM for the Active Directory decoys, because of the 16 GB RAM limit.
3. Adding a fifth behaviour class to LightGBM in Module M2.
