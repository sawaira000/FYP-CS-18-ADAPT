# ADAPT PPO Module

**Project:** ADAPT — Autonomous Dynamic AI-Driven Deception Platform for Proactive Attack Detection  
**Module:** Proximal Policy Optimization (PPO) deception control agent  
**Status:** Trained and evaluated (M3, 2026-12-19): beats both baselines on 4 of 4 attackers; SC-4 met in the simulator (M3b). See `docs/model-card-ppo.md` in the repo root.

---

## What this module does

The PPO agent learns which of six deception actions to take at each step of a network attack simulation in order to maximise attacker engagement with decoys, improve information collection and increase detection opportunities.

The simulation backend is Microsoft CyberBattleSim (Python 3.10, WSL Ubuntu). Every observation feature, every reward event and every deception action effect is derived from real simulation state — no synthetic data, no fabricated metrics.

---

## Folder structure

```
PPO_Module/
├── agent/
│   ├── ppo_agent.py         SB3 PPO wrapper (train / save / load / predict)
│   ├── policy.py            Inference with SB3 (WSL)
│   ├── numpy_policy.py      Inference with NumPy only (backend, Windows)
│   ├── export.py            Run folder → policy.npz, with parity check
│   └── predict.py           CLI prediction entry point
├── environment/
│   ├── adapt_env.py         Gymnasium environment (episode control)
│   ├── adapt_scenario.py    CyberBattleSim ADAPT scenario (14 nodes)
│   ├── cyberbattle_adapter.py  Simulator ownership + attacker driver
│   ├── action_mapper.py     6 ADAPT actions → live simulation mutations
│   ├── attacker_memory.py   Attacker model v2: memory, goals, loss of interest
│   ├── observation_builder.py  12-feature flat observation
│   ├── live_observation.py  Real log events → the same 12 features
│   └── reward_function.py   Event-based configurable reward
├── training/
│   ├── train.py             Full training pipeline
│   ├── callbacks.py         Episode CSV logger
│   └── checkpoint_manager.py  Versioned checkpointing
├── evaluation/
│   ├── evaluate.py          PPO vs random vs fixed baseline
│   ├── baseline.py          Baseline policy implementations
│   ├── statistics.py        M3 acceptance tests (CIs, permutation test)
│   └── metrics.py           Aggregation, CSV, JSON, plot
├── tests/                   70 tests (all passing) + policy_probe.py
├── config/
│   ├── ppo_config.yaml      PPO and environment configuration
│   └── reward_config.yaml   Reward weight configuration
├── scripts/
│   ├── setup.sh             WSL environment setup
│   ├── train.sh             Training launcher
│   └── evaluate.sh          Evaluation launcher
├── docs/
│   ├── architecture.md
│   ├── environment.md       Observation, action and reward tables
│   ├── training.md          Training guide
│   └── integration.md       Backend integration guide
├── models/                  runs/<run>/, experiments/, ACTIVE_RUN
├── checkpoints/             Training checkpoints (gitignored)
├── logs/                    Training logs (gitignored)
├── results/                 Evaluation results (gitignored)
└── requirements.txt
```

---

## CyberBattleSim integration

**Source:** `Datasets/CyberBattleSim-main` in this repo (git-ignored, see `docs/datasets.md`), installed in editable
mode into a Python 3.10 venv in WSL Ubuntu 22.04 (default `~/adapt-ppo-venv`, created by `scripts/setup.sh`).

The module must be run inside that WSL venv (override with `ADAPT_PPO_PYTHON` / `ADAPT_PPO_VENV`):
```
~/adapt-ppo-venv/bin/python
```

**What is native CyberBattleSim behaviour:**
- 10-node `toy_ctf` base network
- Attacker action mask, sampling, discovery, credential and lateral-move outcomes
- Node privilege tracking, re-imaging, network availability

**What is ADAPT custom (but on native primitives):**
- 4 decoy nodes (native `model.NodeInfo` with native services and vulnerabilities)
- Fake credential rotation (mutates live `model.NodeInfo.services`)
- Planted document vulnerabilities (`CustomerData` outcomes added to decoy nodes)
- Decoy exposure (injects native `LeakedNodesId` vulnerability into the global library)
- Monitoring level (simulation abstraction; no real SIEM)

---

## Installation

```bash
# In WSL Ubuntu (repo on drive D:):
cd "/mnt/d/ADAPT-FYP-CS-18/FYP-CS-18-ADAPT/AI Modules/PPO_Module"
bash scripts/setup.sh
```

---

## Run tests

```bash
cd "/mnt/d/ADAPT-FYP-CS-18/FYP-CS-18-ADAPT/AI Modules/PPO_Module"
~/adapt-ppo-venv/bin/python -m pytest tests -q
```

**Actual result (2026-12-19, M3b):** 70 passed, 2 warnings (render_modes, check_env param).

---

## Smoke training (512 timesteps, verifies full pipeline)

```bash
~/adapt-ppo-venv/bin/python -m tests.smoke_train
```

**Actual result (verified):**  
- Environment built from real CyberBattleSim scenario ✓  
- Gymnasium env checker passed ✓  
- 512 timesteps trained on CPU ✓  
- Model saved and reloaded ✓  
- Prediction: action 1 (expose_new_decoy), p=0.192 ✓

---

## Full training

```bash
bash scripts/train.sh
# or with custom timesteps:
bash scripts/train.sh --timesteps 100000
```

Default: 300,000 timesteps (`config/ppo_config.yaml`), about 12 minutes on CPU (i5-12400).
Output: a new `models/runs/<run>/` folder; existing models are never overwritten. CyberBattleSim's per-step INFO logging is silenced during
training (it produced ~180k log lines and slowed training several times).

---

## Evaluation

```bash
bash scripts/evaluate.sh --run models/runs/<run> --episodes 100
```

Writes CSV, JSON and a plot to a new `results/<name>/` folder and prints whether the M3 criteria hold.
Current results: `docs/model-card-ppo.md` in the repo root. Raw numbers: `models/experiments/`.

---|---|---|---|---|
| **PPO** | **119.9 ± 27.7** | **74.3** | **1.24** | 0.07 |
| Fixed playbook | 86.6 ± 22.3 | 55.8 | 0.94 | 0.00 |
| Random | 67.6 ± 25.1 | 52.6 | 0.89 | 15.9 |

PPO beats the fixed playbook by ~38 % reward and ~33 % more detections.

**Learned behaviour (honest reading):** PPO exposes decoys early, raises
monitoring, then mostly maintains (action counts over 30 episodes:
maintain 1636, expose 122, monitoring 42, rotate/documents/service 0).
`python -m tests.policy_probe` shows the decisions for typical states.
Actions 2–4 are never chosen because the simulated attacker is the
CyberBattleSim random agent: it has no behaviour pattern that credential
rotation or fresh documents would pay off against. See *Limitations*.

---

## Observation space (12 features, [0,1])

| # | Feature | Source |
|---|---|---|
| 0 | attacker_activity | CyberBattleSim step reward > 0 fraction |
| 1 | discovery_activity | newly_discovered_nodes_count |
| 2 | credential_access | leaked_credentials slots used |
| 3 | lateral_movement | cumulative lateral_move / 6 |
| 4 | decoy_interaction | cumulative decoy-touching actions / 10 |
| 5 | information_gain | (nodes + creds + documents) / 20 |
| 6 | detection | episode detection flag |
| 7 | previous_action | last ADAPT action id / 5 |
| 8 | attacker_progression | owned nodes / total nodes |
| 9 | deception_configuration | exposed decoys / pool size |
| 10 | monitoring_level | level / 3 |
| 11 | last_action_success | previous ADAPT action succeeded |

---

## Action space (Discrete(6))

| ID | Name | Effect |
|---|---|---|
| 0 | maintain_deception | no-op |
| 1 | expose_new_decoy | activates next decoy in pool |
| 2 | rotate_fake_credentials | issues new fake credentials |
| 3 | update_fake_documents | plants fresh fake documents |
| 4 | change_decoy_service | toggles primary service port |
| 5 | increase_monitoring | raises monitoring level (0→3) |

---

## Integration with other ADAPT modules

The backend uses the NumPy version; torch, SB3 and CyberBattleSim are not needed.
`LightGBM_Module/bridge.py` wires both models together.

```python
from agent.numpy_policy import load_active_policy
from environment.live_observation import ControllerState, LiveSessionObserver

policy = load_active_policy()                       # the run named in models/ACTIVE_RUN
observer = LiveSessionObserver(total_nodes=14)      # one per attacker session
observation = observer.observe(canonical_events, ControllerState(exposed_decoys=1, monitoring_level=1))
decision = policy.decide(observation)
# {"action_id": 1, "action_name": "expose_new_decoy", "policy_probability": 0.87, "model_version": "run_...", ...}
```

See `docs/integration.md` for feature mapping from LightGBM and FastAPI.

---

## Hardware requirements

- CPU only (default). GPU supported if `device: cuda` in `config/ppo_config.yaml`.
- 8 GB RAM recommended (CyberBattleSim graph model).
- WSL Ubuntu with Python 3.10 required.
- Windows-native Python 3.15 venv (`.venv/`) is **not** compatible with CyberBattleSim.

---

## Limitations

- Attackers are four scripted profiles in a simulator, not real adversaries. A script that refreshes all decoy content
  in turn still scores 5–12 points higher than the agent.
- Live inputs are measured from logs and only approximate the simulator's values; not yet checked on real decoy logs.
- Monitoring is an abstraction; no real SIEM or log correlation is implemented.
- Lateral movement into decoy nodes requires the simulated attacker to discover the decoy credential through the native vulnerability chain, which is a stochastic process.

---

## Reproducibility

Training is seeded at three levels: `config/ppo_config.yaml` → `seed: 42`, `ADAPTDeceptionEnv(seed=...)`, and the CyberBattleSim `DiscriminatedUnion` action space RNG. The same seed on the same machine produces the same episode trajectories.
