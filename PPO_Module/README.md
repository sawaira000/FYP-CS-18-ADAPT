# ADAPT PPO Module

**Project:** ADAPT — Autonomous Dynamic AI-Driven Deception Platform for Proactive Attack Detection  
**Module:** Proximal Policy Optimization (PPO) deception control agent  
**Status:** Implemented, tested, smoke-trained on real CyberBattleSim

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
│   ├── policy.py            Stable inference API for other ADAPT modules
│   └── predict.py           CLI prediction entry point
├── environment/
│   ├── adapt_env.py         Gymnasium environment (episode control)
│   ├── adapt_scenario.py    CyberBattleSim ADAPT scenario (14 nodes)
│   ├── cyberbattle_adapter.py  Simulator ownership + attacker driver
│   ├── action_mapper.py     6 ADAPT actions → live simulation mutations
│   ├── observation_builder.py  12-feature flat observation
│   └── reward_function.py   Event-based configurable reward
├── training/
│   ├── train.py             Full training pipeline
│   ├── callbacks.py         Episode CSV logger
│   └── checkpoint_manager.py  Versioned checkpointing
├── evaluation/
│   ├── evaluate.py          PPO vs random vs fixed baseline
│   ├── baseline.py          Baseline policy implementations
│   └── metrics.py           Aggregation, CSV, JSON, plot
├── tests/                   27 tests (all passing)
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
├── models/                  Saved models (gitignored)
├── checkpoints/             Training checkpoints (gitignored)
├── logs/                    Training logs (gitignored)
├── results/                 Evaluation results (gitignored)
└── requirements.txt
```

---

## CyberBattleSim integration

**Primary source:** `/home/Khan/CyberBattleSim` (WSL Ubuntu) — installed in editable mode in its own Python 3.10 venv.  
**Reference copy:** `D:\Final Year project\Datasets\CyberBattleSim-main\CyberBattleSim-main` (identical, verified by MD5).

The module must be run inside the WSL venv:
```
/home/Khan/CyberBattleSim/.venv/bin/python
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
# In WSL Ubuntu:
cd "/mnt/d/Final Year project/AI Modules/PPO_Module"
bash scripts/setup.sh
```

---

## Run tests

```bash
cd "/mnt/d/Final Year project/AI Modules/PPO_Module"
/home/Khan/CyberBattleSim/.venv/bin/python -m pytest tests -q
```

**Actual result:** 27 passed, 2 warnings (render_modes, check_env param) in ~30 s.

---

## Smoke training (512 timesteps, verifies full pipeline)

```bash
/home/Khan/CyberBattleSim/.venv/bin/python -m tests.smoke_train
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

Default: 50,000 timesteps, ~5 minutes on a laptop CPU.

---

## Evaluation

```bash
bash scripts/evaluate.sh --model models/adapt_ppo_<run>.zip --episodes 20
```

Outputs CSV, JSON and a comparison plot in `results/` for PPO vs random vs fixed baseline.  
**Note:** results are only meaningful after proper training (≥50 k timesteps). Do not interpret smoke-run model outputs as performance claims.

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

```python
from agent.policy import ADAPTPolicy

policy = ADAPTPolicy("models/adapt_ppo_<run>.zip")
decision = policy.decide(observation)
# returns: {"action_id": 1, "action_name": "expose_new_decoy",
#           "policy_probability": 0.85, "model_version": "1.0.0", ...}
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

- The attacker uses CyberBattleSim's random baseline (`sample_valid_action`), not an adaptive adversary. Training against a stronger attacker would require implementing one.
- 50 k timesteps is a proof-of-concept budget. Meaningful policy quality requires 200 k – 1 M timesteps.
- Monitoring is an abstraction; no real SIEM or log correlation is implemented.
- Lateral movement into decoy nodes requires the simulated attacker to discover the decoy credential through the native vulnerability chain, which is a stochastic process.

---

## Reproducibility

Training is seeded at three levels: `config/ppo_config.yaml` → `seed: 42`, `ADAPTDeceptionEnv(seed=...)`, and the CyberBattleSim `DiscriminatedUnion` action space RNG. The same seed on the same machine produces the same episode trajectories.
