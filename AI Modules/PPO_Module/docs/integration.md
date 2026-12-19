# ADAPT PPO Module — Integration Guide

## Overview

The PPO module exposes one stable Python interface for other ADAPT modules:

```python
from agent.numpy_policy import load_active_policy   # NumPy only, works on Windows

policy = load_active_policy()
decision = policy.decide(observation)
```

`observation` is a list or numpy array of 12 float values in [0, 1].  
`decision` is a dictionary:

```json
{
  "action_id": 1,
  "action_name": "expose_new_decoy",
  "policy_probability": 0.85,
  "model_version": "1.0.0",
  "metadata": {
    "deterministic": true,
    "feature_names": [
      "attacker_activity", "discovery_activity", "credential_access",
      "lateral_movement", "decoy_interaction", "information_gain",
      "detection", "previous_action", "attacker_progression",
      "deception_configuration", "monitoring_level", "last_action_success"
    ]
  }
}
```

---

## Feature mapping from other ADAPT modules

Do not fill the vector by hand or with LightGBM probabilities. `environment/live_observation.py` builds it from
canonical events with the meaning used in training; its docstring lists how each value is measured. Keep one
`LiveSessionObserver` per attacker session.

---|---|---|
| 0 | attacker activity score | already [0,1] |
| 1 | discovery score | already [0,1] |
| 2 | credential access score | already [0,1] |
| 3 | lateral movement count | divide by 6, cap at 1 |
| 4 | decoy interaction flag | already [0,1] |
| 5 | information gain count | divide by 20, cap at 1 |
| 6 | detection flag | 0 or 1 |
| 7 | previous ADAPT action id | divide by 5 |
| 8 | attacker owned nodes fraction | already [0,1] |
| 9 | exposed decoys fraction | already [0,1] |
| 10 | monitoring level | divide by 3 |
| 11 | last ADAPT action success | 0 or 1 |

---

## Module boundaries

```
LightGBM classifier  ──►  normalized observation ──►  ADAPTPolicy.decide()
Llama 3 LLM          ──►  enriched context         ──►  (future)
FastAPI backend       ◄──  decision dict            ◄──  ADAPTPolicy.decide()
React dashboard       ◄──  forwarded by backend
Real decoy infra      ◄──  FUTURE: replace ADAPT-custom simulation layer
```

The PPO module has **no imports from LightGBM or Llama 3**. Coupling is one-way (other modules call `ADAPTPolicy`).

---

## What is simulated vs real

| Component | Current status |
|---|---|
| Attacker behavior | **Simulated**: four scripted profiles |
| Network topology | **Simulated** (toy-ctf + ADAPT decoys) |
| Decoy nodes | **Simulated** (native model.NodeInfo objects) |
| Fake credentials | **Simulated** (strings in model.ListeningService) |
| Planted documents | **Simulated** (CustomerData outcomes) |
| Monitoring level | **Simulated** (counter, no real SIEM integration) |
| PPO policy | **Trained** on simulation, ready for real observation input |
| Deception actions 0-5 | **Simulated** — replace `action_mapper.py` methods for real infra |

---

## Running inference from Python

```python
import numpy as np
from agent.policy import ADAPTPolicy

policy = ADAPTPolicy("models/adapt_ppo_<run>.zip")

obs = np.array([
    0.8,  # attacker_activity
    0.6,  # discovery_activity
    0.4,  # credential_access
    0.2,  # lateral_movement
    1.0,  # decoy_interaction
    0.7,  # information_gain
    0.0,  # detection
    0.0,  # previous_action
    0.2,  # attacker_progression
    0.25, # deception_configuration
    0.0,  # monitoring_level
    1.0,  # last_action_success
], dtype=np.float32)

decision = policy.decide(obs)
print(decision)
```

Or from the command line:
```bash
python -m agent.predict \
  --model models/adapt_ppo_<run>.zip \
  --observation 0.8,0.6,0.4,0.2,1.0,0.7,0,0,0.2,0.25,0,1
```
