# ADAPT PPO Module Architecture

## Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        PPO_Module                               │
│                                                                 │
│  agent/                                                         │
│    ppo_agent.py    ──► SB3 PPO (training, checkpointing)        │
│    policy.py       ──► Structured inference API (backend use)   │
│    predict.py      ──► CLI wrapper for policy.py                │
│                                                                 │
│  environment/                                                   │
│    adapt_env.py    ──► Gymnasium env (episode control)          │
│    action_mapper.py──► 6 ADAPT actions → simulation mutations   │
│    observation_builder.py ──► 12-feature flat vector            │
│    reward_function.py ──► Event-based configurable reward       │
│    cyberbattle_adapter.py ──► Owns CyberBattleSim, drives       │
│                               simulated attacker                │
│    adapt_scenario.py ──► Scenario definition (network + decoys) │
│                                                                 │
│  training/                                                      │
│    train.py        ──► Full pipeline (load → env → PPO → save)  │
│    callbacks.py    ──► Episode CSV logging                      │
│    checkpoint_manager.py ──► Versioned checkpointing            │
│                                                                 │
│  evaluation/                                                    │
│    evaluate.py     ──► PPO vs random vs fixed baseline          │
│    baseline.py     ──► Baseline policy implementations          │
│    metrics.py      ──► Aggregation, CSV, JSON, plot             │
│                                                                 │
│  tests/            ──► 27 tests (all passing)                   │
│  config/           ──► YAML (PPO + reward)                      │
│  docs/             ──► this document and integration guide      │
└─────────────────────────────────────────────────────────────────┘
            │
            ▼
┌─────────────────────────────────────────────────────────────────┐
│          CyberBattleSim (WSL Ubuntu venv, Python 3.10)         │
│  cyberbattle._env.CyberBattleEnv  ──► Gymnasium Env             │
│  cyberbattle.simulation.model     ──► Network / Node model      │
│  cyberbattle.simulation.actions   ──► AgentActions              │
│  cyberbattle.samples.toyctf       ──► Base network scenario     │
└─────────────────────────────────────────────────────────────────┘
```

## Episode flow

```
reset()
  │── adapter.reset(seed)           # CyberBattleSim native reset
  │── action_mapper.reset()         # zero monitoring, zero rotations
  └── adapter.run_attacker_turn()   # first turn before ADAPT acts
        └── gym_env.step(sample_valid_action())  ×N

step(ADAPT_action)
  │── action_mapper.apply(action)   # mutate live simulation state
  │── adapter.run_attacker_turn()   # attacker responds (N native steps)
  │── build_observation(...)        # read real state → 12 features
  └── reward_function.calculate(events)  # measurable outcomes only
```

## Separation of concerns

- `adapt_scenario.py` defines the ADAPT network and vocabulary; it has no runtime state.
- `cyberbattle_adapter.py` owns the single `CyberBattleEnv` instance and the attacker loop; it knows nothing about Gymnasium.
- `action_mapper.py` applies ADAPT actions to the live environment; it knows nothing about observations or rewards.
- `observation_builder.py` and `reward_function.py` are pure functions over measured state.
- `adapt_env.py` is the Gymnasium wrapper that orchestrates the other three.
