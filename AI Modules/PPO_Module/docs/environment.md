# ADAPT Environment

## Layer classification

Every component in this module fits one of three clearly separated layers.

| Layer | Meaning |
|---|---|
| **NATIVE** | Standard Microsoft CyberBattleSim behaviour: network graph, vulnerability model, action mask, discovery/credential/lateral-move outcomes, defender re-imaging. |
| **ADAPT CUSTOM** | ADAPT-authored content built *on native primitives*: decoy node definitions, fake credentials, planted document vulnerabilities, monitoring abstraction. The simulator processes this content through its own regular code paths. |
| **FUTURE REAL** | Integration points that currently contain only simulation logic and must be replaced when connecting to real deception infrastructure. |

---

## Scenario (adapt_scenario.py)

The base network is the unmodified CyberBattleSim `toy_ctf` topology (10 nodes).  
Four ADAPT decoy nodes are appended to the network graph at scenario construction, bringing the total to **14 nodes**.

Each decoy (`adapt_decoy_0` … `adapt_decoy_3`) is a native `model.NodeInfo` containing:
- a listening service accepting a fake credential;
- `ScanDecoyShare` (remote vulnerability, `LeakedCredentials` outcome) — ADAPT content;
- `ReadFakeDocument` (remote vulnerability, `CustomerData` outcome) — ADAPT content;
- `DecoyDoc{0-3}` remote vulnerability slots (inactive until ADAPT calls `update_fake_documents`).

Decoys are **not reachable** until ADAPT exposes them. The `client` node carries `DecoyLeak{0-3}` local vulnerability stubs, which are activated (injected into the global library) by `expose_new_decoy`.

---

## Observation space (observation_builder.py)

12-dimensional `Box(0, 1, float32)`.

| # | Feature | Source | Derivation |
|---|---|---|---|
| 0 | attacker_activity | CyberBattleSim step | successful attacker actions / total actions this turn |
| 1 | discovery_activity | CyberBattleSim `newly_discovered_nodes_count` | new nodes / turn action count |
| 2 | credential_access | CyberBattleSim `leaked_credentials` | new credentials / turn action count |
| 3 | lateral_movement | CyberBattleSim `lateral_move` | cumulative moves / 6 (capped) |
| 4 | decoy_interaction | ADAPT adapter decoy tracking | cumulative decoy-touching actions / 10 (capped) |
| 5 | information_gain | CyberBattleSim + ADAPT | (new nodes + creds + documents) / 20 (capped) |
| 6 | detection | ADAPT | 1.0 if any detection event this episode |
| 7 | previous_action | ADAPT | last ADAPT action id / 5 |
| 8 | attacker_progression | CyberBattleSim | attacker owned nodes / total nodes |
| 9 | deception_configuration | ADAPT | exposed decoys / pool size |
| 10 | monitoring_level | ADAPT | monitoring level / 3 |
| 11 | last_action_success | ADAPT | 1.0 if previous ADAPT action succeeded |

No feature reads future simulation state.

---

## Action space (action_mapper.py)

`Discrete(6)`.

| ID | Name | Native effect | ADAPT layer |
|---|---|---|---|
| 0 | maintain_deception | no-op | ADAPT |
| 1 | expose_new_decoy | injects `DecoyLeak{i}` into global vulnerability library | ADAPT on NATIVE |
| 2 | rotate_fake_credentials | updates `allowedCredentials` on decoy services, replaces `ScanDecoyShare` outcome via `._replace()` | ADAPT on NATIVE |
| 3 | update_fake_documents | adds `DecoyDoc{i}` vulnerability with `CustomerData` outcome | ADAPT on NATIVE |
| 4 | change_decoy_service | toggles primary service port HTTPS↔SSH, updates leak | ADAPT on NATIVE |
| 5 | increase_monitoring | raises monitoring counter (0-3) | ADAPT custom |

---

## Reward function (reward_function.py)

All rewards are computed from **measured simulation events**.

| Event | Weight | Sign |
|---|---|---|
| attacker_engagement (fraction of attacker actions that **succeeded against a decoy**) | 0.5 | + |
| decoy_interactions (count) | 0.6 | + |
| information_gain (**decoys discovered + fake credentials harvested + fake documents opened**) | 0.15 | + |
| detection (count, capped at 3) | 1.0 | + |
| customer_data (fake document opened on a decoy) | 0.8 | + |
| rotation_churn (stale credential use) | 0.4 | + |
| unnecessary_action | -0.4 | − |
| repeated_action | -0.3 | − |
| missed_detection | -0.5 | − |
| invalid_action | -1.0 | − |
| **real_asset_compromise** (attacker took ownership of a real, non-decoy node) | -1.5 | − |

**Design rule:** the defender is rewarded only for what the attacker does
*with the deception*. Earlier versions also rewarded attacker success and
discoveries on real nodes, which paid the agent when real servers were
compromised.

Weights are configurable in `config/reward_config.yaml`.

**Worked example:** attacker turn: 3 steps, 1 of them succeeded against a decoy,
monitoring 1, 1 decoy discovered, ADAPT action `expose_new_decoy` succeeds.  
reward = (1/3)×0.5 + 1×0.6 + 1×0.15 + 1×1.0 = **1.917**  
If the same turn also compromised one real server: 1.917 − 1.5 = **0.417**
