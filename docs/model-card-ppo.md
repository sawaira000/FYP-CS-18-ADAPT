# Model card: PPO deception agent (M3, M3b)

**Active run:** `run_20261219_085600_seed3` (`AI Modules/PPO_Module/models/ACTIVE_RUN`) · **Date:** 2026-12-19
**Purpose:** choose one of 6 deception actions per 60 s window from 12 observed values.

## Verdict

| M3 criterion | Result | Status |
|---|---|---|
| Reward above random **and** fixed baselines, 95 % CIs apart, ≥ 2 attacker profiles | 4 of 4 profiles | **Met** |
| Decision time ≤ 20 ms | p95 ≈ 0.5 ms | **Met** |
| SC-4: action mix differs between ≥ 2 profiles, p < 0.05 **and** ≥ 10 % of actions | 5 of 6 profile pairs, up to 56 % | **Met (simulator)** |
| (Not a criterion) better than the static setup playbook | yes, on 4 of 4 | Yes |
| (Not a criterion) better than a script that refreshes everything in turn | **no, 5–12 points worse on 4 of 4** | **No** |

SC-4 is met with the improved simulated attackers (v2, ADR-021). With the first simulator (v1) the previous agent
missed it at 8 %. All evidence is from simulation.

## Final test
Mean episode reward, 500 episodes per attacker, seeds 2000000+, used once:

| Policy | random | credential_harvester | data_thief | lateral_mover |
|---|---|---|---|---|
| **Active agent** | 127.1 | 211.2 | 63.1 | 206.5 |
| Previous agent (M3) | 119.7 | 138.6 | 33.3 | 136.0 |
| Random | 70.5 | 104.0 | 32.3 | 96.4 |
| Fixed | 89.5 | 152.6 | 13.4 | 106.0 |
| Setup playbook (set up, then wait) | 118.4 | 139.2 | 30.4 | 138.5 |
| **Refresh cycle** (ignores the attacker) | **132.1** | **222.9** | **70.3** | **218.1** |

What the agent does (share of its actions):

| Attacker | Rotate credentials | Update documents | Change service | Wait |
|---|---|---|---|---|
| random | 14 % | 6 % | 33 % | 38 % |
| credential_harvester | 21 % | 5 % | 34 % | 31 % |
| data_thief | 4 % | **27 %** | 9 % | 51 % |
| lateral_mover | 22 % | 3 % | **47 %** | 19 % |

It clearly recognises the data thief and favours services for the lateral mover. It separates the credential harvester
from the random attacker only weakly (8 %, below the limit).

## The main weakness
A simple script that rotates credentials, documents and services in turn, every second step, scores slightly higher
against every attacker (differences 5.0 to 11.7, all 95 % CIs exclude 0). So adapting is far better than waiting, but the
agent is **not** better than refreshing everything all the time. Reasons: a refresh costs only 0.3 points here, and the
agent must first recognise the attacker. In a real network constant changes cost more and look suspicious, but the
simulator does not model that, so this is not proven. State this openly in the report (KI-19).

## Robustness (100 episodes, seeds 3000000+)
| Setting | Reward criterion | Largest action difference |
|---|---|---|
| Lost interest 0.05 (stronger) | met, 4 of 4 | 56 % |
| Lost interest 0.5 (weaker) | met, 4 of 4 | 55 % |
| Old simulator v1 | met, 3 of 4 | 59 % |

## Attacker model v2
Memory, goals and loss of interest: `environment/attacker_memory.py`, reasons in `docs/m3b-plan.md`. Reward weights,
actions, inputs and network are unchanged. The check before training (limits written down first) passed: the matching
action beats the playbook by +60.7 ± 9.7 (credentials), +46.7 ± 4.5 (documents) and +75.2 ± 10.1 (services), and
beats the wrong actions; attacker type recognised from one observation with 57 % balanced accuracy (limit 50 %, chance 25 %).

**Limit of this evidence:** the simulator was built so that matching lures matter. The result shows the agent can learn
to adapt to attackers who behave this way. It does not show that real attackers do; only the lab can (M10).

## Training
- 300,000 steps on CPU, 8 parallel episodes, all 4 profiles. Set-up from 12 runs of 150,000 steps: discount 0.9 and more,
  smaller updates helped most. Reports: `models/experiments/m3b_*.json`.
- Three seeds. All met the criteria on development seeds; mean reward 145, 141 and 154. Seed 3 was taken by a rule fixed
  beforehand (highest mean reward). **Seeds vary:** seeds 1 and 2 barely learned to plant documents.

## Serving
`agent/numpy_policy.py` loads `policy.npz`: NumPy only, no pickle, SHA-256 checked. Same action as the original on 6,000
inputs (largest probability difference 2.7e-07). `environment/live_observation.py` builds the 12 inputs from events.

## Limits
- Simulated, scripted attackers only. Live inputs are approximations, not yet checked on real decoy logs (KI-16).
- The simulated attacker notices changed content at once.
- The agent changes decoys often (about half of its steps). The lab executor (M8) needs cool-downs and rate limits.

## Reproduce (WSL)
```bash
python -m evaluation.attacker_check
python -m training.train --seed 3
python -m evaluation.evaluate --run models/runs/<run> --episodes 500 --seed 2000000
python -m agent.export models/runs/<run>
```

## History: first M3 agent (`run_20261219_072959_seed1`, simulator v1)
Beat random and fixed on 4 of 4 profiles, level with the setup playbook, SC-4 **not met**. Largest difference: 8.9 %
(development, 100 episodes), 12.9 % (final test, 100 episodes), 7.7 % (confirmation, 500 episodes). The larger sample was
taken as the verdict. Cause: in v1 old decoys kept paying, so waiting was nearly always good. Reports:
`models/experiments/m3_*.json`.
