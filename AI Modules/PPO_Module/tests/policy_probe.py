"""Probe a trained PPO policy with hand-written situations.

Shows which deception action the policy picks in typical states and proves
that inference works without CyberBattleSim being imported.

    python -m tests.policy_probe [--model models/adapt_ppo_<run>.zip]
"""

import argparse
import sys
from pathlib import Path

MODULE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MODULE_ROOT))

from agent.policy import ADAPTPolicy  # noqa: E402

# Order: attacker_activity, discovery, credential, lateral, decoy_interaction,
# information_gain, detection, previous_action, progression,
# deception_configuration, monitoring_level, last_action_success
SITUATIONS = {
    "episode start, no decoys, monitoring off": [0.3, 0.3, 0, 0, 0, 0, 0, 0, 0.07, 0, 0, 1],
    "1 decoy out, attacker touching it":       [0.6, 0.3, 0.3, 0.2, 0.3, 0.3, 1, 0.2, 0.1, 0.25, 0.33, 1],
    "all decoys out, max monitoring":           [0.3, 0.3, 0.3, 0.3, 0.5, 0.3, 1, 0, 0.2, 1, 1, 1],
    "decoys out, monitoring off":               [0.3, 0.3, 0.3, 0.3, 0.5, 0.3, 0, 0.2, 0.2, 1, 0, 1],
    "LightGBM window (Kerberoast + share)":     [0.05, 0.05, 0.1333, 0.6667, 0.1, 0.15, 1, 0.2, 0.3, 0.25, 0.3333, 1],
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=None)
    args = ap.parse_args()
    model = args.model
    if model is None:
        found = sorted((MODULE_ROOT / "models").glob("adapt_ppo_*.zip"),
                       key=lambda p: p.stat().st_mtime)
        if not found:
            print("No trained model in models/. Train first.")
            return 1
        model = str(found[-1])

    policy = ADAPTPolicy(model)
    loaded = any(m.startswith("cyberbattle") for m in sys.modules)
    print(f"model: {Path(model).name}")
    print(f"CyberBattleSim imported for inference: {loaded}")
    for name, obs in SITUATIONS.items():
        d = policy.decide(obs)
        print(f"  {name:42s} -> {d['action_name']:24s} p={d['policy_probability']:.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
