"""Check that attacker profiles make different deception actions pay off.

For every attacker profile, scripted strategies are run on the same seeds:
  setup      expose all decoys, raise monitoring to max, then maintain
  +rotate    setup, then rotate fake credentials every 4th step
  +docs      setup, then update fake documents every 4th step
  +service   setup, then change decoy service every 4th step
If the best strategy differs between profiles, a policy that adapts to the
observed attacker behaviour can beat any single fixed playbook.

    python -m tests.profile_probe [--episodes 8]
"""

import argparse
import logging
import sys
from pathlib import Path

import numpy as np

MODULE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MODULE_ROOT))

from environment.adapt_env import ADAPTDeceptionEnv  # noqa: E402
from environment.cyberbattle_adapter import PROFILE_NAMES  # noqa: E402
from environment.reward_function import ADAPTRewardFunction  # noqa: E402


def scripted(extra_action):
    def act(env, step):
        if len(env.adapter.exposed_decoys) < len(env.adapter.decoy_ids):
            return 1
        if env.action_mapper.monitoring_level < 3:
            return 5
        if extra_action is not None and step % 4 == 0:
            return extra_action
        return 0
    return act


STRATEGIES = {"setup": scripted(None), "+rotate": scripted(2),
              "+docs": scripted(3), "+service": scripted(4)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--episodes", type=int, default=8)
    args = ap.parse_args()
    logging.basicConfig(level=logging.WARNING)
    for noisy in ("cyberbattle", "environment"):
        logging.getLogger(noisy).setLevel(logging.ERROR)

    weights = ADAPTRewardFunction.from_yaml(MODULE_ROOT / "config" / "reward_config.yaml").weights
    env = ADAPTDeceptionEnv(reward_weights=weights)
    print(f"{'profile':22s}" + "".join(f"{n:>12s}" for n in STRATEGIES) + "   best")
    for profile in PROFILE_NAMES:
        means = {}
        for name, act in STRATEGIES.items():
            totals = []
            for ep in range(args.episodes):
                env.reset(seed=500 + ep, options={"profile": profile})
                total, step, done = 0.0, 0, False
                while not done:
                    step += 1
                    _, r, term, trunc, _ = env.step(act(env, step))
                    total += r
                    done = term or trunc
                totals.append(total)
            means[name] = float(np.mean(totals))
        best = max(means, key=means.get)
        print(f"{profile:22s}" + "".join(f"{means[n]:12.1f}" for n in STRATEGIES) + f"   {best}")
    env.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
