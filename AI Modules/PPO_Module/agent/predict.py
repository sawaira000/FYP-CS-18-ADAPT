"""Command-line prediction entry point.

Loads a trained PPO model and prints an action decision for either a
default observation or one supplied as 12 comma-separated values.

Example:
    python -m agent.predict --model models/adapt_ppo.zip \
        --observation 0.8,0.6,0.4,0.2,1.0,0.7,0,0,0.2,0.25,0,1
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent.policy import ADAPTPolicy  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="ADAPT PPO action prediction")
    parser.add_argument("--model", default="models/adapt_ppo.zip")
    parser.add_argument(
        "--observation",
        default="0.8,0.6,0.4,0.2,1.0,0.7,0.0,0.0,0.2,0.25,0.0,1.0",
        help="12 comma-separated feature values in [0,1]",
    )
    parser.add_argument("--stochastic", action="store_true")
    args = parser.parse_args()

    observation = [float(x) for x in args.observation.split(",")]

    policy = ADAPTPolicy(model_path=args.model)
    decision = policy.decide(
        observation, deterministic=not args.stochastic
    )
    print(json.dumps(decision, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
