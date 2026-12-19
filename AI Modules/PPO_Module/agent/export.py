"""Export a trained run to policy.npz (run in WSL: needs torch and SB3).

    python -m agent.export models/runs/<run>

Checks on random and edge observations that the NumPy policy gives the same
probabilities and actions as the original before adding it to the manifest.
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from environment.observation_builder import OBSERVATION_FEATURES, OBSERVATION_SIZE  # noqa: E402

from adapt_core.integrity import DEFAULT_PATTERNS, verify_file, write_manifest  # noqa: E402
from agent.numpy_policy import POLICY_FILE, NumpyPolicy  # noqa: E402
from agent.policy import ADAPTPolicy  # noqa: E402

LOGGER = logging.getLogger(__name__)
TOLERANCE = 1e-5
SOURCE_LAYERS = {
    "hidden1": "mlp_extractor.policy_net.0",
    "hidden2": "mlp_extractor.policy_net.2",
    "action": "action_net",
}


def check_parity(original: ADAPTPolicy, exported: NumpyPolicy, samples: int = 5000) -> float:
    """Largest probability difference; raises if any action or probability disagrees."""
    rng = np.random.default_rng(0)
    observations = np.vstack([rng.random((samples, OBSERVATION_SIZE)),
                              rng.integers(0, 2, (samples // 5, OBSERVATION_SIZE))]).astype(np.float32)
    worst = 0.0
    for obs in observations:
        a, b = original._probabilities(obs), exported.probabilities(obs)
        worst = max(worst, float(np.abs(a - b).max()))
        top = np.sort(a)
        if a.argmax() != b.argmax() and top[-1] - top[-2] > TOLERANCE:
            raise RuntimeError("exported policy chooses a different action")
    if worst > TOLERANCE:
        raise RuntimeError(f"exported probabilities differ by {worst:.2e}")
    return worst


def export_run(run_dir: Path) -> Path:
    run_dir = Path(run_dir)
    source, target = run_dir / "adapt_ppo.zip", run_dir / POLICY_FILE
    if target.exists():
        raise FileExistsError(f"{target} already exists")
    verify_file(source, run_dir / "MANIFEST.sha256.json")
    original = ADAPTPolicy(source)
    state = original.model.policy.state_dict()
    arrays = {}
    for name, key in SOURCE_LAYERS.items():
        arrays[f"{name}_w"] = state[f"{key}.weight"].cpu().numpy()
        arrays[f"{name}_b"] = state[f"{key}.bias"].cpu().numpy()
    np.savez(target, observation_features=np.array(OBSERVATION_FEATURES), **arrays)
    write_manifest(run_dir, (*DEFAULT_PATTERNS, "*.npz"))
    try:
        worst = check_parity(original, NumpyPolicy(target, run_dir.name))
    except Exception:
        target.unlink()  # never leave an unverified export behind
        write_manifest(run_dir)
        raise
    LOGGER.info("Exported %s (largest probability difference %.1e)", target, worst)
    return target


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run_dir", type=Path)
    export_run(parser.parse_args().run_dir)
