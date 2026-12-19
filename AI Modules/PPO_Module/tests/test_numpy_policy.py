"""NumPy serving: file checks, named active run, and (in WSL) parity with SB3."""

import subprocess
import sys
import time
from pathlib import Path

import numpy as np
import pytest
from agent.numpy_policy import ACTIVE_RUN, MODELS_DIR, POLICY_FILE, NumpyPolicy, load_active_policy
from environment.observation_builder import OBSERVATION_FEATURES

from adapt_core.integrity import IntegrityError, write_manifest

ROOT = Path(__file__).resolve().parents[1]


def write_run(folder, features=OBSERVATION_FEATURES, actions=6):
    folder.mkdir(parents=True)
    rng = np.random.default_rng(0)
    np.savez(folder / POLICY_FILE, observation_features=np.array(features),
             hidden1_w=rng.normal(size=(8, 12)), hidden1_b=np.zeros(8),
             hidden2_w=rng.normal(size=(8, 8)), hidden2_b=np.zeros(8),
             action_w=rng.normal(size=(actions, 8)), action_b=np.zeros(actions))
    write_manifest(folder, ("*.npz",))
    return folder / POLICY_FILE


def test_decide_contract(tmp_path):
    policy = NumpyPolicy(write_run(tmp_path / "r"), "r")
    p = policy.probabilities([0.5] * 12)
    assert p.sum() == pytest.approx(1.0)
    decision = policy.decide([0.5] * 12)
    assert decision["action_id"] == int(p.argmax()) and decision["model_version"] == "r"
    for bad in ([0.5] * 11, [1.5] * 12, [float("nan")] * 12):
        with pytest.raises(ValueError):
            policy.decide(bad)


def test_tampered_or_wrong_file_refused(tmp_path):
    path = write_run(tmp_path / "a")
    path.write_bytes(path.read_bytes() + b"x")
    with pytest.raises(IntegrityError):
        NumpyPolicy(path)
    with pytest.raises(ValueError):
        NumpyPolicy(write_run(tmp_path / "b", features=list(reversed(OBSERVATION_FEATURES))))
    with pytest.raises(ValueError):
        NumpyPolicy(write_run(tmp_path / "c", actions=5))


def test_active_run_pointer(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_active_policy(tmp_path)
    write_run(tmp_path / "runs" / "run_1")
    (tmp_path / ACTIVE_RUN).write_text("run_1\n")
    assert load_active_policy(tmp_path).model_version == "run_1"
    (tmp_path / ACTIVE_RUN).write_text("../../evil")
    with pytest.raises(ValueError):
        load_active_policy(tmp_path)


def test_serving_needs_no_training_libraries():
    code = ("import sys; import agent.numpy_policy, environment.live_observation; "
            "print([m for m in ('torch','stable_baselines3','gymnasium','cyberbattle') if m in sys.modules])")
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "[]"


needs_active = pytest.mark.skipif(not (MODELS_DIR / ACTIVE_RUN).exists(), reason="no active run")


@needs_active
def test_active_policy_latency():
    policy = load_active_policy()
    times = []
    for obs in np.random.default_rng(0).random((300, 12)):
        start = time.perf_counter()
        policy.decide(obs)
        times.append(time.perf_counter() - start)
    assert np.percentile(times, 95) < 0.020


@needs_active
def test_active_policy_matches_original():
    pytest.importorskip("stable_baselines3")
    from agent.export import check_parity
    from agent.policy import ADAPTPolicy

    active = load_active_policy()
    check_parity(ADAPTPolicy(MODELS_DIR / "runs" / active.model_version / "adapt_ppo.zip"), active, samples=500)
