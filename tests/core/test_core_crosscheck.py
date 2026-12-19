"""Cross-checks against the real AI modules.

- The PPO action list and observation order in adapt_core must match the PPO module.
- Real LightGBM / PPO outputs must convert into the contracts without errors.

Checks that need a module's own libraries are skipped in an environment that lacks them
(LightGBM runs on Windows, PPO/stable-baselines3 in WSL). Run this file in both environments.
"""

from __future__ import annotations

import importlib.util
import sys
import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from conftest import REPO_ROOT, T0

from adapt_core import OBSERVATION_FEATURES, AttackPhase, Classification, DeceptionAction, DeceptionDecision

LGBM_DIR = REPO_ROOT / "AI Modules" / "LightGBM_Module"
PPO_DIR = REPO_ROOT / "AI Modules" / "PPO_Module"


def _load_file(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _append_path(p: Path) -> None:
    # Append (not prepend) so module files never shadow installed packages.
    if str(p) not in sys.path:
        sys.path.append(str(p))


def test_actions_match_ppo_module():
    actions = _load_file("_ppo_actions", PPO_DIR / "environment" / "actions.py")
    assert {a.action_id: a.value for a in DeceptionAction} == actions.ACTION_NAMES


def test_observation_order_matches_ppo_module():
    pytest.importorskip("gymnasium")
    obs = _load_file("_ppo_obs", PPO_DIR / "environment" / "observation_builder.py")
    assert tuple(obs.OBSERVATION_FEATURES) == OBSERVATION_FEATURES


def test_lightgbm_labels_are_known_phases():
    pytest.importorskip("lightgbm")
    pytest.importorskip("pandas")
    _append_path(LGBM_DIR)
    from unified_data_loader import LABEL_SCHEMES

    known = {p.value for p in AttackPhase}
    assert set(LABEL_SCHEMES["adapt4"].values()) <= known


def test_real_lightgbm_output_converts():
    pytest.importorskip("lightgbm")
    pytest.importorskip("joblib")
    _append_path(LGBM_DIR)
    from predict import ADAPTPredictor, demo_events

    predictor = ADAPTPredictor()
    result = predictor.predict_events(demo_events())
    c = Classification.from_lightgbm(
        result,
        session_id=uuid.uuid4(),
        window_start=T0,
        window_end=T0 + timedelta(seconds=predictor.window_seconds),
        model_version=f"lgbm-{predictor.label_scheme}-{predictor.version}",
    )
    assert c.phase.value == result["attack_phase_name"]
    assert len(result["ppo_observation"]) == len(OBSERVATION_FEATURES)


def test_real_ppo_policy_output_converts():
    pytest.importorskip("stable_baselines3")
    pytest.importorskip("gymnasium")
    models = sorted((PPO_DIR / "models").glob("adapt_ppo_*.zip"))
    if not models:
        pytest.skip("no trained PPO model present")
    _append_path(PPO_DIR)
    from agent.policy import ADAPTPolicy

    obs = [0.5] * len(OBSERVATION_FEATURES)
    result = ADAPTPolicy(str(models[-1])).decide(obs, deterministic=True)
    d = DeceptionDecision.from_policy(result, obs, session_id=uuid.uuid4())
    assert d.action_id == result["action_id"] and d.action.value == result["action_name"]


def test_active_ppo_policy_converts():
    """The policy the backend serves (NumPy export) fits the contract on both systems."""
    if not (PPO_DIR / "models" / "ACTIVE_RUN").exists():
        pytest.skip("no active PPO run")
    _append_path(PPO_DIR)
    from agent.numpy_policy import load_active_policy

    obs = [0.5] * len(OBSERVATION_FEATURES)
    result = load_active_policy().decide(obs)
    d = DeceptionDecision.from_policy(result, obs, session_id=uuid.uuid4())
    assert d.action.value == result["action_name"] and d.model_version == result["model_version"]
