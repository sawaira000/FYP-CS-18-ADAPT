"""M2 predictor checks: integrity before unpickling, adapt_core contract, latency."""

from __future__ import annotations

import shutil
import sys
import time
from pathlib import Path

import pytest

MODULE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MODULE_ROOT))

from adapt_core.classification import Classification  # noqa: E402
from adapt_core.integrity import IntegrityError, write_manifest  # noqa: E402

import predict  # noqa: E402

LEGACY = MODULE_ROOT / "models" / "lgbm_adapt.pkl"
pytestmark = pytest.mark.skipif(not LEGACY.exists(), reason="no trained model available")


@pytest.fixture()
def run_dir(tmp_path):
    d = tmp_path / "runs" / "20990101_000000_test"
    d.mkdir(parents=True)
    shutil.copy2(LEGACY, d / "lgbm_adapt.pkl")  # copy; the original is never touched
    return d


def test_verified_run_loads(run_dir):
    write_manifest(run_dir)
    p = predict.ADAPTPredictor(run_dir / "lgbm_adapt.pkl")
    assert p.label_names


def test_tampered_model_is_not_unpickled(run_dir):
    write_manifest(run_dir)
    with (run_dir / "lgbm_adapt.pkl").open("ab") as fh:
        fh.write(b"tampered")
    with pytest.raises(IntegrityError):
        predict.ADAPTPredictor(run_dir / "lgbm_adapt.pkl")


def test_run_without_manifest_refused(run_dir):
    with pytest.raises(IntegrityError):
        predict.ADAPTPredictor(run_dir / "lgbm_adapt.pkl")


def test_predict_canonical_returns_contract():
    p = predict.ADAPTPredictor(LEGACY)
    cls, raw = p.predict_canonical(predict.demo_events(), previous_action=1)
    assert isinstance(cls, Classification)
    assert cls.phase.value == raw["attack_phase_name"]
    assert cls.window_end >= cls.window_start
    assert len(raw["ppo_observation"]) == 12


def test_latency_under_50ms():
    p = predict.ADAPTPredictor(LEGACY)
    events = predict.demo_events()
    p.predict_events(events)  # warm-up
    times = []
    for _ in range(30):
        t = time.perf_counter()
        p.predict_events(events)
        times.append(time.perf_counter() - t)
    times.sort()
    assert times[len(times) // 2] < 0.050, f"median {times[len(times) // 2] * 1000:.1f} ms"
