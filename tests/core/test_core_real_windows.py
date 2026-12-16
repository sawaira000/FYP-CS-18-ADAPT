"""Real LightGBM output on many real windows from the public datasets converts into the contracts.

Windows are built exactly as training builds them (``window_features`` on Mordor recordings and
EVTX-ATTACK-SAMPLES snippets). Every prediction must give a valid ``Classification`` and the
PPO observation built from it must be a valid ``DeceptionDecision.observation``.

Needs the Windows LightGBM environment and the datasets under ``Datasets/``; skipped otherwise.
"""

from __future__ import annotations

import sys
import uuid
from datetime import timedelta
from itertools import islice

import pytest
from conftest import REPO_ROOT, T0

from adapt_core import AttackPhase, Classification, DeceptionDecision

LGBM_DIR = REPO_ROOT / "AI Modules" / "LightGBM_Module"
DATASETS = REPO_ROOT / "Datasets" / "Lightgbm datasets"
MORDOR_ROOT = DATASETS / "Security-Datasets-master" / "datasets" / "atomic" / "windows"
EVTX_CSV = DATASETS / "external" / "EVTX-ATTACK-SAMPLES" / "evtx_data.csv"

MAX_EVENTS_PER_SESSION = 20_000
MORDOR_PER_FOLDER = 4
EVTX_SESSIONS = 150
MIN_WINDOWS = 100  # the test is only meaningful with a real sample size


@pytest.fixture(scope="module")
def lgbm():
    pytest.importorskip("lightgbm")
    pytest.importorskip("pandas")
    if not MORDOR_ROOT.is_dir() or not EVTX_CSV.is_file():
        pytest.skip("public datasets not present under Datasets/ (see docs/datasets.md)")
    if str(LGBM_DIR) not in sys.path:
        sys.path.append(str(LGBM_DIR))
    import feature_engineering as fe
    import unified_data_loader as udl
    from predict import ADAPTPredictor

    return ADAPTPredictor(), fe, udl


def _windows(fe, udl):
    sessions = list(udl.iter_mordor_sessions(MORDOR_ROOT, max_per_folder=MORDOR_PER_FOLDER))
    sessions += list(islice(udl.iter_evtx_sessions(EVTX_CSV), EVTX_SESSIONS))
    for s in sessions:
        events = s.load(MAX_EVENTS_PER_SESSION)
        if events is None or events.empty:
            continue
        if s.windowed:
            w = fe.window_features(events, fe.WINDOW_SECONDS, fe.MIN_EVENTS_PER_WINDOW)
        else:
            w = fe.window_features(events, window_seconds=10**9, min_events=1)
        for row in w.to_dict("records"):
            yield s.dataset, row


def test_real_windows_convert(lgbm):
    predictor, fe, udl = lgbm
    seen_phases: set[AttackPhase] = set()
    datasets: set[str] = set()
    n = 0
    for dataset, behaviour in _windows(fe, udl):
        result = predictor.classify(behaviour)
        try:
            c = Classification.from_lightgbm(
                result,
                session_id=uuid.uuid4(),
                window_start=T0,
                window_end=T0 + timedelta(seconds=predictor.window_seconds),
                model_version=f"lgbm-{predictor.label_scheme}-{predictor.version}",
            )
            obs = fe.features_to_ppo_observation(behaviour, result["probabilities"], risk_score=result["risk_score"])
            DeceptionDecision(
                session_id=c.session_id,
                classification_id=c.classification_id,
                action="maintain_deception",
                policy_probability=1.0,
                observation=[float(v) for v in obs],
                model_version="test",
            )
        except Exception as exc:  # report which window broke the contract
            pytest.fail(f"window {n} from {dataset} does not fit the contract: {exc}\nresult={result}")
        seen_phases.add(c.phase)
        datasets.add(dataset)
        n += 1

    assert n >= MIN_WINDOWS, f"only {n} windows built; expected at least {MIN_WINDOWS}"
    assert datasets >= {"mordor", "evtx"}
    assert len(seen_phases) >= 2, f"model predicted only {seen_phases}"
    print(f"\n{n} real windows converted; phases seen: {sorted(p.value for p in seen_phases)}")
