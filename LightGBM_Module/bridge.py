"""
ADAPT — LightGBM -> PPO Bridge
================================
Single entry point the FastAPI backend calls for every window of decoy
events.

Flow
----
1. Raw Windows event records of one window arrive (list of dicts / DataFrame).
2. LightGBM measures the behaviour, classifies the attack phase and
   computes a risk score.
3. The 12-element PPO observation (behaviour + phase probabilities +
   controller state) goes to the trained PPO policy.
4. PPO returns the deception action to apply.
5. One combined result dict goes back to the backend / dashboard.

Usage
-----
    from bridge import ADAPTBridge
    bridge = ADAPTBridge()                       # finds the newest PPO model
    result = bridge.run(events, previous_action=0, exposed_decoys=1,
                        monitoring_level=2)
    result["lgbm"]   # classification + risk
    result["ppo"]    # deception decision (None if PPO not available)
    result["alert"]  # one-line alert for the dashboard

Requirements: lightgbm, scikit-learn, pandas (LightGBM part) and
stable-baselines3 (PPO part). CyberBattleSim is NOT needed for inference.

Standalone test:   python bridge.py --test
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import List, Optional, Union

import numpy as np
import pandas as pd

MODULE_ROOT = Path(__file__).resolve().parent
PPO_ROOT = MODULE_ROOT.parent / "PPO_Module"
sys.path.insert(0, str(MODULE_ROOT))
sys.path.insert(1, str(PPO_ROOT))

from predict import ADAPTPredictor, demo_events  # noqa: E402

LOGGER = logging.getLogger(__name__)


def latest_ppo_model() -> Optional[Path]:
    """Newest trained PPO model (ignores the smoke-test model)."""
    models = sorted((PPO_ROOT / "models").glob("adapt_ppo_*.zip"),
                    key=lambda p: p.stat().st_mtime)
    return models[-1] if models else None


class ADAPTBridge:
    """Ties LightGBM and PPO together. Load once; run() is stateless."""

    def __init__(self, lgbm_model_path: Optional[Path] = None,
                 ppo_model_path: Optional[Path] = None):
        self._lgbm = ADAPTPredictor(lgbm_model_path)

        self._ppo = None
        ppo_path = Path(ppo_model_path) if ppo_model_path else latest_ppo_model()
        if ppo_path is None or not ppo_path.exists():
            LOGGER.warning("No PPO model found (train it in WSL: python -m training.train). "
                           "Bridge returns LightGBM results only.")
            return
        try:
            from agent.policy import ADAPTPolicy   # PPO_Module
            self._ppo = ADAPTPolicy(str(ppo_path))
            LOGGER.info("PPO policy ready: %s", ppo_path.name)
        except ImportError as exc:
            LOGGER.warning("PPO policy not loaded (%s). Install stable-baselines3 "
                           "to enable it. Bridge returns LightGBM results only.", exc)

    @property
    def ppo_available(self) -> bool:
        return self._ppo is not None

    def run(
        self,
        events: Union[List[dict], pd.DataFrame],
        *,
        decoy_interactions: Optional[int] = None,
        previous_action: int = 0,
        exposed_decoys: int = 0,
        decoy_pool_size: int = 4,
        monitoring_level: int = 0,
        last_action_success: bool = True,
    ) -> dict:
        lgbm = self._lgbm.predict_events(
            events,
            decoy_interactions=decoy_interactions,
            previous_action=previous_action,
            exposed_decoys=exposed_decoys,
            decoy_pool_size=decoy_pool_size,
            monitoring_level=monitoring_level,
            last_action_success=last_action_success,
        )

        ppo = None
        if self._ppo is not None:
            obs = np.asarray(lgbm["ppo_observation"], dtype=np.float32)
            ppo = self._ppo.decide(obs, deterministic=True)

        action = ppo["action_name"] if ppo else "N/A"
        ad = f" | AD attack={lgbm['ad_attack']}" if "ad_attack" in lgbm else ""
        alert = (f"[{lgbm['risk_level']}] phase={lgbm['attack_phase_name']} "
                 f"(confidence={lgbm['confidence']:.2f}, risk={lgbm['risk_score']:.2f})"
                 f"{ad} | ADAPT action={action}")
        return {"lgbm": lgbm, "ppo": ppo, "alert": alert}


def _smoke_test() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    bridge = ADAPTBridge()
    result = bridge.run(demo_events(), previous_action=1, exposed_decoys=1,
                        monitoring_level=1)
    lg, ppo = result["lgbm"], result["ppo"]
    print("\n" + "=" * 60)
    print("  ADAPT bridge — smoke test")
    print("=" * 60)
    print(f"  LightGBM phase : {lg['attack_phase_name']} ({lg['confidence']:.2f})")
    print(f"  Risk           : {lg['risk_score']:.2f} ({lg['risk_level']})")
    print(f"  PPO obs[12]    : {lg['ppo_observation']}")
    if ppo:
        print(f"  PPO action     : {ppo['action_name']} (p={ppo['policy_probability']:.2f})")
    else:
        print("  PPO action     : (PPO not available in this Python)")
    print(f"  Alert          : {result['alert']}")
    print("=" * 60)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true")
    if ap.parse_args().test:
        _smoke_test()
    else:
        ap.print_help()
