"""
ADAPT — LightGBM → PPO Bridge
================================
Single entry-point that the FastAPI backend calls for every incoming
attacker session.

Flow
----
1.  Raw Windows event logs arrive (list of dicts or DataFrame).
2.  LightGBM classifies the session → attack_phase + risk_score.
3.  The 12-element PPO observation vector (produced by LightGBM) is
    passed directly to the PPO policy.
4.  PPO returns the deception action to apply.
5.  The bridge returns a single combined result dict.

Usage (FastAPI backend)
-----------------------
    from bridge import ADAPTBridge

    bridge = ADAPTBridge(
        lgbm_model_dir  = Path("AI Modules/LightGBM_Module/models"),
        ppo_model_path  = Path("AI Modules/PPO_Module/models/adapt_ppo_<run>.zip"),
    )

    result = bridge.run(
        events           = [{"timestamp": ..., "EventID": 4769, ...}, ...],
        previous_action  = 0,
        exposed_decoys   = 1,
        monitoring_level = 2,
        last_action_success = True,
    )
    # result["lgbm"]  → LightGBM classification
    # result["ppo"]   → PPO deception decision
    # result["alert"] → plain-language alert for the dashboard

Standalone test
---------------
    python bridge.py --test
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Dict, List, Optional, Union

import numpy as np
import pandas as pd

MODULE_ROOT = Path(__file__).resolve().parent
PPO_ROOT    = MODULE_ROOT.parent / "PPO_Module"
sys.path.insert(0, str(MODULE_ROOT))
sys.path.insert(0, str(PPO_ROOT))

from predict import ADAPTPredictor          # noqa: E402
from feature_engineering import normalize_columns, extract_session_features  # noqa: E402

LOGGER = logging.getLogger(__name__)

# Alert thresholds
RISK_ALERT_THRESHOLD = 0.60   # risk_score above this triggers HIGH alert


class ADAPTBridge:
    """
    Ties LightGBM and PPO together for the ADAPT project.

    Both models are loaded once at construction time.
    All calls to run() are stateless — state is passed in by the caller.
    """

    def __init__(
        self,
        lgbm_model_dir: Optional[Path] = None,
        ppo_model_path: Optional[Path] = None,
    ):
        # -----------------------------------------------------------
        # LightGBM predictor
        # -----------------------------------------------------------
        lgbm_dir = Path(lgbm_model_dir or MODULE_ROOT / "models")
        self._lgbm = ADAPTPredictor(
            model_path   = lgbm_dir / "lgbm_adapt.pkl",
            scaler_path  = lgbm_dir / "scaler.pkl",
            encoder_path = lgbm_dir / "label_encoder.pkl",
        )
        LOGGER.info("LightGBM predictor ready.")

        # -----------------------------------------------------------
        # PPO policy (optional — works without PPO for LightGBM-only use)
        # -----------------------------------------------------------
        self._ppo = None
        if ppo_model_path is not None:
            ppo_path = Path(ppo_model_path)
            if ppo_path.exists() or Path(str(ppo_path) + ".zip").exists():
                try:
                    from agent.policy import ADAPTPolicy  # noqa (PPO_Module)
                    self._ppo = ADAPTPolicy(str(ppo_path))
                    LOGGER.info("PPO policy ready: %s", ppo_path)
                except Exception as exc:
                    LOGGER.warning(
                        "PPO model could not be loaded (%s). "
                        "Bridge will return LightGBM result only.", exc
                    )
            else:
                LOGGER.warning(
                    "PPO model path not found: %s. "
                    "Train PPO first (WSL: python -m training.train).", ppo_path
                )

    # ------------------------------------------------------------------
    # Main entry-point
    # ------------------------------------------------------------------

    def run(
        self,
        events: Union[List[dict], pd.DataFrame],
        *,
        previous_action:     int  = 0,
        exposed_decoys:      int  = 0,
        decoy_pool_size:     int  = 4,
        monitoring_level:    int  = 0,
        last_action_success: bool = True,
    ) -> dict:
        """
        Classify a session with LightGBM and decide a deception action with PPO.

        Parameters
        ----------
        events               : raw Windows event records (list of dicts
                               or DataFrame with timestamp + EventID columns)
        previous_action      : last ADAPT action id (0–5)
        exposed_decoys       : currently exposed decoy count
        decoy_pool_size      : total decoys in pool (normally 4)
        monitoring_level     : current monitoring level (0–3)
        last_action_success  : whether the last ADAPT action succeeded

        Returns
        -------
        dict with keys:
            lgbm   – LightGBM classification result
            ppo    – PPO deception decision (None if model not loaded)
            alert  – plain-English alert for the dashboard
        """
        # 1. Convert events to normalised DataFrame -------------------
        if isinstance(events, list):
            df_raw = pd.DataFrame(events)
        else:
            df_raw = events.copy()

        df_norm = normalize_columns(df_raw)
        features = extract_session_features(df_norm)

        # 2. LightGBM classify ---------------------------------------
        lgbm_result = self._lgbm.predict(
            features,
            previous_action     = previous_action,
            exposed_decoys      = exposed_decoys,
            decoy_pool_size     = decoy_pool_size,
            monitoring_level    = monitoring_level,
            last_action_success = last_action_success,
        )

        # 3. PPO decide deception action -----------------------------
        ppo_result = None
        if self._ppo is not None:
            obs = np.array(lgbm_result["ppo_observation"], dtype=np.float32)
            try:
                ppo_result = self._ppo.decide(obs, deterministic=True)
            except Exception as exc:
                LOGGER.warning("PPO inference failed: %s", exc)
                ppo_result = {"action_id": 0, "action_name": "maintain_deception",
                              "policy_probability": 1.0,
                              "error": str(exc)}

        # 4. Build alert message ------------------------------------
        risk    = lgbm_result["risk_score"]
        phase   = lgbm_result["attack_phase_name"]
        conf    = lgbm_result["confidence"]
        action  = ppo_result["action_name"] if ppo_result else "N/A"

        level   = "HIGH" if risk >= RISK_ALERT_THRESHOLD else "INFO"
        alert   = (
            f"[{level}] Attack phase={phase} "
            f"(confidence={conf:.2f}, risk={risk:.2f}) | "
            f"ADAPT action={action}"
        )

        return {
            "lgbm":  lgbm_result,
            "ppo":   ppo_result,
            "alert": alert,
        }


# ---------------------------------------------------------------------------
# CLI smoke-test  (python bridge.py --test)
# ---------------------------------------------------------------------------

def _smoke_test() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    # --- find latest PPO model ---
    ppo_models = sorted(
        (PPO_ROOT / "models").glob("*.zip")
    )
    ppo_path = ppo_models[-1] if ppo_models else None
    if ppo_path:
        print(f"  PPO model: {ppo_path.name}")
    else:
        print("  PPO model: NOT FOUND (LightGBM-only test)")

    bridge = ADAPTBridge(
        lgbm_model_dir = MODULE_ROOT / "models",
        ppo_model_path = ppo_path,
    )

    # Simulate 5 raw event records typical of lateral movement
    import datetime, random
    base_ts = "2024-03-01T10:00:00Z"
    events = [
        {"timestamp": base_ts, "EventID": 4769, "Computer": "DC01"},   # Kerberoasting
        {"timestamp": base_ts, "EventID": 4624, "Computer": "WS02"},   # Logon
        {"timestamp": base_ts, "EventID": 5140, "Computer": "FS01"},   # Share access
        {"timestamp": base_ts, "EventID": 4648, "Computer": "WS03"},   # Explicit creds
        {"timestamp": base_ts, "EventID": 4624, "Computer": "DB01"},   # Logon lateral
    ]

    result = bridge.run(
        events,
        previous_action     = 0,
        exposed_decoys      = 1,
        decoy_pool_size     = 4,
        monitoring_level    = 2,
        last_action_success = True,
    )

    print("\n" + "=" * 55)
    print("  ADAPT Bridge Smoke Test")
    print("=" * 55)
    lgbm = result["lgbm"]
    ppo  = result["ppo"]
    print(f"  LightGBM phase  : {lgbm['attack_phase_name']}  (label={lgbm['attack_phase']})")
    print(f"  LightGBM conf   : {lgbm['confidence']:.4f}")
    print(f"  Risk score      : {lgbm['risk_score']:.4f}")
    print(f"  PPO observation : {lgbm['ppo_observation']}")
    if ppo:
        print(f"  PPO action      : {ppo['action_name']}  (id={ppo['action_id']})")
        print(f"  PPO probability : {ppo.get('policy_probability', 'N/A')}")
    else:
        print("  PPO action      : (model not loaded)")
    print(f"  Alert           : {result['alert']}")
    print("=" * 55)
    print("  PASS ✓")


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true")
    a = ap.parse_args()
    if a.test:
        _smoke_test()
    else:
        ap.print_help()
