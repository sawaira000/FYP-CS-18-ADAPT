"""
ADAPT — LightGBM Real-Time Predictor
======================================
Called by the FastAPI backend (or directly) to classify one live
attacker session and return a result ready for the PPO agent.

Import usage (FastAPI backend):
    from predict import ADAPTPredictor
    predictor = ADAPTPredictor()          # once at startup
    result    = predictor.predict(features, previous_action=1, ...)

CLI smoke-test:
    python predict.py --test

Output dict:
    attack_phase      int    0–6
    attack_phase_name str    e.g. "lateral_movement"
    confidence        float  0.0–1.0
    risk_score        float  0.0–1.0
    probabilities     dict   {phase_name: probability}
    ppo_observation   list   12 floats — ready to feed directly into PPO
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Dict, Optional

import joblib
import numpy as np

MODULE_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(MODULE_ROOT))

from feature_engineering import (   # noqa: E402
    PPO_FEATURE_ORDER,
    features_to_ppo_observation,
    extract_session_features,
    normalize_columns,
)

LOGGER     = logging.getLogger(__name__)
MODELS_DIR = MODULE_ROOT / "models"

# Human-readable label names
LABEL_NAMES: Dict[int, str] = {
    0: "benign",
    1: "reconnaissance",
    2: "credential_access",
    3: "lateral_movement",
    4: "discovery",
    5: "execution",
    6: "privilege_escalation",
}

# Risk score per attack phase (0 = safe, 1 = critical)
RISK_SCORES: Dict[int, float] = {
    0: 0.00,   # benign
    1: 0.20,   # reconnaissance
    2: 0.80,   # credential_access
    3: 0.90,   # lateral_movement
    4: 0.40,   # discovery
    5: 0.70,   # execution
    6: 0.95,   # privilege_escalation
}


class ADAPTPredictor:
    """
    Thread-safe LightGBM inference wrapper.

    Create ONE instance at application startup and reuse it.
    """

    def __init__(
        self,
        model_path:   Optional[Path] = None,
        scaler_path:  Optional[Path] = None,
        encoder_path: Optional[Path] = None,
    ):
        model_path   = Path(model_path   or MODELS_DIR / "lgbm_adapt.pkl")
        scaler_path  = Path(scaler_path  or MODELS_DIR / "scaler.pkl")
        encoder_path = Path(encoder_path or MODELS_DIR / "label_encoder.pkl")

        if not model_path.exists():
            raise FileNotFoundError(
                f"Model not found: {model_path}\n"
                "Run  python train.py  first."
            )

        self._clf     = joblib.load(model_path)
        self._scaler  = joblib.load(scaler_path)
        self._encoder = joblib.load(encoder_path)
        LOGGER.info("ADAPTPredictor loaded model from %s", model_path)

    # ------------------------------------------------------------------
    # Primary inference entry-point
    # ------------------------------------------------------------------

    def predict(
        self,
        features: Dict[str, float],
        *,
        previous_action:     int  = 0,
        exposed_decoys:      int  = 0,
        decoy_pool_size:     int  = 4,
        monitoring_level:    int  = 0,
        last_action_success: bool = True,
    ) -> dict:
        """
        Classify one attacker session.

        Parameters
        ----------
        features : dict of 8 log-derived float values in [0, 1]
            Keys: attacker_activity, discovery_activity,
                  credential_access, lateral_movement,
                  decoy_interaction, information_gain,
                  detection, attacker_progression
        previous_action …    : ADAPT controller state (from FastAPI)

        Returns
        -------
        dict with keys:
            attack_phase, attack_phase_name, confidence,
            risk_score, probabilities, ppo_observation
        """
        # Build 12-element PPO observation (all values [0,1])
        obs = features_to_ppo_observation(
            features,
            previous_action      = previous_action,
            exposed_decoys       = exposed_decoys,
            decoy_pool_size      = decoy_pool_size,
            monitoring_level     = monitoring_level,
            max_monitoring_level = 3,
            last_action_success  = last_action_success,
        )

        # Scale for LightGBM
        X_sc = self._scaler.transform(obs.reshape(1, -1))

        # Predict
        encoded_pred = int(self._clf.predict(X_sc)[0])
        proba        = self._clf.predict_proba(X_sc)[0]

        # Decode label
        attack_phase = int(self._encoder.inverse_transform([encoded_pred])[0])
        confidence   = float(proba[encoded_pred])
        risk_score   = RISK_SCORES.get(attack_phase, 0.5)

        # Named probability dict
        probs_named = {
            LABEL_NAMES.get(int(c), str(c)): round(float(p), 4)
            for c, p in zip(self._encoder.classes_, proba)
        }

        return {
            "attack_phase":      attack_phase,
            "attack_phase_name": LABEL_NAMES.get(attack_phase, "unknown"),
            "confidence":        round(confidence, 4),
            "risk_score":        round(risk_score, 4),
            "probabilities":     probs_named,
            "ppo_observation":   obs.tolist(),   # <-- feed directly into PPO
        }

    # ------------------------------------------------------------------
    # Convenience: predict from a raw event DataFrame
    # ------------------------------------------------------------------

    def predict_from_events(
        self,
        event_df,
        **controller_kwargs,
    ) -> dict:
        """
        Convenience: accepts a normalised event DataFrame (output of
        normalize_columns), extracts features, then calls predict().

        Parameters
        ----------
        event_df          : DataFrame with columns event_id, timestamp, …
        controller_kwargs : passed through to predict()
        """
        import pandas as pd
        df_norm = normalize_columns(event_df.copy())
        feats   = extract_session_features(df_norm)
        return self.predict(feats, **controller_kwargs)


# ---------------------------------------------------------------------------
# CLI smoke-test
# ---------------------------------------------------------------------------

def _smoke_test() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    predictor = ADAPTPredictor()

    # Simulate a lateral-movement session
    test_feats = {
        "attacker_activity":    0.80,
        "discovery_activity":   0.60,
        "credential_access":    0.70,
        "lateral_movement":     0.90,
        "decoy_interaction":    0.50,
        "information_gain":     0.65,
        "detection":            1.0,
        "attacker_progression": 0.75,
    }

    result = predictor.predict(
        test_feats,
        previous_action     = 1,
        exposed_decoys      = 2,
        decoy_pool_size     = 4,
        monitoring_level    = 2,
        last_action_success = True,
    )

    print("\n" + "=" * 50)
    print("  ADAPT Predictor Smoke Test")
    print("=" * 50)
    print(f"  Attack phase : {result['attack_phase_name']}  (label={result['attack_phase']})")
    print(f"  Confidence   : {result['confidence']:.4f}")
    print(f"  Risk score   : {result['risk_score']:.4f}")
    print(f"  PPO obs[12]  : {result['ppo_observation']}")
    print(f"  Probs        : {result['probabilities']}")
    print("  PASS ✓")
    print("=" * 50)


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--test", action="store_true")
    a = p.parse_args()
    if a.test:
        _smoke_test()
    else:
        p.print_help()
