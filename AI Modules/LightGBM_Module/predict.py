"""
ADAPT — LightGBM Real-Time Predictor
======================================
Classifies one window of decoy event logs and returns everything the
backend and the PPO agent need.

Import usage (FastAPI backend):
    from predict import ADAPTPredictor
    predictor = ADAPTPredictor()                      # once at startup
    result = predictor.predict_events(events,         # list[dict] / DataFrame
                                      previous_action=1, exposed_decoys=2,
                                      monitoring_level=1)

CLI smoke test:
    python predict.py --test

Result dict:
    attack_phase        int    label id (see unified_data_loader.LABEL_SCHEMES)
    attack_phase_name   str    e.g. "lateral_movement"
    confidence          float  probability of the predicted phase
    risk_score          float  expected risk = sum_c P(c) * risk_weight(c)
    risk_level          str    LOW / MEDIUM / HIGH
    probabilities       dict   {phase_name: probability}
    behaviour           dict   key measured indicators of the window
    ppo_observation     list   12 floats in [0, 1], feed directly into PPO
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Dict, List, Optional, Union

import joblib
import numpy as np
import pandas as pd

MODULE_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(MODULE_ROOT))

from feature_engineering import (  # noqa: E402
    features_to_ppo_observation,
    session_features,
    tokens_to_counts,
)
from ad_attacks import describe as describe_ad_attack  # noqa: E402

LOGGER = logging.getLogger(__name__)
MODELS_DIR = MODULE_ROOT / "models"

# Indicators surfaced to the dashboard (non-zero ones only).
DASHBOARD_INDICATORS = [
    "lsass_access", "kerberos_rc4_ticket", "sec_kerberos_tgs", "sec_logon_failure",
    "logon_type_network", "sec_share_access", "sec_sam_enum", "sec_ds_access",
    "sec_service_install", "sys_service_install", "sec_sched_task",
    "sec_audit_tamper", "ps_script_block", "kw_recon", "kw_cred", "kw_lateral",
    "kw_exec", "kw_persist", "kw_evasion", "kw_privesc", "n_hosts", "n_users",
]


def risk_level(risk: float) -> str:
    return "HIGH" if risk >= 0.6 else "MEDIUM" if risk >= 0.3 else "LOW"


class ADAPTPredictor:
    """LightGBM inference wrapper. Create ONE instance at start-up."""

    def __init__(self, model_path: Optional[Path] = None):
        model_path = Path(model_path or MODELS_DIR / "lgbm_adapt.pkl")
        if not model_path.exists():
            raise FileNotFoundError(f"Model not found: {model_path}. Run  python train.py  first.")
        bundle = joblib.load(model_path)
        if not isinstance(bundle, dict) or "model" not in bundle:
            raise ValueError(f"{model_path} is an old (v1) model file. Re-run  python train.py.")
        self._clf = bundle["model"]
        self._encoder = bundle["label_encoder"]
        self.label_names: Dict[int, str] = bundle["label_names"]
        self.model_features: List[str] = bundle["model_features"]
        self.vocabulary: List[str] = bundle["vocabulary"]
        self.risk_weights: Dict[str, float] = bundle["risk_weights"]
        self.window_seconds: int = bundle["window_seconds"]
        self.label_scheme: str = bundle.get("label_scheme", "?")
        self.version: str = bundle.get("version", "?")
        ad = bundle.get("ad_attack")
        self._ad_clf = ad["model"] if ad else None
        self.ad_attack_names: List[str] = ad["names"] if ad else []
        LOGGER.info("ADAPTPredictor v%s (%s) loaded from %s",
                    self.version, self.label_scheme, model_path)

    # ------------------------------------------------------------------

    def _vector(self, behaviour: Dict[str, object]) -> np.ndarray:
        base = np.array([[float(behaviour.get(f, 0.0)) for f in self.model_features]],
                        dtype=np.float32)
        tok = tokens_to_counts(pd.Series([str(behaviour.get("tokens", ""))]),
                               self.vocabulary).to_numpy(dtype=np.float32)
        return np.hstack([base, tok])

    def classify(self, behaviour: Dict[str, object]) -> dict:
        """Classify a behaviour vector (output of session_features)."""
        proba = self._clf.predict_proba(self._vector(behaviour))[0]
        names = [self.label_names[int(c)] for c in self._encoder.classes_]
        probs = {n: float(p) for n, p in zip(names, proba)}
        best = int(np.argmax(proba))
        phase_id = int(self._encoder.classes_[best])
        risk = float(sum(p * float(self.risk_weights.get(n, 0.5)) for n, p in probs.items()))
        ad = {}
        if self._ad_clf is not None:
            ad_proba = self._ad_clf.predict_proba(self._vector(behaviour))[0]
            k = int(np.argmax(ad_proba))
            ad = {
                "ad_attack": self.ad_attack_names[k],
                "ad_attack_description": describe_ad_attack(self.ad_attack_names[k]),
                "ad_attack_confidence": round(float(ad_proba[k]), 4),
                "ad_attack_probabilities": {n: round(float(p), 4) for n, p in
                                            zip(self.ad_attack_names, ad_proba)},
            }
        return {
            **ad,
            "attack_phase": phase_id,
            "attack_phase_name": names[best],
            "confidence": round(float(proba[best]), 4),
            "risk_score": round(risk, 4),
            "risk_level": risk_level(risk),
            "probabilities": {n: round(p, 4) for n, p in probs.items()},
        }

    def predict_events(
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
        """Classify one window of raw event records and build the PPO
        observation. Controller-state arguments come from the backend."""
        df = pd.DataFrame(events) if isinstance(events, list) else events
        behaviour = session_features(df)
        result = self.classify(behaviour)
        obs = features_to_ppo_observation(
            behaviour,
            result["probabilities"],
            risk_score=result["risk_score"],
            decoy_interactions=decoy_interactions,
            previous_action=previous_action,
            exposed_decoys=exposed_decoys,
            decoy_pool_size=decoy_pool_size,
            monitoring_level=monitoring_level,
            last_action_success=last_action_success,
        )
        result["event_count"] = int(behaviour["n_events"])
        result["behaviour"] = {k: behaviour[k] for k in DASHBOARD_INDICATORS
                               if float(behaviour.get(k, 0)) > 0}
        result["ppo_observation"] = [round(float(v), 4) for v in obs]
        return result


# ---------------------------------------------------------------------------
# CLI smoke test
# ---------------------------------------------------------------------------

def demo_events() -> List[dict]:
    """A short Kerberoasting + lateral-movement style window on a decoy."""
    s = "Microsoft-Windows-Sysmon/Operational"
    return [
        {"@timestamp": "2026-12-01T10:00:00Z", "EventID": 1, "Channel": s,
         "Hostname": "WS-FIN-07", "User": "CORP\\j.khan",
         "Image": r"C:\Windows\System32\cmd.exe",
         "CommandLine": 'net group "Domain Admins" /domain'},
        {"@timestamp": "2026-12-01T10:00:05Z", "EventID": 4769, "Channel": "Security",
         "Hostname": "DC01", "TargetUserName": "j.khan",
         "ServiceName": "svc_sql_backup", "TicketEncryptionType": "0x17"},
        {"@timestamp": "2026-12-01T10:00:09Z", "EventID": 4769, "Channel": "Security",
         "Hostname": "DC01", "TargetUserName": "j.khan",
         "ServiceName": "svc_web", "TicketEncryptionType": "0x17"},
        {"@timestamp": "2026-12-01T10:00:20Z", "EventID": 4624, "Channel": "Security",
         "Hostname": "FS-DECOY-01", "TargetUserName": "svc_sql_backup", "LogonType": 3},
        {"@timestamp": "2026-12-01T10:00:21Z", "EventID": 5140, "Channel": "Security",
         "Hostname": "FS-DECOY-01", "SubjectUserName": "svc_sql_backup",
         "ShareName": "\\\\*\\Finance$"},
    ]


def _smoke_test() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    predictor = ADAPTPredictor()
    result = predictor.predict_events(demo_events(), previous_action=1,
                                      exposed_decoys=2, monitoring_level=1)
    print("\n" + "=" * 60)
    print("  ADAPT LightGBM predictor — smoke test")
    print("=" * 60)
    print(f"  Phase        : {result['attack_phase_name']} (confidence {result['confidence']:.2f})")
    print(f"  Risk         : {result['risk_score']:.2f} ({result['risk_level']})")
    if "ad_attack" in result:
        print(f"  AD attack    : {result['ad_attack']} (confidence {result['ad_attack_confidence']:.2f})"
              f" - {result['ad_attack_description']}")
    print(f"  Probabilities: {result['probabilities']}")
    print(f"  Indicators   : {result['behaviour']}")
    print(f"  PPO obs[12]  : {result['ppo_observation']}")
    print("=" * 60)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true")
    if ap.parse_args().test:
        _smoke_test()
    else:
        ap.print_help()
