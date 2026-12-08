"""
ADAPT — LightGBM Evaluation Script
=====================================
Usage
-----
  python evaluate.py                 # full evaluation on saved model
  python evaluate.py --report_only   # just print training_report.json
  python evaluate.py --max_mordor 3  # quick check (3 zips/category)
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
)
from sklearn.model_selection import train_test_split

MODULE_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(MODULE_ROOT))

from unified_data_loader import add_benign_rows, load_all_datasets  # noqa
from feature_engineering import build_feature_matrix               # noqa

LOGGER     = logging.getLogger(__name__)
MODELS_DIR = MODULE_ROOT / "models"

MORDOR_ROOT = Path(
    r"D:\Final Year project\Datasets\Lightgbm datasets"
    r"\Security-Datasets-master\datasets\atomic\windows"
)
EVTX_CSV = Path(
    r"D:\Final Year project\Datasets\Lightgbm datasets"
    r"\external\EVTX-ATTACK-SAMPLES\evtx_data.csv"
)


def _banner(msg: str) -> None:
    bar = "=" * 60
    print(bar); print(f"  {msg}"); print(bar)


def main() -> int:
    ap = argparse.ArgumentParser(description="ADAPT LightGBM evaluation")
    ap.add_argument("--report_only", action="store_true")
    ap.add_argument("--mordor_root", default=str(MORDOR_ROOT))
    ap.add_argument("--evtx_csv",    default=str(EVTX_CSV))
    ap.add_argument("--max_mordor",  type=int, default=None)
    args = ap.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s  %(levelname)-8s  %(message)s",
        datefmt="%H:%M:%S",
    )

    # Print saved report and exit ------------------------------------
    if args.report_only:
        rp = MODELS_DIR / "training_report.json"
        if not rp.exists():
            print("No training_report.json — run train.py first.")
            return 1
        r = json.loads(rp.read_text(encoding="utf-8"))
        _banner("ADAPT LightGBM — Saved Training Report")
        print(f"  Trained at    : {r['trained_at']}")
        print(f"  Samples       : {r['total_samples']}")
        print(f"  Test accuracy : {r['test_accuracy']}")
        print(f"  CV accuracy   : {r['cv_accuracy_mean']} ± {r['cv_accuracy_std']}")
        print(f"  Target ≥0.80  : {'PASS ✓' if r['target_met'] else 'FAIL ✗'}")
        print("\nClassification Report:")
        print(r["classification_report"])
        print("Feature Importances:")
        fi = r["feature_importances"]
        for name, val in sorted(fi.items(), key=lambda x: -x[1]):
            print(f"  {name:30s}: {val:.1f}")
        return 0

    # Reload model ---------------------------------------------------
    mpath = MODELS_DIR / "lgbm_adapt.pkl"
    if not mpath.exists():
        LOGGER.error("Model not found — run python train.py first.")
        return 1

    clf    = joblib.load(mpath)
    scaler = joblib.load(MODELS_DIR / "scaler.pkl")
    le     = joblib.load(MODELS_DIR / "label_encoder.pkl")

    # Reload data ----------------------------------------------------
    df = load_all_datasets(
        mordor_root      = Path(args.mordor_root),
        evtx_csv_path    = Path(args.evtx_csv),
        max_mordor_files = args.max_mordor,
    )
    if df.empty:
        LOGGER.error("No data loaded.")
        return 1

    df = add_benign_rows(df, ratio=0.30)
    feat_df, label_s = build_feature_matrix(df, label_column="label")

    if feat_df is None or feat_df.empty:
        LOGGER.error("Feature matrix empty.")
        return 1

    drop      = [c for c in ("session_start", "event_count") if c in feat_df.columns]
    feat_names= [c for c in feat_df.columns if c not in drop]
    X         = feat_df[feat_names].values.astype(np.float32)
    y         = le.transform(label_s.values.astype(int))

    # Reproduce the same test split (seed=42, 20%) -------------------
    _, X_te, _, y_te = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    y_pred   = clf.predict(scaler.transform(X_te))
    test_acc = float(accuracy_score(y_te, y_pred))
    target   = 0.80

    n_cls     = len(le.classes_)
    cls_names = [str(c) for c in le.classes_]
    rpt       = classification_report(
        y_te, y_pred,
        labels       = list(range(n_cls)),
        target_names = cls_names,
        zero_division= 0,
    )
    cm = confusion_matrix(y_te, y_pred)

    _banner("ADAPT LightGBM Evaluation")
    print(f"  Samples evaluated : {len(X_te)}")
    print(f"  Test accuracy     : {test_acc:.4f}")
    print(f"  Target ≥{target}   : {'PASS ✓' if test_acc >= target else 'FAIL ✗'}")
    print(f"\nClassification Report:\n{rpt}")
    print("Confusion Matrix:")
    print(pd.DataFrame(cm, index=cls_names, columns=cls_names).to_string())
    print("\nFeature Importances:")
    fi = dict(zip(feat_names, clf.feature_importances_))
    mx = max(fi.values()) or 1
    for name, val in sorted(fi.items(), key=lambda x: -x[1]):
        bar_len = int(val / mx * 30)
        print(f"  {name:30s}: {'█' * bar_len} {val:.1f}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
