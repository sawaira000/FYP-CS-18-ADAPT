"""
ADAPT — LightGBM Training Pipeline
=====================================
Trains one LightGBM multi-class classifier on the two real datasets.
Saves the trained model, scaler, and label-encoder to models/.

Usage (run from CMD in this folder)
------------------------------------
  python train.py                   # full training (all data, ~20 min)
  python train.py --max_mordor 3    # smoke test  (~3 min, 3 zips/category)

Outputs written to  models/
  lgbm_adapt.pkl        trained classifier
  scaler.pkl            fitted StandardScaler
  label_encoder.pkl     fitted LabelEncoder
  training_report.json  full metrics report
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import yaml
from lightgbm import LGBMClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
)
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

# ------------------------------------------------------------------
# Path setup — always run from this directory OR call with full path
# ------------------------------------------------------------------
MODULE_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(MODULE_ROOT))

from unified_data_loader import add_benign_rows, load_all_datasets  # noqa: E402
from feature_engineering import build_feature_matrix               # noqa: E402

LOGGER    = logging.getLogger(__name__)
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
    bar = "=" * 62
    LOGGER.info(bar)
    LOGGER.info("  %s", msg)
    LOGGER.info(bar)


def _load_config(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


# ------------------------------------------------------------------
# Main
# ------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="ADAPT LightGBM training")
    ap.add_argument("--mordor_root", default=str(MORDOR_ROOT))
    ap.add_argument("--evtx_csv",    default=str(EVTX_CSV))
    ap.add_argument(
        "--max_mordor", type=int, default=None,
        help="Max zip files per Mordor category (None=all, 3 for smoke test)",
    )
    ap.add_argument(
        "--config",
        default=str(MODULE_ROOT / "config" / "lgbm_config.yaml"),
    )
    args = ap.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s  %(levelname)-8s  %(message)s",
        datefmt="%H:%M:%S",
    )

    # 1. Config -------------------------------------------------------
    cfg     = _load_config(Path(args.config))
    seed    = cfg["project"]["seed"]
    mcfg    = cfg["model"]
    tcfg    = cfg["training"]
    target  = tcfg["target_accuracy"]           # 0.80

    _banner("ADAPT LightGBM Training — All Datasets")
    LOGGER.info("Mordor root : %s", args.mordor_root)
    LOGGER.info("EVTX CSV   : %s", args.evtx_csv)
    LOGGER.info("Max Mordor : %s", args.max_mordor or "ALL")

    # 2. Load data ----------------------------------------------------
    LOGGER.info("Loading datasets …")
    df = load_all_datasets(
        mordor_root      = Path(args.mordor_root),
        evtx_csv_path    = Path(args.evtx_csv),
        max_mordor_files = args.max_mordor,
    )
    if df.empty:
        LOGGER.error("No data loaded — check dataset paths.")
        return 1

    LOGGER.info("Raw records: %d", len(df))
    LOGGER.info(
        "Label distribution (before benign):\n%s",
        df["label"].value_counts().sort_index().to_string(),
    )

    # 3. Add benign class --------------------------------------------
    df = add_benign_rows(df, ratio=0.30)
    LOGGER.info(
        "After benign augmentation:\n%s",
        df["label"].value_counts().sort_index().to_string(),
    )

    # 4. Feature engineering ----------------------------------------
    LOGGER.info("Building 12-feature observation matrix …")
    feat_df, label_s = build_feature_matrix(df, label_column="label")

    if feat_df is None or feat_df.empty:
        LOGGER.error("Feature matrix is empty — timestamps may all be null.")
        return 1
    if label_s is None or len(label_s) == 0:
        LOGGER.error("No labels generated.")
        return 1

    LOGGER.info("Feature matrix shape: %s", feat_df.shape)

    # Drop meta columns
    drop  = [c for c in ("session_start", "event_count") if c in feat_df.columns]
    feat_names = [c for c in feat_df.columns if c not in drop]
    X     = feat_df[feat_names].values.astype(np.float32)
    y_raw = label_s.values.astype(int)

    # 5. Encode labels -----------------------------------------------
    le = LabelEncoder()
    y  = le.fit_transform(y_raw)
    LOGGER.info("Classes encoded: %s", list(le.classes_))

    # 6. Train / test split ------------------------------------------
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y,
        test_size    = tcfg["test_size"],
        random_state = seed,
        stratify     = y,
    )
    LOGGER.info("Train: %d | Test: %d", len(X_tr), len(X_te))

    # 7. Scale -------------------------------------------------------
    sc       = StandardScaler()
    X_tr_sc  = sc.fit_transform(X_tr)
    X_te_sc  = sc.transform(X_te)

    # 8. Cross-validation -------------------------------------------
    lgbm_kw = dict(
        n_estimators     = mcfg["n_estimators"],
        learning_rate    = mcfg["learning_rate"],
        max_depth        = mcfg["max_depth"],
        num_leaves       = mcfg["num_leaves"],
        min_child_samples= mcfg["min_child_samples"],
        subsample        = mcfg["subsample"],
        colsample_bytree = mcfg["colsample_bytree"],
        reg_alpha        = mcfg["reg_alpha"],
        reg_lambda       = mcfg["reg_lambda"],
        class_weight     = "balanced",
        n_jobs           = -1,
        random_state     = seed,
        verbose          = -1,
    )

    cv_scores = []
    skf = StratifiedKFold(n_splits=tcfg["cv_folds"], shuffle=True, random_state=seed)
    LOGGER.info("Running %d-fold CV …", tcfg["cv_folds"])
    for fold, (ti, vi) in enumerate(skf.split(X_tr_sc, y_tr), 1):
        m_cv = LGBMClassifier(**lgbm_kw)
        m_cv.fit(X_tr_sc[ti], y_tr[ti])
        acc = accuracy_score(y_tr[vi], m_cv.predict(X_tr_sc[vi]))
        cv_scores.append(acc)
        LOGGER.info("  Fold %d: %.4f", fold, acc)

    cv_mean = float(np.mean(cv_scores))
    cv_std  = float(np.std(cv_scores))
    LOGGER.info("CV accuracy: %.4f ± %.4f", cv_mean, cv_std)

    # 9. Final model -------------------------------------------------
    LOGGER.info("Training final model …")
    clf = LGBMClassifier(**lgbm_kw)
    clf.fit(X_tr_sc, y_tr)

    # 10. Evaluate ---------------------------------------------------
    y_pred   = clf.predict(X_te_sc)
    test_acc = float(accuracy_score(y_te, y_pred))

    LOGGER.info("Test accuracy: %.4f  (target ≥ %.2f)", test_acc, target)
    if test_acc >= target:
        LOGGER.info("✓  Proposal target ACHIEVED!")
    else:
        LOGGER.warning("⚠  Below proposal target.")

    n_cls        = len(le.classes_)
    cls_names    = [str(c) for c in le.classes_]
    report_str   = classification_report(
        y_te, y_pred,
        labels       = list(range(n_cls)),
        target_names = cls_names,
        zero_division= 0,
    )
    LOGGER.info("Classification report:\n%s", report_str)

    cm          = confusion_matrix(y_te, y_pred).tolist()
    importances = dict(zip(feat_names, clf.feature_importances_.tolist()))

    # 11. Save -------------------------------------------------------
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(clf, MODELS_DIR / "lgbm_adapt.pkl")
    joblib.dump(sc,  MODELS_DIR / "scaler.pkl")
    joblib.dump(le,  MODELS_DIR / "label_encoder.pkl")

    report = {
        "trained_at":           datetime.now(timezone.utc).isoformat(),
        "datasets":             {"mordor_root": args.mordor_root,
                                 "evtx_csv":    args.evtx_csv},
        "total_samples":        int(len(X)),
        "train_samples":        int(len(X_tr)),
        "test_samples":         int(len(X_te)),
        "num_features":         int(X.shape[1]),
        "feature_names":        feat_names,
        "classes":              [int(c) for c in le.classes_],
        "cv_accuracy_mean":     round(cv_mean, 4),
        "cv_accuracy_std":      round(cv_std, 4),
        "test_accuracy":        round(test_acc, 4),
        "target_accuracy":      target,
        "target_met":           bool(test_acc >= target),
        "classification_report": report_str,
        "confusion_matrix":     cm,
        "feature_importances":  importances,
    }
    rp = MODELS_DIR / "training_report.json"
    rp.write_text(json.dumps(report, indent=2), encoding="utf-8")

    _banner("Training Complete")
    LOGGER.info("lgbm_adapt.pkl  → %s", MODELS_DIR / "lgbm_adapt.pkl")
    LOGGER.info("scaler.pkl      → %s", MODELS_DIR / "scaler.pkl")
    LOGGER.info("training_report → %s", rp)
    LOGGER.info("Test accuracy   : %.4f / target %.2f / met=%s",
                test_acc, target, test_acc >= target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
