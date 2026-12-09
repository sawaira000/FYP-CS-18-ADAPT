"""
ADAPT — LightGBM Training Pipeline
=====================================
Trains the behavioural-analysis classifier (attacker intent / ATT&CK phase)
on the real datasets in this repo and writes an honest evaluation report.

Method
------
1. Load attack sessions (Mordor recordings + EVTX-ATTACK-SAMPLES files).
2. Cut every long recording (Mordor) into 60 s windows; short curated
   EVTX samples are used whole -> one behaviour vector per sample.
3. Evaluate with repeated StratifiedGroupKFold grouped by SESSION, so no
   recording contributes windows to both the training and the test side.
4. Fit the deployed model on all sessions.
5. Metrics: accuracy, balanced accuracy, macro-F1, per-class report,
   confusion matrix, plus session-level accuracy (majority vote of the
   session's windows).

Usage (from this folder)
------------------------
  python train.py                 # uses cached windows if present
  python train.py --rebuild       # re-read the raw datasets
  python train.py --benign_dir D:\\lab_logs\\benign   # add real benign class
  python train.py --max_mordor 3  # quick smoke run

Outputs (models/)
-----------------
  lgbm_adapt.pkl         bundle: model, label encoder, feature names,
                         process vocabulary, risk weights
  training_report.json   full metrics report
  data/processed/windows.csv   cached window feature matrix
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import yaml
from lightgbm import LGBMClassifier
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import LabelEncoder
from sklearn.utils.class_weight import compute_sample_weight

MODULE_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(MODULE_ROOT))

from feature_engineering import (  # noqa: E402
    BEHAVIOUR_FEATURES,
    MODEL_FEATURES,
    MIN_EVENTS_PER_WINDOW,
    WINDOW_SECONDS,
    select_active_windows,
    tokens_to_counts,
    window_features,
)
from unified_data_loader import (  # noqa: E402
    LABEL_SCHEMES,
    SCHEME_MAPPING,
    Session,
    iter_all_sessions,
    iter_evtx_mitre_sessions,
)
from ad_attacks import AD_ATTACK_NAMES, ad_attack_of  # noqa: E402

LOGGER = logging.getLogger(__name__)
MODELS_DIR = MODULE_ROOT / "models"
WINDOWS_CSV = MODULE_ROOT / "data" / "processed" / "windows.csv"

PROJECT_ROOT = MODULE_ROOT.parents[1]
DATASETS = PROJECT_ROOT / "Datasets" / "Lightgbm datasets"
MORDOR_ROOT = DATASETS / "Security-Datasets-master" / "datasets" / "atomic" / "windows"
EVTX_CSV = DATASETS / "external" / "EVTX-ATTACK-SAMPLES" / "evtx_data.csv"
ATTACK_DATA = DATASETS / "external" / "attack_data" / "datasets" / "attack_techniques"
EVTX_MITRE = DATASETS / "external" / "EVTX-to-MITRE-Attack"


# ---------------------------------------------------------------------------
# Dataset construction
# ---------------------------------------------------------------------------

def session_windows(s: Session, dcfg: dict) -> pd.DataFrame:
    """Behaviour rows of one session (runs in a worker process)."""
    events = s.load(dcfg["max_events_per_session"])
    if s.windowed:
        w = window_features(events, WINDOW_SECONDS, MIN_EVENTS_PER_WINDOW)
        w = select_active_windows(w, dcfg["max_windows_per_session"])
    else:
        w = window_features(events, window_seconds=10**9, min_events=1)
    if w.empty:
        return w
    w.insert(0, "label", s.label)
    w.insert(0, "dataset", s.dataset)
    w.insert(0, "session_id", s.session_id)
    return w


def _worker(args):
    s, dcfg = args
    try:
        return session_windows(s, dcfg)
    except Exception as exc:  # one broken file must not stop the run
        LOGGER.warning("Skipping %s: %s", s.session_id, exc)
        return pd.DataFrame()


def build_window_dataset(args, dcfg: dict) -> pd.DataFrame:
    from multiprocessing import Pool

    t0 = time.time()
    attack_root = Path(args.attack_data) if args.attack_data else None
    mitre_root = Path(args.evtx_mitre) if args.evtx_mitre else None
    sessions = iter_all_sessions(Path(args.mordor_root), Path(args.evtx_csv),
                                 args.benign_dir, args.max_mordor, attack_root, mitre_root)
    frames, lazy = [], []
    for s in sessions:
        if s.events is None:          # attack_data: parse in parallel below
            lazy.append(s)
            continue
        w = session_windows(s, dcfg)
        if not w.empty:
            frames.append(w)
    LOGGER.info("Mordor/EVTX/benign done in %.0f s; parsing %d attack_data sessions "
                "with %d workers ...", time.time() - t0, len(lazy), dcfg["workers"])
    if lazy:
        # biggest sessions first so the pool does not end on one long file
        lazy.sort(key=lambda s: -sum(f.stat().st_size for f in s.files))
        with Pool(dcfg["workers"]) as pool:
            for i, w in enumerate(pool.imap_unordered(_worker, [(s, dcfg) for s in lazy]), 1):
                if not w.empty:
                    frames.append(w)
                if i % 50 == 0:
                    LOGGER.info("  attack_data %d / %d sessions (%.0f s)", i, len(lazy),
                                time.time() - t0)
    data = pd.concat(frames, ignore_index=True)
    LOGGER.info("Built %d samples from %d sessions in %.0f s",
                len(data), data["session_id"].nunique(), time.time() - t0)
    return data


def load_or_build(args, dcfg: dict) -> pd.DataFrame:
    if WINDOWS_CSV.exists() and not args.rebuild and args.max_mordor is None \
            and args.benign_dir is None:
        cached = pd.read_csv(WINDOWS_CSV)
        if ("tokens" in cached.columns and set(BEHAVIOUR_FEATURES) <= set(cached.columns)
                and cached.loc[cached.dataset == "evtx", "session_id"].is_unique
                and (not args.attack_data or (cached.dataset == "attack_data").any())):
            LOGGER.info("Using cached windows: %s (pass --rebuild to refresh)", WINDOWS_CSV)
            cached["tokens"] = cached["tokens"].fillna("")
            if args.evtx_mitre and not (cached.dataset == "evtx_mitre").any():
                # new source added after the cache was built: parse only it
                extra = [session_windows(s, dcfg) for s in
                         iter_evtx_mitre_sessions(Path(args.evtx_mitre))]
                cached = pd.concat([cached] + [w for w in extra if not w.empty],
                                   ignore_index=True)
                cached.to_csv(WINDOWS_CSV, index=False)
                LOGGER.info("Added EVTX-to-MITRE samples to the cache")
            return cached
        LOGGER.info("Cached windows are from an older feature set; rebuilding")
    data = build_window_dataset(args, dcfg)
    if args.max_mordor is None:
        WINDOWS_CSV.parent.mkdir(parents=True, exist_ok=True)
        data.to_csv(WINDOWS_CSV, index=False)
        LOGGER.info("Cached windows -> %s", WINDOWS_CSV)
    return data


# ---------------------------------------------------------------------------
# Process-name vocabulary ("bag of binaries")
# ---------------------------------------------------------------------------

def build_vocabulary(tokens: pd.Series, groups, min_sessions: int, max_size: int):
    """Binary names that occur in at least `min_sessions` different
    sessions (rare names would only memorise single recordings)."""
    seen = {}
    for tok_str, g in zip(tokens.fillna(""), groups):
        for t in set(tok_str.split()):
            seen.setdefault(t, set()).add(g)
    df = {t: len(gs) for t, gs in seen.items() if len(gs) >= min_sessions}
    return [t for t, _ in sorted(df.items(), key=lambda kv: (-kv[1], kv[0]))][:max_size]


def feature_matrix(data: pd.DataFrame, vocabulary):
    tok = tokens_to_counts(data["tokens"], vocabulary)
    X = pd.concat([data[MODEL_FEATURES].reset_index(drop=True),
                   tok.reset_index(drop=True)], axis=1)
    return X.to_numpy(dtype=np.float32), list(X.columns)


# ---------------------------------------------------------------------------
# Splitting / metrics helpers
# ---------------------------------------------------------------------------

def session_vote_accuracy(y_true, y_pred, groups) -> float:
    df = pd.DataFrame({"t": y_true, "p": y_pred, "g": groups})
    per_session = df.groupby("g").agg(
        t=("t", "first"), p=("p", lambda s: s.value_counts().idxmax()))
    return float((per_session["t"] == per_session["p"]).mean())


def class_weights(y, mode: str):
    """none: plain fit (best accuracy); sqrt: mild boost for small classes;
    balanced: every class weighs the same (best minority recall, lower
    accuracy because post_exploitation is ~70 % of the data)."""
    if mode in (None, "none"):
        return None
    w = compute_sample_weight("balanced", y)
    return np.sqrt(w) if mode == "sqrt" else w


def make_model(mcfg: dict, seed: int) -> LGBMClassifier:
    return LGBMClassifier(
        objective="multiclass",
        n_estimators=mcfg["n_estimators"],
        learning_rate=mcfg["learning_rate"],
        num_leaves=mcfg["num_leaves"],
        max_depth=mcfg["max_depth"],
        min_child_samples=mcfg["min_child_samples"],
        subsample=mcfg["subsample"],
        subsample_freq=1,
        colsample_bytree=mcfg["colsample_bytree"],
        reg_alpha=mcfg["reg_alpha"],
        reg_lambda=mcfg["reg_lambda"],
        n_jobs=mcfg.get("n_jobs", -1),
        random_state=seed,
        verbose=-1,
    )


def metrics_block(y_true, y_pred, groups) -> dict:
    return {
        "window_accuracy":          round(float(accuracy_score(y_true, y_pred)), 4),
        "window_balanced_accuracy": round(float(balanced_accuracy_score(y_true, y_pred)), 4),
        "window_macro_f1":          round(float(f1_score(y_true, y_pred, average="macro")), 4),
        "session_accuracy":         round(session_vote_accuracy(y_true, y_pred, groups), 4),
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="ADAPT LightGBM training")
    ap.add_argument("--mordor_root", default=str(MORDOR_ROOT))
    ap.add_argument("--evtx_csv", default=str(EVTX_CSV))
    ap.add_argument("--attack_data", default=str(ATTACK_DATA),
                    help="Splunk attack_data/datasets/attack_techniques ('' to skip)")
    ap.add_argument("--evtx_mitre", default=str(EVTX_MITRE),
                    help="EVTX-to-MITRE-Attack repo root ('' to skip)")
    ap.add_argument("--benign_dir", default=None,
                    help="Folder of REAL benign logs (adds class 0)")
    ap.add_argument("--max_mordor", type=int, default=None,
                    help="Max sessions per Mordor folder (smoke test)")
    ap.add_argument("--rebuild", action="store_true",
                    help="Ignore the cached window matrix")
    ap.add_argument("--config", default=str(MODULE_ROOT / "config" / "lgbm_config.yaml"))
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s  %(levelname)-8s  %(message)s",
                        datefmt="%H:%M:%S")

    cfg = yaml.safe_load(Path(args.config).read_text(encoding="utf-8"))
    seed = cfg["project"]["seed"]
    mcfg, tcfg = cfg["model"], cfg["training"]

    # 1-2. Data -----------------------------------------------------------
    data = load_or_build(args, cfg["data"])
    data["tokens"] = data["tokens"].fillna("")
    scheme = cfg["label_scheme"]
    LABEL_NAMES = LABEL_SCHEMES[scheme]
    data["label"] = data["label"].map(SCHEME_MAPPING[scheme])
    unused = data["label"].isna().sum()
    if unused:
        LOGGER.info("%d samples have no class in scheme '%s' and are left out", unused, scheme)
    data = data.dropna(subset=["label"]).reset_index(drop=True)
    data["label"] = data["label"].astype(int)
    LOGGER.info("Label scheme: %s -> %s", scheme, list(LABEL_NAMES.values()))
    y_raw = data["label"].to_numpy(dtype=int)
    groups = data["session_id"].to_numpy()

    le = LabelEncoder()
    y = le.fit_transform(y_raw)
    class_names = [LABEL_NAMES[int(c)] for c in le.classes_]

    sess = data.groupby("session_id")["label"].first().map(LABEL_NAMES)
    LOGGER.info("Sessions per class:\n%s", sess.value_counts().to_string())
    LOGGER.info("Windows per class:\n%s",
                data["label"].map(LABEL_NAMES).value_counts().to_string())

    # 3-4. Repeated grouped cross-validation over ALL sessions -----------
    # With ~360 sessions a single 20 % hold-out (~70 sessions) swings by
    # +-8 points depending on the seed, so every session is used for testing
    # once per repeat and the mean +- std over all folds is reported.
    # The process vocabulary is rebuilt inside every fold from the training
    # part only, so nothing about the test sessions leaks into training.
    vcfg = cfg["vocabulary"]
    repeats, n_folds = tcfg["cv_repeats"], tcfg["cv_folds"]
    fold_rows, oof_true, oof_pred = [], [], []

    # AD attack-type labels (ad_attacks.py): from each public sample's
    # technique id / name, not from its events.
    ad_cfg = cfg.get("ad_attack", {"enabled": False})
    ad_enabled = bool(ad_cfg.get("enabled"))
    ad_folds, ad_true, ad_pred = [], [], []
    if ad_enabled:
        ad_label = data["session_id"].map(ad_attack_of)
        ad_names = [n for n in AD_ATTACK_NAMES if n in set(ad_label)]
        y_ad = ad_label.map({n: i for i, n in enumerate(ad_names)}).to_numpy()
        LOGGER.info("AD attack sessions per type:\n%s",
                    data.groupby("session_id")["session_id"].first().map(ad_attack_of)
                    .value_counts().to_string())
    for r in range(repeats):
        cv = StratifiedGroupKFold(n_splits=n_folds, shuffle=True, random_state=seed + r)
        for fold, (a, b) in enumerate(cv.split(np.zeros(len(y)), y, groups), 1):
            assert not set(groups[a]) & set(groups[b]), "session leak"
            vocab_f = build_vocabulary(data["tokens"].iloc[a], groups[a],
                                       vcfg["min_sessions"], vcfg["max_size"])
            Xa, _ = feature_matrix(data.iloc[a], vocab_f)
            Xb, _ = feature_matrix(data.iloc[b], vocab_f)
            m = make_model(mcfg, seed)
            m.fit(Xa, y[a], sample_weight=class_weights(y[a], tcfg.get("class_weight", "none")))
            pred = m.predict(Xb)
            if ad_enabled:   # second head: which AD attack (same folds, same features)
                ma = make_model(mcfg, seed)
                ma.fit(Xa, y_ad[a], sample_weight=class_weights(y_ad[a], ad_cfg["class_weight"]))
                pa = ma.predict(Xb)
                ad_folds.append(metrics_block(y_ad[b], pa, groups[b]))
                ad_true.append(y_ad[b]); ad_pred.append(pa)
            res = metrics_block(y[b], pred, groups[b])
            fold_rows.append(res)
            oof_true.append(y[b]); oof_pred.append(pred)
            LOGGER.info("  repeat %d fold %d: acc=%.3f  bal_acc=%.3f  macroF1=%.3f  "
                        "session_acc=%.3f", r + 1, fold, res["window_accuracy"],
                        res["window_balanced_accuracy"], res["window_macro_f1"],
                        res["session_accuracy"])
    cv_summary = {
        k: {"mean": round(float(np.mean([f[k] for f in fold_rows])), 4),
            "std": round(float(np.std([f[k] for f in fold_rows])), 4)}
        for k in fold_rows[0]
    }
    y_true_all = np.concatenate(oof_true)
    y_pred_all = np.concatenate(oof_pred)

    labels = list(range(len(le.classes_)))
    report_txt = classification_report(y_true_all, y_pred_all, labels=labels,
                                       target_names=class_names, zero_division=0)
    report_dict = classification_report(y_true_all, y_pred_all, labels=labels,
                                        target_names=class_names, zero_division=0,
                                        output_dict=True)
    cm = confusion_matrix(y_true_all, y_pred_all, labels=labels).tolist()

    target = tcfg["target_accuracy"]
    acc_mean = cv_summary["window_accuracy"]["mean"]
    LOGGER.info("GROUPED CV (%d x %d folds, unseen sessions): acc=%.3f+-%.3f  "
                "bal_acc=%.3f  macroF1=%.3f  session_acc=%.3f  (target acc >= %.2f)",
                repeats, n_folds, acc_mean, cv_summary["window_accuracy"]["std"],
                cv_summary["window_balanced_accuracy"]["mean"],
                cv_summary["window_macro_f1"]["mean"],
                cv_summary["session_accuracy"]["mean"], target)
    majority = float(np.bincount(y).max() / len(y))
    LOGGER.info("Majority-class baseline (always predict the biggest class): acc=%.3f", majority)
    LOGGER.info("Per-class report (out-of-fold, all repeats):\n%s", report_txt)

    # 6. Save -------------------------------------------------------------
    # The deployed model is fit on ALL sessions; the reported numbers come
    # from the grouped cross-validation above (unseen sessions only).
    vocab_all = build_vocabulary(data["tokens"], groups, vcfg["min_sessions"], vcfg["max_size"])
    X_all, feat_names = feature_matrix(data, vocab_all)
    final = make_model(mcfg, seed)
    final.fit(X_all, y, sample_weight=class_weights(y, tcfg.get("class_weight", "none")))

    ad_section = None
    if ad_enabled:
        yt, yp = np.concatenate(ad_true), np.concatenate(ad_pred)
        ad_report_txt = classification_report(yt, yp, labels=list(range(len(ad_names))),
                                              target_names=ad_names, zero_division=0)
        ad_summary = {k: {"mean": round(float(np.mean([f[k] for f in ad_folds])), 4),
                          "std": round(float(np.std([f[k] for f in ad_folds])), 4)}
                      for k in ad_folds[0]}
        ad_majority = float(np.bincount(y_ad).max() / len(y_ad))
        LOGGER.info("AD ATTACK TYPE, grouped CV: acc=%.3f+-%.3f  macroF1=%.3f  "
                    "session_acc=%.3f  (majority baseline %.3f)",
                    ad_summary["window_accuracy"]["mean"], ad_summary["window_accuracy"]["std"],
                    ad_summary["window_macro_f1"]["mean"],
                    ad_summary["session_accuracy"]["mean"], ad_majority)
        LOGGER.info("AD attack per-type report:\n%s", ad_report_txt)
        ad_model = make_model(mcfg, seed)
        ad_model.fit(X_all, y_ad, sample_weight=class_weights(y_ad, ad_cfg["class_weight"]))
        ad_section = {"model": ad_model, "names": ad_names}
        ad_report = {"labels_from": "MITRE technique id / sample name (ad_attacks.py)",
                     "class_weight": ad_cfg["class_weight"],
                     "sessions_per_type": data.groupby("session_id")["session_id"].first()
                     .map(ad_attack_of).value_counts().to_dict(),
                     "cross_validation": ad_summary,
                     "majority_class_baseline_accuracy": round(ad_majority, 4),
                     "classification_report": ad_report_txt}

    bundle = {
        "version": cfg["project"]["version"],
        "label_scheme": scheme,
        "model": final,
        "label_encoder": le,
        "label_names": {int(c): LABEL_NAMES[int(c)] for c in le.classes_},
        "model_features": MODEL_FEATURES,
        "vocabulary": vocab_all,
        "feature_names": feat_names,
        "risk_weights": cfg["risk_weights"],
        "window_seconds": WINDOW_SECONDS,
        "ad_attack": ad_section,   # None when disabled
    }
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, MODELS_DIR / "lgbm_adapt.pkl")
    for stale in ("scaler.pkl", "label_encoder.pkl"):   # old v1 artefacts
        if (MODELS_DIR / stale).exists():
            (MODELS_DIR / stale).unlink()

    importances = sorted(
        zip(feat_names, final.booster_.feature_importance("gain").tolist()),
        key=lambda kv: -kv[1])
    split_info = {
        "method": "StratifiedGroupKFold by session, repeated; the process "
                  "vocabulary is rebuilt from the training folds each time",
        "folds": n_folds, "repeats": repeats,
    }
    report = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "datasets": {"mordor_root": args.mordor_root, "evtx_csv": args.evtx_csv,
                     "attack_data": args.attack_data, "evtx_mitre": args.evtx_mitre, "benign_dir": args.benign_dir},
        "sessions_per_dataset": data.groupby("dataset")["session_id"].nunique().to_dict(),
        "data_config": cfg["data"],
        "window_seconds": WINDOW_SECONDS,
        "min_events_per_window": MIN_EVENTS_PER_WINDOW,
        "total_windows": int(len(data)),
        "total_sessions": int(data["session_id"].nunique()),
        "sessions_per_class": sess.value_counts().to_dict(),
        "windows_per_class": data["label"].map(LABEL_NAMES).value_counts().to_dict(),
        "label_scheme": scheme,
        "num_features": len(feat_names),
        "model_features": MODEL_FEATURES,
        "process_vocabulary_size": len(vocab_all),
        "classes": [int(c) for c in le.classes_],
        "class_names": class_names,
        "split": split_info,
        "cross_validation": cv_summary,
        "cross_validation_folds": fold_rows,
        "target_accuracy": target,
        "majority_class_baseline_accuracy": round(majority, 4),
        "target_met": bool(acc_mean >= target),
        "classification_report": report_txt,
        "per_class": {k: v for k, v in report_dict.items() if k in class_names},
        "confusion_matrix": {"labels": class_names, "matrix": cm},
        "feature_importance_gain_top20": [
            {"feature": f, "gain": round(g, 1)} for f, g in importances[:20]],
        "deployed_model": "fit on all sessions after evaluation",
        "ad_attack_model": ad_report if ad_enabled else None,
    }
    (MODELS_DIR / "training_report.json").write_text(json.dumps(report, indent=2),
                                                     encoding="utf-8")
    LOGGER.info("Saved model + report to %s", MODELS_DIR)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
