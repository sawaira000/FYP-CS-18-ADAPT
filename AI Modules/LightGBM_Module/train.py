"""
ADAPT — LightGBM Training Pipeline (M2)
=========================================
Trains the behavioural-analysis classifier (attacker intent / ATT&CK phase)
on public datasets and writes an honest evaluation report.

Method
------
1. Load attack sessions (Mordor, EVTX-ATTACK-SAMPLES, EVTX-to-MITRE, Splunk
   attack_data) and cut long recordings into 60 s windows (cached).
2. Fixed HELD-OUT TEST split: 20 % of sessions, stratified by class, grouped by
   session. It is never used for tuning (protocol "standard").
3. Development: repeated StratifiedGroupKFold by session on the other 80 %;
   the process vocabulary is rebuilt inside every fold (no leakage).
4. Optional per-class decision weights tuned on the out-of-fold predictions.
5. Final: fit on the development split -> evaluate once on the held-out test;
   then fit the deployed model on all sessions.
6. Every run is written to a NEW folder; nothing existing is overwritten.

Usage (from this folder)
------------------------
  python train.py                               # full run -> models/runs/<run_id>/
  python train.py --experiment e1_no_shortcut   # evaluation only -> models/experiments/
  python train.py --experiment e0 --protocol legacy --set label_scheme=adapt4
  python train.py --set training.class_weight=sqrt --experiment e4a
  python train.py --rebuild                     # re-read the raw datasets

Outputs
-------
  models/runs/<run_id>/lgbm_adapt.pkl, training_report.json, config.yaml,
      holdout_sessions.txt, MANIFEST.sha256.json
  models/experiments/<run_id>.json              (experiment mode)
  data/processed/windows.csv                    cached window matrix (git-ignored)
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import logging
import re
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
    recall_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import LabelEncoder
from sklearn.utils.class_weight import compute_sample_weight

MODULE_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(MODULE_ROOT))

from feature_engineering import (  # noqa: E402
    BEHAVIOUR_FEATURES,
    CANONICAL_FEATURES,
    MIN_EVENTS_PER_WINDOW,
    MODEL_FEATURES,
    WINDOW_SECONDS,
    activity_score,
    select_active_windows,
    tokens_to_counts,
    window_features,
)
from unified_data_loader import (  # noqa: E402
    LABEL_SCHEMES,
    SCHEME_MAPPING,
    Session,
    iter_all_sessions,
)
from ad_attacks import AD_ATTACK_NAMES, ad_attack_of  # noqa: E402

LOGGER = logging.getLogger(__name__)
MODELS_DIR = MODULE_ROOT / "models"
RUNS_DIR = MODELS_DIR / "runs"
EXPERIMENTS_DIR = MODELS_DIR / "experiments"
WINDOWS_CSV = MODULE_ROOT / "data" / "processed" / "windows.csv"

PROJECT_ROOT = MODULE_ROOT.parents[1]
DATASETS = PROJECT_ROOT / "Datasets" / "Lightgbm datasets"
MORDOR_ROOT = DATASETS / "Security-Datasets-master" / "datasets" / "atomic" / "windows"
EVTX_CSV = DATASETS / "external" / "EVTX-ATTACK-SAMPLES" / "evtx_data.csv"
ATTACK_DATA = DATASETS / "external" / "attack_data" / "datasets" / "attack_techniques"
EVTX_MITRE = DATASETS / "external" / "EVTX-to-MITRE-Attack"


# ---------------------------------------------------------------------------
# Dataset construction (cached)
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
        w = _worker((s, dcfg))
        if not w.empty:
            frames.append(w)
    LOGGER.info("Mordor/EVTX/EVTX-MITRE/benign done in %.0f s; parsing %d attack_data "
                "sessions with %d workers ...", time.time() - t0, len(lazy), dcfg["workers"])
    if lazy:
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
        if "tokens" in cached.columns and set(BEHAVIOUR_FEATURES) <= set(cached.columns):
            LOGGER.info("Using cached windows: %s (pass --rebuild to refresh)", WINDOWS_CSV)
            cached["tokens"] = cached["tokens"].fillna("")
            return cached
        LOGGER.info("Cached windows are from an older feature set; rebuilding")
    data = build_window_dataset(args, dcfg)
    if args.max_mordor is None:
        WINDOWS_CSV.parent.mkdir(parents=True, exist_ok=True)
        data.to_csv(WINDOWS_CSV, index=False)
        LOGGER.info("Cached windows -> %s", WINDOWS_CSV)
    return data


# ---------------------------------------------------------------------------
# Features
# ---------------------------------------------------------------------------

def build_vocabulary(tokens: pd.Series, groups, min_sessions: int, max_size: int,
                     exclude: list[re.Pattern] | None = None):
    """Binary names / command words seen in at least `min_sessions` sessions.
    Tokens matching `exclude` (log-collection agents etc.) are never used."""
    exclude = exclude or []
    seen: dict[str, set] = {}
    for tok_str, g in zip(tokens.fillna(""), groups, strict=True):
        for t in set(tok_str.split()):
            seen.setdefault(t, set()).add(g)
    df = {t: len(gs) for t, gs in seen.items()
          if len(gs) >= min_sessions and not any(rx.search(t) for rx in exclude)}
    return [t for t, _ in sorted(df.items(), key=lambda kv: (-kv[1], kv[0]))][:max_size]


def model_feature_list(cfg: dict) -> list[str]:
    extra = CANONICAL_FEATURES if cfg.get("features", {}).get("canonical_counts") else []
    return list(MODEL_FEATURES) + list(extra)


def feature_matrix(data: pd.DataFrame, features: list[str], vocabulary):
    tok = tokens_to_counts(data["tokens"], vocabulary)
    X = pd.concat([data[features].reset_index(drop=True), tok.reset_index(drop=True)], axis=1)
    return X.to_numpy(dtype=np.float32), list(X.columns)


# ---------------------------------------------------------------------------
# Model / metrics helpers
# ---------------------------------------------------------------------------

def class_weights(y, mode: str):
    """none | sqrt (mild boost for small classes) | balanced (all classes equal)."""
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


def apply_decision_weights(proba: np.ndarray, weights) -> np.ndarray:
    """Re-weight class probabilities and renormalise (weights None = unchanged)."""
    if weights is None:
        return proba
    p = proba * np.asarray(weights, dtype=float)[None, :]
    return p / p.sum(axis=1, keepdims=True)


def tune_decision_weights(y_true: np.ndarray, proba: np.ndarray, grid=None, rounds: int = 3):
    """Coordinate search for per-class probability weights that maximise macro-F1
    on out-of-fold predictions. Returns (weights, macro_f1)."""
    grid = grid or [0.5, 0.67, 0.8, 1.0, 1.25, 1.5, 2.0, 2.5, 3.0, 4.0]
    k = proba.shape[1]
    w = np.ones(k)
    best = f1_score(y_true, proba.argmax(1), average="macro")
    for _ in range(rounds):
        for c in range(k):
            for g in grid:
                trial = w.copy()
                trial[c] = g
                s = f1_score(y_true, (proba * trial).argmax(1), average="macro")
                if s > best + 1e-9:
                    best, w = s, trial
    return (w / w.max()).round(4).tolist(), float(best)


def session_accuracy(y_true, proba, groups, how: str) -> float:
    """Session decision by majority vote of window predictions or by mean probability."""
    df = pd.DataFrame(proba)
    df["g"], df["t"] = groups, y_true
    if how == "vote":
        df["p"] = proba.argmax(1)
        per = df.groupby("g").agg(t=("t", "first"), p=("p", lambda s: s.value_counts().idxmax()))
    else:
        cols = list(range(proba.shape[1]))
        per = df.groupby("g").agg({**{c: "mean" for c in cols}, "t": "first"})
        per["p"] = per[cols].to_numpy().argmax(1)
    return float((per["t"] == per["p"]).mean())


def metrics_block(y_true, proba, groups) -> dict:
    pred = proba.argmax(1)
    return {
        "window_accuracy":          round(float(accuracy_score(y_true, pred)), 4),
        "window_balanced_accuracy": round(float(balanced_accuracy_score(y_true, pred)), 4),
        "window_macro_f1":          round(float(f1_score(y_true, pred, average="macro")), 4),
        "session_accuracy_vote":    round(session_accuracy(y_true, proba, groups, "vote"), 4),
        "session_accuracy_meanprob": round(session_accuracy(y_true, proba, groups, "mean"), 4),
    }


def summarise(rows: list[dict]) -> dict:
    return {k: {"mean": round(float(np.mean([r[k] for r in rows])), 4),
                "std": round(float(np.std([r[k] for r in rows])), 4)} for k in rows[0]}


def detail_block(y_true, proba, groups, class_names) -> dict:
    labels = list(range(len(class_names)))
    pred = proba.argmax(1)
    return {
        **metrics_block(y_true, proba, groups),
        "per_class_recall": dict(zip(class_names, np.round(recall_score(
            y_true, pred, labels=labels, average=None, zero_division=0), 4).tolist(), strict=True)),
        "classification_report": classification_report(
            y_true, pred, labels=labels, target_names=class_names, zero_division=0),
        "confusion_matrix": {"labels": class_names,
                             "matrix": confusion_matrix(y_true, pred, labels=labels).tolist()},
        "majority_class_baseline_accuracy": round(float(np.bincount(y_true).max() / len(y_true)), 4),
    }


# ---------------------------------------------------------------------------
# Config helpers
# ---------------------------------------------------------------------------

def apply_overrides(cfg: dict, items: list[str]) -> dict:
    """--set a.b.c=value (value parsed as YAML)."""
    cfg = copy.deepcopy(cfg)
    for item in items or []:
        key, sep, raw = item.partition("=")
        if not sep:
            raise SystemExit(f"--set expects key=value, got {item!r}")
        node = cfg
        parts = key.strip().split(".")
        for p in parts[:-1]:
            node = node.setdefault(p, {})
        node[parts[-1]] = yaml.safe_load(raw)
    return cfg


def holdout_split(y, groups, fraction: float, seed: int):
    """Stratified, session-grouped split; returns (dev_idx, test_idx)."""
    n_splits = max(2, int(round(1 / fraction)))
    cv = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
    dev, test = next(cv.split(np.zeros(len(y)), y, groups))
    assert not set(groups[dev]) & set(groups[test]), "session leak in hold-out split"
    return dev, test


def data_version(data: pd.DataFrame) -> str:
    h = hashlib.sha256()
    for sid in sorted(data["session_id"].unique()):
        h.update(sid.encode("utf-8") + b"\n")
    h.update(str(len(data)).encode())
    return h.hexdigest()[:16]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def parse_args(argv=None):
    ap = argparse.ArgumentParser(description="ADAPT LightGBM training (M2)")
    ap.add_argument("--mordor_root", default=str(MORDOR_ROOT))
    ap.add_argument("--evtx_csv", default=str(EVTX_CSV))
    ap.add_argument("--attack_data", default=str(ATTACK_DATA),
                    help="Splunk attack_data/datasets/attack_techniques ('' to skip)")
    ap.add_argument("--evtx_mitre", default=str(EVTX_MITRE),
                    help="EVTX-to-MITRE-Attack repo root ('' to skip)")
    ap.add_argument("--benign_dir", default=None, help="Folder of REAL benign logs (adds class 0)")
    ap.add_argument("--max_mordor", type=int, default=None, help="Max sessions per Mordor folder (smoke)")
    ap.add_argument("--rebuild", action="store_true", help="Ignore the cached window matrix")
    ap.add_argument("--config", default=str(MODULE_ROOT / "config" / "lgbm_config.yaml"))
    ap.add_argument("--set", action="append", default=[], metavar="KEY=VALUE",
                    help="Override a config value, e.g. training.class_weight=sqrt")
    ap.add_argument("--experiment", default=None, metavar="NAME",
                    help="Evaluation only: write models/experiments/<id>_<NAME>.json, no model")
    ap.add_argument("--protocol", choices=["standard", "legacy"], default="standard",
                    help="legacy = CV over all sessions without hold-out (reproduces the 2026-12-08 report)")
    return ap.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)-8s  %(message)s",
                        datefmt="%H:%M:%S")
    cfg = apply_overrides(yaml.safe_load(Path(args.config).read_text(encoding="utf-8")), args.set)
    seed = cfg["project"]["seed"]
    mcfg, tcfg, ecfg = cfg["model"], cfg["training"], cfg.get("evaluation", {})
    vcfg = cfg["vocabulary"]
    exclude = [re.compile(p, re.IGNORECASE) for p in vcfg.get("exclude_patterns") or []]
    features = model_feature_list(cfg)
    started = time.time()

    # 1. Data -------------------------------------------------------------
    data = load_or_build(args, cfg["data"])
    data["tokens"] = data["tokens"].fillna("")
    scheme = cfg["label_scheme"]
    label_names = LABEL_SCHEMES[scheme]
    data["label"] = data["label"].map(SCHEME_MAPPING[scheme])
    data = data.dropna(subset=["label"]).reset_index(drop=True)
    data["label"] = data["label"].astype(int)

    min_act = cfg["data"].get("min_activity", 0)
    if min_act:
        keep = activity_score(data) >= min_act
        LOGGER.info("Evidence filter (activity >= %s): dropping %d of %d windows",
                    min_act, int((~keep).sum()), len(data))
        data = data[keep].reset_index(drop=True)

    groups = data["session_id"].to_numpy()
    le = LabelEncoder()
    y = le.fit_transform(data["label"].to_numpy(dtype=int))
    class_names = [label_names[int(c)] for c in le.classes_]
    sess = data.groupby("session_id")["label"].first().map(label_names)
    LOGGER.info("Scheme %s: %d windows, %d sessions", scheme, len(data), data["session_id"].nunique())
    LOGGER.info("Sessions per class: %s", sess.value_counts().to_dict())

    # 2. Split ------------------------------------------------------------
    if args.protocol == "legacy":
        dev = np.arange(len(y))
        test = np.array([], dtype=int)
    else:
        dev, test = holdout_split(y, groups, ecfg.get("holdout_fraction", 0.2),
                                  ecfg.get("holdout_seed", 2026))
    LOGGER.info("Development: %d windows / %d sessions; held-out test: %d windows / %d sessions",
                len(dev), len(set(groups[dev])), len(test), len(set(groups[test])))

    # 3. Repeated grouped CV on the development part -----------------------
    yd, gd = y[dev], groups[dev]
    dd = data.iloc[dev].reset_index(drop=True)
    k = len(class_names)
    fold_rows, oof_proba_runs = [], []
    for r in range(tcfg["cv_repeats"]):
        cv = StratifiedGroupKFold(n_splits=tcfg["cv_folds"], shuffle=True, random_state=seed + r)
        oof = np.zeros((len(yd), k))
        for a, b in cv.split(np.zeros(len(yd)), yd, gd):
            assert not set(gd[a]) & set(gd[b]), "session leak"
            vocab = build_vocabulary(dd["tokens"].iloc[a], gd[a], vcfg["min_sessions"],
                                     vcfg["max_size"], exclude)
            Xa, _ = feature_matrix(dd.iloc[a], features, vocab)
            Xb, _ = feature_matrix(dd.iloc[b], features, vocab)
            m = make_model(mcfg, seed)
            m.fit(Xa, yd[a], sample_weight=class_weights(yd[a], tcfg.get("class_weight", "none")))
            oof[b] = m.predict_proba(Xb)
            fold_rows.append(metrics_block(yd[b], oof[b], gd[b]))
        oof_proba_runs.append(oof)
        LOGGER.info("  repeat %d: acc=%.3f macroF1=%.3f", r + 1,
                    accuracy_score(yd, oof.argmax(1)), f1_score(yd, oof.argmax(1), average="macro"))
    cv_summary = summarise(fold_rows)
    oof_mean = np.mean(oof_proba_runs, axis=0)

    # 4. Optional decision weights (tuned on out-of-fold predictions only) --
    decision_weights = None
    if tcfg.get("threshold_tuning"):
        decision_weights, tuned_f1 = tune_decision_weights(yd, oof_mean)
        LOGGER.info("Decision weights %s -> OOF macro-F1 %.3f", decision_weights, tuned_f1)
        tuned_rows = []
        for oof in oof_proba_runs:  # report tuned CV (optimistic: tuned on the same OOF)
            tuned_rows.append(metrics_block(yd, apply_decision_weights(oof, decision_weights), gd))
        cv_tuned = summarise(tuned_rows)
    else:
        cv_tuned = None
    cv_detail = detail_block(yd, apply_decision_weights(oof_mean, decision_weights), gd, class_names)

    LOGGER.info("DEV CV (%dx%d): acc=%.3f+-%.3f macroF1=%.3f bal_acc=%.3f session(mean-prob)=%.3f",
                tcfg["cv_repeats"], tcfg["cv_folds"], cv_summary["window_accuracy"]["mean"],
                cv_summary["window_accuracy"]["std"], cv_summary["window_macro_f1"]["mean"],
                cv_summary["window_balanced_accuracy"]["mean"],
                cv_summary["session_accuracy_meanprob"]["mean"])
    if cv_tuned:
        LOGGER.info("DEV CV with decision weights: acc=%.3f macroF1=%.3f",
                    cv_tuned["window_accuracy"]["mean"], cv_tuned["window_macro_f1"]["mean"])
    LOGGER.info("Per-class recall (dev OOF): %s", cv_detail["per_class_recall"])

    # Feature importance from one dev fit (for analysis)
    vocab_dev = build_vocabulary(dd["tokens"], gd, vcfg["min_sessions"], vcfg["max_size"], exclude)
    Xd, names_dev = feature_matrix(dd, features, vocab_dev)
    dev_model = make_model(mcfg, seed)
    dev_model.fit(Xd, yd, sample_weight=class_weights(yd, tcfg.get("class_weight", "none")))
    importances = sorted(zip(names_dev, dev_model.booster_.feature_importance("gain").tolist(), strict=True),
                         key=lambda kv: -kv[1])

    report = {
        "run_id": None,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "protocol": args.protocol,
        "experiment": args.experiment,
        "overrides": args.set,
        "label_scheme": scheme,
        "class_names": class_names,
        "data_version": data_version(data),
        "total_windows": int(len(data)),
        "total_sessions": int(data["session_id"].nunique()),
        "sessions_per_dataset": data.groupby("dataset")["session_id"].nunique().to_dict(),
        "sessions_per_class": sess.value_counts().to_dict(),
        "windows_per_class": data["label"].map(label_names).value_counts().to_dict(),
        "split": {"development_sessions": len(set(gd)), "test_sessions": len(set(groups[test])),
                  "development_windows": int(len(dev)), "test_windows": int(len(test))},
        "num_model_features": len(features),
        "uses_canonical_features": bool(cfg.get("features", {}).get("canonical_counts")),
        "vocabulary_exclude_patterns": vcfg.get("exclude_patterns") or [],
        "cross_validation": cv_summary,
        "cross_validation_with_decision_weights": cv_tuned,
        "decision_weights": decision_weights,
        "development_oof": {k_: v for k_, v in cv_detail.items()},
        "feature_importance_gain_top25": [{"feature": f, "gain": round(g, 1)} for f, g in importances[:25]],
        "config": cfg,
    }

    run_id = datetime.now().strftime("%Y%m%d_%H%M%S") + f"_{scheme}"
    report["run_id"] = run_id

    # 5a. Experiment mode: evaluation only ---------------------------------
    if args.experiment:
        EXPERIMENTS_DIR.mkdir(parents=True, exist_ok=True)
        out = EXPERIMENTS_DIR / f"{run_id}_{args.experiment}.json"
        report["seconds"] = round(time.time() - started, 1)
        out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        LOGGER.info("Experiment report -> %s", out)
        return 0
    if args.protocol == "legacy":
        raise SystemExit("--protocol legacy is for experiments only (use --experiment NAME)")

    # 5b. Held-out test: fit on development, evaluate ONCE ---------------
    Xt, _ = feature_matrix(data.iloc[test], features, vocab_dev)
    test_proba = apply_decision_weights(dev_model.predict_proba(Xt), decision_weights)
    report["held_out_test"] = detail_block(y[test], test_proba, groups[test], class_names)
    ht = report["held_out_test"]
    LOGGER.info("HELD-OUT TEST: acc=%.3f macroF1=%.3f bal_acc=%.3f session(mean-prob)=%.3f "
                "(majority baseline %.3f)", ht["window_accuracy"], ht["window_macro_f1"],
                ht["window_balanced_accuracy"], ht["session_accuracy_meanprob"],
                ht["majority_class_baseline_accuracy"])
    LOGGER.info("Held-out per-class recall: %s", ht["per_class_recall"])

    # 6. Deployed model: fit on ALL sessions -------------------------------
    vocab_all = build_vocabulary(data["tokens"], groups, vcfg["min_sessions"], vcfg["max_size"], exclude)
    X_all, feat_names = feature_matrix(data, features, vocab_all)
    final = make_model(mcfg, seed)
    final.fit(X_all, y, sample_weight=class_weights(y, tcfg.get("class_weight", "none")))

    ad_cfg = cfg.get("ad_attack", {"enabled": False})
    ad_section = None
    if ad_cfg.get("enabled"):
        ad_label = data["session_id"].map(ad_attack_of)
        ad_names = [n for n in AD_ATTACK_NAMES if n in set(ad_label)]
        y_ad = ad_label.map({n: i for i, n in enumerate(ad_names)}).to_numpy()
        ad_model = make_model(mcfg, seed)
        ad_model.fit(X_all, y_ad, sample_weight=class_weights(y_ad, ad_cfg["class_weight"]))
        ad_section = {"model": ad_model, "names": ad_names}
        report["ad_attack_model"] = {
            "note": "fit on all sessions; evaluated in M2 earlier runs only (see history)",
            "sessions_per_type": data.groupby("session_id")["session_id"].first()
            .map(ad_attack_of).value_counts().to_dict()}

    bundle = {
        "version": cfg["project"]["version"],
        "run_id": run_id,
        "label_scheme": scheme,
        "model": final,
        "label_encoder": le,
        "label_names": {int(c): label_names[int(c)] for c in le.classes_},
        "model_features": features,
        "vocabulary": vocab_all,
        "feature_names": feat_names,
        "risk_weights": cfg["risk_weights"],
        "decision_weights": decision_weights,
        "window_seconds": WINDOW_SECONDS,
        "ad_attack": ad_section,
    }
    run_dir = RUNS_DIR / run_id
    run_dir.mkdir(parents=True, exist_ok=False)  # never overwrite an existing run
    joblib.dump(bundle, run_dir / "lgbm_adapt.pkl")
    (run_dir / "config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    (run_dir / "holdout_sessions.txt").write_text(
        "\n".join(sorted(set(groups[test]))) + "\n", encoding="utf-8")
    report["deployed_model"] = "fit on all sessions after evaluation"
    report["seconds"] = round(time.time() - started, 1)
    (run_dir / "training_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    from adapt_core.integrity import write_manifest
    write_manifest(run_dir)
    LOGGER.info("Saved run -> %s", run_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
