"""
ADAPT — LightGBM evaluation report
===================================
Prints the metrics written by train.py (grouped cross-validation on unseen
sessions) and saves figures for the dissertation.

Usage (from this folder)
------------------------
  python evaluate.py           # print summary + write models/*.png
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

MODULE_ROOT = Path(__file__).resolve().parent
MODELS_DIR = MODULE_ROOT / "models"
REPORT = MODELS_DIR / "training_report.json"


def print_summary(r: dict) -> None:
    cv = r["cross_validation"]
    bar = "=" * 66
    print(bar)
    print("  ADAPT LightGBM — behavioural analysis evaluation")
    print(bar)
    print(f"  Trained at      : {r['trained_at']}")
    print(f"  Label scheme    : {r['label_scheme']}  {r['class_names']}")
    print(f"  Data            : {r['total_windows']} samples from {r['total_sessions']} sessions")
    print(f"  Sessions/class  : {r['sessions_per_class']}")
    print(f"  Features        : {r['num_features']} "
          f"({len(r['model_features'])} behaviour + {r['process_vocabulary_size']} process names)")
    print(f"  Evaluation      : {r['split']['repeats']} x {r['split']['folds']}-fold "
          "StratifiedGroupKFold (test sessions never seen in training)")
    print("-" * 66)
    for key, label in (("window_accuracy", "Accuracy"),
                       ("window_balanced_accuracy", "Balanced accuracy"),
                       ("window_macro_f1", "Macro F1"),
                       ("session_accuracy", "Session accuracy (vote)")):
        print(f"  {label:26s}: {cv[key]['mean']:.3f} +- {cv[key]['std']:.3f}")
    print(f"  Proposal target (acc >= {r['target_accuracy']:.2f}) met: {r['target_met']}")
    print("-" * 66)
    print(r["classification_report"])
    print("  Top features (gain):")
    for item in r["feature_importance_gain_top20"][:10]:
        print(f"    {item['feature']:38s} {item['gain']:10.1f}")
    print(bar)


def save_figures(r: dict) -> None:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed - figures skipped")
        return

    labels = r["confusion_matrix"]["labels"]
    cm = np.array(r["confusion_matrix"]["matrix"], dtype=float)
    norm = cm / cm.sum(axis=1, keepdims=True).clip(min=1)

    fig, ax = plt.subplots(figsize=(6.4, 5.2))
    im = ax.imshow(norm, cmap="Blues", vmin=0, vmax=1)
    ax.set_xticks(range(len(labels)), labels, rotation=30, ha="right")
    ax.set_yticks(range(len(labels)), labels)
    ax.set_xlabel("Predicted phase")
    ax.set_ylabel("True phase")
    ax.set_title("LightGBM confusion matrix (row-normalised,\n"
                 "out-of-fold predictions on unseen sessions)")
    for i in range(len(labels)):
        for j in range(len(labels)):
            ax.text(j, i, f"{norm[i, j]:.2f}\n({int(cm[i, j])})", ha="center", va="center",
                    fontsize=8, color="white" if norm[i, j] > 0.5 else "black")
    fig.colorbar(im, ax=ax, fraction=0.046)
    fig.tight_layout()
    out = MODELS_DIR / "confusion_matrix.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)

    feats = r["feature_importance_gain_top20"][:15][::-1]
    fig, ax = plt.subplots(figsize=(6.4, 5.2))
    ax.barh([f["feature"] for f in feats], [f["gain"] for f in feats], color="#3b6ea8")
    ax.set_xlabel("Total gain")
    ax.set_title("Top LightGBM features")
    fig.tight_layout()
    out2 = MODELS_DIR / "feature_importance.png"
    fig.savefig(out2, dpi=150)
    plt.close(fig)
    print(f"Figures: {out}\n         {out2}")


def main() -> int:
    if not REPORT.exists():
        print(f"No report at {REPORT}. Run  python train.py  first.")
        return 1
    r = json.loads(REPORT.read_text(encoding="utf-8"))
    if "cross_validation" not in r or "split" not in r:
        print("training_report.json is from the old v1 pipeline. Re-run  python train.py.")
        return 1
    print_summary(r)
    save_figures(r)
    return 0


if __name__ == "__main__":
    sys.exit(main())
