"""
ADAPT — Unified Data Loader
============================
Loads and merges the two real datasets into a single DataFrame.

Dataset 1 — Security-Datasets-master (Mordor)
    Location : Datasets/Lightgbm datasets/Security-Datasets-master/
                 datasets/atomic/windows/
    Format   : zip files, each containing one JSON-Lines (.json) file
    Categories used:
        credential_access   → label 2
        discovery           → label 4
        lateral_movement    → label 3
        execution           → label 5
        privilege_escalation→ label 6

Dataset 2 — EVTX-ATTACK-SAMPLES
    Location : Datasets/Lightgbm datasets/external/EVTX-ATTACK-SAMPLES/
                 evtx_data.csv
    Format   : pre-processed CSV, column EVTX_Tactic holds the tactic name

Label map (consistent across both datasets)
    0  benign             (synthetic — added by add_benign_rows)
    1  reconnaissance
    2  credential_access
    3  lateral_movement
    4  discovery
    5  execution
    6  privilege_escalation

Output columns (minimum set guaranteed):
    timestamp  — pandas Timestamp (UTC)
    EventID    — int
    label      — int (0–6)
"""

from __future__ import annotations

import io
import json
import logging
import zipfile
from pathlib import Path
from typing import Dict, List, Optional

import numpy as np
import pandas as pd

LOGGER = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Dataset 1: Mordor zips
# ---------------------------------------------------------------------------

_MORDOR_LABEL: Dict[str, int] = {
    "credential_access":    2,
    "discovery":            4,
    "lateral_movement":     3,
    "execution":            5,
    "privilege_escalation": 6,
}

_MORDOR_FIELDS = [
    "@timestamp", "EventID", "AccountName", "Channel",
    "SourceImage", "TargetImage", "GrantedAccess",
    "Hostname", "Domain", "UserID", "RuleName",
]


def _read_mordor_zip(zip_path: Path, label: int) -> List[dict]:
    """Read every JSON-Lines record from one Mordor zip."""
    records: List[dict] = []
    source_tag = zip_path.stem          # use zip filename as session tag
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            for entry in zf.namelist():
                if not entry.endswith(".json"):
                    continue
                with zf.open(entry) as raw:
                    text = io.TextIOWrapper(raw, encoding="utf-8", errors="replace")
                    for line in text:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        row: dict = {"label": label, "_source": source_tag}
                        for field in _MORDOR_FIELDS:
                            row[field] = obj.get(field)
                        records.append(row)
    except Exception as exc:
        LOGGER.warning("Skipping %s : %s", zip_path.name, exc)
    return records


def load_mordor_dataset(
    mordor_root: Path,
    max_files_per_category: Optional[int] = None,
) -> pd.DataFrame:
    """
    Walk the atomic/windows folder tree and load all labelled events.

    Parameters
    ----------
    mordor_root            : …/Security-Datasets-master/datasets/atomic/windows
    max_files_per_category : cap per category (None = all). Use 3 for a
                             quick smoke-test run.
    """
    all_records: List[dict] = []

    for category, label in _MORDOR_LABEL.items():
        cat_dir = mordor_root / category
        if not cat_dir.exists():
            LOGGER.warning("Mordor category missing: %s", cat_dir)
            continue

        zip_files = sorted(cat_dir.rglob("*.zip"))
        if max_files_per_category:
            zip_files = zip_files[:max_files_per_category]

        LOGGER.info(
            "Mordor '%s' (label=%d) — %d zip files", category, label, len(zip_files)
        )
        for zp in zip_files:
            recs = _read_mordor_zip(zp, label)
            all_records.extend(recs)

    if not all_records:
        LOGGER.warning("No Mordor records loaded.")
        return pd.DataFrame()

    df = pd.DataFrame(all_records)
    # Rename Mordor's @timestamp → timestamp (consistent output column)
    if "@timestamp" in df.columns:
        df = df.rename(columns={"@timestamp": "timestamp"})
    # Also rename EventID capital → EventID (already capital — no-op but safe)
    LOGGER.info("Mordor records loaded: %d", len(df))
    return df


# ---------------------------------------------------------------------------
# Dataset 2: EVTX-ATTACK-SAMPLES CSV
# ---------------------------------------------------------------------------

_EVTX_TACTIC_LABEL: Dict[str, int] = {
    "Command and Control": 1,
    "Credential Access":   2,
    "Lateral Movement":    3,
    "Discovery":           4,
    "Execution":           5,
    "Privilege Escalation":6,
    "Defense Evasion":     4,
    "Persistence":         5,
    "Other":               1,
}


def load_evtx_csv(csv_path: Path) -> pd.DataFrame:
    """
    Load the pre-processed EVTX-ATTACK-SAMPLES CSV.

    Handles the known duplicate 'ProcessId' column by deduplicating
    immediately after read (pandas 2 / 3 compatible — no mangle_dupe_cols).
    """
    if not csv_path.exists():
        LOGGER.warning("EVTX CSV not found: %s", csv_path)
        return pd.DataFrame()

    LOGGER.info("Loading EVTX CSV: %s", csv_path)
    df = pd.read_csv(csv_path, low_memory=False)

    # Remove duplicate columns immediately (keep first occurrence)
    df = df.loc[:, ~df.columns.duplicated(keep="first")]

    # Map tactic → integer label
    if "EVTX_Tactic" not in df.columns:
        LOGGER.warning("EVTX CSV has no EVTX_Tactic column — skipping.")
        return pd.DataFrame()

    df["label"] = df["EVTX_Tactic"].map(_EVTX_TACTIC_LABEL).fillna(1).astype(int)

    # Normalise timestamp column name
    if "SystemTime" in df.columns:
        df = df.rename(columns={"SystemTime": "timestamp"})

    # Keep only the columns we use downstream
    keep_cols = ["timestamp", "EventID", "label"]
    if "Computer" in df.columns:
        keep_cols.append("Computer")

    df = df[[c for c in keep_cols if c in df.columns]].copy()
    # Tag each EVTX row with the tactic as its source identifier
    df["_source"] = "evtx_" + df["label"].astype(str)
    LOGGER.info("EVTX CSV records loaded: %d", len(df))
    return df


# ---------------------------------------------------------------------------
# Unified loader
# ---------------------------------------------------------------------------

def load_all_datasets(
    mordor_root:      Path,
    evtx_csv_path:    Path,
    max_mordor_files: Optional[int] = None,
) -> pd.DataFrame:
    """
    Load, merge, and clean both datasets.

    Returns a DataFrame with guaranteed columns:
        timestamp (UTC, non-null), EventID (int), label (int)
    """
    frames: List[pd.DataFrame] = []

    df_mordor = load_mordor_dataset(mordor_root, max_files_per_category=max_mordor_files)
    if not df_mordor.empty:
        frames.append(df_mordor)

    df_evtx = load_evtx_csv(evtx_csv_path)
    if not df_evtx.empty:
        frames.append(df_evtx)

    if not frames:
        LOGGER.error("No data loaded from any dataset — check paths.")
        return pd.DataFrame()

    combined = pd.concat(frames, ignore_index=True, sort=False)
    LOGGER.info("Combined raw records: %d", len(combined))

    # Clean timestamp
    combined["timestamp"] = pd.to_datetime(
        combined["timestamp"], errors="coerce", utc=True
    )
    combined = combined.dropna(subset=["timestamp"]).reset_index(drop=True)

    # Clean EventID
    combined["EventID"] = (
        pd.to_numeric(combined["EventID"], errors="coerce")
        .fillna(0)
        .astype(int)
    )

    LOGGER.info("After cleaning: %d records", len(combined))
    return combined


# ---------------------------------------------------------------------------
# Benign class augmentation
# ---------------------------------------------------------------------------

def add_benign_rows(df: pd.DataFrame, ratio: float = 0.30) -> pd.DataFrame:
    """
    Add synthetic label-0 (benign) rows.

    Strategy: sample 'ratio' fraction of real rows, assign typical
    benign Windows event IDs (normal logon, process create), and
    relabel as 0.  This gives LightGBM a 'normal' class to learn.
    """
    n_benign = max(int(len(df) * ratio), 1000)
    n_benign = min(n_benign, len(df))           # never sample more than available

    BENIGN_EVENT_IDS = [4624, 4625, 4688, 4663, 5140]
    rng = np.random.default_rng(42)

    sample = df.sample(n=n_benign, random_state=42).copy()
    sample["label"]   = 0
    sample["EventID"] = rng.choice(BENIGN_EVENT_IDS, size=n_benign)
    sample["_source"] = "benign_synthetic_" + pd.Series(range(n_benign)).astype(str).values

    out = pd.concat([df, sample], ignore_index=True)
    LOGGER.info(
        "Added %d synthetic benign rows — total now %d", n_benign, len(out)
    )
    return out
