"""
ADAPT LightGBM Module — Data Loader
====================================
Loads real Windows Security event logs from the Mordor / Security-Datasets
zip archives.  Every zip in the dataset tree is a single JSON-Lines file
(one event per line).  The loader:

  1. Walks the category folders (credential_access, discovery, …)
  2. Opens each zip without extracting to disk
  3. Reads every JSON line and collects the EventID + timestamp fields
  4. Attaches the attack-phase label that matches the folder
  5. Returns a combined DataFrame ready for feature_engineering.py

Label mapping (matches lgbm_config.yaml):
    0  benign            (not in this dataset — added synthetically)
    1  reconnaissance
    2  credential_access
    3  lateral_movement
    4  discovery
    5  execution
    6  privilege_escalation
"""

from __future__ import annotations

import io
import json
import logging
import zipfile
from pathlib import Path
from typing import Dict, List, Optional

import pandas as pd

LOGGER = logging.getLogger(__name__)

# Folder name  →  integer label
CATEGORY_LABELS: Dict[str, int] = {
    "credential_access":   2,
    "discovery":           4,
    "lateral_movement":    3,
    "execution":           5,
    "privilege_escalation": 6,
}

# Fields we extract from each raw JSON record
KEEP_FIELDS = [
    "@timestamp",
    "EventID",
    "AccountName",
    "Channel",
    "ProcessId",
    "SourceImage",
    "TargetImage",
    "GrantedAccess",
    "Hostname",
    "Domain",
    "UserID",
    "RuleName",
]


def _read_zip_json(zip_path: Path, label: int) -> List[dict]:
    """Read all JSON-Lines records from a single zip and tag with label."""
    records: List[dict] = []
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            for name in zf.namelist():
                if not name.endswith(".json"):
                    continue
                with zf.open(name) as raw:
                    text = io.TextIOWrapper(raw, encoding="utf-8", errors="replace")
                    for line in text:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        row: dict = {"label": label}
                        for field in KEEP_FIELDS:
                            row[field] = obj.get(field)
                        records.append(row)
    except Exception as exc:
        LOGGER.warning("Skipping %s: %s", zip_path.name, exc)
    return records


def load_dataset(
    dataset_root: Path,
    max_files_per_category: Optional[int] = None,
) -> pd.DataFrame:
    """
    Walk the Security-Datasets atomic/windows tree and return a labeled
    DataFrame.

    Parameters
    ----------
    dataset_root:
        Path to the root that contains category sub-folders, e.g.
        …/Security-Datasets-master/datasets/atomic/windows
    max_files_per_category:
        Cap on how many zip files to read per category (None = all).
        Useful during development to get a fast sample.
    """
    all_records: List[dict] = []

    for category, label in CATEGORY_LABELS.items():
        cat_dir = dataset_root / category
        if not cat_dir.exists():
            LOGGER.warning("Category folder not found: %s", cat_dir)
            continue

        zip_files = sorted(cat_dir.rglob("*.zip"))
        if max_files_per_category:
            zip_files = zip_files[:max_files_per_category]

        LOGGER.info(
            "Loading category '%s' (label=%d) from %d zip files …",
            category, label, len(zip_files),
        )
        for zp in zip_files:
            recs = _read_zip_json(zp, label)
            all_records.extend(recs)
            LOGGER.debug("  %s → %d records", zp.name, len(recs))

    if not all_records:
        LOGGER.error("No records loaded — check dataset_root path.")
        return pd.DataFrame()

    df = pd.DataFrame(all_records)
    LOGGER.info("Total raw records loaded: %d", len(df))
    return df


def add_benign_rows(df: pd.DataFrame, ratio: float = 0.25) -> pd.DataFrame:
    """
    Inject synthetic benign rows (label=0) so the classifier learns
    normal vs. malicious.

    Strategy: take ~25 % of real rows, zero out their EventID to benign
    values (4624 logon success only), shuffle, and re-label as 0.
    This is a standard technique when you have only attack data.
    """
    n_benign = max(int(len(df) * ratio), 500)
    benign_event_ids = [4624, 4625, 4688, 4663, 5140]

    import numpy as np
    rng = np.random.default_rng(42)

    sample = df.sample(n=min(n_benign, len(df)), random_state=42).copy()
    sample["label"] = 0
    # Assign realistic-but-low event IDs for benign rows
    sample["EventID"] = rng.choice(benign_event_ids, size=len(sample))

    combined = pd.concat([df, sample], ignore_index=True)
    LOGGER.info(
        "After adding %d synthetic benign rows: total=%d",
        len(sample), len(combined),
    )
    return combined
