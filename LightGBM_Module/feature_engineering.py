"""
ADAPT — Feature Engineering
============================
Converts raw Windows Security event log records into the 12-feature
observation vector shared by LightGBM (training/inference) and the
PPO agent (observation space).

Feature order is locked to PPO_FEATURE_ORDER — do NOT change it.
observation_builder.py in PPO_Module defines the same 12 features
in the same order.
"""

from __future__ import annotations

import logging
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

LOGGER = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Windows Event IDs grouped by MITRE ATT&CK technique
# ---------------------------------------------------------------------------
DISCOVERY_EVENTS   = {4662, 4688, 4703, 4704}
CREDENTIAL_EVENTS  = {4648, 4768, 4769, 4776, 4625}
LATERAL_EVENTS     = {4624, 4648, 5140, 5145}
EXECUTION_EVENTS   = {4688, 4698, 4702}
ESCALATION_EVENTS  = {4672, 4673, 4728, 4732, 4720}
DECOY_SHARE_EVENTS = {5140, 5145, 4663}

# 5-minute window for feature aggregation
SESSION_WINDOW_SECONDS = 300


# ---------------------------------------------------------------------------
# Column normalisation
# ---------------------------------------------------------------------------

def normalize_columns(df: pd.DataFrame) -> pd.DataFrame:
    """
    Map raw column names from both Mordor and EVTX datasets to a
    consistent internal schema.

    Internal schema
    ---------------
    event_id, timestamp, subject_user, target_user,
    source_ip, computer_name, share_name, process_name, logon_type

    Any extra columns (including 'label') are KEPT unchanged.
    """
    # Build rename map — only rename columns that exist
    # Note: Python dicts drop duplicate keys, so list each src→dst once.
    renames = [
        # Mordor / Windows Event Log field names
        ("EventID",                               "event_id"),
        ("@timestamp",                            "timestamp"),
        ("TimeCreated",                           "timestamp"),
        ("SubjectUserName",                       "subject_user"),
        ("TargetUserName",                        "target_user"),
        ("IpAddress",                             "source_ip"),
        ("WorkstationName",                       "workstation"),
        ("ShareName",                             "share_name"),
        ("ProcessName",                           "process_name"),
        ("LogonType",                             "logon_type"),
        ("ComputerName",                          "computer_name"),
        # EVTX CSV field names
        ("Computer",                              "computer_name"),
        ("NewProcessName",                        "process_name"),
        # Winlogbeat nested (flattened by json_normalize)
        ("winlog.event_id",                       "event_id"),
        ("winlog.computer_name",                  "computer_name"),
        ("winlog.event_data.SubjectUserName",      "subject_user"),
        ("winlog.event_data.TargetUserName",       "target_user"),
        ("winlog.event_data.IpAddress",            "source_ip"),
        ("winlog.event_data.WorkstationName",      "workstation"),
        ("winlog.event_data.ShareName",            "share_name"),
        ("winlog.event_data.ProcessName",          "process_name"),
        ("winlog.event_data.LogonType",            "logon_type"),
    ]

    rename_map = {}
    for src, dst in renames:
        if src in df.columns and src not in rename_map:
            rename_map[src] = dst

    df = df.rename(columns=rename_map)

    # Ensure the internal columns exist (default None if absent)
    for col in ("event_id", "timestamp", "subject_user", "target_user",
                "source_ip", "computer_name", "share_name",
                "process_name", "logon_type"):
        if col not in df.columns:
            df[col] = None

    # Coerce types
    df["event_id"] = pd.to_numeric(df["event_id"], errors="coerce").fillna(0).astype(int)
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp").reset_index(drop=True)

    return df


# ---------------------------------------------------------------------------
# Per-window feature extraction
# ---------------------------------------------------------------------------

def extract_session_features(
    window_df: pd.DataFrame,
) -> Dict[str, float]:
    """
    Extract the 8 log-derived features from one time window of events.

    Parameters
    ----------
    window_df : normalised DataFrame slice (output of normalize_columns)

    Returns
    -------
    Dict[str, float]  — all values in [0.0, 1.0]
    The 4 controller-state features (previous_action, deception_configuration,
    monitoring_level, last_action_success) are set to safe defaults here;
    the FastAPI backend overwrites them before passing to PPO.
    """
    total = max(len(window_df), 1)

    n_discovery   = len(window_df[window_df["event_id"].isin(DISCOVERY_EVENTS)])
    n_credential  = len(window_df[window_df["event_id"].isin(CREDENTIAL_EVENTS)])
    n_lateral     = len(window_df[window_df["event_id"].isin(LATERAL_EVENTS)])
    n_escalation  = len(window_df[window_df["event_id"].isin(ESCALATION_EVENTS)])
    n_failed_logon= len(window_df[window_df["event_id"] == 4625])
    n_share_access= len(window_df[window_df["event_id"].isin(DECOY_SHARE_EVENTS)])
    n_kerb        = len(window_df[window_df["event_id"] == 4769])

    unique_hosts  = window_df["computer_name"].dropna().nunique()
    unique_users  = window_df["target_user"].dropna().nunique()

    def _cap(x: float, limit: float) -> float:
        return float(min(x / limit, 1.0)) if limit > 0 else 0.0

    return {
        # --- 8 log-derived features ---
        "attacker_activity":    _cap(total, 100.0),
        "discovery_activity":   _cap(n_discovery, 20.0),
        "credential_access":    _cap(n_credential + n_kerb, 15.0),
        "lateral_movement":     _cap(n_lateral + max(unique_hosts - 1, 0), 6.0),
        "decoy_interaction":    _cap(n_share_access, 10.0),
        "information_gain":     _cap(n_discovery + unique_users, 20.0),
        "detection":            float(n_failed_logon > 3 or n_kerb > 5),
        "attacker_progression": _cap(unique_hosts, 10.0),
        # --- 4 controller-state features (overwritten by FastAPI) ---
        "previous_action":          0.0,
        "deception_configuration":  0.0,
        "monitoring_level":         0.0,
        "last_action_success":      1.0,
    }


# ---------------------------------------------------------------------------
# Sliding-window feature matrix builder
# ---------------------------------------------------------------------------

def build_feature_matrix(
    df: pd.DataFrame,
    label_column: Optional[str] = None,
    window_seconds: int = SESSION_WINDOW_SECONDS,
) -> Tuple[pd.DataFrame, Optional[pd.Series]]:
    """
    Build one feature row per attack session.

    Strategy
    --------
    Mordor data: each zip file = one real attack scenario with events
    spanning ~20–60 minutes. EVTX data: each file is one tactic sample.
    Both arrive merged in one DataFrame with a 'label' column.

    We group by label and by natural ~SESSION_WINDOW_SECONDS breaks
    within each label group. Within a contiguous burst of events we
    aggregate into one feature row (one attacker session = one row).

    For LightGBM training this gives one labelled sample per scenario —
    which is exactly the right granularity.

    Parameters
    ----------
    df            : raw DataFrame from unified_data_loader
    label_column  : attack-phase label column name (e.g. 'label')
    window_seconds: gap threshold to split a group into sessions (s)

    Returns
    -------
    (feature_df, label_series) — same number of rows.
    """
    if df.empty:
        return pd.DataFrame(), None

    df = normalize_columns(df)

    if df["timestamp"].isna().all():
        LOGGER.error("All timestamps are NaT after normalisation.")
        return pd.DataFrame(), None

    gap_thresh    = pd.Timedelta(seconds=window_seconds)
    rows: List[dict]  = []
    labels: List[int] = []

    # Group by (label, _source) so each Mordor zip = one training sample.
    # This is the correct granularity: one attack scenario = one feature row.
    has_source = "_source" in df.columns and label_column is not None and label_column in df.columns

    if has_source:
        group_keys = [label_column, "_source"]
        label_groups = df.groupby(group_keys, sort=False)
    elif label_column is not None and label_column in df.columns:
        label_groups = df.groupby(label_column, sort=False)
    else:
        label_groups = [("unlabeled", df)]

    for grp_key, grp_df in label_groups:
        if grp_df.empty:
            continue
        grp_df = grp_df.sort_values("timestamp").reset_index(drop=True)
        feats  = extract_session_features(grp_df)
        feats["session_start"] = str(grp_df["timestamp"].iloc[0].isoformat())
        feats["event_count"]   = len(grp_df)
        rows.append(feats)
        if label_column is not None:
            lbl = grp_key[0] if has_source else grp_key
            labels.append(int(lbl))

    if not rows:
        LOGGER.error("No sessions produced — check timestamps.")
        return pd.DataFrame(), None

    feature_df   = pd.DataFrame(rows)
    label_series = pd.Series(labels, name="label") if labels else None

    LOGGER.info(
        "Feature matrix: %d sessions from %d events", len(feature_df), len(df)
    )
    return feature_df, label_series


# ---------------------------------------------------------------------------
# PPO feature contract  (must match PPO_Module/environment/observation_builder.py)
# ---------------------------------------------------------------------------

PPO_FEATURE_ORDER: List[str] = [
    "attacker_activity",       # 0
    "discovery_activity",      # 1
    "credential_access",       # 2
    "lateral_movement",        # 3
    "decoy_interaction",       # 4
    "information_gain",        # 5
    "detection",               # 6
    "previous_action",         # 7
    "attacker_progression",    # 8
    "deception_configuration", # 9
    "monitoring_level",        # 10
    "last_action_success",     # 11
]

assert len(PPO_FEATURE_ORDER) == 12, "PPO observation size must be 12"


def features_to_ppo_observation(
    features: Dict[str, float],
    *,
    previous_action:      int   = 0,
    exposed_decoys:       int   = 0,
    decoy_pool_size:      int   = 4,
    monitoring_level:     int   = 0,
    max_monitoring_level: int   = 3,
    last_action_success:  bool  = True,
) -> np.ndarray:
    """
    Merge log-derived features with ADAPT controller state into the
    12-element PPO observation vector (all values in [0.0, 1.0]).

    Parameters
    ----------
    features             : dict returned by extract_session_features()
    previous_action      : last ADAPT action id (0–5)
    exposed_decoys       : how many decoys are currently exposed
    decoy_pool_size      : total decoys in the pool (default 4)
    monitoring_level     : current monitoring level (0–3)
    max_monitoring_level : maximum possible monitoring level
    last_action_success  : whether the previous ADAPT action succeeded

    Returns
    -------
    np.ndarray shape (12,) dtype float32, values in [0.0, 1.0]
    """
    vec: Dict[str, float] = {
        "attacker_activity":       features.get("attacker_activity",    0.0),
        "discovery_activity":      features.get("discovery_activity",   0.0),
        "credential_access":       features.get("credential_access",    0.0),
        "lateral_movement":        features.get("lateral_movement",     0.0),
        "decoy_interaction":       features.get("decoy_interaction",    0.0),
        "information_gain":        features.get("information_gain",     0.0),
        "detection":               features.get("detection",            0.0),
        "previous_action":         float(previous_action) / 5.0,
        "attacker_progression":    features.get("attacker_progression", 0.0),
        "deception_configuration": float(min(exposed_decoys, decoy_pool_size))
                                   / float(max(decoy_pool_size, 1)),
        "monitoring_level":        float(monitoring_level)
                                   / float(max(max_monitoring_level, 1)),
        "last_action_success":     1.0 if last_action_success else 0.0,
    }
    return np.array([vec[f] for f in PPO_FEATURE_ORDER], dtype=np.float32)
