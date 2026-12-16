"""
ADAPT — Feature Engineering (LightGBM behavioural analysis)
============================================================
Turns raw Windows event records (Security, Sysmon, PowerShell, System —
the same channels the ADAPT decoys forward to Loki/Elastic) into one
numeric behaviour vector per time window.

Two separate outputs, on purpose:

1. BEHAVIOUR_FEATURES  — what LightGBM is trained on. Only facts that can
   be measured from the logs of one window (event counts per category,
   LSASS access, Kerberos/NTLM activity, command-line technique families,
   distinct hosts/users/processes ...). No ADAPT controller state.

2. PPO observation      — the fixed 12-element vector the PPO agent expects
   (see PPO_Module/environment/observation_builder.py). Built by
   `features_to_ppo_observation()` from the behaviour vector, the
   LightGBM class probabilities and the controller state that the
   backend passes in.

Pipeline
--------
    raw records ──normalize_events()──► internal schema
                ──window_features()───► one row per time window
"""

from __future__ import annotations

import logging
import re
from typing import Dict, List, Optional

import numpy as np
import pandas as pd
from adapt_core.enums import EventType
from adapt_core.mapping import map_windows_event

LOGGER = logging.getLogger(__name__)

# Length of one analysis window. The live backend should call the model on
# the same window length (sliding over the decoy event stream).
WINDOW_SECONDS = 60
# A window with fewer events than this carries too little behaviour.
MIN_EVENTS_PER_WINDOW = 3

# ---------------------------------------------------------------------------
# 1. Normalisation: many raw field names -> one internal schema
# ---------------------------------------------------------------------------

# Internal column -> raw field names, first non-empty value wins.
FIELD_ALIASES: Dict[str, List[str]] = {
    "timestamp":    ["@timestamp", "timestamp", "TimeCreated", "EventTime",
                     "SystemTime", "UtcTime"],
    "event_id":     ["EventID", "event_id", "winlog.event_id"],
    "channel":      ["Channel", "channel", "winlog.channel"],
    "host":         ["Hostname", "Computer", "computer_name",
                     "winlog.computer_name"],
    "subject_user": ["SubjectUserName"],
    "target_user":  ["TargetUserName"],
    "proc_user":    ["User", "SourceUser", "AccountName"],
    "image":        ["Image", "NewProcessName", "ProcessName", "SourceImage"],
    "parent_image": ["ParentImage"],
    "target_image": ["TargetImage"],
    "loaded_image": ["ImageLoaded"],
    "logon_type":   ["LogonType"],
    "ticket_enc":   ["TicketEncryptionType"],
    "src_ip":       ["IpAddress", "SourceIp", "SourceAddress"],
    "share_name":   ["ShareName", "RelativeTargetName"],
    "object":       ["TargetObject", "TargetFilename", "ObjectName",
                     "ServiceName", "PipeName", "QueryName"],
}
# Text fields concatenated for technique keyword matching.
COMMAND_FIELDS = ["CommandLine", "ScriptBlockText", "ParentCommandLine",
                  "Payload"]

# Every raw field the loaders need to keep (anything else is dropped early
# to save memory).
RAW_FIELDS: List[str] = sorted(
    {f for fields in FIELD_ALIASES.values() for f in fields} | set(COMMAND_FIELDS)
)

_SYSTEM_ACCOUNTS = ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "DWM-",
                    "UMFD-", "ANONYMOUS", "FONT DRIVER", "WINDOW MANAGER")


def _coalesce(df: pd.DataFrame, names: List[str]) -> pd.Series:
    out = pd.Series(np.nan, index=df.index, dtype=object)
    for name in names:
        if name in df.columns:
            col = df[name].where(df[name].astype(str).str.strip().ne(""))
            out = out.where(out.notna(), col)
    return out


def _human_user(value) -> Optional[str]:
    """Return a normalised account name, or None for system/machine accounts."""
    if not isinstance(value, str):
        return None
    name = value.strip().split("\\")[-1].split("@")[0]
    if not name or name == "-" or name.endswith("$"):
        return None
    upper = name.upper()
    if any(s in upper for s in _SYSTEM_ACCOUNTS):
        return None
    return name.lower()


def normalize_events(raw: pd.DataFrame) -> pd.DataFrame:
    """Map raw records (Mordor JSON, EVTX CSV, Winlogbeat, live backend) to
    the internal schema. Rows without a parseable timestamp are dropped."""
    if raw is None or len(raw) == 0:
        return pd.DataFrame(columns=list(FIELD_ALIASES) + ["command", "text", "user"])

    df = pd.DataFrame(index=raw.index)
    for col, names in FIELD_ALIASES.items():
        df[col] = _coalesce(raw, names)

    cmd_parts = [raw[c].fillna("").astype(str) for c in COMMAND_FIELDS if c in raw.columns]
    df["command"] = (
        pd.concat(cmd_parts, axis=1).agg(" ".join, axis=1) if cmd_parts else ""
    )

    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True,
                                     format="mixed")
    df["event_id"] = pd.to_numeric(df["event_id"], errors="coerce").fillna(0).astype(int)
    df["channel"] = df["channel"].fillna("").astype(str)
    df["host"] = (df["host"].fillna("").astype(str).str.lower()
                  .str.split(".").str[0])

    users = df["proc_user"].map(_human_user)
    users = users.where(users.notna(), df["subject_user"].map(_human_user))
    users = users.where(users.notna(), df["target_user"].map(_human_user))
    df["user"] = users

    for col in ("image", "parent_image", "target_image", "loaded_image",
                "object", "share_name"):
        df[col] = df[col].fillna("").astype(str).str.lower()
    df["logon_type"] = pd.to_numeric(df["logon_type"], errors="coerce")
    df["ticket_enc"] = df["ticket_enc"].fillna("").astype(str).str.lower()

    df["text"] = (df["command"].str.lower() + " " + df["image"] + " "
                  + df["target_image"] + " " + df["object"] + " " + df["share_name"])

    df = df.dropna(subset=["timestamp"]).sort_values("timestamp")
    return df.reset_index(drop=True)


# ---------------------------------------------------------------------------
# 2. Per-event indicators
# ---------------------------------------------------------------------------

def _chan(df: pd.DataFrame, needle: str) -> pd.Series:
    return df["channel"].str.contains(needle, case=False, regex=False)


# Windows event IDs per behaviour (Security channel unless stated).
SECURITY_EVENTS: Dict[str, set] = {
    "sec_logon_success":   {4624},
    "sec_logon_failure":   {4625, 4771},
    "sec_explicit_cred":   {4648},
    "sec_special_priv":    {4672},
    "sec_priv_service":    {4673, 4674},
    "sec_proc_create":     {4688},
    "sec_object_access":   {4656, 4658, 4663},
    "sec_sam_enum":        {4661, 4798, 4799},
    "sec_ds_access":       {4662},
    "sec_kerberos_tgt":    {4768},
    "sec_kerberos_tgs":    {4769},
    "sec_ntlm_auth":       {4776},
    "sec_share_access":    {5140, 5145},
    "sec_service_install": {4697},
    "sec_sched_task":      {4698, 4699, 4700, 4701, 4702},
    "sec_account_change":  {4720, 4722, 4724, 4728, 4732, 4738, 4756},
    "sec_wfp_connection":  {5156, 5158, 5152},
    "sec_audit_tamper":    {1102, 4719, 4907},
}
SYSMON_EVENTS: Dict[str, set] = {
    "sysmon_proc_create":   {1},
    "sysmon_net_conn":      {3},
    "sysmon_image_load":    {7},
    "sysmon_remote_thread": {8},
    "sysmon_proc_access":   {10},
    "sysmon_file_create":   {11},
    "sysmon_registry":      {12, 13, 14},
    "sysmon_pipe":          {17, 18},
    "sysmon_wmi":           {19, 20, 21},
    "sysmon_dns":           {22},
    "sysmon_file_delete":   {23, 26},
}
POWERSHELL_EVENTS: Dict[str, set] = {
    "ps_script_block": {4104},
    "ps_module_log":   {4103, 800},
    "ps_engine":       {400, 403, 600},
}

# ATT&CK technique families, matched on command line / image / target text.
KEYWORD_FAMILIES: Dict[str, str] = {
    "kw_recon": r"whoami|net\s+(?:user|group|localgroup|view|session|share)|nltest|"
                r"systeminfo|ipconfig|tasklist|quser|qwinsta|dsquery|get-ad|"
                r"getdomain|get-net|seatbelt|sharphound|bloodhound|adfind|"
                r"enumdomain|ldapsearch|arp\s+-a|netstat|route\s+print",
    "kw_cred":  r"mimikatz|sekurlsa|lsadump|logonpasswords|procdump|ntds|"
                r"comsvcs|minidump|kerberoast|rubeus|hashdump|dcsync|"
                r"\\sam\b|\bsam\b|security\.save|vaultcmd|dumpert|nanodump|"
                r"invoke-kerberoast|get-gpppassword",
    "kw_lateral": r"psexe|wmic\s.*/node|winrm|invoke-command|enter-pssession|"
                  r"new-pssession|\\\\[^\s]+\\(?:admin|c|ipc)\$|smbexec|"
                  r"dcom|mmc20|shellwindows|sc(?:\.exe)?\s+\\\\|schtasks.*\s/s\s|"
                  r"wsmprovhost|remcom|svcctl",
    "kw_exec":  r"powershell|pwsh|-enc|-encodedcommand|iex\b|invoke-expression|"
                r"downloadstring|downloadfile|rundll32|regsvr32|mshta|"
                r"cscript|wscript|certutil|bitsadmin|msbuild|installutil",
    "kw_persist": r"schtasks.*/create|currentversion\\run|new-service|"
                  r"sc(?:\.exe)?\s+create|__eventfilter|commandlineeventconsumer|"
                  r"startup\\|userinit|winlogon|image file execution options|"
                  r"new-scheduledtask|register-scheduledtask",
    "kw_evasion": r"wevtutil\s+cl|clear-eventlog|set-mppreference|"
                  r"disablerealtimemonitoring|amsi|-windowstyle\s+hidden|"
                  r"-nop\b|bypass|timestomp|attrib\s+\+h|del\s+/f|"
                  r"auditpol|minint|herpaderp|hollow|reflective",
    "kw_privesc": r"eventvwr|fodhelper|sdclt|computerdefaults|uac|runas|"
                  r"getsystem|potato|seimpersonate|token|elevat|"
                  r"cmstp|silentcleanup|bypassuac",
}
# (all groups are non-capturing "(?:...)": pandas warns on capture groups)
_KEYWORD_RE = {k: re.compile(v, re.IGNORECASE) for k, v in KEYWORD_FAMILIES.items()}

# Counts per canonical event type (adapt_core.mapping, Module M1): the same
# vocabulary the lab's Linux/application logs are mapped to. Always computed
# (cached with the windows); used by the model only if the config enables it.
CANONICAL_FEATURES: List[str] = [
    f"ce_{t.value}" for t in EventType if t is not EventType.HONEYTOKEN_USE
]

COUNT_FEATURES: List[str] = (
    list(SECURITY_EVENTS) + list(SYSMON_EVENTS) + list(POWERSHELL_EVENTS)
    + ["sys_service_install", "lsass_access", "logon_type_network",
       "logon_type_remote_interactive", "kerberos_rc4_ticket"]
    + list(KEYWORD_FAMILIES)
    + CANONICAL_FEATURES
)

# Everything measured per window (also feeds the PPO observation mapping).
BEHAVIOUR_FEATURES: List[str] = (
    ["n_events", "duration_s", "event_rate", "n_hosts", "n_users",
     "n_images", "n_channels", "frac_sysmon", "frac_security",
     "frac_powershell"]
    + COUNT_FEATURES
)

# Features that describe HOW a log was recorded (window length, volume,
# which channels the lab happened to collect) rather than what the attacker
# did. With two very different source datasets (Mordor: thousands of
# background events per minute; EVTX-ATTACK-SAMPLES: ~5 curated events per
# file) LightGBM used these to recognise the dataset instead of the
# behaviour, so they are excluded from the classifier input.
RECORDING_STYLE_FEATURES: List[str] = [
    "n_events", "duration_s", "event_rate", "n_channels",
    "frac_sysmon", "frac_security", "frac_powershell",
]

# Ordered LightGBM input (before the process-name vocabulary is appended).
# Canonical counts are optional extras (config features.canonical_counts).
MODEL_FEATURES: List[str] = [
    f for f in BEHAVIOUR_FEATURES
    if f not in RECORDING_STYLE_FEATURES and f not in CANONICAL_FEATURES
]

# Indicators of something being *done* in a window (programs started,
# scripts run, technique keywords, credential / service / task activity).
# Windows of a labelled recording that contain none of these are pure
# background noise (svchost touching registry, network chatter ...) and
# would carry the recording's label without showing the behaviour, so
# training keeps only the most active windows of every recording.
ACTIVITY_FEATURES: List[str] = (
    ["sysmon_proc_create", "sec_proc_create", "ps_script_block",
     "sysmon_remote_thread", "lsass_access", "sec_kerberos_tgs",
     "sec_explicit_cred", "sec_logon_failure", "sec_share_access",
     "sec_service_install", "sys_service_install", "sec_sched_task",
     "sec_account_change", "sec_audit_tamper", "sec_sam_enum", "sec_ds_access",
     "sysmon_wmi"]
    + list(KEYWORD_FAMILIES)
)


def activity_score(windows: pd.DataFrame) -> pd.Series:
    return windows[ACTIVITY_FEATURES].sum(axis=1)


def select_active_windows(windows: pd.DataFrame, max_windows: int) -> pd.DataFrame:
    """Keep the `max_windows` most active windows of one recording (windows
    with zero activity are dropped unless nothing else exists)."""
    if windows.empty:
        return windows
    score = activity_score(windows)
    active = windows[score > 0]
    if active.empty:
        return windows.loc[[score.idxmax()]]
    order = score.loc[active.index].sort_values(ascending=False, kind="stable").index
    return active.loc[order[:max_windows]].sort_values("window_start")


def event_indicators(df: pd.DataFrame) -> pd.DataFrame:
    """One 0/1 column per COUNT_FEATURES entry, one row per event."""
    ind = pd.DataFrame(index=df.index)
    eid = df["event_id"]
    is_sec = _chan(df, "Security")
    is_sysmon = _chan(df, "Sysmon")
    is_ps = _chan(df, "PowerShell")
    is_system = df["channel"].str.fullmatch("System", case=False)

    for name, ids in SECURITY_EVENTS.items():
        ind[name] = (is_sec & eid.isin(ids)).astype(np.int16)
    for name, ids in SYSMON_EVENTS.items():
        ind[name] = (is_sysmon & eid.isin(ids)).astype(np.int16)
    for name, ids in POWERSHELL_EVENTS.items():
        ind[name] = (is_ps & eid.isin(ids)).astype(np.int16)

    ind["sys_service_install"] = (is_system & eid.eq(7045)).astype(np.int16)
    ind["lsass_access"] = (
        eid.eq(10) & is_sysmon & df["target_image"].str.endswith("lsass.exe")
    ).astype(np.int16)
    ind["logon_type_network"] = (eid.eq(4624) & df["logon_type"].eq(3)).astype(np.int16)
    ind["logon_type_remote_interactive"] = (
        eid.eq(4624) & df["logon_type"].eq(10)
    ).astype(np.int16)
    ind["kerberos_rc4_ticket"] = (
        eid.eq(4769) & df["ticket_enc"].isin(["0x17", "23"])
    ).astype(np.int16)

    text = df["text"]
    for name, rx in _KEYWORD_RE.items():
        ind[name] = text.str.contains(rx, na=False).astype(np.int16)

    # Canonical event type per event (mapped once per distinct id/channel/logon combination)
    category = np.where(is_sysmon, "Sysmon", np.where(is_ps, "PowerShell", np.where(
        _chan(df, "WinRM"), "WinRM", np.where(is_system, "System", "Security"))))
    remote = (eid.eq(4624) & df["logon_type"].eq(10)).to_numpy()
    keys = pd.Series(list(zip(eid.to_numpy(), category, remote)), index=df.index)
    lookup = {
        k: "ce_" + map_windows_event(int(k[0]), k[1], {"LogonType": 10} if k[2] else None).event_type.value
        for k in set(keys)
    }
    ce = keys.map(lookup)
    for name in CANONICAL_FEATURES:
        ind[name] = ce.eq(name).astype(np.int16)
    return ind


# Process / module names seen in a window ("bag of binaries"). LightGBM
# gets one count column per name that occurs in enough training sessions
# (vocabulary built in train.py and stored with the model).
def _basename(series: pd.Series) -> pd.Series:
    """'c:\\windows\\system32\\cmd.exe' -> 'cmd.exe'"""
    return series.fillna("").str.replace(r".*[\\/]", "", regex=True).str.strip()


def event_tokens(df: pd.DataFrame) -> pd.Series:
    """Space-separated binary names touched by each event."""
    parts = []
    for col, prefix in (("image", "proc:"), ("parent_image", "parent:"),
                        ("target_image", "target:"), ("loaded_image", "dll:")):
        names = _basename(df[col])
        parts.append(names.where(names.eq(""), prefix + names))
    tok = parts[0]
    for p in parts[1:]:
        tok = tok + " " + p
    if "command" in df.columns:
        tok = tok + " " + df["command"].fillna("").astype(str).map(_command_words)
    return tok.str.split().str.join(" ")


_CMD_WORD = re.compile(r"[a-z][a-z0-9_]{2,29}")
# Words that name the test harness or the dataset, not the behaviour; the
# model must not learn "this came from Atomic Red Team test T1003".
_CMD_STOP = re.compile(r"^(?:t\d{4}\w*|atomic\w*|redteam\w*|invoke_atomic\w*|art\w{0,3}|"
                       r"splunk\w*|mordor\w*|otrf\w*|users|windows|system32|program|"
                       r"files|exe|dll|the|and|for|temp|tmp|appdata|local|c_|programdata)$")


def _command_words(text: str) -> str:
    """Distinct lower-case words of a command line / script block (first
    2000 characters), prefixed cmd:."""
    if not text.strip():
        return ""
    words = {w for w in _CMD_WORD.findall(text[:2000].lower()) if not _CMD_STOP.match(w)}
    return " ".join("cmd:" + w for w in sorted(words))


def tokens_to_counts(token_strings: pd.Series, vocabulary: List[str]) -> pd.DataFrame:
    """Count matrix (windows x vocabulary) from space-separated tokens."""
    index = {t: i for i, t in enumerate(vocabulary)}
    mat = np.zeros((len(token_strings), len(vocabulary)), dtype=np.float32)
    for r, s in enumerate(token_strings.fillna("")):
        for t in s.split():
            j = index.get(t)
            if j is not None:
                mat[r, j] += 1.0
    return pd.DataFrame(mat, columns=[f"tok[{t}]" for t in vocabulary],
                        index=token_strings.index)


# ---------------------------------------------------------------------------
# 3. Window aggregation
# ---------------------------------------------------------------------------

def _aggregate(df: pd.DataFrame, ind: pd.DataFrame, keys) -> pd.DataFrame:
    """Aggregate per-event rows into behaviour rows grouped by `keys`."""
    grouped = ind.groupby(keys)
    counts = grouped.sum()
    g = df.groupby(keys)
    n = g.size().rename("n_events")
    first, last = g["timestamp"].min(), g["timestamp"].max()
    duration = (last - first).dt.total_seconds().rename("duration_s")
    out = pd.concat(
        [
            n,
            duration,
            (n / duration.clip(lower=1.0)).rename("event_rate"),
            g["host"].nunique().rename("n_hosts"),
            g["user"].nunique().rename("n_users"),
            g["image"].nunique().rename("n_images"),
            g["channel"].nunique().rename("n_channels"),
            (df["channel"].str.contains("Sysmon", case=False)
             .groupby(keys).mean().rename("frac_sysmon")),
            (df["channel"].str.contains("Security", case=False)
             .groupby(keys).mean().rename("frac_security")),
            (df["channel"].str.contains("PowerShell", case=False)
             .groupby(keys).mean().rename("frac_powershell")),
            counts,
            df["tokens"].groupby(keys).agg(" ".join).rename("tokens"),
            first.rename("window_start"),
        ],
        axis=1,
    )
    return out


def window_features(
    events: pd.DataFrame,
    window_seconds: int = WINDOW_SECONDS,
    min_events: int = MIN_EVENTS_PER_WINDOW,
    already_normalized: bool = False,
) -> pd.DataFrame:
    """Split one session's events into tumbling windows and return one
    behaviour row per window (columns: BEHAVIOUR_FEATURES + window_start).

    If no window reaches `min_events`, the whole session becomes a single
    row, so short sessions are never silently lost.
    """
    df = events if already_normalized else normalize_events(events)
    if df.empty:
        return pd.DataFrame(columns=BEHAVIOUR_FEATURES + ["tokens", "window_start"])

    df = df.assign(tokens=event_tokens(df))
    ind = event_indicators(df)
    offset = (df["timestamp"] - df["timestamp"].min()).dt.total_seconds()
    window_idx = (offset // window_seconds).astype(int).rename("window")

    rows = _aggregate(df, ind, window_idx)
    rows = rows[rows["n_events"] >= min_events]
    if rows.empty:
        whole = pd.Series(0, index=df.index, name="window")
        rows = _aggregate(df, ind, whole)
    return rows.reset_index(drop=True)[BEHAVIOUR_FEATURES + ["tokens", "window_start"]]


def session_features(events: pd.DataFrame) -> Dict[str, object]:
    """Behaviour vector for ONE live window (all events treated as one
    window). Used at inference time by predict.py / bridge.py.
    Returns BEHAVIOUR_FEATURES as floats plus "tokens" (str)."""
    df = normalize_events(events)
    if df.empty:
        out: Dict[str, object] = {f: 0.0 for f in BEHAVIOUR_FEATURES}
        out["tokens"] = ""
        return out
    df = df.assign(tokens=event_tokens(df))
    ind = event_indicators(df)
    whole = pd.Series(0, index=df.index, name="window")
    row = _aggregate(df, ind, whole).iloc[0]
    out = {f: float(row[f]) for f in BEHAVIOUR_FEATURES}
    out["tokens"] = str(row["tokens"])
    return out


# ---------------------------------------------------------------------------
# 4. PPO observation contract
#    (must match PPO_Module/environment/observation_builder.py)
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


def _cap(x: float, limit: float) -> float:
    return float(min(max(x, 0.0) / limit, 1.0)) if limit > 0 else 0.0


def features_to_ppo_observation(
    behaviour: Dict[str, float],
    class_probabilities: Optional[Dict[str, float]] = None,
    *,
    risk_score: float = 0.0,
    decoy_interactions: Optional[int] = None,
    previous_action: int = 0,
    exposed_decoys: int = 0,
    decoy_pool_size: int = 4,
    monitoring_level: int = 0,
    max_monitoring_level: int = 3,
    last_action_success: bool = True,
) -> np.ndarray:
    """Build the 12-element PPO observation (all values in [0, 1]).

    The attacker-side features combine two signals: a capped count measured
    in the window and the LightGBM probability for the matching phase,
    taking the larger one. `decoy_interactions`, when the backend knows it
    (accesses to decoy resources in this window), overrides the log proxy.
    """
    b = behaviour
    p = class_probabilities or {}

    discovery = max(
        _cap(b.get("kw_recon", 0) + b.get("sec_sam_enum", 0) + b.get("sec_ds_access", 0), 20.0),
        p.get("discovery", 0.0),
    )
    credential = max(
        _cap(b.get("kw_cred", 0) + b.get("lsass_access", 0) + b.get("sec_kerberos_tgs", 0)
             + b.get("sec_explicit_cred", 0), 15.0),
        p.get("credential_access", 0.0),
    )
    lateral = max(
        _cap(b.get("kw_lateral", 0) + b.get("logon_type_network", 0)
             + b.get("sec_share_access", 0) + max(b.get("n_hosts", 1) - 1, 0), 6.0),
        p.get("lateral_movement", 0.0),
    )
    if decoy_interactions is None:
        decoy_interactions = b.get("sec_share_access", 0) + b.get("sec_object_access", 0)

    vec: Dict[str, float] = {
        "attacker_activity":       _cap(b.get("n_events", 0), 100.0),
        "discovery_activity":      discovery,
        "credential_access":       credential,
        "lateral_movement":        lateral,
        "decoy_interaction":       _cap(decoy_interactions, 10.0),
        "information_gain":        _cap(b.get("kw_recon", 0) + b.get("n_users", 0)
                                        + b.get("sec_sam_enum", 0), 20.0),
        "detection":               1.0 if risk_score >= 0.6 else 0.0,
        "previous_action":         float(previous_action) / 5.0,
        "attacker_progression":    _cap(b.get("n_hosts", 0), 10.0),
        "deception_configuration": float(min(exposed_decoys, decoy_pool_size))
                                   / float(max(decoy_pool_size, 1)),
        "monitoring_level":        float(monitoring_level)
                                   / float(max(max_monitoring_level, 1)),
        "last_action_success":     1.0 if last_action_success else 0.0,
    }
    return np.array([vec[f] for f in PPO_FEATURE_ORDER], dtype=np.float32)
