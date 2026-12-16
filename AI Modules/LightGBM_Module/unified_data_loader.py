"""
ADAPT — Unified Data Loader
============================
Yields labelled attack SESSIONS from the two real datasets in the repo.
A session is one recording of one attack; it is the unit used for the
train/test split, so windows from the same recording never appear on both
sides (that would leak and inflate accuracy).

Dataset 1 — Security-Datasets (Mordor / OTRF)
    Datasets/Lightgbm datasets/Security-Datasets-master/datasets/atomic/windows/
    <tactic folder>/**/<name>.zip  ->  one JSON-Lines file  ->  one session.
    Zips that only hold network captures (.cap/.pcap) are skipped.

Dataset 2 — EVTX-ATTACK-SAMPLES
    Datasets/Lightgbm datasets/external/EVTX-ATTACK-SAMPLES/evtx_data.csv
    One session per EVTX_FileName (249 original .evtx files).

Optional — real benign logs (label 0)
    Neither dataset contains benign activity. Export normal Windows logs
    from the ADAPT lab (JSON-Lines or CSV, same fields as above) into a
    folder and pass it as `benign_dir`; every file becomes one benign
    session. Until then the model classifies attacker INTENT only, which
    matches the deception setting: legitimate users have no reason to touch
    a decoy, so any decoy interaction is already suspicious.
"""

from __future__ import annotations

import html
import io
import re
import json
import logging
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Optional

import pandas as pd

from feature_engineering import RAW_FIELDS

LOGGER = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Label scheme (single source of truth; predict.py and the config use it)
# ---------------------------------------------------------------------------
LABEL_NAMES: Dict[int, str] = {
    0: "benign",
    1: "discovery",
    2: "credential_access",
    3: "lateral_movement",
    4: "privilege_escalation",
    5: "execution_persistence",
    6: "defense_evasion",
    7: "collection_impact",   # collection, exfiltration, impact
    8: "persistence",         # split from 5 in M2 (2026-12-16) for the adapt5 scheme
}

# Class schemes the model can be trained with (config: label_scheme).
#   attack6 : the six ATT&CK phases above
#   adapt4  : the phases ADAPT reacts to (proposal 4.4.2: AD enumeration,
#             credential attacks, lateral movement) + everything that happens
#             after a foothold. Matches the PPO observation, which only has
#             discovery / credential_access / lateral_movement features.
#   adapt5  : adapt4 with privilege escalation + persistence split out of
#             post_exploitation (decision D-08, M2). post_exploitation then
#             holds execution / C2, defense evasion and collection / impact.
LABEL_SCHEMES: Dict[str, Dict[int, str]] = {
    "attack6": {k: v for k, v in LABEL_NAMES.items() if k not in (7, 8)},
    "adapt4": {0: "benign", 1: "discovery", 2: "credential_access",
               3: "lateral_movement", 4: "post_exploitation"},
    "adapt5": {0: "benign", 1: "discovery", 2: "credential_access",
               3: "lateral_movement", 4: "privilege_escalation", 5: "post_exploitation"},
}
# Source label -> scheme label (None = sample not used by that scheme).
# Source 8 (persistence) behaves as before in attack6 / adapt4 (merged into 5 / 4).
SCHEME_MAPPING: Dict[str, Dict[int, Optional[int]]] = {
    "attack6": {0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: None, 8: 5},
    "adapt4": {0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 4, 6: 4, 7: 4, 8: 4},
    "adapt5": {0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 8: 4, 5: 5, 6: 5, 7: 5},
}

MORDOR_FOLDER_LABEL: Dict[str, int] = {
    "discovery":            1,
    "credential_access":    2,
    "lateral_movement":     3,
    "privilege_escalation": 4,
    "execution":            5,
    "persistence":          8,
    "defense_evasion":      6,
    "collection":           7,
    # "other" (3 zips) is mixed: skipped
}

EVTX_TACTIC_LABEL: Dict[str, int] = {
    "Discovery":            1,
    "Credential Access":    2,
    "Lateral Movement":     3,
    "Privilege Escalation": 4,
    "Execution":            5,
    "Persistence":          8,
    "Command and Control":  5,
    "Defense Evasion":      6,
}


# MITRE ATT&CK parent technique -> source label, for the Splunk attack_data
# sessions. Techniques that belong to several tactics are assigned the tactic
# their recorded behaviour mostly shows (e.g. T1053 scheduled task ->
# execution/persistence, T1055 injection -> defense evasion). Initial-access,
# reconnaissance and resource-development techniques are not host behaviour
# on a decoy and are skipped.
TECHNIQUE_LABEL: Dict[str, int] = {
    # 1 discovery
    **{t: 1 for t in ("T1012", "T1016", "T1018", "T1033", "T1046", "T1049",
                      "T1057", "T1069", "T1082", "T1087", "T1135", "T1201",
                      "T1217", "T1482", "T1518", "T1526", "T1007", "T1083",
                      "T1124", "T1615")},
    # 2 credential access
    **{t: 2 for t in ("T1003", "T1040", "T1110", "T1187", "T1212", "T1528",
                      "T1552", "T1555", "T1556", "T1558", "T1621", "T1649",
                      "T1056", "T1557")},
    # 3 lateral movement
    **{t: 3 for t in ("T1021", "T1210", "T1550", "T1563", "T1570", "T1534")},
    # 4 privilege escalation
    **{t: 4 for t in ("T1068", "T1134", "T1484", "T1548", "T1078")},
    # 5 execution / command-and-control
    **{t: 5 for t in ("T1047", "T1053", "T1059", "T1129", "T1203", "T1204",
                      "T1569", "T1001", "T1071", "T1090", "T1105",
                      "T1219", "T1572")},
    # 8 persistence (split from 5 in M2; T1053 scheduled task stays execution)
    **{t: 8 for t in ("T1037", "T1098", "T1133", "T1136", "T1137",
                      "T1176", "T1197", "T1505", "T1543", "T1546", "T1547",
                      "T1542", "T1574", "T1128")},
    # 6 defense evasion
    **{t: 6 for t in ("T1006", "T1014", "T1027", "T1036", "T1055", "T1070",
                      "T1112", "T1127", "T1140", "T1202", "T1207", "T1216",
                      "T1218", "T1220", "T1222", "T1497", "T1553", "T1562",
                      "T1564", "T1620")},
    # 7 collection / exfiltration / impact
    **{t: 7 for t in ("T1005", "T1074", "T1114", "T1119", "T1125", "T1185",
                      "T1560", "T1011", "T1020", "T1022", "T1030", "T1048",
                      "T1537", "T1567", "T1485", "T1486", "T1490", "T1491",
                      "T1531", "T1561")},
}


@dataclass
class Session:
    session_id: str      # unique, used as the group for splitting
    dataset: str         # "mordor" | "evtx" | "attack_data" | "benign"
    label: int
    events: Optional[pd.DataFrame] = None  # raw records (RAW_FIELDS subset)
    # Long recordings are cut into time windows; curated snippets (EVTX
    # samples: median 5 events) are used whole.
    windowed: bool = True
    files: Optional[List[Path]] = None      # attack_data: parsed lazily
    technique: str = ""

    def load(self, max_events: int) -> pd.DataFrame:
        if self.events is None and self.files:
            self.events = read_xml_event_logs(self.files, max_events)
        return self.events if self.events is not None else pd.DataFrame()


# ---------------------------------------------------------------------------
# Mordor
# ---------------------------------------------------------------------------

def _read_mordor_zip(zip_path: Path) -> Optional[pd.DataFrame]:
    keep = set(RAW_FIELDS)
    records = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        json_files = [n for n in zf.namelist() if n.endswith(".json")]
        if not json_files:
            return None  # network capture only
        for entry in json_files:
            with zf.open(entry) as raw:
                for line in io.TextIOWrapper(raw, encoding="utf-8", errors="replace"):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    records.append({k: v for k, v in obj.items() if k in keep})
    return pd.DataFrame(records) if records else None


def iter_mordor_sessions(mordor_root: Path, max_per_folder: Optional[int] = None
                         ) -> Iterator[Session]:
    for folder, label in MORDOR_FOLDER_LABEL.items():
        folder_dir = mordor_root / folder
        if not folder_dir.exists():
            LOGGER.warning("Mordor folder missing: %s", folder_dir)
            continue
        zips = sorted(folder_dir.rglob("*.zip"))
        used = 0
        for zp in zips:
            if max_per_folder is not None and used >= max_per_folder:
                break
            try:
                df = _read_mordor_zip(zp)
            except (zipfile.BadZipFile, OSError) as exc:
                LOGGER.warning("Skipping %s: %s", zp.name, exc)
                continue
            if df is None:
                continue
            used += 1
            yield Session(f"mordor/{folder}/{zp.stem}", "mordor", label, df)
        LOGGER.info("Mordor %-22s label=%d  sessions=%d", folder, label, used)


# ---------------------------------------------------------------------------
# EVTX-ATTACK-SAMPLES
# ---------------------------------------------------------------------------

def iter_evtx_sessions(csv_path: Path) -> Iterator[Session]:
    if not csv_path.exists():
        LOGGER.warning("EVTX CSV not found: %s", csv_path)
        return
    df = pd.read_csv(csv_path, low_memory=False)
    df = df.loc[:, ~df.columns.duplicated(keep="first")]
    df["_label"] = df["EVTX_Tactic"].map(EVTX_TACTIC_LABEL)
    unknown = df["_label"].isna().sum()
    if unknown:
        LOGGER.warning("EVTX: %d rows with unmapped tactic dropped", unknown)
    df = df.dropna(subset=["_label"])
    cols = [c for c in RAW_FIELDS if c in df.columns]
    n = 0
    for (fname, label), grp in df.groupby(["EVTX_FileName", "_label"], sort=True):
        n += 1
        yield Session(f"evtx/{fname}", "evtx", int(label),
                      grp[cols].reset_index(drop=True), windowed=False)
    LOGGER.info("EVTX sessions: %d", n)


# ---------------------------------------------------------------------------
# Optional real benign logs
# ---------------------------------------------------------------------------

def iter_benign_sessions(benign_dir: Optional[Path]) -> Iterator[Session]:
    if benign_dir is None:
        return
    benign_dir = Path(benign_dir)
    if not benign_dir.exists():
        LOGGER.warning("Benign folder not found: %s", benign_dir)
        return
    for path in sorted(benign_dir.rglob("*")):
        if path.suffix.lower() == ".csv":
            df = pd.read_csv(path, low_memory=False)
        elif path.suffix.lower() in (".json", ".jsonl"):
            df = pd.read_json(path, lines=True)
        else:
            continue
        yield Session(f"benign/{path.stem}", "benign", 0, df)


# ---------------------------------------------------------------------------
# Splunk attack_data (XmlWinEventLog, one <Event> per line)
# ---------------------------------------------------------------------------

_XML_EVENT_ID = re.compile(r"<EventID[^>]*>(\d+)</EventID>")
_XML_TIME = re.compile(r"SystemTime=['\"]([^'\"]+)")
_XML_CHANNEL = re.compile(r"<Channel>([^<]*)</Channel>")
_XML_COMPUTER = re.compile(r"<Computer>([^<]*)</Computer>")
_XML_DATA = re.compile(r"<Data Name=['\"]([^'\"]+)['\"]>([^<]*)</Data>")


def parse_xml_event(text: str, keep: set) -> Optional[dict]:
    m_id = _XML_EVENT_ID.search(text)
    m_t = _XML_TIME.search(text)
    if not m_id or not m_t:
        return None
    row = {"EventID": int(m_id.group(1)), "@timestamp": m_t.group(1)}
    m = _XML_CHANNEL.search(text)
    if m:
        row["Channel"] = m.group(1)
    m = _XML_COMPUTER.search(text)
    if m:
        row["Hostname"] = m.group(1)
    for name, value in _XML_DATA.findall(text):
        if name in keep and value:
            row[name] = html.unescape(value)
    return row


def read_xml_event_logs(paths: List[Path], max_events: int) -> pd.DataFrame:
    """Stream-parse XmlWinEventLog files; at most `max_events` per session
    (a handful of multi-hundred-MB background captures are truncated)."""
    keep = set(RAW_FIELDS)
    rows: List[dict] = []
    per_file = max(max_events // max(len(paths), 1), 1)
    for path in paths:
        n = 0
        buf = []
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                buf.append(line)
                if "</Event>" not in line:
                    continue
                row = parse_xml_event("".join(buf), keep)
                buf = []
                if row:
                    rows.append(row)
                    n += 1
                    if n >= per_file:
                        break
    return pd.DataFrame(rows)


def iter_attack_data_sessions(root: Path) -> Iterator[Session]:
    """One session per scenario .yml whose datasets include Windows event
    logs; label from the first mapped MITRE technique."""
    import yaml

    if not root.exists():
        LOGGER.warning("attack_data folder not found: %s", root)
        return
    n, skipped = 0, 0
    for yml in sorted(root.rglob("*.yml")):
        try:
            meta = yaml.safe_load(yml.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(meta, dict):
            continue
        label, technique = None, ""
        for t in meta.get("mitre_technique") or []:
            parent = str(t).split(".")[0].strip()
            if parent in TECHNIQUE_LABEL:
                label, technique = TECHNIQUE_LABEL[parent], str(t)
                break
        if label is None:
            skipped += 1
            continue
        files = []
        for ds in meta.get("datasets") or []:
            src = f"{ds.get('sourcetype', '')} {ds.get('source', '')}"
            if "WinEventLog" not in src:
                continue
            path = yml.parent / Path(str(ds.get("path", ""))).name
            if path.exists() and path.stat().st_size > 200:
                with open(path, "rb") as fh:
                    if fh.read(64).lstrip().startswith(b"<Event"):
                        files.append(path)
        if not files:
            continue
        n += 1
        rel = yml.relative_to(root).with_suffix("").as_posix()
        yield Session(f"attack_data/{rel}", "attack_data", label,
                      files=files, technique=technique)
    LOGGER.info("attack_data sessions: %d (unmapped technique skipped: %d)", n, skipped)


# ---------------------------------------------------------------------------
# EVTX-to-MITRE-Attack (mdecrevoisier): AD-focused .evtx snippets,
# folder layout  TAxxxx-<Tactic>/Txxxx-<Technique>/<sample>.evtx
# ---------------------------------------------------------------------------

_MITRE_TACTIC_LABEL = {**EVTX_TACTIC_LABEL, "Collection": 7, "Impact": 7}


def _evtx_xml_records(path: Path) -> Iterator[str]:
    """XML text of every record. Uses pyevtx-rs (`evtx`) when installed,
    otherwise python-evtx (`Evtx`, pinned in requirements/ml.txt)."""
    try:
        from evtx import PyEvtxParser
    except ImportError:
        from Evtx.Evtx import Evtx

        with Evtx(str(path)) as log:
            for record in log.records():
                try:
                    yield record.xml()
                except Exception:  # one damaged record must not drop the file
                    continue
        return
    for rec in PyEvtxParser(str(path)).records():
        yield rec["data"]


def read_evtx_file(path: Path, max_events: int = 250_000) -> pd.DataFrame:
    """Parse a raw .evtx file into the RAW_FIELDS columns."""
    keep = set(RAW_FIELDS)
    rows = []
    for text in _evtx_xml_records(path):
        row = parse_xml_event(text, keep)
        if row is not None:
            rows.append(row)
            if len(rows) >= max_events:
                break
    return pd.DataFrame(rows)


def iter_evtx_mitre_sessions(root: Optional[Path]) -> Iterator[Session]:
    """One session per .evtx sample, label from the tactic folder. Samples
    outside the TAxxxx folders (antivirus alerts, full multi-tactic APT
    chains) and initial-access samples are skipped."""
    if root is None:
        return
    if not root.exists():
        LOGGER.warning("EVTX-to-MITRE-Attack not found: %s", root)
        return
    n = skipped = 0
    for tactic_dir in sorted(root.glob("TA*-*")):
        label = _MITRE_TACTIC_LABEL.get(tactic_dir.name.split("-", 1)[1].strip().title()
                                        .replace(" And ", " and "))
        if label is None:
            skipped += sum(1 for _ in tactic_dir.rglob("*.evtx"))
            continue
        for path in sorted(tactic_dir.rglob("*.evtx")):
            try:
                events = read_evtx_file(path)
            except Exception as exc:  # corrupt sample
                LOGGER.warning("EVTX-to-MITRE: cannot read %s (%s)", path.name, exc)
                continue
            if events.empty:
                continue
            technique_dir = path.parent.name if path.parent != tactic_dir else ""
            n += 1
            yield Session(f"evtx_mitre/{path.relative_to(root).as_posix()}", "evtx_mitre",
                          int(label), events, windowed=False,
                          technique=technique_dir.split("-", 1)[0].split(".")[0])
    LOGGER.info("EVTX-to-MITRE sessions: %d (skipped, no class: %d)", n, skipped)


def iter_all_sessions(
    mordor_root: Path,
    evtx_csv: Path,
    benign_dir: Optional[Path] = None,
    max_mordor_per_folder: Optional[int] = None,
    attack_data_root: Optional[Path] = None,
    evtx_mitre_root: Optional[Path] = None,
) -> Iterator[Session]:
    yield from iter_mordor_sessions(mordor_root, max_mordor_per_folder)
    yield from iter_evtx_sessions(evtx_csv)
    yield from iter_evtx_mitre_sessions(evtx_mitre_root)
    if attack_data_root is not None:
        yield from iter_attack_data_sessions(attack_data_root)
    yield from iter_benign_sessions(benign_dir)
