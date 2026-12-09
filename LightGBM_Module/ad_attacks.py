"""AD attack taxonomy for ADAPT's second LightGBM output.

The phase model answers "what stage is the attacker in". This module defines
the finer question "which Active Directory attack is this", the attacks an
AD deception environment has to recognise (proposal 4.4.2: AD enumeration,
password spraying, Kerberoasting, lateral movement, ...).

Training labels come from the MITRE technique id and the sample name of each
public session (session_id), never from the events themselves, so the model
still has to learn the behaviour from the logs.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional

AD_ATTACKS: Dict[str, str] = {
    "ad_enumeration":     "Domain / LDAP enumeration (BloodHound, net group, PowerView, trusts)",
    "kerberos_attack":    "Kerberoasting, AS-REP roasting, golden/silver ticket, pass-the-ticket",
    "password_guessing":  "Password spraying / brute force",
    "credential_dumping": "LSASS / SAM / NTDS dump, DCSync",
    "lateral_movement":   "PsExec, WMI, WinRM, DCOM, RDP, pass-the-hash",
    "domain_persistence": "DCShadow, SIDHistory, AdminSDHolder, GPO / account abuse",
    "other_activity":     "Endpoint activity that is not a specific AD attack",
}
# Public data has < 20 samples each of the finer Kerberos / PtH attacks, too
# few to learn separately, so they are merged into the families above.
_MERGE = {"kerberos_roasting": "kerberos_attack", "ticket_forgery": "kerberos_attack",
          "pass_the_hash": "lateral_movement", "remote_execution": "lateral_movement"}
AD_ATTACK_NAMES: List[str] = list(AD_ATTACKS)

# Name keywords first (more specific than the technique id), then technique.
_NAME_RULES = [
    ("kerberos_roasting",  r"kerberoast|asrep|as-rep|as_rep|roast|getuserspns|rubeus_?roast|spn_?request"),
    ("ticket_forgery",     r"golden|silver|pass.?the.?ticket|\bptt\b|_ptt|ticket_?(?:inject|import)|\btgt_?forg"),
    ("pass_the_hash",      r"pass.?the.?hash|(?<!python)_pth_|overpass|seclogo|sekurlsa_?pth"),
    ("password_guessing",  r"brut|spray|kerbrute|password_?guess|failed_?logon"),
    ("credential_dumping", r"dcsync|lsass|ntds|secretsdump|mimikatz|sekurlsa|procdump|\bsam\b|_sam_|"
                           r"hive|lsa_?secret|credential_?dump|comsvcs|nanodump|dpapi|ifm"),
    ("domain_persistence", r"dcshadow|sidhistory|sid_?history|adminsdholder|\bgpo\b|_gpo|"
                           r"group_?policy|dsrm|skeleton|acl_?abuse|dacl|account_?manip"),
    ("remote_execution",   r"psexec|wmiexec|smbexec|atexec|dcomexec|winrm|\bwmi\b|_wmi|dcom|"
                           r"\brdp\b|_rdp|remote_?service|lateral|scshell|service_?creat"),
    ("ad_enumeration",     r"bloodhound|sharphound|ldap|powerview|adfind|getdomain|net_?group|"
                           r"net_?user|domain_?(?:admin|user|group|trust)|enum|nltest|adrecon|"
                           r"seatbelt|recon"),
]
_NAME_RULES = [(label, re.compile(rx)) for label, rx in _NAME_RULES]

_TECHNIQUE_RULES = {
    "T1558.003": "kerberos_roasting", "T1558.004": "kerberos_roasting",
    "T1558.001": "ticket_forgery", "T1558.002": "ticket_forgery", "T1550.003": "ticket_forgery",
    "T1558": "ticket_forgery",
    "T1550.002": "pass_the_hash",
    "T1110": "password_guessing",
    "T1003": "credential_dumping", "T1555": "credential_dumping", "T1552": "credential_dumping",
    "T1207": "domain_persistence", "T1134.005": "domain_persistence", "T1484": "domain_persistence",
    "T1098": "domain_persistence", "T1136": "domain_persistence",
    "T1021": "remote_execution", "T1570": "remote_execution", "T1569": "remote_execution",
    "T1047": "remote_execution",
    "T1087": "ad_enumeration", "T1069": "ad_enumeration", "T1482": "ad_enumeration",
    "T1018": "ad_enumeration", "T1201": "ad_enumeration", "T1615": "ad_enumeration",
    "T1135": "ad_enumeration",
}
_TECHNIQUE_RE = re.compile(r"[tT](\d{4})(?:[._](\d{3}))?")


def ad_attack_of(session_id: str) -> str:
    """AD attack family of a public sample, from its name / technique id."""
    label = _raw_attack(session_id)
    return _MERGE.get(label, label)


def _raw_attack(session_id: str) -> str:
    name = session_id.lower().replace(" ", "_").replace("-", "_")
    for label, rx in _NAME_RULES:
        if rx.search(name):
            return label
    for m in _TECHNIQUE_RE.finditer(session_id):
        full = f"T{m.group(1)}.{m.group(2)}" if m.group(2) else None
        if full and full in _TECHNIQUE_RULES:
            return _TECHNIQUE_RULES[full]
        if f"T{m.group(1)}" in _TECHNIQUE_RULES:
            return _TECHNIQUE_RULES[f"T{m.group(1)}"]
    return "other_activity"


def describe(label: Optional[str]) -> str:
    return AD_ATTACKS.get(label or "", "")
