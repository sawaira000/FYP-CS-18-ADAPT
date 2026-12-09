"""AD attack taxonomy: labels derived from public sample names / technique ids."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ad_attacks import AD_ATTACK_NAMES, ad_attack_of, describe  # noqa: E402


def test_examples():
    cases = {
        "attack_data/T1558.003/rubeus/rubeus": "kerberos_attack",
        "evtx_mitre/TA0006-Credential Access/T1558-Steal or Forge Kerberos Tickets/ID4768-Kerberos AS-REP Roasting.evtx": "kerberos_attack",
        "evtx/LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx": "lateral_movement",
        "mordor/lateral_movement/covenant_psexec": "lateral_movement",
        "evtx_mitre/TA0006-Credential Access/T1003-Credential dumping/ID4662-DCsync attack using Mimikatz.evtx": "credential_dumping",
        "evtx_mitre/TA0006-Credential Access/T1110.xxx-Brut force/ID4771-Kerberos brutforce with valid user.evtx": "password_guessing",
        "mordor/discovery/covenant_getdomaingroup_ldap_searchrequest_domain_admins": "ad_enumeration",
        "evtx/persistence_security_dcshadow_4742.evtx": "domain_persistence",
        # "pth" inside python_pth_file is NOT pass-the-hash
        "attack_data/T1546/python_pth_file_creation/python_pth_file_creation": "other_activity",
    }
    for session_id, expected in cases.items():
        assert ad_attack_of(session_id) == expected, session_id


def test_every_label_is_described():
    for name in AD_ATTACK_NAMES:
        assert describe(name)
