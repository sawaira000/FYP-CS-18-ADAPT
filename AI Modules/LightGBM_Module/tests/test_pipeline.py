"""Tests for the ADAPT LightGBM behavioural-analysis module.

Run from the module folder:   python -m pytest tests -q
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

MODULE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MODULE_ROOT))

import feature_engineering as fe  # noqa: E402

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def _events():
    return pd.DataFrame([
        {"@timestamp": "2020-01-01T00:00:00Z", "EventID": 1, "Channel": SYSMON,
         "Image": r"C:\Windows\System32\cmd.exe",
         "ParentImage": r"C:\Tools\powershell.exe",
         "CommandLine": 'net group "domain admins" /domain',
         "User": "THESHIRE\\pgustavo", "Hostname": "WORKSTATION5.theshire.local"},
        {"@timestamp": "2020-01-01T00:00:01Z", "EventID": 7, "Channel": SYSMON,
         "Image": "C:/Tools/b.exe", "ImageLoaded": r"C:\Windows\samlib.dll",
         "CommandLine": r"copy x \\dc01\admin$\y", "Hostname": "WORKSTATION5"},
        # mixed timestamp format (some Mordor zips only have TimeCreated)
        {"TimeCreated": "2020-01-01 00:00:02.5", "EventID": 10, "Channel": SYSMON,
         "SourceImage": r"C:\Tools\mimikatz.exe",
         "TargetImage": r"C:\Windows\system32\lsass.exe",
         "SourceUser": "NT AUTHORITY\\SYSTEM", "Hostname": "DC01"},
        {"@timestamp": "2020-01-01T00:00:03Z", "EventID": 4769, "Channel": "Security",
         "TicketEncryptionType": "0x17", "TargetUserName": "svc_sql",
         "Hostname": "DC01"},
    ])


def test_normalize_parses_all_timestamps_and_users():
    df = fe.normalize_events(_events())
    assert len(df) == 4
    users = set(df["user"].dropna())
    assert users == {"pgustavo", "svc_sql"}          # SYSTEM is filtered out
    assert set(df["host"]) == {"workstation5", "dc01"}


def test_tokens_are_binary_basenames():
    df = fe.normalize_events(_events())
    tokens = fe.event_tokens(df).tolist()
    assert tokens[0] == ("proc:cmd.exe parent:powershell.exe "
                         "cmd:admins cmd:domain cmd:group cmd:net")
    assert tokens[1] == "proc:b.exe dll:samlib.dll cmd:admin cmd:copy cmd:dc01"
    assert tokens[2] == "proc:mimikatz.exe target:lsass.exe"


def test_command_words_drop_dataset_artifacts():
    words = fe._command_words(r"C:\AtomicRedTeam\atomics\T1003\mimikatz.exe sekurlsa::logonpasswords")
    assert "cmd:mimikatz" in words and "cmd:sekurlsa" in words
    assert "atomic" not in words and "t1003" not in words


def test_indicators_detect_techniques():
    df = fe.normalize_events(_events())
    ind = fe.event_indicators(df)
    assert ind.loc[0, "kw_recon"] == 1
    assert ind.loc[1, "kw_lateral"] == 1          # \\host\admin$
    assert ind.loc[2, "kw_cred"] == 1             # mimikatz
    assert ind.loc[2, "lsass_access"] == 1
    assert ind.loc[3, "kerberos_rc4_ticket"] == 1


def test_session_features_and_windows():
    feats = fe.session_features(_events())
    assert feats["n_events"] == 4
    assert feats["n_hosts"] == 2
    assert feats["lsass_access"] == 1
    assert "proc:mimikatz.exe" in feats["tokens"]

    w = fe.window_features(_events(), window_seconds=60, min_events=1)
    assert len(w) == 1 and list(w.columns[:len(fe.BEHAVIOUR_FEATURES)]) == fe.BEHAVIOUR_FEATURES


def test_short_session_is_kept_as_one_window():
    w = fe.window_features(_events().iloc[:2], window_seconds=60, min_events=50)
    assert len(w) == 1


def test_ppo_observation_contract():
    feats = fe.session_features(_events())
    obs = fe.features_to_ppo_observation(
        feats, {"credential_access": 0.9}, risk_score=0.8,
        previous_action=5, exposed_decoys=2, monitoring_level=3)
    assert obs.shape == (12,) and obs.dtype == np.float32
    assert np.all((obs >= 0) & (obs <= 1))
    order = fe.PPO_FEATURE_ORDER
    assert obs[order.index("credential_access")] == pytest.approx(0.9)
    assert obs[order.index("detection")] == 1.0
    assert obs[order.index("previous_action")] == 1.0
    assert obs[order.index("deception_configuration")] == 0.5


def test_ppo_feature_order_matches_ppo_module():
    """The order must equal PPO_Module/environment/observation_builder.py."""
    builder = MODULE_ROOT.parent / "PPO_Module" / "environment" / "observation_builder.py"
    text = builder.read_text(encoding="utf-8")
    block = text.split("OBSERVATION_FEATURES = [", 1)[1].split("]", 1)[0]
    ppo_order = [s.strip().strip('",') for s in block.split("\n") if s.strip()]
    assert ppo_order == fe.PPO_FEATURE_ORDER


def test_predictor_end_to_end():
    from predict import ADAPTPredictor
    model = MODULE_ROOT / "models" / "lgbm_adapt.pkl"
    if not model.exists():
        pytest.skip("model not trained yet")
    result = ADAPTPredictor().predict_events(_events(), exposed_decoys=1)
    assert result["attack_phase_name"] in result["probabilities"]
    assert abs(sum(result["probabilities"].values()) - 1.0) < 1e-3
    assert 0.0 <= result["risk_score"] <= 1.0
    assert len(result["ppo_observation"]) == 12
