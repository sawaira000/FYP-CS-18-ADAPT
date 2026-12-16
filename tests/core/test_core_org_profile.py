"""OrgProfile: the example file validates; broken profiles are rejected."""

from __future__ import annotations

import copy

import pytest
import yaml
from conftest import REPO_ROOT, assert_invalid

from adapt_core import AssetType, OrgProfile, load_org_profile

EXAMPLE = REPO_ROOT / "config" / "org_profile.example.yaml"


@pytest.fixture
def profile_data():
    return yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))


def test_example_file_is_valid():
    p = load_org_profile(EXAMPLE)
    assert p.domain.endswith(".lab")
    assert {d.code for d in p.departments} >= {"FIN", "IT"}
    assert AssetType.DOMAIN_CONTROLLER in p.asset_types
    assert p.naming.host_format.format(dept="FIN", type="WS", nn=7) == "FIN-WS-07"


def test_defaults_applied(profile_data):
    data = {k: v for k, v in profile_data.items() if k not in ("naming", "honeytokens", "decoys")}
    p = OrgProfile(**data)
    assert p.naming.service_account_prefix == "svc_" and p.honeytokens.fake_users == 25 and p.decoys == []


def test_real_domain_rejected(profile_data):
    assert_invalid(OrgProfile, {**profile_data, "domain": "induslogistics.com.pk"}, field="domain")


def test_netbios_name(profile_data):
    assert_invalid(OrgProfile, {**profile_data, "netbios_name": "corp"}, field="netbios_name")
    assert_invalid(OrgProfile, {**profile_data, "netbios_name": "A" * 16}, field="netbios_name")


def test_departments(profile_data):
    assert_invalid(OrgProfile, {**profile_data, "departments": []}, field="departments")
    bad = copy.deepcopy(profile_data)
    bad["departments"].append({"name": "Finance 2", "code": "FIN", "headcount": 3})
    assert_invalid(OrgProfile, bad, contains="duplicate department code")
    bad = copy.deepcopy(profile_data)
    bad["departments"][0]["code"] = "fin"
    assert_invalid(OrgProfile, bad, field="departments.0.code")
    bad["departments"][0]["code"] = "FIN"
    bad["departments"][0]["headcount"] = 0
    assert_invalid(OrgProfile, bad, field="departments.0.headcount")


@pytest.mark.parametrize(
    "fmt,msg",
    [
        ("{first}.{surname}", "unknown placeholder"),
        ("plainname", "at least one"),
        ("{first.__class__}", "unknown placeholder"),
        ("{first", "not a valid"),
    ],
)
def test_user_format(profile_data, fmt, msg):
    bad = copy.deepcopy(profile_data)
    bad["naming"]["user_format"] = fmt
    assert_invalid(OrgProfile, bad, field="naming.user_format", contains=msg)


def test_host_format(profile_data):
    bad = copy.deepcopy(profile_data)
    bad["naming"]["host_format"] = "{dept}-{nn:zz}"
    assert_invalid(OrgProfile, bad, field="naming.host_format", contains="cannot be formatted")


def test_service_prefix(profile_data):
    bad = copy.deepcopy(profile_data)
    bad["naming"]["service_account_prefix"] = "SVC-"
    assert_invalid(OrgProfile, bad, field="naming.service_account_prefix")


def test_decoys(profile_data):
    bad = copy.deepcopy(profile_data)
    bad["decoys"].append(copy.deepcopy(bad["decoys"][0]))
    assert_invalid(OrgProfile, bad, contains="duplicate decoy_id")

    bad = copy.deepcopy(profile_data)
    bad["decoys"][1]["hostname"] = "dc01"  # same as DC01, case-insensitive
    assert_invalid(OrgProfile, bad, contains="duplicate decoy hostname")

    bad = copy.deepcopy(profile_data)
    bad["decoys"][0]["hostname"] = "A-VERY-LONG-HOSTNAME"
    assert_invalid(OrgProfile, bad, field="decoys.0.hostname")

    bad = copy.deepcopy(profile_data)
    bad["decoys"][0]["services"][0]["port"] = 0
    assert_invalid(OrgProfile, bad, field="decoys.0.services.0.port")

    bad = copy.deepcopy(profile_data)
    bad["asset_types"] = ["domain_controller"]
    assert_invalid(OrgProfile, bad, contains="not listed in asset_types")


def test_asset_types(profile_data):
    assert_invalid(OrgProfile, {**profile_data, "asset_types": ["mainframe"]}, field="asset_types")
    assert_invalid(
        OrgProfile,
        {**profile_data, "asset_types": ["database", "database"], "decoys": []},
        contains="duplicate asset type",
    )


def test_honeytoken_limits(profile_data):
    bad = copy.deepcopy(profile_data)
    bad["honeytokens"]["fake_users"] = 10_000
    assert_invalid(OrgProfile, bad, field="honeytokens.fake_users")


def test_load_rejects_non_mapping(tmp_path):
    f = tmp_path / "p.yaml"
    f.write_text("- just\n- a list\n", encoding="utf-8")
    with pytest.raises(ValueError, match="mapping"):
        load_org_profile(f)
