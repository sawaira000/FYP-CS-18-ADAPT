"""GeneratedArtefact and Alert: valid and invalid cases, safety rules."""

from __future__ import annotations

import pytest
from conftest import assert_invalid
from pydantic import ValidationError

from adapt_core import Alert, GeneratedArtefact, is_reserved_domain
from adapt_core.artefact import sha256_text

GEN = {"model": "llama3:8b-instruct-q4_K_M", "prompt_template": "finance_memo_v1"}


@pytest.fixture
def doc_data():
    return {
        "kind": "document",
        "name": "Q4_budget_review.docx",
        "content": "  Budget memo\n",
        "target_decoy": "fs-01",
        "generator": GEN,
    }


@pytest.fixture
def cred_data():
    return {
        "kind": "credential",
        "name": "svc_sql_backup",
        "content": "svc_sql_backup:Winter2026!",
        "target_decoy": "dc-01",
        "generator": {"model": "template"},
        "credential": {"username": "svc_sql_backup", "secret": "Winter2026!", "domain": "corp.induslogistics.lab"},
    }


# ----------------------------------------------------------------- GeneratedArtefact


def test_document_valid_and_hash(doc_data):
    a = GeneratedArtefact(**doc_data)
    assert a.content == "  Budget memo\n"  # not stripped
    assert a.content_sha256 == sha256_text("  Budget memo\n")
    assert a.synthetic is True and a.honeytoken_marker.startswith("ht-")


def test_credential_valid(cred_data):
    a = GeneratedArtefact(**cred_data)
    assert a.credential.domain == "corp.induslogistics.lab"


def test_domain_normalised_to_lowercase(cred_data):
    cred = {**cred_data["credential"], "domain": "CORP.InDus.LAB"}
    assert GeneratedArtefact(**{**cred_data, "credential": cred}).credential.domain == "corp.indus.lab"


def test_synthetic_must_be_true(doc_data):
    assert_invalid(GeneratedArtefact, {**doc_data, "synthetic": False}, field="synthetic")


@pytest.mark.parametrize("domain", ["corp.example.com", "namal.edu.pk", "lab", "evil.lab.com", "-bad-.lab", ""])
def test_real_domain_rejected(cred_data, domain):
    cred = {**cred_data["credential"], "domain": domain}
    assert_invalid(GeneratedArtefact, {**cred_data, "credential": cred}, field="credential.domain")


@pytest.mark.parametrize(
    "domain,ok",
    [
        ("corp.adapt.lab", True),
        ("a.local", True),
        ("x.test", True),
        ("corp.example", True),
        ("google.com", False),
        ("x.lab.pk", False),
    ],
)
def test_is_reserved_domain(domain, ok):
    assert is_reserved_domain(domain) is ok


def test_hash_mismatch_rejected(doc_data):
    assert_invalid(GeneratedArtefact, {**doc_data, "content_sha256": "0" * 64}, contains="content_sha256")
    assert_invalid(GeneratedArtefact, {**doc_data, "content_sha256": "xyz"}, field="content_sha256")


def test_credential_kind_requires_credential(cred_data):
    data = dict(cred_data)
    data.pop("credential")
    assert_invalid(GeneratedArtefact, data, contains="requires the credential")


def test_credential_only_for_credential_kind(doc_data, cred_data):
    assert_invalid(GeneratedArtefact, {**doc_data, "credential": cred_data["credential"]}, contains="only allowed")


@pytest.mark.parametrize("name", ["../etc/passwd", "a/b.txt", "a\\b.txt", "..", ".", ""])
def test_name_must_not_be_path(doc_data, name):
    assert_invalid(GeneratedArtefact, {**doc_data, "name": name}, field="name")


def test_content_too_large(doc_data):
    assert_invalid(GeneratedArtefact, {**doc_data, "content": "x" * 200_001}, field="content")


def test_bad_marker_and_kind(doc_data):
    assert_invalid(GeneratedArtefact, {**doc_data, "honeytoken_marker": "short"}, field="honeytoken_marker")
    assert_invalid(GeneratedArtefact, {**doc_data, "kind": "malware"}, field="kind")


def test_artefact_immutable(doc_data):
    a = GeneratedArtefact(**doc_data)
    with pytest.raises(ValidationError):
        a.content = "changed"


# ----------------------------------------------------------------- Alert


@pytest.fixture
def alert_data(sid):
    return {
        "alert_type": "high_risk",
        "severity": "high",
        "title": "High risk session",
        "message": "Kerberoasting against DC01",
        "session_id": sid,
    }


def test_alert_valid_and_acknowledge(alert_data):
    a = Alert(**alert_data)
    a.acknowledged = True
    assert a.acknowledged


def test_honeytoken_alert_severity(alert_data):
    Alert(**{**alert_data, "alert_type": "honeytoken_used", "severity": "critical"})
    assert_invalid(
        Alert, {**alert_data, "alert_type": "honeytoken_used", "severity": "medium"}, contains="honeytoken_used"
    )


def test_alert_invalid(alert_data):
    assert_invalid(Alert, {**alert_data, "severity": "urgent"}, field="severity")
    assert_invalid(Alert, {**alert_data, "alert_type": "virus"}, field="alert_type")
    assert_invalid(Alert, {**alert_data, "title": "t" * 201}, field="title")
    assert_invalid(Alert, {**alert_data, "message": ""}, field="message")
    assert_invalid(Alert, {**alert_data, "session_id": "not-a-uuid"}, field="session_id")
