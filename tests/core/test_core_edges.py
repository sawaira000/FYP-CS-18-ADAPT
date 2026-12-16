"""Edge cases found by the coverage report (lines the main tests did not reach)."""

from __future__ import annotations

import io
import json
import logging

import pytest
from conftest import T0

from adapt_core import CanonicalEvent
from adapt_core.config import load_config
from adapt_core.integrity import IntegrityError, verify_file, write_manifest
from adapt_core.logs import get_logger, setup_logging
from adapt_core.mapping import flag_honeytokens


def test_env_value_that_is_not_valid_yaml_stays_a_string(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("api:\n  token_hint: none\n", encoding="utf-8")
    cfg = load_config(f, env={"ADAPT_API_TOKEN_HINT": "a: b: c"})  # YAML parse error -> raw string
    assert cfg["api"]["token_hint"] == "a: b: c"


def test_env_value_structured_stays_string(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("cors: x\n", encoding="utf-8")
    cfg = load_config(f, env={"ADAPT_CORS": "[a, b]"})
    assert cfg["cors"] == "[a, b]"


def test_manifest_ignores_directories_matching_pattern(tmp_path):
    d = tmp_path / "models"
    (d / "weird.pkl").mkdir(parents=True)  # a folder named like a model file
    (d / "real.pkl").write_bytes(b"x")
    files = json.loads(write_manifest(d).read_text(encoding="utf-8"))["files"]
    assert list(files) == ["real.pkl"]


def test_verify_with_explicit_manifest_elsewhere(tmp_path):
    a = tmp_path / "a"
    b = tmp_path / "b"
    a.mkdir()
    b.mkdir()
    (a / "m.pkl").write_bytes(b"x")
    manifest = write_manifest(a)
    (b / "m.pkl").write_bytes(b"x")
    assert verify_file(a / "m.pkl", manifest)
    with pytest.raises(IntegrityError, match="not inside the manifest folder"):
        verify_file(b / "m.pkl", manifest)


def test_json_logging_includes_exception():
    buf = io.StringIO()
    setup_logging(logging.INFO, json_format=True, stream=buf)  # int level path
    log = get_logger("adapt.edge")
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        log.exception("failed")
    rec = json.loads(buf.getvalue().strip().splitlines()[-1])
    assert rec["message"] == "failed" and "RuntimeError: boom" in rec["exc"]
    assert logging.getLogger().level == logging.INFO


def test_flag_honeytokens_already_flagged_is_unchanged():
    ev = CanonicalEvent(
        ts=T0,
        source="honeytoken",
        host="FS-DECOY-01",
        event_type="honeytoken_use",
        outcome="success",
        is_honeytoken=True,
    )
    assert flag_honeytokens(ev, accounts=["x"]) is ev
