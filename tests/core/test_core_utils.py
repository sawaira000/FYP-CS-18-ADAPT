"""Config loader, logging setup and model-integrity checker."""

from __future__ import annotations

import io
import json
import logging

import pytest
from pydantic import BaseModel, ConfigDict, ValidationError

from adapt_core.config import load_config, read_env_file
from adapt_core.integrity import MANIFEST_NAME, IntegrityError, sha256_file, verify_file, write_manifest
from adapt_core.logs import setup_logging

YAML = """
log_level: INFO
api:
  host: 127.0.0.1
  port: 8000
  debug: false
model:
  path: models/lgbm_adapt.pkl
"""


class Api(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host: str
    port: int
    debug: bool


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    log_level: str
    api: Api
    model: dict


@pytest.fixture
def cfg_file(tmp_path):
    f = tmp_path / "config.yaml"
    f.write_text(YAML, encoding="utf-8")
    return f


# ----------------------------------------------------------------- config


def test_load_yaml_only(cfg_file):
    cfg = load_config(cfg_file, env={})
    assert cfg["api"]["port"] == 8000 and cfg["log_level"] == "INFO"


def test_env_overrides_with_types(cfg_file):
    env = {
        "ADAPT_API_PORT": "8001",
        "ADAPT_API__DEBUG": "true",
        "ADAPT_LOG_LEVEL": "DEBUG",
        "ADAPT_UNRELATED": "x",
        "OTHER_API_PORT": "1",
    }
    cfg = load_config(cfg_file, env=env)
    assert cfg["api"]["port"] == 8001 and cfg["api"]["debug"] is True and cfg["log_level"] == "DEBUG"
    assert "unrelated" not in cfg


def test_env_file_lower_priority(cfg_file, tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        '# comment\nADAPT_API_PORT=9000\nexport ADAPT_API_HOST="0.0.0.0"\nnot a valid line\n', encoding="utf-8"
    )
    cfg = load_config(cfg_file, env={"ADAPT_API_PORT": "8100"}, env_file=env_file)
    assert cfg["api"]["port"] == 8100  # real environment wins
    assert cfg["api"]["host"] == "0.0.0.0"  # .env fills the gap


def test_read_env_file_missing(tmp_path):
    assert read_env_file(tmp_path / "nope.env") == {}


def test_validate_with_model(cfg_file):
    s = load_config(cfg_file, model=Settings, env={"ADAPT_API_PORT": "8002"})
    assert isinstance(s, Settings) and s.api.port == 8002


def test_validate_with_model_bad_value(cfg_file):
    with pytest.raises(ValidationError) as info:
        load_config(cfg_file, model=Settings, env={"ADAPT_API_PORT": "eighty"})
    assert "api" in str(info.value) and "port" in str(info.value)


def test_config_top_level_must_be_mapping(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("- a\n", encoding="utf-8")
    with pytest.raises(ValueError, match="mapping"):
        load_config(f, env={})


def test_empty_and_no_file(tmp_path):
    f = tmp_path / "empty.yaml"
    f.write_text("", encoding="utf-8")
    assert load_config(f, env={}) == {}
    assert load_config(None, env={}) == {}


# ----------------------------------------------------------------- logging


def test_text_logging():
    buf = io.StringIO()
    setup_logging("DEBUG", stream=buf)
    logging.getLogger("adapt.test").info("hello %s", "world")
    assert "INFO" in buf.getvalue() and "adapt.test: hello world" in buf.getvalue()


def test_json_logging_and_idempotent():
    buf = io.StringIO()
    setup_logging("INFO", stream=io.StringIO())
    setup_logging("INFO", json_format=True, stream=buf)  # replaces the previous adapt_core handler
    ours = [h for h in logging.getLogger().handlers if h.get_name() == "adapt_core"]
    assert len(ours) == 1
    logging.getLogger("adapt.json").warning("careful")
    rec = json.loads(buf.getvalue().strip().splitlines()[-1])
    assert rec["level"] == "WARNING" and rec["logger"] == "adapt.json" and rec["message"] == "careful"


def test_log_level_from_env(monkeypatch):
    monkeypatch.setenv("ADAPT_LOG_LEVEL", "warning")
    setup_logging(stream=io.StringIO())
    assert logging.getLogger().level == logging.WARNING


def test_bad_log_level():
    with pytest.raises(ValueError):
        setup_logging("LOUD", stream=io.StringIO())


# ----------------------------------------------------------------- integrity


@pytest.fixture
def model_dir(tmp_path):
    d = tmp_path / "models"
    (d / "metadata").mkdir(parents=True)
    (d / "lgbm_adapt.pkl").write_bytes(b"model-bytes")
    (d / "adapt_ppo_run.zip").write_bytes(b"zip-bytes")
    (d / "metadata" / "nested.pkl").write_bytes(b"nested")
    (d / "notes.txt").write_text("not hashed", encoding="utf-8")
    return d


def test_manifest_and_verify(model_dir):
    manifest = write_manifest(model_dir)
    assert manifest.name == MANIFEST_NAME
    files = json.loads(manifest.read_text(encoding="utf-8"))["files"]
    assert set(files) == {"lgbm_adapt.pkl", "adapt_ppo_run.zip", "metadata/nested.pkl"}
    assert verify_file(model_dir / "lgbm_adapt.pkl") == sha256_file(model_dir / "lgbm_adapt.pkl")
    assert verify_file(model_dir / "metadata" / "nested.pkl")  # finds manifest in a parent folder


def test_tampered_file_rejected(model_dir):
    write_manifest(model_dir)
    (model_dir / "lgbm_adapt.pkl").write_bytes(b"swapped-malicious-pickle")
    with pytest.raises(IntegrityError, match="hash mismatch"):
        verify_file(model_dir / "lgbm_adapt.pkl")


def test_unlisted_and_missing(model_dir, tmp_path):
    write_manifest(model_dir)
    (model_dir / "new_model.pkl").write_bytes(b"x")
    with pytest.raises(IntegrityError, match="not listed"):
        verify_file(model_dir / "new_model.pkl")
    with pytest.raises(IntegrityError, match="not found"):
        verify_file(model_dir / "gone.pkl")
    other = tmp_path / "elsewhere"
    other.mkdir()
    (other / "m.pkl").write_bytes(b"x")
    with pytest.raises(IntegrityError, match="no MANIFEST"):
        verify_file(other / "m.pkl")


def test_corrupt_manifest(model_dir):
    (model_dir / MANIFEST_NAME).write_text("{not json", encoding="utf-8")
    with pytest.raises(IntegrityError, match="unreadable"):
        verify_file(model_dir / "lgbm_adapt.pkl")


def test_manifest_requires_directory(tmp_path):
    with pytest.raises(NotADirectoryError):
        write_manifest(tmp_path / "missing")
