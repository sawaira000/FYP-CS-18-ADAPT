"""Randomised property tests (fixed seeds, so every run is reproducible).

Each test generates many random inputs and checks a rule that must hold for all of them:
valid data always round-trips, LightGBM-style rounded output is always accepted, broken data is
always rejected, and the log parsers never crash on garbage. Uses only the standard ``random``
module (no extra dependency).
"""

from __future__ import annotations

import json
import math
import random
import string
import uuid
from datetime import timedelta, timezone

import pytest
from conftest import T0
from pydantic import ValidationError

from adapt_core import (
    OBSERVATION_SIZE,
    RESERVED_DOMAIN_SUFFIXES,
    AttackPhase,
    CanonicalEvent,
    Classification,
    DeceptionAction,
    DeceptionDecision,
    EventType,
    GeneratedArtefact,
    LogSource,
    Outcome,
    is_reserved_domain,
)
from adapt_core.config import load_config
from adapt_core.integrity import IntegrityError, verify_file, write_manifest
from adapt_core.mapping import (
    MappedEvent,
    map_db_line,
    map_samba_auth,
    map_samba_full_audit,
    map_ssh_line,
    map_web_access_line,
    map_windows_event,
)

N = 300  # cases per property
SEEDS = [1, 2, 3]
ADAPT5 = ["discovery", "credential_access", "lateral_movement", "privilege_escalation", "post_exploitation"]
# Same weights as LightGBM_Module/config/lgbm_config.yaml
RISK_WEIGHTS = {
    "discovery": 0.40,
    "credential_access": 0.85,
    "lateral_movement": 0.90,
    "privilege_escalation": 0.90,
    "post_exploitation": 0.80,
}


def _predict_py_risk_level(risk: float) -> str:
    """Copy of LightGBM_Module/predict.py::risk_level (computed on the UNROUNDED score)."""
    return "HIGH" if risk >= 0.6 else "MEDIUM" if risk >= 0.3 else "LOW"


def _rand_text(rng: random.Random, n_max: int, alphabet: str = string.printable) -> str:
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(1, n_max)))


def _rand_ip(rng: random.Random) -> str:
    if rng.random() < 0.8:
        return ".".join(str(rng.randint(0, 255)) for _ in range(4))
    return ":".join(f"{rng.randint(0, 0xFFFF):x}" for _ in range(8))


# ----------------------------------------------------------------- CanonicalEvent


@pytest.mark.parametrize("seed", SEEDS)
def test_random_valid_events_round_trip(seed):
    rng = random.Random(seed)
    for i in range(N):
        etype = rng.choice(list(EventType))
        data = {
            "ts": T0.astimezone(timezone(timedelta(hours=rng.randint(-12, 14))))
            + timedelta(seconds=rng.randint(0, 10**7)),
            "source": rng.choice(list(LogSource)).value,
            "host": _rand_text(rng, 40, string.ascii_letters + string.digits + "-"),
            "event_type": etype.value,
            "outcome": rng.choice(list(Outcome)).value,
            "is_honeytoken": etype is EventType.HONEYTOKEN_USE or rng.random() < 0.2,
        }
        if rng.random() < 0.7:
            data["src_ip"] = _rand_ip(rng)
        if rng.random() < 0.5:
            data["dst_port"] = rng.randint(1, 65535)
        if rng.random() < 0.5:
            data["command"] = _rand_text(rng, 300)
        if rng.random() < 0.5:
            data["attributes"] = {
                f"k{j}": rng.choice([True, rng.randint(-9, 9), rng.random(), "v"]) for j in range(rng.randint(0, 32))
            }
        ev = CanonicalEvent(**data)
        assert ev.ts.utcoffset() == timedelta(0), f"case {i}"
        assert CanonicalEvent.model_validate_json(ev.model_dump_json()) == ev, (
            f"case {i}: JSON round trip changed the event"
        )
        assert CanonicalEvent.model_validate(ev.model_dump(mode="json")) == ev, f"case {i}"


@pytest.mark.parametrize("seed", SEEDS)
def test_random_bad_field_always_rejected(seed):
    rng = random.Random(seed)
    base = {"ts": T0, "source": "ssh", "host": "OPS-SSH-01", "event_type": "auth_failure", "outcome": "failure"}
    breakers = [
        ("ts", lambda: T0.replace(tzinfo=None)),
        ("source", lambda: _rand_text(rng, 12, string.ascii_lowercase) + "_x"),
        ("event_type", lambda: _rand_text(rng, 12, string.ascii_lowercase) + "_x"),
        ("outcome", lambda: rng.choice(["ok", "fail", "", "SUCCESS"])),
        ("host", lambda: "h" * rng.randint(256, 400)),
        ("dst_port", lambda: rng.choice([0, -1, 65536, 10**6])),
        ("src_ip", lambda: f"{rng.randint(256, 999)}.0.0.1"),
        ("unknown_" + _rand_text(rng, 8, string.ascii_lowercase), lambda: 1),
    ]
    for i in range(N):
        field, make = rng.choice(breakers)
        with pytest.raises(ValidationError) as info:
            CanonicalEvent(**{**base, field: make()})
        locs = {str(e["loc"][0]) for e in info.value.errors()}
        assert field in locs, f"case {i}: error for {field!r} reported on {locs}"


# ----------------------------------------------------------------- Classification


def _lgbm_like(rng: random.Random) -> dict:
    """Mimic predict.py exactly: raw probabilities -> risk on unrounded values -> round to 4 decimals."""
    k = rng.choice([1, 2, 3, 4, 5])
    names = rng.sample(ADAPT5, k) if k < 5 else ADAPT5[:]
    raw = [rng.random() ** rng.choice([1, 3, 8]) + 1e-12 for _ in names]
    total = sum(raw)
    probs = {n: r / total for n, r in zip(names, raw, strict=True)}
    best = max(probs, key=probs.get)
    risk = sum(p * RISK_WEIGHTS[n] for n, p in probs.items())
    return {
        "attack_phase_name": best,
        "confidence": round(probs[best], 4),
        "risk_score": round(risk, 4),
        "risk_level": _predict_py_risk_level(risk),
        "probabilities": {n: round(p, 4) for n, p in probs.items()},
    }


@pytest.mark.parametrize("seed", SEEDS)
def test_lightgbm_style_output_always_accepted(seed):
    rng = random.Random(seed)
    for i in range(N * 3):
        res = _lgbm_like(rng)
        try:
            c = Classification.from_lightgbm(
                res, session_id=uuid.uuid4(), window_start=T0, window_end=T0 + timedelta(seconds=60)
            )
        except ValidationError as exc:
            pytest.fail(f"case {i}: valid predict.py-style output rejected: {res}\n{exc}")
        assert c.phase.value == res["attack_phase_name"]


@pytest.mark.parametrize("seed", SEEDS)
def test_wrong_phase_or_level_always_rejected(seed):
    rng = random.Random(seed)
    checked = 0
    for _ in range(N * 3):
        res = _lgbm_like(rng)
        probs = res["probabilities"]
        lower = [n for n in probs if probs[n] < max(probs.values()) - 0.002]
        if lower:  # claim a phase that is clearly not the most probable
            wrong = rng.choice(lower)
            bad = {**res, "attack_phase_name": wrong, "confidence": probs[wrong]}
            with pytest.raises(ValidationError, match="most probable"):
                Classification.from_lightgbm(
                    bad, session_id=uuid.uuid4(), window_start=T0, window_end=T0 + timedelta(seconds=60)
                )
            checked += 1
        score = res["risk_score"]
        far = {"LOW": score < 0.29, "MEDIUM": not (0.299 <= score <= 0.601), "HIGH": score < 0.59}
        wrong_levels = [lvl for lvl, is_far in far.items() if is_far]
        if wrong_levels:
            bad = {**res, "risk_level": rng.choice(wrong_levels)}
            if bad["risk_level"] == "LOW" and score < 0.3:
                continue
            with pytest.raises(ValidationError, match="risk_level"):
                Classification.from_lightgbm(
                    bad, session_id=uuid.uuid4(), window_start=T0, window_end=T0 + timedelta(seconds=60)
                )
            checked += 1
    assert checked > N


@pytest.mark.parametrize("seed", SEEDS)
def test_probabilities_not_summing_to_one_rejected(seed):
    rng = random.Random(seed)
    for _ in range(N):
        k = rng.randint(1, 5)
        vals = [rng.random() for _ in range(k)]
        total = sum(vals)
        if abs(total - 1.0) <= 0.011:
            continue
        probs = dict(zip(ADAPT5[:k], vals, strict=True))
        best = max(probs, key=probs.get)
        with pytest.raises(ValidationError, match="sum to 1"):
            Classification(
                session_id=uuid.uuid4(),
                window_start=T0,
                window_end=T0 + timedelta(seconds=60),
                phase=best,
                probabilities=probs,
                confidence=probs[best],
                risk_score=0.1,
                risk_level="LOW",
                model_version="t",
            )


# ----------------------------------------------------------------- DeceptionDecision


@pytest.mark.parametrize("seed", SEEDS)
def test_random_decisions(seed):
    rng = random.Random(seed)
    for _ in range(N):
        a = rng.randrange(len(DeceptionAction))
        obs = [rng.random() for _ in range(OBSERVATION_SIZE)]
        d = DeceptionDecision(
            session_id=uuid.uuid4(),
            action_id=a,
            action=DeceptionAction.from_id(a).value,
            policy_probability=rng.random(),
            observation=obs,
            model_version="m",
        )
        assert d.observation == obs and d.action.action_id == a
        bad = list(obs)
        bad[rng.randrange(OBSERVATION_SIZE)] = rng.choice([-1e-6, 1 + 1e-6, 5.0, -3.0, math.inf])
        with pytest.raises(ValidationError):
            DeceptionDecision(
                session_id=uuid.uuid4(),
                action_id=a,
                action=DeceptionAction.from_id(a).value,
                policy_probability=0.5,
                observation=bad,
                model_version="m",
            )
        other = (a + rng.randint(1, len(DeceptionAction) - 1)) % len(DeceptionAction)
        with pytest.raises(ValidationError, match="does not match"):
            DeceptionDecision(
                session_id=uuid.uuid4(),
                action_id=other,
                action=DeceptionAction.from_id(a).value,
                policy_probability=0.5,
                observation=obs,
                model_version="m",
            )


# ----------------------------------------------------------------- GeneratedArtefact / domains


@pytest.mark.parametrize("seed", SEEDS)
def test_random_artefact_content_hash_and_round_trip(seed):
    rng = random.Random(seed)
    alphabet = string.printable + "äöüçßØ漢字🙂 "
    for i in range(N):
        content = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 2000)))
        a = GeneratedArtefact(
            kind="document", name=f"doc_{i}.txt", content=content, target_decoy="fs-01", generator={"model": "template"}
        )
        assert a.content == content, f"case {i}: content changed"
        assert GeneratedArtefact.model_validate_json(a.model_dump_json()) == a
        if content:
            pos = rng.randrange(len(content))
            tampered = content[:pos] + ("x" if content[pos] != "x" else "y") + content[pos + 1 :]
            with pytest.raises(ValidationError, match="does not match content"):
                GeneratedArtefact(
                    kind="document",
                    name="d.txt",
                    content=tampered,
                    content_sha256=a.content_sha256,
                    target_decoy="fs-01",
                    generator={"model": "template"},
                )


@pytest.mark.parametrize("seed", SEEDS)
def test_random_domains(seed):
    rng = random.Random(seed)
    letters = string.ascii_lowercase + string.digits
    for _ in range(N):
        labels = [
            rng.choice(string.ascii_lowercase) + "".join(rng.choice(letters) for _ in range(rng.randint(0, 10)))
            for _ in range(rng.randint(1, 3))
        ]
        base = ".".join(labels)
        assert is_reserved_domain(base + rng.choice(RESERVED_DOMAIN_SUFFIXES))
        assert not is_reserved_domain(base + rng.choice([".com", ".pk", ".org", ".edu.pk", ".io", ".lab.com"]))


# ----------------------------------------------------------------- parsers never crash


def _garbage(rng: random.Random) -> str:
    pieces = [
        "sshd[1]: ",
        "Accepted ",
        "Failed ",
        "for ",
        "from ",
        "smbd_audit: ",
        "|",
        "statement: ",
        "Query\t",
        '"GET ',
        '" 200',
        "[",
        "]",
        "Invalid user ",
        "COMMAND=",
        "\x00",
        "\n",
        "🙂",
    ]
    return "".join(
        rng.choice(pieces) if rng.random() < 0.4 else rng.choice(string.printable) for _ in range(rng.randint(0, 200))
    )


@pytest.mark.parametrize("seed", SEEDS)
def test_parsers_never_crash(seed):
    rng = random.Random(seed)
    for _ in range(N * 3):
        line = _garbage(rng)
        for parser in (map_ssh_line, map_web_access_line, map_db_line, map_samba_full_audit):
            out = parser(line)
            assert out is None or isinstance(out, MappedEvent)
        m = map_windows_event(
            rng.randint(-5, 70000),
            rng.choice([None, "", "Security", "Sysmon", _garbage(rng)]),
            rng.choice([None, {}, {"LogonType": rng.random()}, {"AccessMask": _garbage(rng)}]),
        )
        assert isinstance(m.event_type, EventType)
        rec = rng.choice(
            [
                {},
                {"type": "Authentication"},
                {"type": "Authentication", "Authentication": None},
                {"type": "Authentication", "Authentication": {"status": _garbage(rng), "remoteAddress": _garbage(rng)}},
                {"type": "dsdbSearch", "dsdbSearch": None},
                {"type": _garbage(rng)},
            ]
        )
        assert isinstance(map_samba_auth(rec), MappedEvent)


# ----------------------------------------------------------------- integrity / config


@pytest.mark.parametrize("seed", SEEDS)
def test_any_byte_change_detected(seed, tmp_path):
    rng = random.Random(seed)
    d = tmp_path / f"m{seed}"
    d.mkdir()
    blobs = {f"model_{i}.pkl": rng.randbytes(rng.randint(1, 5000)) for i in range(5)}
    for name, data in blobs.items():
        (d / name).write_bytes(data)
    write_manifest(d)
    for _ in range(60):
        name = rng.choice(list(blobs))
        data = bytearray(blobs[name])
        pos = rng.randrange(len(data))
        data[pos] ^= 1 << rng.randrange(8)  # flip one bit
        (d / name).write_bytes(bytes(data))
        with pytest.raises(IntegrityError, match="hash mismatch"):
            verify_file(d / name)
        (d / name).write_bytes(blobs[name])
        assert verify_file(d / name)


@pytest.mark.parametrize("seed", SEEDS)
def test_random_config_overrides(seed, tmp_path):
    rng = random.Random(seed)
    for case in range(50):
        tree = {
            f"s{i}": {f"k{j}": rng.randint(0, 1000) for j in range(rng.randint(1, 4))} for i in range(rng.randint(1, 4))
        }
        f = tmp_path / f"c{seed}_{case}.yaml"
        f.write_text(json.dumps(tree), encoding="utf-8")  # JSON is valid YAML
        env, expected = {}, json.loads(json.dumps(tree))
        for sec, keys in tree.items():
            for k in keys:
                if rng.random() < 0.5:
                    v = rng.randint(-500, 5000)
                    sep = rng.choice(["_", "__"])
                    env[f"ADAPT_{sec.upper()}{sep}{k.upper()}"] = str(v)
                    expected[sec][k] = v
        env["ADAPT_NOT_IN_FILE"] = "ignored"
        assert load_config(f, env=env) == expected, f"case {case}"


def test_attack_phase_values_unique():
    assert len({p.value for p in AttackPhase}) == len(AttackPhase)
