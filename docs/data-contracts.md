# ADAPT data contracts (Module M1)

**Status:** v1.0, approved by the user and implemented on 2026-12-16. v1.1 (2026-12-16, M2): fifth phase `privilege_escalation`.
**Package:** `adapt_core/` at the repo root (Pydantic 2.14, Python ≥ 3.10). Tests: `tests/core/` (Windows 235 passed /
2 skipped, WSL 234 passed / 3 skipped: each environment skips the checks that need the other one's libraries).
Coverage 100 % of lines and branches; ruff lint + format clean.

```python
from adapt_core import CanonicalEvent, Classification, DeceptionDecision, load_org_profile
from adapt_core.mapping import map_windows_event, map_ssh_line, flag_honeytokens
from adapt_core.config import load_config
from adapt_core.logs import setup_logging
from adapt_core.integrity import write_manifest, verify_file
```

| File | Contents |
|---|---|
| `adapt_core/_base.py` | Base model rules, UTC datetime type, reserved-domain check |
| `adapt_core/enums.py` | All fixed value sets |
| `adapt_core/events.py` | `CanonicalEvent`, `Session` |
| `adapt_core/classification.py` | `Classification`, `AdAttack`, risk thresholds |
| `adapt_core/decision.py` | `DeceptionDecision`, `OBSERVATION_FEATURES` |
| `adapt_core/artefact.py` | `GeneratedArtefact`, `SyntheticCredential`, `ArtefactGenerator` |
| `adapt_core/alert.py` | `Alert` |
| `adapt_core/org_profile.py` | `OrgProfile`, `load_org_profile` |
| `adapt_core/mapping.py` | Log mapping tables + parsers, `flag_honeytokens` |
| `adapt_core/config.py`, `logs.py`, `integrity.py` | Shared utilities (§4) |

These are the shared data formats that every part of ADAPT uses to talk to the others: log normaliser, LightGBM,
PPO, LLM generator, seeding scripts, backend and dashboard. They follow the existing code, so the trained models keep
working unchanged:
- `Classification` mirrors the output of `LightGBM_Module/predict.py`.
- `DeceptionDecision` mirrors the output of `PPO_Module/agent/policy.py` (`decide()`).
- The action list matches `PPO_Module/environment/actions.py`.
- The 12-value observation matches `PPO_Module/environment/observation_builder.py`.

## 1. Rules that apply to every format
| Rule | Why |
|---|---|
| `schema_version` field, currently `"1.0"` | Lets us change a format later without breaking stored data |
| Unknown fields are **rejected** (`extra="forbid"`) | A misspelt field name fails at once with a clear message instead of being silently dropped |
| All timestamps must include a timezone and are stored as **UTC** | Logs from Windows, Linux and Docker use different clocks; naive times are rejected |
| IDs are UUID strings, generated automatically when not given | Unique across modules without coordination |
| Text fields have maximum lengths (e.g. command ≤ 4096 chars) | Protects the backend and database from oversized input |
| Values with a fixed set of choices are **enums** | A typo such as `"lateral_movment"` is rejected |
| Models are immutable after creation (`frozen`) where they are records of something that happened | Events and decisions cannot be changed by accident |
| Bad input raises `ValidationError` naming the field and the reason | The "clear message" requirement |

## 2. The formats

### 2.1 CanonicalEvent: one log event in a single standard form
Produced by the log normaliser (M5/M7) from any decoy log; consumed by the sessioniser and LightGBM.

| Field | Type | Required | Notes |
|---|---|---|---|
| `event_id` | UUID | auto | |
| `ts` | datetime (UTC) | yes | When the event happened |
| `source` | enum `LogSource` | yes | `windows_security`, `sysmon`, `powershell`, `samba_ad`, `ssh`, `web`, `database`, `smb`, `honeytoken`, `simulator` |
| `host` | str (1–255) | yes | Decoy host name, e.g. `FS-DECOY-01` |
| `event_type` | enum `EventType` | yes | Canonical type, see §3 |
| `outcome` | enum | yes | `success`, `failure`, `unknown` |
| `src_ip` | IPv4/IPv6 | no | Attacker side |
| `dst_ip`, `dst_port` | IP / int 1–65535 | no | |
| `account` | str (≤ 256) | no | Account used, e.g. `CORP\j.khan` |
| `native_event_id` | str (≤ 64) | no | Original ID, e.g. `4769`, `sshd:failed_password` |
| `resource` | str (≤ 1024) | no | Share, file, URL, table or SPN touched |
| `command` | str (≤ 4096) | no | Command line / SQL / HTTP request line |
| `decoy_id` | str | no | Which decoy produced the event |
| `is_honeytoken` | bool | default `false` | `true` if a seeded fake credential/document was used |
| `session_id` | UUID | no | Filled in by the sessioniser |
| `raw_ref` | str (≤ 512) | no | Pointer to the raw log line (file + offset), not the raw text |
| `attributes` | dict[str → str/int/float/bool] | no | Up to 32 extra source-specific values, e.g. `ticket_encryption: "0x17"` |

Checks: `event_type = honeytoken_use` requires `is_honeytoken = true`.

### 2.2 Session: events from the same attacker
| Field | Type | Notes |
|---|---|---|
| `session_id` | UUID | |
| `attacker_key` | str | Grouping key, normally the source IP (plus account when known) |
| `src_ip` | IP | optional |
| `started_at`, `last_seen` | datetime (UTC) | `last_seen ≥ started_at` |
| `status` | enum | `active`, `closed` |
| `event_count` | int ≥ 0 | |
| `hosts`, `decoys_touched`, `accounts` | list[str] | Unique values |
| `current_phase` | enum `AttackPhase` | optional; latest classification |
| `max_risk` | float 0–1 | Highest risk seen so far |

### 2.3 Classification: LightGBM's answer for one time window
| Field | Type | Notes |
|---|---|---|
| `classification_id` | UUID | |
| `session_id` | UUID | |
| `window_start`, `window_end` | datetime (UTC) | `window_end > window_start` (default 60 s windows, as trained) |
| `phase` | enum `AttackPhase` | Since schema 1.1 (M2, adapt5): `discovery`, `credential_access`, `lateral_movement`, `privilege_escalation`, `post_exploitation`; plus reserved `benign`, `unknown` |
| `probabilities` | dict[phase → float] | Each 0–1, sum = 1 (±0.01) |
| `confidence` | float 0–1 | Must equal the probability of `phase`, and `phase` must have the highest probability |
| `risk_score` | float 0–1 | Same formula as today: Σ P(phase) × risk weight |
| `risk_level` | enum | `LOW` (< 0.3), `MEDIUM` (0.3–0.6), `HIGH` (≥ 0.6), checked against `risk_score` |
| `ad_attack` | object | optional: `name`, `confidence` (the AD-attack sub-classifier) |
| `model_version` | str | e.g. `lgbm-adapt4-20261208` |
| `created_at` | datetime (UTC) | auto |

A helper `Classification.from_lightgbm(result, session_id, window_start, window_end)` converts today's
`predict.py` dictionary, so M2 does not need to change the model to adopt the contract.

### 2.4 DeceptionDecision: PPO's chosen action
| Field | Type | Notes |
|---|---|---|
| `decision_id` | UUID | |
| `session_id`, `classification_id` | UUID | Links the decision to what caused it |
| `action` | enum `DeceptionAction` | `maintain_deception`(0), `expose_new_decoy`(1), `rotate_fake_credentials`(2), `update_fake_documents`(3), `change_decoy_service`(4), `increase_monitoring`(5) |
| `action_id` | int 0–5 | Must match `action` |
| `policy_probability` | float 0–1 | |
| `observation` | list of 12 floats, each 0–1 | Order = `OBSERVATION_FEATURES` in `observation_builder.py` |
| `deterministic` | bool | |
| `model_version` | str | |
| `target_decoy` | str | optional; which decoy the action applies to |
| `status` | enum | `pending`, `applied`, `failed` |
| `decided_at` | datetime (UTC) | auto |

Helper: `DeceptionDecision.from_policy(result, observation, session_id, classification_id)`.

### 2.5 GeneratedArtefact: fake content created by the LLM or the seeding scripts
| Field | Type | Notes |
|---|---|---|
| `artefact_id` | UUID | |
| `kind` | enum | `document`, `credential`, `db_records`, `config_file`, `email` |
| `name` | str (≤ 255) | File name or title; no path separators |
| `content` | str (≤ 200 KB) | |
| `content_sha256` | str | Computed automatically; used to detect tampering |
| `target_decoy` | str | Where it is placed |
| `honeytoken_marker` | str | Unique tag so any use of it is detected and alerted |
| `synthetic` | literal `true` | **Must be true**; anything else is rejected |
| `generator` | object | `model` (e.g. `llama3:8b-q4` or `template`), `prompt_template` id |
| `credential` | object | Required only when `kind = credential`: `username`, `secret`, `domain` |
| `created_at` | datetime (UTC) | auto |

Safety checks: the credential `domain` must end in a reserved lab suffix (`.lab`, `.local`, `.test`, `.example`,
`.invalid`), so generated credentials can never belong to a real domain.

### 2.6 Alert: something the dashboard must show
| Field | Type | Notes |
|---|---|---|
| `alert_id` | UUID | |
| `alert_type` | enum | `honeytoken_used`, `high_risk`, `phase_change`, `decoy_interaction`, `action_applied`, `system` |
| `severity` | enum | `info`, `low`, `medium`, `high`, `critical` |
| `title` | str (≤ 200) | |
| `message` | str (≤ 2000) | |
| `session_id`, `classification_id`, `decision_id` | UUID | optional links |
| `created_at` | datetime (UTC) | auto |
| `acknowledged` | bool | default `false` |

Check: `honeytoken_used` alerts must be `high` or `critical`.

### 2.7 OrgProfile: the fake company the deception network imitates (FR-01)
Loaded from `config/org_profile.example.yaml`. Used by the seeding scripts (M6/M8) and the LLM generator (M4).

| Field | Type | Notes |
|---|---|---|
| `org_name` | str | e.g. `Indus Logistics (Pvt) Ltd` (fictional) |
| `domain` | str | AD domain, must end in a reserved lab suffix, e.g. `corp.induslogistics.lab` |
| `netbios_name` | str (≤ 15, A–Z/0–9) | e.g. `CORP` |
| `industry`, `country` | str | Used to make LLM content believable |
| `departments` | list (1–20) | `name`, `code` (2–6 capitals, unique), `headcount` 1–500 |
| `naming` | object | `user_format` (e.g. `{first}.{last}`), `host_format` (e.g. `{dept}-{type}-{nn:02d}`), `service_account_prefix` (e.g. `svc_`) |
| `asset_types` | list of enum | `domain_controller`, `file_server`, `database`, `web_server`, `ssh_server`, `workstation` |
| `decoys` | list | `decoy_id`, `asset_type`, `hostname`, `services` (list of `name` + `port`) |
| `honeytokens` | object | `fake_users` count, `spn_accounts` count, `gpp_password_lure` bool, `documents_per_share` |

Checks: department codes unique; decoy IDs and host names unique; the format strings use only the allowed
placeholders.

## 3. Canonical event types and log mapping
All decoy logs are converted to these `EventType` values. The Windows mappings match the events LightGBM already
uses as features, so lab logs and public training data share one vocabulary.

| `event_type` | Windows (Security / Sysmon / PowerShell) | Samba AD | SSH (`sshd`) | Web (nginx/Apache access log) | Database (PostgreSQL/MySQL) |
|---|---|---|---|---|---|
| `auth_success` | 4624 | auth log `status=NT_STATUS_OK` | `Accepted password/publickey` | login POST → 2xx/3xx | `connection authorized` / login OK |
| `auth_failure` | 4625, 4771 | auth log `NT_STATUS_WRONG_PASSWORD` / `NO_SUCH_USER` | `Failed password`, `Invalid user` | login POST → 401/403 | `password authentication failed` / `Access denied` |
| `kerberos_tgt_request` | 4768 | Kerberos AS-REQ (auth log `serviceDescription=Kerberos KDC`, TGT) | – | – | – |
| `kerberos_service_ticket` | 4769 | Kerberos TGS-REQ | – | – | – |
| `ntlm_auth` | 4776 | auth log `authDescription=NTLM` | – | – | – |
| `privilege_assigned` | 4672 | – | `sudo` session opened | – | `GRANT` statement |
| `account_enumeration` | 4798, 4661 (SAM user) | LDAP search for users (dsdb audit) | – | – | – |
| `group_enumeration` | 4799, 4661 (SAM group) | LDAP search for groups | – | – | – |
| `process_start` | 4688, Sysmon 1 | – | command executed (`COMMAND=` / shell audit) | – | – |
| `script_exec` | PowerShell 4103/4104 | – | – | – | – |
| `remote_session` | 4624 type 10, WinRM 91 | – | session opened | – | – |
| `share_access` | 5140, 5145 | SMB tree connect (full_audit `connect`) | – | – | – |
| `file_access` | 4663 (read), Sysmon 11 | full_audit `openat`/`pread` | `sftp` read | GET of a document | – |
| `file_modify` | 4663 (write/delete), 4660 | full_audit `pwrite`/`unlinkat` | `sftp` write | PUT/DELETE | – |
| `service_install` | 7045, 4697 | – | – | – | – |
| `scheduled_task` | 4698 | – | `crontab` change | – | – |
| `network_connection` | Sysmon 3, 5156 | – | port forward / `direct-tcpip` | – | – |
| `web_request` | – | – | – | any other request | – |
| `db_query` | – | – | – | – | statement log (`SELECT`/`INSERT`/…) |
| `honeytoken_use` | events whose only meaning is a token firing (e.g. a document beacon) | same | same | same | same |
| `other` | everything else (kept, not dropped) | | | | |

The mapping is implemented as data (a table in `adapt_core/mapping.py`) plus small parsers per source, each with
tests built from real-format sample lines. Honeytoken detection is applied after mapping (`flag_honeytokens`), by
matching the account or resource against the seeded honeytoken list. It sets `is_honeytoken = true` and **keeps the
original type**, so a Kerberos ticket for a honey SPN is still a `kerberos_service_ticket` that LightGBM can use.

## 4. Shared utilities in `adapt_core`
| Utility | What it does |
|---|---|
| `config.load_config(path)` | Reads a YAML file, then applies `ADAPT_*` environment variables on top (nested keys with `__`, e.g. `ADAPT_API__PORT=8001`). Validates the result with a Pydantic settings model. Reads `.env` if present. |
| `logging.setup_logging(level, json=False)` | One logging format for every module (time, level, module, message); optional JSON lines for the backend. Level from `ADAPT_LOG_LEVEL`. |
| `integrity.sha256_file(path)`, `write_manifest(dir)`, `verify_file(path, manifest)` | SHA-256 manifest for model files (`.pkl`, `.zip`). A model is loaded only if its hash matches the manifest; a mismatch raises an error. This protects against loading a swapped or corrupted pickle (pickles can run code). |
| `config/org_profile.example.yaml` | Example fictional company, validated by `OrgProfile` in the tests. |

## 5. How the existing modules will use it
- `adapt_core` is installed into both Python environments as an editable package (`pip install -e .` from the repo
  root), so `import adapt_core` works from LightGBM (Windows) and PPO (WSL).
- Its only new dependency is **Pydantic v2** (PyYAML is already installed). It must not import LightGBM, torch or
  CyberBattleSim, so it stays light and works in both environments.
- In M1 the modules are **not** changed beyond an import check. Converting LightGBM and PPO outputs to these formats
  happens in M2/M3 using the `from_lightgbm` / `from_policy` helpers.

## 6. Tests (definition of done)
- Every format: at least one valid example and several invalid ones (missing field, wrong type, out-of-range value,
  unknown field, naive timestamp, broken cross-field rule), each checking that the error names the right field.
- Log mapping: sample lines for each source map to the expected `event_type`.
- `from_lightgbm` / `from_policy` tested against real outputs of today's `predict.py` and `policy.py`.
- Config loader, logging and integrity checker: unit tests (including a tampered file).
- Import check from both module environments.
- **Randomised property tests** (`test_core_properties.py`, fixed seeds, standard `random` only): random valid
  events always round-trip through JSON; random bad fields are always rejected on the right field; output built
  exactly like `predict.py` (unrounded risk level, 4-decimal rounding) is always accepted, wrong phase/level always
  rejected; parsers never crash on garbage; any single-bit change in a model file is detected; random env
  overrides always land on the right keys.
- **Real windows** (`test_core_real_windows.py`, Windows + datasets): 208 real 60 s windows from Mordor and
  EVTX-ATTACK-SAMPLES, built as in training, are classified by the trained model and all convert to
  `Classification` + a valid PPO observation (all 4 phases seen).
- **Not covered yet:** parsing real lab logs (Samba AD, SSH, web, DB decoys); planned for M6/M7 when the lab runs.

Commands (repo root): `python -m pytest tests/core --cov` · `ruff check adapt_core tests/core` ·
`ruff format --check adapt_core tests/core` (dev tools from `requirements/dev.txt`, Windows env).

## 7. Choices taken (approved 2026-12-16)
1. **Phase list:** today's 4 phases plus reserved `benign`/`unknown`. A fifth class (D-08) would be added in M2
   by a small schema change (`schema_version 1.1`). **Done 2026-12-16 (M2, ADR-019):** `privilege_escalation`
   added; `schema_version` is `1.1`, and records stored as `1.0` still validate.
2. **Risk levels:** today's 3 levels and thresholds (0.3 / 0.6), with a 0.001 tolerance at the thresholds because
   `predict.py` rounds scores to 4 decimals. Alerts use their own 5-level severity.
3. **Installation:** editable install of `adapt_core` into both environments (`pip install -e .` from the repo
   root; `PPO_Module/scripts/setup.sh` does it automatically).
