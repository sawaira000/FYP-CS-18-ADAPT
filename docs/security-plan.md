# Security Plan

Complements `security.md` (rules). Status: proposed, 2026-12-09.

## 1. Rules of engagement
- All attacks are run **only** from the lab attacker container against lab decoys/AD that the team owns.
- No real organisation data, real credentials or internet targets. Generated credentials are synthetic and registered.
- Security scans and attack runs need explicit user approval each time.

## 2. Assets
Control plane (backend, DB, models, secrets), dashboard accounts, lab host, honeytoken registry, collected telemetry,
model files, LLM runtime.

## 3. Trust boundaries
1. Attacker network ↔ deception network (attacker *expected* here).
2. Deception network ↔ control plane (**must be one-way**: logs out, actions in via executor only).
3. Control plane ↔ dashboard users (authenticated).
4. Control plane ↔ Ollama (localhost only).
5. Lab ↔ host OS / internet (blocked).

## 4. Threat model (STRIDE)
| Threat | Example | Mitigation |
|---|---|---|
| Spoofing | Forged log events to `/ingest` | API key per shipper, network allow-list, schema validation |
| Spoofing | Dashboard login brute force | Argon2id, rate limiting, lockout, strong default-password policy |
| Tampering | Attacker edits decoy logs to hide activity | Ship logs off-host immediately; decoy log dirs not writable by attacker user |
| Tampering | Replaced model file (pickle RCE) | SHA-256 registry check before load; models read-only |
| Repudiation | Who changed mode / approved action? | Append-only audit log |
| Information disclosure | Decoy reaches control plane or internet | Docker `internal` networks, no egress, firewall rules, isolation tests |
| Information disclosure | Secrets in git | `.env` ignored, secret scan, `.env.example` only |
| DoS | Event flood to backend | Rate limits, payload size limits, bounded queues |
| DoS | LLM saturation | Async queue, max concurrency 1, timeouts |
| Elevation | Container breakout | Non-root, no `--privileged`, cap-drop ALL, no Docker socket in decoys, seccomp default, resource limits |
| ML-specific | Telemetry poisoning steers PPO | Action cool-downs, rate limit, approval mode, kill switch, bounded action set |
| LLM-specific | Prompt injection via attacker-chosen filenames/commands | Only structured features in prompts; output schema validation |
| Web | XSS from attacker strings in dashboard | React escaping, no `dangerouslySetInnerHTML`, CSP |

## 5. Controls per module
| Module | Controls |
|---|---|
| M0 | `.gitignore`, secret scanning, pinned deps |
| M1 | Strict Pydantic models (`extra="forbid"`), size limits, integrity helper |
| M2/M3 | Model hash verification, inputs validated/clipped |
| M4 | Prompt whitelisting, output validation, synthetic-credential policy |
| M5 | OWASP API Top-10: authN/Z, rate limit, CORS allow-list, security headers, no stack traces in responses, audit log |
| M6 | Network isolation, container hardening, AD honeytoken accounts with no real privileges |
| M7 | TLS/auth between shipper and Loki where supported, append-only logs |
| M8 | Executor allow-list of operations, dry-run mode, rollback |
| M9 | Token storage in memory/httpOnly cookie, CSP, escaped rendering |
| M11 | Dependency audit, isolation re-test, OWASP checklist |

## 6. Security testing (with approval)
Auth/authorization tests, input-fuzzing of API schemas, prompt-injection fixtures, isolation tests from decoy containers,
dependency audit, secret scan. No testing of any system outside the lab.
