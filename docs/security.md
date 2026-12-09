# Security

## Scope and rules of engagement
- ADAPT is a **defensive** deception platform. All attacker behavior is simulated (CyberBattleSim) or replayed
  from public datasets, or run in an isolated lab the team owns.
- No testing against systems we do not own or are not authorized to test. Security scans require user approval.
- LLM-generated "credentials" and documents must be synthetic, never derived from real secrets.

## Backend security requirements (planned)
| Area | Control |
|---|---|
| Authentication | JWT or API-key auth for log ingestion and dashboard; hashed secrets |
| Authorization | Roles: `ingest` (log sources), `analyst` (read), `admin` (config) |
| Input validation | Pydantic schemas for event logs; size limits; reject unknown fields |
| Transport | HTTPS / WSS in lab deployment; CORS allow-list |
| Rate limiting | On ingestion and LLM-generation endpoints |
| Secrets | `.env` (git-ignored) + `.env.example`; never in code or logs |
| Deserialization | Only load own model artefacts; verify SHA-256 before `joblib.load` / `PPO.load` |
| LLM | Prompt-injection hardening: event-log text never placed into prompts unescaped; output validated |
| Logging | Audit log of every deception action; no secrets in logs |
| Dependencies | Pinned versions; `pip-audit` / `npm audit` (with approval) |

## Current findings
See `known-issues.md` (KI-05 hardcoded paths, KI-07 git hygiene, KI-11 unsafe deserialization).
