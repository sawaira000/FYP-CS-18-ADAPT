# history.md — ADAPT project log (root)

Newest entries first. Timestamps are local time (PKT, UTC+5).

## Current verified state (summary)
- Repo cloned at `D:\ADAPT-FYP-CS-18\FYP-CS-18-ADAPT`, branch `main`, clean, up to date with `origin/main` (HEAD `488f6a6`).
- Modules present: `AI Modules/LightGBM_Module/` (trained artefacts committed), `AI Modules/PPO_Module/` (two trained runs committed).
- Not started: LLM/Ollama module, FastAPI backend, React dashboard.
- This PC has **no Python ML packages installed** and **no WSL** → existing modules cannot be run here yet.
- LightGBM saved report: CV window accuracy **75.9 %** (< 80 % proposal target), balanced accuracy 49 %.

## Pending
- [x] User to provide official project proposal (received 2026-12-09).
- [x] Analyze proposal → architecture, hardware fit, roadmap (delivered 2026-12-09).
- [ ] **User approval of plan + decisions D-01…D-12** (`docs/development-roadmap.md` §3).
- [ ] Confirm status of the lab/infrastructure track (AD lab, honeytokens, decoys — nothing in repo).
- [ ] After approval: Module M0 (Foundation & Environment). Do not start without explicit authorization.
- [ ] Resolve items in `docs/known-issues.md`.

---

## Log

### 2026-12-09 16:30 — Repository organized and pushed to GitHub (Claude, user-approved)
**Context:** The user moved the modules into `AI Modules/` and added `Datasets/` (≈22 GB) before this step.
**Created:** `README.md`, root `.gitignore`, `docs/datasets.md`.
**Moved:** `PROJECT_OVERVIEW.md` → `docs/PROJECT_OVERVIEW.md`.
**Modified:** doc paths updated to `AI Modules/...`; `docs/known-issues.md` (KI-06/07/08/09 updated, KI-12/13 added).
**Untracked (kept on disk):** `Datasets/` (too large for GitHub), `AI Modules/LightGBM_Module/__pycache__/*.pyc`,
`AI Modules/PPO_Module/train_full_out.txt` (18.8 MB), `AI Modules/PPO_Module/notepad` (empty).
**Git:** repo-level identity set to match earlier commits; pushed directly to `origin/main` (user's choice):
`32c452f` reorganization + docs, `37f5bb9` README Mermaid diagram fix (emoji/unquoted labels failed to render).
Verified on github.com: new tree, README and diagram render.
**Pending:** GitHub "About" description/topics need a signed-in browser session (built-in browser is not signed in).
**Not included:** the proposal PDF (contains phone numbers/CGPA — personal data in a public repo).

### 2026-12-09 15:45 — Module guide PDF (Claude)
**Created:** `docs/ADAPT_Modules_Guide.pdf` (16 pages, plain-language summary of modules M0–M11, decisions, glossary)
and its source `docs/pdf/ADAPT_Modules_Guide.html`. Rendered with the installed Microsoft Edge (headless print-to-PDF);
no dependencies installed. To regenerate after editing the HTML, re-run Edge with `--headless --print-to-pdf`.

### 2026-12-09 15:30 — Proposal analysis & development plan (Claude)
**Tasks:** Read `ADAPT_FYP_Proposal.pdf` (16 pp.); analyzed requirements; identified missing requirements; designed
architecture; split into modules M0–M11; wrote roadmap, testing, security and ML plans. Planning only — no code,
installs, system or git changes.

**Created**
- `docs/proposal-analysis.md`, `docs/missing-requirements.md`, `docs/module-plan.md`,
  `docs/development-roadmap.md`, `docs/testing-strategy.md`, `docs/security-plan.md`, `docs/ml-plan.md`

**Modified**
- `docs/architecture.md` (replaced draft with recommended architecture), `docs/roadmap.md` (points to new roadmap),
  `docs/decisions.md` (proposed ADRs), `docs/history.md`, `history.md`

**Key findings:** LightGBM below SC-3 target and trained on public data only; lab/monitoring track absent from repo;
LLM/backend/dashboard not started; 16 GB RAM is the main runtime constraint; proposal reference numbering inconsistent.

### 2026-12-09 15:10 — Project initialization (Claude)
**Tasks:** Inspected environment and existing repository; created documentation scaffold. No code, dependency,
system, or git changes.

**Created**
- `CLAUDE.md`, `history.md`
- `docs/architecture.md`, `docs/decisions.md`, `docs/known-issues.md`, `docs/roadmap.md`, `docs/setup.md`,
  `docs/security.md`, `docs/ml-documentation.md`, `docs/environment-report.md`, `docs/history.md`
- `AI Modules/LightGBM_Module/history.md`, `AI Modules/PPO_Module/history.md`

**Modified / Deleted:** none.

**Findings:** see `docs/environment-report.md` and `docs/known-issues.md`.

**Dependencies installed:** none.
