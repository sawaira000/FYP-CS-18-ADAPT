# Known Issues

Found during initialization inspection on 2026-12-09. Status updated 2026-12-10 (Module M0).

| ID | Severity | Area | Issue | Suggested fix (needs approval) |
|---|---|---|---|---|
| KI-01 | ✅ Resolved (M0) | Environment | No ML Python packages on this PC (only `pip`). Python is **3.15.2** — too new for many ML wheels (torch, lightgbm) and for CyberBattleSim. | Install Python 3.10/3.11 alongside, use a project venv. |
| KI-02 | ✅ Resolved (M0) | Environment | **WSL is not installed**, but PPO training/tests target WSL Ubuntu + Python 3.10 + CyberBattleSim. | Install WSL2 + Ubuntu, or containerize. |
| KI-03 | High | LightGBM | Saved report: CV window accuracy **75.9 %**, balanced accuracy **49.3 %**, macro-F1 0.53 → below the **≥80 %** target; classes imbalanced (post_exploitation 1974 vs lateral_movement 208 windows). | **M2 2026-12-16:** re-measured honestly (5 classes, hold-out test): acc 0.553, macro-F1 0.438 vs majority 0.474; old 0.759 was mostly the majority class + a dataset shortcut. Weights / features / hyper-parameters did not help → needs better labels or a benign class (lab logs). Still open. |
| KI-04 | Medium | Docs | `docs/PROJECT_OVERVIEW.md` (moved from root) is out of date vs. code: says 7 phases & 12 features; model actually uses `adapt4` scheme (4 classes) and 47 features. Paths reference `AI Modules/` and `d:\Final Year project`. | Update overview after architecture approval. |
| KI-05 | ✅ Resolved (M0) | Portability | Hardcoded machine paths: `/home/Khan/CyberBattleSim/...` in `AI Modules/PPO_Module/scripts/*.sh`; `D:\Final Year project\...` dataset paths recorded in training report/metadata. | Move to config / env vars. |
| KI-06 | ✅ Resolved (M0) | Data | ~~Datasets not on this PC~~ — **Resolved:** Mordor atomic/windows added 2026-12-10 (124.5 MB, sparse clone). EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, attack_data and CyberBattleSim are now in git-ignored `Datasets/` (≈22 GB). Mordor (Security-Datasets-master) is still missing. | Add Mordor; see `datasets.md`. |
| KI-07 | ✅ Resolved | Git hygiene | Root `.gitignore` was deleted (commit `488f6a6`). Tracked files that should not be: `AI Modules/LightGBM_Module/__pycache__/*.pyc`, `AI Modules/PPO_Module/train_full_out.txt` (**18.8 MB** log). | Restore root `.gitignore`, untrack these (approval needed). |
| KI-08 | ✅ Resolved | Repo | Empty stray file `AI Modules/PPO_Module/notepad`. | Remove (approval needed). |
| KI-09 | ✅ Resolved | Git config | Global `user.name` / `user.email` not set on this PC. | Set at repo level (same identity as earlier commits). |
| KI-10 | Low | Tooling | `gh` CLI, Docker, Ollama, CUDA toolkit not installed. Only Ollama is likely required. | Install when the related phase starts. |
| KI-11 | Info | Security | Models are loaded via pickle/joblib and SB3 zip — unsafe with untrusted files. | Only load own artefacts; verify hashes. |
| KI-12 | ✅ Resolved (M0) — misdiagnosed | Data / Git | The local clone `Datasets/Lightgbm datasets/external/attack_data` has `origin` set to **this FYP repo** instead of `splunk/attack_data`. A push from inside that folder would upload Splunk data to the FYP repo. | Reset its remote to `https://github.com/splunk/attack_data.git` (needs approval). |
| KI-13 | Low | Repo | Module folder renamed to `AI Modules/` (contains a space) — scripts and imports must quote paths. | Keep; quote paths in scripts. |

Resolution notes (2026-12-09): root `.gitignore` restored; `__pycache__/*.pyc`, `train_full_out.txt` (18.8 MB) and
empty `notepad` untracked (files kept on disk).

Resolution notes (2026-12-10, Module M0):
- **KI-01:** Python 3.11.9 `.venv` with pinned packages (`requirements/`); LightGBM tests 11/11.
- **KI-02:** WSL2 + Ubuntu 22.04; `~/adapt-ppo-venv` (Python 3.10.12); PPO tests 33/33.
- **KI-05:** PPO scripts use `ADAPT_PPO_PYTHON` / `ADAPT_PPO_VENV` / `CBS_DIR` with repo-relative defaults; README,
  training guide and requirements updated. Old paths remain only in history logs and past training records (kept as records).
- **KI-10:** Docker Engine installed in WSL (M0). Ollama still pending (M4).
- **KI-12:** `attack_data/.git` is not a valid repository (no `HEAD`/`config`; only `lfs`, `logs`, `objects`, `refs`
  ≈ 10.8 GB of Git LFS cache). Git therefore fell through to the FYP repo, which looked like a wrong remote. No risk:
  `Datasets/` is git-ignored. Optional clean-up: delete that `.git` folder to free ≈ 10.8 GB (needs approval).
- **New KI-14 (Low):** VC++ 2015–2022 Redistributable is required for LightGBM on Windows (`vcomp140.dll`) — documented in `setup.md`.

Added 2026-12-19 (Module M3):
- **KI-15 (resolved in simulation, M3b) — SC-4 not met:** was 8 %; with attacker model v2 up to 56 % (10 % needed).
  Evidence from the real lab is still missing (M10).
- **KI-16 (Medium, open) — live PPO inputs unproven:** the adapter is tested on scripted events only. Check it on real
  decoy logs in M7/M10.
- **KI-17 (fixed) — training was not reproducible:** only the first episode of a run was seeded. Two runs with the same
  seed now give identical weights.
- **KI-18 (fixed) — `--resume` never found a checkpoint:** it looked for another file name than training writes.
- **KI-19 (Medium, open) — a simple script scores higher than the agent:** refreshing all decoy content in turn beats the
  PPO agent by 5–12 points on every attacker. Frequent changes are cheap in the simulator. Compare both in M10.
