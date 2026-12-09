# Known Issues

Found during initialization inspection on 2026-12-09. Status updated 2026-12-09 16:30 (repo reorganization).

| ID | Severity | Area | Issue | Suggested fix (needs approval) |
|---|---|---|---|---|
| KI-01 | High | Environment | No ML Python packages on this PC (only `pip`). Python is **3.15.2** — too new for many ML wheels (torch, lightgbm) and for CyberBattleSim. | Install Python 3.10/3.11 alongside, use a project venv. |
| KI-02 | High | Environment | **WSL is not installed**, but PPO training/tests target WSL Ubuntu + Python 3.10 + CyberBattleSim. | Install WSL2 + Ubuntu, or containerize. |
| KI-03 | High | LightGBM | Saved report: CV window accuracy **75.9 %**, balanced accuracy **49.3 %**, macro-F1 0.53 → below the **≥80 %** target; classes imbalanced (post_exploitation 1974 vs lateral_movement 208 windows). | Rebalance, review labels/features after proposal review. |
| KI-04 | Medium | Docs | `docs/PROJECT_OVERVIEW.md` (moved from root) is out of date vs. code: says 7 phases & 12 features; model actually uses `adapt4` scheme (4 classes) and 47 features. Paths reference `AI Modules/` and `d:\Final Year project`. | Update overview after architecture approval. |
| KI-05 | Medium | Portability | Hardcoded machine paths: `/home/Khan/CyberBattleSim/...` in `AI Modules/PPO_Module/scripts/*.sh`; `D:\Final Year project\...` dataset paths recorded in training report/metadata. | Move to config / env vars. |
| KI-06 | Medium | Data | ~~Datasets not on this PC~~ — **Partly resolved:** EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, attack_data and CyberBattleSim are now in git-ignored `Datasets/` (≈22 GB). Mordor (Security-Datasets-master) is still missing. | Add Mordor; see `datasets.md`. |
| KI-07 | ✅ Resolved | Git hygiene | Root `.gitignore` was deleted (commit `488f6a6`). Tracked files that should not be: `AI Modules/LightGBM_Module/__pycache__/*.pyc`, `AI Modules/PPO_Module/train_full_out.txt` (**18.8 MB** log). | Restore root `.gitignore`, untrack these (approval needed). |
| KI-08 | ✅ Resolved | Repo | Empty stray file `AI Modules/PPO_Module/notepad`. | Remove (approval needed). |
| KI-09 | ✅ Resolved | Git config | Global `user.name` / `user.email` not set on this PC. | Set at repo level (same identity as earlier commits). |
| KI-10 | Low | Tooling | `gh` CLI, Docker, Ollama, CUDA toolkit not installed. Only Ollama is likely required. | Install when the related phase starts. |
| KI-11 | Info | Security | Models are loaded via pickle/joblib and SB3 zip — unsafe with untrusted files. | Only load own artefacts; verify hashes. |
| KI-12 | Medium | Data / Git | The local clone `Datasets/Lightgbm datasets/external/attack_data` has `origin` set to **this FYP repo** instead of `splunk/attack_data`. A push from inside that folder would upload Splunk data to the FYP repo. | Reset its remote to `https://github.com/splunk/attack_data.git` (needs approval). |
| KI-13 | Low | Repo | Module folder renamed to `AI Modules/` (contains a space) — scripts and imports must quote paths. | Keep; quote paths in scripts. |

Resolution notes (2026-12-09): root `.gitignore` restored; `__pycache__/*.pyc`, `train_full_out.txt` (18.8 MB) and
empty `notepad` untracked (files kept on disk).
