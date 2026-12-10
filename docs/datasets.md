# Datasets

Datasets are **not stored in this repository** (≈22 GB, includes files > 100 MB and third-party git clones).
Place them locally under `Datasets/` (git-ignored) with the layout below.

| Dataset | Source | Used by | Local path |
|---|---|---|---|
| Security-Datasets (Mordor) — OTRF | https://github.com/OTRF/Security-Datasets | LightGBM | `Datasets/Lightgbm datasets/Security-Datasets-master/` |
| EVTX-ATTACK-SAMPLES | https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES | LightGBM | `Datasets/Lightgbm datasets/external/EVTX-ATTACK-SAMPLES/` |
| EVTX-to-MITRE-Attack | https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack | LightGBM | `Datasets/Lightgbm datasets/external/EVTX-to-MITRE-Attack/` |
| Splunk attack_data (Git LFS) | https://github.com/splunk/attack_data | LightGBM | `Datasets/Lightgbm datasets/external/attack_data/` |
| CyberBattleSim (Microsoft) | https://github.com/microsoft/CyberBattleSim | PPO (simulator) | `Datasets/CyberBattleSim-main/` (installed into the WSL venv) |

## Getting them
```bash
# Mordor: only datasets/atomic/windows is used (165 files, 124.5 MB, MIT) — sparse clone
git clone --depth 1 --filter=blob:none --sparse https://github.com/OTRF/Security-Datasets.git "Datasets/Lightgbm datasets/Security-Datasets-master"
git -C "Datasets/Lightgbm datasets/Security-Datasets-master" sparse-checkout set datasets/atomic/windows
git clone https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES "Datasets/Lightgbm datasets/external/EVTX-ATTACK-SAMPLES"
git clone https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack "Datasets/Lightgbm datasets/external/EVTX-to-MITRE-Attack"
git clone https://github.com/splunk/attack_data "Datasets/Lightgbm datasets/external/attack_data"   # needs git-lfs, very large
git clone https://github.com/microsoft/CyberBattleSim "Datasets/CyberBattleSim-main"
```
Each dataset keeps its own licence; check the upstream repository before redistributing.

Dataset paths are resolved relative to the repository root in `AI Modules/LightGBM_Module/train.py` (and can be
overridden with its command-line options). All five datasets were verified present and readable on 2026-12-10 (M0).
