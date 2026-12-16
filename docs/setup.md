# Setup (Module M0 — verified 2026-12-10)

Follow these steps on a fresh Windows 10/11 PC to reproduce the ADAPT development environment.
Everything below was run and tested on the reference PC (Windows 11 Enterprise 26200, i5-12400, 16 GB RAM,
GTX 1050 Ti 4 GB). Commands are PowerShell unless marked **(Ubuntu)**.

## Overview
| Part | Where it runs | Python | Environment |
|---|---|---|---|
| LightGBM, backend, tooling | Windows | 3.11 | `<repo>\.venv` |
| PPO + CyberBattleSim | WSL2 Ubuntu 22.04 | 3.10 | `~/adapt-ppo-venv` |
| Deception VLAN (Docker) | WSL2 Ubuntu 22.04 | — | Docker Engine (no Docker Desktop) |

## 1. Windows prerequisites
```powershell
winget install -e --id Python.Python.3.11
winget install -e --id Microsoft.VCRedist.2015+.x64     # admin; provides vcomp140.dll needed by LightGBM
```
Git and Node.js (dashboard, later) must also be installed.

## 2. WSL2 + Ubuntu 22.04
```powershell
wsl --install --no-distribution          # admin PowerShell, then restart the PC
wsl --install -d Ubuntu-22.04            # then create your Linux user on first launch
```
Virtualization must be enabled in the BIOS (on the reference PC it already was).
Inside Ubuntu **(Ubuntu)**:
```bash
sudo apt update && sudo apt install -y python3-venv python3-pip python3-dev build-essential
```

## 3. Clone the repo and add the datasets
```powershell
git clone https://github.com/sawaira000/FYP-CS-18-ADAPT.git
```
Datasets are **not** in git (≈22 GB). Place them under `Datasets/` exactly as described in `docs/datasets.md`.
Mordor (only the part the code uses, 124 MB, MIT licence):
```powershell
git clone --depth 1 --filter=blob:none --sparse https://github.com/OTRF/Security-Datasets.git "Datasets\Lightgbm datasets\Security-Datasets-master"
git -C "Datasets\Lightgbm datasets\Security-Datasets-master" sparse-checkout set datasets/atomic/windows
```

## 4. Windows Python environment (LightGBM)
```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements\dev.txt     # exact pins; lock-windows.txt = full set
.\.venv\Scripts\python.exe -m pip install -e .                          # shared adapt_core package (M1)
.\.venv\Scripts\python.exe -m pytest tests\core -q                      # adapt_core tests
cd "AI Modules\LightGBM_Module"; ..\..\.venv\Scripts\python.exe -m pytest tests -q
```
Expected: adapt_core **235 passed, 2 skipped** (the PPO cross-checks, which run in WSL); LightGBM **11 passed**.
Quality checks (dev tools): `.\.venv\Scripts\python.exe -m pytest tests\core --cov` (100 %), `.\.venv\Scripts\ruff.exe check adapt_core tests\core`.

## 5. PPO environment (Ubuntu)
```bash
cd "/mnt/d/<path-to-repo>/AI Modules/PPO_Module"
bash scripts/setup.sh                    # creates ~/adapt-ppo-venv: CPU torch, CyberBattleSim, pinned packages, adapt_core
~/adapt-ppo-venv/bin/python -m pytest tests -q
(cd ../.. && ~/adapt-ppo-venv/bin/python -m pytest tests/core -q)   # adapt_core tests
```
Expected: **33 passed** (2 harmless gymnasium warnings); adapt_core **234 passed, 3 skipped** (the LightGBM
checks, which run on Windows).
Overrides: `ADAPT_PPO_VENV`, `ADAPT_PPO_PYTHON`, `CBS_DIR`.

## 6. Docker Engine (Ubuntu)
Installed from Docker's official apt repository (https://docs.docker.com/engine/install/ubuntu/):
`docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin`, then
`sudo usermod -aG docker $USER` (re-open the shell). Check: `docker run --rm hello-world`, `docker compose version`.
systemd is enabled in Ubuntu-22.04 on WSL by default, so Docker starts automatically.

## 7. Local settings and tool config
- **`.env.example`** lists every setting the project uses (data folders, PPO venv, and the keys reserved for the
  backend, LLM and lab). Copy it to `.env` (git-ignored) and fill in local values; never commit `.env`.
  `Copy-Item .env.example .env`
- **`pyproject.toml`** holds the shared pytest and ruff configuration (tests skip `Datasets/`, `.venv/` etc.).
  Tests still run per module, as in sections 4 and 5. Ruff is configured but not installed yet.
- **Data folders (ADR-017):** `Datasets/` = raw public datasets; `data/` = processed files, created on demand.
  Both are git-ignored.

## 8. Later modules
- **M4 (LLM):** Ollama for Windows + Llama 3 8B Q4 (≈4.7 GB) — installed in M4, with approval.
- **M9 (Dashboard):** React + TypeScript via Vite — set up in M9.

## Pinned versions
| File | Content |
|---|---|
| `requirements/ml.txt` | LightGBM + data libraries (Windows) |
| `requirements/dev.txt` | `ml.txt` + pytest |
| `requirements/lock-windows.txt` | full resolved Windows venv |
| `requirements/lock-wsl-ppo.txt` | full resolved PPO venv (WSL) |

## Troubleshooting
| Symptom | Fix |
|---|---|
| `lib_lightgbm.dll ... could not find module` | Install the VC++ 2015–2022 Redistributable x64 (step 1) |
| `WSL2 is unable to start since virtualization is not enabled` | `wsl --install --no-distribution` as admin + restart; check BIOS virtualization |
| `python` opens the Microsoft Store | Use `py -3.11` or the venv's `python.exe` directly |
| PPO tests fail on Windows | CyberBattleSim needs Linux/Python 3.10 — run them in WSL |
