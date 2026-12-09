# Environment Assessment Report — 2026-12-09

All checks were read-only. Nothing was installed, configured or committed.

## 1. Hardware
| Item | Value | Assessment |
|---|---|---|
| CPU | Intel i5-12400, 6 cores / 12 threads | Good for LightGBM and PPO (CPU workloads) |
| RAM | 15.7 GB (≈7.4 GB free at inspection) | Adequate; limit dataset loading workers to 2–3 |
| dGPU | NVIDIA GeForce GTX 1050 Ti, 4096 MiB, compute capability 6.1 (Pascal) | Usable for small/quantized LLM inference only |
| iGPU | Intel UHD 730 | Not used for ML |
| VRAM in use at idle | ~745 MiB (desktop apps) → ≈3.3 GB usable | |
| Disk | C: 404 GB free / 476 GB · D: 931 GB free / 932 GB | Plenty for datasets and models |

## 2. GPU / CUDA
- NVIDIA driver **560.94**, supports CUDA runtime **12.6** (nvidia-smi).
- CUDA Toolkit (`nvcc`) **not installed** — not required: PyTorch wheels ship their own CUDA runtime, Ollama bundles its own.
- **Compatibility note:** recent PyTorch CUDA wheels have been dropping Pascal (sm_61) support; if GPU torch is ever
  needed, a cu12.x build that still includes sm_61 must be chosen. Current modules use CPU, so this is low impact.
- No Tensor Cores; FP16/mixed precision gives little benefit on this card.

## 3. Software
| Tool | Status |
|---|---|
| OS | Windows 11 Enterprise 10.0.26200, 64-bit |
| Python | 3.15.2 (Windows Store launcher → pythoncore-3.15). **Only `pip` installed.** |
| Node.js / npm | v26.14.0 / 11.21.3 |
| Git | 2.56.1; global `user.name`/`user.email` **not set** |
| VS Code | 1.149.0 |
| WSL | **Not installed** |
| Docker, conda, uv, gh, Ollama, nvcc | Not installed |

## 4. Repository
- `D:\ADAPT-FYP-CS-18\FYP-CS-18-ADAPT` — `main`, clean, up to date with `origin` (3 commits; HEAD `488f6a6 Delete .gitignore`).
- 76 tracked files. Two modules: `AI Modules/LightGBM_Module/` and `AI Modules/PPO_Module/`. No backend, LLM or dashboard code yet.
- No secrets found in a pattern scan of `.py/.yaml/.sh` files.

## 5. Readiness verdict
| Workload | Ready? | Blocker |
|---|---|---|
| LightGBM train/predict | ❌ | No packages (KI-01), no datasets (KI-06) |
| PPO train/test | ❌ | No WSL / Python 3.10 / CyberBattleSim (KI-02) |
| PPO inference only | ❌ | Needs SB3 + CPU torch in a supported Python |
| LLM (Ollama) | ❌ | Ollama not installed; model must fit 4 GB |
| FastAPI backend | ❌ | Needs supported Python venv |
| React dashboard | ✅ toolchain present | — |

## 6. Suggested project structure (target)
```
FYP-CS-18-ADAPT/
├── CLAUDE.md  history.md  README.md  .gitignore  .env.example
├── docs/                      # architecture, decisions, setup, security, ML, roadmap, known issues
├── AI Modules/LightGBM_Module/  # existing (behavioral classifier)
├── AI Modules/PPO_Module/       # existing (adaptive deception agent)
├── LLM_Module/                # new: generator.py, prompts.py, config.yaml, tests/
├── Backend/                   # new: FastAPI
│   ├── app/ (main.py, api/routes, schemas, services, core/config+security, db)
│   └── tests/
├── Dashboard/                 # new: React + TypeScript (Vite)
├── data/                      # git-ignored: raw/, processed/
└── scripts/                   # cross-platform setup/run scripts (no hardcoded user paths)
```
Each new directory gets its own `history.md`. Keeping the existing module folder names avoids breaking imports;
renaming (e.g. to `ml/lightgbm`) would be a separate, approved decision.
