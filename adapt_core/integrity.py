"""SHA-256 integrity checks for model files.

Pickled models (``.pkl``) and SB3 archives (``.zip``) can execute code when loaded, so a module should
only load a model whose hash matches the manifest written when the model was trained::

    from adapt_core.integrity import write_manifest, verify_file
    write_manifest("AI Modules/LightGBM_Module/models")          # after training
    verify_file("AI Modules/LightGBM_Module/models/lgbm_adapt.pkl")  # before loading
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Iterable, Optional, Union

from ._base import utc_now

MANIFEST_NAME = "MANIFEST.sha256.json"
DEFAULT_PATTERNS: tuple[str, ...] = ("*.pkl", "*.joblib", "*.zip", "*.pt", "*.onnx", "*.gguf")
_CHUNK = 1024 * 1024

PathLike = Union[str, Path]


class IntegrityError(Exception):
    """A file is missing from the manifest or its hash does not match."""


def sha256_file(path: PathLike) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def write_manifest(directory: PathLike, patterns: Iterable[str] = DEFAULT_PATTERNS) -> Path:
    """Hash every matching file under ``directory`` (recursively) into ``MANIFEST.sha256.json``."""
    root = Path(directory)
    if not root.is_dir():
        raise NotADirectoryError(root)
    files: dict[str, str] = {}
    for pattern in patterns:
        for f in sorted(root.rglob(pattern)):
            if f.is_file():
                files[f.relative_to(root).as_posix()] = sha256_file(f)
    manifest = {"algorithm": "sha256", "created": utc_now().isoformat(), "files": dict(sorted(files.items()))}
    out = root / MANIFEST_NAME
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return out


def _find_manifest(path: Path) -> Path:
    for parent in path.parents:
        candidate = parent / MANIFEST_NAME
        if candidate.is_file():
            return candidate
    raise IntegrityError(f"no {MANIFEST_NAME} found above {path}")


def verify_file(path: PathLike, manifest: Optional[PathLike] = None) -> str:
    """Return the file's hash if it matches the manifest; raise ``IntegrityError`` otherwise.

    Without ``manifest``, the nearest ``MANIFEST.sha256.json`` in a parent folder is used.
    """
    p = Path(path).resolve()
    if not p.is_file():
        raise IntegrityError(f"file not found: {p}")
    m = Path(manifest).resolve() if manifest else _find_manifest(p)
    try:
        data = json.loads(m.read_text(encoding="utf-8"))
        files = data["files"]
    except (OSError, ValueError, KeyError) as exc:
        raise IntegrityError(f"unreadable manifest {m}: {exc}") from exc
    try:
        key = p.relative_to(m.parent).as_posix()
    except ValueError as exc:
        raise IntegrityError(f"{p} is not inside the manifest folder {m.parent}") from exc
    expected = files.get(key)
    if expected is None:
        raise IntegrityError(f"{key} is not listed in {m.name}")
    actual = sha256_file(p)
    if actual != expected:
        raise IntegrityError(f"hash mismatch for {key}: file changed since the manifest was written")
    return actual
