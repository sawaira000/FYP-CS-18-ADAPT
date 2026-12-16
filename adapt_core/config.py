"""Configuration loader: YAML file + environment variable overrides.

Overrides only apply to keys that already exist in the YAML file (unknown variables are ignored, so
unrelated ``ADAPT_*`` variables never leak into a module's config). The variable name is the key path
joined with ``_`` (or ``__``) and upper-cased, with the prefix in front::

    # config.yaml            # environment
    api:                     ADAPT_API_PORT=8001     (or ADAPT_API__PORT=8001)
      port: 8000
    log_level: INFO          ADAPT_LOG_LEVEL=DEBUG

Values are parsed as YAML scalars, so ``8001`` becomes an int and ``true`` a bool.
An optional ``.env`` file supplies variables that are not already set in the real environment.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Mapping, Optional, TypeVar, Union, overload

import yaml
from pydantic import BaseModel

LOGGER = logging.getLogger(__name__)
DEFAULT_PREFIX = "ADAPT_"

M = TypeVar("M", bound=BaseModel)
PathLike = Union[str, Path]


def read_env_file(path: PathLike) -> dict[str, str]:
    """Parse a simple ``KEY=VALUE`` .env file (comments, blank lines and surrounding quotes allowed)."""
    values: dict[str, str] = {}
    p = Path(path)
    if not p.is_file():
        return values
    for lineno, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep or not key.replace("_", "").isalnum():
            LOGGER.warning("%s:%d: ignoring malformed line", p, lineno)
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


def _parse_scalar(value: str) -> Any:
    """``"8001"`` -> 8001, ``"true"`` -> True, ``""`` -> None; anything structured stays a string."""
    try:
        parsed = yaml.safe_load(value)
    except yaml.YAMLError:
        return value
    return value if isinstance(parsed, (dict, list)) else parsed


def _apply_overrides(node: dict, env: Mapping[str, str], prefix: str, path: tuple[str, ...] = ()) -> None:
    for key, current in node.items():
        key_path = (*path, str(key))
        if isinstance(current, dict):
            _apply_overrides(current, env, prefix, key_path)
            continue
        for sep in ("__", "_"):
            name = prefix + sep.join(k.upper() for k in key_path)
            if name in env:
                node[key] = _parse_scalar(env[name])
                LOGGER.debug("config override %s -> %s", name, ".".join(key_path))
                break


@overload
def load_config(
    path: Optional[PathLike] = ...,
    *,
    model: type[M],
    env: Optional[Mapping[str, str]] = ...,
    env_file: Optional[PathLike] = ...,
    prefix: str = ...,
) -> M: ...
@overload
def load_config(
    path: Optional[PathLike] = ...,
    *,
    model: None = ...,
    env: Optional[Mapping[str, str]] = ...,
    env_file: Optional[PathLike] = ...,
    prefix: str = ...,
) -> dict[str, Any]: ...


def load_config(
    path: Optional[PathLike] = None,
    *,
    model: Optional[type[M]] = None,
    env: Optional[Mapping[str, str]] = None,
    env_file: Optional[PathLike] = None,
    prefix: str = DEFAULT_PREFIX,
) -> Union[M, dict[str, Any]]:
    """Load YAML config, apply env overrides, and optionally validate it with a Pydantic ``model``.

    ``env`` defaults to ``os.environ``; values from ``env_file`` are used only where ``env`` has no value.
    If ``model`` is given, model defaults fill keys missing from the YAML (those keys cannot be
    overridden by env because they are not in the file).
    """
    data: dict[str, Any] = {}
    if path is not None:
        p = Path(path)
        with p.open("r", encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh)
        if loaded is None:
            loaded = {}
        if not isinstance(loaded, dict):
            raise ValueError(f"{p}: expected a mapping at the top level")
        data = loaded

    merged_env: dict[str, str] = read_env_file(env_file) if env_file is not None else {}
    merged_env.update(os.environ if env is None else env)
    _apply_overrides(data, merged_env, prefix)

    if model is not None:
        return model.model_validate(data)
    return data
