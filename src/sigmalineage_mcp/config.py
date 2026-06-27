from __future__ import annotations

from pathlib import Path


def resolve_path(path: str, base_dir: str | Path | None = None) -> Path:
    raw = Path(path)
    if raw.is_absolute():
        return raw
    if base_dir is None:
        return raw.resolve()
    return (Path(base_dir) / raw).resolve()

