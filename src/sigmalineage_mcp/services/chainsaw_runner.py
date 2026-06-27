from __future__ import annotations

import json
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any


def run_sigma_hunt(
    *,
    evtx_path: Path,
    sigma_rules_path: Path,
    mapping_path: Path,
    output_dir: Path,
) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    hunt_path = output_dir / "hunt.json"

    cmd = [
        "chainsaw",
        "hunt",
        str(sigma_rules_path),
        str(evtx_path),
        "--sigma",
        str(sigma_rules_path),
        "--mapping",
        str(mapping_path),
        "--output",
        str(hunt_path),
        "--json",
    ]
    completed = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if completed.returncode != 0:
        return {
            "ok": False,
            "error": "chainsaw_failed",
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "command": cmd,
        }

    hits: list[dict[str, Any]] = []
    if hunt_path.exists():
        raw = hunt_path.read_text(encoding="utf-8").strip()
        if raw:
            hits = json.loads(raw)

    by_rule = Counter(hit.get("name", "") for hit in hits if hit.get("name"))
    by_file = Counter(
        hit.get("document", {}).get("path", "") for hit in hits if hit.get("document", {}).get("path")
    )
    return {
        "ok": True,
        "hunt_json_path": str(hunt_path),
        "hit_count": len(hits),
        "top_rules": [{"rule": rule, "count": count} for rule, count in by_rule.most_common(10)],
        "top_source_files": [{"file": file, "count": count} for file, count in by_file.most_common(10)],
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }

