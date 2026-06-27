from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any


def run_sigma_lineage(
    *,
    project_root: Path,
    evtx_path: Path,
    sigma_rules_path: Path,
    mapping_path: Path,
    output_dir: Path,
    levels: int = 5,
    skip_hunt: bool = False,
) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    script_path = project_root / "sigma_lineage.py"
    if not script_path.exists():
        script_path = project_root / "sigmalineage_mcp" / "sigma_lineage.py"
    if not script_path.exists():
        return {
            "ok": False,
            "error": "sigma_lineage_script_missing",
            "script_path": str(script_path),
        }

    cmd = [
        "python",
        str(script_path),
        "--evtx-path",
        str(evtx_path),
        "--sigma-rules",
        str(sigma_rules_path),
        "--mapping",
        str(mapping_path),
        "--output-dir",
        str(output_dir),
        "--levels",
        str(levels),
    ]
    if skip_hunt:
        cmd.append("--skip-hunt")

    completed = subprocess.run(cmd, check=False, capture_output=True, text=True, cwd=project_root)
    if completed.returncode != 0:
        return {
            "ok": False,
            "error": "sigma_lineage_failed",
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "command": cmd,
        }

    lineage_json_path = output_dir / "process_lineage.json"
    lineage_md_path = output_dir / "process_lineage.md"
    hunt_json_path = output_dir / "hunt.json"

    meta: dict[str, Any] = {}
    if lineage_json_path.exists():
        raw = lineage_json_path.read_text(encoding="utf-8")
        meta = json.loads(raw).get("meta", {})

    return {
        "ok": True,
        "hunt_json_path": str(hunt_json_path),
        "process_lineage_json_path": str(lineage_json_path),
        "process_lineage_md_path": str(lineage_md_path),
        "sigma_hit_count": meta.get("sigma_hit_count"),
        "indexed_evtx_files": meta.get("evtx_files_indexed"),
        "indexed_events": meta.get("indexed_events"),
        "levels": meta.get("levels", levels),
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }

