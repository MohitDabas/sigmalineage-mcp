from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastmcp import FastMCP

from sigmalineage_mcp.config import resolve_path
from sigmalineage_mcp.services.chainsaw_runner import run_sigma_hunt
from sigmalineage_mcp.services.lineage_runner import run_sigma_lineage as run_sigma_lineage_service
from sigmalineage_mcp.services.rarity import compute_rare_events_with_baseline

mcp = FastMCP(
    name="sigmalineage-mcp",
    instructions=(
        "MCP server for EVTX Sigma analytics with three tools: run_sigma, "
        "run_sigma_lineage, and rare_events_baseline."
    ),
)


def _project_root() -> Path:
    env = os.getenv("SIGMALINEAGE_PROJECT_ROOT")
    if env:
        return Path(env).resolve()
    # <project>/sigmalineage_mcp/src/sigmalineage_mcp/server.py -> <project>/sigmalineage_mcp
    return Path(__file__).resolve().parents[2]


@mcp.tool()
def run_sigma(
    evtx_path: str,
    sigma_rules_path: str,
    mapping_path: str,
    output_dir: str,
) -> dict[str, Any]:
    """
    Run Chainsaw Sigma hunt and return hunt.json summary.
    """
    project_root = _project_root()
    evtx = resolve_path(evtx_path, project_root)
    rules = resolve_path(sigma_rules_path, project_root)
    mapping = resolve_path(mapping_path, project_root)
    out = resolve_path(output_dir, project_root)
    return run_sigma_hunt(
        evtx_path=evtx,
        sigma_rules_path=rules,
        mapping_path=mapping,
        output_dir=out,
    )


@mcp.tool()
def run_sigma_lineage(
    evtx_path: str,
    sigma_rules_path: str,
    mapping_path: str,
    output_dir: str,
    levels: int = 5,
    skip_hunt: bool = False,
) -> dict[str, Any]:
    """
    Run Sigma hunt + process lineage tracing and return process_lineage paths/summary.
    """
    project_root = _project_root()
    evtx = resolve_path(evtx_path, project_root)
    rules = resolve_path(sigma_rules_path, project_root)
    mapping = resolve_path(mapping_path, project_root)
    out = resolve_path(output_dir, project_root)
    return run_sigma_lineage_service(
        project_root=project_root,
        evtx_path=evtx,
        sigma_rules_path=rules,
        mapping_path=mapping,
        output_dir=out,
        levels=levels,
        skip_hunt=skip_hunt,
    )


@mcp.tool()
def rare_events_baseline(
    target_csv_path: str,
    baseline_csv_path: str | None = None,
    max_results: int = 25,
    max_baseline_count: int = 2,
) -> dict[str, Any]:
    """
    Return rare tuple events with baseline frequencies from parsed CSV data.
    """
    project_root = _project_root()
    target = resolve_path(target_csv_path, project_root)
    baseline = resolve_path(baseline_csv_path, project_root) if baseline_csv_path else None
    return compute_rare_events_with_baseline(
        target_csv_path=target,
        baseline_csv_path=baseline,
        max_results=max_results,
        max_baseline_count=max_baseline_count,
    )


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()

