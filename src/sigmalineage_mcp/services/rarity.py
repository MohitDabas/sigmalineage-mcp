from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path
from typing import Any


def load_csv_data(path: Path) -> list[dict[str, str]]:
    rows = []
    if path.is_dir():
        for csv_file in path.rglob("*.csv"):
            rows.extend(load_single_csv(csv_file))
    elif path.is_file():
        rows.extend(load_single_csv(path))
    return rows


def load_single_csv(csv_file: Path) -> list[dict[str, str]]:
    rows = []
    try:
        with open(csv_file, mode="r", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f)
            for row in reader:
                rows.append(row)
    except Exception:
        pass
    return rows


def extract_tuples(rows: list[dict[str, str]]) -> dict[str, list[tuple[str, ...]]]:
    families = {
        "process_dst_port_protocol": [],
        "user_channel_event_id": [],
        "url_host_process": [],
    }

    for row in rows:
        # 1. process_dst_port_protocol
        image = (row.get("Image") or row.get("ProcessName") or row.get("NewProcessName") or "").strip()
        dest_port = (row.get("DestPort") or row.get("DestinationPort") or "").strip()
        protocol = (row.get("Protocol") or "").strip()

        # 2. user_channel_event_id
        user = (row.get("User") or row.get("SubjectUserName") or row.get("TargetUserName") or "").strip()
        channel = (row.get("Channel") or "").strip()
        event_id = (row.get("EventID") or "").strip()

        # 3. url_host_process
        url = (row.get("url") or row.get("Url") or "").strip()
        host = (row.get("Computer") or row.get("DestinationHostname") or "").strip()

        if image or dest_port or protocol:
            families["process_dst_port_protocol"].append((image or "-", dest_port or "-", protocol or "-"))

        if user or channel or event_id:
            families["user_channel_event_id"].append((user or "-", channel or "-", event_id or "-"))

        if url or host or image:
            families["url_host_process"].append((url or "-", host or "-", image or "-"))

    return families


def compute_rare_events_with_baseline(
    *,
    target_csv_path: Path,
    baseline_csv_path: Path | None = None,
    max_results: int = 25,
    max_baseline_count: int = 2,
) -> dict[str, Any]:
    target_rows = load_csv_data(target_csv_path)
    if baseline_csv_path:
        baseline_rows = load_csv_data(baseline_csv_path)
    else:
        baseline_rows = target_rows

    N_target = len(target_rows)
    N_baseline = len(baseline_rows)

    target_families = extract_tuples(target_rows)
    baseline_families = extract_tuples(baseline_rows)

    results = {}

    for family_name in ["process_dst_port_protocol", "user_channel_event_id", "url_host_process"]:
        t_counts = Counter(target_families[family_name])
        b_counts = Counter(baseline_families[family_name])

        family_results = []
        for tup, t_count in t_counts.items():
            b_count = b_counts[tup]

            if b_count <= max_baseline_count:
                t_rate = t_count / max(N_target, 1)
                b_rate = b_count / max(N_baseline, 1)
                rarity_score = 1.0 / (b_count + 1.0)

                tup_str = " | ".join(tup)
                family_results.append({
                    "tuple": tup_str,
                    "target_count": t_count,
                    "baseline_count": b_count,
                    "target_rate": round(t_rate, 6),
                    "baseline_rate": round(b_rate, 6),
                    "rarity_score": round(rarity_score, 4),
                })

        family_results.sort(key=lambda x: (x["rarity_score"], x["target_count"], -x["baseline_count"]), reverse=True)
        results[family_name] = family_results[:max_results]

    return {
        "ok": True,
        "target_count": N_target,
        "baseline_count": N_baseline,
        "results": results,
    }
