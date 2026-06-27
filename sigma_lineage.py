#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any


def parse_pid(val: Any) -> int:
    if not val:
        return 0
    val_str = str(val).strip()
    if val_str.startswith("0x") or val_str.startswith("0X"):
        try:
            return int(val_str, 16)
        except ValueError:
            return 0
    try:
        return int(float(val_str))
    except ValueError:
        return 0


def parse_time(time_str: str) -> datetime | None:
    if not time_str:
        return None
    time_str = time_str.strip()
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
    ):
        try:
            s = time_str
            if s.endswith("Z"):
                s = s[:-1]
            if "T" in s:
                s = s.replace("T", " ")
            if "." in s:
                parts = s.split(".")
                parts[1] = parts[1][:6]
                s = ".".join(parts)
            return datetime.strptime(s, "%Y-%m-%d %H:%M:%S.%f" if "." in s else "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
    return None


def get_event_id(event_dict: dict) -> int:
    system = event_dict.get("Event", {}).get("System", {})
    eid = system.get("EventID")
    if isinstance(eid, dict):
        eid = eid.get("#text")
    try:
        return int(eid)
    except (ValueError, TypeError):
        return 0


def extract_process_from_event(event_dict: dict, computer: str, system_time: str) -> dict[str, Any] | None:
    eid = get_event_id(event_dict)
    event_data = event_dict.get("Event", {}).get("EventData", {})
    if not event_data:
        return None

    if eid == 1:
        # Sysmon
        guid = event_data.get("ProcessGuid")
        pid = parse_pid(event_data.get("ProcessId"))
        image = event_data.get("Image")
        cmd_line = event_data.get("CommandLine")
        parent_guid = event_data.get("ParentProcessGuid")
        parent_pid = parse_pid(event_data.get("ParentProcessId"))
        parent_image = event_data.get("ParentImage")
        parent_cmd_line = event_data.get("ParentCommandLine")
        user = event_data.get("User")
        time_str = event_data.get("UtcTime") or system_time

        return {
            "guid": guid,
            "pid": pid,
            "image": image,
            "command_line": cmd_line,
            "parent_guid": parent_guid,
            "parent_pid": parent_pid,
            "parent_image": parent_image,
            "parent_command_line": parent_cmd_line,
            "time": time_str,
            "computer": computer,
            "user": user,
        }
    elif eid == 4688:
        # Security log
        pid = parse_pid(event_data.get("NewProcessId"))
        image = event_data.get("NewProcessName")
        cmd_line = event_data.get("CommandLine")
        parent_pid = parse_pid(event_data.get("ProcessId"))
        user = event_data.get("SubjectUserName") or event_data.get("TargetUserName")
        time_str = system_time

        return {
            "guid": None,
            "pid": pid,
            "image": image,
            "command_line": cmd_line,
            "parent_guid": None,
            "parent_pid": parent_pid,
            "parent_image": None,
            "parent_cmd_line": None,
            "time": time_str,
            "computer": computer,
            "user": user,
        }
    return None


def find_keys_in_dict(d: Any, target_keys: set[str], results: dict[str, Any]) -> None:
    if isinstance(d, dict):
        for k, v in d.items():
            if k in target_keys and k not in results:
                results[k] = v
            find_keys_in_dict(v, target_keys, results)
    elif isinstance(d, list):
        for item in d:
            find_keys_in_dict(item, target_keys, results)


def find_parent_key(processes: dict, computer: str, parent_pid: int, child_time_str: str) -> str | None:
    child_time = parse_time(child_time_str)
    best_key = None
    min_diff = None

    for key, proc in processes.items():
        if proc["computer"] == computer and proc["pid"] == parent_pid:
            if not child_time:
                return key
            proc_time = parse_time(proc["time"])
            if proc_time:
                diff = (child_time - proc_time).total_seconds()
                if diff >= 0:
                    if min_diff is None or diff < min_diff:
                        min_diff = diff
                        best_key = key

    return best_key


def main() -> None:
    parser = argparse.ArgumentParser(description="Sigma Lineage Tracer")
    parser.add_argument("--evtx-path", required=True, type=Path)
    parser.add_argument("--sigma-rules", required=True, type=Path)
    parser.add_argument("--mapping", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--levels", type=int, default=5)
    parser.add_argument("--skip-hunt", action="store_true")

    args = parser.parse_args()

    args.output_dir.mkdir(parents=True, exist_ok=True)
    hunt_path = args.output_dir / "hunt.json"

    # 1. Run Chainsaw Hunt if not skipped
    if not args.skip_hunt:
        cmd = [
            "chainsaw",
            "hunt",
            str(args.sigma_rules),
            str(args.evtx_path),
            "--sigma",
            str(args.sigma_rules),
            "--mapping",
            str(args.mapping),
            "--output",
            str(hunt_path),
            "--json",
        ]
        completed = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if completed.returncode != 0:
            print(f"Error running chainsaw: {completed.stderr}", file=sys.stderr)
            sys.exit(1)

    # 2. Parse EVTX Files
    evtx_files = []
    if args.evtx_path.is_dir():
        evtx_files = list(args.evtx_path.rglob("*.evtx"))
    elif args.evtx_path.is_file():
        evtx_files = [args.evtx_path]

    processes = {}
    indexed_events = 0
    evtx_files_indexed = 0

    from evtx import PyEvtxParser

    for evtx_file in evtx_files:
        try:
            parser_evtx = PyEvtxParser(str(evtx_file))
            evtx_files_indexed += 1
            for record in parser_evtx.records_json():
                indexed_events += 1
                try:
                    event_dict = json.loads(record["data"])
                    system = event_dict.get("Event", {}).get("System", {})
                    computer = system.get("Computer", "")
                    system_time = system.get("TimeCreated", {}).get("#attributes", {}).get("SystemTime", "")

                    proc = extract_process_from_event(event_dict, computer, system_time)
                    if proc:
                        # Create unique key
                        if proc["guid"]:
                            key = proc["guid"]
                        else:
                            key = f"{computer}:{proc['pid']}:{proc['time']}"

                        processes[key] = proc

                        # Pre-populate parent if GUID style and parent details exist
                        if proc["parent_guid"] and proc["parent_guid"] not in processes:
                            processes[proc["parent_guid"]] = {
                                "guid": proc["parent_guid"],
                                "pid": proc["parent_pid"],
                                "image": proc["parent_image"] or "-",
                                "command_line": proc["parent_command_line"] or "-",
                                "parent_guid": None,
                                "parent_pid": 0,
                                "parent_image": None,
                                "parent_command_line": None,
                                "time": "",
                                "computer": computer,
                                "user": "",
                            }
                except Exception:
                    continue
        except Exception as e:
            print(f"Warning: failed to parse {evtx_file}: {e}", file=sys.stderr)

    # Resolve parent connections
    for key, proc in processes.items():
        if proc.get("parent_guid"):
            proc["parent_key"] = proc["parent_guid"]
        else:
            p_pid = proc.get("parent_pid")
            if p_pid:
                p_key = find_parent_key(processes, proc["computer"], p_pid, proc["time"])
                if p_key:
                    proc["parent_key"] = p_key

    # 3. Load Hunt hits
    hits = []
    if hunt_path.exists():
        try:
            raw = hunt_path.read_text(encoding="utf-8").strip()
            if raw:
                hits = json.loads(raw)
        except Exception as e:
            print(f"Warning: failed to load hunt.json: {e}", file=sys.stderr)

    # 4. Process Lineage Tracing
    lineages = []
    for hit in hits:
        hit_fields = {}
        find_keys_in_dict(
            hit,
            {"ProcessGuid", "ProcessId", "NewProcessId", "Computer", "UtcTime", "SystemTime", "DestinationHostname"},
            hit_fields,
        )

        guid = hit_fields.get("ProcessGuid")
        pid = parse_pid(hit_fields.get("ProcessId") or hit_fields.get("NewProcessId"))
        computer = hit_fields.get("Computer") or hit_fields.get("DestinationHostname") or ""
        time_str = hit_fields.get("UtcTime") or hit_fields.get("SystemTime") or ""

        # Find best starting process key
        start_key = None
        if guid and guid in processes:
            start_key = guid
        elif pid and computer:
            start_key = find_parent_key(processes, computer, pid, time_str)
            if not start_key:
                # fall back to any match with same pid and computer
                for key, proc in processes.items():
                    if proc["computer"] == computer and proc["pid"] == pid:
                        start_key = key
                        break

        if not start_key:
            # Create a virtual node for the hit itself if we couldn't find it in parsed processes
            image = hit.get("document", {}).get("event", {}).get("Event", {}).get("EventData", {}).get("Image", "Unknown")
            cmd_line = (
                hit.get("document", {}).get("event", {}).get("Event", {}).get("EventData", {}).get("CommandLine") or "-"
            )
            virtual_key = f"virtual:{computer}:{pid}:{time_str}"
            processes[virtual_key] = {
                "guid": guid,
                "pid": pid,
                "image": image,
                "command_line": cmd_line,
                "parent_guid": None,
                "parent_pid": 0,
                "parent_image": None,
                "parent_command_line": None,
                "time": time_str,
                "computer": computer,
                "user": "",
            }
            start_key = virtual_key

        # Trace parents
        path = []
        current_key = start_key
        visited = set()
        level = 0
        while current_key and current_key not in visited and level <= args.levels:
            visited.add(current_key)
            proc = processes.get(current_key)
            if not proc:
                break
            path.append(
                {
                    "level": level,
                    "guid": proc.get("guid"),
                    "pid": proc["pid"],
                    "image": proc["image"] or "-",
                    "command_line": proc["command_line"] or "-",
                    "time": proc["time"],
                    "user": proc["user"] or "-",
                }
            )
            current_key = proc.get("parent_key")
            level += 1

        lineages.append(
            {
                "rule_name": hit.get("name", "Unknown Rule"),
                "timestamp": time_str,
                "computer": computer,
                "hit_process": {
                    "pid": pid,
                    "image": processes[start_key]["image"],
                    "command_line": processes[start_key]["command_line"],
                    "guid": guid,
                },
                "path": path,
            }
        )

    # 5. Output Results
    # JSON
    output_json = {
        "meta": {
            "sigma_hit_count": len(hits),
            "evtx_files_indexed": evtx_files_indexed,
            "indexed_events": indexed_events,
            "levels": args.levels,
        },
        "lineages": lineages,
    }

    lineage_json_path = args.output_dir / "process_lineage.json"
    lineage_json_path.write_text(json.dumps(output_json, indent=2), encoding="utf-8")

    # MD Report
    md_lines = ["# Sigma Process Lineage Report\n"]
    md_lines.append(f"- **Total Sigma Hits**: {len(hits)}")
    md_lines.append(f"- **Indexed EVTX Files**: {evtx_files_indexed}")
    md_lines.append(f"- **Indexed Events**: {indexed_events}\n")

    for idx, lin in enumerate(lineages):
        md_lines.append(f"## Hit #{idx + 1}: {lin['rule_name']}")
        md_lines.append(f"- **Timestamp**: {lin['timestamp']}")
        md_lines.append(f"- **Computer**: {lin['computer']}")
        md_lines.append("- **Lineage Tree**:")
        md_lines.append("```text")

        reversed_path = list(reversed(lin["path"]))
        for p_idx, node in enumerate(reversed_path):
            indent = "  " * p_idx
            prefix = indent
            if p_idx > 0:
                prefix = indent[:-2] + "└─ "
            marker = " (HIT)" if node["level"] == 0 else ""
            img_name = Path(node["image"]).name
            md_lines.append(f"{prefix}[{img_name} (PID: {node['pid']})]{marker} - {node['command_line']}")

        md_lines.append("```\n")

    lineage_md_path = args.output_dir / "process_lineage.md"
    lineage_md_path.write_text("\n".join(md_lines), encoding="utf-8")


if __name__ == "__main__":
    main()
