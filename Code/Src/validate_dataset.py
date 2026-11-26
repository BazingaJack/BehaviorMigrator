#!/usr/bin/env python3
"""Check structural integrity of a collected dataset."""

import argparse
import csv
import gzip
import hashlib
import json
from pathlib import Path


def read_jsonl(path):
    with path.open() as stream:
        for line_number, line in enumerate(stream, 1):
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(f"{path}:{line_number}: invalid JSON") from error


def check(dataset: Path, metadata_dir: Path | None = None, source_only_override=False, write_manifest=True):
    errors = []
    warnings = []
    metadata_dir = metadata_dir or dataset
    with (metadata_dir / "projects.csv").open(newline="") as stream:
        rows = {row["project_id"]: row for row in csv.DictReader(stream)}
    split = json.loads((metadata_dir / "split.json").read_text())
    config = json.loads((metadata_dir / "collection_config.json").read_text())
    source_ids = set(split["source"])
    target_ids = set() if source_only_override else set(split["target"])
    source_only = source_only_override or config.get("scope") == "source_only"
    if source_ids & target_ids:
        errors.append("Source and Target overlap")
    if not source_ids or (not target_ids and not source_only):
        errors.append("Source or Target split is empty")
    if source_only and target_ids:
        errors.append("Source-only collection contains Target assignments")
    if (source_ids | target_ids) - rows.keys():
        errors.append("split references unknown projects")
    if not source_only and (len(source_ids) < 10 or len(target_ids) < 10):
        warnings.append("fewer than 10 Source or 10 Target projects")
    groups = split.get("groups", {})
    if {groups.get(x) for x in source_ids} & {groups.get(x) for x in target_ids}:
        errors.append("declared project group crosses Source and Target")
    source_hashes = {rows[x]["source_hash"] for x in source_ids if x in rows and rows[x]["source_hash"]}
    if not source_only and any(not rows[x]["source_hash"] for x in source_ids | target_ids if x in rows):
        warnings.append("source compilation hash comparison incomplete: one or more project hashes are missing")
    if source_hashes & {rows[x]["source_hash"] for x in target_ids if x in rows and rows[x]["source_hash"]}:
        errors.append("identical source compilation crosses Source and Target")
    tx_ids = set()
    task_ids = set()
    for project_id in sorted(source_ids):
        if rows[project_id]["status"] != "source":
            warnings.append(f"{project_id}: collection is partial")
        if rows[project_id].get("missing_compile_fields"):
            warnings.append(f"{project_id}: compiled material missing {rows[project_id]['missing_compile_fields']}")
        path = dataset / "source" / project_id / "transactions.jsonl"
        if not (dataset / "source" / project_id / "build" / "deployment.json").is_file():
            errors.append(f"{project_id}: Source deployment record missing")
        if not path.exists():
            errors.append(f"{project_id}: transactions.jsonl missing")
            continue
        count = 0
        for tx in read_jsonl(path):
            count += 1
            key = (tx["chain_id"], tx["tx_hash"])
            if key in tx_ids:
                errors.append(f"duplicate transaction: {key}")
            tx_ids.add(key)
            if tx.get("receipt", {}).get("status") != "0x1":
                errors.append(f"{project_id}: failed receipt included")
            block = int(tx["block_number"])
            if not config["start_block"] <= block <= config["end_block"]:
                errors.append(f"{project_id}: transaction outside window")
            effective_start = int(rows[project_id].get("effective_start_block") or config["start_block"])
            effective_end = int(rows[project_id].get("effective_end_block") or config["end_block"])
            if not effective_start <= block <= effective_end:
                errors.append(f"{project_id}: transaction outside project code version window")
            for kind in ("opcode", "call"):
                trace_path = dataset / tx["trace"][kind]
                if not trace_path.is_file():
                    errors.append(f"{project_id}: {kind} trace missing for {tx['tx_hash']}")
                    continue
                try:
                    with gzip.open(trace_path, "rt") as stream:
                        value = json.load(stream)
                    if kind == "opcode" and not value.get("structLogs"):
                        errors.append(f"{project_id}: empty opcode trace")
                    if kind == "call" and "type" not in value:
                        errors.append(f"{project_id}: invalid call trace")
                except (OSError, ValueError, json.JSONDecodeError):
                    errors.append(f"{project_id}: unreadable {kind} trace")
            for ref in tx.get("code_versions", {}).values():
                if not (dataset / ref / "standard_output.json").is_file():
                    errors.append(f"{project_id}: missing code version {ref}")
            if tx.get("missing_code"):
                warnings.append(f"{project_id}: {len(tx['missing_code'])} unresolved callee source(s) in {tx['tx_hash']}")
        if count != int(rows[project_id].get("trace_count") or 0):
            errors.append(f"{project_id}: trace count mismatch")
    for project_id in sorted(target_ids):
        if rows[project_id]["status"] != "target":
            warnings.append(f"{project_id}: collection is partial")
        if rows[project_id].get("missing_compile_fields"):
            warnings.append(f"{project_id}: compiled material missing {rows[project_id]['missing_compile_fields']}")
        path = dataset / "target" / project_id / "tasks.jsonl"
        if not (dataset / "target" / project_id / "build" / "deployment.json").is_file():
            errors.append(f"{project_id}: Target deployment record missing")
        if not path.exists():
            errors.append(f"{project_id}: tasks.jsonl missing")
            continue
        if (dataset / "target" / project_id / "transactions.jsonl").exists() or (dataset / "target" / project_id / "traces").exists():
            errors.append(f"{project_id}: target history leakage")
        count = 0
        for task in read_jsonl(path):
            count += 1
            if task["task_id"] in task_ids:
                errors.append(f"duplicate task: {task['task_id']}")
            task_ids.add(task["task_id"])
            if not task.get("function_signature") or not task.get("specification_locations"):
                errors.append(f"{project_id}: task has no function or specification location")
            for ref in task.get("specification_files", []):
                if not (dataset / ref).is_file():
                    errors.append(f"{project_id}: missing task material {ref}")
            for ref in task.get("specification_files", []):
                if ref.endswith("standard_input.json") and not (dataset / ref.replace("standard_input.json", "standard_output.json")).is_file():
                    errors.append(f"{project_id}: compiled output missing for {ref}")
        if count != int(rows[project_id].get("target_task_count") or 0):
            errors.append(f"{project_id}: task count mismatch")
    if not (dataset / "collection_log.csv").is_file():
        errors.append("collection log missing")
    if not tx_ids:
        errors.append("no Source transactions were saved")
    if not task_ids and not source_only:
        errors.append("no Target tasks were saved")
    report = {"valid_structure": not errors, "scope": "source_only" if source_only else "source_and_target", "formal_pipeline_ready": not errors and bool(source_ids) and bool(target_ids) and bool(task_ids), "source_projects": len(source_ids), "target_projects": len(target_ids), "transactions": len(tx_ids), "tasks": len(task_ids), "errors": errors, "warnings": list(dict.fromkeys(warnings))}
    report_name = "SOURCE_VALIDATION.json" if source_only_override else "VALIDATION.json"
    (metadata_dir / report_name).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    if not errors and write_manifest:
        # The manifest covers material and metadata, including traces. It deliberately omits itself and validation output.
        manifest = {}
        for path in sorted(dataset.rglob("*")):
            if path.is_file() and path.name not in ("MANIFEST.sha256", "VALIDATION.json"):
                digest = hashlib.sha256()
                with path.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
                manifest[str(path.relative_to(dataset))] = digest.hexdigest()
        (dataset / "MANIFEST.sha256").write_text("".join(f"{digest}  {path}\n" for path, digest in manifest.items()))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    args = parser.parse_args()
    report = check(args.dataset.resolve())
    print(f"Structure valid: {report['valid_structure']}; {report['source_projects']} Source; {report['target_projects']} Target; {report['transactions']} transactions; {report['tasks']} tasks")
    for error in report["errors"]:
        print("ERROR:", error)
    for warning in report["warnings"]:
        print("WARNING:", warning)
    raise SystemExit(0 if report["valid_structure"] else 1)


if __name__ == "__main__":
    main()
