#!/usr/bin/env python3
"""Freeze the existing dataset and prepare downstream input queues.

This command is deliberately offline.  It never fills missing samples and
never calls an RPC, Etherscan, or Sourcify.  It reconciles the project index
with artifacts already on disk, validates those artifacts, and creates the
input manifests for Historical Behavior Mining and ExpectedBehavior
extraction.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import gzip
import hashlib
import json
import os
from collections import defaultdict
import shutil
from pathlib import Path

from build_dataset import FIELDS, write_json, write_jsonl
from validate_dataset import check


ROOT = Path(__file__).resolve().parents[2]


def read_csv(path: Path):
    if not path.is_file():
        return {}
    try:
        with path.open(newline="") as stream:
            return {row["project_id"]: row for row in csv.DictReader(stream) if row.get("project_id")}
    except (OSError, csv.Error, KeyError):
        return {}


def read_jsonl(path: Path):
    if not path.is_file():
        return []
    rows = []
    with path.open() as stream:
        for line_number, line in enumerate(stream, 1):
            if line.strip():
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError as error:
                    raise ValueError(f"{path}:{line_number}: invalid JSON") from error
    return rows


def merge_project_rows(dataset: Path):
    seeds = read_csv(dataset / "seed_candidates.csv")
    current = read_csv(dataset / "projects.csv")
    project_ids = list(seeds)
    for source in (current,):
        project_ids.extend(project_id for project_id in source if project_id not in project_ids)
    merged = {}
    for project_id in project_ids:
        row = {field: "" for field in FIELDS}
        for source in (seeds.get(project_id, {}), current.get(project_id, {})):
            for field in FIELDS:
                if source.get(field) not in (None, ""):
                    row[field] = source[field]
        row["project_id"] = project_id
        row["group_id"] = row.get("group_id") or project_id
        merged[project_id] = row
    return merged


def candidate_count(base: Path, fallback: str):
    stats = base / "build" / "discovery_stats.json"
    if stats.is_file():
        return json.loads(stats.read_text()).get("successful_candidates", 0)
    path = base / "build" / "candidates.json.gz"
    try:
        with gzip.open(path, "rt") as stream:
            value = json.load(stream)
        return len(value.get("candidates", {}))
    except (OSError, ValueError, TypeError, AttributeError):
        try:
            return int(fallback or 0)
        except (TypeError, ValueError):
            return 0


def trace_attempts(dataset: Path):
    attempts = defaultdict(set)
    path = dataset / "collection_log.csv"
    if not path.is_file():
        return attempts
    try:
        with path.open(newline="") as stream:
            for row in csv.DictReader(stream):
                item = row.get("item", "")
                if row.get("stage") == "trace" and item.startswith("0x") and len(item) == 66:
                    attempts[row.get("project_id", "")].add(item)
    except (OSError, csv.Error):
        pass
    return attempts


def trace_pair_exists(dataset: Path, transaction: dict):
    try:
        return all((dataset / transaction["trace"][kind]).is_file() for kind in ("opcode", "call"))
    except (KeyError, TypeError):
        return False


def write_projects(path: Path, rows):
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows({field: row.get(field, "") for field in FIELDS} for row in rows)
    temporary.replace(path)


def prepare(dataset: Path, output: Path, metadata_dir: Path | None = None):
    metadata_dir = metadata_dir or dataset
    split = json.loads((metadata_dir / "split.json").read_text())
    config_path = metadata_dir / "collection_config.json"
    config = json.loads(config_path.read_text())
    rows_by_id = merge_project_rows(metadata_dir)
    attempts = trace_attempts(dataset)
    source_ids = set(split.get("source", []))
    target_ids = set(split.get("target", []))
    source_transactions = {}
    transaction_hashes = {}
    target_tasks = {}

    for project_id in source_ids:
        row = rows_by_id[project_id]
        base = dataset / "source" / project_id
        transactions_path = base / "transactions.jsonl"
        # A selected Source can have no retained samples.
        # Keep an explicit empty index so validation and downstream readers can
        # distinguish that case from a damaged or never-attempted directory.
        if metadata_dir == dataset and not transactions_path.exists() and (base / "build" / "deployment.json").is_file():
            write_jsonl(transactions_path, [])
        if metadata_dir != dataset and transactions_path.is_file():
            data = transactions_path.read_bytes()
            transaction_hashes[transactions_path] = hashlib.sha256(data).hexdigest()
            transactions = [json.loads(line) for line in data.splitlines() if line.strip()]
        else:
            transactions = read_jsonl(transactions_path)
        trace_count = sum(trace_pair_exists(dataset, transaction) for transaction in transactions)
        source_transactions[project_id] = transactions
        row["candidate_count"] = candidate_count(base, row.get("candidate_count", ""))
        row["sample_count"] = len(transactions)
        row["trace_count"] = trace_count
        row["trace_attempt_count"] = max(len(transactions), len(attempts.get(project_id, ())))
        deployment_ok = (base / "build" / "deployment.json").is_file()
        if transactions and trace_count == len(transactions) and deployment_ok:
            row["status"] = "source"
            row["reason"] = f"snapshot uses {len(transactions)} available verified transaction(s)"
        else:
            row["status"] = "partial_source"
            problems = []
            if not transactions:
                problems.append("no saved transaction")
            if trace_count != len(transactions):
                problems.append(f"{len(transactions) - trace_count} transaction(s) lack a trace pair")
            if not deployment_ok:
                problems.append("deployment record missing")
            row["reason"] = "; ".join(problems) or "source material incomplete"

    for project_id in target_ids:
        row = rows_by_id[project_id]
        base = dataset / "target" / project_id
        tasks = read_jsonl(base / "tasks.jsonl")
        target_tasks[project_id] = tasks
        row["target_task_count"] = len(tasks)
        deployment_ok = (base / "build" / "deployment.json").is_file()
        if tasks and deployment_ok:
            row["status"] = "target"
            row["reason"] = ""
        else:
            row["status"] = "partial_target"
            row["reason"] = "no saved task" if not tasks else "deployment record missing"

    for project_id, row in rows_by_id.items():
        if project_id not in source_ids | target_ids and row.get("status") in {"eligible", "source", "partial_source", "target", "partial_target"}:
            row["status"] = "excluded"
            row["reason"] = "not selected in the fixed Source/Target split"

    ordered_rows = list(rows_by_id.values())
    write_projects(metadata_dir / "projects.csv", ordered_rows)
    created = dt.datetime.now(dt.timezone.utc).isoformat()
    config["dataset_state"] = "frozen_snapshot"
    config["snapshot_created_utc"] = created
    config["snapshot_policy"] = "use all currently saved structurally valid records; do not require reaching the per-Source sampling cap"
    write_json(config_path, config)

    if metadata_dir != dataset:
        check(dataset, metadata_dir, source_only_override=True, write_manifest=False)
    report = check(dataset, metadata_dir, write_manifest=metadata_dir == dataset)
    if not report["valid_structure"]:
        return report, None

    output.mkdir(parents=True, exist_ok=True)
    mining_rows = []
    for project_id in split.get("source", []):
        project = rows_by_id[project_id]
        for index, transaction in enumerate(source_transactions.get(project_id, []), 1):
            if not trace_pair_exists(dataset, transaction):
                continue
            code_refs_ok = all((dataset / ref / "standard_output.json").is_file() for ref in transaction.get("code_versions", {}).values())
            mining_rows.append({
                "input_id": f"{project_id}:{transaction['tx_hash']}",
                "project_id": project_id,
                "transaction_index": index,
                "chain_id": transaction.get("chain_id"),
                "tx_hash": transaction["tx_hash"],
                "entry_group": transaction.get("entry_group"),
                "transaction_file": os.path.relpath(dataset / "source" / project_id / "transactions.jsonl", ROOT),
                "opcode_trace": transaction["trace"]["opcode"],
                "call_trace": transaction["trace"]["call"],
                "code_versions": transaction.get("code_versions", {}),
                "missing_code": transaction.get("missing_code", []),
                "analysis_ready": code_refs_ok and not project.get("missing_compile_fields") and transaction.get("analysis_ready", True),
            })

    expected_rows = []
    for project_id in split.get("target", []):
        for index, task in enumerate(target_tasks.get(project_id, []), 1):
            expected_rows.append({
                **task,
                "task_index": index,
                "task_file": os.path.relpath(dataset / "target" / project_id / "tasks.jsonl", ROOT),
            })

    write_jsonl(output / "historical_behavior_mining.jsonl", mining_rows)
    write_jsonl(output / "expected_behavior_tasks.jsonl", expected_rows)
    manifest_path = metadata_dir / "MANIFEST.sha256"
    if metadata_dir != dataset:
        paths = {metadata_dir / name for name in ("projects.csv", "split.json", "collection_config.json")}
        for project_id, transactions in source_transactions.items():
            paths.add(dataset / "source" / project_id / "transactions.jsonl")
            paths.add(dataset / "source" / project_id / "build" / "deployment.json")
            for tx in transactions:
                paths.update(dataset / tx["trace"][kind] for kind in ("opcode", "call"))
                for ref in tx.get("code_versions", {}).values():
                    paths.update(path for path in (dataset / ref).rglob("*") if path.is_file())
        for project_id in target_ids:
            paths.update(path for path in (dataset / "target" / project_id).rglob("*") if path.is_file())
        manifest = []
        for path in sorted(paths):
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            label = ("metadata/" + str(path.relative_to(metadata_dir))) if path.is_relative_to(metadata_dir) else str(path.relative_to(dataset))
            recorded_digest = transaction_hashes.get(path, digest.hexdigest())
            if recorded_digest != digest.hexdigest():
                warning = f"{path.parent.name}: transactions changed while preparing; regenerate inputs"
                report["warnings"].append(warning)
            manifest.append(f"{recorded_digest}  {label}\n")
        manifest_path.write_text("".join(manifest))
        write_json(metadata_dir / "VALIDATION.json", report)
    manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest() if manifest_path.is_file() else None
    phase_config = {
        "created_utc": created,
        "dataset": os.path.relpath(dataset, ROOT),
        "dataset_manifest_sha256": manifest_hash,
        "state": "prepared",
        "source_projects_in_fixed_split": len(source_ids),
        "source_projects_with_transactions": sum(bool(source_transactions.get(project_id)) for project_id in source_ids),
        "historical_transactions": len(mining_rows),
        "analysis_ready_transactions": sum(bool(row["analysis_ready"]) for row in mining_rows),
        "target_projects": len(target_ids),
        "expected_behavior_tasks": len(expected_rows),
        "next_stages": [
            "historical_behavior_mining",
            "expected_behavior_extraction",
            "behavior_retrieval",
            "setup_recovery",
            "test_synthesis",
        ],
    }
    if metadata_dir != dataset:
        phase_config["metadata_dir"] = os.path.relpath(metadata_dir, output)
    write_json(output / "pipeline_config.json", phase_config)
    summary = [
        "# Prepared dataset inputs",
        "",
        f"Prepared at: `{created}`",
        "",
        f"- Fixed Source projects: {len(source_ids)}",
        f"- Source projects with saved transactions: {phase_config['source_projects_with_transactions']}",
        f"- Structurally valid historical transactions queued: {len(mining_rows)}",
        f"- Transactions with complete primary compile fields: {phase_config['analysis_ready_transactions']}",
        f"- Target projects: {len(target_ids)}",
        f"- ExpectedBehavior tasks queued: {len(expected_rows)}",
        "",
        "This snapshot uses the records already saved on disk; see the collection configuration for the sampling budget.",
    ]
    (output / "README.md").write_text("\n".join(summary) + "\n")
    return report, phase_config


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--metadata", type=Path, required=True, help="directory containing projects.csv, split.json and collection_config.json")
    parser.add_argument("--output", type=Path, required=True, help="new snapshot and input directory")
    args = parser.parse_args()
    dataset, output = args.dataset.resolve(), args.output.resolve()
    if output.is_relative_to(dataset):
        parser.error("output must be outside the dataset")
    output.mkdir(parents=True, exist_ok=False)
    metadata = output / "metadata"
    metadata.mkdir()
    for name in ("projects.csv", "split.json", "collection_config.json"):
        shutil.copyfile(args.metadata / name, metadata / name)
    report, phase_config = prepare(dataset, output, metadata)
    print(
        f"Existing dataset validation: {report['valid_structure']}; "
        f"{report['transactions']} transactions; {report['tasks']} target tasks",
        flush=True,
    )
    for error in report["errors"]:
        print("ERROR:", error, flush=True)
    for warning in report["warnings"]:
        print("WARNING:", warning, flush=True)
    if not report["valid_structure"]:
        raise SystemExit(1)
    print(
        f"Downstream input prepared: {phase_config['historical_transactions']} historical transactions, "
        f"{phase_config['expected_behavior_tasks']} target tasks. See {args.output.resolve()}",
        flush=True,
    )


if __name__ == "__main__":
    main()
