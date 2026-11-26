#!/usr/bin/env python3
"""Create a concise machine-readable and Markdown downstream result summary."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

from common import OUTPUT, read_jsonl, write_json


def load_json(path):
    return json.loads(path.read_text()) if path.is_file() else {}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    instances = list(read_jsonl(args.output / "behavior_instances.jsonl"))
    templates = list(read_jsonl(args.output / "behavior_templates.jsonl"))
    expected = list(read_jsonl(args.output / "expected_behaviors.jsonl"))
    extraction_failures_path = args.output / "expected_behavior_failures.jsonl"
    extraction_failures = list(read_jsonl(extraction_failures_path)) if extraction_failures_path.is_file() else []
    retrievals = list(read_jsonl(args.output / "retrievals.jsonl"))
    realizations = list(read_jsonl(args.output / "setup_realizations.jsonl"))
    plans = list(read_jsonl(args.output / "test_plans.jsonl"))
    executions = list(read_jsonl(args.output / "execution_results.jsonl"))
    run = load_json(args.output / "PIPELINE_RUN.json")
    validation = load_json(args.output / "PIPELINE_VALIDATION.json")
    condition = load_json(args.output / "EXPERIMENT_CONDITION.json")
    mining = load_json(args.output / "mining_summary.json")
    materialization = load_json(args.output / "foundry_materialization_summary.json")
    execution_summary = load_json(args.output / "execution_summary.json")

    source_projects = defaultdict(lambda: {"instances": 0, "templates": 0})
    for item in instances:
        source_projects[item["project_id"]]["instances"] += 1
    for item in templates:
        source_projects[item["project_id"]]["templates"] += 1
    target_projects = defaultdict(lambda: {"tasks": 0, "matched": 0, "realizations": 0, "executions": Counter()})
    retrieval_by_task = {item["task_id"]: item for item in retrievals}
    for item in expected:
        project = target_projects[item["project_id"]]
        project["tasks"] += 1
        project["matched"] += bool(retrieval_by_task.get(item["task_id"], {}).get("selected"))
    for item in extraction_failures:
        project = target_projects[item.get("project_id") or "unknown"]
        project["tasks"] += 1
        project["executions"]["generation_failure"] += 1
    for item in realizations:
        project_id = next((expected_item["project_id"] for expected_item in expected if expected_item["task_id"] == item["task_id"]), "unknown")
        target_projects[project_id]["realizations"] += 1
    expected_project = {item["task_id"]: item["project_id"] for item in expected}
    for item in executions:
        target_projects[expected_project.get(item["task_id"], "unknown")]["executions"][item["status"]] += 1

    selected = [candidate for item in retrievals for candidate in item.get("selected", [])]
    derivation_statuses = Counter(item.get('analysis', {}).get('status', 'unknown') for item in realizations)
    execution_counts = Counter(item["status"] for item in executions)
    if extraction_failures:
        execution_counts["generation_failure"] += len(extraction_failures)
    summary = {
        "mode": {"method": run.get("method_mode"), "planner": run.get("planner_mode", run.get("method_mode")), "embedding": run.get("embedding_mode"), "llm_model": run.get("llm_model"), "embedding_model": run.get("embedding_model")},
        "condition": condition,
        "agent": {"materialization": materialization.get("agent"), "execution": execution_summary.get("agent")},
        "validation": {"valid_structure": validation.get("valid_structure"), "execution_ready": validation.get("execution_ready"), "errors": len(validation.get("errors", [])), "warnings": validation.get("warnings", [])},
        "source": {
            "transactions": mining.get("successful_transactions", 0),
            "behavior_instances": len(instances),
            "behavior_templates": len(templates),
            "instances_with_multiple_observed_source_functions": mining.get(
                "instances_with_multiple_observed_source_functions", 0
            ),
            "internal_function_boundary_policy": mining.get("internal_function_boundary_policy"),
            "projects": dict(sorted(source_projects.items())),
        },
        "target": {
            "expected_behaviors": len(expected),
            "expected_behavior_failures": len(extraction_failures),
            "tasks_with_match": sum(bool(item.get("selected")) for item in retrievals),
            "selected_matches": len(selected),
            "mean_selected_matched_idf": round(sum(item.get("matched_idf", 0) for item in selected) / len(selected), 8) if selected else None,
            "setup_realizations": len(realizations),
            "setup_derivation_statuses": dict(sorted(derivation_statuses.items())),
            "test_plans": len(plans),
            "execution": dict(sorted(execution_counts.items())),
            "projects": {
                key: {**{name: value for name, value in data.items() if name != "executions"}, "executions": dict(sorted(data["executions"].items()))}
                for key, data in sorted(target_projects.items())
            },
        },
    }
    write_json(args.output / "PIPELINE_SUMMARY.json", summary)

    lines = [
        "# Historical-behavior-driven test migration summary",
        "",
        f"- Agent runs: `{summary['agent']}`",
        f"- Method mode: `{summary['mode']['method']}`",
        f"- Planner mode: `{summary['mode']['planner']}`",
        f"- Embedding mode: `{summary['mode']['embedding']}`",
        f"- Condition: `{condition.get('label', 'unknown')}`",
        f"- Retrieval policy: `{condition.get('retrieval_policy', 'unknown')}`",
        f"- Setup slice: `{condition.get('setup_slice', 'unknown')}`",
        f"- Knowledge mode: `{condition.get('knowledge_mode', 'unknown')}`",
        f"- Structure valid: **{summary['validation']['valid_structure']}**",
        f"- Execution ready: **{summary['validation']['execution_ready']}**",
        f"- Source transactions mined: **{summary['source']['transactions']}**",
        f"- Behavior instances/templates: **{len(instances)} / {len(templates)}**",
        f"- Instances observing multiple source functions: **{summary['source']['instances_with_multiple_observed_source_functions']}**",
        f"- Target ExpectedBehaviors: **{len(expected)}**",
        f"- Target ExpectedBehavior extraction failures: **{len(extraction_failures)}**",
        f"- Tasks with positive-evidence retrieval: **{summary['target']['tasks_with_match']} / {len(expected)}**",
        f"- Historical SetupRealizations: **{len(realizations)}**",
        f"- TestPlans: **{len(plans)}**",
        "",
        "## Source projects",
        "",
        "| Project | Instances | Templates |",
        "|---|---:|---:|",
    ]
    for project, data in summary["source"]["projects"].items():
        lines.append(f"| {project} | {data['instances']} | {data['templates']} |")
    lines.extend(["", "## Target projects", "", "| Project | Tasks | Matched | Setup realizations | Execution statuses |", "|---|---:|---:|---:|---|"])
    for project, data in summary["target"]["projects"].items():
        statuses = ", ".join(f"{key}={value}" for key, value in data["executions"].items()) or "none"
        lines.append(f"| {project} | {data['tasks']} | {data['matched']} | {data['realizations']} | {statuses} |")
    if summary["validation"]["warnings"]:
        lines.extend(["", "## Remaining limitations", ""])
        lines.extend(f"- {warning}" for warning in summary["validation"]["warnings"])
    if summary["source"]["internal_function_boundary_policy"]:
        lines.extend([
            "",
            "## Mining boundary policy",
            "",
            f"- {summary['source']['internal_function_boundary_policy']}",
        ])
    lines.extend(["", "Focal and oracle failures are retained as test findings. Only generation and pre-focal setup failures are eligible for repair.", ""])
    (args.output / "PIPELINE_SUMMARY.md").write_text("\n".join(lines))
    print(f"wrote {args.output / 'PIPELINE_SUMMARY.md'}", flush=True)


if __name__ == "__main__":
    main()
