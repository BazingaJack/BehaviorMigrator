#!/usr/bin/env python3
"""Validate downstream artifacts, provenance, information isolation and links."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
from pathlib import Path

from common import OUTPUT, SCHEMAS, read_jsonl, write_json
from materialize_foundry_projects import FORK_FILE, forbidden_shortcuts, project_fork, validate_fork_entry


ARTIFACTS = {
    "behavior_instances.jsonl": "behavior_instance.schema.json",
    "transaction_graphs.jsonl": "transaction_behavior_graph.schema.json",
    "behavior_templates.jsonl": "behavior_template.schema.json",
    "behavior_summaries.jsonl": "behavior_summary.schema.json",
    "expected_behaviors.jsonl": "expected_behavior.schema.json",
    "setup_realizations.jsonl": "setup_realization.schema.json",
    "test_plans.jsonl": "test_plan.schema.json",
    "retrievals.jsonl": "retrieval.schema.json",
    "foundry_task_index.jsonl": "foundry_task_index.schema.json",
    "execution_results.jsonl": "execution_result.schema.json",
}


def check_type(value, expected):
    names = expected if isinstance(expected, list) else [expected]
    mapping = {
        "object": dict,
        "array": list,
        "string": str,
        "integer": int,
        "number": (int, float),
        "boolean": bool,
        "null": type(None),
    }
    return any(isinstance(value, mapping[name]) and not (name in {"integer", "number"} and isinstance(value, bool)) for name in names)


def validate_value(value, schema, label, errors):
    expected_type = schema.get("type")
    if expected_type is not None and not check_type(value, expected_type):
        errors.append(f"{label}: wrong type; expected {expected_type}")
        return
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{label}: value is outside the allowed enum")
    if isinstance(value, str) and len(value) < schema.get("minLength", 0):
        errors.append(f"{label}: string is shorter than minLength")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            errors.append(f"{label}: array is shorter than minItems")
        item_schema = schema.get("items")
        if item_schema:
            for index, item in enumerate(value):
                validate_value(item, item_schema, f"{label}[{index}]", errors)
    if isinstance(value, dict):
        for field in schema.get("required", []):
            if field not in value:
                errors.append(f"{label}: missing required field {field}")
        for field, rule in schema.get("properties", {}).items():
            if field in value:
                validate_value(value[field], rule, f"{label}.{field}", errors)


def validate_required(record, schema, label, errors):
    validate_value(record, schema, label, errors)


def frozen_hash(record):
    payload = dict(record)
    payload.pop("frozen_hash", None)
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
    return hashlib.sha256(encoded).hexdigest()


def repaired_terminal_failure(history):
    terminal_seen = False
    for attempt in history:
        terminal_seen |= attempt.get("status") in {"focal_failure", "oracle_failure"}
        if terminal_seen and (attempt.get("repair_attempted") or attempt.get("repair_applied")):
            return True
    return False


def evaluation_references(dataset: Path, output: Path, input_dir: Path | None = None):
    """Find literal references to the evaluation tree in generation inputs and artifacts."""
    evaluation = (dataset / "evaluation").resolve()
    paths_to_match = {str(evaluation), str(dataset / "evaluation")}
    pattern = re.compile(r"(?:^|[\s\"'=:])(?:" + "|".join(re.escape(path.replace("\\", "/")) for path in paths_to_match) + r")(?:/|[\s\"']|$)")
    paths = [p for p in output.iterdir() if p.is_file() and p.suffix in {".json", ".jsonl"} and p.name not in {"PIPELINE_VALIDATION.json", "PIPELINE_SUMMARY.json"}]
    for name in ("planner_inputs", "foundry", "foundry_tasks"):
        root = output / name
        if root.is_dir():
            paths.extend(p for p in root.rglob("*") if p.is_file() and (p.suffix in {".sol", ".json", ".toml", ".gz"}) and not any(part in {"out", "cache"} for part in p.relative_to(root).parts))
    if input_dir and input_dir.is_dir():
        paths.extend(p for p in input_dir.iterdir() if p.is_file() and p.suffix in {".json", ".jsonl"})
    violations = []
    if input_dir and input_dir.resolve().is_relative_to(evaluation):
        violations.append(str(input_dir))
    for path in paths:
        if path.resolve().is_relative_to(evaluation):
            violations.append(str(path))
            continue
        try:
            if path.suffix == ".gz":
                with gzip.open(path, "rt", errors="replace") as stream:
                    content = stream.read()
            else:
                content = path.read_text(errors="replace")
        except (OSError, EOFError):
            continue
        if pattern.search(content.replace("\\", "/")) or re.search(r"(?:^|[\s\"'=:])evaluation/bugs(?:/|[\s\"']|$)", content):
            violations.append(str(path))
    return violations


def validate(dataset: Path, output: Path, split_path: Path | None = None, input_dir: Path | None = None):
    errors = []
    warnings = []
    for path in evaluation_references(dataset, output, input_dir):
        errors.append(f"generation input or artifact references evaluation directory: {path}")
    mining_summary = output / 'mining_summary.json'
    if mining_summary.is_file():
        try:
            if json.loads(mining_summary.read_text()).get('analysis_errors', 0):
                errors.append('mining has unresolved implementation or infrastructure errors')
        except (OSError, ValueError) as error:
            errors.append(f'mining_summary.json is unreadable: {error}')
    condition_path = output / "EXPERIMENT_CONDITION.json"
    if condition_path.is_file():
        try:
            condition = json.loads(condition_path.read_text())
        except (OSError, ValueError) as error:
            condition = {}
            errors.append(f"EXPERIMENT_CONDITION.json is unreadable: {error}")
    else:
        condition = {}
        errors.append("missing artifact: EXPERIMENT_CONDITION.json")
    retrieval_policy = condition.get("retrieval_policy")
    setup_slice = condition.get("setup_slice")
    knowledge_mode = condition.get("knowledge_mode")
    if retrieval_policy not in {"constraint_aware", "embedding_only", "disabled", "random"}:
        errors.append("experiment condition has an invalid retrieval_policy")
    if setup_slice not in {"recursive", "focal_only", "no_derivation"}:
        errors.append("experiment condition has an invalid setup_slice")
    if knowledge_mode not in {"historical", "target_only"}:
        errors.append("experiment condition has an invalid knowledge_mode")
    if knowledge_mode == "target_only" and retrieval_policy != "disabled":
        errors.append("Target-only condition did not disable Source retrieval")
    rows = {}
    for artifact, schema_name in ARTIFACTS.items():
        path = output / artifact
        if not path.is_file():
            errors.append(f"missing artifact: {artifact}")
            rows[artifact] = []
            continue
        try:
            rows[artifact] = list(read_jsonl(path))
        except (OSError, ValueError) as error:
            errors.append(str(error))
            rows[artifact] = []
            continue
        schema = json.loads((SCHEMAS / schema_name).read_text())
        for index, record in enumerate(rows[artifact], 1):
            validate_required(record, schema, f"{artifact}:{index}", errors)

    split = json.loads((split_path or dataset / "split.json").read_text())
    source_projects = set(split["source"])
    target_projects = set(split["target"])
    if source_projects & target_projects:
        errors.append("Source and Target project sets overlap")

    instances = {item.get("instance_id"): item for item in rows["behavior_instances.jsonl"]}
    templates = {item.get("template_id"): item for item in rows["behavior_templates.jsonl"]}
    expected = {item.get("task_id"): item for item in rows["expected_behaviors.jsonl"]}
    graphs = rows["transaction_graphs.jsonl"]
    realizations = {item.get("realization_id"): item for item in rows["setup_realizations.jsonl"]}
    plans = rows["test_plans.jsonl"]
    summaries = rows["behavior_summaries.jsonl"]
    if {item.get("template_id") for item in summaries} != set(templates):
        errors.append("behavior summaries do not cover exactly the BehaviorTemplates")
    for item in summaries:
        if item.get("project_id") not in source_projects:
            errors.append(f"behavior summary {item.get('template_id')} is not from the Source split")
        template = templates.get(item.get('template_id'), {})
        if {v.get('instance_id') for v in item.get('instances', [])} != set(template.get('instance_ids', [])):
            errors.append(f"behavior summary {item.get('template_id')} does not cover its instances")

    planner_index_path = output / "planner_input_index.jsonl"
    planner_index_rows = list(read_jsonl(planner_index_path)) if planner_index_path.is_file() else []
    planner_inputs = {}
    if not planner_index_path.is_file():
        errors.append("missing artifact: planner_input_index.jsonl")
    for entry in planner_index_rows:
        task_id = entry.get("task_id")
        context_path = output / entry.get("file", "")
        if not context_path.is_file():
            errors.append(f"planner input {task_id} file is missing")
            continue
        try:
            with gzip.open(context_path, "rt") as stream:
                context = json.load(stream)
        except (OSError, ValueError) as error:
            errors.append(f"planner input {task_id} is unreadable: {error}")
            continue
        planner_inputs[task_id] = context
        if context.get("task_id") != task_id:
            errors.append(f"planner input index/task mismatch for {task_id}")
        if context.get("expected_behavior", {}).get("frozen_hash") != expected.get(task_id, {}).get("frozen_hash"):
            errors.append(f"planner input {task_id} does not contain the frozen ExpectedBehavior")
        policy = context.get("information_policy", {})
        if policy.get("focal_body_available_to_planner") is not False or policy.get("target_history_available_to_planner") is not False:
            errors.append(f"planner input {task_id} violates information isolation")
        audit = context.get("redaction_audit", {})
        if not audit.get("all_focal_bodies_removed") or not audit.get("removed_bodies"):
            errors.append(f"planner input {task_id} has no verified focal-body redaction")
        authority = expected.get(task_id, {}).get("authority", {})
        source_files = authority.get("files", [])
        if source_files:
            try:
                original_input = json.loads((dataset / source_files[0]).read_text())
                redacted_sources = context.get("target", {}).get("redacted_sources", {})
                for removed in audit.get("removed_bodies", []):
                    original = original_input["sources"][removed["file"]]["content"].encode("utf-8")
                    start, length = removed["start"], removed["length"]
                    body = original[start:start + length]
                    if hashlib.sha256(body).hexdigest() != removed.get("sha256"):
                        errors.append(f"planner input {task_id} redaction audit hash mismatch")
                    redacted = redacted_sources.get(removed["file"], "").encode("utf-8")
                    if redacted[start:start + length] == body:
                        errors.append(f"planner input {task_id} still exposes a focal body")
            except (OSError, ValueError, KeyError, TypeError) as error:
                errors.append(f"planner input {task_id} redaction audit failed: {error}")

    for item in instances.values():
        if item.get("project_id") not in source_projects:
            errors.append(f"instance {item.get('instance_id')} is not from the Source split")
        if "preconditions" in item:
            errors.append(f"instance {item.get('instance_id')} uses the obsolete symbolic precondition contract")
        for condition in item.get("conditions", []):
            if condition.get("category") == "COMPILER":
                errors.append(f"instance {item.get('instance_id')} has a compiler check in semantic conditions")
            if isinstance(condition.get("outcome"), bool) and not condition.get("evidence"):
                errors.append(f"instance {item.get('instance_id')} has a condition outcome without evidence")
    for graph in graphs:
        node_ids = set(graph.get("nodes", []))
        if node_ids != set(graph.get("invocations", {})):
            errors.append(f"graph {graph.get('graph_id')} is missing invocation metadata")
        for node in node_ids - set(instances):
            if graph.get("invocations", {}).get(node, {}).get("analysis", {}).get("has_instructions") is not False:
                errors.append(f"graph {graph.get('graph_id')} is missing a behavior instance")
        for state_id, chain in graph.get("versions", {}).items():
            for number, version in enumerate(chain):
                previous = version.get("prev")
                if version.get("version") != number or (number == 0 and previous is not None) or (number and (type(previous) is not int or not 0 <= previous < number)):
                    errors.append(f"graph {graph.get('graph_id')} has an invalid version chain for {state_id}")
                if version.get("writer") is not None and version["writer"] not in node_ids:
                    errors.append(f"graph {graph.get('graph_id')} has an unknown version writer")
        for read in graph.get("reads", []):
            if read.get("consumer") not in node_ids or read.get("version", -1) not in range(len(graph.get("versions", {}).get(read.get("state_id"), []))):
                errors.append(f"graph {graph.get('graph_id')} has an invalid version read")
        for edge in graph.get("edges", []):
            if edge.get("from") not in node_ids or edge.get("to") not in node_ids:
                errors.append(f"graph {graph.get('graph_id')} has an edge outside its node set")
            if edge.get("type") == "CALL_DEPENDENCY":
                target = graph.get("invocations", {}).get(edge.get("to"), {})
                if not all(key in edge for key in ("input", "output", "arguments", "decoded_return", "successful", "committed")):
                    errors.append(f"graph {graph.get('graph_id')} has incomplete call metadata")
                elif (edge["committed"] != target.get("analysis", {}).get("committed")
                        or edge["successful"] != target.get("return", {}).get("successful")
                        or edge["decoded_return"] != target.get("return", {}).get("decoded")):
                    errors.append(f"graph {graph.get('graph_id')} has inconsistent call metadata")
            elif edge.get("type") == "STATE_DEPENDENCY" and not edge.get("label"):
                errors.append(f"graph {graph.get('graph_id')} has an unlabeled state dependency")
    for template in templates.values():
        if template.get("project_id") not in source_projects:
            errors.append(f"template {template.get('template_id')} is not from the Source split")
        missing = set(template.get("instance_ids", [])) - set(instances)
        if missing:
            errors.append(f"template {template.get('template_id')} references {len(missing)} missing instances")

    for task_id, item in expected.items():
        if item.get("project_id") not in target_projects:
            errors.append(f"ExpectedBehavior {task_id} is not from the Target split")
        if frozen_hash(item) != item.get("frozen_hash"):
            errors.append(f"ExpectedBehavior {task_id} frozen hash mismatch")
        policy = item.get("information_policy", {})
        if policy.get("focal_implementation_read") is not False or policy.get("focal_source_body_included") is not False:
            errors.append(f"ExpectedBehavior {task_id} violates focal implementation isolation")
        serialized = json.dumps(item, ensure_ascii=False).lower()
        if '"focal_source_body"' in serialized or '"focal_implementation"' in serialized:
            errors.append(f"ExpectedBehavior {task_id} embeds a focal implementation field")

    retrieval_path = output / "retrievals.jsonl"
    retrievals = rows["retrievals.jsonl"]
    retrieval_by_task = {item.get("task_id"): item for item in retrievals}
    if not retrieval_path.is_file():
        errors.append("missing artifact: retrievals.jsonl")
    for retrieval in retrievals:
        task_id = retrieval.get("task_id")
        if task_id not in expected:
            errors.append(f"retrieval references unknown task {task_id}")
        elif retrieval.get("expected_behavior_hash") != expected[task_id].get("frozen_hash"):
            errors.append(f"retrieval {task_id} expected behavior hash mismatch")
        row_policy = retrieval.get("analysis", {}).get("retrieval_policy")
        if row_policy != retrieval_policy:
            errors.append(f"retrieval {task_id} policy does not match the experiment condition")
        if retrieval_policy == "disabled" and (retrieval.get("recalled") or retrieval.get("selected")):
            errors.append(f"retrieval {task_id} exposes Source behavior in the Target-only condition")
        target_facts = expected.get(task_id, {}).get('structural_facts', [])
        for candidate in retrieval.get('recalled', []) if retrieval_policy != 'random' else []:
            comparisons = candidate.get('fact_comparisons', [])
            if len(comparisons) != len(target_facts) or any(
                    comparison.get('fact_index') != index or comparison.get('target_fact') != target_facts[index]
                    for index, comparison in enumerate(comparisons) if index < len(target_facts)):
                errors.append(f"retrieval {task_id} candidate {candidate.get('template_id')} lacks fact comparisons")
        for candidate in retrieval.get("selected", []):
            if candidate.get("template_id") not in templates:
                errors.append(f"retrieval {task_id} references unknown template")
            if candidate not in retrieval.get('recalled', []):
                errors.append(f"retrieval {task_id} selects a candidate outside recall")

    for item in realizations.values():
        if item.get("task_id") not in expected:
            errors.append(f"realization {item.get('realization_id')} references unknown task")
        if item.get("source_template_id") not in templates:
            errors.append(f"realization {item.get('realization_id')} references unknown template")
        count = len(item.get('producers', []))
        for edge in item.get('dependency_edges', []):
            if not (isinstance(edge.get('from'), int) and isinstance(edge.get('to'), int)
                    and 0 <= edge['from'] < edge['to'] <= count):
                errors.append(f"realization {item.get('realization_id')} has invalid dependency edge")
        if item.get("analysis", {}).get("slice_mode") != setup_slice:
            errors.append(f"realization {item.get('realization_id')} slice mode does not match the experiment condition")
        if setup_slice in {"focal_only", "no_derivation"} and (item.get("producers") or item.get("dependency_edges")):
            errors.append(f"disabled realization {item.get('realization_id')} still contains derived steps")

    selected_pairs = [(retrieval['task_id'], candidate['template_id']) for retrieval in retrievals
                      for candidate in retrieval.get('selected', [])]
    actual_pairs = [(item.get('task_id'), item.get('source_template_id')) for item in realizations.values()]
    if sorted(selected_pairs) != sorted(actual_pairs):
        errors.append('setup realizations do not correspond one-to-one with selected templates')

    expected_oracle_text = {}
    for task_id, item in expected.items():
        expected_oracle_text[task_id] = {
            str(entry.get("text") or entry.get("description") or entry)
            for field in ("effects", "return", "events")
            for entry in item.get(field, [])
        }
    for plan in plans:
        task_id = plan.get("task_id")
        item = expected.get(task_id)
        if item is None:
            errors.append(f"TestPlan references unknown task {task_id}")
            continue
        if plan.get("project_id") not in target_projects:
            errors.append(f"TestPlan {task_id} is not for a Target project")
        if plan.get("expected_behavior_hash") != item.get("frozen_hash"):
            errors.append(f"TestPlan {task_id} expected behavior hash mismatch")
        if plan.get("planner_input_id") != planner_inputs.get(task_id, {}).get("planner_input_id"):
            errors.append(f"TestPlan {task_id} does not reference its redacted planner input")
        policy = plan.get("information_policy", {})
        if policy.get("focal_body_available_to_planner") is not False:
            errors.append(f"TestPlan {task_id} violates focal body isolation")
        if policy.get("vm_store_allowed") is not False:
            errors.append(f"TestPlan {task_id} permits vm.store")
        if policy.get("source_history_available_to_planner") != (knowledge_mode == "historical"):
            errors.append(f"TestPlan {task_id} source-history policy does not match the experiment condition")
        if plan.get("analysis", {}).get("knowledge_mode") != knowledge_mode:
            errors.append(f"TestPlan {task_id} knowledge mode does not match the experiment condition")
        actual_oracle_keys = []
        for oracle in plan.get("oracles", []):
            if oracle.get("authority") != "frozen_expected_behavior":
                errors.append(f"TestPlan {task_id} has a non-specification oracle")
            if str(oracle.get("text")) not in expected_oracle_text[task_id]:
                errors.append(f"TestPlan {task_id} adds an oracle absent from ExpectedBehavior")
            expected_item = oracle.get("expected_item")
            if expected_item:
                actual_oracle_keys.append((expected_item.get("field"), expected_item.get("index")))
        required_oracle_keys = {
            (field, index)
            for field in ("effects", "return", "events")
            for index, _ in enumerate(item.get(field, []))
        }
        if set(actual_oracle_keys) != required_oracle_keys or len(actual_oracle_keys) != len(required_oracle_keys):
            errors.append(f"TestPlan {task_id} does not cover each frozen oracle exactly once")
        missing = set(plan.get("setup_realizations", [])) - set(realizations)
        if missing:
            errors.append(f"TestPlan {task_id} references {len(missing)} missing realizations")
        requirements = plan.get("allowed_setup_requirements", [])
        requirement_by_id = {entry.get("requirement_id"): entry for entry in requirements}
        if len(requirement_by_id) != len(requirements) or None in requirement_by_id:
            errors.append(f"TestPlan {task_id} has duplicate or missing setup requirement ids")
        expected_requirement_ids = {
            f"expected:precondition:{index}" for index, _ in enumerate(item.get("preconditions", []))
        }
        actual_expected_ids = {
            requirement_id for requirement_id, entry in requirement_by_id.items()
            if entry.get("authority") == "frozen_expected_behavior"
        }
        if actual_expected_ids != expected_requirement_ids:
            errors.append(f"TestPlan {task_id} setup requirement catalog does not match frozen preconditions")
        for requirement_id, entry in requirement_by_id.items():
            source_evidence = entry.get("source_evidence")
            if source_evidence and source_evidence not in plan.get("setup_realizations", []):
                errors.append(f"TestPlan {task_id} requirement {requirement_id} cites unavailable Source evidence")
            if knowledge_mode == "target_only" and entry.get("authority") != "frozen_expected_behavior":
                errors.append(f"Target-only TestPlan {task_id} contains a historical setup requirement")
        for step in plan.get("setup", []):
            requirement_id = step.get("establishes_requirement")
            if requirement_id not in requirement_by_id:
                errors.append(f"TestPlan {task_id} setup step cites an unknown requirement")
                continue
            required_evidence = requirement_by_id[requirement_id].get("source_evidence")
            if required_evidence and required_evidence not in step.get("source_evidence", []):
                errors.append(f"TestPlan {task_id} setup step does not cite the evidence for its Source requirement")
        has_match = bool(retrieval_by_task.get(task_id, {}).get("selected"))
        if knowledge_mode == "historical":
            if not has_match and plan.get("execution", {}).get("status") != "retrieval_unavailable":
                errors.append(f"TestPlan {task_id} was planned without a positive Source match")
            if not has_match and (plan.get("setup") or plan.get("setup_realizations") or plan.get("retrieval_evidence")):
                errors.append(f"TestPlan {task_id} contains migration setup despite unavailable retrieval")
        else:
            if plan.get("retrieval_evidence") or plan.get("setup_realizations"):
                errors.append(f"Target-only TestPlan {task_id} contains Source evidence")
            if any(step.get("source_evidence") for step in plan.get("setup", [])):
                errors.append(f"Target-only TestPlan {task_id} cites historical setup evidence")

    # Shortcut and oracle coverage observations are recorded in execution_results;
    # they are reviewed separately and do not invalidate the generated test.
    no_match = sum(not item.get("selected") for item in retrievals)
    if no_match and knowledge_mode == "historical":
        warnings.append(f"{no_match} Target tasks have no positive-evidence Source match")
    task_index_path = output / "foundry_task_index.jsonl"
    task_projects = rows["foundry_task_index.jsonl"]
    if not task_index_path.is_file():
        errors.append("missing artifact: foundry_task_index.jsonl")
    if {item.get("task_id") for item in task_projects} != {item.get("task_id") for item in plans}:
        errors.append("isolated Foundry project index does not cover exactly the TestPlans")
    plan_by_task = {item.get("task_id"): item for item in plans}
    execution_path = output / "execution_results.jsonl"
    executions = rows["execution_results.jsonl"]
    if not execution_path.is_file():
        errors.append("missing artifact: execution_results.jsonl")
    if {item.get("task_id") for item in executions} != {item.get("task_id") for item in plans}:
        errors.append("execution results do not cover exactly the TestPlans")
    terminal_statuses = {"passed", "focal_failure", "oracle_failure"}
    unresolved_execution = sum(item.get("status") not in terminal_statuses for item in executions)
    extraction_failures_path = output / "expected_behavior_failures.jsonl"
    extraction_failures = list(read_jsonl(extraction_failures_path)) if extraction_failures_path.is_file() else []
    if extraction_failures:
        warnings.append(f"{len(extraction_failures)} Target tasks failed ExpectedBehavior extraction and were not planned")
    if unresolved_execution:
        warnings.append(f"{unresolved_execution} TestPlans still require a concrete fixture or setup repair")
    mining_summary_path = output / "mining_summary.json"
    mining_summary = json.loads(mining_summary_path.read_text()) if mining_summary_path.is_file() else {}
    if mining_summary.get("failed_transactions"):
        warnings.append(f"{mining_summary['failed_transactions']} Source transactions failed behavior mining")

    result = {
        "valid_structure": not errors,
        "execution_ready": bool(plans) and not unresolved_execution and not extraction_failures,
        "errors": errors,
        "warnings": warnings,
        "counts": {
            "behavior_instances": len(instances),
            "transaction_graphs": len(graphs),
            "behavior_templates": len(templates),
            "behavior_summaries": len(summaries),
            "expected_behaviors": len(expected),
            "planner_inputs": len(planner_inputs),
            "retrievals": len(retrievals),
            "setup_realizations": len(realizations),
            "test_plans": len(plans),
            "tasks_without_match": no_match,
            "foundry_task_projects": len(task_projects),
            "execution_results": len(executions),
            "expected_behavior_failures": len(extraction_failures),
            "plans_pending_fixture_or_execution": unresolved_execution,
        },
        "condition": condition,
    }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--split", type=Path, help="prepared dataset split; defaults to the dataset index")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--input", type=Path, help="prepared generation input directory")
    args = parser.parse_args()
    result = validate(args.dataset, args.output, args.split, args.input)
    write_json(args.output / "PIPELINE_VALIDATION.json", result)
    print(
        f"Pipeline structure valid: {result['valid_structure']}; "
        f"execution ready: {result['execution_ready']}; "
        f"{len(result['errors'])} errors; {len(result['warnings'])} warnings",
        flush=True,
    )
    for error in result["errors"]:
        print(f"ERROR: {error}", flush=True)
    for warning in result["warnings"]:
        print(f"WARNING: {warning}", flush=True)
    if result["errors"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
