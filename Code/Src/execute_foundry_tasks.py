#!/usr/bin/env python3
"""Execute generated Foundry tests and record failure locations and repair attempts."""

from __future__ import annotations

import argparse
import atexit
from concurrent.futures import ThreadPoolExecutor, as_completed
import gzip
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from common import PROJECT, OUTPUT, read_jsonl, write_json, write_jsonl, selector
from llm_client import LLMClient, LLMConfig, load_env_file
from materialize_foundry_projects import ADAPTER_PROMPT, agent_adapter_prompt, compile_project, fixed_deployment_hash, fork_rpc_url, project_fork, sanitize_focal_feedback, validate_adapter
from synthesize_tests import LEGACY_MAX_SOURCE_CHARS, render_harness, safe_deployment_model, solidity_name, source_excerpt


EXECUTOR_VERSION = "foundry-executor/0.5.0"
TERMINAL_OBSERVATIONS = {"passed", "focal_failure", "oracle_failure"}


def classify(returncode, output, timed_out=False, focal_signature=None, focal_contract=None):
    """Classify only locations identifiable from the forge output; ambiguity remains unknown."""
    if timed_out:
        return "timeout"
    # Text traces show argument values rather than types; only zero-argument calls are unambiguous.
    if focal_signature and not focal_signature.endswith("()"):
        if re.search(r"Compiler run failed|Error \([0-9]+\)|Compilation failed|Error:.*compil", output, re.I):
            return "compile_failure"
        if re.search(r"^\s*\[FAIL[^\n]*\]\s+setUp\(", output, re.M):
            return "setup_failure"
        return "execution_failure_unknown"
    if returncode == 0:
        name = (focal_signature or "").split("(", 1)[0].rsplit(".", 1)[-1]
        contract = re.escape(focal_contract.rsplit(':', 1)[-1]) if focal_contract else r"[^:\s]+"
        call = rf"{contract}::{re.escape(name)}\(\)" if name else r"(?!)"
        lines = output.splitlines()
        if re.search(r"^\s*\[PASS(?:\b|:).*", output, re.M):
            for index, line in enumerate(lines):
                if not re.search(call, line):
                    continue
                indent = min((line.find(x) for x in ("├─", "└─") if x in line), default=-1)
                if indent < 0:
                    continue
                for item in lines[index + 1:]:
                    pos = min((item.find(x) for x in ("├─", "└─") if x in item), default=-1)
                    if pos >= 0 and pos <= indent:
                        break
                    if pos == indent + 4 and re.search(r"←\s*\[(Return|Stop)\]", item):
                        return "passed"
                    if pos == indent + 4 and re.search(r"←\s*\[Revert\]", item):
                        break
        return "execution_failure_unknown"
    if re.search(r"Compiler run failed|Error \([0-9]+\)|Compilation failed|Error:.*compil", output, re.I):
        return "compile_failure"
    # A nonzero exit alone can indicate a tool/configuration error rather than a failed test.
    if not re.search(r"^\s*\[FAIL(?:\b|:).*", output, re.M):
        return "execution_failure_unknown"
    focal_name = (focal_signature or "").split("(", 1)[0].rsplit(".", 1)[-1]
    if not focal_name:
        return "execution_failure_unknown"
    lines = output.splitlines()
    focal_target = re.escape(focal_contract.rsplit(':', 1)[-1]) if focal_contract else r"[^:\s]+"
    focal_lines = [i for i, line in enumerate(lines) if re.search(focal_target + r"::" + re.escape(focal_name) + r"\(\)", line)]
    if not focal_lines:
        # A missing trace is not evidence that the focal call was not reached.
        if "Traces:" in output or re.search(r"^\s*\[FAIL[^\n]*\]\s+setUp\(", output, re.M):
            return "setup_failure"
        return "execution_failure_unknown"
    start = focal_lines[-1]
    line = lines[start]
    indent = min((line.find(x) for x in ("├─", "└─") if x in line), default=-1)
    if indent < 0:
        return "execution_failure_unknown"
    for item in lines[start + 1:]:
        pos = min((item.find(x) for x in ("├─", "└─") if x in item), default=-1)
        if pos >= 0 and pos <= indent:
            break
        if pos == indent + 4:
            outcome = re.search(r"←\s*\[(Revert|Return|Stop)\]", item)
            if outcome:
                return "focal_failure" if outcome.group(1) == "Revert" else "oracle_failure"
    return "execution_failure_unknown"


def classify_json(returncode, output, focal_signature, focal_contract, project):
    """Use the deployment hook return address and calldata selectors from Forge traces."""
    try:
        results = json.loads(output)
        if not isinstance(results, dict) or not focal_signature or not focal_contract:
            return "execution_failure_unknown"
        observations = []
        for suite in results.values():
            for test in suite.get("test_results", {}).values():
                arenas = [trace[1].get("arena", []) for trace in test.get("traces", [])
                          if isinstance(trace, list) and len(trace) == 2 and trace[0] in ("Setup", "Execution")]
                if not arenas:
                    return "execution_failure_unknown"
                # The harness calls its external deployment hook, whose return value
                # is the exact target selected by the fixed deployment entrypoint.
                # Require a matching creation in the same trace: this also handles
                # proxies and constructor-patched immutable runtime code.
                addresses = set()
                deploy_selector = selector("__deployTarget()").lower()
                for arena in arenas:
                    created = {str(node["trace"].get("address", "")).lower()
                               for node in arena if node["trace"].get("kind") in ("CREATE", "CREATE2")
                               and node["trace"].get("success")}
                    for node in arena:
                        trace = node["trace"]
                        output_data = str(trace.get("output", "")).lower().removeprefix("0x")
                        if (trace.get("kind") == "CALL" and trace.get("success")
                                and str(trace.get("data", "")).lower() == deploy_selector
                                and re.fullmatch(r"0{24}[0-9a-f]{40}", output_data)):
                            address = "0x" + output_data[-40:]
                            if address in created:
                                addresses.add(address)
                matches = [node["trace"] for arena in arenas for node in arena
                           if node["trace"].get("kind") in ("CALL", "STATICCALL", "DELEGATECALL")
                           and node["trace"].get("data", "").lower().startswith(selector(focal_signature).lower())]
                if matches:
                    known = [t for t in matches if t.get("address", "").lower() in addresses]
                    if not known:
                        return "execution_failure_unknown"
                    last = known[-1]
                    if not last.get("success"):
                        observations.append("focal_failure")
                    else:
                        observations.append("passed" if test.get("status") == "Success" else "oracle_failure")
                elif test.get("status") != "Success" and addresses:
                    observations.append("setup_failure")
                else:
                    observations.append("execution_failure_unknown")
        return observations[0] if len(observations) == 1 else "execution_failure_unknown"
    except (ValueError, KeyError, TypeError, OSError, AttributeError):
        return "execution_failure_unknown"


def run_test(project, timeout_seconds, fork_url=None):
    fork = project_fork(project)
    if fork and not fork_url:
        return "fork_unavailable", 2, f"D7 fork chain {fork['chain_id']} has no configured RPC URL"
    forge = shutil.which("forge")
    if not forge:
        return "generation_failure", 127, "forge executable not found"
    command = [forge, "test", "--root", str(project), "-vvvvv", "--json"]
    if fork:
        command += ["--fork-url", fork_url, "--fork-block-number", str(fork["block"])]

    def redact(text):
        return text.replace(fork_url, "[FORK_RPC_URL]") if fork_url else text

    try:
        completed = subprocess.run(
            command,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout_seconds,
        )
        output = redact(completed.stdout)
        plan_path = project / "BEHAVIOR_PLAN.json"
        plan = json.loads(plan_path.read_text()) if plan_path.is_file() else {}
        focal = plan.get("focal", {})
        category = classify_json(completed.returncode, output, focal.get("function_signature"), focal.get("contract"), project)
        if category == "execution_failure_unknown" and re.search(r"Compiler run failed|Error \([0-9]+\)|Compilation failed|Error:.*compil", output, re.I):
            category = "compile_failure"
        return category, completed.returncode, output
    except subprocess.TimeoutExpired as error:
        def timeout_text(value):
            return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else (value or "")
        output = redact(timeout_text(error.stdout) + "\n" + timeout_text(error.stderr))
        return classify(124, output, True), 124, output


def function_body(source, name):
    match = re.search(rf"\bfunction\s+{re.escape(name)}\s*\(", source)
    if not match:
        return None
    start = source.find("{", match.end())
    if start < 0:
        return None
    depth = 0
    for index in range(start, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[start:index + 1]
    return None


def call_arguments(code, opening):
    """Split a call's arguments at top level, preserving nested casts/calls."""
    depth, start, args = 0, opening + 1, []
    for index in range(opening + 1, len(code)):
        char = code[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if char == ")" and depth == 0:
                return args + [code[start:index].strip()]
            depth -= 1
        elif char == "," and depth == 0:
            args.append(code[start:index].strip())
            start = index + 1
    return []


def audit_test(source, plan, fork, fixed_deployment_required=False, fixed_source=""):
    """Statically identify state writes to the deployed target and other C3 violations."""
    from materialize_foundry_projects import solidity_views
    _, code = solidity_views(source)
    _, fixed_code = solidity_views(fixed_source)
    violations = []
    targets = {"target"}
    # Only the return expression identifies the target; other contracts created by
    # the fixed deployment are dependencies and must not become target aliases.
    for name in ("_deployTargetFixture", "_deployTarget", "__deployTarget"):
        body = function_body(fixed_code, name) or function_body(code, name) or ""
        for expression in re.findall(r"\breturn\s+([^;]+);", body):
            value = re.sub(r"\b(?:address|payable)\s*\(", "(", expression).strip(" ()")
            if re.fullmatch(r"[A-Za-z_$][\w$]*", value):
                targets.add(value)
    assignments = re.findall(r"\b([A-Za-z_$][\w$]*)\s*=\s*([^;]+);", code)
    contract = plan.get("focal", {}).get("contract", "").rsplit(":", 1)[-1]
    if re.fullmatch(r"[A-Za-z_$][\w$]*", contract):
        targets.update(name for name, expression in assignments
                       if re.match(r"new\s+" + re.escape(contract) + r"\s*\(", expression.strip()))
    for _ in range(len(assignments) + 1):
        before = len(targets)
        for name, expression in assignments:
            # Casts and deployment hooks propagate identity, not arbitrary calls.
            value = expression.strip()
            while re.fullmatch(r"(?:address|payable|[A-Z][\w$]*)\s*\(.*\)", value, re.S):
                value = value[value.index("(") + 1:-1].strip()
            if value in targets or re.fullmatch(r"(?:this\.)?_(?:_deployTarget|deployTarget|deployTargetFixture)\s*\(\s*\)", value):
                targets.add(name)
        if len(targets) == before:
            break
    pattern = r"\b(?:(vm)\s*\.\s*(store|deal|etch|setNonce|setNonceUnsafe|resetNonce|copyStorage)|(?<![.\w])(deal))\s*\("
    for match in re.finditer(pattern, code):
        args = call_arguments(code, match.end() - 1)
        index = 1 if (match.group(3) and len(args) >= 3) or match.group(2) == "copyStorage" else 0
        if len(args) > index and any(re.search(r"(?<![\w$])" + re.escape(name) + r"(?![\w$])", args[index]) for name in targets):
            violations.append("target state or balance cheatcode")
    if re.search(r"\b(?:vm\s*\.\s*)?(?:createFork|createSelectFork|selectFork|rollFork)\s*\(", code):
        violations.append("fork creation or selection")
    for address in (fork or {}).get("target_onchain_addresses", []):
        if re.search(r"\b0x0*" + re.escape(address[2:].lstrip('0') or '0') + r"\b", code, re.I):
            violations.append("Target on-chain address")
    required = [f"BEHAVIOR_ORACLE:{item['field']}:{item['index']}" for oracle in plan.get("oracles", [])
                if (item := oracle.get("expected_item"))]
    markers = re.findall(r"(?://[^\n]*|/\*[\s\S]*?\*/)", source)
    marked = set(re.findall(r"BEHAVIOR_ORACLE:[A-Za-z_]+:\d+", "\n".join(markers)))
    missing = [marker for marker in required if marker not in marked]
    assertions = len(re.findall(r"\bassert\w*\s*\(", code))
    unmarked = max(0, assertions - len(marked))
    return {"violations": sorted(set(violations)), "missing_oracle_markers": missing,
            "assertions_without_markers_estimate": unmarked,
            "oracle_markers_complete": not missing and not unmarked,
            "fixed_deployment_used": bool(re.search(r"\b_deployTargetFixture\s*\(", code)) if fixed_deployment_required else None}


def changed_sections(before, after, plan):
    """Compare identifiable focal/oracle lines; None means the section could not be located."""
    name = plan.get("focal", {}).get("function_signature", "").split("(", 1)[0].rsplit(".", 1)[-1]
    def relevant(source, oracle):
        lines = source.splitlines()
        if oracle:
            indices = [i for i, line in enumerate(lines) if 'BEHAVIOR_ORACLE:' in line or re.search(r'\bassert\w*\s*\(', line)]
        else:
            indices = [i for i, line in enumerate(lines) if name and re.search(r'\b' + re.escape(name) + r'\b', line)]
        return [lines[i] for i in indices]
    result = {}
    for section in ('focal', 'oracle'):
        left, right = relevant(before, section == 'oracle'), relevant(after, section == 'oracle')
        result[section + '_changed'] = (left != right) if left and right else None
    return result


def substitute_next_binding(source, plan):
    """Replace one unambiguous setup call with a same-signature alternative."""
    table = {b['binding_id']: b for b in plan.get('setup_binding', {}).get('bindings', [])}
    body = function_body(source, '_performSetup')
    if body is None:
        return None
    for step in plan.get('setup', []):
        binding = table.get(step.get('binding_id'))
        if not binding:
            continue
        current = step['target_function']
        if '(' not in current:
            continue
        name, types = current.split('(', 1)
        contract, _, method = name.rpartition('.')
        method = method or name
        original = next((c for c in binding.get('candidates', []) if c['target_function'] == current), None)
        if not original or original.get('undetermined'):
            continue
        for candidate in binding.get('candidates', []):
            alternative = candidate['target_function']
            if alternative == current or '(' not in alternative:
                continue
            new_name, new_types = alternative.split('(', 1)
            new_contract, _, new_method = new_name.rpartition('.')
            new_method = new_method or new_name
            if new_contract != contract or new_types != types or candidate.get('undetermined') or list(candidate.get('parameters', {}).values()) != list(original.get('parameters', {}).values()):
                continue
            pattern = r'(\.\s*)' + re.escape(method) + r'(?=\s*\()'
            if len(re.findall(pattern, body)) != 1:
                continue
            modified = re.sub(pattern, lambda m: m.group(1) + new_method, body, count=1)
            hook = re.search(r'\bfunction\s+_performSetup\s*\(', source)
            start = source.find(body, hook.end())
            return source[:start] + modified + source[start + len(body):], {'binding_id': binding['binding_id'],
                    'from': current, 'to': alternative}
    return None


def next_binding_candidate(plan):
    table = {b['binding_id']: b for b in plan.get('setup_binding', {}).get('bindings', [])}
    for step in plan.get('setup', []):
        binding = table.get(step.get('binding_id'))
        if not binding:
            continue
        candidates = binding.get('candidates', [])
        for index, item in enumerate(candidates):
            if item['target_function'] == step['target_function'] and index + 1 < len(candidates):
                return {'binding_id': binding['binding_id'], 'from': step['target_function'],
                        'candidate': candidates[index + 1]}
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--task-index", type=Path, default=OUTPUT / "foundry_task_index.jsonl")
    parser.add_argument("--plans", type=Path, default=OUTPUT / "test_plans.jsonl")
    parser.add_argument("--planner-inputs", type=Path, default=OUTPUT / "planner_input_index.jsonl")
    parser.add_argument("--repair-mode", choices=("none", "llm"), default="none")
    parser.add_argument("--max-repairs", "--max-setup-repairs", dest="max_repairs", type=int, default=3)
    parser.add_argument("--max-repair-source-chars", type=int, default=LEGACY_MAX_SOURCE_CHARS)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--strict-readiness", action="store_true")
    parser.add_argument("--env-file", type=Path, default=PROJECT / ".env")
    parser.add_argument("--llm-cache", type=Path, default=OUTPUT / "cache" / "llm")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--fork-rpc-env", default="BEHAVIOR_FORK_RPC_URL", help="environment variable holding the archive RPC URL for D7 forks")
    parser.add_argument("--codegen-backend", choices=("direct", "agent"), default="agent")
    parser.add_argument("--agent-timeout-seconds", type=int, default=1800)
    parser.add_argument("--agent-workers", type=int, default=1)
    args = parser.parse_args()
    if min(args.agent_timeout_seconds, args.agent_workers) <= 0:
        parser.error("agent limits and workers must be positive")
    agent = args.codegen_backend == "agent"
    if agent:
        from agent_codegen import ForkPool, agent_run, summarize_agent_runs
        pool = ForkPool()
        atexit.register(pool.close)
        local_forks = json.loads(os.getenv("BEHAVIOR_AGENT_LOCAL_FORKS", "{}"))
    if args.max_repairs < 0 or args.max_repair_source_chars < 0 or args.timeout <= 0 or args.workers <= 0:
        parser.error("repair count must be nonnegative; timeout and workers must be positive")
    load_env_file(args.env_file)
    client = LLMClient(LLMConfig.from_environment(args.env_file), args.llm_cache) if args.repair_mode == "llm" and not agent else None
    plans = {item["task_id"]: item for item in read_jsonl(args.plans)}
    planner_index = {item["task_id"]: item for item in read_jsonl(args.planner_inputs)}
    logs = args.output / "execution_logs"
    logs.mkdir(parents=True, exist_ok=True)
    task_rows = list(read_jsonl(args.task_index))

    def process(entry):
        task_id = entry["task_id"]
        plan = plans[task_id]
        project = args.output / entry["project"]
        if entry.get("status") not in {"adapter_compile_success", "adapter_compile_failed"}:
            return {"task_id": task_id, "plan_id": plan["plan_id"], "status": "not_ready",
                    "reason": f"test status is {entry.get('status')}", "repair_attempts": 0,
                    "attempt_history": [], "terminal_observation": False}
        attempts, history = 0, []
        expected_hash = None
        upstream = test_fork_url = None
        adapter_path = project / "test" / "Adapter.t.sol"
        try:
            status = json.loads((project / "ADAPTER_STATUS.json").read_text())
            expected_hash = status.get("fixed_deployment_sha256")
            helper = project / "test" / "TargetDeployment.sol"
            if helper.is_file() != bool(expected_hash) or (expected_hash and fixed_deployment_hash(helper.read_text()) != expected_hash):
                raise ValueError("fixed deployment hash mismatch")
            fork = project_fork(project)
            upstream = fork_rpc_url(fork, args.fork_rpc_env)
            if agent and fork and not upstream and not local_forks.get(plan.get("project_id")):
                category, returncode, output = run_test(project, args.timeout, None)
                history.append({"status": category, "repair_attempted": False, "repair_applied": False})
            else:
                test_fork_url = (local_forks.get(plan.get("project_id")) or pool.get(plan.get("project_id"), fork, upstream)) if agent else upstream
                category, returncode, output = run_test(project, args.timeout, test_fork_url)
                history.append({"status": category, "repair_attempted": False, "repair_applied": False})
            while (args.repair_mode == "llm" and (client or agent) and attempts < min(args.max_repairs, 3)
                   and category in ("setup_failure", "compile_failure")):
                attempts += 1
                record = history[-1]
                record["repair_attempted"] = True
                current = adapter_path.read_text()
                with gzip.open(args.output / planner_index[task_id]["file"], "rt") as stream:
                    context = json.load(stream)
                sources = {}
                for removed in context.get("redaction_audit", {}).get("removed_bodies", []):
                    path = project / "src" / str(removed["file"]).lstrip("/")
                    if path.is_file(): sources[removed["file"]] = path.read_text(errors="replace")
                if category == "setup_failure":
                    # Forge JSON traces contain deployed bytecode; never send them to the model.
                    try:
                        suites = json.loads(output)
                        reasons = [str(test.get("reason") or "setup failed")
                                   for suite in suites.values()
                                   for test in suite.get("test_results", {}).values()
                                   if test.get("status") != "Success"]
                        feedback_output = "\n".join(reasons)
                    except (ValueError, TypeError, AttributeError):
                        feedback_output = "Pre-focal setup failed."
                else:
                    feedback_output = output[-16000:]
                feedback = sanitize_focal_feedback(feedback_output, context, sources)
                instruction = ("Repair the compilation or pre-focal setup failure. Preserve the frozen E_f and do not "
                    "change expected values to match observed results. Write repair_decision.json with "
                    "{\"decision\":\"modified\"} when modified. Failure location: " + category + "\nFeedback:\n" + feedback)
                if agent:
                    candidate = agent_run(project=project, context=context, plan=plan, prompt=agent_adapter_prompt() + "\n" + instruction,
                        stage="execution", output=args.output, version=status["compiler_version"], fork=fork,
                        fork_url=test_fork_url, env_file=args.env_file, timeout=args.agent_timeout_seconds)
                    records = sorted((args.output / "agent_runs" / plan["plan_id"]).glob("run_*/run.json"))
                    decision = json.loads(records[-1].read_text()).get("repair_decision") if records else None
                else:
                    response, _ = client.complete_json("foundry_repair", ADAPTER_PROMPT,
                        {"test_plan": plan, "current_solidity": current, "instruction": instruction,
                         "redacted_source_excerpt": source_excerpt(context, args.max_repair_source_chars)}, request_label=task_id)
                    candidate = str(response.get("solidity", ""))
                    decision = response.get("decision")
                record.update(changed_sections(current, candidate, plan))
                record["agent_decision"] = decision if decision in {"modified", "suspected_defect"} else "unreported"
                record["repair_applied"] = candidate != current
                adapter_path.write_text(candidate)
                if decision == "suspected_defect" and candidate == current:
                    break
                category, returncode, output = run_test(project, args.timeout, test_fork_url)
                history.append({"status": category, "repair_attempted": False, "repair_applied": False})
        except Exception as error:
            category, returncode = "generation_failure", 1
            output = f"{type(error).__name__}: {error}"
            for url in (upstream, test_fork_url):
                if url:
                    output = output.replace(url, "[FORK_RPC_URL]")
            output = output[:4000]
            history.append({"status": category, "repair_attempted": False, "repair_applied": False})
        fixed_path = project / "test" / "TargetDeployment.sol"
        audit = audit_test(adapter_path.read_text() if adapter_path.is_file() else "", plan, project_fork(project), fixed_deployment_required=bool(expected_hash), fixed_source=fixed_path.read_text() if fixed_path.is_file() else "")
        log_path = logs / f"{plan['plan_id']}.log"
        log_path.write_text(output)
        from focal_coverage import measure
        branch_coverage = measure(project, plan.get('focal'), test_fork_url, project_fork(project), args.timeout)
        return {"task_id": task_id, "plan_id": plan["plan_id"], "status": category,
                "failure_location": {"passed": None, "compile_failure": "compile", "setup_failure": "deployment_or_setup",
                    "focal_failure": "focal_call", "oracle_failure": "oracle", "timeout": "timeout"}.get(category, "unknown"),
                "return_code": returncode, "repair_attempts": attempts, "attempt_history": history,
                "terminal_observation": category in TERMINAL_OBSERVATIONS, "audit": audit,
                "focal_branch_coverage": branch_coverage,
                "log": str(Path("execution_logs") / log_path.name)}

    processed = {}
    worker_count = args.agent_workers if agent else args.workers
    if worker_count > 1:
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            futures = {executor.submit(process, entry): index for index, entry in enumerate(task_rows)}
            for completed_count, future in enumerate(as_completed(futures), 1):
                result = future.result()
                processed[futures[future]] = result
                if completed_count == 1 or completed_count % 5 == 0 or completed_count == len(task_rows):
                    print(f"execution {completed_count}/{len(task_rows)}; current={result['status']}", flush=True)
    else:
        for index, entry in enumerate(task_rows):
            result = process(entry)
            processed[index] = result
            completed_count = index + 1
            if completed_count == 1 or completed_count % 5 == 0 or completed_count == len(task_rows):
                print(f"execution {completed_count}/{len(task_rows)}; current={result['status']}", flush=True)
    results = [processed[index] for index in sorted(processed)]
    write_jsonl(args.output / "execution_results.jsonl", results)
    counts = {status: sum(item["status"] == status for item in results) for status in sorted({item["status"] for item in results})}
    unresolved = sum(not item["terminal_observation"] for item in results)
    write_json(args.output / "execution_summary.json", {
        "executor_version": EXECUTOR_VERSION,
        "tasks": len(results),
        "terminal_observations": sum(item["terminal_observation"] and not item.get("audit", {}).get("violations") for item in results),
        "c3_violations": sum(bool(item.get("audit", {}).get("violations")) for item in results),
        "c3_violation_rate": sum(bool(item.get("audit", {}).get("violations")) for item in results) / len(results) if results else None,
        "unresolved": unresolved,
        "counts": counts,
        "workers": worker_count,
        "codegen_backend": args.codegen_backend,
        "max_repair_source_chars": args.max_repair_source_chars,
        "agent": summarize_agent_runs(args.output, "execution") if agent else None,
    })
    print(f"executed {len(results) - counts.get('not_ready', 0)}/{len(results)} adapters; {unresolved} unresolved", flush=True)
    if args.strict_readiness and unresolved:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
