#!/usr/bin/env python3
"""Extract and freeze ExpectedBehavior records from target specifications only."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import re
from pathlib import Path

from common import PROJECT, INPUT, OUTPUT, abi_signature, read_jsonl, semantic_tokens, stable_id, write_json, write_jsonl
from llm_client import LLMClient, LLMConfig


EXTRACTOR_VERSION = "expected-behavior/0.3.0"
CONDITION_CUES = re.compile(r"\b(only|must|required|requires?|if|when|unless|minimum|enough|sufficient|eligible|paused|underwater)\b", re.I)
EFFECT_CUES = re.compile(r"\b(increase|decrease|reduce|update|set|mint|burn|transfer|receive|send|withdraw|redeem|deposit|supply|stake|claim|borrow|repay|absorb|buy|purchase|pause|accrue)\w*\b", re.I)


def sentences(value):
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if not text:
        return []
    return [part.strip(" .") for part in re.split(r"(?<=[.!?])\s+|\s*;\s*", text) if part.strip(" .")]


def load_authority(dataset: Path, task):
    standard_input_path = dataset / task["specification_files"][0]
    material = standard_input_path.parent
    standard_output = json.loads((material / "standard_output.json").read_text())
    file_name, contract_name = task["contract"].rsplit(":", 1)
    artifact = standard_output.get("contracts", {}).get(file_name, {}).get(contract_name, {})
    signature = task["function_signature"]
    dev = artifact.get("devdoc", {}).get("methods", {}).get(signature, {})
    user = artifact.get("userdoc", {}).get("methods", {}).get(signature, {})
    abi = next((item for item in artifact.get("abi", []) if item.get("type") == "function" and abi_signature(item) == signature), {})
    docs_path = dataset / "target" / task["project_id"] / "docs" / "project_documentation.txt"
    project_excerpt = ""
    if docs_path.is_file():
        text = docs_path.read_text(errors="replace")
        function_name = signature.split("(", 1)[0]
        match = re.search(rf".{{0,240}}\b{re.escape(function_name)}\b.{{0,600}}", text, re.I | re.S)
        project_excerpt = re.sub(r"\s+", " ", match.group(0)).strip() if match else ""
    segments = []
    for documentation in (user, dev):
        for field in ("notice", "details"):
            value = documentation.get(field)
            segment = {"text": value, "source": f"natspec_{field}"}
            if isinstance(value, str) and value.strip() and segment not in segments:
                segments.append(segment)
    segments.extend({"text": value, "source": f"natspec_param:{name}"} for name, value in dev.get("params", {}).items())
    segments.extend({"text": value, "source": f"natspec_return:{name}"} for name, value in dev.get("returns", {}).items())
    if project_excerpt:
        segments.append({"text": project_excerpt, "source": "project_documentation"})
    # Imported candidate tasks contain only independent specification text;
    # their metadata and evaluation annotations are never loaded here.
    segments.extend(task.get("specification_segments", []))
    segments = [item for item in segments if isinstance(item, dict) and isinstance(item.get("text"), str) and item["text"].strip()]
    authoritative_text = "\n".join(item["text"] for item in segments)
    return {
        "notice": user.get("notice") or dev.get("notice", ""),
        "details": dev.get("details") or user.get("details", ""),
        "params": dev.get("params", {}),
        "returns": dev.get("returns", {}),
        "project_documentation_excerpt": project_excerpt,
        "abi": abi,
        "authoritative_text": authoritative_text,
        "segments": segments,
        "files": task["specification_files"],
        "locations": task["specification_locations"],
    }


def freeze(record):
    payload = dict(record)
    payload.pop("frozen_hash", None)
    frozen_payload = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
    record["frozen_hash"] = hashlib.sha256(frozen_payload).hexdigest()
    return record


def extract(task, authority):
    signature = task["function_signature"]
    function_name = signature.split("(", 1)[0]
    preconditions = []
    actions = []
    for segment in authority["segments"]:
        for sentence in sentences(segment["text"]):
            if CONDITION_CUES.search(sentence):
                preconditions.append({"text": sentence, "source": segment["source"]})
            if not segment["source"].startswith(("natspec_param:", "natspec_return:")) and EFFECT_CUES.search(sentence):
                actions.append({"text": sentence, "source": segment["source"]})
    if not actions and authority["notice"]:
        actions = [{"text": authority["notice"], "source": "natspec_notice"}]
    effect_tokens = {'increase', 'add', 'deposit', 'supply', 'stake', 'mint', 'accrue', 'credit', 'concept_increase',
                     'decrease', 'reduce', 'withdraw', 'redeem', 'burn', 'repay', 'deduct', 'absorb', 'concept_decrease',
                     'transfer', 'send', 'receive', 'pay', 'purchase', 'buy', 'concept_transfer'}
    effects = [dict(action) for action in actions if set(semantic_tokens(action['text'])) & effect_tokens]
    returns = [{"name": key, "description": value, "source": "natspec"} for key, value in authority["returns"].items()]
    events = []
    goal = authority["notice"] or authority["details"] or next(
        (segment["text"] for segment in authority["segments"] if not segment["source"].startswith(("natspec_param:", "natspec_return:"))),
        f"Execute the documented {function_name} behavior",
    )
    unfrozen = {
        "expected_behavior_id": stable_id("eb", task["task_id"]),
        "task_id": task["task_id"],
        "project_id": task["project_id"],
        "target_version": task["target_version"],
        "contract": task["contract"],
        "contract_address": task["contract_address"],
        "function_signature": signature,
        "goal": goal,
        "preconditions": preconditions,
        "actions": actions,
        "effects": effects,
        "return": returns,
        "events": events,
        "ordering_constraints": [],
        "structural_facts": [],
        "authority": {
            "kind": "target_specification_only",
            "files": authority["files"],
            "locations": authority["locations"],
            "notice": authority["notice"],
            "details": authority["details"],
            "params": authority["params"],
            "returns": authority["returns"],
            "project_documentation_excerpt": authority["project_documentation_excerpt"],
            "segments": authority["segments"],
        },
        "information_policy": {
            "focal_implementation_read": False,
            "focal_source_body_included": False,
            "implementation_feedback_allowed": False,
            "unspecified_fields_mean_false": False,
        },
        "analysis": {
            "extractor_version": EXTRACTOR_VERSION,
            "mode": "deterministic_document_grounded",
            "limitations": ["Implicit requirements absent from the supplied specification remain unspecified."],
        },
    }
    return freeze(unfrozen)


LLM_SYSTEM_PROMPT = """You extract intended smart-contract behavior from specification evidence.
You are not given the focal implementation and must never infer behavior from an implementation.
Return exactly one JSON object with keys goal, preconditions, actions, effects, return, events, ordering_constraints, structural_facts.
goal is an object and each other field is an array of objects. Every object must contain:
  text: a concise semantic statement;
  evidence_source: one of the provided specification segment source labels;
  evidence_quote: an exact contiguous quote from that segment supporting the statement.
Each ordering_constraints item must additionally contain before_action_index and after_action_index, using
zero-based indices into actions. Add one only when the evidence explicitly states that ordering or dependency.
structural_facts is an array of objects, each with text, evidence_source, evidence_quote, and a type:
- state_key: role (caller or parameter:<ABI parameter name>)
- state_change: role, direction (increase or decrease), describing the net change of a state variable
- guard: role, identifying whose state is read in a passed guard
- transfer: from, to (caller, parameter:<ABI parameter name>, contract, or other), asset (eth or token)
- asset_relation: relation (same or different), comparing the assets the caller pays and receives
- state_amount: role, direction, parameter (ABI parameter name supplying the net change amount)
- transfer_amount: from, to, asset, parameter (ABI parameter name supplying the transfer amount)
Only use an address ABI parameter in a parameter: role, and an integer ABI parameter as amount source.
Specify facts only where the quoted documentation supports every field. Do not infer asset categories
from state variable names. A transfer must name its direction and whether it is native ETH or a token.
Use an empty array for unspecified fields. Unspecified never means false. Do not invent an event,
return value, precondition, effect, ordering constraint, actor, or amount absent from the evidence."""


def _normalized(value):
    return re.sub(r"\s+", " ", str(value or "")).strip().casefold()


def _grounded_item(value, segments, field):
    if not isinstance(value, dict) or not str(value.get("text", "")).strip():
        raise ValueError(f"LLM {field} item must contain text")
    source = str(value.get("evidence_source", ""))
    quote = str(value.get("evidence_quote", "")).strip()
    candidates = [segment for segment in segments if segment["source"] == source]
    if not candidates or not quote or not any(_normalized(quote) in _normalized(segment["text"]) for segment in candidates):
        raise ValueError(f"LLM {field} item has ungrounded evidence")
    text = re.sub(r"\s+", " ", str(value["text"])).strip()
    return {
        "text": text,
        "source": source,
        "evidence_quote": quote,
    }


def _validated_facts(values, authority):
    if not isinstance(values, list):
        raise ValueError("structural_facts must be an array")
    params = {p.get('name'): p.get('type', '') for p in authority.get('abi', {}).get('inputs', []) if p.get('name')}
    shapes = {
        'state_key': ('role',), 'state_change': ('role', 'direction'), 'guard': ('role',),
        'transfer': ('from', 'to', 'asset'), 'asset_relation': ('relation',),
        'state_amount': ('role', 'direction', 'parameter'),
        'transfer_amount': ('from', 'to', 'asset', 'parameter'),
    }
    result = []
    for value in values:
        if not isinstance(value, dict) or value.get('type') not in shapes:
            raise ValueError('unknown structural fact type')
        kind = value['type']
        allowed = {'type', 'text', 'evidence_source', 'evidence_quote', *shapes[kind]}
        if set(value) != allowed:
            raise ValueError(f'invalid fields for structural fact {kind}')
        grounded = _grounded_item(value, authority['segments'], 'structural_facts')
        fact = {'type': kind, **{name: value[name] for name in shapes[kind]}, **grounded}
        for field in ('role', 'from', 'to'):
            if field not in fact:
                continue
            role = fact[field]
            valid_static = {'caller'} if field == 'role' else {'caller', 'contract', 'other'}
            if not isinstance(role, str) or (role not in valid_static and not
                    (role.startswith('parameter:') and params.get(role[10:]) == 'address')):
                raise ValueError(f'invalid role in structural fact: {field}')
        if 'direction' in fact and fact['direction'] not in {'increase', 'decrease'}:
            raise ValueError('invalid state direction')
        if 'asset' in fact and fact['asset'] not in {'eth', 'token'}:
            raise ValueError('invalid transfer asset')
        if 'relation' in fact and fact['relation'] not in {'same', 'different'}:
            raise ValueError('invalid asset relation')
        if 'parameter' in fact and not re.fullmatch(r'u?int(?:[0-9]+)?', params.get(fact['parameter'], '')):
            raise ValueError('invalid amount parameter')
        result.append(fact)
    return result


def _validated_llm_expected(response, authority):
    allowed = {"goal", "preconditions", "actions", "effects", "return", "events", "ordering_constraints", "structural_facts"}
    if set(response) - allowed:
        raise ValueError(f"LLM returned unsupported ExpectedBehavior keys: {sorted(set(response) - allowed)}")
    goal_value = response.get("goal")
    if not isinstance(goal_value, dict):
        raise ValueError("LLM goal must be an evidence-grounded object")
    goal_item = _grounded_item(goal_value, authority["segments"], "goal")
    fields = {}
    for field in ("preconditions", "actions", "effects", "return", "events"):
        values = response.get(field, [])
        if not isinstance(values, list):
            raise ValueError(f"LLM {field} must be an array")
        fields[field] = [_grounded_item(value, authority["segments"], field) for value in values]
    ordering_constraints = []
    for value in response.get("ordering_constraints", []):
        grounded = _grounded_item(value, authority["segments"], "ordering_constraints")
        before = value.get("before_action_index")
        after = value.get("after_action_index")
        if not isinstance(before, int) or not isinstance(after, int) or before == after or not (0 <= before < len(fields["actions"])) or not (0 <= after < len(fields["actions"])):
            raise ValueError("LLM ordering constraint has invalid action indices")
        ordering_constraints.append({**grounded, "before_action_index": before, "after_action_index": after})
    if 'structural_facts' not in response:
        raise ValueError('LLM response lacks structural_facts')
    return {"goal_item": goal_item, "fields": fields, "ordering_constraints": ordering_constraints,
            "structural_facts": _validated_facts(response['structural_facts'], authority)}


def extract_with_llm(task, authority, client):
    normalized, request_meta = client.complete_json(
        "expected_behavior",
        LLM_SYSTEM_PROMPT,
        {
            "task_id": task["task_id"],
            "function_signature": task["function_signature"],
            "abi_interface": authority["abi"],
            "specification_segments": authority["segments"],
        },
        validator=lambda response: _validated_llm_expected(response, authority),
    )
    goal_item = normalized["goal_item"]
    fields = normalized["fields"]
    ordering_constraints = normalized["ordering_constraints"]
    record = {
        "expected_behavior_id": stable_id("eb", task["task_id"]),
        "task_id": task["task_id"],
        "project_id": task["project_id"],
        "target_version": task["target_version"],
        "contract": task["contract"],
        "contract_address": task["contract_address"],
        "function_signature": task["function_signature"],
        "goal": goal_item["text"],
        **fields,
        "ordering_constraints": ordering_constraints,
        "structural_facts": normalized["structural_facts"],
        "authority": {
            "kind": "target_specification_only",
            "files": authority["files"],
            "locations": authority["locations"],
            "notice": authority["notice"],
            "details": authority["details"],
            "params": authority["params"],
            "returns": authority["returns"],
            "project_documentation_excerpt": authority["project_documentation_excerpt"],
            "segments": authority["segments"],
            "goal_evidence": {"source": goal_item["source"], "quote": goal_item["evidence_quote"]},
        },
        "information_policy": {
            "focal_implementation_read": False,
            "focal_source_body_included": False,
            "implementation_feedback_allowed": False,
            "unspecified_fields_mean_false": False,
        },
        "analysis": {
            "extractor_version": EXTRACTOR_VERSION,
            "mode": "llm_specification_grounded",
            "model": request_meta["model"],
            "cache": "content_addressed",
            "cache_key": request_meta["cache_key"],
            "grounding_policy": "every generated statement requires an exact quote from a supplied specification segment",
        },
    }
    return freeze(record)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--input", type=Path, default=INPUT / "expected_behavior_tasks.jsonl")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--mode", choices=("deterministic", "llm"), default="deterministic")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--llm-cache", type=Path, default=OUTPUT / "cache" / "llm")
    parser.add_argument("--env-file", type=Path, default=PROJECT / ".env")
    args = parser.parse_args()
    tasks = list(read_jsonl(args.input))
    if args.limit:
        tasks = tasks[:args.limit]
    if args.workers <= 0:
        parser.error("workers must be positive")
    client = None
    if args.mode == "llm":
        client = LLMClient(LLMConfig.from_environment(args.env_file), args.llm_cache)

    def process(task):
        authority = load_authority(args.dataset, task)
        if not any(str(segment.get("text", "")).strip() for segment in authority["segments"]):
            return None
        return extract_with_llm(task, authority, client) if client else extract(task, authority)

    by_index = {}
    failures = []
    exclusions = []

    def record(index, task, result):
        if result is None:
            exclusions.append({"task_id": task.get("task_id"), "project_id": task.get("project_id"),
                               "function_signature": task.get("function_signature"), "reason": "no_specification_text"})
        else:
            by_index[index] = result
    if args.workers == 1:
        iterator = [(index, task, None) for index, task in enumerate(tasks)]
        for index, task, _ in iterator:
            try:
                record(index, task, process(task))
            except Exception as error:
                failures.append({"task_id": task.get("task_id"), "project_id": task.get("project_id"), "function_signature": task.get("function_signature"), "status": "generation_failure", "error": f"{type(error).__name__}: {error}"})
            if index == 0 or (index + 1) % 5 == 0 or index + 1 == len(tasks):
                print(f"ExpectedBehavior {index + 1}/{len(tasks)}; {len(by_index)} frozen; {len(failures)} failures", flush=True)
    else:
        with ThreadPoolExecutor(max_workers=args.workers) as executor:
            futures = {executor.submit(process, task): (index, task) for index, task in enumerate(tasks)}
            completed_count = 0
            for future in as_completed(futures):
                index, task = futures[future]
                completed_count += 1
                try:
                    record(index, task, future.result())
                except Exception as error:
                    failures.append({"task_id": task.get("task_id"), "project_id": task.get("project_id"), "function_signature": task.get("function_signature"), "status": "generation_failure", "error": f"{type(error).__name__}: {error}"})
                if completed_count == 1 or completed_count % 5 == 0 or completed_count == len(tasks):
                    print(f"ExpectedBehavior {completed_count}/{len(tasks)}; {len(by_index)} frozen; {len(failures)} failures", flush=True)
    records = [by_index[index] for index in sorted(by_index)]
    write_jsonl(args.output / "expected_behaviors.jsonl", records)
    write_jsonl(args.output / "expected_behavior_failures.jsonl", failures)
    exclusions.sort(key=lambda item: str(item.get("task_id")))
    write_jsonl(args.output / "expected_behavior_exclusions.jsonl", exclusions)
    write_json(args.output / "expected_behavior_summary.json", {
        "extractor_version": EXTRACTOR_VERSION,
        "input_tasks": len(tasks),
        "frozen_expected_behaviors": len(records),
        "failures": len(failures),
        "excluded_no_specification": len(exclusions),
        "with_documented_preconditions": sum(bool(item["preconditions"]) for item in records),
        "with_documented_effects": sum(bool(item["effects"]) for item in records),
        "information_source": "NatSpec/project documentation/ABI; focal implementation excluded",
        "mode": args.mode,
    })
    print(f"froze {len(records)}/{len(tasks)} ExpectedBehavior records; {len(exclusions)} excluded; {len(failures)} failures", flush=True)
    if failures and not records:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
