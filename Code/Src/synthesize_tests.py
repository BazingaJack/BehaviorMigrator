#!/usr/bin/env python3
"""Create target-specific TestPlans from frozen specifications and setup evidence."""

from __future__ import annotations

import argparse
import copy
from concurrent.futures import ThreadPoolExecutor, as_completed
import gzip
import json
import re
from collections import defaultdict
from pathlib import Path

from common import PROJECT, OUTPUT, abi_signature, cosine, read_jsonl, sparse_embedding, stable_id, write_json, write_jsonl
from llm_client import LLMCacheMiss, LLMClient, LLMConfig


SYNTHESIZER_VERSION = "test-synthesizer/0.9.0"
KNOWLEDGE_MODES = ("historical", "target_only")
PROMPT_PROFILES = ("compact", "legacy_full")
DEFAULT_MAX_SOURCE_CHARS = 30000
DEFAULT_MAX_HISTORY_CHARS = 64000
DEFAULT_MAX_PLANNER_CHARS = 400000
LEGACY_MAX_SOURCE_CHARS = 120000


LLM_PLANNER_PROMPT = """You plan an interaction-based Foundry test for one focal smart-contract function.
Use only the supplied frozen ExpectedBehavior, matched Source behavior/setup evidence, Target ABI/docs,
and focal-body-redacted Target source. Target contracts are always freshly deployed: never use a Target
on-chain address, Target chain history, or vm.store. External dependencies may be on-chain contracts at a frozen fork
block or local mocks; deal is allowed only for external tokens.
Source conditions describe the recorded execution point; UNKNOWN outcomes are not proven. Derived producers
are ordered setup candidates, with roles, external requirements, dependency edges and unresolved issues.
Use numeric_relations and the frozen specification to derive amounts. Magnitude references come from Source,
are only for units and scale, must not be copied, and amounts must satisfy the numeric relations.
Source evidence must never add an oracle. Omitted alternatives are listed in historical_context_audit.
Return exactly one JSON object with keys actors, fixture, setup, focal, oracles, source_step_disposition.
- actors: array of {symbol, role, address_strategy}.
- fixture: {deployment_strategy, constructor_arguments, dependencies}; use symbolic arguments when unknown.
- setup: ordered array of {target_function, arguments, purpose, establishes_requirement, source_evidence,
  source_step, target_extra_reason}. For each step provide exactly one of source_step
  {realization_id, step} (1-based producer index) or a nonempty target_extra_reason.
- source_step_disposition: one entry for every producer in every supplied realization,
  {realization_id, step, status, setup_step, reason}. status is mapped, covered, or not_needed.
  mapped must point to the setup step citing that producer; covered points to the setup step
  that also covers it, with a reason; not_needed has a reason and no setup_step.
  target_function must be an exact non-focal ABI signature. establishes_requirement must be one exact
  requirement_id from allowed_setup_requirements.
- focal: {caller, arguments, value}; the focal signature is fixed by the input. value is a symbolic or
  concrete wei strategy and must be zero for nonpayable functions.
- oracles: array of {expected_field, expected_index, binding_strategy}. It must contain exactly one entry
  for every item in allowed_oracles. expected_field must be effects, return, or events and expected_index
  must point to the frozen ExpectedBehavior item.
Source evidence may guide setup but may not introduce an oracle. A focal revert or wrong post-state is a
test finding and must never be repaired by weakening the ExpectedBehavior or changing the intended caller."""

TARGET_ONLY_INSTRUCTION = """
This run is the Target-only baseline. No Source behavior or historical setup evidence is available.
Plan only from the frozen ExpectedBehavior and permitted Target context. Every source_evidence array must
be empty; source_step_disposition must be empty and each setup step must give a target_extra_reason.
Do not invent, cite, or imply historical evidence.
"""

COMPACT_SCHEMA_INSTRUCTION = """
Schema rules for this request:
- fixture must contain deployment_strategy plus array fields constructor_arguments and dependencies.
- every setup.source_evidence item must be an exact realization_id from historical_setup_realizations
  (an sr_* value). Never put a template_id, source_template_id, requirement_id, function name, or prose
  in source_evidence. Use an empty array when no historical realization supports the step.
"""


def load_planner_context(output, index_entry):
    with gzip.open(output / index_entry["file"], "rt") as stream:
        context = json.load(stream)
    from common import project_context_excluded
    if any(project_context_excluded(name) for name in context.get("target", {}).get("redacted_sources", {})):
        raise ValueError("planner input contains project tests, deployment scripts or fixtures; regenerate it")
    return context


def safe_deployment_model(model):
    model = dict(model)
    if model.get("fixed_deployment"):
        model["fixed_deployment"] = {key: value for key, value in model["fixed_deployment"].items() if key not in {"source", "usage"}}
        model["fixed_deployment"]["import_path"] = "./TargetDeployment.sol"
        model["fixed_deployment"]["usage"] = (
            'In test/Adapter.t.sol use import "./TargetDeployment.sol"; '
            'inherit TargetDeployment and return _deployTargetFixture() from _deployTarget().'
        )
    return model


def source_excerpt(planner_context, max_chars):
    sources = planner_context["target"].get("redacted_sources", {})
    focal_file = planner_context["expected_behavior"]["contract"].rsplit(":", 1)[0]
    ordered = sorted(sources, key=lambda name: (name != focal_file, name))
    selected = {}
    remaining = max_chars
    for name in ordered:
        if remaining is not None and remaining <= 0:
            break
        content = sources[name]
        excerpt = content if remaining is None else content[:remaining]
        selected[name] = {
            "content": excerpt,
            "truncated": len(excerpt) < len(content),
            "full_length": len(content),
        }
        if remaining is not None:
            remaining -= len(excerpt)
    return selected


def compact_function_catalog(abi):
    """Keep the callable ABI information needed to plan arguments and value."""
    return [{
        "signature": abi_signature(item),
        "state_mutability": item.get("stateMutability", "nonpayable"),
        "input_names": [entry.get("name", "") for entry in item.get("inputs", [])],
        "output_types": [entry.get("type", "") for entry in item.get("outputs", [])],
    } for item in abi if item.get("type") == "function"]


def compact_contract_interfaces(interfaces):
    """Remove events/errors and duplicated ABI detail from project interfaces."""
    compact = []
    for item in interfaces:
        abi = item.get("abi", [])
        constructors = [{
            "input_types": [entry.get("type", "") for entry in entry_abi.get("inputs", [])],
            "input_names": [entry.get("name", "") for entry in entry_abi.get("inputs", [])],
        } for entry_abi in abi if entry_abi.get("type") == "constructor"]
        compact.append({
            "contract": item.get("contract"),
            "primary": bool(item.get("primary")),
            "compiler_version": item.get("compiler_version"),
            "version": item.get("version"),
            "constructors": constructors,
            "function_signatures": [
                abi_signature(entry_abi) for entry_abi in abi if entry_abi.get("type") == "function"
            ],
        })
    return compact


def normalize_sequence(value):
    """Normalize harmless planner schema variations without inventing behavior."""
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, dict):
        return [{"name": str(key), "strategy": child} for key, child in value.items()]
    return [value]


def normalize_fixture(value):
    """Map common fixture aliases to the audited TestPlan fixture schema."""
    fixture = value if isinstance(value, dict) else {}
    strategy = (
        fixture.get("deployment_strategy")
        or fixture.get("deployment")
        or fixture.get("strategy")
        or fixture.get("deploymentStrategy")
        or "derive deployment from supplied target_deployment_model and project artifacts"
    )
    if not isinstance(strategy, str):
        strategy = json.dumps(strategy, ensure_ascii=False, sort_keys=True)
    constructor_arguments = fixture.get("constructor_arguments")
    if constructor_arguments is None:
        constructor_arguments = fixture.get("constructor_args", fixture.get("constructorArguments"))
    dependencies = fixture.get("dependencies")
    if dependencies is None:
        dependencies = fixture.get("required_dependencies", fixture.get("requiredDependencies"))
    return {
        "deployment_strategy": strategy.strip(),
        "constructor_arguments": normalize_sequence(constructor_arguments),
        "dependencies": normalize_sequence(dependencies),
    }


def normalize_function_signature(value, allowed_signatures):
    """Resolve exact signatures; only accept an unqualified name if unique."""
    text = str(value or '').strip()
    if text.startswith('function '):
        text = text[len('function '):].strip()
    canonical = re.sub(r'\s+', '', text)
    by_canonical = {re.sub(r'\s+', '', signature): signature for signature in allowed_signatures}
    if canonical in by_canonical:
        return by_canonical[canonical]
    qualified = any('.' in signature.split('(', 1)[0] for signature in allowed_signatures)
    if not qualified and '.' in canonical and '(' in canonical:
        canonical = canonical.rsplit('.', 1)[-1]
        if canonical in by_canonical:
            return by_canonical[canonical]
    candidates = []
    for key, signature in by_canonical.items():
        if qualified and '.' not in canonical.split('(', 1)[0]:
            key = key.rsplit('.', 1)[-1]
        if key == canonical or '(' not in canonical and key.startswith(canonical + '('):
            candidates.append(signature)
    return candidates[0] if len(candidates) == 1 else ''


def setup_abi_catalog(planner_context, expected):
    """Use the same contract-qualified project ABI catalog for both modes."""
    target = planner_context['target']
    focal_contract = target.get('contract') or expected.get('contract', '')
    interfaces = target.get('interaction_contracts') or target.get('project_contract_interfaces') or []
    if not any(item.get('contract') == focal_contract for item in interfaces):
        interfaces = list(interfaces) + [{'contract': focal_contract, 'name': focal_contract.rsplit(':', 1)[-1], 'abi': target['abi']}]
    result = {}
    for interface in interfaces:
        name = interface.get('name') or interface['contract'].rsplit(':', 1)[-1]
        for item in interface.get('abi', []):
            if item.get('type') == 'function':
                signature = abi_signature(item)
                if signature != expected['function_signature'] or interface.get('contract') != focal_contract:
                    result[f'{name}.{signature}'] = item
    return result


def normalize_call_arguments(value, abi_entry):
    """Normalize argument containers while preserving ABI input order."""
    inputs = abi_entry.get("inputs", []) if isinstance(abi_entry, dict) else []
    if value is None:
        return [] if not inputs else None
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, dict):
        names = [item.get("name", "") for item in inputs]
        if names and all(name and name in value for name in names):
            return [value[name] for name in names]
        return None
    if len(inputs) == 1:
        return [value]
    return None


def expected_oracle_items(expected):
    return [
        {"field": field, "index": index, "text": item.get("text") or item.get("description") or str(item)}
        for field in ("effects", "return", "events")
        for index, item in enumerate(expected.get(field, []))
    ]


def entry_requirement_text(item):
    label = item.get('label') or item.get('state_id') or item.get('text') or 'state'
    value = item.get('actual_value')
    text = f'{label} = {value if value is not None else "UNKNOWN"}'
    constraint = item.get('constraint')
    if constraint:
        text += f'; {label} {constraint["relation"]} {constraint["value"]}'
    return text


def compact_realization(realization):
    result = copy.deepcopy(realization)
    reads, checks = {}, {}

    def condition(item, pointer):
        observations = item.pop('observations', [])
        if observations:
            item['observation_refs'] = []
            for read in observations:
                read_id = read.get('read_id') or stable_id('read', read)
                reads.setdefault(read_id, read)
                item['observation_refs'].append(read_id)
        checks.setdefault((item.get('trace_index'), item.get('pc'), item.get('condition_id')), pointer)

    for index, item in enumerate(result.get('requirements', [])):
        condition(item, f'/requirements/{index}')
    for pindex, producer in enumerate(result.get('producers', [])):
        for index, item in enumerate(producer.get('conditions', [])):
            condition(item, f'/producers/{pindex}/conditions/{index}')
    for timeline in [result.get('focal_timeline', [])] + [p.get('timeline', []) for p in result.get('producers', [])]:
        for index, operation in enumerate(timeline):
            if operation.get('op') == 'CHECK':
                pointer = checks.get((operation.get('trace_index'), operation.get('pc'), operation.get('condition_id')))
                if pointer:
                    timeline[index] = {key: operation[key] for key in ('op', 'trace_index', 'source_instance_id') if key in operation}
                    timeline[index]['condition_ref'] = pointer
                else:
                    condition(operation, '/focal_timeline/' + str(index))
            elif operation.get('op') == 'READ_STATE':
                read_id = operation.get('read_id') or stable_id('read', operation)
                reads.setdefault(read_id, operation)
                timeline[index] = {key: operation[key] for key in ('op', 'trace_index', 'source_instance_id') if key in operation}
                timeline[index]['read_ref'] = read_id
    result['observed_reads'] = reads
    return result


def bounded_history(realizations, selected, budget, allow_empty=False):
    """Keep complete alternatives. Never trim dependencies inside a retained one."""
    selected = list(selected)
    kept, omitted = [], []

    def omission(item):
        points = [r['trace_index'] for r in item.get('focal_timeline', []) if 'trace_index' in r]
        return {'realization_id': item['realization_id'], 'reason': 'history_budget',
            'omitted_conditions': len(item.get('requirements', [])) + sum(len(p.get('conditions', [])) for p in item.get('producers', [])),
            'omitted_focal_operations': len(item.get('focal_timeline', [])),
            'omitted_producer_operations': sum(len(p.get('timeline', [])) for p in item.get('producers', [])),
            'omitted_dependency_edges': len(item.get('dependency_edges', [])),
            'omitted_producers': len(item.get('producers', [])),
            'focal_trace_interval': [min(points), max(points)] if points else None,
            'producer_intervals': [p.get('execution_scope') for p in item.get('producers', [])]}

    def bundle(items, omissions):
        ids = {item['source_template_id'] for item in items}
        matches = [item for item in selected if not realizations or item['template_id'] in ids]
        return {'historical_setup_realizations': items, 'matched_source_behaviors': matches,
            'allowed_setup_requirements': setup_requirement_catalog({}, items),
            'historical_context_audit': {'budget_chars': budget, 'included_realizations': len(items),
                'omitted_realizations': omissions, 'policy': 'complete alternatives; references deduplicate observations'}}

    def size(value):
        return len(json.dumps(value, ensure_ascii=False, separators=(',', ':'), sort_keys=True))

    if not realizations and not selected:
        value = bundle([], [])
        value['historical_context_audit']['serialized_chars'] = 0  # No Source evidence.
        return value
    for item in realizations:
        compact = compact_realization(item)
        if size(bundle(kept + [compact], omitted)) <= budget:
            kept.append(compact)
        else:
            omitted.append(omission(item))
    if allow_empty and omitted:
        # The caller supplies retrieval-ranked alternatives. Remove from the
        # end, even when a higher-ranked alternative is individually large.
        kept = [compact_realization(item) for item in realizations]
        omitted = []
        while kept and size(bundle(kept, omitted)) > budget:
            omitted.append(omission(kept.pop()))
    value = bundle(kept, omitted)
    while kept and size(value) > budget:
        omitted.append(omission(kept.pop()))
        value = bundle(kept, omitted)
    if allow_empty and not realizations:
        omitted_templates = []
        while selected and size(value) > budget:
            omitted_templates.append(selected.pop()['template_id'])
            value = bundle(kept, omitted)
            value['historical_context_audit']['omitted_template_ids'] = omitted_templates[:]
    audit_only = allow_empty and not kept and not value['matched_source_behaviors']
    if (realizations and not kept and not allow_empty) or (size(value) > budget and not audit_only):
        raise ValueError(f'historical context exceeds {budget} characters; no complete evidence set fits')
    value['historical_context_audit']['serialized_chars'] = 0
    while value['historical_context_audit']['serialized_chars'] != size(value):
        value['historical_context_audit']['serialized_chars'] = size(value)
    while allow_empty and size(value) > budget and (kept or value['matched_source_behaviors']):
        if kept:
            omitted.append(omission(kept.pop()))
        else:
            omitted_templates.append(selected.pop()['template_id'])
        value = bundle(kept, omitted)
        if not realizations and omitted_templates:
            value['historical_context_audit']['omitted_template_ids'] = omitted_templates[:]
        value['historical_context_audit']['serialized_chars'] = 0
        while value['historical_context_audit']['serialized_chars'] != size(value):
            value['historical_context_audit']['serialized_chars'] = size(value)
    audit_only = allow_empty and not kept and not value['matched_source_behaviors']
    if size(value) > budget and not audit_only:
        raise ValueError(f'historical context audit exceeds {budget} characters')
    return value


def setup_requirement_catalog(expected, realizations):
    catalog = []
    for index, item in enumerate(expected.get("preconditions", [])):
        catalog.append({
            "requirement_id": f"expected:precondition:{index}",
            "authority": "frozen_expected_behavior",
            "text": item.get("text") or item.get("description") or str(item),
        })
    for realization in realizations:
        realization_id = realization["realization_id"]
        for index, item in enumerate(realization.get("requirements", [])):
            catalog.append({
                "requirement_id": f"source:{realization_id}:condition:{index}",
                "authority": "historical_source_behavior",
                "text": item.get("predicate") or item.get("text") or str(item),
                "source_evidence": realization_id,
            })
        for index, item in enumerate(realization.get("transaction_entry_requirements", [])):
            catalog.append({
                "requirement_id": f"source:{realization_id}:entry:{index}",
                "authority": "historical_transaction_entry",
                "text": entry_requirement_text(item),
                "source_evidence": realization_id,
            })
    return catalog


def redact_source_identifiers(value):
    """Keep stable relationships without exposing historical addresses or physical slots."""
    if isinstance(value, list):
        return [redact_source_identifiers(item) for item in value]
    if isinstance(value, dict):
        result = {key: redact_source_identifiers(child) for key, child in value.items()}
        # Unnamed physical slots can be represented without 32-byte padding.
        identity = value.get("identity")
        if isinstance(identity, str) and re.match(r"^(?:unnamed_slot\()?0x[0-9a-fA-F]+", identity):
            for key in ("identity", "label"):
                if isinstance(value.get(key), str):
                    result[key] = re.sub(r"0x[0-9a-fA-F]+", lambda m: stable_id("source_id", m.group().lower()), value[key])
            if "variable_names" in value:
                result["variable_names"] = [result["identity"]]
        return result
    if isinstance(value, str):
        return re.sub(r"0x[0-9a-fA-F]{40,64}(?![0-9a-fA-F])",
                      lambda match: stable_id("source_id", match.group().lower()), value)
    return value


def llm_plan(
    expected, retrieval, realizations, planner_context, client, max_source_chars,
    knowledge_mode="historical", cache_only=False, prompt_profile="compact",
    max_history_chars=DEFAULT_MAX_HISTORY_CHARS, max_planner_chars=DEFAULT_MAX_PLANNER_CHARS,
):
    if knowledge_mode not in KNOWLEDGE_MODES:
        raise ValueError(f"unknown knowledge mode: {knowledge_mode}")
    if prompt_profile not in PROMPT_PROFILES:
        raise ValueError(f"unknown prompt profile: {prompt_profile}")
    abi_functions = [item for item in planner_context["target"]["abi"] if item.get("type") == "function"]
    focal_signatures = {abi_signature(item): item for item in abi_functions}
    signatures = setup_abi_catalog(planner_context, expected)
    nonfocal = sorted(signatures)
    safe_realizations = [{
        "realization_id": item["realization_id"],
        "source_template_id": item["source_template_id"],
        "focal_function": item.get("focal_function"),
        "requirements": item.get("requirements", []),
        "producers": item.get("producers", []),
        "transaction_entry_requirements": item.get("transaction_entry_requirements", []),
        "external_requirements": item.get("external_requirements", []),
        "numeric_relations": item.get("numeric_relations", []),
        "magnitude_reference": item.get("magnitude_reference", []),
        "source_origins": item.get("source_origins", []),
        "analysis": item.get("analysis", {}),
        "dependency_edges": item.get("dependency_edges", []),
    } for item in realizations] if knowledge_mode == "historical" else []
    safe_realizations = redact_source_identifiers(safe_realizations)
    # Retrieval descriptions and other evidence may embed raw instance amounts.
    selected_behaviors = [{key: item[key] for key in ('template_id', 'source_project_id', 'source_function') if key in item}
                          for item in retrieval.get("selected", [])] if knowledge_mode == "historical" else []
    original_template_ids = [item['template_id'] for item in selected_behaviors]
    history = bounded_history(safe_realizations, selected_behaviors, max_history_chars, allow_empty=True)
    if history['historical_context_audit']['omitted_realizations']:
        ranks = {item['template_id']: index for index, item in enumerate(selected_behaviors)}
        safe_realizations.sort(key=lambda item: ranks.get(item['source_template_id'], len(ranks)))
        history = bounded_history(safe_realizations, selected_behaviors, max_history_chars, allow_empty=True)
    safe_realizations = history['historical_setup_realizations']
    selected_behaviors = history['matched_source_behaviors']
    history_omitted_templates = [item for item in original_template_ids
                                 if item not in {match['template_id'] for match in selected_behaviors}]
    requirement_catalog = setup_requirement_catalog(expected, safe_realizations)
    allowed_oracles = {(item["field"], item["index"]): item["text"] for item in expected_oracle_items(expected)}
    focal_abi = focal_signatures.get(expected["function_signature"], {})

    def validate(response):
        allowed_keys = {"actors", "fixture", "setup", "focal", "oracles", "source_step_disposition"}
        if set(response) != allowed_keys:
            raise ValueError(f"LLM TestPlan must contain exactly {sorted(allowed_keys)}")
        if not isinstance(response["setup"], list) or not isinstance(response["oracles"], list) or not isinstance(response["actors"], list):
            raise ValueError("LLM TestPlan actors, setup and oracles must be arrays")
        if not isinstance(response["fixture"], dict) or not isinstance(response["focal"], dict):
            raise ValueError("LLM TestPlan fixture and focal must be objects")
        for index, actor in enumerate(response["actors"], 1):
            if not isinstance(actor, dict) or any(not str(actor.get(field, "")).strip() for field in ("symbol", "role", "address_strategy")):
                raise ValueError(f"LLM actor {index} is incomplete")
        if not isinstance(response["source_step_disposition"], list):
            raise ValueError("source_step_disposition must be an array")
        fixture = normalize_fixture(response["fixture"])
        setup = []
        for index, step in enumerate(response["setup"], 1):
            if not isinstance(step, dict):
                raise ValueError(f"LLM setup step {index} does not use an exact non-focal ABI signature")
            target_function = normalize_function_signature(
                step.get("target_function") or step.get("function_signature") or step.get("function"),
                nonfocal,
            )
            if not target_function:
                raise ValueError(f"LLM setup step {index} does not use an exact non-focal ABI signature")
            arguments = normalize_call_arguments(step.get("arguments", step.get("args")), signatures[target_function])
            if arguments is None:
                raise ValueError(f"LLM setup step {index} arguments must be an array")
            establishes = str(step.get("establishes_requirement") or step.get("requirement_id") or "").strip()
            if establishes not in requirement_ids:
                raise ValueError(f"LLM setup step {index} lacks an allowed established requirement")
            purpose = str(step.get("purpose") or step.get("description") or step.get("rationale") or "").strip()
            if not purpose:
                purpose = f"establish {establishes}"
            raw_evidence = normalize_sequence(step.get("source_evidence", []))
            evidence = []
            unknown_evidence = []
            for evidence_id in raw_evidence:
                aliases = realization_aliases.get(evidence_id, []) if isinstance(evidence_id, str) else []
                if not aliases:
                    unknown_evidence.append(evidence_id)
                    continue
                for realization_id in aliases:
                    if realization_id not in evidence:
                        evidence.append(realization_id)
            if unknown_evidence:
                raise ValueError(
                    f"LLM setup step {index} references unknown historical evidence: "
                    f"{unknown_evidence[:5]}"
                )
            required_evidence = requirement_by_id[establishes].get("source_evidence")
            if required_evidence and required_evidence not in evidence:
                evidence.append(required_evidence)
            if knowledge_mode == "target_only" and evidence:
                raise ValueError(f"LLM Target-only setup step {index} cites historical evidence")
            source_step = step.get("source_step")
            extra_reason = str(step.get("target_extra_reason") or "").strip()
            if (source_step is None) == (not extra_reason):
                raise ValueError(f"LLM setup step {index} needs exactly one source_step or target_extra_reason")
            if source_step is not None:
                if not isinstance(source_step, dict) or set(source_step) != {"realization_id", "step"}:
                    raise ValueError("invalid source_step reference")
                if not isinstance(source_step["realization_id"], str) or type(source_step["step"]) is not int:
                    raise ValueError("invalid source_step reference")
                ref = (source_step["realization_id"], source_step["step"])
                if ref not in source_steps:
                    raise ValueError("unknown source_step reference")
                if ref[0] not in evidence:
                    evidence.append(ref[0])
            setup.append({
                "source_step": source_step,
                "target_extra_reason": extra_reason,
                "step": index,
                "target_function": target_function,
                "arguments": arguments,
                "purpose": purpose,
                "establishes_requirement": establishes,
                "source_evidence": evidence,
                "status": "llm_planned_requires_fixture_binding",
            })
        dispositions = []
        seen_steps = set()
        for item in response["source_step_disposition"]:
            if not isinstance(item, dict):
                raise ValueError("invalid source_step_disposition")
            if not isinstance(item.get("realization_id"), str) or type(item.get("step")) is not int:
                raise ValueError("invalid source step disposition reference")
            ref = (item["realization_id"], item["step"])
            if ref not in source_steps or ref in seen_steps:
                raise ValueError("unknown or duplicate source step disposition")
            seen_steps.add(ref)
            status = item.get("status")
            setup_index = item.get("setup_step")
            reason = str(item.get("reason") or "").strip()
            if status == "not_needed":
                if setup_index is not None or not reason:
                    raise ValueError("not_needed requires a reason and no setup_step")
            elif status in ("mapped", "covered"):
                if type(setup_index) is not int or not 1 <= setup_index <= len(setup):
                    raise ValueError("source step disposition needs a valid setup_step")
                cited = setup[setup_index - 1]["source_step"]
                if status == "mapped" and cited != {"realization_id": ref[0], "step": ref[1]}:
                    raise ValueError("mapped disposition must point to its citing setup step")
                if status == "covered" and (not reason or cited == {"realization_id": ref[0], "step": ref[1]}):
                    raise ValueError("covered disposition requires a reason and another setup step")
            else:
                raise ValueError("invalid source step disposition status")
            dispositions.append({"realization_id": ref[0], "step": ref[1], "status": status,
                                 "setup_step": setup_index, "reason": reason})
        if seen_steps != source_steps:
            raise ValueError("LLM omitted one or more source step dispositions")
        for item in setup:
            ref = item["source_step"]
            if ref and not any(d["status"] == "mapped" and d["setup_step"] == item["step"] and
                               d["realization_id"] == ref["realization_id"] and d["step"] == ref["step"]
                               for d in dispositions):
                raise ValueError("setup source_step lacks its mapped disposition")
        oracles = []
        seen_oracles = set()
        for oracle in response["oracles"]:
            if not isinstance(oracle, dict):
                raise ValueError("LLM oracle must be an object")
            key = (oracle.get("expected_field"), oracle.get("expected_index"))
            if key not in allowed_oracles:
                raise ValueError("LLM attempted to add an oracle absent from frozen ExpectedBehavior")
            if key in seen_oracles:
                raise ValueError("LLM duplicated a frozen ExpectedBehavior oracle")
            seen_oracles.add(key)
            binding = str(oracle.get("binding_strategy", "")).strip()
            if not binding:
                raise ValueError("LLM oracle lacks an executable binding strategy")
            oracles.append({
                "kind": str(key[0]).upper(),
                "text": allowed_oracles[key],
                "authority": "frozen_expected_behavior",
                "expected_item": {"field": key[0], "index": key[1]},
                "executable_binding": binding,
            })
        if seen_oracles != set(allowed_oracles):
            raise ValueError("LLM omitted one or more frozen ExpectedBehavior oracles")
        focal_response = response["focal"]
        focal_caller = focal_response.get("caller") or focal_response.get("sender") or focal_response.get("from") or focal_response.get("actor")
        if isinstance(focal_caller, dict):
            focal_caller = focal_caller.get("symbol") or focal_caller.get("address") or focal_caller.get("role")
        if not str(focal_caller or "").strip() and len(response["actors"]) == 1:
            focal_caller = response["actors"][0].get("symbol")
        focal_arguments = normalize_call_arguments(
            focal_response.get("arguments", focal_response.get("args")), focal_abi
        )
        if not str(focal_caller or "").strip() or focal_arguments is None:
            raise ValueError("LLM focal caller or arguments are invalid")
        focal_value = focal_response.get("value", focal_response.get("msg_value", "0"))
        # ABI mutability is authoritative: a nonpayable call can only carry zero
        # value. Canonicalize harmless planner mistakes instead of discarding an
        # otherwise valid plan and paying for the same request again.
        if focal_abi.get("stateMutability") != "payable":
            focal_value = "0"
        return {
            "actors": response["actors"],
            "fixture": fixture,
            "setup": setup,
            "source_step_disposition": dispositions,
            "oracles": oracles,
            "focal": {"caller": str(focal_caller).strip(), "arguments": focal_arguments, "value": focal_value},
        }

    request_payload = {
        "frozen_expected_behavior": planner_context["expected_behavior"],
        "focal_signature": expected["function_signature"],
        "allowed_nonfocal_functions": nonfocal,
        "target_documentation": planner_context["target"].get("documentation", {}),
        "target_contract_relationships": planner_context["target"].get("contract_relationships", {}),
        "target_deployment_model": safe_deployment_model(planner_context["target"].get("deployment_model", {})),
        "target_redacted_source_excerpt": source_excerpt(planner_context, None),
        "matched_source_behaviors": selected_behaviors,
        "historical_setup_realizations": safe_realizations,
        "historical_context_audit": history['historical_context_audit'],
        "allowed_setup_requirements": requirement_catalog,
        "allowed_oracles": expected_oracle_items(expected),
    }
    if prompt_profile == "legacy_full":
        # Preserve the exact legacy payload so existing validated caches remain addressable.
        request_payload["target_abi"] = planner_context["target"]["abi"]
        request_payload["project_contract_interfaces"] = planner_context["target"].get("project_contract_interfaces", [])
    else:
        request_payload["target_function_catalog"] = compact_function_catalog(planner_context["target"]["abi"])
        request_payload["project_contract_interfaces"] = compact_contract_interfaces(
            planner_context["target"].get("project_contract_interfaces", [])
        )
    system_prompt = LLM_PLANNER_PROMPT + (TARGET_ONLY_INSTRUCTION if knowledge_mode == "target_only" else "")
    if prompt_profile == "compact":
        system_prompt += COMPACT_SCHEMA_INSTRUCTION
    if history['historical_context_audit']['serialized_chars'] > max_history_chars:
        request_payload['historical_context_audit'] = {'included_realizations': 0, 'details_in_test_plan': True}
    planner_chars = len(system_prompt) + len(json.dumps(request_payload, ensure_ascii=False, separators=(',', ':'), sort_keys=True))
    removed_templates, removed_realizations = [], []
    while planner_chars > max_planner_chars and (selected_behaviors or safe_realizations):
        if selected_behaviors:
            removed = selected_behaviors.pop()
            template_id = removed['template_id']
            removed_templates.append(template_id)
            removed_realizations.extend(item['realization_id'] for item in safe_realizations if item['source_template_id'] == template_id)
            safe_realizations = [item for item in safe_realizations if item['source_template_id'] != template_id]
        else:
            removed_realizations.append(safe_realizations.pop()['realization_id'])
        requirement_catalog = setup_requirement_catalog(expected, safe_realizations)
        request_payload['matched_source_behaviors'] = selected_behaviors
        request_payload['historical_setup_realizations'] = safe_realizations
        request_payload['allowed_setup_requirements'] = requirement_catalog
        history['historical_context_audit']['included_realizations'] = len(safe_realizations)
        request_payload['historical_context_audit']['included_realizations'] = len(safe_realizations)
        history['historical_context_audit'].pop('serialized_chars', None)
        planner_chars = len(system_prompt) + len(json.dumps(request_payload, ensure_ascii=False, separators=(',', ':'), sort_keys=True))
    if planner_chars > max_planner_chars and not selected_behaviors and not safe_realizations:
        request_payload['historical_context_audit'] = {'included_realizations': 0, 'details_in_test_plan': True}
        planner_chars = len(system_prompt) + len(json.dumps(request_payload, ensure_ascii=False, separators=(',', ':'), sort_keys=True))
    if planner_chars > max_planner_chars:
        raise ValueError(f'planner context exceeds {max_planner_chars} characters; frozen requirements were not truncated')
    requirement_ids = {item['requirement_id'] for item in requirement_catalog}
    requirement_by_id = {item['requirement_id']: item for item in requirement_catalog}
    source_steps = {(item["realization_id"], index) for item in safe_realizations
                    for index, _ in enumerate(item.get("producers", []), 1)}
    realization_ids = {item['realization_id'] for item in safe_realizations}
    realization_aliases = {item: [item] for item in realization_ids}
    for item in safe_realizations:
        realization_aliases.setdefault(item['source_template_id'], []).append(item['realization_id'])
    request_arguments = (
        "test_plan",
        system_prompt,
        request_payload,
    )
    if cache_only:
        completion_options = {"validator": validate, "allow_network": False}
    else:
        completion_options = {"validator": validate}
    if isinstance(client, LLMClient):
        completion_options["request_label"] = expected["task_id"]
    normalized, request_meta = client.complete_json(*request_arguments, **completion_options)
    plan = {
        "plan_id": stable_id("tp", expected["task_id"]),
        "task_id": expected["task_id"],
        "project_id": expected["project_id"],
        "expected_behavior_id": expected["expected_behavior_id"],
        "expected_behavior_hash": expected["frozen_hash"],
        "planner_input_id": planner_context["planner_input_id"],
        "actors": normalized["actors"],
        "fixture": normalized["fixture"],
        "setup": normalized["setup"],
        "source_step_disposition": normalized["source_step_disposition"],
        "focal": {
            "contract": expected["contract"],
            "contract_address": expected["contract_address"],
            "function_signature": expected["function_signature"],
            "caller": normalized["focal"]["caller"],
            "arguments": normalized["focal"]["arguments"],
            "value": normalized["focal"]["value"],
        },
        "oracles": normalized["oracles"],
        "allowed_setup_requirements": requirement_catalog,
        "retrieval_evidence": [item["template_id"] for item in selected_behaviors],
        "setup_realizations": [item["realization_id"] for item in safe_realizations],
        "information_policy": {
            "focal_body_available_to_planner": False,
            "target_history_available_to_planner": False,
            "expected_behavior_frozen": True,
            "vm_store_allowed": False,
            "source_oracle_additions_allowed": False,
            "source_history_available_to_planner": knowledge_mode == "historical",
        },
        "execution": {
            "status": "fixture_adapter_required",
            "stage_boundaries": ["deployment_or_setup", "focal_call", "oracle"],
            "repair_policy": {"all_failures": "repair allowed; preserve E_f meaning"},
            "reason": "The LLM produced a validated TestPlan; concrete deployment, calldata and oracle bindings must compile and execute in a project adapter.",
        },
        "analysis": {
            "synthesizer_version": SYNTHESIZER_VERSION,
            "planner": "llm_retrieval_guided" if knowledge_mode == "historical" else "llm_target_only_baseline",
            "knowledge_mode": knowledge_mode,
            "model": request_meta["model"],
            "cache": request_meta["cache"],
            "cache_key": request_meta["cache_key"],
            "source_excerpt_limit": None,
            "historical_context": history['historical_context_audit'],
            "history_budget_omitted_template_count": len(history_omitted_templates),
            "history_budget_omitted_template_ids": history_omitted_templates,
            "history_budget_omitted_realization_count": len(history['historical_context_audit']['omitted_realizations']),
            "planner_budget_omissions": {
                "template_count": len(removed_templates), "template_ids": removed_templates,
                "realization_count": len(removed_realizations), "realization_ids": removed_realizations,
            },
            "planner_context_chars": planner_chars,
            "planner_context_limit": max_planner_chars,
            "prompt_profile": prompt_profile,
        },
    }
    return plan, focal_abi, None


def default_argument(abi_input):
    kind = abi_input.get("type", "")
    if kind.endswith("[]"):
        return f"new {kind[:-2]}[](0)"
    if kind == "address":
        return "address(this)"
    if kind == "bool":
        return "false"
    if kind.startswith("bytes") and kind != "bytes":
        return f"{kind}(0)"
    if kind in {"bytes", "string"}:
        return 'hex""' if kind == "bytes" else '""'
    if kind.startswith("uint") or kind.startswith("int"):
        return "1"
    return "0"


def solidity_name(task_id):
    return "Generated_" + re.sub(r"[^A-Za-z0-9_]", "_", task_id)[:120]


def render_harness(plan, focal_abi, fork=None):
    contract_name = solidity_name(plan["task_id"])
    signature = plan["focal"]["function_signature"]
    oracle_comments = "\n".join(f"        // SPEC ORACLE: {item['text']}" for item in plan["oracles"]) or "        // No strong oracle was specified beyond successful focal execution."
    slot_cases = []
    for dependency in (fork or {}).get("dependencies", []):
        funding = dependency.get("funding", {})
        slot = funding.get("balance_mapping_slot")
        if dependency.get("strategy") == "fork" and funding.get("method") == "deal" and isinstance(slot, int) and not isinstance(slot, bool) and slot >= 0:
            token = dependency["address"].lower().removeprefix("0x")
            slot_cases.append(f'        if (token == address(bytes20(hex"{token}"))) return (true, {slot});')
    slot_checks = "\n".join(slot_cases)
    return f'''// SPDX-License-Identifier: MIT
pragma solidity >=0.6.0 <0.9.0;
pragma experimental ABIEncoderV2;

interface BehaviorVm {{
    struct RecordedLog {{
        bytes32[] topics;
        bytes data;
        address emitter;
    }}
    function prank(address) external;
    function startPrank(address) external;
    function stopPrank() external;
    function deal(address, uint256) external;
    function store(address, bytes32, bytes32) external;
    function warp(uint256) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (RecordedLog[] memory);
}}

/// Generated from a frozen ExpectedBehavior. Implement the fixture hooks in a
/// project adapter; business storage must be established through calls.
abstract contract {contract_name} {{
    BehaviorVm internal constant vm = BehaviorVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address private _targetAddress;

    function _deployTarget() internal virtual returns (address);
    function _performSetup(address target) internal virtual;
    function _focalCalldata(address target) internal virtual returns (bytes memory);
    function _focalCaller(address target) internal virtual returns (address);
    function _focalValue(address target) internal virtual returns (uint256);
    function _assertSpecificationOracles(address target, bytes memory returnData) internal virtual;

    function _codeSize(address account) private view returns (uint256 size) {{
        assembly {{ size := extcodesize(account) }}
    }}

    /// Native-ether funding for actors only; Target and other contracts must be funded through calls.
    function _fundActor(address actor, uint256 amount) internal {{
        require(actor == address(this) || _codeSize(actor) == 0, "SETUP_FUND_CONTRACT_FORBIDDEN");
        vm.deal(actor, amount);
    }}

    function _externalTokenSlot(address token) private pure returns (bool, uint256) {{
{slot_checks}
        return (false, 0);
    }}

    /// Only configured fork tokens and test actors can receive an ERC-20 balance.
    function _fundExternalToken(address token, address actor, uint256 amount) internal {{
        (bool allowed, uint256 slot) = _externalTokenSlot(token);
        require(allowed && token != _targetAddress && _codeSize(token) > 0, "SETUP_TOKEN_FORBIDDEN");
        require(actor != _targetAddress && (actor == address(this) || _codeSize(actor) == 0), "SETUP_ACTOR_FORBIDDEN");
        (bool okSupply, bytes memory supplyBefore) = token.staticcall(abi.encodeWithSignature("totalSupply()"));
        require(okSupply && supplyBefore.length == 32, "SETUP_TOKEN_SUPPLY_FAILED");
        vm.store(token, keccak256(abi.encode(actor, slot)), bytes32(amount));
        (bool okBalance, bytes memory balance) = token.staticcall(abi.encodeWithSignature("balanceOf(address)", actor));
        (bool okAfter, bytes memory supplyAfter) = token.staticcall(abi.encodeWithSignature("totalSupply()"));
        require(okBalance && balance.length == 32 && abi.decode(balance, (uint256)) == amount, "SETUP_TOKEN_BALANCE_FAILED");
        require(okAfter && keccak256(supplyAfter) == keccak256(supplyBefore), "SETUP_TOKEN_SUPPLY_CHANGED");
    }}

    function __deployTarget() external returns (address) {{
        require(msg.sender == address(this), "INTERNAL_ONLY");
        return _deployTarget();
    }}

    function __performSetup(address target) external {{
        require(msg.sender == address(this), "INTERNAL_ONLY");
        _performSetup(target);
    }}

    function __focalCalldata(address target) external returns (bytes memory) {{
        require(msg.sender == address(this), "INTERNAL_ONLY");
        return _focalCalldata(target);
    }}

    function __focalCaller(address target) external returns (address) {{
        require(msg.sender == address(this), "INTERNAL_ONLY");
        return _focalCaller(target);
    }}

    function __focalValue(address target) external returns (uint256) {{
        require(msg.sender == address(this), "INTERNAL_ONLY");
        return _focalValue(target);
    }}

    function __assertSpecificationOracles(address target, bytes memory returnData) external {{
        require(msg.sender == address(this), "INTERNAL_ONLY");
        _assertSpecificationOracles(target, returnData);
    }}

    function test_{contract_name}() public {{
        address target;
        try this.__deployTarget() returns (address deployed) {{ target = deployed; }}
        catch {{ revert("SETUP_DEPLOY_FAILED"); }}
        require(target != address(0) && _codeSize(target) > 0, "SETUP_TARGET_NOT_DEPLOYED");
        _targetAddress = target;
        try this.__performSetup(target) {{}}
        catch {{ revert("SETUP_INTERACTION_FAILED"); }}
        bytes memory focalData;
        try this.__focalCalldata(target) returns (bytes memory encoded) {{ focalData = encoded; }}
        catch {{ revert("SETUP_CALLDATA_FAILED"); }}
        require(focalData.length >= 4, "SETUP_FOCAL_CALLDATA_TOO_SHORT");
        bytes4 actualSelector;
        assembly {{ actualSelector := mload(add(focalData, 32)) }}
        require(actualSelector == bytes4(keccak256(bytes("{signature}"))), "SETUP_FOCAL_SELECTOR_MISMATCH");
        // Intended focal interface: {signature}
        address focalCaller;
        try this.__focalCaller(target) returns (address caller) {{ focalCaller = caller; }}
        catch {{ revert("SETUP_CALLER_FAILED"); }}
        uint256 focalValue;
        try this.__focalValue(target) returns (uint256 value) {{ focalValue = value; }}
        catch {{ revert("SETUP_VALUE_FAILED"); }}
        vm.recordLogs();
        vm.prank(focalCaller);
        (bool ok, bytes memory returnData) = target.call{{value: focalValue}}(focalData);
        require(ok, "FOCAL_CALL_FAILED");
{oracle_comments}
        try this.__assertSpecificationOracles(target, returnData) {{}}
        catch {{ revert("ORACLE_FAILED"); }}
    }}
}}
'''


def synthesize(expected, retrieval, realizations, planner_context, knowledge_mode="historical"):
    if knowledge_mode not in KNOWLEDGE_MODES:
        raise ValueError(f"unknown knowledge mode: {knowledge_mode}")
    if knowledge_mode == "target_only":
        retrieval = {"selected": []}
        realizations = []
    target_abi = planner_context["target"]["abi"]
    focal_abi = next((item for item in target_abi if item.get("type") == "function" and
                      abi_signature(item) == expected["function_signature"]), {})
    functions = [(signature, item) for signature, item in setup_abi_catalog(planner_context, expected).items()
                 if item.get("stateMutability") not in {"view", "pure"}]
    requirement_catalog = setup_requirement_catalog(expected, realizations)
    requirements_text = " ".join(item["text"] for item in requirement_catalog)
    query_embedding = sparse_embedding(requirements_text)
    ranked = sorted(functions, key=lambda item: (-cosine(query_embedding, sparse_embedding(item[0])), item[0]))
    setup = []
    for signature, item in ranked[:3] if requirements_text else []:
        setup.append({
            "step": len(setup) + 1,
            "target_function": signature,
            "arguments": [f"SYMBOLIC_{part.get('name') or index}" for index, part in enumerate(item.get("inputs", []))],
            "purpose": requirements_text or "establish target-side state through a documented non-focal function",
            "establishes_requirement": requirement_catalog[0]["requirement_id"],
            "source_evidence": [],
            "source_step": None,
            "target_extra_reason": "deterministic candidate; source correspondence requires planning",
            "status": "planner_candidate_requires_fixture_binding",
        })
    oracles = []
    for field in ("effects", "return", "events"):
        for index, item in enumerate(expected.get(field, [])):
            text = item.get("text") or item.get("description") or str(item)
            oracles.append({
                "kind": field.upper(),
                "text": text,
                "authority": "frozen_expected_behavior",
                "expected_item": {"field": field, "index": index},
                "executable_binding": "project_adapter_required",
            })
    plan = {
        "plan_id": stable_id("tp", expected["task_id"]),
        "task_id": expected["task_id"],
        "project_id": expected["project_id"],
        "expected_behavior_id": expected["expected_behavior_id"],
        "expected_behavior_hash": expected["frozen_hash"],
        "actors": [{"symbol": "USER", "role": "focal caller"}],
        "fixture": {},
        "setup": setup,
        "source_step_disposition": [
            {"realization_id": item["realization_id"], "step": index, "status": "unresolved",
             "setup_step": None, "reason": "deterministic baseline cannot determine correspondence"}
            for item in realizations for index, _ in enumerate(item.get("producers", []), 1)
        ],
        "focal": {
            "contract": expected["contract"],
            "contract_address": expected["contract_address"],
            "function_signature": expected["function_signature"],
            "caller": "USER",
            "arguments": [f"SYMBOLIC_{part.get('name') or index}" for index, part in enumerate(focal_abi.get("inputs", []))],
            "value": "SYMBOLIC_MSG_VALUE" if focal_abi.get("stateMutability") == "payable" else "0",
        },
        "oracles": oracles,
        "allowed_setup_requirements": requirement_catalog,
        "retrieval_evidence": [item["template_id"] for item in retrieval.get("selected", [])],
        "setup_realizations": [item["realization_id"] for item in realizations],
        "information_policy": {
            "focal_body_available_to_planner": False,
            "expected_behavior_frozen": True,
            "vm_store_allowed": False,
            "source_oracle_additions_allowed": False,
            "target_history_available_to_planner": False,
            "source_history_available_to_planner": knowledge_mode == "historical",
        },
        "execution": {
            "status": "fixture_adapter_required",
            "stage_boundaries": ["deployment_or_setup", "focal_call", "oracle"],
            "repair_policy": {"all_failures": "repair allowed; preserve E_f meaning"},
            "reason": "Generate a complete test using the fixed deployment and planned interactions.",
        },
        "analysis": {
            "synthesizer_version": SYNTHESIZER_VERSION,
            "planner": "deterministic retrieval-guided baseline" if knowledge_mode == "historical" else "deterministic target-only baseline",
            "knowledge_mode": knowledge_mode,
        },
    }
    plan["planner_input_id"] = planner_context["planner_input_id"]
    return plan, focal_abi, None


def unmatched_plan(expected, planner_context):
    signatures = {
        abi_signature(item): item
        for item in planner_context["target"]["abi"]
        if item.get("type") == "function"
    }
    focal_abi = signatures.get(expected["function_signature"], {})
    oracles = []
    for item in expected_oracle_items(expected):
        oracles.append({
            "kind": item["field"].upper(),
            "text": item["text"],
            "authority": "frozen_expected_behavior",
            "expected_item": {"field": item["field"], "index": item["index"]},
            "executable_binding": "not_planned_without_source_match",
        })
    plan = {
        "plan_id": stable_id("tp", expected["task_id"]),
        "task_id": expected["task_id"],
        "project_id": expected["project_id"],
        "expected_behavior_id": expected["expected_behavior_id"],
        "expected_behavior_hash": expected["frozen_hash"],
        "planner_input_id": planner_context["planner_input_id"],
        "actors": [],
        "fixture": {},
        "setup": [],
        "focal": {
            "contract": expected["contract"],
            "contract_address": expected["contract_address"],
            "function_signature": expected["function_signature"],
            "caller": "UNPLANNED",
            "arguments": [],
            "value": "0",
        },
        "oracles": oracles,
        "allowed_setup_requirements": setup_requirement_catalog(expected, []),
        "retrieval_evidence": [],
        "setup_realizations": [],
        "information_policy": {
            "focal_body_available_to_planner": False,
            "target_history_available_to_planner": False,
            "expected_behavior_frozen": True,
            "vm_store_allowed": False,
            "source_oracle_additions_allowed": False,
            "source_history_available_to_planner": True,
        },
        "execution": {
            "status": "retrieval_unavailable",
            "stage_boundaries": ["deployment_or_setup", "focal_call", "oracle"],
            "repair_policy": {"all_failures": "repair allowed; preserve E_f meaning"},
            "reason": "No positive-evidence, non-contradictory Source behavior survived retrieval; migration planning was not run.",
        },
        "analysis": {"synthesizer_version": SYNTHESIZER_VERSION, "planner": "not_run_no_source_match", "knowledge_mode": "historical"},
    }
    return plan, focal_abi, None


def planner_failure_plan(expected, planner_context, error, knowledge_mode):
    signatures = {
        abi_signature(item): item
        for item in planner_context["target"]["abi"]
        if item.get("type") == "function"
    }
    focal_abi = signatures.get(expected["function_signature"], {})
    oracles = [{
        "kind": item["field"].upper(),
        "text": item["text"],
        "authority": "frozen_expected_behavior",
        "expected_item": {"field": item["field"], "index": item["index"]},
        "executable_binding": "planner_failed",
    } for item in expected_oracle_items(expected)]
    plan = {
        "plan_id": stable_id("tp", expected["task_id"]),
        "task_id": expected["task_id"],
        "project_id": expected["project_id"],
        "expected_behavior_id": expected["expected_behavior_id"],
        "expected_behavior_hash": expected["frozen_hash"],
        "planner_input_id": planner_context["planner_input_id"],
        "actors": [],
        "fixture": {},
        "setup": [],
        "focal": {
            "contract": expected["contract"],
            "contract_address": expected["contract_address"],
            "function_signature": expected["function_signature"],
            "caller": "UNPLANNED",
            "arguments": [],
            "value": "0",
        },
        "oracles": oracles,
        "allowed_setup_requirements": setup_requirement_catalog(expected, []),
        "retrieval_evidence": [],
        "setup_realizations": [],
        "information_policy": {
            "focal_body_available_to_planner": False,
            "target_history_available_to_planner": False,
            "expected_behavior_frozen": True,
            "vm_store_allowed": False,
            "source_oracle_additions_allowed": False,
            "source_history_available_to_planner": knowledge_mode == "historical",
        },
        "execution": {
            "status": "planner_generation_failed",
            "stage_boundaries": ["deployment_or_setup", "focal_call", "oracle"],
            "repair_policy": {"all_failures": "repair allowed; preserve E_f meaning"},
            "reason": f"TestPlan generation failed: {type(error).__name__}: {str(error)[:1000]}",
        },
        "analysis": {
            "synthesizer_version": SYNTHESIZER_VERSION,
            "planner": "failed",
            "knowledge_mode": knowledge_mode,
            "error_type": type(error).__name__,
        },
    }
    return plan, focal_abi, None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--expected", type=Path, default=OUTPUT / "expected_behaviors.jsonl")
    parser.add_argument("--retrievals", type=Path, default=OUTPUT / "retrievals.jsonl")
    parser.add_argument("--realizations", type=Path, default=OUTPUT / "setup_realizations.jsonl")
    parser.add_argument("--planner-inputs", type=Path, default=OUTPUT / "planner_input_index.jsonl")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--mode", choices=("deterministic", "llm"), default="deterministic")
    parser.add_argument("--knowledge-mode", choices=KNOWLEDGE_MODES, default="historical")
    parser.add_argument("--no-planning", action="store_true")
    parser.add_argument("--llm-cache", type=Path, default=OUTPUT / "cache" / "llm")
    parser.add_argument("--env-file", type=Path, default=PROJECT / ".env")
    parser.add_argument("--max-source-chars", type=int, default=DEFAULT_MAX_SOURCE_CHARS,
                        help="retained for CLI compatibility; planner source is not truncated")
    parser.add_argument("--max-history-chars", type=int, default=DEFAULT_MAX_HISTORY_CHARS)
    parser.add_argument("--max-planner-chars", type=int, default=DEFAULT_MAX_PLANNER_CHARS)
    parser.add_argument(
        "--legacy-max-source-chars", type=int, default=LEGACY_MAX_SOURCE_CHARS,
        help="retained for CLI compatibility; planner source is not truncated",
    )
    parser.add_argument("--workers", type=int, default=1)
    args = parser.parse_args()
    if min(args.max_source_chars, args.legacy_max_source_chars, args.max_history_chars, args.max_planner_chars) < 0:
        parser.error("context character limits cannot be negative")
    if args.workers <= 0:
        parser.error("workers must be positive")
    client = LLMClient(LLMConfig.from_environment(args.env_file), args.llm_cache) if args.mode == "llm" and not args.no_planning else None
    retrievals = {item["task_id"]: item for item in read_jsonl(args.retrievals)}
    by_task = defaultdict(list)
    for item in read_jsonl(args.realizations):
        by_task[item["task_id"]].append(item)
    planner_index = {item["task_id"]: item for item in read_jsonl(args.planner_inputs)}
    plans = []
    fixture_requirements = []
    expected_rows = list(read_jsonl(args.expected))
    failures = []

    def process(expected, cache_only=False, prompt_profile="compact"):
        retrieval = retrievals.get(expected["task_id"], {"selected": []})
        index_entry = planner_index.get(expected["task_id"])
        if not index_entry:
            raise ValueError(f"missing redacted planner input for {expected['task_id']}")
        planner_context = load_planner_context(args.output, index_entry)
        try:
            if args.no_planning:
                plan, focal_abi, source = synthesize(expected, retrieval, [], planner_context, args.knowledge_mode)
                plan['setup'] = []
                plan['source_step_disposition'] = []
                plan['setup_realizations'] = [item['realization_id'] for item in by_task[expected['task_id']]]
                safe = [{key: item.get(key) for key in ('realization_id', 'source_template_id', 'focal_function',
                        'requirements', 'producers', 'transaction_entry_requirements', 'external_requirements',
                        'numeric_relations', 'magnitude_reference', 'source_origins', 'analysis', 'dependency_edges')}
                        for item in by_task[expected['task_id']]]
                plan['direct_agent_context'] = {'expected_behavior': expected,
                    'source_steps': redact_source_identifiers(safe),
                    'instruction': 'No planner was used. Choose calls, arguments and oracles from the frozen specification and source steps.'}
                plan['analysis']['planner'] = 'disabled'
            elif args.knowledge_mode == "historical" and not retrieval.get("selected"):
                plan, focal_abi, source = unmatched_plan(expected, planner_context)
            elif client:
                plan, focal_abi, source = llm_plan(
                    expected,
                    retrieval,
                    by_task[expected["task_id"]],
                    planner_context,
                    client,
                    args.legacy_max_source_chars if prompt_profile == "legacy_full" else args.max_source_chars,
                    args.knowledge_mode,
                    cache_only=cache_only,
                    prompt_profile=prompt_profile,
                    max_history_chars=args.max_history_chars,
                    max_planner_chars=args.max_planner_chars,
                )
            else:
                plan, focal_abi, source = synthesize(
                    expected,
                    retrieval,
                    by_task[expected["task_id"]],
                    planner_context,
                    args.knowledge_mode,
                )
            failure = None
        except LLMCacheMiss:
            raise
        except Exception as error:
            plan, focal_abi, source = planner_failure_plan(expected, planner_context, error, args.knowledge_mode)
            failure = {"task_id": expected["task_id"], "error": f"{type(error).__name__}: {str(error)[:2000]}"}
        return expected, plan, source, failure

    processed = {}
    pending = []
    if client:
        # Resolve every exact, validated cache hit without allowing a network
        # request. Only cache misses enter the generation worker pool below.
        for index, expected in enumerate(expected_rows):
            try:
                processed[index] = process(expected, cache_only=True)
            except LLMCacheMiss:
                try:
                    processed[index] = process(expected, cache_only=True, prompt_profile="legacy_full")
                except LLMCacheMiss:
                    pending.append((index, expected))
        print(
            f"TestPlan resume: {len(processed)}/{len(expected_rows)} restored from validated cache; "
            f"{len(pending)} pending generation",
            flush=True,
        )
    else:
        pending = list(enumerate(expected_rows))

    cached_count = len(processed)

    def report_failure(failure):
        if failure:
            error = re.sub(r"\s+", " ", failure["error"]).strip()
            print(f"TestPlan failed [{failure['task_id']}]: {error}", flush=True)

    if client and args.workers > 1 and pending:
        with ThreadPoolExecutor(max_workers=args.workers) as executor:
            futures = {executor.submit(process, expected): index for index, expected in pending}
            completed_count = 0
            new_results = 0
            failed_results = 0
            for future in as_completed(futures):
                item = future.result()
                processed[futures[future]] = item
                completed_count += 1
                _, _, _, failure = item
                if failure:
                    failed_results += 1
                    report_failure(failure)
                else:
                    new_results += 1
                if completed_count == 1 or completed_count % 5 == 0 or completed_count == len(pending):
                    print(
                        f"TestPlan generation {completed_count}/{len(pending)}: "
                        f"total_success={cached_count + new_results}/{len(expected_rows)}, "
                        f"new={new_results}, failed={failed_results}",
                        flush=True,
                    )
    else:
        new_results = 0
        failed_results = 0
        for pending_index, (index, expected) in enumerate(pending, 1):
            item = process(expected)
            processed[index] = item
            _, _, _, failure = item
            if failure:
                failed_results += 1
                report_failure(failure)
            else:
                new_results += 1
            if pending_index == 1 or pending_index % 5 == 0 or pending_index == len(pending):
                if client:
                    print(
                        f"TestPlan generation {pending_index}/{len(pending)}: "
                        f"total_success={cached_count + new_results}/{len(expected_rows)}, "
                        f"new={new_results}, failed={failed_results}",
                        flush=True,
                    )
                else:
                    print(f"TestPlan {pending_index}/{len(pending)}", flush=True)

    for index in sorted(processed):
        expected, plan, source, failure = processed[index]
        if failure:
            failures.append(failure)
        # Adapter workspaces must change when the executable plan changes.
        plan["plan_id"] = stable_id("tp", [SYNTHESIZER_VERSION,
            {key: value for key, value in plan.items() if key not in {"plan_id", "analysis"}}])
        plans.append(plan)
        fixture_requirements.append({"task_id": expected["task_id"], "contract": expected["contract"],
                                     "reason": plan["execution"]["reason"]})
    write_jsonl(args.output / "test_plans.jsonl", plans)
    write_jsonl(args.output / "test_plan_failures.jsonl", failures)
    write_jsonl(args.output / "fixture_requirements.jsonl", fixture_requirements)
    write_json(args.output / "test_synthesis_summary.json", {
        "synthesizer_version": SYNTHESIZER_VERSION,
        "max_history_chars": args.max_history_chars,
        "max_planner_chars": args.max_planner_chars,
        "test_plans": len(plans),
        "generated_foundry_harnesses": 0,
        "plans_with_retrieval": sum(bool(item["retrieval_evidence"]) for item in plans),
        "plans_with_historical_setup": sum(bool(item["setup_realizations"]) for item in plans),
        "executable_without_fixture_adapter": 0,
        "fixture_adapters_required": len(plans),
        "mode": args.mode,
        "knowledge_mode": args.knowledge_mode,
        "workers": args.workers,
        "planner_failures": len(failures),
    })
    print(f"generated {len(plans)} TestPlans", flush=True)


if __name__ == "__main__":
    main()
