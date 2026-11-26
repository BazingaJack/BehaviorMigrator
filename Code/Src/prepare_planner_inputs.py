#!/usr/bin/env python3
"""Build auditable Target planner inputs with every focal body removed."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
from pathlib import Path

from common import OUTPUT, project_context_excluded, read_jsonl, selector, stable_id, write_json, write_jsonl


PREPARER_VERSION = "planner-input/0.3.0"
IMPORT_RE = re.compile(r"\bimport\s+(?:(?:[^;]*?\s+from\s+)?[\"'])([^\"']+)[\"']\s*;")


def walk(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from walk(child)


def parse_src(value):
    try:
        start, length, _ = str(value).split(":", 2)
        return int(start), int(length)
    except (TypeError, ValueError):
        return None


def ast_parameter_type(node):
    """Resolve ABI parameter types in ASTs predating functionSelector."""
    kind = node.get("nodeType")
    if kind == "ElementaryTypeName":
        name = node.get("name", "").replace(" payable", "")
        return {"uint": "uint256", "int": "int256", "byte": "bytes1"}.get(name, name)
    if kind == "ArrayTypeName":
        base = ast_parameter_type(node.get("baseType", {}))
        length = node.get("length")
        if base and (length is None or length.get("value") is not None):
            return f"{base}[{length.get('value') if length else ''}]"
    description = node.get("typeDescriptions", {}).get("typeString", "")
    if description.startswith("contract "):
        return "address"
    if description.startswith("enum "):
        return "uint8"
    return None


def ast_function_signature(node):
    types = [ast_parameter_type(item.get("typeName", {})) for item in node.get("parameters", {}).get("parameters", [])]
    if all(types):
        return f"{node.get('name', '')}({','.join(types)})"
    return None


def planner_source(content):
    """Remove evaluation annotations without changing AST byte offsets."""
    pattern = re.compile(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|//[^\r\n]*|/\*[\s\S]*?\*/''')
    labels = re.compile(r"CVE-\d|SWC[-_: ]\d|vulnerab|exploit|\bbug\b", re.I)
    def replace(match):
        text = match.group()
        if text.startswith(("//", "/*")) and labels.search(text):
            return "".join(chr(byte) if byte in (10, 13) else " " for byte in text.encode("utf-8"))
        return text
    return pattern.sub(replace, content)


def redact_bytes(content: str, ranges):
    data = bytearray(content.encode("utf-8"))
    placeholder = b"{/* FOCAL FUNCTION BODY WITHHELD FROM PLANNER */}"
    records = []
    for start, length in sorted(set(ranges), reverse=True):
        original = bytes(data[start:start + length])
        if not original:
            continue
        replacement = bytearray(b" " * length)
        for index, byte in enumerate(original):
            if byte in {10, 13}:
                replacement[index] = byte
        writable = [index for index, byte in enumerate(original) if byte not in {10, 13}]
        for index, byte in zip(writable, placeholder):
            replacement[index] = byte
        data[start:start + length] = replacement
        records.append({
            "start": start,
            "length": length,
            "sha256": hashlib.sha256(original).hexdigest(),
            "start_line": content.encode("utf-8")[:start].count(b"\n") + 1,
            "end_line": content.encode("utf-8")[:start + length].count(b"\n") + 1,
        })
    return data.decode("utf-8", errors="replace"), sorted(records, key=lambda item: item["start"])


def contract_relationships(standard_input, standard_output):
    relationships = []
    for file_name, source in standard_input.get("sources", {}).items():
        content = source.get("content", "")
        for imported in IMPORT_RE.findall(content):
            if project_context_excluded(imported):
                continue
            relationships.append({"kind": "IMPORT", "from": file_name, "to": imported})
    contracts = []
    for file_name, source in standard_output.get("sources", {}).items():
        for node in walk(source.get("ast", {})):
            if node.get("nodeType") == "ContractDefinition":
                contracts.append({
                    "file": file_name,
                    "name": node.get("name"),
                    "kind": node.get("contractKind"),
                    "abstract": node.get("abstract", False),
                    "linearized_base_contracts": node.get("linearizedBaseContracts", []),
                })
    return {"imports": relationships, "contracts": contracts}


def interaction_contracts(standard_output, focal_contract, interfaces=(), fixed_source='', deployment_metadata=None):
    """List compiled contracts named by deployment code or project interface records."""
    artifacts = []
    for filename, contracts in standard_output.get('contracts', {}).items():
        for name, artifact in contracts.items():
            artifacts.append((filename, name, artifact))
    names = {focal_contract.rsplit(':', 1)[-1]}
    qualified = {focal_contract}
    for item in interfaces:
        contract = item.get('contract', '')
        if contract:
            qualified.add(contract)
            names.add(contract.rsplit(':', 1)[-1])
    names.update(re.findall(r'\bnew\s+([A-Za-z_$][\w$]*)\s*\(', fixed_source))
    # Existing deployment records may provide either a list of contract names
    # or a short description; retain only names actually present in the ABI bundle.
    artifact_names = {name for _, name, _ in artifacts}
    def add_metadata(value):
        if isinstance(value, dict):
            for key, child in value.items():
                if key in {'fixed_deployment', 'contracts', 'deployed_contracts', 'interactive_contracts', 'created_contracts', 'contract', 'name'}:
                    add_metadata(child)
        elif isinstance(value, list):
            for child in value:
                add_metadata(child)
        elif isinstance(value, str):
            names.update(token for token in re.findall(r'[A-Za-z_$][\w$]*', value) if token in artifact_names)
    add_metadata(deployment_metadata)
    # Imported contract types can be held by the deployment even when their
    # instances are constructed indirectly (e.g. a factory-created Product).
    imported = re.findall(r'\bimport\s+(?:\{([^}]+)\}\s+from\s+)?["\']([^"\']+)["\']', fixed_source)
    for declarations, filename in imported:
        if declarations:
            names.update(part.strip().split(' as ')[0] for part in declarations.split(','))
        else:
            names.add(Path(filename).stem)
    matches = [(file, name, artifact) for file, name, artifact in artifacts
               if f'{file}:{name}' in qualified or name in names]
    counts = {name: sum(1 for _, other, _ in matches if other == name) for _, name, _ in matches}
    return [{'contract': f'{file}:{name}', 'name': name if counts[name] == 1 else f'{file}:{name}',
             'primary': f'{file}:{name}' == focal_contract, 'abi': artifact.get('abi', [])}
            for file, name, artifact in sorted(matches)]


def prepare_one(dataset: Path, expected):
    relative_input = expected["authority"]["files"][0]
    input_path = dataset / relative_input
    output_path = input_path.parent / "standard_output.json"
    standard_input = json.loads(input_path.read_text())
    standard_output = json.loads(output_path.read_text())
    standard_input["sources"] = {k: v for k, v in standard_input.get("sources", {}).items() if not project_context_excluded(k)}
    standard_output["sources"] = {k: v for k, v in standard_output.get("sources", {}).items() if not project_context_excluded(k)}
    standard_output["contracts"] = {k: v for k, v in standard_output.get("contracts", {}).items() if not project_context_excluded(k)}
    focal_selector = selector(expected["function_signature"])[2:]
    focal_name = expected["function_signature"].split("(", 1)[0]
    ranges_by_file = {}
    definitions = []
    function_nodes = {}
    focal_nodes = []
    for file_name, source in standard_output.get("sources", {}).items():
        for node in walk(source.get("ast", {})):
            if node.get("nodeType") not in {"FunctionDefinition", "ModifierDefinition"} or not node.get("body"):
                continue
            function_nodes[node.get("id")] = (file_name, node)
            if node.get("nodeType") != "FunctionDefinition":
                continue
            node_selector = str(node.get("functionSelector") or "").lower()
            if node_selector == focal_selector or (
                not node_selector and node.get("visibility") in {"public", "external"}
                and not node.get("isConstructor") and ast_function_signature(node) == expected["function_signature"]
            ):
                focal_nodes.append((file_name, node, "focal"))
    if not focal_nodes:
        raise ValueError(f"no implemented focal body found for selector 0x{focal_selector}")
    selected = list(focal_nodes)
    seen = {node.get("id") for _, node, _ in selected}
    # Follow calls, modifiers and overriding definitions transitively.
    for _, node, _ in selected:
        for candidate_id, entry in function_nodes.items():
            if node.get("id") in (entry[1].get("baseFunctions") or []) and candidate_id not in seen:
                seen.add(candidate_id)
                selected.append((*entry, "focal_override"))
        for call in walk({"body": node.get("body", {}), "modifiers": node.get("modifiers", [])}):
            if call.get("nodeType") == "FunctionCall":
                referenced = call.get("expression", {}).get("referencedDeclaration")
            elif call.get("nodeType") == "ModifierInvocation":
                referenced = call.get("modifierName", {}).get("referencedDeclaration")
            else:
                continue
            entry = function_nodes.get(referenced)
            if entry and referenced not in seen and (entry[1].get("nodeType") == "ModifierDefinition" or entry[1].get("visibility") in {"internal", "private", "public"}):
                seen.add(referenced)
                selected.append((*entry, "focal_modifier" if entry[1].get("nodeType") == "ModifierDefinition" else "internal_focal_helper" if entry[1].get("visibility") in {"internal", "private"} else "public_focal_helper"))
    for file_name, node, role in selected:
        parsed = parse_src(node["body"].get("src"))
        if not parsed:
            raise ValueError(f"invalid body source range for {node.get('name')}")
        ranges_by_file.setdefault(file_name, []).append(parsed)
        definitions.append({
            "file": file_name,
            "name": node.get("name") or focal_name,
            "selector": focal_selector if role == "focal" else None,
            "role": role,
            "body_start": parsed[0],
            "body_length": parsed[1],
        })

    redacted_sources = {}
    redactions = []
    for file_name, source in standard_input.get("sources", {}).items():
        content = source.get("content", "")
        redacted, records = redact_bytes(content, ranges_by_file.get(file_name, []))
        redacted = planner_source(redacted)
        redacted_sources[file_name] = redacted
        for record in records:
            redactions.append({"file": file_name, **record})
    if len(redactions) != len(definitions):
        raise ValueError(f"redaction mismatch: {len(definitions)} definitions but {len(redactions)} bodies")

    file_name, contract_name = expected["contract"].rsplit(":", 1)
    artifact = standard_output.get("contracts", {}).get(file_name, {}).get(contract_name, {})
    project_root = dataset / "target" / expected["project_id"]
    deployment_record = json.loads((project_root / "build" / "deployment.json").read_text())
    fixed_deployment = deployment_record.get("fixed_deployment")
    if fixed_deployment:
        fixed_deployment = {key: fixed_deployment[key] for key in ("file", "contract", "entrypoint", "administrator", "boundary", "created_contracts") if key in fixed_deployment}
        fixed_deployment["usage"] = "Already present in the test project. Import and inherit TargetDeployment and call _deployTargetFixture() from _deployTarget()."
    contract_interfaces = []
    for provenance_path in sorted((project_root / "contracts").glob("*/provenance.json")):
        try:
            provenance = json.loads(provenance_path.read_text())
            material_output = json.loads((provenance_path.parent / "standard_output.json").read_text())
            material_file, material_contract = provenance["fully_qualified_name"].rsplit(":", 1)
            if project_context_excluded(material_file):
                continue
            material_artifact = material_output.get("contracts", {}).get(material_file, {}).get(material_contract, {})
            contract_interfaces.append({
                "version": provenance_path.parent.name,
                "contract": provenance["fully_qualified_name"],
                "compiler_version": provenance.get("compiler_version"),
                "abi": material_artifact.get("abi", []),
                "primary": provenance_path.parent == input_path.parent,
            })
        except (OSError, ValueError, KeyError, TypeError):
            continue
    fixed_source = ''
    if fixed_deployment and fixed_deployment.get('file'):
        deployment_file = project_root / 'build' / Path(fixed_deployment['file']).name
        if deployment_file.is_file():
            fixed_source = deployment_file.read_text()
    interaction_interfaces = interaction_contracts(standard_output, expected['contract'], contract_interfaces, fixed_source,
                                                   {**deployment_record, 'fixed_deployment': fixed_deployment})
    safe_expected = {
        key: value for key, value in expected.items()
        if key not in {"authority"}
    }
    safe_expected["authority"] = {
        key: value for key, value in expected["authority"].items()
        if key not in {"files"}
    }
    context_id = stable_id("pi", [expected["task_id"], expected["frozen_hash"]])
    context = {
        "planner_input_id": context_id,
        "task_id": expected["task_id"],
        "expected_behavior": safe_expected,
        "target": {
            "project_id": expected["project_id"],
            "contract": expected["contract"],
            "function_signature": expected["function_signature"],
            "abi": artifact.get("abi", []),
            "documentation": safe_expected["authority"],
            "contract_relationships": contract_relationships(standard_input, standard_output),
            "deployment_model": {
                "chain_id": deployment_record.get("chain_id"),
                "is_proxy": deployment_record.get("storage_address") != deployment_record.get("code_address"),
                "storage_address": deployment_record.get("storage_address"),
                "code_address": deployment_record.get("code_address"),
                "implementation": deployment_record.get("implementation"),
                **({"fixed_deployment": fixed_deployment} if fixed_deployment else {}),
            },
            "project_contract_interfaces": contract_interfaces,
            "interaction_contracts": interaction_interfaces,
            "redacted_sources": redacted_sources,
        },
        "redaction_audit": {
            "focal_selector": "0x" + focal_selector,
            "matched_definitions": definitions,
            "removed_bodies": redactions,
            "all_focal_bodies_removed": len(redactions) == len(definitions) and bool(redactions),
            "source_bundle_sha256": hashlib.sha256(json.dumps(redacted_sources, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        },
        "information_policy": {
            "focal_body_available_to_planner": False,
            "target_history_available_to_planner": False,
            "target_non_focal_source_available": True,
        },
        "analysis": {"preparer_version": PREPARER_VERSION},
    }
    return context


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--expected", type=Path, default=OUTPUT / "expected_behaviors.jsonl")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    context_dir = args.output / "planner_inputs"
    context_dir.mkdir(parents=True, exist_ok=True)
    index = []
    failures = []
    for expected in read_jsonl(args.expected):
        try:
            context = prepare_one(args.dataset, expected)
            relative = Path("planner_inputs") / f"{context['planner_input_id']}.json.gz"
            with gzip.open(args.output / relative, "wt") as stream:
                json.dump(context, stream, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
            index.append({
                "task_id": expected["task_id"],
                "planner_input_id": context["planner_input_id"],
                "file": str(relative),
                "focal_bodies_removed": len(context["redaction_audit"]["removed_bodies"]),
                "source_files": len(context["target"]["redacted_sources"]),
            })
        except Exception as error:
            failures.append({"task_id": expected.get("task_id"), "error": f"{type(error).__name__}: {error}"})
    write_jsonl(args.output / "planner_input_index.jsonl", index)
    write_jsonl(args.output / "planner_input_failures.jsonl", failures)
    write_json(args.output / "planner_input_summary.json", {
        "preparer_version": PREPARER_VERSION,
        "expected_behaviors": len(index) + len(failures),
        "planner_inputs": len(index),
        "failures": len(failures),
        "focal_bodies_removed": sum(item["focal_bodies_removed"] for item in index),
    })
    print(f"prepared {len(index)} redacted planner inputs; {len(failures)} failures", flush=True)
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
