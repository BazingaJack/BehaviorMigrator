#!/usr/bin/env python3
"""Materialize one isolated Foundry project and adapter per TestPlan."""

from __future__ import annotations

import argparse
import atexit
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path, PurePosixPath

from common import PROJECT, OUTPUT, abi_signature, read_jsonl, write_json, write_jsonl
from llm_client import LLMClient, LLMConfig, load_env_file
from synthesize_tests import (
    DEFAULT_MAX_SOURCE_CHARS,
    load_planner_context,
    compact_contract_interfaces,
    compact_function_catalog,
    render_harness,
    safe_deployment_model,
    solidity_name,
    source_excerpt,
)


MATERIALIZER_VERSION = "foundry-materializer/0.7.0"
IMPORT_RE = re.compile(r"\bimport\s+(?:(?:[^;]*?\s+from\s+)?[\"'])([^\"']+)[\"']\s*;")
ADAPTER_PROMPT = """Complete starter_solidity, or repair current_solidity when it is supplied, into one concrete Solidity Foundry adapter
for the supplied abstract test harness.
Return exactly one JSON object in the form {"solidity":"..."}. Return the full completed starter contract, not a patch, explanation,
replacement harness, or target contract. Preserve both imports, exact harness inheritance, and all six hook signatures already present
in starter_solidity. Replace every BEHAVIOR_IMPLEMENT_ME placeholder with a real implementation. Establish business
state through contract interactions. The only cheatcodes available are the inherited vm.prank/vm.startPrank/vm.stopPrank/vm.warp,
vm.getRecordedLogs for an allowed event oracle (the harness starts log recording immediately before the focal call), and
_fundActor(actor, amount) for native ether and _fundExternalToken(token, actor, amount) for configured external tokens
to an address without code or to this test contract. Obtain external token test funds only through _fundExternalToken;
never impersonate an existing holder to transfer its tokens. When a fixed deployment is provided, it is already in the project:
in test/Adapter.t.sol write import "./TargetDeployment.sol"; then inherit TargetDeployment and return
_deployTargetFixture() from _deployTarget(). Never redefine it.
Never declare or reach
other cheatcodes (vm.store, vm.deal, vm.etch, fork selection, forge-std). Always deploy Target contracts freshly and never
reference a Target on-chain address. When fork_context is present the executor has already forked its chain at the frozen
block: dependencies listed there with strategy "fork" exist at their on-chain addresses and should be used directly;
dependencies with strategy "mock" or absent from fork_context are implemented as local minimal mocks. Never use Target
historical state or source behavior as an oracle. Encode only the
fixed focal ABI call in _focalCalldata. _focalCaller must implement the frozen intended caller and _focalValue
must implement the planned msg.value (zero for a nonpayable function). Every assertion
must correspond to an allowed frozen oracle.
Do not copy or reconstruct the withheld focal function body. For every allowed oracle implemented, include the
exact comment marker // BEHAVIOR_ORACLE:<expected field>:<expected index> next to its assertion."""


def agent_adapter_prompt():
    return """Write the complete Foundry test in test/Adapter.t.sol using input.json and the redacted sources.
Use the existing fixed deployment by importing ./TargetDeployment.sol, inheriting TargetDeployment and calling
_deployTargetFixture() when provided. Do not redefine it. Deploy Target freshly. Establish Target state, including
its balances, through public calls only. You may directly fund participant ETH and external token balances.
Never use Target online addresses, Target historical state, vm.store/deal/vm.deal/vm.etch on Target, or
create/switch forks; the executor supplies any frozen fork. Use the planned focal signature, caller and value.
Only frozen ExpectedBehavior (E_f) supplies oracles. Mark every assertion with // BEHAVIOR_ORACLE:<field>:<index>.
Do not reconstruct the withheld focal or reachable helper bodies. You may compile and run tests in this sandbox using the redacted sources."""


def safe_source_name(value):
    path = PurePosixPath(str(value).lstrip("/"))
    if not path.parts or ".." in path.parts:
        raise ValueError(f"unsafe Solidity source path: {value}")
    return Path(*path.parts)


def compiler_version(provenance):
    match = re.search(r"(\d+\.\d+\.\d+)", str(provenance.get("compiler_version", "")))
    if not match:
        raise ValueError("compiler version missing from provenance")
    return match.group(1)


def foundry_toml(version, settings, sources, libraries=None):
    local_solc = Path.home() / ".solcx" / f"solc-v{version}"
    lines = ["[profile.default]", 'src = "src"', 'test = "test"', 'out = "out"', "libs = []"]
    if local_solc.is_file():
        lines.append(f'solc = "{local_solc}"')
    else:
        lines.append(f'solc_version = "{version}"')
    if libraries:
        lines.append("dynamic_test_linking = true")
    optimizer = settings.get("optimizer", {})
    lines.append(f"optimizer = {str(bool(optimizer.get('enabled'))).lower()}")
    lines.append(f"optimizer_runs = {int(optimizer.get('runs', 200))}")
    if settings.get("viaIR") is not None:
        lines.append(f"via_ir = {str(bool(settings['viaIR'])).lower()}")
    if settings.get("evmVersion"):
        lines.append(f'evm_version = "{settings["evmVersion"]}"')
    supplied_remappings = settings.get("remappings", [])
    if supplied_remappings:
        lines.append("remappings = [" + ", ".join(json.dumps(item) for item in supplied_remappings) + "]")
        return "\n".join(lines) + "\n"
    package_mappings = {}
    source_names = [str(PurePosixPath(name.lstrip("/"))) for name in sources]
    for content in sources.values():
        for imported in IMPORT_RE.findall(content):
            if imported.startswith(".") or imported.startswith("/") or "/" not in imported:
                continue
            package, rest = imported.split("/", 1)
            candidates = []
            for source_name in source_names:
                if source_name.endswith(rest):
                    prefix = source_name[:-len(rest)]
                    candidates.append(prefix)
            if candidates:
                # Prefer the shortest real prefix that still resolves every
                # observed import from this package.
                candidate = min(candidates, key=lambda value: (len(value), value))
                previous = package_mappings.get(package)
                if previous is None or len(candidate) < len(previous):
                    package_mappings[package] = candidate
            else:
                package_mappings.setdefault(package, package + "/")
    if package_mappings:
        remappings = ", ".join(
            json.dumps(f"{package}/=src/{prefix}")
            for package, prefix in sorted(package_mappings.items())
        )
        lines.append(f"remappings = [{remappings}]")
    return "\n".join(lines) + "\n"


def scaffold_source(base_contract, main_import, contract_name, fixed=False):
    fixed_import = 'import "./TargetDeployment.sol";' if fixed else ''
    inheritance = f"{base_contract}, TargetDeployment" if fixed else base_contract
    deploy_body = 'return _deployTargetFixture();' if fixed else 'revert("BEHAVIOR_IMPLEMENT_ME");'
    return f'''// SPDX-License-Identifier: MIT
pragma solidity >=0.6.0 <0.9.0;

import "./GeneratedBase.sol";
import "{main_import}";
{fixed_import}

/// Complete every BEHAVIOR_IMPLEMENT_ME body without changing these hook signatures.
contract BehaviorAdapter_{base_contract} is {inheritance} {{
    // Target type retained so the verified source and its complete import graph
    // are compiled in this isolated project.
    function _targetTypeAnchor({contract_name}) internal pure {{}}

    function _deployTarget() internal override returns (address) {{
        {deploy_body}
    }}

    function _performSetup(address target) internal override {{
        target;
        revert("BEHAVIOR_IMPLEMENT_ME");
    }}

    function _focalCalldata(address target) internal override returns (bytes memory) {{
        target;
        revert("BEHAVIOR_IMPLEMENT_ME");
    }}

    function _focalCaller(address target) internal override returns (address) {{
        target;
        revert("BEHAVIOR_IMPLEMENT_ME");
    }}

    function _focalValue(address target) internal override returns (uint256) {{
        target;
        revert("BEHAVIOR_IMPLEMENT_ME");
    }}

    function _assertSpecificationOracles(address target, bytes memory returnData) internal override {{
        target;
        returnData;
        revert("BEHAVIOR_IMPLEMENT_ME");
    }}
}}
'''


FORK_FILE = "FORK.json"
ADAPTER_VM_METHODS = frozenset({"prank", "startPrank", "stopPrank", "warp", "recordLogs", "getRecordedLogs"})
HARNESS_VM_METHODS = ADAPTER_VM_METHODS | {"deal", "store"}
CHEATCODE_ADDRESS = "7109709ecfa91a80626ff3989d68f67f5b1dd12d"
ADDRESS_LITERAL = re.compile(r"\b0x[0-9a-fA-F]{40}\b")


def solidity_views(source):
    """Return (code without comments, code without comments or string contents)."""
    with_strings, without_strings = [], []
    index, length = 0, len(source)
    while index < length:
        char = source[index]
        if source.startswith("//", index):
            end = source.find("\n", index)
            index = length if end < 0 else end
        elif source.startswith("/*", index):
            end = source.find("*/", index + 2)
            index = length if end < 0 else end + 2
            with_strings.append(" ")
            without_strings.append(" ")
        elif char in "\"'":
            end = index + 1
            while end < length and source[end] != char:
                end += 2 if source[end] == "\\" else 1
            literal = source[index:end + 1]
            with_strings.append(literal)
            without_strings.append(char + char)
            index = end + 1
        else:
            with_strings.append(char)
            without_strings.append(char)
            index += 1
    return "".join(with_strings), "".join(without_strings)


def forbidden_shortcuts(source, fork=None, harness=False):
    """Static D7 checks; harness=True covers the generated base, which itself wraps vm.deal."""
    with_strings, code = solidity_views(source)
    problems = []
    hex_values = {int(item, 16) for item in re.findall(r"\b0x[0-9a-fA-F]+\b", code)}
    allowed = HARNESS_VM_METHODS if harness else ADAPTER_VM_METHODS
    if harness:
        code = re.sub(r"\bBehaviorVm\s+internal\s+constant\s+vm\s*=", " ", code)
    for match in re.finditer(r"\bvm\b", code):
        member = re.match(r"\s*\.\s*([A-Za-z_]\w*)", code[match.end():])
        if not member or member.group(1) not in allowed:
            problems.append("cheatcode outside the allowed vm methods")
            break
    if re.search(r"\bimport\b[^;]*(?:forge-std|\bVm\.sol)", with_strings):
        problems.append("forge-std or Vm import")
    if not harness:
        if "hevm cheat code" in with_strings or int(CHEATCODE_ADDRESS, 16) in hex_values:
            problems.append("direct cheatcode address")
        if re.search(r"\bBehaviorVm\b(?!\s*\.\s*RecordedLog\b)", code):
            problems.append("cheatcode interface reuse")
    if fork:
        # Compare numeric values so zero-padded literals such as address(uint160(0x00...)) are also caught.
        target_values = {int(item, 16) for item in fork.get("target_onchain_addresses", [])}
        used = hex_values & target_values
        if used:
            problems.append(f"Target on-chain address 0x{min(used):040x}")
    return problems


def validate_fork_entry(project_id, entry):
    """Per-project D7 record: frozen fork block, Target on-chain addresses and per-dependency strategy."""
    if not isinstance(entry.get("chain_id"), int) or not isinstance(entry.get("block"), int) or entry["block"] <= 0:
        raise ValueError(f"fork config for {project_id} needs integer chain_id and positive block")
    for address in entry.get("target_onchain_addresses", []):
        if not ADDRESS_LITERAL.fullmatch(str(address)):
            raise ValueError(f"fork config for {project_id} has invalid Target address {address}")
    for dependency in entry.get("dependencies", []):
        if dependency.get("strategy") not in {"fork", "mock"} or not dependency.get("name"):
            raise ValueError(f"fork config for {project_id} needs name and strategy fork|mock for each dependency")
        if dependency["strategy"] == "fork" and not ADDRESS_LITERAL.fullmatch(str(dependency.get("address", ""))):
            raise ValueError(f"fork dependency {dependency['name']} of {project_id} needs an on-chain address")
        if dependency["strategy"] == "mock" and not dependency.get("reason"):
            raise ValueError(f"mock dependency {dependency['name']} of {project_id} needs a reason")
        if str(dependency.get("address", "")).lower() in {str(item).lower() for item in entry.get("target_onchain_addresses", [])}:
            raise ValueError(f"dependency {dependency['name']} of {project_id} is a Target address")
        funding = dependency.get("funding", {})
        if funding.get("method") == "deal" and "balance_mapping_slot" in funding:
            slot = funding["balance_mapping_slot"]
            if dependency["strategy"] != "fork" or not isinstance(slot, int) or isinstance(slot, bool) or not 0 <= slot < 2**256 or not funding.get("slot_evidence"):
                raise ValueError(f"invalid verified balance mapping slot for {dependency['name']} of {project_id}")
    return entry


def load_fork_config(path):
    if not path:
        return {}
    config = json.loads(Path(path).read_text())
    return {project_id: validate_fork_entry(project_id, entry) for project_id, entry in config.items()}


def project_fork(project):
    path = Path(project) / FORK_FILE
    return json.loads(path.read_text()) if path.is_file() else None


def fork_rpc_url(fork, fallback_env, required=False):
    """Select the chain-specific RPC; the legacy fallback is for Ethereum only."""
    if not fork:
        return None
    chain_env = f"BEHAVIOR_FORK_RPC_URL_{fork['chain_id']}"
    url = os.getenv(chain_env) or (os.getenv(fallback_env) if fork['chain_id'] == 1 else None)
    if required and not url:
        options = f"{chain_env} or {fallback_env}" if fork['chain_id'] == 1 else chain_env
        raise ValueError(f"fork chain {fork['chain_id']} requires {options}")
    return url


def load_target_standard_input(dataset, project_id, material):
    standard = json.loads(Path(material).read_text())
    build_input = Path(dataset) / 'target' / project_id / 'build' / 'standard_input.json'
    if build_input.is_file():
        extra = json.loads(build_input.read_text())
        standard['sources'] = {**extra.get('sources', {}), **standard.get('sources', {})}
    from common import project_context_excluded
    standard["sources"] = {name: item for name, item in standard.get("sources", {}).items() if not project_context_excluded(name)}
    return standard


def fixed_deployment_record(dataset, project_id):
    build = Path(dataset) / "target" / project_id / "build"
    return json.loads((build / "deployment.json").read_text()).get("fixed_deployment") or {}


def fixed_deployment_source(dataset, project_id, contract=None):
    build = Path(dataset) / "target" / project_id / "build"
    record = json.loads((build / "deployment.json").read_text()).get("fixed_deployment")
    if not record:
        return None
    if record.get("file") != "TargetDeployment.sol" or record.get("contract") != "TargetDeployment" or record.get("entrypoint") != "_deployTargetFixture()":
        raise ValueError("unsupported fixed deployment record")
    source = (build / "TargetDeployment.sol").read_text()
    entry = record.get("contract_entrypoints", {}).get(contract, record["entrypoint"])
    if entry != "_deployTargetFixture()":
        if not re.fullmatch(r"[A-Za-z_]\w*\(\)", entry):
            raise ValueError("unsupported deployment entrypoint")
        alternate = entry[:-2]
        source = re.sub(r"\b(?:_deployTargetFixture|" + re.escape(alternate) + r")\b",
                        lambda m: alternate if m.group() == "_deployTargetFixture" else "_deployTargetFixture", source)
    return source


def fixed_deployment_hash(source):
    return hashlib.sha256(source.encode()).hexdigest() if source is not None else None


def validate_adapter(source, base_contract, plan=None, fork=None, fixed_source=None):
    if "BEHAVIOR_IMPLEMENT_ME" in source:
        locations = []
        function = "outside a function"
        for number, line in enumerate(source.splitlines(), 1):
            match = re.search(r'\bfunction\s+(\w+)\s*\(', line)
            if match:
                function = match.group(1)
            if 'BEHAVIOR_IMPLEMENT_ME' in line:
                locations.append(f"line {number} ({function})")
        raise ValueError("adapter still contains BEHAVIOR_IMPLEMENT_ME placeholders: " + ", ".join(locations))
    if re.search(r"\babstract\s+contract\b", source):
        raise ValueError("adapter contract must be concrete")
    problems = forbidden_shortcuts(source, fork)
    if problems:
        raise ValueError(f"adapter uses forbidden shortcut: {'; '.join(problems)}")
    if base_contract not in source:
        raise ValueError("adapter does not reference the generated harness contract")
    required = ("_deployTarget", "_performSetup", "_focalCalldata", "_focalCaller", "_focalValue", "_assertSpecificationOracles")
    missing = [
        name for name in required
        if not re.search(rf"\bfunction\s+{re.escape(name)}\s*\([^;{{}}]*\)[^;{{}}]*\{{", source, re.S)
    ]
    if missing:
        raise ValueError(f"adapter is missing hooks: {', '.join(missing)}")
    if fixed_source is not None:
        strings, code = solidity_views(source)
        _, fixed_code = solidity_views(fixed_source)
        if not re.search(r'\bimport\s+["\']\./TargetDeployment\.sol["\']\s*;', strings):
            raise ValueError("adapter must import the fixed deployment")
        if not re.search(r'\bcontract\s+\w+\s+is\s+[^\{;]*\bTargetDeployment\b', code):
            raise ValueError("adapter must inherit the fixed deployment")
        deploy = re.search(r'\bfunction\s+_deployTarget\s*\([^;{}]*\)[^;{}]*\{([^{}]*)\}', code, re.S)
        if not deploy or not re.search(r'\b_deployTargetFixture\s*\(', deploy.group(1)):
            raise ValueError("_deployTarget must call _deployTargetFixture()")
        fixed_names = set(re.findall(r'\b(?:function|contract|struct|enum|event|modifier)\s+(\w+)', fixed_code))
        for name in fixed_names:
            if re.search(rf'\b(?:function|contract|struct|enum|event|modifier)\s+{re.escape(name)}\b', code):
                raise ValueError(f"adapter redefines fixed deployment member {name}")
        state_names = re.findall(r'\b(?:address|u?int(?:\d+)?|[A-Z]\w*)\s+(?:internal|public|private)\s+(\w+)\s*;', fixed_code)
        for name in state_names:
            if re.search(rf'\b(?:address|u?int(?:\d+)?|[A-Z]\w*)\s+(?:(?:internal|public|private)\s+)?{re.escape(name)}\b', code):
                raise ValueError(f"adapter redefines fixed deployment member {name}")
    if plan:
        lines = source.splitlines()
        for oracle in plan.get("oracles", []):
            expected_item = oracle.get("expected_item")
            if expected_item:
                marker = f"BEHAVIOR_ORACLE:{expected_item['field']}:{expected_item['index']}"
                if marker not in source:
                    raise ValueError(f"adapter is missing oracle audit marker {marker}")
                marker_lines = [index for index, line in enumerate(lines) if marker in line]
                bound = False
                for marker_line in marker_lines:
                    window = "\n".join(lines[max(0, marker_line - 2):marker_line + 3])
                    executable = "\n".join(line.split("//", 1)[0] for line in window.splitlines())
                    if re.search(r"\b(?:assert(?:Eq|True|False|Gt|Ge|Lt|Le)?|require)\s*\(", executable):
                        bound = True
                        break
                if not bound:
                    raise ValueError(f"adapter oracle marker {marker} is not adjacent to an assertion")


def sanitize_focal_feedback(output, planner_context, sources):
    """Remove focal source lines before compiler diagnostics reach a model."""
    sanitized = str(output or "")
    for removed in planner_context.get("redaction_audit", {}).get("removed_bodies", []):
        content = sources.get(removed.get("file"), "")
        body = content.encode("utf-8")[removed["start"]:removed["start"] + removed["length"]].decode("utf-8", errors="replace")
        for line in body.splitlines():
            fragment = line.strip()
            if len(fragment) >= 6:
                sanitized = sanitized.replace(fragment, "[FOCAL_SOURCE_WITHHELD]")
        file_name = re.escape(str(removed.get("file", "")).lstrip("/"))
        start_line = int(removed.get("start_line", 0))
        end_line = int(removed.get("end_line", 0))
        if start_line and end_line:
            diagnostic = re.compile(rf"([^\n]*{file_name}:(\d+):\d+[^\n]*)(?:\n[^\n]*){{0,3}}")
            sanitized = diagnostic.sub(
                lambda match: "[FOCAL_COMPILER_DIAGNOSTIC_WITHHELD]" if start_line <= int(match.group(2)) <= end_line else match.group(0),
                sanitized,
            )
    return sanitized


def compile_project(project):
    forge = shutil.which("forge")
    if not forge:
        return False, "forge executable not found"
    completed = subprocess.run(
        [forge, "build", "--root", str(project)],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=300,
    )
    return completed.returncode == 0, completed.stdout[-20000:]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--plans", type=Path, default=OUTPUT / "test_plans.jsonl")
    parser.add_argument("--expected", type=Path, default=OUTPUT / "expected_behaviors.jsonl")
    parser.add_argument("--planner-inputs", type=Path, default=OUTPUT / "planner_input_index.jsonl")
    parser.add_argument("--mode", choices=("scaffold", "llm"), default="scaffold")
    parser.add_argument("--compile", action="store_true")
    parser.add_argument("--strict-compile", action="store_true")
    parser.add_argument("--max-source-chars", type=int, default=DEFAULT_MAX_SOURCE_CHARS)
    parser.add_argument("--env-file", type=Path, default=PROJECT / ".env")
    parser.add_argument("--llm-cache", type=Path, default=OUTPUT / "cache" / "llm")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--fork-config", type=Path, help="JSON {project_id: D7 fork record}; projects without an entry run on a local chain")
    parser.add_argument("--codegen-backend", choices=("direct", "agent"), default="agent")
    parser.add_argument("--agent-timeout-seconds", type=int, default=1800)
    parser.add_argument("--agent-workers", type=int, default=1)
    parser.add_argument("--fork-rpc-env", default="BEHAVIOR_FORK_RPC_URL")
    args = parser.parse_args()
    if min(args.agent_timeout_seconds, args.agent_workers) <= 0:
        parser.error("agent limits and workers must be positive")
    agent = args.codegen_backend == "agent" and args.mode == "llm"
    if agent:
        from agent_codegen import ForkPool, agent_run, summarize_agent_runs
        pool = ForkPool()
        atexit.register(pool.close)
        load_env_file(args.env_file)
        local_forks = json.loads(os.getenv("BEHAVIOR_AGENT_LOCAL_FORKS", "{}"))
    if args.max_source_chars < 0 or args.workers <= 0:
        parser.error("max-source-chars must be nonnegative; workers must be positive")
    client = LLMClient(LLMConfig.from_environment(args.env_file), args.llm_cache) if args.mode == "llm" and not agent else None
    fork_config = load_fork_config(args.fork_config)
    expected_by_task = {item["task_id"]: item for item in read_jsonl(args.expected)}
    planner_index = {item["task_id"]: item for item in read_jsonl(args.planner_inputs)}
    projects_root = args.output / "foundry_tasks"
    projects_root.mkdir(parents=True, exist_ok=True)
    plan_rows = list(read_jsonl(args.plans))

    def process(plan):
        task_id = plan["task_id"]
        project = projects_root / plan["plan_id"]
        adapter_path = project / "test" / "Adapter.t.sol"
        status_path = project / "ADAPTER_STATUS.json"
        try:
            fork = fork_config.get(plan.get("project_id"))
            fixed_source = fixed_deployment_source(args.dataset, plan["project_id"], expected_by_task[task_id].get("contract"))
            fixed_hash = fixed_deployment_hash(fixed_source)
            project.mkdir(parents=True, exist_ok=True)
            write_json(project / "BEHAVIOR_PLAN.json", plan)
            previous_fork = project_fork(project)
            if fork:
                write_json(project / FORK_FILE, fork)
            else:
                (project / FORK_FILE).unlink(missing_ok=True)
            if status_path.is_file() and adapter_path.is_file():
                previous = json.loads(status_path.read_text())
                helper_path = project / "test" / "TargetDeployment.sol"
                helper_ok = fixed_source is None or (helper_path.is_file() and fixed_deployment_hash(helper_path.read_text()) == fixed_hash)
                harness_path = project / "test" / "GeneratedBase.sol"
                harness_ok = agent or (harness_path.is_file() and harness_path.read_text() == render_harness(plan, {}, fork))
                if previous.get("codegen_backend", "direct") == args.codegen_backend and previous.get("status") == "adapter_compile_success" and previous.get("materializer_version") == MATERIALIZER_VERSION and previous.get("fixed_deployment_sha256") == fixed_hash and helper_ok and harness_ok and previous_fork == fork:
                    if not agent:
                        validate_adapter(adapter_path.read_text(), solidity_name(task_id), plan, fork, fixed_source)
                    return {
                        "task_id": task_id,
                        "plan_id": plan["plan_id"],
                        "project": str(Path("foundry_tasks") / plan["plan_id"]),
                        "status": "adapter_compile_success",
                        "compiler_version": previous.get("compiler_version"),
                        "cached": True,
                    }, None
            expected = expected_by_task[task_id]
            index_entry = planner_index[task_id]
            planner_context = load_planner_context(args.output, index_entry)
            material = args.dataset / expected["authority"]["files"][0]
            standard_input = load_target_standard_input(args.dataset, plan["project_id"], material)
            provenance = json.loads((material.parent / "provenance.json").read_text())
            version = compiler_version(provenance)
            src = project / "src"
            test = project / "test"
            src.mkdir(parents=True, exist_ok=True)
            test.mkdir(parents=True, exist_ok=True)
            if fixed_source is not None:
                (test / "TargetDeployment.sol").write_text(fixed_source)
            source_contents = {name: item.get("content", "") for name, item in standard_input.get("sources", {}).items()}
            for name, content in source_contents.items():
                destination = src / safe_source_name(name)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(content)
            focal_abi = next(
                (item for item in planner_context["target"]["abi"] if item.get("type") == "function" and abi_signature(item) == expected["function_signature"]),
                {},
            )
            base_contract = solidity_name(task_id)
            harness_source = None if agent else render_harness(plan, focal_abi, fork)
            if not agent:
                (test / "GeneratedBase.sol").write_text(harness_source)
            main_file, contract_name = expected["contract"].rsplit(":", 1)
            main_safe = safe_source_name(main_file)
            main_import = "../src/" + main_safe.as_posix()
            adapter_path = test / "Adapter.t.sol"
            adapter = "" if agent else scaffold_source(base_contract, main_import, contract_name, fixed_source is not None)
            llm_meta = None
            plan_status = plan.get("execution", {}).get("status")
            plannable = plan_status not in {"retrieval_unavailable", "planner_generation_failed"}
            if agent and plannable:
                (project / "foundry.toml").write_text(foundry_toml(version, standard_input.get("settings", {}), source_contents, (fixed_deployment_record(args.dataset, plan["project_id"]).get("libraries") if fixed_source is not None else None)))
                adapter_path.write_text(adapter)
                local = local_forks.get(plan.get("project_id")) or pool.get(plan.get("project_id"), fork, fork_rpc_url(fork, args.fork_rpc_env, required=True))
                prompt = agent_adapter_prompt()
                adapter = agent_run(project=project, context=planner_context, plan=plan, prompt=prompt,
                    stage="materialization", output=args.output, version=version, fork=fork,
                    fork_url=local, env_file=args.env_file,
                    timeout=args.agent_timeout_seconds)
            if client and plannable:
                def validate_generated_adapter(response):
                    candidate = str(response.get("solidity", ""))
                    validate_adapter(candidate, base_contract, plan, fork, fixed_source)
                    return response

                response, llm_meta = client.complete_json(
                    "foundry_adapter",
                    ADAPTER_PROMPT,
                    {
                        "test_plan": plan,
                        "harness_contract": base_contract,
                        "harness_import": "./GeneratedBase.sol",
                        "target_contract": contract_name,
                        "target_import": main_import,
                        "starter_solidity": adapter,
                        "generated_harness": harness_source,
                        "compiler_version": version,
                        "target_function_catalog": compact_function_catalog(planner_context["target"]["abi"]),
                        "target_deployment_model": safe_deployment_model(planner_context["target"].get("deployment_model", {})),
                        "project_contract_interfaces": compact_contract_interfaces(
                            planner_context["target"].get("project_contract_interfaces", [])
                        ),
                        "redacted_source_excerpt": source_excerpt(planner_context, args.max_source_chars),
                        "allowed_oracles": plan.get("oracles", []),
                        "fork_context": fork,
                    },
                    validator=validate_generated_adapter,
                    request_label=task_id,
                    validation_feedback=True,
                )
                adapter = str(response.get("solidity", ""))
            adapter_path.write_text(adapter)
            (project / "foundry.toml").write_text(foundry_toml(version, standard_input.get("settings", {}), source_contents, (fixed_deployment_record(args.dataset, plan["project_id"]).get("libraries") if fixed_source is not None else None)))
            compiled = False
            compile_output = "not requested"
            if (args.compile or client or agent) and plannable:
                compiled, compile_output = compile_project(project)
            if not plannable:
                status = plan_status
            elif client or agent:
                status = "adapter_compile_success" if compiled else "adapter_compile_failed"
            else:
                status = "scaffold_compile_success" if compiled else "scaffold_pending"
            write_json(project / "ADAPTER_STATUS.json", {
                "task_id": task_id,
                "status": status,
                "mode": args.mode,
                "codegen_backend": args.codegen_backend,
                "compiler_version": version,
                "compile_output": compile_output,
                "llm": llm_meta,
                "materializer_version": MATERIALIZER_VERSION,
                "fixed_deployment_sha256": fixed_hash,
            })
            return {
                "task_id": task_id,
                "plan_id": plan["plan_id"],
                "project": str(Path("foundry_tasks") / plan["plan_id"]),
                "status": status,
                "compiler_version": version,
            }, None
        except Exception as error:
            failure = {"task_id": task_id, "error": f"{type(error).__name__}: {str(error)[:2000]}"}
            project.mkdir(parents=True, exist_ok=True)
            write_json(status_path, {
                "task_id": task_id,
                "status": "materialization_failed",
                "mode": args.mode,
                "error": failure["error"],
                "materializer_version": MATERIALIZER_VERSION,
            })
            return {
                "task_id": task_id,
                "plan_id": plan.get("plan_id"),
                "project": str(Path("foundry_tasks") / str(plan.get("plan_id", task_id))),
                "status": "materialization_failed",
                "compiler_version": None,
                "error": failure["error"],
            }, failure

    processed = {}

    def restore_success(index, plan):
        task_id = plan["task_id"]
        project = projects_root / plan["plan_id"]
        adapter_path = project / "test" / "Adapter.t.sol"
        status_path = project / "ADAPTER_STATUS.json"
        if not status_path.is_file() or not adapter_path.is_file():
            return False
        try:
            previous = json.loads(status_path.read_text())
            if previous.get("codegen_backend", "direct") != args.codegen_backend or previous.get("status") != "adapter_compile_success" or previous.get("materializer_version") != MATERIALIZER_VERSION:
                return False
            fixed_source = fixed_deployment_source(args.dataset, plan["project_id"], expected_by_task[task_id].get("contract"))
            fixed_hash = fixed_deployment_hash(fixed_source)
            if previous.get("fixed_deployment_sha256") != fixed_hash:
                return False
            if fixed_source is not None and fixed_deployment_hash((project / "test/TargetDeployment.sol").read_text()) != fixed_hash:
                return False
            fork = fork_config.get(plan.get("project_id"))
            if project_fork(project) != fork:
                return False
            if not agent:
                if (project / "test/GeneratedBase.sol").read_text() != render_harness(plan, {}, fork):
                    return False
                validate_adapter(adapter_path.read_text(), solidity_name(task_id), plan, fork, fixed_source)
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
            return False
        processed[index] = ({
            "task_id": task_id,
            "plan_id": plan["plan_id"],
            "project": str(Path("foundry_tasks") / plan["plan_id"]),
            "status": "adapter_compile_success",
            "compiler_version": previous.get("compiler_version"),
            "cached": True,
        }, None)
        return True

    def retry_priority(index_plan):
        """Finish tasks that never had a usable provider response before retrying semantic failures."""
        _, plan = index_plan
        status_path = projects_root / plan["plan_id"] / "ADAPTER_STATUS.json"
        if not status_path.is_file():
            return (0, plan["task_id"])
        try:
            previous = json.loads(status_path.read_text())
        except (OSError, ValueError, TypeError):
            return (0, plan["task_id"])
        error = str(previous.get("error", ""))
        if "HTTP 402" in error or "Insufficient Balance" in error:
            return (0, plan["task_id"])
        if previous.get("status") == "materialization_failed":
            return (1, plan["task_id"])
        if previous.get("status") == "adapter_compile_failed":
            return (2, plan["task_id"])
        return (3, plan["task_id"])

    def report_progress(completed_count, result):
        failed_count = sum(bool(item[1]) for item in processed.values())
        cached_count = sum(bool(item[0].get("cached")) for item in processed.values())
        success_count = sum(item[0].get("status") == "adapter_compile_success" for item in processed.values())
        write_json(args.output / "foundry_materialization_progress.json", {
            "materializer_version": MATERIALIZER_VERSION,
            "mode": args.mode,
            "tasks": len(plan_rows),
            "completed": completed_count,
            "compile_success": success_count,
            "failures": failed_count,
            "cached": cached_count,
            "last_task_id": result[0].get("task_id"),
            "last_status": result[0].get("status"),
        })
        print(
            f"Foundry project {completed_count}/{len(plan_rows)}: {result[0].get('status')} "
            f"[{result[0].get('task_id')}]; success={success_count}, failed={failed_count}, cached={cached_count}",
            flush=True,
        )

    pending = []
    for index, plan in enumerate(plan_rows):
        if not restore_success(index, plan):
            pending.append((index, plan))
    pending.sort(key=retry_priority)
    if processed:
        print(
            f"Foundry resume: {len(processed)}/{len(plan_rows)} restored from compiled adapter cache; "
            f"{len(pending)} pending or failed tasks",
            flush=True,
        )
        sample = next(iter(processed.values()))
        report_progress(len(processed), sample)

    worker_count = args.agent_workers if agent else args.workers
    if (client or agent) and worker_count > 1:
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            futures = {executor.submit(process, plan): index for index, plan in pending}
            for pending_count, future in enumerate(as_completed(futures), 1):
                processed[futures[future]] = future.result()
                report_progress(len(processed), processed[futures[future]])
    else:
        for index, plan in pending:
            processed[index] = process(plan)
            report_progress(len(processed), processed[index])
    index_rows = [processed[index][0] for index in sorted(processed)]
    failures = [processed[index][1] for index in sorted(processed) if processed[index][1]]
    write_jsonl(args.output / "foundry_task_index.jsonl", index_rows)
    write_jsonl(args.output / "foundry_materialization_failures.jsonl", failures)
    write_json(args.output / "foundry_materialization_summary.json", {
        "materializer_version": MATERIALIZER_VERSION,
        "mode": args.mode,
        "tasks": len(index_rows),
        "projects": len(index_rows),
        "compile_success": sum(item["status"].endswith("compile_success") for item in index_rows),
        "executable_adapters": sum(item["status"] == "adapter_compile_success" for item in index_rows),
        "pending": sum(item["status"] != "adapter_compile_success" for item in index_rows),
        "failures": len(failures),
        "workers": worker_count,
        "codegen_backend": args.codegen_backend,
        "max_source_chars": args.max_source_chars,
        "agent": summarize_agent_runs(args.output, "materialization") if agent else None,
    })
    print(f"materialized {len(index_rows)} Foundry task projects; {len(failures)} failures", flush=True)
    if args.strict_compile and any(item["status"] not in {"scaffold_compile_success", "adapter_compile_success"} for item in index_rows):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
