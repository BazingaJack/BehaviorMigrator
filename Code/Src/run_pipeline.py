#!/usr/bin/env python3
"""Run the four downstream method stages against the prepared dataset."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from common import PROJECT, INPUT, OUTPUT, atomic_directory_marker, read_jsonl, write_json, write_jsonl
from llm_client import EmbeddingConfig, LLMConfig
from recover_setups import SLICE_MODES
from mine_behaviors import ANALYZER_VERSION
from extract_expected import EXTRACTOR_VERSION
from semanticize_templates import SUMMARY_VERSION
from retrieve_behaviors import RETRIEVAL_POLICIES, RETRIEVER_VERSION
from synthesize_tests import DEFAULT_MAX_HISTORY_CHARS, DEFAULT_MAX_PLANNER_CHARS, DEFAULT_MAX_SOURCE_CHARS, LEGACY_MAX_SOURCE_CHARS, KNOWLEDGE_MODES


GENERATED_DIRECTORIES = ("foundry", "foundry_tasks", "planner_inputs", "execution_logs")
GENERATED_FILES = (
    "behavior_instances.jsonl", "transaction_graphs.jsonl", "behavior_templates.jsonl", "mining_failures.jsonl", "mining_errors.jsonl", "mining_summary.json", "mining_growth.json",
    "behavior_summaries.jsonl", "behavior_summary_failures.jsonl", "behavior_summary_summary.json",
    "expected_behaviors.jsonl", "expected_behavior_failures.jsonl", "expected_behavior_exclusions.jsonl", "expected_behavior_summary.json",
    "planner_input_index.jsonl", "planner_input_failures.jsonl", "planner_input_summary.json",
    "retrievals.jsonl", "retrieval_summary.json", "setup_realizations.jsonl", "setup_recovery_summary.json",
    "cross_tx_producer_queue.jsonl", "setup_bindings.jsonl", "producer_template_inclusion.json",
    "test_plans.jsonl", "test_plan_failures.jsonl", "fixture_requirements.jsonl", "test_synthesis_summary.json",
    "foundry_task_index.jsonl", "foundry_materialization_failures.jsonl", "foundry_materialization_summary.json",
    "execution_results.jsonl", "execution_summary.json", "PIPELINE_VALIDATION.json", "PIPELINE_SUMMARY.json", "PIPELINE_SUMMARY.md",
)


def reset_generated_outputs(output):
    """Remove prior stage products while preserving content-addressed caches."""
    for name in GENERATED_DIRECTORIES:
        path = output / name
        if path.is_dir():
            shutil.rmtree(path)
    for name in GENERATED_FILES:
        path = output / name
        if path.is_file():
            path.unlink()


def producer_artifact_paths(graphs):
    """Resolve isolated producer artifacts adjacent to the requested graphs."""
    paths = sorted(graphs.glob('*/producer_graphs.jsonl')) if graphs.is_dir() else [graphs]
    if not paths:
        raise ValueError('no producer graphs found')
    for path in paths:
        instances = path.with_name('producer_instances.jsonl')
        if not path.is_file() or not instances.is_file():
            raise ValueError('producer graphs and instances are both required')
    return paths


def include_producer_templates(output, graphs):
    """Rebuild the retrieval bank only when the explicit opt-in is enabled."""
    from mine_behaviors import build_templates
    paths = producer_artifact_paths(graphs)
    rows = list(read_jsonl(output / 'behavior_instances.jsonl'))
    graph_rows = list(read_jsonl(output / 'transaction_graphs.jsonl'))
    seen_graphs = {(g['chain_id'], g['tx_hash'].lower()) for g in graph_rows}
    seen = {item['instance_id'] for item in rows}
    added = 0
    for path in paths:
        for graph in read_jsonl(path):
            identity = (graph['chain_id'], graph['tx_hash'].lower())
            if identity not in seen_graphs:
                graph_rows.append(graph)
                seen_graphs.add(identity)
        for item in read_jsonl(path.with_name('producer_instances.jsonl')):
            if item['instance_id'] not in seen:
                rows.append(item)
                seen.add(item['instance_id'])
                added += 1
    templates = build_templates(rows)
    write_jsonl(output / 'behavior_instances.jsonl', rows)
    write_jsonl(output / 'transaction_graphs.jsonl', graph_rows)
    write_jsonl(output / 'behavior_templates.jsonl', templates)
    write_json(output / 'producer_template_inclusion.json', {'added_instances': added, 'templates': len(templates)})


def run_process(label, arguments, state):
    print(f"[{label}] {' '.join(str(item) for item in arguments)}", flush=True)
    started = time.monotonic()
    completed = subprocess.run(list(map(str, arguments)), cwd=PROJECT)
    elapsed = round(time.monotonic() - started, 3)
    state["stages"].append({"stage": label, "elapsed_seconds": elapsed, "exit_code": completed.returncode})
    write_json(state["path"], {key: value for key, value in state.items() if key != "path"})
    if completed.returncode:
        raise SystemExit(completed.returncode)


def run_python(label, arguments, state):
    run_process(label, [sys.executable, *arguments], state)


def record_skipped(label, state):
    print(f"[{label}] cached stage outputs are complete; skipping", flush=True)
    state["stages"].append({"stage": label, "status": "cached", "elapsed_seconds": 0.0, "exit_code": 0})
    write_json(state["path"], {key: value for key, value in state.items() if key != "path"})


def load_json(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError, TypeError):
        return {}


def files_exist(output, names):
    return all((output / name).is_file() for name in names)


def mining_complete(output):
    summary = load_json(output / "mining_summary.json")
    return (
        files_exist(output, ("behavior_instances.jsonl", "transaction_graphs.jsonl", "behavior_templates.jsonl", "mining_failures.jsonl"))
        and summary.get("analyzer_version") == ANALYZER_VERSION
        and summary.get("input_transactions", 0) > 0
        and summary.get("successful_transactions") == summary.get("input_transactions")
        and summary.get("failed_transactions") == 0
        and summary.get("analysis_errors") == 0
    )


def behavior_summaries_complete(output, mode):
    summary = load_json(output / "behavior_summary_summary.json")
    return (
        files_exist(output, ("behavior_summaries.jsonl", "behavior_summary_failures.jsonl"))
        and summary.get("summary_version") == SUMMARY_VERSION
        and summary.get("mode") == mode
        and summary.get("failures") == 0
        and summary.get("templates", 0) > 0
        and summary.get("summaries") == summary.get("templates")
    )


def expected_behaviors_complete(output, mode):
    summary = load_json(output / "expected_behavior_summary.json")
    return (
        files_exist(output, ("expected_behaviors.jsonl", "expected_behavior_failures.jsonl", "expected_behavior_exclusions.jsonl"))
        and summary.get("extractor_version") == EXTRACTOR_VERSION
        and summary.get("mode") == mode
        and summary.get("failures") == 0
        and summary.get("input_tasks", 0) > 0
        and summary.get("frozen_expected_behaviors", 0) > 0
        and summary.get("frozen_expected_behaviors", 0) + summary.get("excluded_no_specification", 0) == summary.get("input_tasks")
    )


def planner_inputs_complete(output):
    summary = load_json(output / "planner_input_summary.json")
    return (
        files_exist(output, ("planner_input_index.jsonl", "planner_input_failures.jsonl"))
        and summary.get("failures") == 0
        and summary.get("expected_behaviors", 0) > 0
        and summary.get("planner_inputs") == summary.get("expected_behaviors")
    )


def retrieval_complete(output, policy, embedding_name):
    summary = load_json(output / "retrieval_summary.json")
    return (
        (output / "retrievals.jsonl").is_file()
        and summary.get("tasks", 0) > 0
        and summary.get("retriever_version") == RETRIEVER_VERSION
        and summary.get("retrieval_policy") == policy
        and summary.get("embedding") == embedding_name
    )



def git_identity():
    import subprocess
    root = PROJECT
    def git(*args):
        return subprocess.run(["git", "-C", str(root), *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout
    try:
        commit = git("rev-parse", "HEAD").decode().strip()
        changes = git("diff", "--binary", "HEAD")
        dirty = bool(git("status", "--porcelain", "--untracked-files=normal"))
        untracked = git("ls-files", "--others", "--exclude-standard", "-z", "--", "Code/Src").split(b"\0")
        digest = hashlib.sha256()
        source_untracked = False
        for name in sorted(filter(None, untracked)):
            path = root / os.fsdecode(name)
            if path.is_file():
                source_untracked = True
                digest.update(name + b"\0")
                digest.update(path.read_bytes())
        return {"commit": commit, "diff_sha256": hashlib.sha256(changes).hexdigest() if dirty else None, "untracked_source_sha256": digest.hexdigest() if source_untracked else None, "untracked_scope": "Code/Src"}
    except (OSError, subprocess.CalledProcessError):
        return {"commit": None, "diff_sha256": None, "untracked_source_sha256": None, "untracked_scope": "Code/Src"}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--input", type=Path, default=INPUT)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--source-limit", type=int, default=0, help="0 uses every analysis-ready Source transaction")
    parser.add_argument("--target-limit", type=int, default=0, help="0 uses every Target task")
    parser.add_argument("--include-incomplete", action="store_true")
    parser.add_argument("--strict-mining", action="store_true")
    parser.add_argument("--top-k", type=int, default=50)
    parser.add_argument("--top-m", type=int, default=3)
    parser.add_argument("--method-mode", choices=("deterministic", "llm"), default="deterministic")
    parser.add_argument("--llm-workers", type=int, default=1)
    parser.add_argument("--mining-workers", type=int, default=2, help="historical mining processes (1 runs serially)")
    parser.add_argument("--embedding-mode", choices=("deterministic", "api"), default="deterministic")
    parser.add_argument("--retrieval-policy", choices=RETRIEVAL_POLICIES, default="constraint_aware")
    parser.add_argument("--setup-slice", choices=SLICE_MODES, default="recursive")
    parser.add_argument("--setup-depth", type=int, default=5)
    parser.add_argument("--writer-index-dir", type=Path)
    parser.add_argument("--producer-graphs", type=Path)
    parser.add_argument("--include-producer-templates", action="store_true")
    parser.add_argument("--knowledge-mode", choices=KNOWLEDGE_MODES, default="historical")
    parser.add_argument("--condition-label", default="full")
    parser.add_argument("--shared-cache", type=Path, help="cache root shared safely across isolated experiment outputs")
    parser.add_argument("--expected-cache", type=Path, help="shared ExpectedBehavior LLM cache")
    parser.add_argument("--embedding-cache", type=Path, help="embedding cache shared across independent runs")
    parser.add_argument("--source-library", type=Path, help="reuse an existing mined and summarized Source library")
    parser.add_argument("--env-file", type=Path, default=PROJECT / ".env")
    parser.add_argument("--fork-config", type=Path, help="D7 per-project fork records passed to stage IV.c")
    parser.add_argument("--fork-rpc-env", default="BEHAVIOR_FORK_RPC_URL", help="name of the environment variable holding the fork RPC URL")
    parser.add_argument("--strict-execution", action="store_true")
    parser.add_argument("--stop-after-retrieval", action="store_true", help="finish after stage II.c without test synthesis or execution")
    parser.add_argument("--resume-stages", action="store_true", help="reuse complete stage outputs when the dataset and condition match")
    parser.add_argument("--formal", action="store_true", help="enforce formal-run safeguards")
    parser.add_argument("--allow-code-change-resume", action="store_true", help="retain stage cache after a reviewed runtime-only fix")
    parser.add_argument("--no-resume", action="store_true", help="ignore behavior-mining caches")
    parser.add_argument("--codegen-backend", choices=("direct", "agent"), default="agent")
    parser.add_argument("--agent-timeout-seconds", type=int, default=1800)
    parser.add_argument("--agent-workers", type=int, default=1)
    parser.add_argument("--max-repairs", "--max-setup-repairs", dest="max_repairs", type=int, default=3)
    parser.add_argument("--max-planner-chars", type=int, default=DEFAULT_MAX_PLANNER_CHARS)
    parser.add_argument("--max-history-chars", type=int, default=DEFAULT_MAX_HISTORY_CHARS)
    parser.add_argument("--max-adapter-source-chars", type=int, default=DEFAULT_MAX_SOURCE_CHARS)
    parser.add_argument("--max-repair-source-chars", type=int, default=LEGACY_MAX_SOURCE_CHARS)
    args = parser.parse_args()
    if args.formal and (args.allow_code_change_resume or os.getenv("BEHAVIOR_SKIP_VALIDATION") == "1"):
        parser.error("formal runs forbid code-change resume and validation skipping")
    if min(args.agent_timeout_seconds, args.agent_workers) <= 0 or args.max_repairs < 0:
        parser.error("agent limits/workers must be positive and repair counts nonnegative")
    if min(args.max_planner_chars, args.max_history_chars, args.max_adapter_source_chars, args.max_repair_source_chars) < 0:
        parser.error("context character limits cannot be negative")
    # Stage subprocesses run with v2/ as cwd; preserve the caller's relative paths.
    for name in ("dataset", "input", "output", "env_file", "fork_config", "shared_cache", "embedding_cache", "source_library"):
        value = getattr(args, name)
        if value is not None:
            setattr(args, name, value.resolve())
    if args.setup_depth < 1:
        parser.error("invalid setup derivation depth")
    if args.include_producer_templates and not args.producer_graphs:
        parser.error('--include-producer-templates requires --producer-graphs')
    for name in ('writer_index_dir', 'producer_graphs'):
        value = getattr(args, name)
        if value is not None:
            setattr(args, name, value.resolve())
    if args.llm_workers <= 0:
        parser.error("llm-workers must be positive")
    if args.mining_workers <= 0:
        parser.error("mining-workers must be positive")
    if args.knowledge_mode == "target_only" and args.retrieval_policy != "disabled":
        parser.error("target_only knowledge mode requires --retrieval-policy disabled")
    if args.retrieval_policy == "disabled" and args.knowledge_mode != "target_only":
        parser.error("disabled retrieval is reserved for the target_only baseline")
    llm_config = None
    embedding_config = None
    try:
        if args.method_mode == "llm":
            llm_config = LLMConfig.from_environment(args.env_file)
        if args.embedding_mode == "api" and args.retrieval_policy not in ("disabled", "random"):
            embedding_config = EmbeddingConfig.from_environment(args.env_file)
    except ValueError as error:
        parser.error(str(error))
    if args.method_mode == "llm" and not shutil.which("forge"):
        parser.error("LLM mode requires forge on PATH")

    config_path = args.input / "pipeline_config.json"
    config = json.loads(config_path.read_text())
    metadata = (args.input / config["metadata_dir"]).resolve() if config.get("metadata_dir") else args.dataset
    os.environ.pop('BEHAVIOR_RAW_HISTORY_CONFIG', None)
    if args.condition_label == 'raw_history':
        if args.knowledge_mode != 'target_only' or args.retrieval_policy != 'disabled' or args.codegen_backend != 'agent':
            parser.error('raw_history requires target_only planning, disabled retrieval and agent codegen')
        split = json.loads((metadata / 'split.json').read_text())
        projects = split['source']
        if any(not isinstance(name, str) or Path(name).name != name or name.startswith('.') for name in projects):
            parser.error('invalid Source project identifier')
        selection = args.dataset / 'source_selection' / 'frozen_sources.json'
        records = json.loads(selection.read_text()).get('sources', []) if selection.is_file() else []
        lookup = {record['project_id']: record for record in records}
        protocols = [{'project_id': name, 'name': lookup.get(name, {}).get('project_name', name),
                      'category': lookup.get(name, {}).get('category'),
                      'address': lookup.get(name, {}).get('primary_contract')} for name in projects]
        refs = set()
        for name in projects:
            tx_file = args.dataset / 'source' / name / 'transactions.jsonl'
            if tx_file.is_file():
                for tx in read_jsonl(tx_file):
                    refs.update(ref for ref in tx.get('code_versions', {}).values()
                                if ref.startswith(('shared_materials/', 'source/' + name + '/')))
        materials = []
        for ref in sorted(refs):
            path = (args.dataset / ref).resolve()
            allowed_root = (args.dataset / ('shared_materials' if ref.startswith('shared_materials/') else 'source')).resolve()
            if path.is_relative_to(allowed_root) and path.is_dir():
                materials.append(str(path))
        os.environ['BEHAVIOR_RAW_HISTORY_CONFIG'] = json.dumps({'source_root': str(args.dataset / 'source'),
                                                          'projects': projects, 'protocols': protocols, 'materials': materials})
    if config.get("metadata_dir") and (PROJECT / config["dataset"]).resolve() != args.dataset:
        parser.error("prepared inputs refer to a different dataset")
    validation_path = metadata / "VALIDATION.json"
    if not validation_path.is_file() or not json.loads(validation_path.read_text()).get("valid_structure"):
        parser.error("dataset/VALIDATION.json is missing or invalid; run use_existing_dataset.sh first")
    if json.loads(validation_path.read_text()).get("formal_pipeline_ready") is False:
        parser.error("Source artifacts alone are not a complete dataset; import validated Target tasks before running the full pipeline")
    manifest = metadata / "MANIFEST.sha256"
    current_manifest_hash = hashlib.sha256(manifest.read_bytes()).hexdigest()
    if current_manifest_hash != config.get("dataset_manifest_sha256"):
        parser.error("downstream inputs do not match the current dataset manifest; run use_existing_dataset.sh again")
    if config.get("metadata_dir"):
        for line in manifest.read_text().splitlines():
            digest, name = line.split("  ", 1)
            if ((name.startswith("source/") and name.endswith("/transactions.jsonl"))
                    or (name.startswith("target/") and name.endswith("/tasks.jsonl"))):
                path = args.dataset / name
                if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                    parser.error(f"prepared inputs are stale: {name}; regenerate the snapshot")

    condition = {
        "label": args.condition_label,
        "method_mode": args.method_mode,
        "embedding_mode": args.embedding_mode,
        "retrieval_policy": args.retrieval_policy,
        "setup_slice": args.setup_slice,
        "knowledge_mode": args.knowledge_mode,
        "source_limit": args.source_limit,
        "target_limit": args.target_limit,
        "top_k": args.top_k,
        "top_m": args.top_m,
        "setup_depth": args.setup_depth,
    }
    code_hash = hashlib.sha256()
    for path in sorted(Path(__file__).parent.glob('*.py')):
        code_hash.update(path.name.encode() + b'\0' + path.read_bytes())
    for path in sorted((Path(__file__).parent / 'schemas').glob('*.json')):
        code_hash.update(path.name.encode() + b'\0' + path.read_bytes())
    condition.update({'code_sha256': code_hash.hexdigest(),
                      'llm_model': llm_config.model if llm_config else None,
                      'embedding_model': embedding_config.model if embedding_config else None})
    if args.source_library:
        names = ('behavior_instances.jsonl', 'transaction_graphs.jsonl', 'behavior_templates.jsonl',
                 'mining_failures.jsonl', 'mining_errors.jsonl', 'mining_summary.json',
                 'behavior_summaries.jsonl', 'behavior_summary_failures.jsonl', 'behavior_summary_summary.json')
        summary_dir = args.source_library / 'summaries' / (llm_config.model.replace('/', '_') if llm_config else 'deterministic')
        if args.include_producer_templates:
            parser.error('precomputed Source summaries cannot be combined with producer templates')
        if any(not (args.source_library / name).is_file() for name in names[:6]) or not behavior_summaries_complete(summary_dir, args.method_mode):
            parser.error('Source library is incomplete')
        manifest_path = summary_dir / 'source_manifest.json'
        if not manifest_path.is_file():
            parser.error('Source summary manifest is missing')
        manifest = json.loads(manifest_path.read_text())
        for key, filename in (('templates_sha256', names[2]), ('instances_sha256', names[0])):
            if manifest.get(key) != hashlib.sha256((args.source_library / filename).read_bytes()).hexdigest():
                parser.error('Source summary does not match the Source library')
        if llm_config and (manifest.get('model'), manifest.get('api_model'), manifest.get('reasoning_effort')) != (llm_config.model, llm_config.api_model, llm_config.reasoning_effort):
            parser.error('Source summary model configuration does not match')
        condition['source_library'] = str(args.source_library)
    if args.writer_index_dir:
        condition['writer_index_dir'] = str(args.writer_index_dir)
    if args.include_producer_templates:
        try:
            paths = producer_artifact_paths(args.producer_graphs)
            digests = [hashlib.sha256(path.with_name('producer_instances.jsonl').read_bytes()).hexdigest() for path in paths]
        except (OSError, ValueError) as error:
            parser.error(str(error))
        condition.update({'include_producer_templates': True, 'producer_instance_sha256': digests,
                          'producer_material_roots': [str(path.parent.resolve()) for path in paths]})
    if args.codegen_backend == "agent":
        condition.update({"codegen_backend": "agent",
                          "agent_timeout_seconds": args.agent_timeout_seconds,
                          "max_repairs": args.max_repairs})
    if args.codegen_backend == "agent" and not args.resume_stages and (args.output / "agent_runs").exists():
        parser.error("agent run records already exist; use a new output directory or --resume-stages")
    args.output.mkdir(parents=True, exist_ok=True)
    namespace = hashlib.sha256(json.dumps(condition, sort_keys=True).encode()).hexdigest()
    cache_root = (args.shared_cache or (args.output / "cache")).resolve() / namespace
    cache_root.mkdir(parents=True, exist_ok=True)
    if args.source_library and (args.source_library / 'cache' / 'embeddings').is_dir():
        for cached in (args.source_library / 'cache' / 'embeddings').rglob('*'):
            if cached.is_file():
                destination = cache_root / 'embeddings' / cached.relative_to(args.source_library / 'cache' / 'embeddings')
                destination.parent.mkdir(parents=True, exist_ok=True)
                if not destination.exists():
                    shutil.copy2(cached, destination)
    previous_condition = load_json(args.output / "EXPERIMENT_CONDITION.json")
    previous_run = load_json(args.output / "PIPELINE_RUN.json")
    current_code_hash = condition['code_sha256']
    if args.allow_code_change_resume and previous_condition:
        old_other = {k: v for k, v in previous_condition.items() if k != 'code_sha256'}
        new_other = {k: v for k, v in condition.items() if k != 'code_sha256'}
        if old_other == new_other:
            condition['code_sha256'] = previous_condition['code_sha256']
            namespace = hashlib.sha256(json.dumps(condition, sort_keys=True).encode()).hexdigest()
            cache_root = (args.shared_cache or (args.output / 'cache')).resolve() / namespace
            cache_root.mkdir(parents=True, exist_ok=True)
    resume_stages = bool(
        args.resume_stages
        and previous_condition == condition
        and previous_run.get("dataset_manifest_sha256") == current_manifest_hash
        and previous_run.get("analyzer_version") == ANALYZER_VERSION
    )
    if args.codegen_backend == "agent" and (args.output / "agent_runs").exists() and not resume_stages:
        parser.error("existing agent records do not match this run; choose a new output directory")
    if args.resume_stages and not resume_stages:
        print("Stage resume metadata does not match the current dataset/condition; rebuilding stage outputs", flush=True)
    if not resume_stages:
        reset_generated_outputs(args.output)
    write_json(args.output / "EXPERIMENT_CONDITION.json", condition)
    state = {
        "path": args.output / "PIPELINE_RUN.json",
        "status": "running",
        "analyzer_version": ANALYZER_VERSION,
        "dataset_manifest_sha256": current_manifest_hash,
        "source_limit": args.source_limit,
        "target_limit": args.target_limit,
        "method_mode": args.method_mode,
        "embedding_mode": args.embedding_mode,
        "context_limits": {"max_planner_chars": args.max_planner_chars, "max_history_chars": args.max_history_chars,
                           "max_adapter_source_chars": args.max_adapter_source_chars, "max_repair_source_chars": args.max_repair_source_chars},
        "llm_model": llm_config.model if llm_config else None,
        "llm_api_model": llm_config.api_model if llm_config else None,
        "embedding_model": embedding_config.model if embedding_config else None,
        "git": git_identity(),
        "condition": condition,
        "current_code_sha256": current_code_hash,
        "stages": [],
    }
    atomic_directory_marker(args.output, "running", {"source_limit": args.source_limit, "target_limit": args.target_limit})
    write_json(state["path"], {key: value for key, value in state.items() if key != "path"})
    scripts = Path(__file__).resolve().parent
    fork_pool = None
    try:
        mining = [scripts / "mine_behaviors.py", "--dataset", args.dataset, "--input", args.input / "historical_behavior_mining.jsonl", "--output", args.output, "--limit", args.source_limit, "--cache-dir", cache_root / "mining", "--workers", args.mining_workers]
        if not args.no_resume:
            mining.append("--resume")
        if args.include_incomplete:
            mining.append("--include-incomplete")
        if args.strict_mining:
            mining.append("--strict")
        if args.knowledge_mode == 'target_only':
            for name in ('behavior_instances.jsonl', 'transaction_graphs.jsonl', 'behavior_templates.jsonl',
                         'mining_failures.jsonl', 'mining_errors.jsonl', 'behavior_summaries.jsonl',
                         'behavior_summary_failures.jsonl'):
                write_jsonl(args.output / name, [])
            write_json(args.output / 'mining_summary.json', {'analyzer_version': ANALYZER_VERSION, 'skipped': 'target_only'})
            write_json(args.output / 'behavior_summary_summary.json', {'summary_version': SUMMARY_VERSION, 'skipped': 'target_only'})
            mining_refreshed = summaries_refreshed = False
        elif args.source_library:
            for name in names[:6]:
                dest = args.output / name
                if dest.exists():
                    dest.unlink()
                os.link(args.source_library / name, dest)
            for name in names[6:]:
                dest = args.output / name
                if dest.exists():
                    dest.unlink()
                os.link(summary_dir / name, dest)
            mining_refreshed = False
            record_skipped("I.a historical behavior mining (reused Source library)", state)
        elif resume_stages and mining_complete(args.output):
            mining_refreshed = False
            record_skipped("I.a historical behavior mining", state)
        else:
            mining_refreshed = True
            run_python("I.a historical behavior mining", mining, state)
        if args.include_producer_templates and args.knowledge_mode != 'target_only':
            include_producer_templates(args.output, args.producer_graphs)
            mining_refreshed = True
        if args.knowledge_mode == 'target_only':
            pass
        elif args.source_library:
            summaries_refreshed = False
            record_skipped("I.b Source behavior summary derivation (reused Source library)", state)
        elif resume_stages and not mining_refreshed and behavior_summaries_complete(args.output, args.method_mode):
            summaries_refreshed = False
            record_skipped("I.b Source behavior summary derivation", state)
        else:
            summaries_refreshed = True
            run_python("I.b Source behavior summary derivation", [scripts / "semanticize_templates.py", "--templates", args.output / "behavior_templates.jsonl", "--instances", args.output / "behavior_instances.jsonl", "--output", args.output, "--mode", args.method_mode, "--workers", args.llm_workers, "--env-file", args.env_file, "--llm-cache", cache_root / "llm"], state)
        if resume_stages and expected_behaviors_complete(args.output, args.method_mode):
            expected_refreshed = False
            record_skipped("II.a target ExpectedBehavior extraction", state)
        else:
            expected_refreshed = True
            run_python("II.a target ExpectedBehavior extraction", [scripts / "extract_expected.py", "--dataset", args.dataset, "--input", args.input / "expected_behavior_tasks.jsonl", "--output", args.output, "--limit", args.target_limit, "--mode", args.method_mode, "--workers", args.llm_workers, "--env-file", args.env_file, "--llm-cache", args.expected_cache or cache_root / "llm"], state)
        if resume_stages and not expected_refreshed and planner_inputs_complete(args.output):
            record_skipped("II.b focal-body-redacted planner inputs", state)
        else:
            run_python("II.b focal-body-redacted planner inputs", [scripts / "prepare_planner_inputs.py", "--dataset", args.dataset, "--expected", args.output / "expected_behaviors.jsonl", "--output", args.output], state)
        embedding_name = ('disabled' if args.retrieval_policy in ('disabled', 'random') else
                          f"api:{embedding_config.model}" if embedding_config else "deterministic semantic hashing")
        if resume_stages and not expected_refreshed and not summaries_refreshed and retrieval_complete(args.output, args.retrieval_policy, embedding_name):
            record_skipped("II.c behavior retrieval", state)
        else:
            run_python("II.c behavior retrieval", [scripts / "retrieve_behaviors.py", "--expected", args.output / "expected_behaviors.jsonl", "--templates", args.output / "behavior_templates.jsonl", "--summaries", args.output / "behavior_summaries.jsonl", "--output", args.output, "--top-k", args.top_k, "--top-m", args.top_m, "--embedding-mode", args.embedding_mode, "--retrieval-policy", args.retrieval_policy, "--embedding-cache", args.embedding_cache or cache_root, "--env-file", args.env_file], state)
        if args.stop_after_retrieval:
            state["status"] = "retrieval_complete"
            state["elapsed_seconds"] = round(sum(item.get("elapsed_seconds", 0) for item in state["stages"]), 3)
            write_json(state["path"], {key: value for key, value in state.items() if key != "path"})
            atomic_directory_marker(args.output, "complete", {"stopped_after": "II.c behavior retrieval", "elapsed_seconds": state["elapsed_seconds"]})
            print(f"Retrieval pipeline complete in {state['elapsed_seconds']:.1f}s; see {args.output}", flush=True)
            return
        recovery = [scripts / "recover_setups.py", "--retrievals", args.output / "retrievals.jsonl", "--templates", args.output / "behavior_templates.jsonl", "--instances", args.output / "behavior_instances.jsonl", "--graphs", args.output / "transaction_graphs.jsonl", "--output", args.output, "--dataset", args.dataset, "--depth-limit", args.setup_depth, "--slice-mode", args.setup_slice]
        if args.writer_index_dir:
            recovery += ['--writer-index-dir', args.writer_index_dir]
        if args.include_producer_templates:
            for path in producer_artifact_paths(args.producer_graphs):
                recovery += ['--material-root', path.parent]
        run_python("III behavior setup derivation", recovery, state)
        synthesis = [scripts / "synthesize_tests.py", "--dataset", args.dataset, "--expected", args.output / "expected_behaviors.jsonl", "--retrievals", args.output / "retrievals.jsonl", "--realizations", args.output / "setup_realizations.jsonl", "--planner-inputs", args.output / "planner_input_index.jsonl", "--output", args.output, "--mode", args.method_mode, "--knowledge-mode", args.knowledge_mode, "--workers", args.llm_workers, "--env-file", args.env_file, "--llm-cache", cache_root / "llm", "--max-planner-chars", args.max_planner_chars, "--max-history-chars", args.max_history_chars]
        if args.condition_label == 'no_planning':
            synthesis.append('--no-planning')
        run_python("IV.a TestPlan synthesis", synthesis, state)
        if args.codegen_backend == "agent" and args.fork_config and not os.getenv("BEHAVIOR_AGENT_LOCAL_FORKS"):
            from agent_codegen import ForkPool
            from llm_client import load_env_file
            from materialize_foundry_projects import fork_rpc_url, load_fork_config
            load_env_file(args.env_file)
            fork_pool = ForkPool()
            forks = load_fork_config(args.fork_config)
            active_projects = {row.get("project_id") for row in read_jsonl(args.output / "test_plans.jsonl")}
            local = {project: fork_pool.get(project, fork, fork_rpc_url(fork, args.fork_rpc_env, required=True)) for project, fork in forks.items() if project in active_projects}
            os.environ["BEHAVIOR_AGENT_LOCAL_FORKS"] = json.dumps(local)
        materialize = [scripts / "materialize_foundry_projects.py", "--dataset", args.dataset, "--output", args.output, "--plans", args.output / "test_plans.jsonl", "--expected", args.output / "expected_behaviors.jsonl", "--planner-inputs", args.output / "planner_input_index.jsonl", "--mode", "llm" if args.method_mode == "llm" else "scaffold", "--env-file", args.env_file, "--llm-cache", cache_root / "llm", "--workers", args.llm_workers]
        materialize += ["--codegen-backend", args.codegen_backend,
                        "--agent-timeout-seconds", args.agent_timeout_seconds, "--agent-workers", args.agent_workers,
                        "--fork-rpc-env", args.fork_rpc_env,
                        "--max-source-chars", args.max_adapter_source_chars]
        if args.fork_config:
            materialize += ["--fork-config", args.fork_config]
        run_python("IV.c isolated Target Foundry projects", materialize, state)
        execute = [scripts / "execute_foundry_tasks.py", "--output", args.output, "--task-index", args.output / "foundry_task_index.jsonl", "--plans", args.output / "test_plans.jsonl", "--planner-inputs", args.output / "planner_input_index.jsonl", "--repair-mode", "llm" if args.method_mode == "llm" else "none", "--env-file", args.env_file, "--llm-cache", cache_root / "llm", "--workers", args.llm_workers, "--fork-rpc-env", args.fork_rpc_env]
        execute += ["--codegen-backend", args.codegen_backend,
                    "--agent-timeout-seconds", args.agent_timeout_seconds, "--agent-workers", args.agent_workers,
                    "--max-repairs", args.max_repairs, "--max-repair-source-chars", args.max_repair_source_chars]
        run_python("IV.d execution and repair", execute, state)
        if os.getenv("BEHAVIOR_SKIP_VALIDATION") == "1":
            # Consistency validation loads whole datasets (several GB); skipped during time-boxed runs.
            write_json(args.output / "PIPELINE_VALIDATION.json", {"skipped": True, "execution_ready": True})
        else:
            run_python("validation", [scripts / "validate_pipeline.py", "--dataset", args.dataset, "--split", metadata / "split.json", "--input", args.input, "--output", args.output], state)
        run_python("summary", [scripts / "summarize_pipeline.py", "--output", args.output], state)
    except BaseException:
        state["status"] = "failed"
        write_json(state["path"], {key: value for key, value in state.items() if key != "path"})
        atomic_directory_marker(args.output, "failed", {"completed_stages": len(state["stages"])})
        raise
    finally:
        if fork_pool:
            fork_pool.close()
            os.environ.pop("BEHAVIOR_AGENT_LOCAL_FORKS", None)
    if args.strict_execution and not json.loads((args.output / "PIPELINE_VALIDATION.json").read_text()).get("execution_ready"):
        state["status"] = "incomplete"
        state["elapsed_seconds"] = round(sum(item.get("elapsed_seconds", 0) for item in state["stages"]), 3)
        write_json(state["path"], {key: value for key, value in state.items() if key != "path"})
        atomic_directory_marker(args.output, "incomplete", {"reason": "one or more tasks lack a terminal execution observation"})
        print(f"Downstream artifacts are valid but execution is incomplete; see {args.output / 'PIPELINE_SUMMARY.md'}", flush=True)
        raise SystemExit(1)
    state["status"] = "complete"
    state["elapsed_seconds"] = round(sum(item.get("elapsed_seconds", 0) for item in state["stages"]), 3)
    write_json(state["path"], {key: value for key, value in state.items() if key != "path"})
    atomic_directory_marker(args.output, "complete", {"elapsed_seconds": state["elapsed_seconds"]})
    print(f"Downstream pipeline complete in {state['elapsed_seconds']:.1f}s; see {args.output}", flush=True)


if __name__ == "__main__":
    main()
