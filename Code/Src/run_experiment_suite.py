#!/usr/bin/env python3
"""Run selected experiment conditions project by project, with per-task resume."""
from __future__ import annotations

import argparse
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path

from common import PROJECT, read_jsonl, write_json, write_jsonl, selector
from llm_client import LLMConfig, MODEL_PROFILES, restrict_experiment_credentials
CONDITIONS = {
    "full": {
        "retrieval_policy": "constraint_aware",
        "setup_slice": "recursive",
        "knowledge_mode": "historical",
    },
    "target_only": {
        "retrieval_policy": "disabled",
        "setup_slice": "recursive",
        "knowledge_mode": "target_only",
    },
    "raw_history": {
        "retrieval_policy": "disabled",
        "setup_slice": "recursive",
        "knowledge_mode": "target_only",
    },
    "no_retrieval": {
        "retrieval_policy": "random",
        "setup_slice": "recursive",
        "knowledge_mode": "historical",
    },
    "no_derivation": {
        "retrieval_policy": "constraint_aware",
        "setup_slice": "no_derivation",
        "knowledge_mode": "historical",
    },
    "no_planning": {
        "retrieval_policy": "constraint_aware",
        "setup_slice": "recursive",
        "knowledge_mode": "historical",
    },
    "embedding_only": {
        "retrieval_policy": "embedding_only",
        "setup_slice": "recursive",
        "knowledge_mode": "historical",
    },
    "no_setup_slicing": {
        "retrieval_policy": "constraint_aware",
        "setup_slice": "focal_only",
        "knowledge_mode": "historical",
    },
}


def prepare_input(source, destination, row, target_only=False):
    config = json.loads((source / 'pipeline_config.json').read_text())
    if config.get('metadata_dir'):
        config['metadata_dir'] = str((source / config['metadata_dir']).resolve())
    destination.mkdir(parents=True, exist_ok=True)
    (destination / 'pipeline_config.json').write_text(json.dumps(config, indent=2) + '\n')
    if target_only:
        (destination / 'historical_behavior_mining.jsonl').write_text('')
    else:
        shutil.copyfile(source / 'historical_behavior_mining.jsonl', destination / 'historical_behavior_mining.jsonl')
    write_jsonl(destination / 'expected_behavior_tasks.jsonl', [row])


def select_rows(project, rows, task_keys=None):
    target = f"{project['benchmark']}_{project['project']}"
    by_key = {(row['contract'] + '|' + row['function_signature']): row for row in rows if row['project_id'] == target}
    for row in rows:
        if row['project_id'] == target:
            by_key.setdefault(row['contract'].rsplit(':', 1)[-1] + '|' + row['function_signature'], row)
    keys = project['tasks'] if task_keys is None else task_keys
    return [by_key[key] for key in keys if key in by_key], [key for key in keys if key not in by_key]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--tasks-csv', type=Path, required=True)
    p.add_argument('--ablation-seed', type=int, default=20261123)
    p.add_argument('--projects', help='comma-separated project IDs (benchmark_project)')
    p.add_argument('--input', type=Path, required=True)
    p.add_argument('--dataset', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--conditions', default='full,target_only,raw_history,no_retrieval,no_derivation,no_planning,ityfuzz')
    p.add_argument('--workers', type=int, default=2)
    p.add_argument('--fork-config', type=Path)
    p.add_argument('--source-library', type=Path)
    p.add_argument('--writer-index-dir', type=Path)
    p.add_argument('--top-k', type=int, default=50)
    p.add_argument('--env-file', type=Path, default=PROJECT / '.env')
    p.add_argument('--model', choices=tuple(MODEL_PROFILES), default='deepseek-v4-flash')
    p.add_argument('--agent-timeout-seconds', type=int, default=1800)
    p.add_argument('--max-repairs', type=int, default=3)
    p.add_argument('--ityfuzz-seeds', default='1,2,3', help='three comma-separated random seeds')
    p.add_argument('--dry-run', action='store_true')
    p.add_argument('--resume-version', help='continue a reviewed previous run after runtime-only fixes')
    args = p.parse_args()
    if not args.dry_run and (args.resume_version or os.getenv('BEHAVIOR_SKIP_VALIDATION') == '1'):
        p.error('formal runs forbid code-change resume and validation skipping')
    labels = args.conditions.split(',')
    os.environ['BEHAVIOR_EXPERIMENT_MODEL'] = args.model
    if not args.dry_run:
        restrict_experiment_credentials(args.env_file)
    if args.model != 'deepseek-v4-flash' and any(label in ('no_retrieval', 'no_derivation', 'no_planning', 'embedding_only') for label in labels):
        p.error('ablation conditions use deepseek-v4-flash only')
    try:
        seeds = [int(value) for value in args.ityfuzz_seeds.split(',')]
    except ValueError:
        p.error('ItyFuzz seeds must be integers')
    if len(seeds) != 3 or len(set(seeds)) != 3 or any(seed < 0 or seed >= 2**64 for seed in seeds):
        p.error('provide three distinct unsigned 64-bit ItyFuzz seeds')
    if not 1 <= args.workers <= 4 or any(label not in CONDITIONS and label != 'ityfuzz' for label in labels):
        p.error('invalid worker count or unsupported condition')
    source, dataset, output = args.input.resolve(), args.dataset.resolve(), args.output.resolve()
    if output.is_relative_to(dataset) or output.is_relative_to(source):
        p.error('output must be outside dataset and prepared input')
    model_config = LLMConfig.from_environment(args.env_file) if not args.dry_run and any(label != 'ityfuzz' for label in labels) else None
    model = model_config.model if model_config else (args.model if args.dry_run else 'ityfuzz')
    digest = hashlib.sha256()
    for file in sorted(list(Path(__file__).parent.glob('*.py')) + list((Path(__file__).parent / 'schemas').glob('*.json'))):
        digest.update(file.name.encode() + b'\0' + file.read_bytes())
    model_identity = (model, model_config.api_model, model_config.api_mode, model_config.reasoning_effort) if model_config else (model,)
    version = hashlib.sha256((digest.hexdigest() + '\0' + json.dumps(model_identity)).encode()).hexdigest()[:16]
    if args.resume_version:
        if len(args.resume_version) != 16 or any(c not in '0123456789abcdef' for c in args.resume_version):
            p.error('invalid resume version')
        version = args.resume_version
    root = output / version
    with args.tasks_csv.open(newline='', encoding='utf-8') as stream:
        task_rows = list(csv.DictReader(stream))
    projects = [dict(benchmark=b, project=p) for b, p in dict.fromkeys((row['benchmark'], row['project']) for row in task_rows)]
    all_keys = [(f"{row['benchmark']}_{row['project']}", row['contract'] + '|' + row['signature']) for row in task_rows]
    if len(set(all_keys)) != len(all_keys) or len(all_keys) < 200:
        p.error('tasks CSV must contain at least 200 distinct tasks')
    sample = sorted(random.Random(args.ablation_seed).sample(all_keys, 200))
    selected_projects = {item.strip() for item in args.projects.split(',') if item.strip()} if args.projects else None
    targets = list(read_jsonl(source / 'expected_behavior_tasks.jsonl'))
    root.mkdir(parents=True, exist_ok=True)
    sample_path = root / 'ABLATION_SAMPLE.json'
    sample_data = {'seed': args.ablation_seed, 'tasks': [{'project': project, 'key': key} for project, key in sample]}
    if sample_path.exists() and json.loads(sample_path.read_text()) != sample_data:
        p.error('existing ablation sample differs; choose a new output directory')
    if not sample_path.exists():
        write_json(sample_path, sample_data)
    sample_set = set(sample)
    failures = []
    for project in projects:
        project_id = f"{project['benchmark']}_{project['project']}"
        if selected_projects is not None and project_id not in selected_projects:
            continue
        project_keys = [key for name, key in all_keys if name == project_id]
        rows, missing = select_rows(project, targets, project_keys)
        sample_rows, _ = select_rows(project, targets, [key for key in project_keys if (project_id, key) in sample_set])
        sample_task_ids = {row['task_id'] for row in sample_rows}
        if missing:
            failures.append({'project': project_id, 'missing_tasks': missing})
        jobs = [(label, row, run_number) for label in labels if label != 'ityfuzz' for row in rows for run_number in (1, 2, 3)
                if label not in ('no_retrieval', 'no_derivation', 'no_planning', 'embedding_only')
                or row['task_id'] in sample_task_ids]
        if 'ityfuzz' in labels and rows:
            jobs.extend(('ityfuzz', rows[0], seed) for seed in seeds)
        def run(job):
            label, row, number = job
            task_key = 'project' if label == 'ityfuzz' else hashlib.sha256((row['contract'] + '|' + row['function_signature']).encode()).hexdigest()[:16]
            base = root / project_id / label / task_key
            base = base / (f'seed_{number}' if label == 'ityfuzz' else f'run_{number}')
            input_dir, run_dir = base / 'input', base / 'run'
            record = base / 'RUN_RECORD.json'
            if record.is_file() and json.loads(record.read_text()).get('completed'):
                return json.loads(record.read_text())
            if label == 'ityfuzz':
                base.mkdir(parents=True, exist_ok=True)
                attempt = 1
                while (base / f'attempt_{attempt:03d}').exists():
                    attempt += 1
                run_dir = base / f'attempt_{attempt:03d}'
                task_file = base / 'task.json'
                write_json(task_file, row)
                tasks_file = base / 'tasks.json'
                write_json(tasks_file, rows)
                command = [sys.executable, str(Path(__file__).with_name('run_ityfuzz_project.py')), '--dataset', str(dataset), '--project', project_id, '--task', str(task_file), '--tasks', str(tasks_file), '--output', str(run_dir), '--env-file', str(args.env_file.resolve()), '--seed', str(number)]
                if args.fork_config:
                    command += ['--fork-config', str(args.fork_config.resolve())]
                if args.dry_run:
                    command.append('--dry-run')
                started = time.monotonic()
                code = subprocess.run(command, cwd=PROJECT).returncode
                item = json.loads((run_dir / 'ITYFUZZ_RECORD.json').read_text()) if (run_dir / 'ITYFUZZ_RECORD.json').is_file() else {}
                item.update(project=project_id, condition=label, seed=number, task_id=None, completed=bool(not code and item.get('completed')), return_code=code, output=str(run_dir), code_version=version, elapsed_seconds=item.get('elapsed_seconds', round(time.monotonic() - started, 3)))
                write_json(record, item)
                if item.get('completed'):
                    observed = {(a.lower(), b.lower()) for a, b in item.get('covered_calls', [])}
                    for task in rows:
                        name = task['contract'].rsplit(':', 1)[-1]
                        matches = [address for address, contract in item.get('address_contract', {}).items() if contract.rsplit(':', 1)[-1] == name]
                        hit = any((address.lower(), selector(task['function_signature']).removeprefix('0x').lower()) in observed for address in matches)
                        task_key = hashlib.sha256((task['contract'] + '|' + task['function_signature']).encode()).hexdigest()[:16]
                        task_record = {'project': project_id, 'condition': label, 'seed': number, 'task_id': task['task_id'], 'function_signature': task['function_signature'], 'contract': task['contract'], 'completed': True, 'executable': None, 'trace_summary': {'focal_covered': True if hit else None, 'coverage_basis': 'saved ItyFuzz corpus traces; absence is inconclusive'}, 'output': str(run_dir), 'elapsed_seconds': None, 'cost': None}
                        write_json(root / project_id / label / task_key / f'seed_{number}' / 'RUN_RECORD.json', task_record)
                return item
            prepare_input(source, input_dir, row, target_only=label == 'target_only')
            policy = CONDITIONS[label]
            command = [sys.executable, str(Path(__file__).with_name('run_pipeline.py')),
                       '--dataset', str(dataset), '--input', str(input_dir), '--output', str(run_dir),
                       '--condition-label', label, '--method-mode', 'llm', '--embedding-mode', 'api',
                       '--retrieval-policy', policy['retrieval_policy'], '--setup-slice', policy['setup_slice'],
                       '--knowledge-mode', policy['knowledge_mode'], '--codegen-backend', 'agent',
                       '--agent-timeout-seconds', str(args.agent_timeout_seconds),
                       '--max-repairs', str(args.max_repairs), '--mining-workers', '1', '--agent-workers', '1',
                       '--top-k', str(args.top_k),
                       '--embedding-cache', str(output / 'embedding_cache'),
                       '--expected-cache', str(output / 'expected_behavior_cache'),
                       '--env-file', str(args.env_file.resolve())]
            if not args.dry_run:
                command.append('--formal')
            if args.fork_config:
                command += ['--fork-config', str(args.fork_config.resolve())]
            if args.source_library and policy['knowledge_mode'] != 'target_only':
                command += ['--source-library', str(args.source_library.resolve())]
            if args.writer_index_dir and policy['knowledge_mode'] != 'target_only':
                command += ['--writer-index-dir', str(args.writer_index_dir.resolve())]
            if (run_dir / 'PIPELINE_RUN.json').exists():
                command.append('--resume-stages')
                if args.resume_version:
                    command.append('--allow-code-change-resume')
            start = time.monotonic()
            code = 0 if args.dry_run else subprocess.run(command, cwd=PROJECT).returncode
            executions = list(read_jsonl(run_dir / 'execution_results.jsonl')) if (run_dir / 'execution_results.jsonl').is_file() else []
            result = next((x for x in executions if x['task_id'] == row['task_id']), {})
            expected_path = run_dir / 'expected_behaviors.jsonl'
            frozen = next ( (x.get('frozen_hash') for x in read_jsonl(expected_path) if x.get('task_id') == row['task_id']), None) if expected_path.is_file() else None
            plans = list(read_jsonl(run_dir / 'test_plans.jsonl')) if (run_dir / 'test_plans.jsonl').is_file() else []
            task_has_plan = any(x.get('task_id') == row['task_id'] for x in plans)
            exclusions = list(read_jsonl(run_dir / 'expected_behavior_exclusions.jsonl')) if (run_dir / 'expected_behavior_exclusions.jsonl').is_file() else []
            excluded = any(x.get('task_id') == row['task_id'] for x in exclusions)
            usages = []
            for path in (run_dir / 'agent_runs').glob('*/run_*/run.json'):
                usages.append(json.loads(path.read_text()))
            index = list(read_jsonl(run_dir / 'foundry_task_index.jsonl')) if (run_dir / 'foundry_task_index.jsonl').is_file() else []
            entry = next((x for x in index if x.get('task_id') == row['task_id']), {})
            test_path = run_dir / entry['project'] / 'test/Adapter.t.sol' if entry.get('project') else None
            state_path = run_dir / 'PIPELINE_RUN.json'
            state = json.loads(state_path.read_text()) if state_path.is_file() else {}
            log = run_dir / result['log'] if result.get('log') else None
            log_text = log.read_text(errors='replace') if log and log.is_file() else ''
            focal_name = row['function_signature'].split('(')[0]
            focal_contract = row['contract'].rsplit(':', 1)[-1]
            covered = any(focal_contract + '::' + focal_name + '(' in line for line in log_text.splitlines()) if 'Traces:' in log_text else None
            usage_total = {}
            for item in usages:
                for key, value in (item.get('usage') or {}).items():
                    if isinstance(value, (int, float)): usage_total[key] = usage_total.get(key, 0) + value
            agent_costs = [item.get('token_cost') for item in usages]
            agent_cost = (None if not agent_costs or any(x is None for x in agent_costs) else
                          {key: sum(x[key] for x in agent_costs) for key in ('input_cache_hit', 'input_cache_miss', 'output', 'off_peak', 'peak')})
            llm_usage = []
            for usage_path in (run_dir / 'cache').glob('*/llm/USAGE.jsonl'):
                llm_usage.extend(read_jsonl(usage_path))
            diagnostics = []
            for diag_path in (run_dir / 'cache').glob('*/llm/LLM_REQUEST_DIAGNOSTICS.jsonl'):
                diagnostics.extend(read_jsonl(diag_path))
            fatal = any(item.get('http_status') in (401, 402, 403) for item in diagnostics)
            record_data = {'fatal_service_error': fatal, 'project': project_id, 'condition': label, 'run_number': number, 'task_id': row['task_id'],
                           'completed': bool(not code and task_has_plan and result), 'excluded': excluded, 'return_code': code,
                           'elapsed_seconds': round(time.monotonic() - start, 3),
                           'failure_location': result.get('failure_location') or (next((x.get('stage') for x in reversed(state.get('stages', [])) if x.get('exit_code', 0) != 0), None) if code else None), 'status': result.get('status'),
                           'function_signature': row['function_signature'], 'contract': row['contract'],
                           'frozen_hash': frozen,
                           'test_code_path': str(test_path) if test_path and test_path.is_file() else None,
                           'trace_log_path': str(log) if log and log.is_file() else None,
                           'trace_summary': {'focal_covered': covered, 'status': result.get('status'), 'attempt_history': result.get('attempt_history', [])},
                           'focal_branch_coverage': result.get('focal_branch_coverage'),
                           'c3_violation': bool(result.get('audit', {}).get('violations')),
                           'executable': None if excluded else result.get('status') in ('passed', 'oracle_failure') and not result.get('audit', {}).get('violations'),
                           'agent_time_budget_exhausted': any(item.get('time_budget_exhausted', False) for item in usages) if usages else None,
                           'agent_usage': [item.get('usage') for item in usages], 'usage_total': usage_total or None, 'agent_cost_cny': agent_cost, 'llm_usage': llm_usage, 'cost': None,
                           'output': str(run_dir), 'model': model, 'agent_model': model, 'api_model': model_config.api_model if model_config else None, 'returned_models': sorted({x['returned_model'] for x in diagnostics if x.get('returned_model')}), 'git': state.get('git'), 'code_version': version}
            write_json(record, record_data)
            return record_data
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = [pool.submit(run, job) for job in jobs]
            for future in as_completed(futures):
                item = future.result()
                if not args.dry_run and not item['completed']:
                    failures.append(item)
                if item.get('fatal_service_error'):
                    for pending in futures:
                        pending.cancel()
                    break

        write_json(root / 'PROJECT_PROGRESS.json', {'last_project': project_id, 'failures': failures})
        records = [json.loads(path.read_text()) for path in root.glob('*/*/*/RUN_RECORD.json')]
        records.extend(json.loads(path.read_text()) for path in root.glob('*/*/*/seed_*/RUN_RECORD.json'))
        records.extend(json.loads(path.read_text()) for path in root.glob('*/*/*/run_*/RUN_RECORD.json'))
        summary = {}
        hashes = {}
        for item in records:
            if item.get('task_id') and item.get('frozen_hash'):
                hashes.setdefault((item.get('model'), item['project'], item['task_id']), []).append({'condition': item.get('condition'), 'run': item.get('run_number'), 'frozen_hash': item['frozen_hash']})
        write_json(root / 'EXPECTED_CONSISTENCY.json', {'tasks_observed': len(hashes),
                   'missing_hash': [{'model': item.get('model'), 'project': item['project'], 'task_id': item['task_id'],
                                     'condition': item.get('condition'), 'run': item.get('run_number')}
                                    for item in records if item.get('task_id') and not item.get('frozen_hash') and not item.get('excluded')],
                   'consistent': sum(len({value['frozen_hash'] for value in values}) == 1 for values in hashes.values()),
                   'tasks': [{'model': key[0], 'project': key[1], 'task_id': key[2], 'observations': values,
                              'consistent': len({value['frozen_hash'] for value in values}) == 1}
                             for key, values in hashes.items()],
                   'inconsistent': [{'model': key[0], 'project': key[1], 'task_id': key[2], 'hashes': sorted({value['frozen_hash'] for value in values})}
                                    for key, values in hashes.items() if len({value['frozen_hash'] for value in values}) > 1]})
        for item in records:
            if item.get('condition') == 'ityfuzz' and item.get('task_id') is None:
                continue
            if item.get('excluded'):
                continue
            group = summary.setdefault(item['condition'], {'tasks': 0, 'completed': 0, 'executable': 0, 'focal_covered': 0, 'coverage_unknown': 0, 'elapsed_seconds': 0, 'cost_known': 0, 'cost_unknown': 0, 'agent_cost_off_peak_cny': 0, 'agent_cost_peak_cny': 0, 'agent_cost_unknown': 0})
            group['tasks'] += 1
            group['completed'] += bool(item.get('completed'))
            violation = item.get('c3_violation')
            if violation is None and item.get('output'):
                results_path = Path(item['output']) / 'execution_results.jsonl'
                old_results = list(read_jsonl(results_path)) if results_path.is_file() else []
                violation = any(row.get('audit', {}).get('violations') for row in old_results if row.get('task_id') == item.get('task_id'))
            group['c3_violations'] = group.get('c3_violations', 0) + bool(violation)
            group['c3_violation_rate'] = group['c3_violations'] / group['tasks']
            group['executable'] += bool(item.get('executable')) and not violation
            coverage = item.get('trace_summary', {}).get('focal_covered')
            group['focal_covered'] += coverage is True
            group['coverage_unknown'] += coverage is None
            branch = item.get('focal_branch_coverage') or {}
            rate = branch.get('rate')
            group['branch_coverage_sum'] = group.get('branch_coverage_sum', 0) + (rate if rate is not None else 0)
            group['branch_coverage_known'] = group.get('branch_coverage_known', 0) + (rate is not None)
            group['branch_coverage_unknown'] = group.get('branch_coverage_unknown', 0) + (rate is None and item['condition'] != 'ityfuzz')
            denominator = group['tasks'] if item['condition'] != 'ityfuzz' else 0
            group['branch_coverage_mean'] = group['branch_coverage_sum'] / denominator if denominator else None
            group['elapsed_seconds'] += item.get('elapsed_seconds') or 0
            agent_cost = item.get('agent_cost_cny')
            if agent_cost:
                group['agent_cost_off_peak_cny'] += agent_cost['off_peak']
                group['agent_cost_peak_cny'] += agent_cost['peak']
            elif item.get('condition') != 'ityfuzz':
                group['agent_cost_unknown'] += 1
            if item.get('cost') is None: group['cost_unknown'] += 1
            else: group['cost_known'] += item['cost']
        if 'ityfuzz' in summary:
            summary['ityfuzz']['elapsed_seconds'] = sum(item.get('elapsed_seconds') or 0 for item in records if item.get('condition') == 'ityfuzz' and item.get('task_id') is None)
        write_json(root / 'SUMMARY.json', summary)
        if any(item.get('fatal_service_error') for item in failures):
            break
    if failures:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
