#!/usr/bin/env python3
"""Collect and mine queued cross-transaction producers in a separate dataset root."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import build_dataset as builder
import source_collector as collector
from mine_behaviors import Materials, build_templates, mine_transaction


def collect_producers(client, dataset, output, project, items, core_addresses, *, include_templates=False):
    """Use independent trace/material paths; completed checkpoints are immutable."""
    dataset, output = Path(dataset), Path(output)
    canonical = sorted(items, key=lambda r: (r['block_number'], r['tx_hash']))
    config = {'project_id': project, 'items_sha256': hashlib.sha256(json.dumps(canonical, sort_keys=True).encode()).hexdigest(),
              'core_addresses': sorted(core_addresses), 'include_templates': include_templates}
    output.mkdir(parents=True, exist_ok=True)
    marker = output / 'cross_tx_config.json'
    if marker.exists():
        if json.loads(marker.read_text()) != config:
            raise ValueError('producer checkpoint belongs to different inputs')
    elif any(output.iterdir()):
        raise ValueError('producer output must be empty or a matching checkpoint')
    else:
        collector.atomic_json(marker, config, exclusive=True)
    base = output / 'source' / project
    saved = base / 'build' / 'cross_tx_completed'
    saved.mkdir(parents=True, exist_ok=True)
    original = {x['tx_hash'].lower(): x for x in collector.load_rows(dataset / 'source' / project / 'transactions.jsonl')}
    complete = []
    for item in canonical:
        tx_hash = item['tx_hash'].lower()
        checkpoint = saved / f'{tx_hash}.json'
        if checkpoint.exists():
            complete.append(json.loads(checkpoint.read_text()))
            continue
        record = original.get(tx_hash)
        if record:
            root = dataset
            outcome = {'outcome': 'existing_sample'}
        else:
            entry = {**item, 'entry_group': f"{sorted(core_addresses)[0]}:unknown"}
            downloaded = collector.fetch_transaction(client, entry, base)
            if downloaded['outcome'] != 'downloaded':
                complete.append({'tx_hash': tx_hash, 'outcome': downloaded})
                collector.atomic_json(checkpoint, complete[-1], exclusive=True)
                continue
            record, outcome = collector.materialize_transaction(client, entry, downloaded, base, output, {}, core_addresses=core_addresses)
            root = output
        result = {'tx_hash': tx_hash, 'source': 'cross_tx_producer', 'outcome': outcome}
        if record and record.get('analysis_ready'):
            try:
                instances, graph = mine_transaction(root, item, Materials(root), transaction=record,
                                                    max_trace_gz_mb=client.args.max_trace_gz_mb)
                graph['source'] = 'cross_tx_producer'
                instances = [{**instance, 'source': 'cross_tx_producer'} for instance in instances]
                record = {**record, 'source': 'cross_tx_producer'}
                result.update(record=record, instances=instances, graph=graph)
                if include_templates:
                    result['templates'] = build_templates(instances)
            except Exception as error:
                result['outcome'] = {'outcome': 'failed', 'reason': type(error).__name__, 'detail': str(error)[:500]}
        collector.atomic_json(checkpoint, result, exclusive=True)
        complete.append(result)
    for name, key in [('producer_graphs.jsonl', 'graph'), ('producer_transactions.jsonl', 'record'), ('producer_instances.jsonl', 'instances'), ('producer_templates.jsonl', 'templates')]:
        target = output / name
        rows = [value for row in complete for value in (row.get(key, []) if key not in ('graph', 'record') else [row[key]] if key in row else [])]
        content = ''.join(json.dumps(row, ensure_ascii=False) + '\n' for row in rows)
        if target.exists():
            if target.read_text() != content:
                raise ValueError(f'existing {name} differs; preserving it')
        else:
            with target.open('x') as stream:
                stream.write(content)
    return complete


def main():
    parser = collector.parser()
    parser.description = __doc__
    parser.add_argument('--queue', type=Path, required=True)
    parser.add_argument('--producer-output', type=Path, required=True)
    parser.add_argument('--include-producer-templates', action='store_true')
    args = parser.parse_args()
    if not args.project:
        parser.error('--project is required')
    source = args.dataset / 'source' / args.project
    deployment = json.loads((source / 'build' / 'deployment.json').read_text())
    core = set(deployment.get('code_versions', {})) | {deployment['storage_address']}
    items = [row for row in collector.load_rows(args.queue) if row['project_id'] == args.project]
    # The collector's request log also stays under the new output root.
    if args.producer_output.exists() and any(args.producer_output.iterdir()) and not (args.producer_output / 'cross_tx_config.json').exists():
        parser.error('producer output must be empty or a matching checkpoint')
    builder.load_env()
    _, urls, _ = builder.selected_rpc_settings(args.rpc_provider)
    if not urls:
        parser.error('configured RPC endpoint required')
    client = collector.CollectorClient(urls, os.environ.get('ETHERSCAN_API_KEY', ''), args, args.producer_output)
    results = collect_producers(client, args.dataset, args.producer_output, args.project, items, core,
                                include_templates=args.include_producer_templates)
    print(f"processed {len(results)} producer transactions; {sum('graph' in r for r in results)} mined")


if __name__ == '__main__':
    main()
