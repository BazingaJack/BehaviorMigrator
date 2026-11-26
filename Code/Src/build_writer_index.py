#!/usr/bin/env python3
"""Index net writes in Source candidate transactions; never alter collection files."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path

import build_dataset as builder
import source_collector as collector


def number(value):
    return int(value, 16) if isinstance(value, str) and value.startswith('0x') else int(value)


def net_writes(diff):
    """Translate geth prestateTracer diffMode output to miner state keys."""
    if not isinstance(diff, dict) or not isinstance(diff.get('pre'), dict) or not isinstance(diff.get('post'), dict):
        raise ValueError('invalid prestateTracer diff')
    pre = {key.lower(): value for key, value in diff['pre'].items()}
    post = {key.lower(): value for key, value in diff['post'].items()}
    result = {}
    for account in pre.keys() | post.keys():
        before, after = pre.get(account, {}), post.get(account, {})
        # A missing post account is a deleted account; absent fields of an
        # otherwise present account are unchanged, not zero.
        if 'balance' in before or 'balance' in after:
            old = number(before.get('balance', '0x0'))
            new = number(after.get('balance', '0x0'))
            if old != new:
                result[account + ':BAL'] = {'pre_value': old, 'post_value': new}
        old_slots = {number(k): number(v) for k, v in before.get('storage', {}).items()}
        new_slots = {number(k): number(v) for k, v in after.get('storage', {}).items()}
        for slot in old_slots.keys() | new_slots.keys():
            old, new = old_slots.get(slot, 0), new_slots.get(slot, 0)
            if old != new:
                result[f'{account}:{slot:064x}'] = {'pre_value': old, 'post_value': new}
    return result


def select_candidates(ordered, focal_hashes, window, deployments=()):
    if window is not None and window < 0:
        raise ValueError('window must be nonnegative')
    focal_hashes = {h.lower() for h in focal_hashes}
    deployment_hashes = {h.lower() for h in deployments}
    wanted = set(deployment_hashes) | {row['tx_hash'].lower() for row in ordered if row.get('deployment')}
    for i, item in enumerate(ordered):
        if item['tx_hash'].lower() in focal_hashes:
            wanted.update(row['tx_hash'].lower() for row in ordered[max(0, i - window) if window is not None else 0:i])
    return [row for row in ordered if row['tx_hash'].lower() in wanted]


def collect_index(client, args, candidates, focal_hashes, output, deployments=(), initializations=()):
    """Collect with collector scheduling and exclusive per-transaction checkpoints."""
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    canonical = sorted((dict(item) for item in candidates), key=lambda item: item['tx_hash'])
    deployment_addresses = {a.lower() for a in getattr(args, 'deployment_address', [])}
    fingerprint = hashlib.sha256(json.dumps([canonical, sorted(focal_hashes), args.window, sorted(deployments), sorted(initializations), sorted(deployment_addresses)], sort_keys=True).encode()).hexdigest()
    manifest = output / 'config.json'
    config = {'input_sha256': fingerprint, 'window': args.window}
    if manifest.exists():
        if json.loads(manifest.read_text()) != config:
            raise ValueError('checkpoint belongs to different inputs')
    else:
        collector.atomic_json(manifest, config, exclusive=True)
    checkpoints = output / 'checkpoints'
    checkpoints.mkdir(exist_ok=True)

    def receipt(item):
        value = client.rpc('eth_getTransactionReceipt', [item['tx_hash']])
        if not isinstance(value, dict) or number(value['blockNumber']) != item['block_number'] or value.get('status') != '0x1':
            raise collector.StopRun('invalid_response', 'candidate receipt invalid')
        return {**item, 'transaction_index': number(value['transactionIndex']),
                'deployment': str(value.get('contractAddress') or '').lower() in deployment_addresses}

    def run_checkpointed(items, name, worker):
        folder = checkpoints / name
        folder.mkdir(exist_ok=True)
        saved = {}
        pending = []
        for item in items:
            path = folder / (item['tx_hash'].lower() + '.json')
            if path.exists():
                saved[item['tx_hash'].lower()] = json.loads(path.read_text())
            else:
                pending.append(item)
        errors = []
        def on_result(item, value, error):
            if error:
                errors.append((item['tx_hash'], error))
                return
            collector.atomic_json(folder / (item['tx_hash'].lower() + '.json'), value, exclusive=True)
            saved[item['tx_hash'].lower()] = value
        collector.run_batches(pending, lambda item: client.batch_job(lambda: worker(item)), args, on_result,
                              lambda row: collector.append_event(output / 'batches.jsonl', {'phase': name, **row}))
        if errors:
            raise collector.StopRun('network_errors', f'{len(errors)} candidate requests failed')
        return [saved[item['tx_hash'].lower()] for item in items]

    ordered = sorted(run_checkpointed(canonical, 'receipts', receipt), key=lambda row: (row['block_number'], row['transaction_index']))
    selected = select_candidates(ordered, focal_hashes, args.window, list(deployments) + list(initializations))
    def trace(item):
        value = client.rpc('debug_traceTransaction', [item['tx_hash'], {'tracer': 'prestateTracer', 'tracerConfig': {'diffMode': True}}])
        return {'tx_hash': item['tx_hash'], 'block_number': item['block_number'], 'transaction_index': item['transaction_index'],
                'writes': net_writes(value), 'deployment': item.get('deployment', False) or item['tx_hash'].lower() in {h.lower() for h in deployments}}
    transactions = run_checkpointed(selected, 'diffs', trace)
    block_dir = checkpoints / 'blocks'
    block_dir.mkdir(exist_ok=True)
    needed = {row['block_number'] for row in selected}
    needed.update(row['block_number'] for row in ordered if row['tx_hash'].lower() in {h.lower() for h in focal_hashes})
    timestamps = {}
    for block in sorted(needed):
        path = block_dir / f'{block}.json'
        if path.exists():
            value = json.loads(path.read_text())
        else:
            value = client.rpc('eth_getBlockByNumber', [hex(block), False])
            if not isinstance(value, dict) or number(value.get('number', '-1')) != block or value.get('timestamp') is None:
                raise collector.StopRun('invalid_response', 'block timestamp unavailable')
            value = {'number': block, 'timestamp': number(value['timestamp'])}
            collector.atomic_json(path, value, exclusive=True)
        timestamps[str(block)] = value['timestamp']
    index = {}
    for tx in transactions:
        for key, values in tx['writes'].items():
            index.setdefault(key, []).append({k: tx[k] for k in ('tx_hash', 'block_number', 'transaction_index', 'deployment')} | values)
    result = {'input_sha256': fingerprint, 'window': args.window, 'candidate_count': len(ordered),
              'selected_count': len(transactions), 'block_timestamps': timestamps, 'transactions': [{**{k: row[k] for k in ('tx_hash', 'block_number', 'transaction_index')}, 'deployment': row.get('deployment', False) or row['tx_hash'].lower() in {h.lower() for h in deployments}} for row in ordered],
              'state_keys': index}
    path = output / 'writer_index.json'
    if path.exists():
        if json.loads(path.read_text()) != result:
            raise ValueError('existing index differs; preserving it')
    else:
        collector.atomic_json(path, result, exclusive=True)
    return result


def main():
    parser = collector.parser()
    parser.description = __doc__
    parser.add_argument('--candidates', type=Path, required=True)
    parser.add_argument('--sampled', type=Path, required=True, help='Source transactions.jsonl')
    parser.add_argument('--index-output', type=Path, required=True, help='new index directory')
    parser.add_argument('--window', type=int, default=None)
    parser.add_argument('--deployment-hash', action='append', default=[])
    parser.add_argument('--initialization-hash', action='append', default=[])
    parser.add_argument('--inventory', type=Path, help='local Source deployment and initialization inventory')
    parser.add_argument('--deployment-address', action='append', default=[])
    parser.add_argument('--estimate-only', action='store_true', help='print offline request upper bounds without creating files or contacting RPC')
    args = parser.parse_args()
    if args.inventory:
        if not args.project:
            parser.error('--inventory requires --project')
        records = [r for r in json.loads(args.inventory.read_text())['projects'] if r['project'] == args.project]
        if len(records) != 1:
            parser.error('project missing or duplicated in inventory')
        record = records[0]
        args.deployment_hash.extend(r['tx_hash'] for r in record['deployments'] + record.get('etherscan_creations', []))
        args.initialization_hash.extend(r['tx_hash'] for r in record['upgrade_candidates'] + record['initializer_candidates'])
    if args.window is not None and args.window < 0:
        parser.error('window must be nonnegative')
    if args.project:
        deployment_path = args.dataset / 'source' / args.project / 'build' / 'deployment.json'
        if deployment_path.is_file():
            deployment = json.loads(deployment_path.read_text())
            args.deployment_address.extend(deployment.get('code_versions', {}).keys())
            if deployment.get('storage_address'):
                args.deployment_address.append(deployment['storage_address'])
    saved = json.loads(args.candidates.read_text())['candidates']
    candidates = list(saved.values()) if isinstance(saved, dict) else saved
    by_hash = {row['tx_hash'].lower(): row for row in candidates}
    sampled = collector.load_rows(args.sampled)
    # Sampled transactions must participate in ordering even if not discovered.
    for row in sampled:
        by_hash.setdefault(row['tx_hash'].lower(), {'tx_hash': row['tx_hash'], 'block_number': row['block_number']})
    if args.estimate_only:
        extra = len({h.lower() for h in args.deployment_hash + args.initialization_hash} - by_hash.keys())
        print(json.dumps({'project': args.project, 'candidate_count': len(by_hash),
                          'sampled_count': len(sampled), 'explicit_deployments_outside_candidates': extra,
                          'receipt_requests_upper_bound': len(by_hash) + 2 * extra,
                          'trace_requests_upper_bound': len(by_hash) + extra,
                          'block_requests_upper_bound': len({row['block_number'] for row in by_hash.values()}) + extra,
                          'provider': args.rpc_provider}))
        return
    # A deployment outside discovery needs its block number from its receipt.
    builder.load_env()
    _, urls, _ = builder.selected_rpc_settings(args.rpc_provider)
    if not urls:
        parser.error('configured RPC endpoint required')
    if args.index_output.exists() and any(args.index_output.iterdir()) and not (args.index_output / 'config.json').exists():
        parser.error('index output must be empty or a matching checkpoint')
    args.index_output.mkdir(parents=True, exist_ok=True)
    client = collector.CollectorClient(urls, os.environ.get('ETHERSCAN_API_KEY', ''), args, args.index_output)
    for tx_hash in args.deployment_hash + args.initialization_hash:
        if tx_hash.lower() not in by_hash:
            receipt = client.rpc('eth_getTransactionReceipt', [tx_hash])
            by_hash[tx_hash.lower()] = {'tx_hash': tx_hash, 'block_number': number(receipt['blockNumber'])}
    result = collect_index(client, args, list(by_hash.values()), [row['tx_hash'] for row in sampled], args.index_output, args.deployment_hash, args.initialization_hash)
    print(f"indexed {result['selected_count']} transactions, {len(result['state_keys'])} state keys")


if __name__ == '__main__':
    main()
