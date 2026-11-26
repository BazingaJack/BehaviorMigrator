#!/usr/bin/env python3
"""Read locally collected Source functions, transactions, calls and events."""
import argparse
import os
import gzip
import json
from pathlib import Path

from abi_decode import decode
from common import abi_signature, selector, event_topic

ROOT = Path('/source')
MATERIALS = Path('/materials')


def materials(project):
    functions, events = {}, {}
    for provenance in list((ROOT / project / 'contracts').glob('*/provenance.json')) + list(MATERIALS.glob('*/provenance.json')):
        base = provenance.parent
        meta = json.loads(provenance.read_text())
        full = meta.get('fully_qualified_name', '')
        if ':' not in full or not (base / 'standard_output.json').is_file():
            continue
        filename, name = full.rsplit(':', 1)
        artifact = json.loads((base / 'standard_output.json').read_text()).get('contracts', {}).get(filename, {}).get(name, {})
        for item in artifact.get('abi', []):
            signature = abi_signature(item) if item.get('type') in ('function', 'event') else None
            if item.get('type') == 'function':
                functions[selector(signature)] = (signature, item)
            elif item.get('type') == 'event' and not item.get('anonymous'):
                events[event_topic(signature)] = (signature, item)
    return functions, events


def transactions(project):
    path = ROOT / project / 'transactions.jsonl'
    if path.is_file():
        with path.open() as stream:
            for line in stream:
                if line.strip():
                    yield json.loads(line)


def safe_decode(parts, data):
    try:
        return decode(parts, data)
    except (ValueError, TypeError, KeyError):
        return None


def calls(node, functions):
    data = node.get('input', '0x')
    signature, abi = functions.get(data[:10].lower(), (None, {}))
    return {'from': node.get('from'), 'to': node.get('to'), 'signature': signature,
            'input': data, 'arguments': safe_decode(abi.get('inputs', []), '0x' + data[10:]) if signature else None,
            'error': node.get('error'), 'calls': [calls(child, functions) for child in node.get('calls', [])]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project')
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('functions')
    query = sub.add_parser('transactions')
    query.add_argument('--function')
    query.add_argument('--sender')
    query.add_argument('--limit', type=int, default=100)
    details = sub.add_parser('show')
    details.add_argument('tx_hash')
    args = parser.parse_args()
    hits = []
    try:
        if not (ROOT / args.project).is_dir() or '/' in args.project or args.project.startswith('.'):
            parser.error('unknown Source project')
        funcs, events = materials(args.project)
        if args.command == 'functions':
            result = sorted({item[0] for item in funcs.values()})
        elif args.command == 'transactions':
            result = []
            for row in transactions(args.project):
                tx = row.get('transaction', {})
                signature = funcs.get(tx.get('input', '')[:10].lower(), (None,))[0]
                if args.function and (not signature or args.function.lower() not in signature.lower()):
                    continue
                if args.sender and tx.get('from', '').lower() != args.sender.lower():
                    continue
                result.append({'tx_hash': row['tx_hash'], 'sender': tx.get('from'), 'function': signature})
                if len(result) >= args.limit:
                    break
        else:
            row = next((r for r in transactions(args.project) if r['tx_hash'].lower() == args.tx_hash.lower()), None)
            if not row:
                parser.error('transaction not found')
            trace = ROOT / args.project / 'traces' / Path(row.get('trace', {}).get('call', row['tx_hash'] + '.calls.json.gz')).name
            frame = json.load(gzip.open(trace, 'rt')) if trace.is_file() else None
            decoded_events = []
            for log in row.get('receipt', {}).get('logs', []):
                topics = log.get('topics', [])
                signature, abi = events.get(topics[0].lower() if topics else '', (None, {}))
                decoded_events.append({'address': log.get('address'), 'signature': signature, 'topics': topics,
                    'data': log.get('data'), 'nonindexed_arguments': safe_decode([p for p in abi.get('inputs', []) if not p.get('indexed')], log.get('data', '0x')) if signature else None})
            result = {'tx_hash': row['tx_hash'], 'call': calls(frame, funcs) if frame else None, 'events': decoded_events}
        def collect_calls(node):
            if not node:
                return []
            return ([node['signature']] if node.get('signature') else []) + [signature for child in node.get('calls', []) for signature in collect_calls(child)]
        if args.command == 'functions':
            hits = result
        elif args.command == 'transactions':
            hits = sorted({r['function'] for r in result if r.get('function')})
        else:
            tx = row.get('transaction', {})
            signature = funcs.get(tx.get('input', '')[:10].lower(), (None,))[0]
            hits = sorted(set(collect_calls(result['call']) + ([signature] if signature else [])))
        print(json.dumps(result, ensure_ascii=False, indent=2))
    finally:
        log = os.environ.get('RAW_HISTORY_QUERY_LOG')
        if log:
            with open(log, 'a') as stream:
                stream.write(json.dumps({'tool': args.command, 'parameters': vars(args), 'source_project': args.project, 'source_functions': hits}, ensure_ascii=False) + '\n')


if __name__ == '__main__':
    main()
