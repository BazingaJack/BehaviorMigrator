#!/usr/bin/env python3
"""Create a mining queue from a collected Source without modifying its data."""
import argparse
import json
import os
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument('--dataset', type=Path, required=True)
p.add_argument('--project', required=True)
p.add_argument('--output', type=Path, required=True)
a = p.parse_args()
dataset = a.dataset.resolve()
transaction_file = dataset / 'source' / a.project / 'transactions.jsonl'
rows = [json.loads(line) for line in transaction_file.read_text().splitlines() if line.strip()]
a.output.parent.mkdir(parents=True, exist_ok=True)
with a.output.open('x') as output:
    for index, tx in enumerate(rows, 1):
        if not all((dataset / tx['trace'][mode]).is_file() for mode in ('opcode', 'call')):
            continue
        versions = tx.get('code_versions', {})
        valid = all((dataset / ref / 'standard_output.json').is_file() for ref in versions.values())
        row = {'input_id': f"{a.project}:{tx['tx_hash']}", 'project_id': a.project,
               'transaction_index': index, 'chain_id': tx.get('chain_id'), 'tx_hash': tx['tx_hash'],
               'entry_group': tx.get('entry_group'),
               'transaction_file': os.path.relpath(transaction_file, Path.cwd()),
               'opcode_trace': tx['trace']['opcode'], 'call_trace': tx['trace']['call'],
               'code_versions': versions, 'missing_code': tx.get('missing_code', []),
               'analysis_ready': valid and tx.get('analysis_ready', True)}
        output.write(json.dumps(row, separators=(',', ':')) + '\n')
print('input_records', sum(1 for _ in a.output.open()))
