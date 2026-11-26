#!/usr/bin/env python3
"""Inventory locally recorded Source deployments and candidate initializers."""
import argparse
import json
import sys
from pathlib import Path

from common import abi_signature, selector, read_jsonl


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dataset', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--sources', type=Path, required=True, help='frozen Source selection JSON')
    p.add_argument('--creation-lookup', type=Path, help='saved Etherscan getcontractcreation results')
    p.add_argument('--initializer-lookup', type=Path, help='saved Etherscan txlist initializer matches')
    args = p.parse_args()
    lookup = {item['address'].lower(): item['tx_hash'] for item in json.loads(args.creation_lookup.read_text())} if args.creation_lookup else {}
    initializer_lookup = json.loads(args.initializer_lookup.read_text()) if args.initializer_lookup else []
    frozen = json.loads(args.sources.read_text())['sources']
    result = []
    for source in frozen:
        project = source['project_id']
        root = args.dataset / 'source' / project
        deployment = json.loads((root / 'build/deployment.json').read_text())
        selectors = {}
        for ref in set(deployment.get('code_versions', {}).values()):
            file = args.dataset / ref / 'standard_output.json'
            if not file.is_file():
                continue
            for contracts in json.loads(file.read_text()).get('contracts', {}).values():
                for artifact in contracts.values():
                    for entry in artifact.get('abi', []):
                        if entry.get('type') == 'function' and 'initializ' in entry.get('name', '').lower():
                            signature = abi_signature(entry)
                            selectors.setdefault(selector(signature), set()).add(signature)
        discovery = json.loads((root / 'build/discovery_candidates.json').read_text())['candidates']
        candidates = list(discovery.values()) if isinstance(discovery, dict) else discovery
        by_hash = {item['tx_hash'].lower(): item for item in candidates}
        sampled = list(read_jsonl(root / 'transactions.jsonl'))
        for row in sampled:
            by_hash.setdefault(row['tx_hash'].lower(), row)
        deploys = []
        upgrades = []
        for item in source.get('core_version_evidence', []):
            if item.get('deployment_tx'):
                deploys.append({'address': item.get('address'), 'tx_hash': item['deployment_tx'], 'block_number': item.get('deployment_block')})
            upgrades.extend({'address': item.get('address'), 'tx_hash': u['tx'], 'block_number': u.get('block')}
                            for u in item.get('upgrades', []) if u.get('tx'))
        initializers = []
        for row in candidates:
            hits = [h for h in row.get('hits', []) if h.get('selector', '').lower() in selectors]
            if hits:
                initializers.append({'tx_hash': row['tx_hash'], 'block_number': row['block_number'],
                                     'hits': [{'address': h['address'], 'selector': h['selector'],
                                               'signatures': sorted(selectors[h['selector'].lower()])} for h in hits]})
        existing = {item['tx_hash'].lower() for item in initializers}
        for item in initializer_lookup:
            if item['project'] == project and item['tx_hash'].lower() not in existing:
                initializers.append({'tx_hash': item['tx_hash'], 'block_number': item['block_number'],
                                     'hits': [{'address': item['address'], 'selector': item['selector'], 'signatures': item['signatures']}],
                                     'source': 'etherscan_first_100_external_transactions'})
                existing.add(item['tx_hash'].lower())
        addresses = set(deployment.get('code_versions', {})) | {deployment.get('storage_address')}
        known = {x['address'].lower() for x in deploys if x.get('address')}
        creations = [{'address': a, 'tx_hash': lookup[a.lower()]} for a in addresses if a and a.lower() not in known and lookup.get(a.lower())]
        extra = {x['tx_hash'].lower() for x in deploys + upgrades + initializers + creations} - by_hash.keys()
        result.append({'project': project, 'deployments': deploys, 'upgrade_candidates': upgrades,
                       'initializer_candidates': initializers,
                       'initializer_selectors': {key: sorted(value) for key, value in selectors.items()},
                       'etherscan_creations': sorted(creations, key=lambda item: item['address']),
                       'addresses_without_creation_record': sorted(a for a in addresses if a and a.lower() not in known and not lookup.get(a.lower())),
                       'candidate_count': len(by_hash), 'extra_known_transactions': len(extra),
                       'receipt_upper_bound': len(by_hash) + 2 * len(extra),
                       'trace_upper_bound': len(by_hash) + len(extra),
                       'block_upper_bound': len({r['block_number'] for r in by_hash.values()}) + len(extra)})
    with args.output.open('x') as out:
        json.dump({'projects': result, 'note': 'Initializer matches are candidates; deployments and upgrades can also initialize. Missing creation records require follow-up.'}, out, indent=2)
        out.write('\n')


if __name__ == '__main__':
    main()
