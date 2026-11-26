#!/usr/bin/env python3
"""Derive setup steps from the Source behavior library."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from common import OUTPUT, read_jsonl, stable_id, write_json, write_jsonl
from setup_derivation import (derive, describe_library_stream, missing_writer_queue, protocol_addresses,
                              public_state, source_relations)

RECOVERY_VERSION = 'behavior-setup-derivation/2.2.0'
# Existing experiment metadata retains these names; focal_only disables derivation.
SLICE_MODES = ('recursive', 'focal_only', 'no_derivation')
_CHAIN_FIELD = re.compile(rb'"chain_id"\s*:\s*("[^"]+"|\d+)')
_TX_FIELD = re.compile(rb'"tx_hash"\s*:\s*"([^"]+)"')


class LazyGraphStore:
    """Load only graphs referenced by the selected Source projects."""
    def __init__(self, path, wanted):
        self.path = path
        self.index = {}
        self.cache = {}
        with path.open('rb') as stream:
            while True:
                offset = stream.tell()
                line = stream.readline()
                if not line:
                    break
                if not line.strip():
                    continue
                chain = _CHAIN_FIELD.search(line)
                tx = _TX_FIELD.search(line)
                if not chain or not tx:
                    continue
                chain_id = chain.group(1).strip(b'"').decode('ascii')
                tx_hash = tx.group(1).decode('ascii')
                key = f"{chain_id}:{tx_hash}".lower()
                if key in wanted:
                    item = json.loads(line)
                    self.index[key] = (offset, len(line), item.get('project_id'), tx_hash.lower())
        self.cache_key = None

    def __getitem__(self, key):
        key = key.lower()
        if key not in self.index:
            raise KeyError(key)
        if key != self.cache_key:
            offset, length, _, _ = self.index[key]
            with self.path.open('rb') as stream:
                stream.seek(offset)
                item = json.loads(stream.read(length))
            # Stage III only consumes call edges and state evidence. Drop the
            # duplicated node list, summaries, and transaction-level metadata.
            item = {name: item[name] for name in ('chain_id', 'tx_hash', 'project_id',
                    'invocations', 'edges', 'reads', 'versions') if name in item}
            item['edges'] = [edge for edge in item.get('edges', [])
                             if edge.get('type') == 'CALL_DEPENDENCY']
            self.cache = {key: item}
            self.cache_key = key
        return self.cache[key]

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key):
        return key.lower() in self.index

    def __len__(self):
        return len(self.index)

    @property
    def metadata(self):
        return {(project, tx_hash) for _, _, project, tx_hash in self.index.values()}


def public_role(role):
    return stable_id('key', role) if isinstance(role, str) and role.startswith(('constant:', 'protocol:')) else role


def public_step(step):
    return {'template_id': step['template_id'], 'function': step['function'],
            'arguments': step['arguments'],
            'roles': {name: public_role(role) for name, role in step['roles'].items()},
            'effects': [public_state(effect) for effect in step['effects']],
            'requirements': [public_state(req) for req in step['requirements']],
            'reads': [public_state(read) for read in step['reads']],
            'admin_guarded': step['admin_guarded']}


def load_index(index_dir, project):
    if not index_dir:
        return None
    for path in (index_dir / project / 'writer_index.json', index_dir / 'writer_index.json'):
        if path.is_file():
            return json.loads(path.read_text())
    return None


def index_fingerprint(index_dir, templates):
    projects = sorted({t.get('project_id') for t in templates if t.get('project_id')})
    indices = {project: load_index(index_dir, project) for project in projects}
    return hashlib.sha256(json.dumps(indices, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def evidence_fingerprint(paths):
    digest = hashlib.sha256()
    for path in paths:
        with path.open('rb') as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                digest.update(chunk)
        digest.update(b'\0')
    return digest.hexdigest()


def build_rows(retrievals, templates, instances, graphs, dataset, index_dir=None,
               slice_mode='recursive', depth_limit=5, material_roots=(), node_limit=20000):
    projects = {t.get('project_id') for t in templates.values() if t.get('project_id')}
    address_info = {project: protocol_addresses(dataset, project) for project in projects}
    indexes = {project: load_index(index_dir, project) for project in projects}
    instance_rows = instances.values() if isinstance(instances, dict) else instances
    library, instances = describe_library_stream(templates, instance_rows, graphs,
                                                   {p: v[0] for p, v in address_info.items()}, indexes)
    paths = defaultdict(list)
    for behavior in library.values():
        paths[behavior['retrieval_template_id']].append(behavior)
    for choices in paths.values():
        choices.sort(key=lambda item: (-len(item['instance_ids']), item['template_id']))
    mined = (graphs.metadata if isinstance(graphs, LazyGraphStore) else
             {(graph.get('project_id'), str(graph.get('tx_hash', '')).lower()) for graph in graphs.values()})
    rows, queue = [], {}
    for retrieval in retrievals:
        for candidate in retrieval.get('selected', []):
            task, tid = retrieval['task_id'], candidate['template_id']
            project = candidate.get('source_project_id') or templates.get(tid, {}).get('project_id')
            row = {'realization_id': stable_id('sr', [task, tid, slice_mode, RECOVERY_VERSION]),
                   'task_id': task, 'source_template_id': tid, 'source_project_id': project,
                   'focal_function': candidate.get('source_function'), 'requirements': [], 'producers': [],
                   'dependency_edges': [], 'transaction_entry_requirements': [], 'external_requirements': [],
                   'numeric_relations': [], 'magnitude_reference': [], 'source_origins': [],
                   'analysis': {'recovery_version': RECOVERY_VERSION, 'slice_mode': slice_mode,
                                'status': 'disabled' if slice_mode == 'focal_only' else 'unresolved', 'issues': []}}
            if slice_mode == 'focal_only':
                rows.append(row)
                continue
            options = paths.get(tid, [])
            if not options:
                row['analysis']['issues'] = ['missing_behavior_evidence']
                rows.append(row)
                continue
            focal = options[0]
            row['focal_function'] = focal['function']
            row['analysis'].update({'selected_path_id': focal['path_id'], 'path_count': len(options),
                                    'selected_path_instances': len(focal['instance_ids']),
                                    'address_notes': address_info.get(project, (set(), ['project_missing']))[1],
                                    'writer_index_available': indexes.get(project) is not None})
            if slice_mode == 'no_derivation':
                row['requirements'] = [{**public_state(req), 'text': req.get('condition_text') or req.get('condition', '')}
                                       for req in focal['requirements']]
                row['magnitude_reference'] = ([{'function': focal['function'], 'parameters': focal['magnitude_reference']}]
                                              if focal['magnitude_reference'] else [])
                excerpts = {}
                for iid in focal['instance_ids']:
                    instance = instances[iid]
                    graph = graphs[instance['transaction_id'].lower()]
                    for excerpt in source_relations(dataset, graph, instance, material_roots):
                        excerpts[json.dumps(excerpt, sort_keys=True)] = excerpt
                row['numeric_relations'] = list(excerpts.values())
                row['analysis']['status'] = 'disabled'
                rows.append(row)
                continue
            result = derive(focal['template_id'], library, indexes.get(project), depth_limit, node_limit)
            labels = {req['label']: public_state(req)['label'] for behavior in library.values()
                      for req in behavior['requirements']}
            issues = []
            for issue in result['issues']:
                prefix, separator, label = issue.partition(':')
                issues.append(prefix + separator + labels.get(label, label))
            hard_issues = [x for x in issues if not x.startswith(('numeric_predicate_unverified:', 'deployment_predicate_unverified'))]
            row['analysis'].update({'status': 'unresolved' if hard_issues else 'derived',
                                    'issues': issues, 'depth_limit': depth_limit,
                                    'node_limit': node_limit, 'search_nodes': result['search_nodes'],
                                    'truncated': result['truncated'], 'cost': result['cost']})
            row['producers'] = [public_step(step) for step in result['steps']]
            row['dependency_edges'] = result['edges']
            row['requirements'] = [{**public_state(req), 'text': req.get('condition_text') or req.get('condition', '')}
                                   for req in focal['requirements']]
            for origin in result['sources']:
                public = {'kind': origin['kind'], 'requirement': public_state(origin['requirement'])}
                if origin.get('reason'):
                    public['reason'] = origin['reason']
                if origin.get('template_id'):
                    public['template_id'] = origin['template_id']
                    public['roles'] = {name: public_role(role) for name, role in origin['roles'].items()}
                row['source_origins'].append(public)
                if origin['kind'] == 'external':
                    row['external_requirements'].append(public['requirement'])
                if origin['kind'] == 'unresolved':
                    row['transaction_entry_requirements'].append({**public['requirement'], 'status': 'unresolved',
                                                                   'reason': origin['reason']})
            used = [focal['template_id']] + [step['template_id'] for step in result['steps']]
            excerpts = {}
            for behavior_id in dict.fromkeys(used):
                behavior = library[behavior_id]
                if behavior['magnitude_reference']:
                    row['magnitude_reference'].append({'function': behavior['function'],
                        'parameters': behavior['magnitude_reference']})
                # All selected instances can contain different descendant code.
                for iid in behavior['instance_ids']:
                    instance = instances[iid]
                    graph = graphs[instance['transaction_id'].lower()]
                    for excerpt in source_relations(dataset, graph, instance, material_roots):
                        excerpts[json.dumps(excerpt, sort_keys=True)] = excerpt
            row['numeric_relations'] = list(excerpts.values())
            for item in missing_writer_queue(project, result['missing'], indexes.get(project)):
                key = (project, item['tx_hash'])
                if key in mined:
                    continue
                if key not in queue:
                    queue[key] = item
                else:
                    queue[key]['state_ids'] = sorted(set(queue[key]['state_ids'] + item['state_ids']))
            rows.append(row)
    return rows, sorted(queue.values(), key=lambda item: (item['project_id'], item['block_number'], item['tx_hash']))


def load_relevant_inputs(retrieval_path, template_path, instance_path, graph_path):
    """Stream the shared Source library, retaining only projects used by retrieval."""
    retrievals = list(read_jsonl(retrieval_path))
    selected_projects = set()
    selected_template_ids = set()
    for retrieval in retrievals:
        for candidate in retrieval.get('selected', []):
            selected_template_ids.add(candidate.get('template_id'))
            if candidate.get('source_project_id'):
                selected_projects.add(candidate['source_project_id'])
    if not selected_projects:
        selected_projects.update(item.get('project_id') for item in read_jsonl(template_path)
                                 if item.get('template_id') in selected_template_ids and item.get('project_id'))
    templates = {item['template_id']: item for item in read_jsonl(template_path)
                 if item.get('project_id') in selected_projects}
    instance_ids = {iid for item in templates.values() for iid in item.get('instance_ids', [])}
    transactions = set()
    for item in read_jsonl(instance_path):
        if item.get('instance_id') in instance_ids:
            transactions.add(item['transaction_id'].lower())
    instances = (item for item in read_jsonl(instance_path) if item.get('instance_id') in instance_ids)
    graphs = LazyGraphStore(graph_path, transactions)
    return retrievals, templates, instances, graphs, {
        'selected_projects': len(selected_projects), 'templates': len(templates),
        'instances': len(instance_ids), 'graphs': len(graphs)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--retrievals', type=Path, default=OUTPUT / 'retrievals.jsonl')
    parser.add_argument('--templates', type=Path, default=OUTPUT / 'behavior_templates.jsonl')
    parser.add_argument('--instances', type=Path, default=OUTPUT / 'behavior_instances.jsonl')
    parser.add_argument('--graphs', type=Path, default=OUTPUT / 'transaction_graphs.jsonl')
    parser.add_argument('--output', type=Path, default=OUTPUT)
    parser.add_argument('--dataset', type=Path, required=True)
    parser.add_argument('--writer-index-dir', type=Path)
    parser.add_argument('--material-root', type=Path, action='append', default=[])
    parser.add_argument('--depth-limit', type=int, default=5)
    parser.add_argument('--node-limit', type=int, default=20000)
    parser.add_argument('--slice-mode', choices=SLICE_MODES, default='recursive')
    args = parser.parse_args()
    if args.depth_limit < 1:
        parser.error('depth-limit must be positive')
    if args.node_limit < 1:
        parser.error('node-limit must be positive')
    retrievals, templates, instances, graphs, loaded = load_relevant_inputs(
        args.retrievals, args.templates, args.instances, args.graphs)
    rows, queue = build_rows(retrievals, templates, instances, graphs, args.dataset,
                             args.writer_index_dir, args.slice_mode, args.depth_limit, args.material_root,
                             args.node_limit)
    write_jsonl(args.output / 'setup_realizations.jsonl', rows)
    write_jsonl(args.output / 'cross_tx_producer_queue.jsonl', queue)
    write_json(args.output / 'setup_recovery_summary.json', {
        'recovery_version': RECOVERY_VERSION, 'slice_mode': args.slice_mode, 'depth_limit': args.depth_limit,
        'node_limit': args.node_limit,
        'writer_index_dir': str(args.writer_index_dir.resolve()) if args.writer_index_dir else None, 'realizations': len(rows),
        'writer_index_fingerprint': index_fingerprint(args.writer_index_dir, templates.values()),
        'material_roots': [str(root.resolve()) for root in args.material_root],
        'evidence_fingerprint': evidence_fingerprint([args.retrievals, args.templates, args.instances, args.graphs]),
        'tasks_with_realizations': len({r['task_id'] for r in rows}),
        'loaded_behavior_evidence': loaded,
        'statuses': dict(Counter(r['analysis']['status'] for r in rows)), 'queued_transactions': len(queue),
        'truncated_realizations': sum(bool(r['analysis'].get('truncated')) for r in rows),
        'realizations_with_internal_producers': sum(bool(r['producers']) for r in rows)})
    print(f"derived {len(rows)} setup realizations; queued {len(queue)} transactions", flush=True)


if __name__ == '__main__':
    main()
