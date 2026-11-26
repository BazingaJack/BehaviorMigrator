"""Extract and derive setup from the Source behavior library."""
from __future__ import annotations

import json
import re
from collections import defaultdict

from common import stable_id


def protocol_addresses(dataset, project):
    """Use explicit project deployment and verified Source selection records only."""
    addresses = set()
    reasons = []
    deployment = dataset / 'source' / project / 'build' / 'deployment.json'
    if deployment.is_file():
        data = json.loads(deployment.read_text())
        addresses.update(str(a).lower() for a in data.get('code_versions', {}))
        if data.get('storage_address'):
            addresses.add(data['storage_address'].lower())
    else:
        reasons.append('deployment_missing')
    found = False
    for name in ('frozen_sources.json',):
        path = dataset / 'source_selection' / name
        if not path.is_file():
            continue
        for source in json.loads(path.read_text()).get('sources', []):
            if source.get('project_id') != project:
                continue
            found = True
            for value in [source.get('primary_contract'), source.get('related_contracts')]:
                if isinstance(value, str):
                    addresses.update(a.lower() for a in re.findall(r'0x[0-9a-fA-F]{40}', value))
            for core in source.get('core_version_evidence', []):
                for field in ('address', 'implementation'):
                    value = core.get(field)
                    if isinstance(value, str) and re.fullmatch(r'0x[0-9a-fA-F]{40}', value):
                        addresses.add(value.lower())
                for upgrade in core.get('upgrades', []):
                    if isinstance(upgrade, dict):
                        for field in ('implementation', 'address', 'indexed_value'):
                            value = upgrade.get(field)
                            if isinstance(value, str) and re.fullmatch(r'0x[0-9a-fA-F]{40}', value):
                                addresses.add(value.lower())
                            elif field == 'indexed_value' and isinstance(value, str) and re.fullmatch(r'0x0{24}[0-9a-fA-F]{40}', value):
                                addresses.add('0x' + value[-40:].lower())
    if not found:
        reasons.append('verified_source_selection_missing')
    return addresses, reasons


def subtree(graph, root):
    children = defaultdict(list)
    for edge in graph.get('edges', []):
        if edge.get('type') == 'CALL_DEPENDENCY':
            children[edge['from']].append(edge['to'])
    result, pending = set(), [root]
    while pending:
        node = pending.pop()
        if node not in result:
            result.add(node)
            pending.extend(children[node])
    return result


def word(value):
    try:
        if isinstance(value, str):
            return int(value, 16 if value.startswith('0x') else 10)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    except ValueError:
        pass
    return None


def state_descriptor(access, root, addresses):
    """Describe mapping keys relative to the root call, not a historical account."""
    key = access['state_id']
    owner = key.split(':', 1)[0].lower()
    args = root.get('function', {}).get('arguments', [])
    aliases = defaultdict(list)
    for arg in args:
        value = word(arg.get('value'))
        if value is not None:
            aliases[value].append('arg:' + str(arg.get('name', '')))
    sender = word(root.get('sender'))
    if sender is not None:
        aliases[sender].append('caller')
    keys = []
    for raw in access.get('key_words', []):
        value = word('0x' + raw.removeprefix('0x'))
        if value is None:
            keys.append('unknown')
        elif '0x' + format(value, '040x') in addresses:
            keys.append('protocol:' + '0x' + format(value, '040x'))
        elif value in aliases:
            # Ambiguous aliases remain explicit; no arbitrary unification.
            roles = sorted(set(aliases[value]))
            keys.append(roles[0] if len(roles) == 1 else 'ambiguous:' + '|'.join(roles))
        else:
            keys.append('constant:0x' + format(value, 'x'))
    label = access.get('label', '')
    names = access.get('variable_names') or [re.sub(r'\[[^]]*\]', '', label)]
    name = names[0] if len(names) == 1 else ''
    # Unknown labels cannot generalize hashed slots across different mapping keys.
    identity = name if name and not name.startswith('unnamed_slot(') else key.split(':', 1)[1]
    if key.endswith(':BAL'):
        internal = owner in addresses or any(k.startswith('protocol:') for k in keys)
    else:
        internal = owner in addresses or bool(keys and keys[0].startswith('protocol:'))
    uncertain = not addresses
    return {'owner': owner, 'identity': identity, 'keys': keys, 'label': label,
            'state_id': key, 'scope': 'transient' if key.endswith(':T') else 'internal' if internal else 'unknown' if uncertain else 'external'}


def extract_instance(graph, instance, addresses):
    """Include subtree reads in any ancestor condition window, including child calls."""
    nodes = graph['invocations']
    root_id = instance['instance_id']
    scope = subtree(graph, root_id)
    parents = defaultdict(list)
    for edge in graph.get('edges', []):
        if edge.get('type') == 'CALL_DEPENDENCY':
            parents[edge['to']].append(edge['from'])
    # A condition node scopes a read exactly when it is an ancestor of the
    # read's consumer. Checking the parent chain avoids materializing a full
    # descendant set for every node in every behavior instance.
    ancestor_cache = {}
    def ancestors(node):
        if node not in ancestor_cache:
            found, pending = set(), list(parents.get(node, ()))
            while pending:
                parent = pending.pop()
                if parent not in found:
                    found.add(parent)
                    pending.extend(parents.get(parent, ()))
            ancestor_cache[node] = found
        return ancestor_cache[node]
    reads = []
    requirements = []
    for read in graph.get('reads', []):
        consumer = read.get('consumer')
        if consumer not in scope:
            continue
        desc = state_descriptor(read, instance, addresses)
        reads.append(desc)
        versions = graph.get('versions', {}).get(read['state_id'], [])
        version = read.get('version')
        if not isinstance(version, int) or version >= len(versions):
            continue
        if versions[version].get('writer') in scope:
            continue
        consumer_ancestors = ancestors(consumer)
        for node in sorted(scope):
            if node != consumer and node not in consumer_ancestors:
                continue
            for condition in nodes[node].get('conditions', []):
                window = condition.get('window')
                if not window or not window[0] <= read['trace_index'] <= window[1]:
                    continue
                requirements.append({**desc, 'condition': condition.get('condition_text') or condition.get('text', ''),
                                     'condition_text': condition.get('text', ''),
                                     'outcome': condition.get('outcome', 'UNKNOWN'),
                                     'partial': condition.get('partial', False),
                                     'window_approximate': condition.get('window_approximate', False),
                                     '_observed_value': read.get('actual_value')})
    effects = []
    for node in scope:
        for effect in nodes[node].get('effects', []):
            if not effect.get('committed', True):
                continue
            before, after = effect.get('before_value'), effect.get('actual_value')
            direction = 'unknown'
            if isinstance(before, int) and isinstance(after, int):
                direction = 'increase' if after > before else 'decrease' if after < before else 'unchanged'
            effects.append({**state_descriptor(effect, instance, addresses), 'direction': direction,
                            'establishes_from_zero': before == 0})
    # Eliminate duplicate windows/accesses, retaining all different observed conditions.
    def unique(rows):
        return list({json.dumps(row, sort_keys=True): row for row in rows}.values())
    return {'instance_id': root_id, 'reads': unique(reads), 'requirements': unique(requirements),
            'effects': unique(effects)}


def describe_library(templates, instances, graphs, project_addresses):
    # Existing retrieval templates can merge different paths. Split their
    # instances here without modifying the concurrently maintained miner.
    library = {}
    for template in templates.values():
        project = template['project_id']
        groups = defaultdict(list)
        for iid in template.get('instance_ids', []):
            instance = instances.get(iid)
            if not instance:
                continue
            graph = graphs.get(instance['transaction_id'].lower())
            if graph and iid in graph.get('invocations', {}):
                path = instance.get('path', {}).get('path_id')
                group = (instance.get('code_version'), path)
                groups[group].append(extract_instance(graph, instance, project_addresses.get(project, set())))
        for (version, path), samples in groups.items():
            def union(field):
                combined = {}
                for sample in samples:
                    for item in sample[field]:
                        # Concrete mapping slots and observed values are private
                        # evidence for index queries, not planner inputs.
                        semantic = {k: v for k, v in item.items() if k not in
                                    ('state_id', 'label', '_observed_value', 'establishes_from_zero')}
                        signature = json.dumps(semantic, sort_keys=True)
                        if signature not in combined:
                            combined[signature] = {**item, '_state_ids': [item['state_id']]}
                            if '_observed_value' in item:
                                combined[signature]['_observations'] = [(item['state_id'], item['_observed_value'])]
                        else:
                            row = combined[signature]
                            if item['state_id'] not in row['_state_ids']:
                                row['_state_ids'].append(item['state_id'])
                            if '_observed_value' in item:
                                row['_observations'].append((item['state_id'], item['_observed_value']))
                            if 'establishes_from_zero' in item:
                                row['establishes_from_zero'] |= item['establishes_from_zero']
                return list(combined.values())
            root = instances[samples[0]['instance_id']]
            args = [{'name': a.get('name', ''), 'type': a.get('type', 'unknown')}
                    for a in root.get('function', {}).get('arguments', [])]
            magnitudes = []
            for position, arg in enumerate(args):
                if not re.match(r'^u?int(?:\d+)?$', arg['type']):
                    continue
                values = [word(instances[s['instance_id']].get('function', {}).get('arguments', [])[position].get('value'))
                          for s in samples if position < len(instances[s['instance_id']].get('function', {}).get('arguments', []))]
                values = [abs(v) for v in values if v is not None and v != 0]
                if len(values) >= 2:
                    buckets = sorted(len(str(v)) - 1 for v in values)
                    magnitudes.append({'parameter': arg['name'], 'type': arg['type'],
                                       'typical_decimal_exponent': buckets[len(buckets) // 2], 'samples': len(values)})
            requirements = union('requirements')
            behavior_id = template['template_id'] if len(groups) == 1 else stable_id('path', [template['template_id'], version, path])
            library[behavior_id] = {'template_id': behavior_id, 'retrieval_template_id': template['template_id'],
                'project_id': project, 'code_version': version, 'path_id': path,
                'successful': root.get('return', {}).get('successful', not bool(root.get('analysis', {}).get('error'))),
                'function': root.get('function', {}).get('signature', ''), 'arguments': args,
                'requirements': requirements, 'effects': union('effects'), 'reads': union('reads'),
                'instance_ids': [sample['instance_id'] for sample in samples], 'magnitude_reference': magnitudes,
                'admin_guarded': any(re.search(r'\b(owner|admin)\b', r['condition'], re.I) for r in requirements)}
    return library


def describe_library_stream(templates, instance_rows, graphs, project_addresses, writer_indexes=None):
    """Aggregate behavior evidence one JSONL instance at a time."""
    instance_templates = defaultdict(list)
    for template in templates.values():
        for rank, iid in enumerate(template.get('instance_ids', [])):
            instance_templates[iid].append((template['template_id'], rank))
    groups = {}
    refs = {}
    for instance in instance_rows:
        iid = instance.get('instance_id')
        tids = instance_templates.get(iid)
        if not tids:
            continue
        refs[iid] = {'instance_id': iid, 'transaction_id': instance['transaction_id'],
                     'source': instance.get('source')}
        tx = instance['transaction_id'].lower()
        graph = graphs.get(tx)
        if not graph or iid not in graph.get('invocations', {}):
            continue
        for tid, rank in tids:
            template = templates[tid]
            project = template['project_id']
            path = instance.get('path', {}).get('path_id')
            version = instance.get('code_version')
            key = (tid, version, path)
            state = groups.setdefault(key, {'template': template, 'instance_ids': [], 'root': None,
                'root_rank': None, 'requirements': {}, 'effects': {}, 'reads': {}, 'magnitudes': defaultdict(list)})
            extracted = extract_instance(graph, instance, project_addresses.get(project, set()))
            state['instance_ids'].append(iid)
            if state['root_rank'] is None or rank < state['root_rank']:
                state['root'] = instance
                state['root_rank'] = rank
            for field in ('requirements', 'effects', 'reads'):
                for item in extracted[field]:
                    semantic = {k: v for k, v in item.items() if k not in
                                ('state_id', 'label', '_observed_value', 'establishes_from_zero')}
                    signature = json.dumps(semantic, sort_keys=True)
                    row = state[field].get(signature)
                    if row is None:
                        row = {**item, '_state_ids': {item['state_id']}}
                        if field == 'requirements' and '_observed_value' in item:
                            row['_all_observations_deployment'] = observation_is_deployment(
                                project, item['state_id'], item['_observed_value'], writer_indexes)
                        state[field][signature] = row
                    else:
                        row['_state_ids'].add(item['state_id'])
                        if field == 'requirements' and '_observed_value' in item:
                            row['_all_observations_deployment'] &= observation_is_deployment(
                                project, item['state_id'], item['_observed_value'], writer_indexes)
                        if 'establishes_from_zero' in item:
                            row['establishes_from_zero'] |= item['establishes_from_zero']
            args = instance.get('function', {}).get('arguments', [])
            for pos, arg in enumerate(args):
                if re.match(r'^u?int(?:\d+)?$', arg.get('type', '')):
                    value = word(arg.get('value'))
                    if value:
                        state['magnitudes'][pos].append(abs(value))
    library = {}
    for (tid, version, path), state in groups.items():
        template, root = state['template'], state['root']
        args = [{'name': a.get('name', ''), 'type': a.get('type', 'unknown')}
                for a in root.get('function', {}).get('arguments', [])]
        magnitudes = []
        for pos, arg in enumerate(args):
            values = state['magnitudes'].get(pos, [])
            if len(values) >= 2:
                buckets = sorted(len(str(v)) - 1 for v in values)
                magnitudes.append({'parameter': arg['name'], 'type': arg['type'],
                                   'typical_decimal_exponent': buckets[len(buckets) // 2], 'samples': len(values)})
        # Preserve the established ID rule: only unsplit templates retain their ID.
        group_count = sum(1 for group_tid, _, _ in groups if group_tid == tid)
        behavior_id = tid if group_count == 1 else stable_id('path', [tid, version, path])
        def finalize(rows):
            result = []
            for row in rows.values():
                row['_state_ids'] = sorted(row['_state_ids'])
                result.append(row)
            return result
        requirements = finalize(state['requirements'])
        library[behavior_id] = {'template_id': behavior_id, 'retrieval_template_id': tid,
            'project_id': template['project_id'], 'code_version': version, 'path_id': path,
            'successful': root.get('return', {}).get('successful', not bool(root.get('analysis', {}).get('error'))),
            'function': root.get('function', {}).get('signature', ''), 'arguments': args,
            'requirements': requirements, 'effects': finalize(state['effects']),
            'reads': finalize(state['reads']),
            'instance_ids': sorted(state['instance_ids'], key=lambda iid: next(
                rank for template_id, rank in instance_templates[iid] if template_id == tid)),
            'magnitude_reference': magnitudes,
            'admin_guarded': any(re.search(r'\b(owner|admin)\b', r.get('condition', ''), re.I) for r in requirements)}
    return library, refs


def observation_is_deployment(project, state, value, writer_indexes):
    if value is None or ':F' in state:
        return False
    index = (writer_indexes or {}).get(project) or {}
    return any(writer.get('deployment') and writer.get('post_value') == value
               for writer in index.get('state_keys', {}).get(state, []))


def _role(key):
    return key == 'caller' or key.startswith('arg:')


def instantiate(state, bindings):
    return {**state, 'keys': [bindings.get(k, k) for k in state['keys']]}


def unify(effect, requirement, bindings):
    """Unify producer key roles against an already-instantiated consumer state."""
    if (effect['owner'], effect['identity'], len(effect['keys'])) != (requirement['owner'], requirement['identity'], len(requirement['keys'])):
        return None
    result = dict(bindings)
    for left, right in zip(effect['keys'], requirement['keys']):
        if left.startswith('ambiguous:') or right.startswith('ambiguous:') or 'unknown' in (left, right):
            return None
        if _role(left):
            if left in result and result[left] != right:
                return None
            result[left] = right
        elif left != right:
            return None
    return result


def same_state(left, right):
    return (left['owner'], left['identity'], left['keys']) == (right['owner'], right['identity'], right['keys'])


def derive(focal_id, library, index=None, depth_limit=5, node_limit=20000):
    """Select low-cost steps in the behavior dependency graph, retaining unresolved conditions."""
    focal = library[focal_id]
    project = focal['project_id']
    behaviors = [b for b in library.values() if b['project_id'] == project and b.get('successful', True)]
    producers = defaultdict(list)
    for candidate in behaviors:
        for effect in candidate['effects']:
            producers[(effect['owner'], effect['identity'], len(effect['keys']))].append((candidate, effect))
    memo = {}
    nodes = 0
    truncated = False
    def resolve(behavior, bindings, ancestors, depth):
        nonlocal nodes, truncated
        memo_key = (behavior['template_id'], tuple(sorted(bindings.items())),
                    tuple(sorted(ancestors)), depth)
        if memo_key in memo:
            return memo[memo_key]
        if nodes >= node_limit:
            truncated = True
            return {'steps': [], 'sources': [], 'issues': ['search_node_limit'], 'cost': 0, 'truncated': True}
        nodes += 1
        steps, sources, issues, cost = [], [], [], 0
        local_truncated = False
        consumer = {'template_id': behavior['template_id'], 'roles': bindings}
        for requirement in behavior['requirements']:
            if nodes >= node_limit:
                truncated = local_truncated = True
                issues.append('search_node_limit')
                break
            req = instantiate(requirement, bindings)
            if req['scope'] in ('external', 'transient'):
                sources.append({'consumer': consumer, 'requirement': req, 'kind': req['scope']})
                continue
            if req['scope'] == 'unknown':
                issues.append('state_scope_unknown')
                sources.append({'consumer': consumer, 'requirement': req, 'kind': 'unresolved', 'reason': 'state_scope_unknown'})
                continue
            # Constructor writes are established only when the relevant indexed
            # state was actually written during deployment; its predicate still
            # needs numeric validation by the planner.
            def deployment_matches(state, value):
                if value is None:
                    return False
                if ':F' in state:
                    return False  # Whole-slot index is insufficient for packed values.
                writers = (index or {}).get('state_keys', {}).get(state, [])
                return any(w.get('deployment') and w.get('post_value') == value for w in writers)
            if req.get('_all_observations_deployment') or (req.get('_observations') and all(
                    deployment_matches(state, value) for state, value in req['_observations'])):
                sources.append({'consumer': consumer, 'requirement': req, 'kind': 'deployment', 'predicate_unverified': True})
                issues.append('deployment_predicate_unverified')
                continue
            candidates = []
            if depth < depth_limit:
                for candidate, effect in producers.get((req['owner'], req['identity'], len(req['keys'])), ()):
                    if nodes >= node_limit:
                        truncated = local_truncated = True
                        break
                    if candidate['template_id'] in ancestors:
                        continue
                    mapped = unify(effect, req, {})
                    if mapped is None or effect['direction'] == 'unchanged':
                        continue
                    # A state update observed only from nonzero is usable only
                    # when the candidate itself requires the previous state.
                    if not effect['establishes_from_zero'] and not any(
                            unify(effect, pre, {}) is not None for pre in candidate['requirements']):
                        continue
                    symbol = stable_id('step', [candidate['template_id'], mapped])
                    for k in ['caller'] + ['arg:' + a['name'] for a in candidate['arguments']]:
                        mapped.setdefault(k, symbol + ':' + k)
                    child = resolve(candidate, mapped, ancestors | {candidate['template_id']}, depth + 1)
                    missing_count = sum(issue != 'deployment_predicate_unverified' for issue in child['issues'])
                    candidates.append((missing_count, 1 + child['cost'], candidate['template_id'], json.dumps(mapped, sort_keys=True), candidate, mapped, child))
                    if child.get('truncated'):
                        local_truncated = True
                        break
            if not candidates:
                issue = 'depth_limit' if depth >= depth_limit else 'no_establishing_behavior'
                issues.append(issue)
                sources.append({'consumer': consumer, 'requirement': req, 'kind': 'unresolved', 'reason': issue})
                continue
            _, _, _, _, selected, mapped, child = min(candidates, key=lambda x: x[:4])
            issues.extend(child['issues'])
            steps.extend(child['steps'])
            steps.append({'template_id': selected['template_id'], 'function': selected['function'],
                          'arguments': selected['arguments'], 'roles': mapped,
                          'effects': [instantiate(e, mapped) for e in selected['effects']],
                          'reads': [instantiate(r, mapped) for r in selected['reads']],
                          'requirements': [instantiate(r, mapped) for r in selected['requirements']],
                          'admin_guarded': selected['admin_guarded']})
            sources.extend(child['sources'])
            sources.append({'consumer': consumer, 'requirement': req, 'kind': 'behavior', 'template_id': selected['template_id'], 'roles': mapped})
            cost += 1 + child['cost']
        result = {'steps': steps, 'sources': sources, 'issues': issues, 'cost': cost,
                  'truncated': local_truncated}
        memo[memo_key] = result
        return result
    root_roles = {'caller': 'focal:caller'}
    root_roles.update({'arg:' + a['name']: 'focal:arg:' + a['name'] for a in focal['arguments']})
    result = resolve(focal, root_roles, {focal_id}, 0)
    # Merge identical instantiated behavior calls while preserving dependencies.
    seen, steps = set(), []
    for step in result['steps']:
        identity = json.dumps([step['template_id'], step['roles']], sort_keys=True)
        if identity not in seen:
            seen.add(identity)
            steps.append(step)
    focal_reads = [instantiate(r, root_roles) for r in focal['reads']]
    all_reads = [s['reads'] for s in steps] + [focal_reads]
    edges = []
    for i, producer in enumerate(steps):
        for j in range(i + 1, len(all_reads)):
            if any(same_state(effect, read) for effect in producer['effects'] for read in all_reads[j]):
                edges.append({'from': i, 'to': j})
    # Check every required state and flag overwrites: the
    # observed sign alone cannot prove a later write preserves a predicate.
    validation = list(result['issues'])
    root_step = {'template_id': focal_id, 'roles': root_roles,
                 'requirements': [instantiate(r, root_roles) for r in focal['requirements']]}
    for position, step in enumerate(steps + [root_step]):
        consumer = {'template_id': step['template_id'], 'roles': step['roles']}
        for req in step['requirements']:
            if req['scope'] in ('external', 'transient'):
                continue
            sources = [s for s in result['sources'] if s['consumer'] == consumer and s['requirement'] == req]
            source = sources[0] if sources else None
            writers = [i for i, prev in enumerate(steps[:position])
                       if any(same_state(effect, req) for effect in prev['effects'])]
            if source is None or source['kind'] == 'unresolved':
                validation.append('missing_source:' + req['label'])
                continue
            if source['kind'] == 'deployment':
                if writers:
                    validation.append('intervening_write_unverified:' + req['label'])
            elif source['kind'] == 'behavior':
                expected = [i for i in writers if steps[i]['template_id'] == source['template_id']
                            and steps[i]['roles'] == source['roles']]
                if not expected:
                    validation.append('missing_source:' + req['label'])
                    continue
                if writers and writers[-1] != expected[-1]:
                    validation.append('intervening_write_unverified:' + req['label'])
            validation.append('numeric_predicate_unverified:' + req['label'])
    if truncated:
        validation.append('search_node_limit')
    return {'steps': steps, 'edges': edges, 'sources': result['sources'], 'issues': sorted(set(validation)),
            'missing': [s['requirement'] for s in result['sources'] if s['kind'] == 'unresolved'],
            'cost': len(steps), 'truncated': truncated, 'search_nodes': nodes}


def source_relations(dataset, graph, instance, material_roots=()):
    """Collect Source function/helper code for condition operands from compiler ASTs."""
    selected = defaultdict(lambda: {'conditions': set(), 'selectors': set()})
    for node_id in subtree(graph, instance['instance_id']):
        node = graph['invocations'][node_id]
        ref = node.get('material_ref')
        if ref:
            selected[ref]['conditions'].update(c.get('condition_id') for c in node.get('conditions', []) if c.get('condition_id') is not None)
            selector = node.get('function', {}).get('selector')
            if selector:
                selected[ref]['selectors'].add(selector.lower().removeprefix('0x'))
    excerpts = []
    for ref, targets in selected.items():
        condition_ids = targets['conditions']
        roots = [*material_roots, dataset] if instance.get('source') == 'cross_tx_producer' else [dataset, *material_roots]
        bases = [(root / ref).resolve() for root in roots if (root / ref).resolve().is_relative_to(root.resolve())]
        base = next((path for path in bases if (path / 'standard_input.json').is_file()
                     and (path / 'standard_output.json').is_file()), None)
        if base is None:
            continue
        input_path, output_path = base / 'standard_input.json', base / 'standard_output.json'
        input_data, output_data = json.loads(input_path.read_text()), json.loads(output_path.read_text())
        source_by_id = {item.get('id'): name for name, item in output_data.get('sources', {}).items()}
        functions, owners = {}, {}
        def walk(obj, owner=None):
            if isinstance(obj, list):
                for child in obj:
                    walk(child, owner)
            elif isinstance(obj, dict):
                if obj.get('nodeType') in ('FunctionDefinition', 'ModifierDefinition'):
                    owner = obj.get('id')
                    functions[owner] = obj
                if obj.get('id') is not None and owner is not None:
                    owners[obj['id']] = owner
                for child in obj.values():
                    if isinstance(child, (dict, list)):
                        walk(child, owner)
        for source in output_data.get('sources', {}).values():
            walk(source.get('ast', {}))
        pending = [owners[c] for c in condition_ids if c in owners]
        pending.extend(fid for fid, fn in functions.items()
                       if fn.get('functionSelector', '').lower() in targets['selectors'])
        seen = set()
        def referenced(obj):
            if isinstance(obj, list):
                for child in obj:
                    yield from referenced(child)
            elif isinstance(obj, dict):
                if obj.get('referencedDeclaration') in functions:
                    yield obj['referencedDeclaration']
                for child in obj.values():
                    if isinstance(child, (dict, list)):
                        yield from referenced(child)
        while pending:
            function_id = pending.pop()
            if function_id in seen or function_id not in functions:
                continue
            seen.add(function_id)
            fn = functions[function_id]
            pending.extend(referenced(fn))
            try:
                offset, length, source_id = map(int, fn.get('src', '').split(':'))
                name = source_by_id[source_id]
                content = input_data['sources'][name]['content'].encode('utf-8')
                text = content[offset:offset + length].decode('utf-8')
            except (ValueError, KeyError, UnicodeDecodeError):
                continue
            excerpts.append({'file': name, 'function': fn.get('name', ''), 'source': text})
    return list({json.dumps(x, sort_keys=True): x for x in excerpts}.values())


def public_state(state):
    """Remove observed numbers and concrete mapping slots from planner evidence."""
    result = {key: state[key] for key in ('owner', 'identity', 'keys', 'scope', 'condition',
              'condition_text', 'outcome', 'partial', 'window_approximate', 'direction',
              'establishes_from_zero') if key in state}
    result['keys'] = [stable_id('key', key) if key.startswith(('constant:', 'protocol:')) else key
                      for key in state['keys']]
    result['label'] = state['identity'] + ''.join('[' + key + ']' for key in result['keys'])
    result['variable_names'] = [state['identity']]
    return result


def missing_writer_queue(project, requirements, index):
    """Find indexed transactions that may establish unresolved physical slots."""
    queued = {}
    for req in requirements:
        for state_id in req.get('_state_ids', [req['state_id']]):
            index_id = state_id.split(':F', 1)[0]
            for row in (index or {}).get('state_keys', {}).get(index_id, []):
                if row.get('deployment'):
                    continue
                tx = row['tx_hash'].lower()
                entry = queued.setdefault(tx, {'project_id': project, 'tx_hash': tx,
                    'block_number': row['block_number'], 'source': 'behavior_derivation', 'state_ids': []})
                if index_id not in entry['state_ids']:
                    entry['state_ids'].append(index_id)
    return list(queued.values())
