#!/usr/bin/env python3
"""Build retrieval summaries from each observed Source call subtree."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import re

from common import PROJECT, OUTPUT, event_topic, read_jsonl, write_json, write_jsonl
from llm_client import LLMClient, LLMConfig

SUMMARY_VERSION = "behavior-summary/2.3.0"
TRANSFER_TOPIC = event_topic('Transfer(address,address,uint256)').lower()
LLM_PROMPT = """Describe the supplied observed behavior summary in one concise sentence for retrieval.
Return a JSON object containing only a non-empty string field description. Do not invent actions,
assets, intentions, conditions, or causal relationships; calls marked uncommitted did not commit effects.
Unknown condition outcomes are not asserted as true or false. Numeric equality is approximate evidence,
not proof that an argument caused a change. This description is not a Target oracle."""


def _addr(value):
    try:
        number = int(value, 16) if isinstance(value, str) else int(value)
        return f'0x{number:040x}' if 0 <= number < 1 << 160 else None
    except (ValueError, TypeError):
        return None


def _number(value):
    if isinstance(value, bool):
        return None
    try:
        return int(value, 0) if isinstance(value, str) else int(value)
    except (TypeError, ValueError):
        return None


def _state_values(state_id, writes):
    before, after = _number(writes[0].get('before_value')), _number(writes[-1].get('actual_value'))
    types = {write.get('storage_type') for write in writes}
    storage_type = next(iter(types)) if len(types) == 1 else None
    match = re.fullmatch(r'(u?int)([0-9]*)', storage_type or '')
    field = re.search(r':F\d+:(\d+)$', state_id)
    bits = int(field.group(1)) * 8 if field else 256
    if match:
        declared_bits = int(match.group(2) or 256)
        if declared_bits != bits:
            match = None
    if before is None or after is None:
        return before, after, None
    if match and match.group(1) == 'int':
        sign = 1 << (bits - 1)
        before = before - (1 << bits) if before >= sign else before
        after = after - (1 << bits) if after >= sign else after
    elif not match and (before >= 1 << (bits - 1) or after >= 1 << (bits - 1)):
        return before, after, None
    return before, after, after - before


def _transfer_event(event):
    if event.get('reverted'):
        return None
    topics = event.get('topics') or []
    data = event.get('data') or ''
    if len(topics) != 3 or str(topics[0]).lower() != TRANSFER_TOPIC:
        return None
    try:
        if len(data.removeprefix('0x')) != 64 or any(len(str(t).removeprefix('0x')) != 64 for t in topics[1:]):
            return None
        source, target = (_addr(int(t, 16)) for t in topics[1:])
        amount = int(data, 16)
        token = _addr(event.get('address'))
        if source is None or target is None or token is None:
            return None
        return source, target, amount, token
    except (TypeError, ValueError):
        return None


def summarize_instance(root, instances):
    """Use committed descendants; key/amount matching uses only recorded values."""
    subtree, pending, seen = [], [root], set()
    while pending:
        item = pending.pop()
        if item['instance_id'] in seen:
            continue
        seen.add(item['instance_id'])
        subtree.append(item)
        for call in reversed(item.get('calls', [])):
            child = instances.get(call.get('callee_instance_id'))
            if child is not None and child.get('transaction_id') == root.get('transaction_id'):
                pending.append(child)
    arguments = root.get('function', {}).get('arguments', [])
    caller = _addr(root.get('sender'))
    contract_addresses = {_addr(frame.get('storage_address')) for frame in subtree}
    contract_addresses.update(_addr(frame.get('code_address')) for frame in subtree)
    contract_addresses.discard(None)
    address_arguments = [(str(a.get('name') or i), _addr(a.get('value'))) for i, a in enumerate(arguments)
                         if a.get('type') == 'address']
    number_arguments = [(str(a.get('name') or i), _number(a.get('value'))) for i, a in enumerate(arguments)
                        if str(a.get('type', '')).startswith(('uint', 'int')) and '[' not in a.get('type', '')]

    def roles(value):
        value = _addr(value)
        if value is None:
            return []
        if value == caller:
            return ['caller']
        found = ['parameter:' + name for name, addr in address_arguments if addr is not None and addr == value]
        if value in contract_addresses:
            found.append('contract')
        return found or ['other']

    def key_roles(row):
        found = []
        for key in row.get('key_words', []):
            value = _addr(int(key, 16))
            if value == caller and value is not None:
                found.append('caller')
            elif value is not None:
                found.extend('parameter:' + name for name, addr in address_arguments if addr is not None and addr == value)
        return list(dict.fromkeys(found))

    facts, states, transfers, guards = [], {}, [], []
    calls = [{'frame_id': frame.get('frame_id'), 'trace_index': call.get('trace_index'),
              'kind': call.get('kind'), 'function': call.get('callee_function'),
              'successful': call.get('successful'), 'committed': call.get('committed'),
              'callee_instance_id': call.get('callee_instance_id')}
             for frame in subtree for call in frame.get('calls', [])]
    conditions = [{'frame_id': frame.get('frame_id'), 'trace_index': condition.get('trace_index'),
                   'text': condition.get('text'), 'outcome': condition.get('outcome'),
                   'evidence': condition.get('evidence')}
                  for frame in subtree if frame.get('analysis', {}).get('committed', True)
                  for condition in frame.get('conditions', [])]
    events = [{'frame_id': frame.get('frame_id'), 'trace_index': event.get('trace_index'),
               'signature': event.get('signature')}
              for frame in subtree if frame.get('analysis', {}).get('committed', True)
              for event in frame.get('events', []) if not event.get('reverted')]
    if not root.get('analysis', {}).get('committed', True):
        return {'instance_id': root['instance_id'], 'function': root.get('function', {}).get('signature'),
                'frames': [f['instance_id'] for f in subtree], 'calls': calls, 'conditions': [], 'events': [],
                'states': [], 'transfers': [], 'guards': [], 'facts': []}
    for frame in subtree:
        if not frame.get('analysis', {}).get('committed', True):
            continue
        decoded_events = [(event, decoded) for event in frame.get('events', [])
                          if (decoded := _transfer_event(event)) is not None]
        transfer_accounts = {address for _, decoded in decoded_events for address in decoded[:2]}
        for write in frame.get('effects', []):
            if not write.get('committed', True) or ':BAL' in write.get('state_id', ''):
                continue
            storage_address = _addr(frame.get('storage_address'))
            token_bookkeeping = any(_addr(int(key, 16)) in transfer_accounts for key in write.get('key_words', []))
            states.setdefault((storage_address or '', write['state_id']), []).append((write, token_bookkeeping))
        for condition in frame.get('conditions', []):
            if condition.get('outcome') is not True and condition.get('evidence') != 'successful_frame_reverting_branch':
                continue
            for read in condition.get('observations', []):
                for role in key_roles(read):
                    fact = {'type': 'guard', 'role': role}
                    facts.append(fact)
                    guards.append({'fact': fact, 'frame_id': frame['frame_id'], 'trace_index': condition.get('trace_index'),
                                   'read_id': read.get('read_id'), 'window_approximate': condition.get('window_approximate', False)})
        for event, decoded in decoded_events:
            source, target, amount, token = decoded
            if source != target and amount > 0:
                transfers.append({'from_address': source, 'to_address': target, 'amount': amount, 'asset': 'token',
                                  'asset_address': token, 'frame_id': frame['frame_id'], 'trace_index': event.get('trace_index'), 'evidence': 'Transfer event'})
        for transfer in frame.get('native_transfers', []):
            source, target, amount = _addr(transfer.get('from')), _addr(transfer.get('to')), _number(transfer.get('value'))
            if transfer.get('committed') and source and target and source != target and amount is not None and amount > 0:
                transfers.append({'from_address': source, 'to_address': target, 'amount': amount, 'asset': 'eth',
                                  'asset_address': None, 'frame_id': frame['frame_id'], 'trace_index': transfer.get('trace_index'), 'evidence': 'SELFDESTRUCT'})
        for call in frame.get('calls', []):
            amount = _number(call.get('value'))
            if call.get('kind') not in ('CALL', 'CREATE', 'CREATE2') or not call.get('committed') or not amount or amount < 0:
                continue
            source, target = _addr(call.get('trace_from')), _addr(call.get('to') or call.get('storage_address'))
            if source and target and source != target:
                transfers.append({'from_address': source, 'to_address': target, 'amount': amount, 'asset': 'eth',
                                  'asset_address': None, 'frame_id': frame['frame_id'], 'trace_index': call.get('trace_index'), 'evidence': 'committed call value'})
    root_value = _number(root.get('function', {}).get('value'))
    if str(root.get('call_type', '')).upper() in ('CALL', 'CREATE', 'CREATE2') and root_value and root_value > 0:
        source, target = _addr(root.get('trace_from')), _addr(root.get('storage_address'))
        if source and target and source != target:
            transfers.append({'from_address': source, 'to_address': target, 'amount': root_value, 'asset': 'eth',
                              'asset_address': None, 'frame_id': root.get('frame_id'), 'trace_index': root.get('begin'), 'evidence': 'committed entry value'})
    state_records = []
    for (storage_address, state_id), entries in sorted(states.items()):
        entries.sort(key=lambda x: (x[0].get('trace_index', 0), x[0].get('sequence', 0)))
        # Separate consecutive runs when the same state is written in both kinds of frames.
        runs = []
        for write, token_bookkeeping in entries:
            if not runs or runs[-1][0] != token_bookkeeping:
                runs.append((token_bookkeeping, []))
            runs[-1][1].append(write)
        for token_bookkeeping, writes in runs:
            before, after, delta = _state_values(state_id, writes)
            rs = list(dict.fromkeys(role for row in writes for role in key_roles(row)))
            direction = 'increase' if delta is not None and delta > 0 else 'decrease' if delta is not None and delta < 0 else None
            state_records.append({'state_id': state_id, 'storage_address': storage_address or None,
                                  'token_bookkeeping': token_bookkeeping, 'roles': rs, 'before': before, 'after': after, 'net_change': delta,
                                  'write_indices': [w.get('trace_index') for w in writes]})
            if token_bookkeeping:
                continue
            for role in rs:
                if direction:
                    facts.append({'type': 'state_key', 'role': role})
                    facts.append({'type': 'state_change', 'role': role, 'direction': direction})
                    for name, value in number_arguments:
                        if value is not None and value == abs(delta):
                            facts.append({'type': 'state_amount', 'role': role, 'direction': direction, 'parameter': name,
                                          'approximation': 'numeric_equality'})
    outgoing, incoming = set(), set()
    for transfer in transfers:
        source_roles, target_roles = roles(transfer['from_address']), roles(transfer['to_address'])
        transfer['from_roles'], transfer['to_roles'] = source_roles, target_roles
        asset_id = (transfer['asset'], transfer['asset_address'])
        if 'caller' in source_roles and transfer['amount'] > 0:
            outgoing.add(asset_id)
        if 'caller' in target_roles and transfer['amount'] > 0:
            incoming.add(asset_id)
        for source in source_roles:
            for target in target_roles:
                base = {'from': source, 'to': target, 'asset': transfer['asset']}
                facts.append({'type': 'transfer', **base})
                for name, value in number_arguments:
                    if value is not None and value == transfer['amount']:
                        facts.append({'type': 'transfer_amount', **base, 'parameter': name, 'approximation': 'numeric_equality'})
    for left in outgoing:
        for right in incoming:
            facts.append({'type': 'asset_relation', 'relation': 'same' if left == right else 'different'})
    unique = {json.dumps(fact, sort_keys=True): fact for fact in facts}
    return {'instance_id': root['instance_id'], 'function': root.get('function', {}).get('signature'),
            'frames': [frame['instance_id'] for frame in subtree], 'calls': calls, 'conditions': conditions, 'events': events,
            'states': state_records,
            'transfers': transfers, 'guards': guards, 'facts': [unique[key] for key in sorted(unique)]}


def deterministic_description(summaries):
    return json.dumps(summaries, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def llm_description(summaries, client):
    def validate(response):
        description = response.get('description')
        if (set(response) != {'description'} or not isinstance(description, str) or not description.strip()
                or '\n' in description.strip() or re.search(r'[.!?]\s+\S', description.strip())):
            raise ValueError('description must be one non-empty sentence')
        return description.strip()
    description, meta = client.complete_json('source_behavior_description', LLM_PROMPT, {'instances': summaries}, validator=validate)
    return description, {'mode': 'llm', **meta}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--templates', type=Path, default=OUTPUT / 'behavior_templates.jsonl')
    parser.add_argument('--instances', type=Path, default=OUTPUT / 'behavior_instances.jsonl')
    parser.add_argument('--output', type=Path, default=OUTPUT)
    parser.add_argument('--mode', choices=('deterministic', 'llm'), default='deterministic')
    parser.add_argument('--workers', type=int, default=1)
    parser.add_argument('--env-file', type=Path, default=PROJECT / '.env')
    parser.add_argument('--llm-cache', type=Path, default=OUTPUT / 'cache' / 'llm')
    args = parser.parse_args()
    if args.workers <= 0:
        parser.error('workers must be positive')
    templates = list(read_jsonl(args.templates))
    instances = {item['instance_id']: item for item in read_jsonl(args.instances)}
    client = LLMClient(LLMConfig.from_environment(args.env_file), args.llm_cache) if args.mode == 'llm' else None

    def process(template):
        summaries = [summarize_instance(instances[i], instances) for i in template['instance_ids']]
        if not summaries:
            raise ValueError('template has no instances')
        failure = None
        description, meta = deterministic_description(summaries), {'mode': 'deterministic'}
        if client:
            try:
                description, meta = llm_description(summaries, client)
            except Exception as error:
                reason = f'{type(error).__name__}: {error}'
                meta['fallback_reason'] = reason
                failure = {'template_id': template['template_id'], 'error': reason, 'fallback': 'deterministic_description'}
        return {'template_id': template['template_id'], 'project_id': template['project_id'],
                'description': description, 'instances': summaries, 'analysis': {'summary_version': SUMMARY_VERSION, **meta}}, failure

    completed, failures = {}, []
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(process, template): (index, template) for index, template in enumerate(templates)}
        for future in as_completed(futures):
            index, template = futures[future]
            try:
                completed[index], failure = future.result()
                if failure:
                    failures.append(failure)
            except Exception as error:
                failures.append({'template_id': template['template_id'], 'error': f'{type(error).__name__}: {error}'})
    rows = [completed[index] for index in sorted(completed)]
    write_jsonl(args.output / 'behavior_summaries.jsonl', rows)
    write_jsonl(args.output / 'behavior_summary_failures.jsonl', failures)
    write_json(args.output / 'behavior_summary_summary.json', {'summary_version': SUMMARY_VERSION, 'mode': args.mode,
        'templates': len(templates), 'summaries': len(rows), 'failures': len(failures),
        'llm_successes': sum(row['analysis']['mode'] == 'llm' for row in rows)})
    print(f'derived {len(rows)}/{len(templates)} behavior summaries; {len(failures)} failures', flush=True)
    if len(rows) != len(templates):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
