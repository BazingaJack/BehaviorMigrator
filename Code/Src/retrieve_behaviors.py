#!/usr/bin/env python3
"""Retrieve whole behaviors and deterministically compare structural facts."""
from __future__ import annotations

import argparse
import hashlib
import math
import random
from pathlib import Path

from common import PROJECT, OUTPUT, cosine, read_jsonl, sparse_embedding, write_json, write_jsonl
from llm_client import EmbeddingClient, EmbeddingConfig

RETRIEVER_VERSION = 'behavior-retriever/0.5.0'
RETRIEVAL_POLICIES = ('constraint_aware', 'embedding_only', 'disabled', 'random')


def behavior_text(expected):
    parts = [expected.get('goal', '')]
    for field in ('preconditions', 'actions', 'effects', 'return', 'events'):
        for item in expected.get(field, []):
            parts.append((item.get('text') or item.get('description') or '') if isinstance(item, dict) else str(item))
    parts.extend(segment.get('text', '') for segment in expected.get('authority', {}).get('segments', []))
    return ' '.join(dict.fromkeys(part.strip() for part in parts if isinstance(part, str) and part.strip()))


def _roles_match(target, source, mapping, reverse):
    if not isinstance(target, str) or not isinstance(source, str):
        return False
    if target.startswith('parameter:'):
        if not source.startswith('parameter:'):
            return False
        if target in mapping and mapping[target] != source or source in reverse and reverse[source] != target:
            return False
        mapping[target], reverse[source] = source, target
        return True
    return target == source


def fact_matches(target, source, reverse_transfer=False, opposite_direction=False):
    kind = target.get('type')
    if kind != source.get('type'):
        return False
    mapping, reverse = {}, {}
    for field in ('role', 'from', 'to'):
        if field in target:
            source_field = {'from': 'to', 'to': 'from'}.get(field, field) if reverse_transfer else field
            if not _roles_match(target[field], source.get(source_field), mapping, reverse):
                return False
    for field in ('direction', 'asset', 'relation'):
        if field in target:
            expected_value = target[field]
            if field == 'direction' and opposite_direction:
                expected_value = {'increase': 'decrease', 'decrease': 'increase'}.get(expected_value)
            if expected_value != source.get(field):
                return False
    # Source and Target parameter names are local. Amount parameters can be
    # mapped across contracts, while the stored evidence retains both names.
    if 'parameter' in target and not source.get('parameter'):
        return False
    return True


def compare_instance(target, instance):
    facts = instance.get('facts', [])
    matching = [fact for fact in facts if fact_matches(target, fact)]
    if matching:
        return {'status': 'satisfied', 'source_facts': matching}
    kind = target.get('type')
    opposite = []
    if kind == 'state_change':
        opposite = [fact for fact in facts if fact_matches(target, fact, opposite_direction=True)]
    elif kind == 'transfer':
        transfers = [fact for fact in facts if fact.get('type') == 'transfer']
        incoming = [fact for fact in transfers if fact.get('to') == 'caller']
        outgoing = [fact for fact in transfers if fact.get('from') == 'caller']
        if target.get('to') == 'caller' and target.get('from') != 'caller' and not incoming:
            opposite = outgoing
        elif target.get('from') == 'caller' and target.get('to') != 'caller' and not outgoing:
            opposite = incoming
    if opposite:
        return {'status': 'conflict', 'source_facts': opposite}
    return {'status': 'unobserved', 'source_facts': []}


def compare_template(target, summary):
    comparisons = [{'instance_id': instance.get('instance_id'), **compare_instance(target, instance)}
                   for instance in summary.get('instances', [])]
    statuses = [item['status'] for item in comparisons]
    status = ('satisfied' if 'satisfied' in statuses else 'conflict' if statuses and all(s == 'conflict' for s in statuses)
              else 'unobserved')
    return {'status': status, 'instances': comparisons}


def normalize_dense(vector):
    norm = math.sqrt(sum(value * value for value in vector))
    return tuple(value / norm for value in vector) if norm else tuple(0.0 for _ in vector)


def dense_dot(left, right):
    if len(left) != len(right):
        raise ValueError('embedding dimensions do not match')
    return sum(a * b for a, b in zip(left, right))


def dense_cosine(left, right):
    return dense_dot(normalize_dense(left), normalize_dense(right))


def retrieve(expected_behaviors, templates, top_k=50, top_m=3, embeddings=None,
             embedding_name='deterministic semantic hashing', retrieval_policy='constraint_aware'):
    if retrieval_policy not in RETRIEVAL_POLICIES:
        raise ValueError(f'unknown retrieval policy: {retrieval_policy}')
    expected_behaviors, templates = list(expected_behaviors), list(templates)
    queries = [next(value for value in (behavior_text(expected), expected.get('function_signature'), 'unknown function')
                    if isinstance(value, str) and value.strip()) for expected in expected_behaviors]
    if retrieval_policy == 'disabled':
        return [{'task_id': expected['task_id'], 'expected_behavior_id': expected['expected_behavior_id'],
                 'expected_behavior_hash': expected['frozen_hash'], 'query': query, 'top_k': top_k, 'top_m': top_m,
                 'recalled': [], 'selected': [], 'analysis': {'retriever_version': RETRIEVER_VERSION,
                 'retrieval_policy': retrieval_policy, 'recall_embedding': 'disabled', 'selection_policy': 'disabled'}}
                for expected, query in zip(expected_behaviors, queries)]
    if retrieval_policy == 'random':
        rows = []
        ordered = sorted(templates, key=lambda item: item['template_id'])
        for expected, query in zip(expected_behaviors, queries):
            seed = int.from_bytes(hashlib.sha256(('20261120:' + expected['task_id']).encode()).digest(), 'big')
            picked = random.Random(seed).sample(ordered, min(top_m, top_k, len(ordered)))
            selected = [{'template_id': t['template_id'], 'source_project_id': t['project_id'],
                         'source_function': t.get('function', {}).get('signature'),
                         'recall_score': 0.0, 'matched_idf': 0.0, 'conflict_count': 0,
                         'fact_comparisons': [], 'evidence': {}} for t in picked]
            rows.append({'task_id': expected['task_id'], 'expected_behavior_id': expected['expected_behavior_id'],
                         'expected_behavior_hash': expected['frozen_hash'], 'query': query,
                         'top_k': top_k, 'top_m': top_m, 'recalled': selected, 'selected': selected,
                         'analysis': {'retriever_version': RETRIEVER_VERSION, 'retrieval_policy': 'random',
                                      'recall_embedding': 'disabled', 'selection_policy': 'seeded random',
                                      'seed': 20261120}})
        return rows
    descriptions = []
    for template in templates:
        options = (template.get('behavior_summary', {}).get('description'), template.get('function', {}).get('signature'), 'unknown function')
        descriptions.append(next(value for value in options if isinstance(value, str) and value.strip()))
    if embeddings is None:
        source_vectors, query_vectors = [sparse_embedding(t) for t in descriptions], [sparse_embedding(t) for t in queries]
        similarity = cosine
    else:
        source_vectors, query_vectors = embeddings(descriptions, queries)
        if len(source_vectors) != len(templates) or len(query_vectors) != len(queries):
            raise ValueError('embedding response count does not match input')
        source_vectors = [normalize_dense(v) for v in source_vectors]
        query_vectors = [normalize_dense(v) for v in query_vectors]
        similarity = dense_dot
    rows = []
    for expected, query, vector in zip(expected_behaviors, queries, query_vectors):
        facts = expected.get('structural_facts', [])
        idfs = []
        for fact in facts:
            frequency = sum(compare_template(fact, t.get('behavior_summary', {}))['status'] == 'satisfied' for t in templates)
            idfs.append((frequency, math.log((1 + len(templates)) / (1 + frequency)) + 1))
        recalled_indices = sorted(range(len(templates)), key=lambda i: (-similarity(vector, source_vectors[i]), templates[i]['template_id']))[:top_k]
        candidates = []
        for index in recalled_indices:
            template, description = templates[index], descriptions[index]
            comparisons = []
            for fact_index, (fact, (frequency, idf)) in enumerate(zip(facts, idfs)):
                comparisons.append({'fact_index': fact_index, 'target_fact': fact, 'document_frequency': frequency,
                                    'idf': idf, **compare_template(fact, template.get('behavior_summary', {}))})
            matched_idf = sum(c['idf'] for c in comparisons if c['status'] == 'satisfied')
            conflicts = sum(c['status'] == 'conflict' for c in comparisons)
            score = similarity(vector, source_vectors[index])
            candidates.append({'template_id': template['template_id'], 'source_project_id': template['project_id'],
                               'source_function': template.get('function', {}).get('signature'), 'recall_score': score,
                               'matched_idf': matched_idf, 'conflict_count': conflicts, 'fact_comparisons': comparisons,
                               'evidence': {'expected_text': query, 'source_description': description}})
        if retrieval_policy == 'embedding_only':
            ranked = sorted(candidates, key=lambda c: (-c['recall_score'], c['template_id']))
        else:
            ranked = sorted(candidates, key=lambda c: (-c['matched_idf'], c['conflict_count'], -c['recall_score'], c['template_id']))
        rows.append({'task_id': expected['task_id'], 'expected_behavior_id': expected['expected_behavior_id'],
                     'expected_behavior_hash': expected['frozen_hash'], 'query': query, 'top_k': top_k, 'top_m': top_m,
                     'recalled': candidates, 'selected': ranked[:top_m],
                     'analysis': {'retriever_version': RETRIEVER_VERSION, 'retrieval_policy': retrieval_policy,
                                  'recall_embedding': embedding_name,
                                  'selection_policy': 'idf, conflict count, cosine' if retrieval_policy == 'constraint_aware' else 'cosine only',
                                  'idf_formula': 'log((1 + number_of_templates)/(1 + document_frequency)) + 1'}})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expected', type=Path, default=OUTPUT / 'expected_behaviors.jsonl')
    parser.add_argument('--templates', type=Path, default=OUTPUT / 'behavior_templates.jsonl')
    parser.add_argument('--summaries', type=Path, default=OUTPUT / 'behavior_summaries.jsonl')
    parser.add_argument('--output', type=Path, default=OUTPUT)
    parser.add_argument('--top-k', type=int, default=50)
    parser.add_argument('--top-m', type=int, default=3)
    parser.add_argument('--embedding-mode', choices=('deterministic', 'api'), default='deterministic')
    parser.add_argument('--retrieval-policy', choices=RETRIEVAL_POLICIES, default='constraint_aware')
    parser.add_argument('--embedding-cache', type=Path, default=OUTPUT / 'cache')
    parser.add_argument('--embedding-batch-size', type=int, default=64)
    parser.add_argument('--env-file', type=Path, default=PROJECT / '.env')
    args = parser.parse_args()
    if args.top_k <= 0 or args.top_m <= 0 or args.top_m > args.top_k or args.embedding_batch_size <= 0:
        parser.error('require 0 < top-m <= top-k and positive batch size')
    expected, templates = list(read_jsonl(args.expected)), list(read_jsonl(args.templates))
    summaries = {item['template_id']: item for item in read_jsonl(args.summaries)}
    for template in templates:
        if template['template_id'] not in summaries:
            raise ValueError(f"missing behavior summary for {template['template_id']}")
        template['behavior_summary'] = summaries[template['template_id']]
    embedding_function, embedding_name = None, 'deterministic semantic hashing'
    if args.embedding_mode == 'api' and args.retrieval_policy not in ('disabled', 'random'):
        client = EmbeddingClient(EmbeddingConfig.from_environment(args.env_file), args.embedding_cache)
        embedding_function = lambda descriptions, queries: (client.embed(descriptions, args.embedding_batch_size), client.embed(queries, args.embedding_batch_size))
        embedding_name = f'api:{client.config.model}'
    if args.retrieval_policy in ('disabled', 'random'):
        embedding_name = 'disabled'
    rows = retrieve(expected, templates, args.top_k, args.top_m, embedding_function, embedding_name, args.retrieval_policy)
    write_jsonl(args.output / 'retrievals.jsonl', rows)
    write_json(args.output / 'retrieval_summary.json', {'retriever_version': RETRIEVER_VERSION, 'tasks': len(rows),
        'source_templates': len(templates), 'selected_matches': sum(len(row['selected']) for row in rows),
        'tasks_without_match': sum(not row['selected'] for row in rows), 'top_k': args.top_k, 'top_m': args.top_m,
        'embedding_mode': args.embedding_mode, 'embedding': embedding_name, 'retrieval_policy': args.retrieval_policy})
    print(f'retrieved source behaviors for {len(rows)} tasks from {len(templates)} templates', flush=True)


if __name__ == '__main__':
    main()
