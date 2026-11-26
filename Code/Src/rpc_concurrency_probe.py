"""Guarded, fixed-count RPC probes. No Source collection and no raw credential logs."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime as dt
import json
import multiprocessing as mp
import os
from pathlib import Path
import queue
import resource
import threading
import time

from build_dataset import opcode_trace_options
from validate_rpc import request, inspect_opcode, inspect_call

EXIT = {'complete': 0, 'plateau': 0, 'rate_limit': 20, 'access_denied': 21,
        'no_progress': 22, 'network_or_provider_errors': 23, 'validation_mismatch': 24,
        'local_memory': 25, 'internal_error': 26, 'budget_exhausted': 27}


def write_json(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, indent=2); stream.write('\n')


def stop_reason(meta):
    if meta.get('error_category') == 'access_denied' or meta.get('error_code') == -32053 or meta.get('http_status') in (401, 402, 403):
        return 'access_denied'
    if meta.get('ok') and not meta.get('valid_trace'):
        return 'validation_mismatch'
    return None


def persistent_failure(results):
    """Three consecutive failures, or at least three in the last 20 completions."""
    recent = results[-20:]
    failures = [r for r in recent if not r.get('ok')]
    consecutive = len(recent) >= 3 and all(not r.get('ok') for r in recent[-3:])
    sustained = len(recent) == 20 and len(failures) >= 3
    if not (consecutive or sustained):
        return None
    triggering = recent[-3:] if consecutive else failures
    return 'rate_limit' if all(r.get('error_category') == 'rate_limit' or r.get('http_status') == 429 for r in triggering) else 'network_or_provider_errors'


class TransientRequestError(Exception):
    """Skip this metadata query's block, without retrying the same request."""


def percentile(values, fraction):
    if not values:
        return None
    values = sorted(values)
    pos = (len(values)-1)*fraction
    low = int(pos); high = min(low+1, len(values)-1)
    return round(values[low] + (values[high]-values[low])*(pos-low), 4)


def distribution(values):
    return {name: percentile(values, fraction) for name, fraction in [('p50', .5), ('p90', .9), ('p95', .95), ('p99', .99), ('max', 1)]}


def memory_state(pid):
    """Parent + one isolated child; child contains threads, no grandchildren."""
    rss = 0
    for process_id in (os.getpid(), pid):
        try:
            for line in Path(f'/proc/{process_id}/status').read_text().splitlines():
                if line.startswith('VmRSS:'):
                    rss += int(line.split()[1])*1024
        except FileNotFoundError:
            pass
    available = next(int(line.split()[1])*1024 for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith('MemAvailable:'))
    return rss, available


def child_run(urls, headers, jobs, workers, output, delay, messages, modes=('opcode', 'call'), strict_retries=False):
    parse_lock = threading.Lock()
    stopped = threading.Event()
    state_lock = threading.Lock()
    consecutive = [0]
    def trace(job):
        index, sample, kind = job
        if delay:
            time.sleep(delay)
        if stopped.is_set():
            return
        messages.put(('started', index, time.monotonic()))
        options = dict(opcode_trace_options(), timeout='120s') if kind == 'opcode' else {'tracer': 'callTracer', 'tracerConfig': {'withLog': True}, 'timeout': '120s'}
        inspector = inspect_opcode if kind == 'opcode' else inspect_call
        attempts = []
        for attempt in range(1, 4 if strict_retries else 2):
            if stopped.is_set():
                return
            checked, meta = request(urls[(index//len(modes)) % len(urls)], 'debug_traceTransaction', [sample['transaction_hash'], options], timeout=150,
                                    headers=headers, spool_dir=output, parse_lock=parse_lock,
                                    inspector=lambda result: inspector(result, sample))
            if checked is not None:
                meta.update(checked)
            attempts.append(dict(meta, endpoint_index=(index//len(modes)) % len(urls), attempt=attempt, retry_count=attempt-1))
            if not strict_retries:
                break
            fatal = stop_reason(meta)
            limited = meta.get('error_category') == 'rate_limit' or meta.get('http_status') == 429
            with state_lock:
                consecutive[0] = 0 if meta.get('ok') else consecutive[0] + 1
                if fatal is None and not meta.get('ok') and (consecutive[0] >= 5 or attempt == 3):
                    fatal = 'rate_limit' if limited else 'network_or_provider_errors'
                if fatal:
                    stopped.set()
                messages.put(('attempt', index, attempts[-1], fatal))
            if fatal:
                return
            if meta.get('ok'):
                break
            time.sleep(2 ** (attempt-1))
        meta['attempts'] = attempts
        if stop_reason(meta):
            stopped.set()
        messages.put(('result', index, meta))
    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(trace, job) for job in jobs]
            for future in as_completed(futures):
                future.result()
        messages.put(('done', resource.getrusage(resource.RUSAGE_SELF).ru_utime + resource.getrusage(resource.RUSAGE_SELF).ru_stime))
    except BaseException as error:
        messages.put(('internal_error', type(error).__name__))


def run_level(probe, samples, args, output, workers, modes=('opcode', 'call')):
    output.mkdir(exist_ok=False)
    jobs = [(len(modes)*i + offset, sample, kind) for i, sample in enumerate(samples) for offset, kind in enumerate(modes)]
    # fork inherits credentials privately; no endpoint appears in argv or output.
    context = mp.get_context('fork'); messages = context.Queue()
    child = context.Process(target=child_run, args=(probe.urls, probe.headers, jobs, workers, output, args.delay, messages, modes, getattr(args, 'strict_retries', False)))
    started = time.monotonic(); last_completed = started
    child.start()
    rows = {}; completed = []; requested = set(); reason = 'complete'; attempt_count = 0
    peak_rss = 0; min_available = None; cpu_seconds = None; peak_in_flight = 0
    with (output / 'requests.jsonl').open('x') as events, (output / 'trace_results.jsonl').open('x') as pairs, (output / 'resources.jsonl').open('x') as resources:
        last_resource = 0
        try:
            while True:
                now = time.monotonic()
                rss, available = memory_state(child.pid)
                peak_rss = max(peak_rss, rss)
                min_available = available if min_available is None else min(min_available, available)
                if now-last_resource >= 5:
                    resources.write(json.dumps({'elapsed_seconds': round(now-started, 3), 'rss_bytes': rss, 'available_bytes': available})+'\n'); resources.flush(); last_resource = now
                if rss > args.memory_limit_mb*1024**2 or available < args.available_floor_mb*1024**2:
                    reason = 'local_memory'; break
                if now-last_completed > args.watchdog_seconds:
                    reason = 'no_progress'; break
                try:
                    event = messages.get(timeout=.5)
                except queue.Empty:
                    if not child.is_alive():
                        reason = 'internal_error'; break
                    continue
                if event[0] == 'started':
                    requested.add(event[1]); peak_in_flight = max(peak_in_flight, len(requested)-len(completed)); continue
                if event[0] == 'attempt':
                    _, index, meta, fatal = event
                    attempt_count += 1
                    if meta.get('ok'):
                        last_completed = time.monotonic()
                    _, sample, kind = jobs[index]
                    events.write(json.dumps({'request_index': index, 'transaction_hash': sample['transaction_hash'], 'kind': kind, **meta})+'\n'); events.flush()
                    if fatal:
                        reason = fatal; break
                    continue
                if event[0] == 'done':
                    cpu_seconds = event[1]; break
                if event[0] == 'internal_error':
                    reason = 'internal_error'; break
                _, index, meta = event
                if not getattr(args, 'strict_retries', False):
                    last_completed = time.monotonic()
                _, sample, kind = jobs[index]
                item = {'request_index': index, 'transaction_hash': sample['transaction_hash'], 'kind': kind, **meta}
                completed.append(item)
                if not getattr(args, 'strict_retries', False):
                    events.write(json.dumps(item)+'\n'); events.flush()
                sample_index = index//len(modes)
                row = rows.setdefault(sample_index, {**{k:v for k,v in sample.items() if k != 'receipt_logs'}, 'provider': probe.provider, 'endpoint_index': sample_index % len(probe.urls)})
                row[kind] = meta
                if all(mode in row for mode in modes):
                    pairs.write(json.dumps(row)+'\n'); pairs.flush()
                reason = stop_reason(meta) or 'complete'
                if reason != 'complete':
                    break
                persistent = None if getattr(args, 'strict_retries', False) else persistent_failure(completed)
                if persistent:
                    reason = persistent; break
        finally:
            if child.is_alive():
                if reason == 'complete':
                    child.join(timeout=2)
                if child.is_alive():
                    child.terminate(); child.join(timeout=3)
                if child.is_alive():
                    child.kill(); child.join()
            else:
                child.join()
            # Drain already-dispatched count events; completed records after stop are
            # deliberately not admitted. In-flight requests may still incur credits.
            while True:
                try:
                    event = messages.get_nowait()
                except queue.Empty:
                    break
                if event[0] == 'started':
                    requested.add(event[1])
            messages.close()
    wall = time.monotonic()-started
    valid = sum(r.get('valid_trace', False) for r in completed)
    if reason == 'complete' and len(completed) != len(jobs):
        reason = 'network_or_provider_errors'
    complete_pairs = [r for r in rows.values() if 'opcode' in r and 'call' in r]
    summary = {'provider': probe.provider, 'workers': workers, 'configured_endpoints': len(probe.urls), 'transactions': len(samples), 'unique_transactions': len({r['transaction_hash'] for r in samples}), 'trace_modes': list(modes),
               'gas_used_distribution': distribution([r['gas_used'] for r in samples]), 'planned_requests': len(jobs),
               'max_in_flight_requests': peak_in_flight, 'requests_dispatched': len(requested), 'requests_completed': len(completed),
               'in_flight_or_unrecorded_at_stop': len(requested)-len(completed),
               'successful_requests': sum(r.get('ok', False) for r in completed), 'valid_traces': valid, 'actual_attempts': attempt_count if getattr(args, 'strict_retries', False) else len(completed),
               'completion_status': 'completed_with_errors' if reason=='complete' and valid<len(jobs) else reason,
               'transient_errors': sum(not r.get('ok') for r in completed),
               'both_valid': sum(r['opcode'].get('valid_trace', False) and r['call'].get('valid_trace', False) for r in complete_pairs),
               'opcode_http_success': sum(r['kind']=='opcode' and r.get('ok', False) for r in completed),
               'call_http_success': sum(r['kind']=='call' and r.get('ok', False) for r in completed),
               'error_categories': dict(Counter(r.get('error_category', r.get('error_type', 'validation_mismatch')) for r in completed if not r.get('valid_trace'))),
               'error_codes': dict(Counter(str(r.get('error_code')) for r in completed if not r.get('ok'))),
               'wall_seconds': round(wall, 3), 'valid_traces_per_second': valid/wall,
               'latency_seconds': {kind: distribution([r['elapsed_seconds'] for r in completed if r['kind']==kind]) for kind in ('opcode','call')},
               'parse_wait_seconds': distribution([r.get('parse_wait_seconds', 0) for r in completed]),
               'validation_seconds_total': sum(r.get('validation_seconds', 0) for r in completed),
               'response_bytes': sum(r.get('response_bytes', 0) for r in completed),
               'response_mib_per_second': sum(r.get('response_bytes', 0) for r in completed)/wall/1024**2,
               'process_cpu_seconds': cpu_seconds, 'cpu_cores_used_average': cpu_seconds/wall if cpu_seconds is not None else None,
               'peak_parent_child_rss_mb': round(peak_rss/1024**2, 2), 'minimum_available_mb': round(min_available/1024**2, 2),
               'stop_reason': reason, 'exit_code': EXIT[reason], 'memory_limit_mb': args.memory_limit_mb,
               'available_floor_mb': args.available_floor_mb, 'watchdog_seconds': args.watchdog_seconds,
               'validation': 'unchanged inspect_opcode/inspect_call; streamed downloads, one parser; retries enabled' if getattr(args, 'strict_retries', False) else 'unchanged inspect_opcode/inspect_call; streamed downloads, one parser; no retries',
               'bottleneck': 'local_memory' if reason=='local_memory' else 'provider_rate_limit' if reason=='rate_limit' else 'undetermined',
               'measurement_note': 'wall time includes download, queued parsing and full validation; payload throughput alone does not establish link saturation'}
    write_json(output / 'summary.json', summary)
    print(json.dumps(summary), flush=True)
    return summary


def guarded_history(probe, samples, args):
    summary = run_level(probe, samples, args, args.output / 'level', args.workers)
    write_json(args.output / 'summary.json', summary)
    return summary['exit_code']


def prepare_samples(probe, args):
    """Bounded public receipt scan, round-robin years; never repeat a transaction."""
    routers = {address.lower() for address in getattr(args, 'router', [])}
    YEAR_BLOCKS = {2020: 11_000_000, 2021: 12_600_000, 2022: 14_800_000, 2023: 17_400_000}
    seen = set()
    for path in args.exclude_samples:
        seen.update(r['transaction_hash'] for r in json.loads(path.read_text()))
    samples = []; calls = 0; metadata_results = []; skipped_blocks = []
    target = args.requests_per_level//2 * len(args.levels)
    # Hard reserve for all planned trace requests and metadata; all attempts count.
    allowance = args.request_budget - args.requests_per_level*len(args.levels)
    write_json(args.output / 'plan.json', {'target_transactions': target, 'trace_requests': args.requests_per_level*len(args.levels), 'metadata_request_allowance': allowance,
               'levels': args.levels, 'requests_per_level': args.requests_per_level, 'request_budget': args.request_budget,
               'exclusion_files': [str(p) for p in args.exclude_samples], 'selection': 'successful router receipts in round-robin year/block order; no gas cutoff'})
    started = time.monotonic(); reason = 'complete'
    with (args.output / 'metadata_requests.jsonl').open('x') as stream:
        def rpc(method, params):
            nonlocal calls, reason
            if calls >= allowance:
                reason = 'budget_exhausted'; raise RuntimeError(reason)
            calls += 1
            value, meta = request(probe.urls[0], method, params, timeout=150, headers=probe.headers)
            stream.write(json.dumps({'request_index': calls, 'method': method, **meta})+'\n'); stream.flush()
            metadata_results.append(meta)
            if not meta.get('ok'):
                fatal = stop_reason(meta) or persistent_failure(metadata_results)
                if fatal:
                    reason = fatal; raise RuntimeError(reason)
                raise TransientRequestError()

            return value
        try:
            for offset in range(500):
                for year, start in YEAR_BLOCKS.items():
                    number = start+offset
                    try:
                        receipts = rpc('eth_getBlockReceipts', [hex(number)])
                        eligible = [r for r in receipts if r.get('status')=='0x1' and (r.get('to') or '').lower() in routers and r['transactionHash'] not in seen]
                        if not eligible:
                            continue
                        block = rpc('eth_getBlockByNumber', [hex(number), False])
                    except TransientRequestError:
                        skipped_blocks.append({'year': year, 'block': number, 'reason': 'isolated metadata request failure'})
                        continue
                    timestamp = int(block['timestamp'], 16)
                    if dt.datetime.fromtimestamp(timestamp, dt.timezone.utc).year != year:
                        reason = 'validation_mismatch'; raise RuntimeError(reason)
                    for receipt in eligible:
                        tx = receipt['transactionHash']
                        if tx in seen:
                            continue
                        seen.add(tx)
                        samples.append({'epoch': str(year), 'year': year, 'kind': 'router', 'transaction_hash': tx,
                                        'block': number, 'timestamp': timestamp, 'to': receipt['to'].lower(),
                                        'gas_used': int(receipt['gasUsed'], 16), 'receipt_status': receipt['status'], 'receipt_logs': receipt['logs']})
                        if len(samples)==target:
                            break
                    if len(samples)==target:
                        break
                if len(samples)==target:
                    break
            if len(samples)!=target:
                reason = 'budget_exhausted'
        except Exception:
            if reason == 'complete':
                reason = 'internal_error'
    write_json(args.output / 'samples.json', samples)
    summary = {'transactions': len(samples), 'metadata_requests': calls, 'wall_seconds': round(time.monotonic()-started, 3),
               'stop_reason': reason, 'exit_code': EXIT[reason], 'skipped_blocks': skipped_blocks, 'transient_errors': sum(not r.get('ok') for r in metadata_results), 'year_counts': dict(Counter(r['year'] for r in samples))}
    write_json(args.output / 'summary.json', summary); print(json.dumps(summary), flush=True)
    return summary['exit_code']


def ladder(probe, samples, args):
    total = len(args.levels)*args.requests_per_level
    if total >= args.request_budget or len(samples)*2 != total or len({r['transaction_hash'] for r in samples}) != len(samples):
        raise ValueError('fixed unique fixture count and request budget do not match plan')
    write_json(args.output / 'plan.json', {'levels': args.levels, 'requests_per_level': args.requests_per_level,
               'trace_request_ceiling': total, 'request_budget': args.request_budget, 'memory_limit_mb': args.memory_limit_mb,
               'available_floor_mb': args.available_floor_mb, 'watchdog_seconds': args.watchdog_seconds,
               'plateau_rule': 'stop when effective validated throughput fails to exceed the preceding level',
               'error_rule': 'first auth/validation error; transient failures continue without retry; stop after 3 consecutive failures or 3 failures among last 20 completions',
               'parser_workers': 1, 'retries': 0})
    results = []; count = args.requests_per_level//2
    reason = 'complete'
    for index, workers in enumerate(args.levels):
        result = run_level(probe, samples[index*count:(index+1)*count], args, args.output / f'workers_{workers}', workers)
        results.append(result)
        reason = result['stop_reason']
        if reason != 'complete':
            break
        if len(results)>1 and result['valid_traces_per_second'] <= results[-2]['valid_traces_per_second']:
            reason = 'plateau'; break
    best = max((r for r in results if r['stop_reason']=='complete'), key=lambda r:r['valid_traces_per_second'], default=None)
    summary = {'stop_reason': reason, 'exit_code': EXIT[reason], 'levels': results,
               'requests_dispatched': sum(r['requests_dispatched'] for r in results),
               'best_observed_workers': best['workers'] if best else None,
               'best_observed_valid_traces_per_second': best['valid_traces_per_second'] if best else None,
               'interpretation': 'distinct fixtures per level; sample complexity can affect throughput. Parser wait/CPU/RSS recorded; no claim of provider maximum at local or budget ceiling.'}
    write_json(args.output / 'throughput_summary.json', summary)
    return summary['exit_code']


def quick_ladder(probe, samples, args):
    samples = [r for r in samples if r['kind'] == 'router']
    if not samples:
        raise ValueError('quick probe needs existing ordinary router samples')
    if sum(args.levels) > args.request_budget:
        raise ValueError('quick probe exceeds request budget')
    write_json(args.output / 'plan.json', {'levels': args.levels, 'requests_per_level': 'one opcode request per worker',
               'planned_requests': sum(args.levels), 'maximum_attempts_with_retries': 3 * sum(args.levels), 'fixture_pool_size': len(samples),
               'fixture_policy': 'cycle existing ordinary router samples; reuse and upstream cache are allowed by user',
               'memory_limit_mb': args.memory_limit_mb, 'available_floor_mb': args.available_floor_mb,
               'watchdog_seconds': args.watchdog_seconds, 'retries': 2,
               'error_rule': 'maximum 3 attempts per request; 5 consecutive failed attempts or 3 failed attempts for one request stop; auth/validation/memory/no-success stop immediately',
               'stop_on_throughput_plateau': False,
               'interpretation': 'short burst availability only; not cold-history or sustained throughput'})
    results = []; reason = 'complete'; offset = 0
    args.strict_retries = True
    for workers in args.levels:
        batch = [samples[(offset+i) % len(samples)] for i in range(workers)]
        offset += workers
        result = run_level(probe, batch, args, args.output / f'workers_{workers}', workers, modes=('opcode',))
        results.append(result); reason = result['stop_reason']
        if reason != 'complete':
            break
    passed = [r for r in results if r['stop_reason']=='complete']
    summary = {'mode': 'quick_opcode_bursts', 'provider': probe.provider, 'stop_reason': reason, 'exit_code': EXIT[reason],
               'levels': results, 'requests_dispatched': sum(r['requests_dispatched'] for r in results),
               'requests_completed': sum(r['requests_completed'] for r in results),
               'valid_traces': sum(r['valid_traces'] for r in results),
               'largest_completed_worker_setting': max((r['workers'] for r in passed), default=None),
               'max_observed_in_flight_requests': max(r['max_in_flight_requests'] for r in results),
               'elapsed_seconds': round(sum(r['wall_seconds'] for r in results), 3),
               'interpretation': 'Completed worker settings are observed short-burst results, not a proven provider maximum. Reused samples/cache and local dispatch/serialized validation affect timing; no cold/sustained throughput claim.'}
    write_json(args.output / 'throughput_summary.json', summary)
    return summary['exit_code']
