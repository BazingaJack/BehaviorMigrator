"""Source-only collection engine for build_dataset.py; no Target selection."""
from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import Counter, deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import csv
from contextlib import contextmanager
import ctypes
import fcntl
import datetime as dt
import gzip
import hashlib
import json
import multiprocessing as mp
import os
from pathlib import Path
import queue
import random
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import urllib.request

import build_dataset as builder
from validate_rpc import inspect_call, inspect_opcode, request
from proxy_templates import identify_proxy

VERSION = "source-collector/2.3.0"
EXIT = {"complete": 0, "rate_limit": 20, "access_denied": 21,
        "no_progress": 22, "network_errors": 23, "invalid_response": 24,
        "local_memory": 25, "internal_error": 26, "ambiguous_versions": 28,
        "discovery_inconsistency": 29}


class StopRun(builder.BuildError):
    def __init__(self, reason, detail=""):
        self.reason = reason
        super().__init__(detail or reason)


class VyperInvalidOutput(StopRun):
    pass


class TraceTooLarge(Exception):
    pass


class CompilerUnavailable(builder.BuildError):
    pass


class RateLimited(Exception):
    pass


class RangeTooLarge(Exception):
    pass


class RequestFailed(Exception):
    def __init__(self, category):
        self.category = category
        super().__init__(category)


class DiscoveryInconsistency(Exception):
    pass


@contextmanager
def file_lock(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(stream, fcntl.LOCK_UN)


def atomic_json(path, value, *, exclusive=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, prefix=".tmp_", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        if exclusive:
            os.link(temporary, path)
        else:
            os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def append_event(path, row):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
        stream.flush()
        fcntl.flock(stream, fcntl.LOCK_UN)


def load_rows(path):
    if not path.exists():
        return []
    with path.open() as stream:
        fcntl.flock(stream, fcntl.LOCK_SH)
        return [json.loads(line) for line in stream if line.strip()]


def timed(client, phase, operation):
    started = time.monotonic()
    try:
        return operation()
    finally:
        if hasattr(client, "output") and hasattr(client, "event_lock"):
            with client.event_lock:
                append_event(client.output / "phase_times.jsonl", {"phase": phase, "elapsed_seconds": time.monotonic() - started})


class CollectorClient(builder.Client):
    """Retry transient requests; batch scheduler owns rate-limit concurrency changes.

    Downloads stream to disk and one parser inspects a response at a time. Trace
    inspectors save results on disk and return only small validation records.
    """
    def __init__(self, urls, key, args, output, progress=lambda: None):
        super().__init__(urls, key, args.rpc_rate, args.etherscan_rate, 1500 if args.rpc_provider == "ankr" else (20 if args.rpc_provider == "zan" else 25))
        self.output, self.progress = output, progress
        self.parse_lock = threading.Lock()
        self.event_lock = threading.Lock()
        self.timeout = args.request_timeout
        self.scan_errors = 0
        self.args = args
        self.local = threading.local()
        self.failure_lock = threading.Lock()
        self.consecutive_failures = 0
        self.material_state_lock = threading.Lock()
        self.material_locks = {}
        self.compiler_lock = threading.Lock()
        self.compile_slots = threading.BoundedSemaphore(8)

    def controlled(self, operation):
        if getattr(self.local, "batch_owned", False):
            return operation()
        from types import SimpleNamespace
        serial = SimpleNamespace(**{**vars(self.args), "initial_workers": 1, "max_workers": 1, "min_workers": 1})
        results = []
        def result(item, value, error):
            if error:
                raise RequestFailed(error)
            results.append(value)
        discovery_context = getattr(self.local, "discovery_window", None)
        def worker(_):
            if discovery_context is not None:
                self.local.discovery_window = discovery_context
            try:
                return operation()
            finally:
                if discovery_context is not None:
                    del self.local.discovery_window
        run_batches([None], worker, serial, result)
        return results[0]

    def batch_job(self, operation):
        self.local.batch_owned = True
        try:
            return operation()
        finally:
            self.local.batch_owned = False

    def attempt(self, operation, label):
        # Three total attempts per request, with backoff. A successful request
        # resets the shared consecutive-failure counter across worker threads.
        for attempt in range(1, 4):
            try:
                value = operation(attempt)
            except RequestFailed as error:
                with self.failure_lock:
                    self.consecutive_failures += 1
                    failures = self.consecutive_failures
                if failures >= 5 or attempt == 3:
                    raise StopRun("network_errors", f"{label}: {error.category}, attempt {attempt}, consecutive failures {failures}") from error
                time.sleep(2 ** (attempt - 1))
            else:
                with self.failure_lock:
                    self.consecutive_failures = 0
                self.progress()
                return value

    def _rpc(self, method, params, inspector=None):
        return self.attempt(lambda attempt: self._rpc_once(method, params, inspector, attempt), method)

    def _rpc_once(self, method, params, inspector, attempt):
        with self.rpc_state_lock:
            index = self.rpc_cursor % len(self.rpc_urls)
            self.rpc_cursor += 1
        # Ankr supports multiple in-flight requests per key. Keep legacy endpoint
        # serialization for ZAN/Chainnodes; do not mix services.
        lock = self.rpc_endpoint_locks[index] if self.rpc_endpoint_rate <= 25 else threading.Lock()
        with lock:
            self.rpc_gate.wait()
            self.rpc_endpoint_gates[index].wait()
            value, meta = request(self.rpc_urls[index], method, params,
                                  timeout=self.timeout, spool_dir=self.output,
                                  parse_lock=self.parse_lock, inspector=inspector,
                                  max_trace_gz_bytes=int(self.args.max_trace_gz_mb * 1024 * 1024) if method == "debug_traceTransaction" else None)
        with self.event_lock:
            trace_info = {"tx_hash": params[0], "trace_mode": "call" if params[1].get("tracer") == "callTracer" else "prestate" if params[1].get("tracer") == "prestateTracer" else "opcode"} if method == "debug_traceTransaction" else {}
            append_event(self.output / "requests.jsonl", {"method": method, "endpoint_index": index, "attempt": attempt, "retry_count": attempt - 1, **getattr(self.local, "discovery_window", {}), **trace_info, **meta})
        category = meta.get("error_category")
        if category == "trace_too_large":
            raise TraceTooLarge()
        if category == "access_denied" or meta.get("http_status") in (401, 402) or meta.get("http_status") == 403 and category != "rate_limit":
            raise StopRun("access_denied")
        if meta.get("http_status") == 429 or category == "rate_limit" or meta.get("error_code") in (429, -32005):
            raise RateLimited()
        if not meta.get("ok"):
            if category == "protocol_error":
                raise StopRun("invalid_response")
            raise RequestFailed("timeout" if meta.get("error_type") in ("TimeoutError", "TimeoutExpired") or category == "timeout" else "network_error")
        return value, meta

    def rpc(self, method, params):
        return self.controlled(lambda: self._rpc(method, params)[0])

    def scan(self, module, action, **params):
        return self.controlled(lambda: self.attempt(lambda attempt: self._scan(module, action, attempt, **params), f"etherscan:{module}:{action}"))

    def _scan(self, module, action, attempt, **params):
        # Do not inherit the historical scanner's automatic authentication/rate
        # retries: provider failures must reach the guarded caller immediately.
        query = builder.urllib.parse.urlencode({"chainid": 1, "module": module, "action": action,
                                              **params, "apikey": self.etherscan_key})
        try:
            response = self.request(f"{builder.ETHERSCAN}?{query}", gate=self.scan_gate, attempts=1)
        except (builder.BuildError, builder.TransientError) as error:
            with self.event_lock:
                append_event(self.output / "requests.jsonl", {"method": "etherscan", "module": module, "action": action, "attempt": attempt, "retry_count": attempt - 1, **getattr(self.local, "discovery_window", {}), "ok": False, "error_type": type(error).__name__})
            if "HTTP 429" in str(error):
                raise RateLimited() from error
            if any(f"HTTP {code}" in str(error) for code in (401, 402, 403)):
                raise StopRun("access_denied", "Etherscan authentication/billing error") from error
            raise RequestFailed("network_error") from error
        with self.event_lock:
            append_event(self.output / "requests.jsonl", {"method": "etherscan", "module": module, "action": action, "attempt": attempt, "retry_count": attempt - 1, **getattr(self.local, "discovery_window", {}), "ok": str(response.get("status")) == "1" or response.get("result") == [] or any(msg in str(response.get("result", "")).lower() for msg in ("no transactions found", "no records found"))})
        if str(response.get("status")) == "1":
            return response["result"]
        message = str(response.get("result", "")).lower()
        if response.get("result") == [] or any(msg in message for msg in ("no transactions found", "no records found")):
            return []
        if any(word in message for word in ("key", "unauthorized", "balance", "credit", "plan", "billing")):
            raise StopRun("access_denied", "Etherscan authentication/billing error")
        if any(word in message for word in ("rate limit", "too many requests")):
            raise RateLimited()
        if any(word in message for word in ("query timeout", "smaller result dataset", "result window is too large")):
            raise RangeTooLarge()
        raise StopRun("invalid_response", "Etherscan invalid response")

    def trace(self, tx_hash, mode, sample, path):
        validation_path = path.with_suffix(path.suffix + ".validation.json")
        if path.exists() and path.stat().st_size > self.args.max_trace_gz_mb * 1024 * 1024:
            raise TraceTooLarge()
        if path.exists() and validation_path.exists():
            saved = json.loads(validation_path.read_text())
            if saved.get("sha256") != builder.sha(path.read_bytes()):
                raise StopRun("invalid_response", "saved trace digest mismatch")
            return saved
        if path.exists():
            raise StopRun("invalid_response", "trace without validation checkpoint; preserving file")
        path.parent.mkdir(parents=True, exist_ok=True)

        def inspect(value):
            validation = (inspect_opcode if mode == "opcode" else inspect_call)(value, sample)
            if not validation.get("valid_trace"):
                return validation
            with gzip.open(path, "xt") as stream:
                json.dump(value, stream, separators=(",", ":"))
            validation["sha256"] = builder.sha(path.read_bytes())
            builder.write_json(validation_path, validation)
            return validation

        options = builder.opcode_trace_options() if mode == "opcode" else {"tracer": "callTracer", "tracerConfig": {"withLog": True}}
        result, meta = self._rpc("debug_traceTransaction", [tx_hash, options], inspect)
        if path.exists() and path.stat().st_size > self.args.max_trace_gz_mb * 1024 * 1024:
            raise TraceTooLarge()
        if not result.get("valid_trace"):
            raise StopRun("invalid_response", f"{mode} trace validation mismatch")
        return {**result, "transfer": meta}


def run_batches(items, worker, args, on_result, on_batch=lambda row: None, state=None):
    """Stop dispatch after consecutive limits, drain, then halve and defer.

    Limits never reach on_result as transaction failures. Completed successes
    are delivered even when another in-flight request triggers a fatal stop.
    """
    pending = deque(items)
    state = state if state is not None else {}
    concurrency = state.get("concurrency", min(args.initial_workers, args.max_workers))
    clean = state.get("clean", 0)
    floor_limited_batches = state.get("floor_limited_batches", 0)
    nonlimit_streak = state.get("nonlimit_streak", 0)
    while pending:
        batch = [pending.popleft() for _ in range(min(len(pending), args.request_batch_size))]
        undispatched = deque(batch)
        retry = []
        in_flight = {}
        rate_streak = 0
        limited = False
        pause = False
        fatal = None
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=concurrency) as executor:
            def dispatch():
                while undispatched and len(in_flight) < concurrency and not pause and fatal is None:
                    item = undispatched.popleft()
                    in_flight[executor.submit(worker, item)] = item
            dispatch()
            while in_flight:
                done, _ = wait(in_flight, return_when=FIRST_COMPLETED)
                # Preserve dispatch ordering when several complete together.
                for future in list(in_flight):
                    if future not in done:
                        continue
                    item = in_flight.pop(future)
                    try:
                        value = future.result()
                    except RateLimited:
                        limited = True
                        rate_streak += 1
                        retry.append(item)
                        if rate_streak >= args.rate_limit_streak:
                            pause = True
                    except (StopRun, RangeTooLarge) as error:
                        fatal = fatal or error
                    except RequestFailed as error:
                        rate_streak = 0
                        nonlimit_streak += 1
                        on_result(item, None, error.category)
                        if nonlimit_streak >= args.error_streak:
                            fatal = fatal or StopRun("network_errors")
                    except Exception:
                        fatal = fatal or StopRun("internal_error")
                    else:
                        rate_streak = 0
                        nonlimit_streak = 0
                        on_result(item, value, None)
                dispatch()
        row = {"workers": concurrency, "items": len(batch), "rate_limited_items": len(retry),
               "undispatched_items": len(undispatched), "wall_seconds": time.monotonic() - started}
        on_batch(row)
        if fatal:
            raise fatal
        pending.extendleft(reversed(retry + list(undispatched)))
        if limited:
            if concurrency == args.min_workers:
                floor_limited_batches += 1
                if floor_limited_batches >= args.rate_limit_streak:
                    raise StopRun("rate_limit", "persistent limit at minimum concurrency")
            concurrency = max(args.min_workers, concurrency // 2)
            clean = 0
        else:
            floor_limited_batches = 0
            clean += 1
            if clean >= args.recovery_batches:
                concurrency = min(args.initial_workers, args.max_workers, concurrency * 2)
                clean = 0
        state.update(concurrency=concurrency, clean=clean, floor_limited_batches=floor_limited_batches,
                     nonlimit_streak=nonlimit_streak)


def trace_candidate(trace, addresses):
    if trace.get("type") != "call" or trace.get("error"):
        return None
    action = trace.get("action", {})
    target = action.get("to", "").lower()
    if target not in addresses:
        return None
    call_type = action.get("callType", "").lower()
    if call_type == "staticcall":
        return None
    if call_type not in {"call", "callcode", "delegatecall"}:
        raise StopRun("invalid_response", "unknown trace_filter callType")
    raw_block = trace["blockNumber"]
    block = int(raw_block, 16) if isinstance(raw_block, str) and raw_block.startswith("0x") else int(raw_block)
    return {"tx_hash": trace["transactionHash"].lower(), "block_number": block,
            "address": target, "selector": action.get("input", "0x")[:10],
            "internal": bool(trace.get("traceAddress")), "call_type": call_type}


def discover_candidates(client, addresses, start, end, chunk_blocks, page_size=1000, checkpoint=None):
    """Complete chunked pagination, including zero-value CALLs; no opcode traces.

    Keep every eligible address/selector hit per transaction. A STATICCALL-only
    hit is never added, while a mixed STATICCALL/CALL transaction is retained.
    """
    addresses = {builder.address(addr) for addr in addresses}
    events = load_rows(checkpoint) if checkpoint else []
    by_chunk = {(r["start"], r["end"]): r for r in events}
    candidates = {}
    for lo in range(start, end + 1, chunk_blocks):
        hi = min(end, lo + chunk_blocks - 1)
        key = (lo, hi)
        if key in by_chunk:
            rows = by_chunk[key]["hits"]
        else:
            rows = []
            offset = 0
            previous = None
            while True:
                traces = client.rpc("trace_filter", [{"fromBlock": hex(lo), "toBlock": hex(hi),
                                    "toAddress": sorted(addresses), "after": offset, "count": page_size}])
                if not isinstance(traces, list):
                    raise StopRun("invalid_response", "trace_filter did not return a list")
                fingerprint = builder.sha(json.dumps(traces, sort_keys=True).encode())
                if traces and fingerprint == previous:
                    raise StopRun("invalid_response", "trace_filter pagination made no progress")
                previous = fingerprint
                for trace in traces:
                    hit = trace_candidate(trace, addresses)
                    if hit:
                        if not lo <= hit["block_number"] <= hi:
                            raise StopRun("invalid_response", "trace_filter block outside requested chunk")
                        rows.append(hit)
                if len(traces) < page_size:
                    break
                offset += len(traces)
            for addr in sorted(addresses):
                page = 1
                while True:
                    normal = client.scan("account", "txlist", address=addr, startblock=lo, endblock=hi,
                                         page=page, offset=page_size, sort="asc")
                    for tx in normal:
                        if tx.get("to", "").lower() == addr and tx.get("isError") == "0" and tx.get("txreceipt_status") == "1":
                            rows.append({"tx_hash": tx["hash"].lower(), "block_number": int(tx["blockNumber"]),
                                         "address": addr, "selector": tx.get("input", "0x")[:10],
                                         "internal": False, "call_type": "call"})
                    if len(normal) < page_size:
                        break
                    page += 1
            if checkpoint:
                append_event(checkpoint, {"start": lo, "end": hi, "hits": rows})
        for hit in rows:
            tx = candidates.setdefault(hit["tx_hash"], {"tx_hash": hit["tx_hash"], "block_number": hit["block_number"], "hits": []})
            if hit not in tx["hits"]:
                tx["hits"].append(hit)
    return candidates



def etherscan_candidates(client, addresses, start, end, args, page_size=1000, discovery_id="discovery"):
    """Read complete address lists by splitting saturated block ranges.

    A saturated single block is paginated. Receipt status is authoritative for
    all three sources, including successful inner calls in reverted root txs.
    """
    addresses = sorted({builder.address(addr) for addr in addresses})
    candidates, statistics, source_hashes = {}, {}, {}
    sources = (("txlist", "account", "txlist"), ("logs", "logs", "getLogs"),
               ("txlistinternal", "account", "txlistinternal"))
    def integer(value):
        return int(value, 16) if isinstance(value, str) and value.startswith("0x") else int(value)
    def fetch_range(address, source, module, action, lo, hi):
        def page(n):
            params = {"address": address, "page": n, "offset": page_size}
            if source == "logs":
                params.update(fromBlock=lo, toBlock=hi)
            else:
                params.update(startblock=lo, endblock=hi, sort="asc")
            rows = client.scan(module, action, **params)
            if not isinstance(rows, list) or len(rows) > page_size:
                raise StopRun("invalid_response", "invalid Etherscan discovery page")
            return rows
        try:
            rows = page(1)
        except RangeTooLarge as error:
            if lo == hi:
                raise StopRun("invalid_response", "Etherscan cannot return a single-block range") from error
            rows = None
        if (rows is None or len(rows) == page_size) and lo < hi:
            mid = (lo + hi) // 2
            return fetch_range(address, source, module, action, lo, mid) + fetch_range(address, source, module, action, mid + 1, hi)
        if len(rows) == page_size:
            all_rows, previous, number = list(rows), builder.sha(json.dumps(rows, sort_keys=True).encode()), 2
            while True:
                part = page(number)
                fingerprint = builder.sha(json.dumps(part, sort_keys=True).encode())
                if part and fingerprint == previous:
                    raise StopRun("invalid_response", "Etherscan single-block pagination made no progress")
                all_rows.extend(part)
                if len(part) < page_size:
                    break
                previous = fingerprint
                number += 1
            rows = all_rows
        for record in rows:
            if not lo <= integer(record["blockNumber"]) <= hi:
                raise StopRun("invalid_response", "Etherscan record outside requested interval")
        return rows

    for address in addresses:
        statistics[address] = {}
        for source, module, action in sources:
            started = time.monotonic()
            if hasattr(client, "local"):
                client.local.discovery_window = {"discovery_id": discovery_id, "discovery_address": address, "discovery_source": source}
            try:
                rows = fetch_range(address, source, module, action, start, end)
            finally:
                if hasattr(client, "local"):
                    del client.local.discovery_window
            accepted = set()
            for record in rows:
                tx_hash = (record.get("transactionHash") if source == "logs" else record.get("hash", "")).lower()
                if not tx_hash:
                    raise StopRun("invalid_response", "Etherscan discovery record lacks transaction hash")
                if source == "txlist" and (record.get("to", "").lower() != address or record.get("isError") != "0" or record.get("txreceipt_status") == "0"):
                    continue
                if source == "txlistinternal" and (record.get("to", "").lower() != address or record.get("isError") != "0" or integer(record.get("value", "0")) == 0 or record.get("type", "call").lower() != "call"):
                    continue
                block = integer(record["blockNumber"])
                item = candidates.setdefault(tx_hash, {"tx_hash": tx_hash, "block_number": block, "hits": [], "sources": []})
                if item["block_number"] != block:
                    raise StopRun("invalid_response", "inconsistent candidate block numbers")
                if source == "txlist":
                    group = record.get("input", "0x")[:10]
                    order = 0
                elif source == "logs":
                    topics = record.get("topics", [])
                    group = topics[0].lower() if topics else None
                    raw_index = record.get("logIndex", 0)
                    # Etherscan can render the zero log index as "0x".
                    order = 0 if raw_index == "0x" else integer(raw_index)
                else:
                    group, order = "internal_value", 0
                hit = {"address": address, "selector": group, "source": source, "order": order}
                if hit not in item["hits"]:
                    item["hits"].append(hit)
                if source not in item["sources"]:
                    item["sources"].append(source)
                accepted.add(tx_hash)
            source_hashes[address, source] = accepted
            statistics[address][source] = {"records": len(rows), "eligible_transaction_hashes": len(accepted),
                                           "wall_seconds": time.monotonic() - started}
    if hasattr(client, "output"):
        attempts = Counter((r.get("discovery_address"), r.get("discovery_source")) for r in load_rows(client.output / "requests.jsonl")
                           if r.get("discovery_id") == discovery_id and r.get("method") == "etherscan")
        for address in addresses:
            for source, _, _ in sources:
                statistics[address][source]["requests"] = attempts[address, source]
    receipts = {}
    def save(item, value, error):
        if error or not isinstance(value, dict):
            raise StopRun("invalid_response", "candidate receipt unavailable")
        receipts[item] = value
    def get_receipt(tx):
        if hasattr(client, "local"):
            client.local.discovery_window = {"discovery_id": discovery_id, "discovery_source": "receipt"}
        try:
            return client.rpc("eth_getTransactionReceipt", [tx])
        finally:
            if hasattr(client, "local"):
                del client.local.discovery_window
    run_batches(sorted(candidates), lambda tx: client.batch_job(lambda: get_receipt(tx)), args, save)
    receipt_requests = len(receipts)
    if hasattr(client, "output"):
        receipt_requests = sum(1 for r in load_rows(client.output / "requests.jsonl")
                               if r.get("discovery_id") == discovery_id and r.get("discovery_source") == "receipt")
    failed = 0
    for tx_hash in list(candidates):
        receipt = receipts[tx_hash]
        if integer(receipt.get("blockNumber", "-1")) != candidates[tx_hash]["block_number"]:
            raise StopRun("invalid_response", "candidate receipt block mismatch")
        if receipt.get("status") != "0x1":
            del candidates[tx_hash]
            failed += 1
    for address in addresses:
        for source, _, _ in sources:
            statistics[address][source]["successful_transaction_hashes"] = len(source_hashes[address, source] & candidates.keys())
    priority = {"txlist": 0, "logs": 1, "txlistinternal": 2}
    for item in candidates.values():
        choices = [hit for hit in item["hits"] if hit["selector"] is not None]
        if not choices:
            raise StopRun("invalid_response", "candidate has no available discovery group")
        chosen = min(choices, key=lambda hit: (priority[hit["source"]], hit["order"], hit["address"]))
        item["discovery_hits"] = item["hits"]
        item["hits"] = [{"address": chosen["address"], "selector": chosen["selector"]}]
        item["group_source"] = chosen["source"]
    return candidates, {"addresses": statistics, "merged_before_receipts": len(receipts),
                        "failed_root_transactions": failed, "successful_candidates": len(candidates),
                        "receipt_requests": receipt_requests}


def discover_stratified(client, addresses, start, end, chunk_blocks, seed, args, checkpoint,
                        target_per_bucket=100, max_windows_per_bucket=None):
    """Seeded non-overlapping windows in exact equal-time buckets.

    Binary searches identify bucket boundaries without scanning block timestamps.
    Complete window checkpoints permit replay without repeating requests.
    """
    def timestamp(block):
        value = client.rpc("eth_getBlockByNumber", [hex(block), False])
        if not isinstance(value, dict) or "timestamp" not in value:
            raise StopRun("invalid_response", "missing block timestamp")
        return int(value["timestamp"], 16)

    discovery_id = str(checkpoint.resolve().relative_to(client.output.resolve())) if hasattr(client, "output") else None
    low, high = timestamp(start), timestamp(end)
    def boundary(index):
        threshold = low + ((high - low + 1) * index + 9) // 10
        left, right = start, end + 1
        while left < right:
            middle = (left + right) // 2
            if timestamp(middle) < threshold:
                left = middle + 1
            else:
                right = middle
        return left
    boundaries = {}
    run_batches(range(1, 10), lambda i: client.batch_job(lambda: boundary(i)), args,
                lambda i, value, error: boundaries.update({i: value}))
    bounds = [start] + [boundaries[i] for i in range(1, 10)] + [end + 1]
    existing = {(r["bucket"], r["start"], r["end"]): r for r in load_rows(checkpoint)}
    rng = random.Random(seed)
    windows, positions, candidates, stats = [], [0] * 10, {}, []
    for bucket in range(10):
        lo, stop = bounds[bucket], bounds[bucket + 1]
        count = (stop - lo + chunk_blocks - 1) // chunk_blocks
        indices = list(range(count))
        rng.shuffle(indices)
        windows.append([(lo + i * chunk_blocks, min(stop - 1, lo + (i + 1) * chunk_blocks - 1)) for i in indices])
        stats.append({"bucket": bucket, "start": lo, "end": stop - 1, "windows": 0,
                      "trace_filter_requests": 0, "etherscan_requests": 0, "candidate_count": 0,
                      "wall_seconds": 0.0})
    bucket_hashes = [set() for _ in range(10)]
    batch_state = {}
    def add(row):
        bucket = row["bucket"]
        stat = stats[bucket]
        stat["windows"] += 1
        stat["trace_filter_requests"] += row["trace_filter_requests"]
        stat["etherscan_requests"] += row["etherscan_requests"]
        stat["wall_seconds"] += row["wall_seconds"]
        for tx in row["candidates"].values():
            bucket_hashes[bucket].add(tx["tx_hash"])
            candidates[tx["tx_hash"]] = {**tx, "time_bucket": bucket}
        stat["candidate_count"] = len(bucket_hashes[bucket])
    def fetch(item):
        bucket, lo, hi = item
        counts = Counter()
        class CountingClient:
            def rpc(self, method, params):
                counts["trace_filter_requests"] += 1
                return client.rpc(method, params)
            def scan(self, *a, **kw):
                counts["etherscan_requests"] += 1
                return client.scan(*a, **kw)
        started = time.monotonic()
        if hasattr(client, "local"):
            client.local.discovery_window = {"discovery_id": discovery_id, "discovery_bucket": bucket, "window_start": lo, "window_end": hi}
        try:
            found = discover_candidates(CountingClient(), addresses, lo, hi, chunk_blocks)
        finally:
            if hasattr(client, "local"):
                del client.local.discovery_window
        return {"bucket": bucket, "start": lo, "end": hi, "candidates": found,
                "trace_filter_requests": counts["trace_filter_requests"],
                "etherscan_requests": counts["etherscan_requests"], "wall_seconds": time.monotonic() - started}
    while True:
        work = []
        # Each wave has at most one window per bucket; stopping is determined
        # after the wave, independent of request completion order.
        for bucket in range(10):
            if len(bucket_hashes[bucket]) >= target_per_bucket:
                continue
            if positions[bucket] >= len(windows[bucket]) or (max_windows_per_bucket is not None and positions[bucket] >= max_windows_per_bucket):
                continue
            lo, hi = windows[bucket][positions[bucket]]
            positions[bucket] += 1
            work.append((bucket, lo, hi))
        if not work:
            break
        results = {}
        missing = []
        for item in work:
            if item in existing:
                results[item] = existing[item]
            else:
                missing.append(item)
        def save(item, row, error):
            if error:
                raise StopRun("network_errors", error)
            append_event(checkpoint, row)
            results[item] = row
        run_batches(missing, lambda item: client.batch_job(lambda: fetch(item)), args, save, state=batch_state)
        for item in work:
            add(results[item])
    if hasattr(client, "output"):
        # Count actual attempts, including deferred rate limits and retries.
        actual = Counter((event.get("discovery_bucket"), event.get("method"))
                         for event in load_rows(client.output / "requests.jsonl")
                         if event.get("discovery_id") == discovery_id and "discovery_bucket" in event)
        for stat in stats:
            stat["trace_filter_requests"] = actual[stat["bucket"], "trace_filter"]
            stat["etherscan_requests"] = actual[stat["bucket"], "etherscan"]
    for stat in stats:
        stat["target_candidates"] = target_per_bucket
        stat["exhausted"] = positions[stat["bucket"]] == len(windows[stat["bucket"]])
    return candidates, stats


def load_frozen_sources(path):
    value = json.loads(path.read_text())
    if value.get("status") != "frozen" or not value.get("frozen_at") or value.get("chain_id") != 1:
        raise builder.BuildError("Source list must be explicitly frozen on Ethereum mainnet")
    cutoff = value.get("cutoff_block")
    rows = value.get("sources")
    if not isinstance(cutoff, int) or cutoff <= 0 or not isinstance(rows, list) or not rows:
        raise builder.BuildError("frozen Source list requires cutoff_block and nonempty sources")
    seen = set()
    for row in rows:
        project = row.get("project_id", "")
        if not re.fullmatch(r"[a-z0-9_]+", project) or project in seen:
            raise builder.BuildError("unsafe or duplicate Source project_id")
        seen.add(project)
        builder.project_addresses(row)
        if row.get("chain_id", 1) != 1:
            raise builder.BuildError("Source chain must be Ethereum mainnet")
        lo, hi = row.get("effective_start_block"), row.get("effective_end_block")
        if not isinstance(lo, int) or not isinstance(hi, int) or not 0 <= lo <= hi <= cutoff:
            raise builder.BuildError("freeze an explicit version interval for each Source; collector never chooses a version")
    return value


def version_evidence(client, addresses, start, end, chunk_blocks=None):
    """Read all upgrade events, including upgrade-and-rollback, with pagination."""
    from common import keccak256
    topics = ["0x" + keccak256(b"Upgraded(address)").hex(),
              "0x" + keccak256(b"BeaconUpgraded(address)").hex()]
    evidence = {}
    for addr in addresses:
        events = []
        for topic in topics:
            page = 1
            previous = None
            while True:
                rows = client.scan("logs", "getLogs", address=addr, fromBlock=start, toBlock=end,
                                   topic0=topic, page=page, offset=1000)
                if not isinstance(rows, list):
                    raise StopRun("invalid_response", "upgrade logs must be a list")
                fingerprint = builder.sha(json.dumps(rows, sort_keys=True).encode())
                if rows and fingerprint == previous:
                    raise StopRun("invalid_response", "upgrade log pagination made no progress")
                previous = fingerprint
                for event in rows:
                    block = int(event["blockNumber"], 16) if isinstance(event["blockNumber"], str) and event["blockNumber"].startswith("0x") else int(event["blockNumber"])
                    if not start <= block <= end:
                        raise StopRun("invalid_response", "upgrade log outside requested interval")
                    events.append(block)
                if len(rows) < 1000:
                    break
                page += 1
        boundaries = sorted(set(events))
        first = builder.deployment_signature(client, addr, start)
        last = builder.deployment_signature(client, addr, end)
        evidence[addr] = {"start_signature": first, "end_signature": last, "upgrade_blocks": boundaries}
        if first is None or first != last or boundaries:
            evidence[addr]["requires_version_decision"] = True
    return evidence


def compiler_binary(client, material, output):
    for attempt in range(1, 4):
        try:
            return _compiler_binary_once(client, material, output)
        except (CompilerUnavailable, StopRun) as error:
            if isinstance(error, StopRun) and error.reason != "network_errors":
                raise
            cause = error.__cause__
            if isinstance(cause, urllib.error.HTTPError) and cause.code in (401, 402, 403):
                raise StopRun("access_denied", "compiler download authentication or billing error") from error
            if attempt == 3:
                language = material["input"]["language"].lower()
                version = compiler_version(material)
                name = "solc" if language == "solidity" else language
                raise CompilerUnavailable(f"compiler_unavailable: {name} {version}") from error
            time.sleep(2 ** (attempt - 1))


def compiler_version(material):
    match = re.search(r"(\d+\.\d+\.\d+)(?:b(\d+)|-beta\.(\d+))?", material["compiler"], re.I)
    if not match:
        raise builder.BuildError("unknown compiler version")
    version = match.group(1)
    if material["input"]["language"] == "Vyper" and (match.group(2) or match.group(3)):
        version += "-beta." + (match.group(2) or match.group(3))
    return version


def _compiler_binary_once(client, material, output):
    version = compiler_version(material)
    vyper = material["input"]["language"] == "Vyper"
    home_solc = Path.home() / ".solcx" / f"solc-v{version}"
    if not vyper and home_solc.is_file():
        return home_solc
    directory = output / "shared_materials" / "compilers"
    binary = directory / (f"vyper-v{version}" if vyper else f"solc-v{version}")
    with client.compiler_lock, file_lock(directory / f".{binary.name}.lock"):
        if not binary.is_file():
            directory.mkdir(parents=True, exist_ok=True)
            if vyper:
                temporary_path = None
                try:
                    req = urllib.request.Request(f"https://api.github.com/repos/vyperlang/vyper/releases/tags/v{version}", headers={"User-Agent": "BehaviorMigrator"})
                    try:
                        with urllib.request.urlopen(req, timeout=60) as response:
                            release = json.load(response)
                    except urllib.error.HTTPError as error:
                        if error.code not in (403, 429) or error.headers.get("X-RateLimit-Remaining") != "0":
                            raise
                        error.close()
                        commit = re.search(r"commit[.\-]([0-9a-f]+)", material["compiler"], re.I)
                        if "-beta." in version and not commit:
                            raise CompilerUnavailable(f"compiler_unavailable: vyper {version} (release asset unknown)") from error
                        name = f"vyper.{version}" + (f"+commit.{commit.group(1)}" if "-beta." in version else "") + ".linux"
                        release = {"assets": [{"name": name, "browser_download_url": f"https://github.com/vyperlang/vyper/releases/download/v{version}/{name}"}]}
                    assets = [a for a in release.get("assets", []) if a["name"] == f"vyper.{version}.linux" or (a["name"].startswith(f"vyper.{version}+") and a["name"].endswith(".linux"))]
                    if len(assets) != 1:
                        raise CompilerUnavailable(f"compiler_unavailable: vyper {version}")
                    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as temporary:
                        temporary_path = Path(temporary.name)
                        try:
                            req = urllib.request.Request(assets[0]["browser_download_url"], headers={"User-Agent": "BehaviorMigrator"})
                            with urllib.request.urlopen(req, timeout=180) as response:
                                shutil.copyfileobj(response, temporary)
                        except Exception:
                            temporary_path.unlink(missing_ok=True)
                            raise
                    temporary_path.chmod(0o755)
                    actual = subprocess.run([str(temporary_path), "--version"], capture_output=True, text=True, timeout=30, check=True).stdout.strip()
                    expected_commit = re.search(r"commit[.\-]([0-9a-f]+)", material["compiler"], re.I)
                    actual_version = compiler_version({"compiler": actual, "input": {"language": "Vyper"}})
                    actual_commit = re.search(r"(?:commit[.\-])?([0-9a-f]{6,})", actual.partition("+")[2], re.I)
                    if actual_version != version or (expected_commit and actual_commit and expected_commit.group(1).lower() != actual_commit.group(1).lower()):
                        raise CompilerUnavailable(f"compiler_unavailable: vyper {version} (binary version mismatch)")
                    temporary_path.rename(binary)
                except (StopRun, CompilerUnavailable):
                    raise
                except Exception as error:
                    raise CompilerUnavailable(f"compiler_unavailable: vyper {version}") from error
                finally:
                    if temporary_path is not None:
                        temporary_path.unlink(missing_ok=True)
            else:
                try:
                    import solcx
                    with tempfile.TemporaryDirectory(prefix="solc_install_", dir=directory) as staging:
                        solcx.install_solc(version, solcx_binary_path=staging)
                        os.replace(Path(staging) / binary.name, binary)
                except Exception as error:
                    raise CompilerUnavailable(f"compiler_unavailable: solc {version}") from error
        return binary


def compile_vyper(material, binary):
    standard_input = json.loads(json.dumps(material["input"]))
    standard_input.setdefault("settings", {})["outputSelection"] = {"*": ["abi", "evm.bytecode", "evm.deployedBytecode"]}
    completed = subprocess.run([str(binary), "--standard-json"], input=json.dumps(standard_input),
                               text=True, capture_output=True, timeout=180)
    try:
        output = json.loads(completed.stdout)
    except ValueError as error:
        raise VyperInvalidOutput("internal_error", "Vyper compiler returned invalid JSON") from error
    if completed.returncode or any(e.get("severity") == "error" for e in output.get("errors", [])):
        raise builder.BuildError("vyper_compilation_error")
    contracts = output.get("contracts", {})
    matches = [(file, name, artifact) for file, entries in contracts.items() for name, artifact in entries.items()
               if name == material["name"]]
    if len(matches) != 1:
        raise builder.BuildError("ambiguous compiled contract")
    file, name, artifact = matches[0]
    # Standard JSON in the supported Vyper versions omits code_layout.  The
    # CLI layout output supplies the compiler's immutable offsets and lengths.
    with tempfile.TemporaryDirectory(prefix="vyper_layout_") as directory:
        root = Path(directory)
        for source_name, source in standard_input["sources"].items():
            path = root / builder.safe_source_path(source_name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source["content"])
        command = [str(Path(binary).resolve()), "-f", "layout", "-p", str(root), str(root / builder.safe_source_path(file))]
        try:
            layout_result = subprocess.run(command, text=True, capture_output=True, timeout=180)
            layout = json.loads(layout_result.stdout) if layout_result.returncode == 0 else {}
            code_layout = layout.get("code_layout")
            if isinstance(code_layout, dict):
                spans = [(entry["offset"], entry["length"]) for entry in code_layout.values()]
                if all(isinstance(start, int) and isinstance(length, int) and start >= 0 and length >= 0 for start, length in spans):
                    artifact["vyperImmutableSize"] = max((start + length for start, length in spans), default=0)
        except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError):
            pass  # Older Vyper compilers do not expose layout through this CLI.
    return standard_input, output, artifact, f"{file}:{name}"


def compiled_material(client, addr, block, base, runtime=None, *, is_core=True, retry_proxy_failure=False, retry_compiler_failure=False):
    """Reuse exact verified inputs. Authentication/network errors are never exclusions."""
    runtime = builder.code_at(client, addr, block) if runtime is None else runtime
    if runtime.lower().startswith("0xef0100"):
        raise builder.BuildError("unsupported_eip7702")
    if runtime == "0x":
        return None
    cache = base / "build" / "materials" / f"{addr}_{builder.sha(runtime.encode())[:16]}.json"
    if cache.exists():
        saved = json.loads(cache.read_text())
        with client.event_lock:
            append_event(client.output / "material_events.jsonl", {"event": "cache_hit", "scope": "project", "runtime_hash": builder.sha(runtime.lower().encode())})
        return saved["ref"]
    runtime_hash = builder.sha(runtime.lower().encode())
    with client.material_state_lock:
        lock = client.material_locks.setdefault(runtime_hash, threading.Lock())
    with lock, file_lock(client.output / "shared_materials" / ".locks" / f"{runtime_hash}.lock"):
        try:
            return _compiled_material_locked(client, addr, block, base, runtime, runtime_hash, retry_proxy_failure, is_core, retry_compiler_failure)
        except VyperInvalidOutput as error:
            if is_core:
                raise
            raise builder.BuildError("vyper_compiler_invalid_output") from error


def _compiled_material_locked(client, addr, block, base, runtime, runtime_hash, retry_proxy_failure=False, is_core=True, retry_compiler_failure=False):
    output = client.output
    shared = output / "shared_materials" / runtime_hash
    index = shared / "result.json"
    failure = shared / "failures" / f"{addr}.json"
    if index.is_file():
        result = json.loads(index.read_text())
        with client.event_lock:
            append_event(output / "material_events.jsonl", {"event": "cache_hit", "runtime_hash": runtime_hash})
        return result["ref"]
    template = identify_proxy(runtime)
    if template:
        return save_proxy_template(client, shared, index, runtime, runtime_hash, template)
    cached_reason = json.loads(failure.read_text()).get("reason", "") if failure.is_file() else None
    if cached_reason is not None and cached_reason != "unsupported_proxy_scheme" and not (retry_proxy_failure and cached_reason == "runtime_source_mismatch") and not (retry_compiler_failure and cached_reason.startswith(("compiler_unavailable:", "compiler unavailable:"))):
        with client.event_lock:
            append_event(output / "material_events.jsonl", {"event": "failure_cache_hit", "runtime_hash": runtime_hash, "address": addr})
        raise builder.BuildError(cached_reason)
    try:
        return _compile_new_material(client, addr, block, base, runtime, runtime_hash, shared, index)
    except (json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        if is_core:
            raise
        reason = "contract_material_invalid_json" if isinstance(error, json.JSONDecodeError) else "contract_compilation_timeout"
        raise builder.BuildError(reason) from error
    except builder.BuildError as error:
        if not isinstance(error, (StopRun, builder.TransientError, CompilerUnavailable)):
            failure.parent.mkdir(parents=True, exist_ok=True)
            if not failure.exists():
                atomic_json(failure, {"reason": builder.short_error(error), "runtime_hash": runtime_hash, "address": addr})
        raise


def save_proxy_template(client, shared, index, runtime, runtime_hash, template):
    target = shared / "contracts" / "template_proxy"
    if target.exists():
        raise StopRun("invalid_response", "existing proxy material is incomplete; preserving data")
    shared.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix="material_", dir=shared))
    try:
        name = "proxy:TemplateProxy"
        builder.write_json(temporary / "provenance.json", {"origin": "runtime_template", "fully_qualified_name": name, "template_proxy": template})
        builder.write_json(temporary / "standard_input.json", {"language": "TemplateProxy", "sources": {}})
        builder.write_json(temporary / "standard_output.json", {"contracts": {"proxy": {"TemplateProxy": {"abi": [], "evm": {"deployedBytecode": {"object": runtime.removeprefix("0x").lower()}}}}}})
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary.rename(target)
        ref = str(target.relative_to(client.output))
        atomic_json(index, {"ref": ref, "runtime_hash": runtime_hash})
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)
    return ref


def _compile_new_material(client, addr, block, base, runtime, runtime_hash, shared, index):
    rows = client.scan("contract", "getsourcecode", address=addr)
    if not rows or not rows[0].get("SourceCode"):
        raise builder.BuildError("unverified_callee_source")
    row = rows[0]
    material = {"origin": "etherscan_v2", "input": builder.parse_etherscan_source(row),
                "compiler": row["CompilerVersion"], "name": row["ContractName"], "fq_name": ""}
    binary = compiler_binary(client, material, client.output)
    with client.compile_slots:
        try:
            standard_input, output, artifact, fq = timed(client, "compile", lambda: compile_vyper(material, binary) if material["input"]["language"] == "Vyper" else builder.compile_material(material, solc_binary=binary))
        finally:
            with client.event_lock:
                append_event(client.output / "material_events.jsonl", {"event": "compile_attempt", "runtime_hash": runtime_hash, "language": material["input"]["language"]})
    if not builder.matches_historical_code(material, artifact, runtime, addr, output, fq):
        raise builder.BuildError("runtime_source_mismatch")
    shared.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix="material_", dir=shared))
    try:
        ref, version = builder.save_material(temporary, material, standard_input, output, fq)
        target = shared / "contracts" / version
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            raise StopRun("invalid_response", "existing shared compilation is incomplete; preserving data")
        (temporary / "contracts" / version).rename(target)
        ref = str(target.relative_to(client.output))
        atomic_json(index, {"ref": ref, "runtime_hash": runtime_hash})
    finally:
        shutil.rmtree(temporary)
    with client.event_lock:
        append_event(client.output / "material_events.jsonl", {"event": "compiled", "runtime_hash": runtime_hash, "language": material["input"]["language"]})
    return ref


def prepare_project(client, row, output, args):
    base = output / "source" / row["project_id"]
    base.mkdir(parents=True, exist_ok=True)
    start, end = row["effective_start_block"], row["effective_end_block"]
    evidence_path = base / "build" / "version_evidence.json"
    if evidence_path.exists():
        evidence = json.loads(evidence_path.read_text())
    else:
        evidence = version_evidence(client, builder.project_addresses(row), start, end)
        builder.write_json(evidence_path, evidence)
    if any(item.get("requires_version_decision") for item in evidence.values()):
        raise StopRun("ambiguous_versions", "upgrade/code change inside frozen interval; see version_evidence.json")
    refs = {}
    compiler_missing = False
    for addr in builder.project_addresses(row):
        try:
            ref = compiled_material(client, addr, start, base)
            if ref:
                refs[addr] = ref
        except CompilerUnavailable:
            compiler_missing = True
        impl = builder.implementation_at(client, addr, start)
        if impl:
            try:
                refs[impl] = compiled_material(client, impl, start, base, is_core=impl in builder.project_addresses(row))
            except CompilerUnavailable:
                compiler_missing = True
            except builder.BuildError as error:
                if str(error) != "unsupported_proxy_scheme":
                    raise
                compiler_missing = True
    deployment = {"chain_id": 1, "storage_address": row["primary_contract"].lower(),
                  "code_address": builder.implementation_at(client, row["primary_contract"], start) or row["primary_contract"].lower(),
                  "valid_block_range": [start, end], "code_versions": refs}
    path = base / "build" / "deployment.json"
    if path.exists():
        saved = json.loads(path.read_text())
        if (any(saved.get(key) != value for key, value in deployment.items() if key != "code_versions")
                or any(saved.get("code_versions", {}).get(addr) != ref for addr, ref in refs.items())
                or not compiler_missing and saved != deployment):
            raise StopRun("ambiguous_versions", "resume deployment differs; preserving data")
    if not compiler_missing and not path.exists():
        builder.write_json(path, deployment)
    return base, refs


def time_stratified_sample(client, candidates, start, end, seed, buckets=10, args=None):
    """Ten equal timestamp buckets, round-robin over discovery-time groups."""
    first = client.rpc("eth_getBlockByNumber", [hex(start), False])
    last = client.rpc("eth_getBlockByNumber", [hex(end), False])
    low_time, high_time = int(first["timestamp"], 16), int(last["timestamp"], 16)
    times = {start: low_time, end: high_time}
    boundaries = []
    if any("time_bucket" not in tx for tx in candidates.values()):
        span = max(1, high_time - low_time + 1)
        for index in range(1, buckets):
            threshold = low_time + (span * index + buckets - 1) // buckets
            left, right = start, end + 1
            while left < right:
                middle = (left + right) // 2
                if middle not in times:
                    value = client.rpc("eth_getBlockByNumber", [hex(middle), False])
                    if not isinstance(value, dict) or "timestamp" not in value:
                        raise StopRun("invalid_response", "candidate block timestamp unavailable")
                    times[middle] = int(value["timestamp"], 16)
                if times[middle] < threshold:
                    left = middle + 1
                else:
                    right = middle
            boundaries.append(left)
    groups = {}
    for tx in sorted(candidates.values(), key=lambda x: x["tx_hash"]):
        block = tx["block_number"]
        if "time_bucket" in tx:
            bucket = tx["time_bucket"]
        else:
            bucket = bisect_right(boundaries, block)
        for hit in tx["hits"]:
            entry = f"{hit['address']}:{hit['selector']}"
            groups.setdefault((bucket, entry), []).append(tx["tx_hash"])
    rng = random.Random(seed)
    for values in groups.values():
        rng.shuffle(values)
    selected, seen = [], set()
    while any(groups.values()):
        for (bucket, entry), values in sorted(groups.items()):
            while values and values[-1] in seen:
                values.pop()
            if values:
                tx_hash = values.pop()
                seen.add(tx_hash)
                selected.append({**candidates[tx_hash], "time_bucket": bucket, "entry_group": entry})
    return selected


def fetch_transaction(client, item, base):
    tx_hash = item["tx_hash"]
    path = base / "build" / "transactions" / f"{tx_hash}.json"
    if path.exists():
        tx, receipt = (json.loads(path.read_text())[key] for key in ("transaction", "receipt"))
    else:
        tx = client.rpc("eth_getTransactionByHash", [tx_hash])
        receipt = client.rpc("eth_getTransactionReceipt", [tx_hash])
        if not tx or not receipt:
            raise RequestFailed("missing_transaction")
        builder.write_json(path, {"transaction": tx, "receipt": receipt})
    if receipt.get("status") != "0x1":
        return {"outcome": "failed", "reason": "failed_receipt"}
    if int(tx.get("type", "0x0"), 16) == 4:
        return {"outcome": "unsupported", "reason": "unsupported_eip7702"}
    if int(tx["blockNumber"], 16) != item["block_number"] or tx.get("blockHash") != receipt.get("blockHash"):
        raise StopRun("invalid_response", "transaction/receipt block mismatch")
    sample = {"gas_used": int(receipt["gasUsed"], 16), "receipt_logs": receipt.get("logs", [])}
    trace_paths = {mode: base / "traces" / f"{tx_hash}.{'opcode' if mode == 'opcode' else 'calls'}.json.gz" for mode in ("opcode", "call")}
    try:
        if any(path.exists() and path.stat().st_size > client.args.max_trace_gz_mb * 1024 * 1024 for path in trace_paths.values()):
            raise TraceTooLarge()
        validations = {mode: client.trace(tx_hash, mode, sample, path) for mode, path in trace_paths.items()}
    except TraceTooLarge:
        return {"outcome": "skipped", "reason": "trace_too_large", "max_trace_gz_mb": client.args.max_trace_gz_mb}
    return {"outcome": "downloaded", "transaction": tx, "receipt": receipt,
            "trace_paths": trace_paths, "validations": validations}


def core_call_hits(call, addresses):
    """Identify core calls using callTracer, including inherited static context."""
    addresses = {address.lower() for address in addresses}
    hits = []
    def visit(node, static=False):
        kind = node.get("type", "").upper()
        static = static or kind == "STATICCALL"
        address = (node.get("to") or "").lower()
        if address in addresses and kind in {"CALL", "CALLCODE", "DELEGATECALL", "STATICCALL", "CREATE", "CREATE2"}:
            hits.append({"address": address, "selector": (node.get("input") or "0x")[:10], "static": static})
        for child in node.get("calls", []):
            visit(child, static)
    visit(call)
    return hits


def checked_core_calls(downloaded, addresses):
    with gzip.open(downloaded["trace_paths"]["call"], "rt") as stream:
        hits = core_call_hits(json.load(stream), addresses)
    if not hits:
        raise DiscoveryInconsistency("candidate trace contains no core call")
    if all(hit["static"] for hit in hits):
        raise DiscoveryInconsistency("candidate has only static core calls")
    return hits


def materialize_transaction(client, item, downloaded, base, output, core_refs, smoke=False, core_addresses=()):
    material_started = time.monotonic()
    tx_hash, block = item["tx_hash"], item["block_number"]
    tx = downloaded["transaction"]
    evidence_path = base / "build" / "version_evidence.json"
    if evidence_path.exists():
        evidence = json.loads(evidence_path.read_text())
        for addr, expected in evidence.items():
            actual = builder.deployment_signature(client, addr, block)
            if actual is None or list(actual) != expected["start_signature"]:
                append_event(base / "build" / "version_ambiguities.jsonl", {"tx_hash": tx_hash, "address": addr,
                             "outcome": "ambiguous", "reason": "code_version_changed_at_transaction"})
                raise StopRun("ambiguous_versions", "frozen version differs at a sampled transaction; preserving evidence")
    with gzip.open(downloaded["trace_paths"]["call"], "rt") as stream:
        call = json.load(stream)
    addresses = builder.call_addresses(call)
    code = {addr: builder.code_at(client, addr, block) for addr in sorted(addresses)}
    if any(runtime.lower().startswith("0xef0100") for runtime in code.values()):
        return None, {"outcome": "unsupported", "reason": "unsupported_eip7702"}
    refs, missing = dict(core_refs), []
    for addr, runtime in code.items():
        if runtime == "0x" or addr in refs:
            continue
        if smoke:
            missing.append({"address": addr, "reason": "smoke_trace_validation_only"})
            continue
        try:
            ref = compiled_material(client, addr, block, base, runtime, is_core=addr in core_addresses)
            if ref:
                refs[addr] = ref
        except StopRun:
            raise
        except builder.BuildError as error:
            missing.append({"address": addr, "reason": builder.short_error(error)})
    block_info = client.rpc("eth_getBlockByNumber", [hex(block), False])
    record = {"chain_id": 1, "project_id": base.name, "tx_hash": tx_hash, "block_number": block,
              "block_hash": tx["blockHash"], "entry_group": item["entry_group"],
              "project_address_hit": item["entry_group"].split(":")[0],
              "transaction": tx, "receipt": downloaded["receipt"],
              "actual_core_calls": downloaded.get("actual_core_calls", []),
              "cancun": builder.cancun_active(1, block_info.get("timestamp")),
              "block_context": {k: block_info.get(k) for k in ("timestamp", "baseFeePerGas", "gasLimit", "miner", "difficulty", "mixHash", "number", "hash")},
              "trace": {**{mode: str(path.relative_to(output)) for mode, path in downloaded["trace_paths"].items()},
                        "options": builder.opcode_trace_options()},
              "code_versions": refs, "code_by_address": code, "missing_code": missing,
              "analysis_ready": not missing and not smoke}
    with client.event_lock:
        append_event(output / "material_events.jsonl", {"event": "transaction", "tx_hash": tx_hash,
                     "contract_count": sum(value != "0x" for value in code.values()),
                     "missing_reasons": [row["reason"] for row in missing],
                     "material_seconds": time.monotonic() - material_started})
    if smoke:
        return record, {"outcome": "trace_validated", "template_ids": []}
    from mine_behaviors import Materials, build_templates, mine_transaction
    from evm_trace import TraceError
    if missing:
        outcome = {"outcome": "failed", "reason": "missing_compiled_material"}
        unavailable = [item for item in missing if item["reason"].startswith(("compiler_unavailable:", "compiler unavailable:"))]
        if unavailable:
            outcome["compiler_unavailable"] = unavailable
        return record, outcome
    try:
        instances, graph = timed(client, "mining", lambda: mine_transaction(output, item, Materials(output), transaction=record, max_trace_gz_mb=client.args.max_trace_gz_mb))
    except TraceError as error:
        if error.reason == "trace_too_large":
            return None, {"outcome": "skipped", "reason": error.reason, "max_trace_gz_mb": client.args.max_trace_gz_mb}
        record["analysis_ready"] = False
        return record, {"outcome": "unsupported" if "unsupported" in error.reason else "ambiguous" if any(s in error.reason for s in ("ambiguous", "alignment", "context")) else "failed", "reason": error.reason}
    templates = build_templates(instances)
    # Only template IDs are needed for the empirical stopping rule; full mining
    # remains reproducible from the saved transaction and compiler materials.
    return record, {"outcome": "success", "template_ids": sorted(t["template_id"] for t in templates)}


def growth_state(outcomes, batch_size=100, budget=1000):
    counts = dict(Counter(r["outcome"] for r in outcomes))
    outcomes = [r for r in outcomes if r["outcome"] != "skipped"]
    seen, streak, batches = set(), 0, []
    for start in range(0, len(outcomes), batch_size):
        batch = outcomes[start:start + batch_size]
        successful = [r for r in batch if r["outcome"] == "success"]
        observed = {key for row in successful for key in row["template_ids"]}
        novel = observed - seen
        seen |= observed
        ratio = len(novel) / len(successful) if successful else None
        full = len(batch) == batch_size
        streak = streak + 1 if full and ratio is not None and ratio <= .02 else 0
        batches.append({"batch": len(batches) + 1, "attempted": len(batch), "successful": len(successful),
                        "new_templates": len(novel), "growth_ratio": ratio, "low_growth_streak": streak,
                        "outcomes": dict(Counter(r["outcome"] for r in batch)),
                        "reasons": dict(Counter(r["reason"] for r in batch if r.get("reason")))})
    # A budget stop is reported as such even if its final batch also meets the
    # growth threshold; it must never be counted as additional saturation evidence.
    inconsistent = next((batch for batch in batches
                         if batch["outcomes"].get("discovery_inconsistency", 0) * 20 > batch["attempted"]), None)
    reason = "discovery_inconsistency" if inconsistent else "budget_stop" if len(outcomes) >= budget else "empirical_growth_stop" if streak >= 2 else None
    return {"batches": batches, "attempted": len(outcomes), "stop_reason": reason,
            "counts": counts, "templates": len(seen)}


def collect_project(client, row, output, args):
    base, refs = prepare_project(client, row, output, args)
    selection_path = base / "build" / "sampling_order.json"
    if selection_path.exists():
        order = json.loads(selection_path.read_text())
    else:
        discovery_path = base / "build" / "discovery_candidates.json"
        stats_path = base / "build" / "discovery_stats.json"
        if discovery_path.exists():
            saved = json.loads(discovery_path.read_text())
            candidates, stats = saved["candidates"], saved["statistics"]
        else:
            candidates, stats = timed(client, "discovery", lambda: etherscan_candidates(client, builder.project_addresses(row), row["effective_start_block"],
                                                      row["effective_end_block"], args, discovery_id=row["project_id"]))
            builder.write_json(discovery_path, {"candidates": candidates, "statistics": stats})
        if stats_path.exists() and json.loads(stats_path.read_text()) != stats:
            raise StopRun("invalid_response", "discovery statistics disagree with checkpoint")
        if not stats_path.exists():
            builder.write_json(stats_path, stats)
        order = timed(client, "sampling", lambda: time_stratified_sample(client, candidates, row["effective_start_block"], row["effective_end_block"],
                                       args.seed + int(builder.sha(row["project_id"].encode())[:8], 16), args=args))
        builder.write_json(selection_path, order)
    outcome_path, tx_path = base / "build" / "outcomes.jsonl", base / "transactions.jsonl"
    if not tx_path.exists():
        builder.write_jsonl(tx_path, [])
    outcomes = load_rows(outcome_path)
    completed = {r["tx_hash"] for r in outcomes}
    records = {r["tx_hash"]: r for r in load_rows(tx_path)}
    state = growth_state(outcomes, budget=args.project_budget)
    if state["stop_reason"] == "discovery_inconsistency":
        raise StopRun("discovery_inconsistency", "more than 5% of a sampling batch has no non-static core call")
    while not state["stop_reason"]:
        eligible_count = state["attempted"]
        remaining_in_batch = 100 - eligible_count % 100
        batch = [item for item in order if item["tx_hash"] not in completed][:min(remaining_in_batch, args.project_budget - eligible_count)]
        if not batch:
            state["stop_reason"] = "candidate_exhausted"
            break
        results = {}
        def process(item):
            value = timed(client, "transaction_and_trace_download", lambda: fetch_transaction(client, item, base))
            if value["outcome"] != "downloaded":
                return None, value
            try:
                value["actual_core_calls"] = checked_core_calls(value, builder.project_addresses(row))
            except DiscoveryInconsistency as error:
                return None, {"outcome": "discovery_inconsistency", "reason": str(error)}
            return timed(client, "material_prepare_and_mining", lambda: materialize_transaction(client, item, value, base, output, refs, core_addresses=builder.project_addresses(row)))

        def handle(item, value, error):
            # Persist each complete result immediately; the sampling order, not
            # download completion order, determines batch statistics.
            if error:
                results[item["tx_hash"]] = {"outcome": "timeout" if error == "timeout" else "failed", "reason": error}
            else:
                record, outcome = value
                if record:
                    records[item["tx_hash"]] = record
                    builder.write_jsonl(tx_path, [records[x["tx_hash"]] for x in order if x["tx_hash"] in records])
                results[item["tx_hash"]] = outcome
            builder.write_json(base / "build" / "completed" / f"{item['tx_hash']}.json", results[item["tx_hash"]])

        # Recover results completed before an interrupted batch, without RPCs.
        for item in batch:
            saved = base / "build" / "completed" / f"{item['tx_hash']}.json"
            if saved.exists():
                results[item["tx_hash"]] = json.loads(saved.read_text())
        run_batches([item for item in batch if item["tx_hash"] not in results],
                    lambda item: client.batch_job(lambda: process(item)), args, handle,
                    lambda event: append_event(base / "build" / "batches.jsonl", event))
        outcomes.extend({"tx_hash": item["tx_hash"], "entry_group": item["entry_group"], **results[item["tx_hash"]]} for item in batch)
        builder.write_jsonl(outcome_path, outcomes)
        completed.update(item["tx_hash"] for item in batch)
        state = growth_state(outcomes, budget=args.project_budget)
        builder.write_json(base / "build" / "growth.json", state)
        print(json.dumps({"project_id": row["project_id"], "attempted": state["attempted"], "counts": state["counts"], "stop_reason": state["stop_reason"]}), flush=True)
        if state["stop_reason"] == "discovery_inconsistency":
            raise StopRun("discovery_inconsistency", "more than 5% of a sampling batch has no non-static core call")
    builder.write_json(base / "build" / "growth.json", state)
    return {**row, "status": "source", "reason": state["stop_reason"], "candidate_count": len(order),
            "sample_count": len(records), "trace_count": len(records), "trace_attempt_count": len(outcomes)}


def _retry_worker_init():
    # The watchdog may terminate the collecting process without running cleanup.
    # Linux then terminates its mining workers instead of leaving them orphaned.
    parent = os.getppid()
    ctypes.CDLL(None).prctl(1, signal.SIGTERM)
    if os.getppid() != parent:
        os.kill(os.getpid(), signal.SIGTERM)


def _retry_mine(job):
    from mine_behaviors import Materials, build_templates, mine_transaction
    from evm_trace import TraceError
    output, item, record, max_trace_gz_mb = job
    try:
        instances, _ = mine_transaction(output, item, Materials(output), transaction=record,
                                        max_trace_gz_mb=max_trace_gz_mb)
        return record, {"outcome": "success", "template_ids": sorted(t["template_id"] for t in build_templates(instances))}
    except TraceError as error:
        record["analysis_ready"] = False
        return record, {"outcome": "unsupported" if "unsupported" in error.reason else "ambiguous" if any(s in error.reason for s in ("ambiguous", "alignment", "context")) else "failed", "reason": error.reason}
    except (StopRun, MemoryError):
        raise
    except Exception as error:
        record["analysis_ready"] = False
        return record, {"outcome": "failed", "reason": "mining_error: " + builder.short_error(error)}


def _retry_mine_child(job, connection):
    _retry_worker_init()
    try:
        connection.send(("result", _retry_mine(job)))
    except StopRun as error:
        connection.send(("stop", error.reason, builder.short_error(error)))
    except MemoryError:
        connection.send(("stop", "local_memory", "mining worker out of memory"))
    finally:
        connection.close()


def _retry_mine_parallel(client, row, output, jobs, staged, total):
    """Run small traces concurrently; process traces >= 2 MiB on their own."""
    large_size = 2 * 1024 * 1024
    jobs.sort(key=lambda job: (output / job[2]["trace"]["opcode"]).stat().st_size)
    pending = deque(jobs)
    active = []
    if not pending:
        return
    context = mp.get_context("fork")
    try:
        while pending or active:
            while pending and len(active) < client.args.retry_workers:
                size = (output / pending[0][2]["trace"]["opcode"]).stat().st_size
                if active and (size >= large_size or active[0][1] >= large_size):
                    break
                job = pending.popleft()
                receiver, sender = context.Pipe(duplex=False)
                process = context.Process(target=_retry_mine_child, args=(job, sender))
                process.start()
                sender.close()
                active.append((process, size, receiver, job[2]))
            ready = next((entry for entry in active if entry[2].poll() or not entry[0].is_alive()), None)
            if ready is None:
                time.sleep(.1)
                continue
            active.remove(ready)
            process, _, receiver, original = ready
            try:
                message = receiver.recv()
            except EOFError:
                original["analysis_ready"] = False
                message = ("result", (original, {"outcome": "failed", "reason": "mining_worker_exited"}))
            finally:
                receiver.close()
                process.join()
            if message[0] == "stop":
                raise StopRun(message[1], message[2])
            record, outcome = message[1]
            staged[record["tx_hash"]] = (record, outcome)
            client.progress()
            print(json.dumps({"project_id": row["project_id"], "reprocess_completed": len(staged), "total": total}), flush=True)
    finally:
        for process, _, receiver, _ in active:
            if process.is_alive():
                process.terminate()
            process.join()
            receiver.close()


def reprocess_missing_material(client, row, output, retry_addresses=None, proxy_only=False, compiler_only=False):
    """Retry saved validated traces; proxy and compiler modes support completed batches."""
    base = output / "source" / row["project_id"]
    build = base / "build"
    if (build / "outcomes.jsonl").exists() and not (proxy_only or compiler_only):
        raise StopRun("invalid_response", "completed batch outcomes require a separate retry decision")
    tx_path = base / "transactions.jsonl"
    records = load_rows(tx_path)
    order = {item["tx_hash"]: item for item in json.loads((build / "sampling_order.json").read_text())}
    targets = []
    for record in records:
        path = build / "completed" / f"{record['tx_hash']}.json"
        if not path.is_file():
            continue
        outcome = json.loads(path.read_text())
        if outcome.get("reason") == "missing_compiled_material" and any(
                item["reason"] in {"unsupported_proxy_scheme", "runtime_source_mismatch"} if proxy_only else
                item["reason"].startswith(("compiler_unavailable:", "compiler unavailable:")) if compiler_only else
                item["address"] in retry_addresses if retry_addresses is not None else
                re.search(r"local solc 0\.[23]\.\d+ or py-solc-x required", item["reason"])
                for item in record.get("missing_code", [])):
            targets.append((record, path))
    if not targets:
        return {"reprocessed": 0}
    oversized = set()
    for record, _ in targets:
        if any((output / record["trace"][mode]).is_file() and
               (output / record["trace"][mode]).stat().st_size > client.args.max_trace_gz_mb * 1024 * 1024
               for mode in ("opcode", "call")):
            oversized.add(record["tx_hash"])
            continue
        for mode in ("opcode", "call"):
            path = output / record["trace"][mode]
            validation = path.with_suffix(path.suffix + ".validation.json")
            if not path.is_file() or not validation.is_file() or json.loads(validation.read_text()).get("sha256") != builder.sha(path.read_bytes()):
                raise StopRun("invalid_response", "saved trace is missing or its digest differs")
        client.progress()
    staged = {}
    proxy_attempts = {}
    jobs = []
    for original, _ in targets:
        record = dict(original)
        if record["tx_hash"] in oversized:
            record["analysis_ready"] = False
            staged[record["tx_hash"]] = (record, {"outcome": "skipped", "reason": "trace_too_large", "max_trace_gz_mb": client.args.max_trace_gz_mb})
            client.progress()
            print(json.dumps({"project_id": row["project_id"], "reprocess_completed": len(staged), "total": len(targets)}), flush=True)
            continue
        record["code_versions"] = dict(original["code_versions"])
        missing = []
        for item in original["missing_code"]:
            addr, reason = item["address"], item["reason"]
            if (proxy_only and reason not in {"unsupported_proxy_scheme", "runtime_source_mismatch"}) or (compiler_only and not reason.startswith(("compiler_unavailable:", "compiler unavailable:"))) or (retry_addresses is not None and addr not in retry_addresses):
                missing.append(item)
                continue
            runtime = original["code_by_address"][addr]
            if proxy_only and reason == "runtime_source_mismatch" and not identify_proxy(runtime):
                missing.append(item)
                continue
            runtime_hash = builder.sha(runtime.lower().encode())
            failure = output / "shared_materials" / runtime_hash / "failures" / f"{addr}.json"
            if not proxy_only and retry_addresses is None and reason in {"runtime_source_mismatch", "unverified_callee_source"}:
                with file_lock(output / "shared_materials" / ".locks" / f"{runtime_hash}.lock"):
                    if not failure.exists():
                        atomic_json(failure, {"reason": reason, "runtime_hash": runtime_hash, "address": addr, "source": "prior_transaction"})
            key = (addr, runtime_hash)
            if (proxy_only or compiler_only) and key in proxy_attempts:
                ref, failure_reason = proxy_attempts[key]
            else:
                try:
                    ref = compiled_material(client, addr, record["block_number"], base, runtime,
                                            is_core=addr in builder.project_addresses(row) if "primary_contract" in row else False,
                                            **({"retry_proxy_failure": True} if proxy_only else {"retry_compiler_failure": True} if compiler_only else {}))
                    failure_reason = None
                except (StopRun, RateLimited, RequestFailed, builder.TransientError, MemoryError):
                    raise
                except builder.BuildError as error:
                    ref, failure_reason = None, builder.short_error(error)
                except Exception as error:
                    ref, failure_reason = None, "material_error: " + builder.short_error(error)
                if proxy_only or compiler_only:
                    proxy_attempts[key] = (ref, failure_reason)
            if ref:
                record["code_versions"][addr] = ref
            elif failure_reason:
                missing.append({"address": addr, "reason": failure_reason})
        record["missing_code"] = missing
        record["analysis_ready"] = not missing
        if missing:
            outcome = {"outcome": "failed", "reason": "missing_compiled_material"}
            staged[record["tx_hash"]] = (record, outcome)
            print(json.dumps({"project_id": row["project_id"], "reprocess_completed": len(staged), "total": len(targets)}), flush=True)
        else:
            jobs.append((output, order[record["tx_hash"]], record, client.args.max_trace_gz_mb))
        client.progress()
    _retry_mine_parallel(client, row, output, jobs, staged, len(targets))
    evidence = Path(tempfile.mkdtemp(prefix="retry_missing_", dir=build))
    shutil.copy2(tx_path, evidence / "transactions.jsonl")
    for original, path in targets:
        shutil.copy2(path, evidence / path.name)
        builder.write_json(evidence / (path.stem + ".new.json"), staged[original["tx_hash"]][1])
    builder.write_jsonl(evidence / "transactions.new.jsonl", [staged.get(r["tx_hash"], (r, None))[0] for r in records])
    outcome_path = build / "outcomes.jsonl"
    growth_path = build / "growth.json"
    if (proxy_only or compiler_only) and outcome_path.exists():
        shutil.copy2(outcome_path, evidence / "outcomes.jsonl")
        outcomes = load_rows(outcome_path)
        updated = [{**{k: v for k, v in item.items() if k in ("tx_hash", "entry_group")}, **staged[item["tx_hash"]][1]}
                   if item["tx_hash"] in staged else item for item in outcomes]
        builder.write_jsonl(evidence / "outcomes.new.jsonl", updated)
        if growth_path.exists():
            shutil.copy2(growth_path, evidence / "growth.json")
            old_growth = json.loads(growth_path.read_text())
            new_growth = growth_state(updated, budget=client.args.project_budget)
            new_growth["stop_reason"] = old_growth.get("stop_reason")
            builder.write_json(evidence / "growth.new.json", new_growth)
        temp = outcome_path.with_name(outcome_path.name + ".retry.tmp")
        shutil.copy2(evidence / "outcomes.new.jsonl", temp)
        temp.replace(outcome_path)
        if (evidence / "growth.new.json").exists():
            temp = growth_path.with_name(growth_path.name + ".retry.tmp")
            shutil.copy2(evidence / "growth.new.json", temp)
            temp.replace(growth_path)
    for original, path in targets:
        temp = path.with_name(path.name + ".retry.tmp")
        builder.write_json(temp, staged[original["tx_hash"]][1])
        temp.replace(path)
    temp = tx_path.with_name(tx_path.name + ".retry.tmp")
    shutil.copy2(evidence / "transactions.new.jsonl", temp)
    temp.replace(tx_path)
    return {"reprocessed": len(staged), "outcomes": dict(Counter(v[1]["outcome"] for v in staged.values())),
            "evidence": str(evidence.relative_to(output))}


def smoke(client, output, args):
    """Two known indirect Source transactions; never writes formal source/."""
    logs = json.loads(args.smoke_logs.read_text())["result"]
    direct = {r["hash"].lower() for r in json.loads(args.smoke_transactions_file.read_text())["result"]}
    chosen = {}
    for log in sorted(logs, key=lambda row: int(row["blockNumber"], 16)):
        tx_hash = log["transactionHash"].lower()
        if tx_hash not in direct and tx_hash not in chosen:
            chosen[tx_hash] = int(log["blockNumber"], 16)
        if len(chosen) >= args.smoke_transactions:
            break
    if len(chosen) != args.smoke_transactions:
        raise StopRun("invalid_response", "not enough existing Source smoke fixtures")
    addr = args.smoke_address.lower()
    base = output / "source" / "smoke_source"
    base.mkdir(parents=True, exist_ok=True)
    refs = {addr: compiled_material(client, addr, min(chosen.values()), base)}
    items = []
    for tx_hash, block in chosen.items():
        found = discover_candidates(client, [addr], block, block, 1)
        if tx_hash not in found:
            raise StopRun("invalid_response", "trace_filter missed an event-proven indirect call")
        hit = found[tx_hash]["hits"][0]
        items.append({**found[tx_hash], "entry_group": f"{addr}:{hit['selector']}"})
    builder.write_json(output / "samples.json", items)
    records, validations = [], []

    def process(item):
        value = fetch_transaction(client, item, base)
        if value["outcome"] != "downloaded":
            raise StopRun("invalid_response", "smoke transaction not usable")
        return value

    downloaded = {}
    def save_download(item, result, error):
        if error:
            raise StopRun("network_errors", error)
        downloaded[item["tx_hash"]] = result
    run_batches(items, lambda item: client.batch_job(lambda: process(item)), args,
                save_download,
                lambda event: append_event(output / "batches.jsonl", event))
    for item in items:
        record, outcome = materialize_transaction(client, item, downloaded[item["tx_hash"]], base, output, refs, smoke=True)
        if not record:
            raise StopRun("invalid_response", outcome.get("reason", "smoke failed"))
        records.append(record)
        validations.append({"tx_hash": item["tx_hash"], "validations": downloaded[item["tx_hash"]]["validations"]})
        builder.write_jsonl(base / "transactions.jsonl", records)
    builder.write_json(base / "build" / "deployment.json", {"chain_id": 1, "storage_address": addr,
                       "code_address": addr, "valid_block_range": [min(chosen.values()), max(chosen.values())],
                       "scope": "smoke_only", "code_versions": refs})
    report = {"valid_structure": True, "scope": "smoke_trace_validation_only", "formal_dataset_ready": False,
              "transactions": len(records), "both_traces_valid": len(records), "validations": validations,
              "internal_discovery_verified": True, "note": "Callee compilation and mining not exercised by this smoke."}
    builder.write_json(output / "VALIDATION.json", report)
    manifest(output)
    return report


def manifest(output):
    with (output / "MANIFEST.sha256").open("w") as stream:
        for path in sorted(output.rglob("*")):
            if path.is_file() and path.name not in {"MANIFEST.sha256", "requests.jsonl", "resources.jsonl", "summary.json"}:
                # Transport/watchdog journals are live; final summaries identify
                # their run separately and do not masquerade as frozen inputs.
                digest = hashlib.sha256()
                with path.open("rb") as source:
                    for chunk in iter(lambda: source.read(1024 * 1024), b""):
                        digest.update(chunk)
                stream.write(f"{digest.hexdigest()}  {path.relative_to(output)}\n")


def collection_config(args, source_list):
    return {"collector_version": VERSION, "scope": "source_only", "chain_id": 1,
            "frozen_sources_sha256": builder.sha(args.sources.read_bytes()),
            "selected_projects": [r["project_id"] for r in source_list["sources"]],
            "cutoff_block": source_list["cutoff_block"],
            "start_block": min(r["effective_start_block"] for r in source_list["sources"]),
            "end_block": source_list["cutoff_block"], "seed": args.seed,
            "batch_size": 100, "project_budget": args.project_budget, "time_buckets": 10,
            "growth_threshold": .02, "growth_consecutive_batches": 2,
            "rpc_provider": args.rpc_provider, "gzip_requested": True,
            "trace_chunk_blocks": args.trace_chunk_blocks,
            "sampling": "timestamp bucket x core address and direct selector, first event topic0, or internal_value; seeded round-robin; globally unique tx hashes",
            "candidate_sources": ["Etherscan txlist", "Etherscan logs", "Etherscan txlistinternal"],
            "staticcall_only": "discovery_inconsistency", "trace": {"opcode": builder.opcode_trace_options(), "call": {"tracer": "callTracer", "tracerConfig": {"withLog": True}}}}


def read_project_index(path):
    if not path.exists():
        return {}
    with path.open(newline="") as stream:
        return {row["project_id"]: row for row in csv.DictReader(stream)}


def update_project_index(output, result, serial, *, evidence=True):
    rows_path, split_path = output / "projects.csv", output / "split.json"
    with file_lock(output / ".collector_locks" / "metadata.lock"):
        previous = read_project_index(rows_path) if serial else {}
        previous[result["project_id"]] = result
        rows = list(previous.values())
        if serial and evidence:
            evidence_dir = output / "source" / result["project_id"] / "build" / "index_evidence"
            for path in (rows_path, split_path):
                if path.exists():
                    evidence_dir.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(path, evidence_dir / f"{path.stem}_{time.time_ns()}{path.suffix}")
        with tempfile.NamedTemporaryFile(mode="w", newline="", dir=output, prefix=".projects_", delete=False) as stream:
            temporary = Path(stream.name)
            try:
                writer = csv.DictWriter(stream, fieldnames=builder.FIELDS, extrasaction="ignore")
                writer.writeheader()
                writer.writerows(rows)
            except BaseException:
                temporary.unlink(missing_ok=True)
                raise
        try:
            os.replace(temporary, rows_path)
        finally:
            temporary.unlink(missing_ok=True)
        atomic_json(split_path, {"source": [r["project_id"] for r in rows],
                                 "target": [], "selection_stage": "frozen Source list; compatibility index only, no random split"})
        log = output / "collection_log.csv"
        if not log.exists():
            with log.open("x", newline="") as stream:
                csv.DictWriter(stream, fieldnames=builder.LOG_FIELDS).writeheader()


def collect(client, output, args, source_list):
    from validate_dataset import check
    with file_lock(output / ".collector_locks" / "metadata.lock"):
        previous = read_project_index(output / "projects.csv")
    for index, row in enumerate(source_list["sources"]):
        if args.serial_project:
            with file_lock(output / ".collector_locks" / "metadata.lock"):
                completed = read_project_index(output / "projects.csv").get(row["project_id"], {})
        else:
            completed = previous.get(row["project_id"], {})
        if completed.get("status") == "source":
            result = completed
        else:
            result = collect_project(client, row, output, args)
        update_project_index(output, result, args.serial_project or index > 0, evidence=args.serial_project)
    if args.serial_project:
        return {"project_id": source_list["sources"][0]["project_id"], "status": "source"}
    report = check(output)
    if not report["valid_structure"]:
        raise StopRun("invalid_response", "Source artifact validation failed; see VALIDATION.json")
    return report


def discovery_smoke(client, output, args):
    started = time.monotonic()
    address = args.smoke_address.lower()
    candidates, stats = etherscan_candidates(client, [address], args.discovery_start_block,
                                              args.discovery_end_block, args, discovery_id="source_smoke")
    builder.write_json(output / "candidates.json", candidates)
    order = time_stratified_sample(client, candidates, args.discovery_start_block, args.discovery_end_block,
                                   args.seed + int(builder.sha(b"smoke_source")[:8], 16), args=args)
    builder.write_json(output / "sampling_order.json", order)
    if len(order) < args.smoke_transactions:
        raise StopRun("invalid_response", "not enough discovered Source transactions for smoke")
    traces = []
    for item in order[:args.smoke_transactions]:
        result = fetch_transaction(client, item, output / "source" / "smoke_source")
        if result["outcome"] != "downloaded":
            raise StopRun("invalid_response", "sample transaction not usable")
        try:
            actual = checked_core_calls(result, [address])
        except DiscoveryInconsistency as error:
            append_event(output / "discovery_inconsistencies.jsonl", {"tx_hash": item["tx_hash"], "reason": str(error)})
            raise StopRun("discovery_inconsistency", str(error)) from error
        traces.append({"tx_hash": item["tx_hash"], "entry_group": item["entry_group"],
                       "actual_core_calls": actual, "validations": result["validations"]})
        builder.write_json(output / "sample_traces.json", traces)
    report = {"scope": "source_discovery_smoke", "start_block": args.discovery_start_block,
              "end_block": args.discovery_end_block, "seed": args.seed, "discovery": stats,
              "candidate_count": len(candidates), "sampled_traces": len(traces),
              "wall_seconds": time.monotonic() - started,
              "note": "Historical observation interval, not a frozen Source version."}
    builder.write_json(output / "discovery_report.json", report)
    manifest(output)
    return report


def child_collect(urls, key, args, output, source_list, events):
    builder.DATA = output
    try:
        client = CollectorClient(urls, key, args, output, lambda: events.put(("progress",)))
        if not (args.retry_missing_material or args.retry_proxy_material or args.retry_compiler_material) and int(client.rpc("eth_chainId", []), 16) != 1:
            raise StopRun("invalid_response", "RPC chain is not Ethereum mainnet")
        report = reprocess_missing_material(client, source_list["sources"][0], output, proxy_only=args.retry_proxy_material, compiler_only=args.retry_compiler_material) if (args.retry_missing_material or args.retry_proxy_material or args.retry_compiler_material) else smoke(client, output, args) if args.smoke else discovery_smoke(client, output, args) if args.discovery_smoke else collect(client, output, args, source_list)
        events.put(("done", "complete", report))
    except RateLimited:
        events.put(("done", "rate_limit", {}))
    except StopRun as error:
        events.put(("done", error.reason, {"detail": builder.short_error(error)}))
    except (RequestFailed, builder.TransientError) as error:
        events.put(("done", "network_errors", {"detail": builder.short_error(error)}))
    except Exception as error:
        events.put(("done", "internal_error", {"error_type": type(error).__name__, "detail": builder.short_error(error)}))


def guarded_collect(urls, key, args, output, source_list):
    from rpc_concurrency_probe import memory_state
    context = mp.get_context("fork")
    events = context.Queue()
    child = context.Process(target=child_collect, args=(urls, key, args, output, source_list, events))
    started = last_progress = time.monotonic()
    reason, report, peak = "internal_error", {}, 0
    child.start()
    last_resource = 0
    try:
        while True:
            now = time.monotonic()
            rss, available = memory_state(child.pid)
            # Compilation is a subprocess of a worker thread. Count those
            # descendants too, rather than measuring only the Python pair.
            pending, seen = [child.pid], {child.pid, os.getpid()}
            while pending:
                pid = pending.pop()
                for children in Path(f"/proc/{pid}/task").glob("*/children"):
                    try:
                        ids = [int(value) for value in children.read_text().split()]
                    except FileNotFoundError:
                        continue
                    for descendant in ids:
                        if descendant in seen:
                            continue
                        seen.add(descendant)
                        pending.append(descendant)
                        try:
                            for line in Path(f"/proc/{descendant}/status").read_text().splitlines():
                                if line.startswith("VmRSS:"):
                                    rss += int(line.split()[1]) * 1024
                        except FileNotFoundError:
                            pass
            peak = max(peak, rss)
            if now - last_resource >= 5:
                append_event(output / "resources.jsonl", {"project_id": args.project, "elapsed_seconds": now - started, "rss_bytes": rss, "available_bytes": available})
                last_resource = now
            if rss > args.memory_limit_mb * 1024 ** 2 or available < args.available_floor_mb * 1024 ** 2:
                reason = "local_memory"
                break
            if now - last_progress > args.watchdog_seconds:
                reason = "no_progress"
                break
            try:
                event = events.get(timeout=.5)
            except queue.Empty:
                if not child.is_alive():
                    break
                continue
            last_progress = time.monotonic()
            if event[0] == "done":
                _, reason, report = event
                break
    finally:
        child.join(timeout=1)
        if child.is_alive():
            child.terminate()
            child.join(timeout=2)
        if child.is_alive():
            child.kill()
            child.join()
        events.close()
    summary = {"collector_version": VERSION, "project_id": args.project, "stop_reason": reason, "exit_code": EXIT[reason],
               "wall_seconds": time.monotonic() - started, "peak_parent_child_rss_bytes": peak,
               "smoke": args.smoke, "report": report,
               "runtime_settings": {key: getattr(args, key) for key in ("initial_workers", "min_workers", "max_workers", "request_batch_size", "rate_limit_streak", "recovery_batches", "error_streak", "request_timeout", "watchdog_seconds", "memory_limit_mb", "available_floor_mb")}}
    # Resume retains prior stop evidence instead of replacing summary.json.
    summary_path = output / f"summary_{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}_{os.getpid()}.json"
    atomic_json(summary_path, summary, exclusive=True)
    print(json.dumps(summary), flush=True)
    return summary["exit_code"]


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--dataset", type=Path, required=True)
    result.add_argument("--sources", type=Path, required=True)
    result.add_argument("--project", help="collect only this project from the frozen Source list")
    result.add_argument("--rpc-provider", choices=("ankr", "zan", "chainnodes"), default="ankr")
    result.add_argument("--rpc-rate", type=float, default=100)
    result.add_argument("--etherscan-rate", type=float, default=4)
    result.add_argument("--initial-workers", type=int, default=8)
    result.add_argument("--max-workers", type=int, default=128)
    result.add_argument("--min-workers", type=int, default=1)
    result.add_argument("--request-batch-size", type=int, default=100)
    result.add_argument("--rate-limit-streak", type=int, default=2)
    result.add_argument("--error-streak", type=int, default=5)
    result.add_argument("--recovery-batches", type=int, default=3)
    # Shared evidence: 156-block trace_filter ranges were rejected; 78-block
    # queries worked. This sizes requests only, never truncates the interval.
    result.add_argument("--trace-chunk-blocks", type=int, default=78)
    result.add_argument("--request-timeout", type=float, default=150)
    result.add_argument("--watchdog-seconds", type=float, default=600)
    result.add_argument("--memory-limit-mb", type=int, default=2048)
    result.add_argument("--available-floor-mb", type=int, default=1024)
    result.add_argument("--project-budget", type=int, default=1000)
    result.add_argument("--max-trace-gz-mb", type=float, default=8)
    result.add_argument("--seed", type=int, default=20261107)
    result.add_argument("--resume", action="store_true")
    result.add_argument("--serial-project", action="store_true", help="collect one frozen project while preserving existing project indexes")
    result.add_argument("--retry-proxy-material", action="store_true", help="after collection ends, retry proxy material failures from saved traces")
    result.add_argument("--retry-compiler-material", action="store_true", help="after collection ends, retry compiler unavailable failures from saved traces")
    result.add_argument("--retry-missing-material", action="store_true", help="reprocess previously failed materials using validated saved traces")
    result.add_argument("--retry-workers", type=int, default=4, help="mining processes for material retries (default: 4)")
    result.add_argument("--smoke", action="store_true")
    result.add_argument("--smoke-address", help="Source contract address for smoke modes")
    result.add_argument("--smoke-logs", type=Path, help="saved Etherscan getLogs response")
    result.add_argument("--smoke-transactions-file", type=Path, help="saved Etherscan txlist response")
    result.add_argument("--smoke-transactions", type=int, default=2)
    result.add_argument("--discovery-smoke", action="store_true")
    result.add_argument("--discovery-start-block", type=int)
    result.add_argument("--discovery-end-block", type=int)
    result.add_argument("--gzip-ladder", action="store_true")
    result.add_argument("--fixture", type=Path, help="existing probe sample JSON; reused/cache-warm burst measurement")
    result.add_argument("--levels", type=int, nargs="+", default=[8, 32, 64, 128, 256])
    return result


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)
    if (args.smoke or args.discovery_smoke) and (not args.smoke_address or not re.fullmatch(r"0x[0-9a-fA-F]{40}", args.smoke_address)):
        cli.error("smoke modes require --smoke-address")
    if args.smoke and (not args.smoke_logs or not args.smoke_transactions_file):
        cli.error("--smoke requires --smoke-logs and --smoke-transactions-file")
    if args.serial_project and (not args.resume or not args.project or args.retry_missing_material or args.retry_proxy_material or args.retry_compiler_material or args.smoke or args.gzip_ladder or args.discovery_smoke):
        cli.error("--serial-project requires --resume and one --project")
    if sum((args.retry_missing_material, args.retry_proxy_material, args.retry_compiler_material)) > 1:
        cli.error("choose only one retry mode")
    if (args.retry_missing_material or args.retry_proxy_material or args.retry_compiler_material) and (not args.resume or not args.project or args.smoke or args.gzip_ladder or args.discovery_smoke):
        cli.error("retry requires --resume and one --project")
    if not 0 < args.max_trace_gz_mb < float("inf") or not (1 <= args.min_workers <= args.initial_workers <= args.max_workers) or any(getattr(args, key) <= 0 for key in ("request_batch_size", "rate_limit_streak", "error_streak", "recovery_batches", "trace_chunk_blocks", "request_timeout", "watchdog_seconds", "memory_limit_mb", "available_floor_mb", "rpc_rate", "etherscan_rate", "smoke_transactions", "project_budget", "max_trace_gz_mb", "retry_workers")):
        cli.error("invalid concurrency, limits or rates")
    if sum((args.smoke, args.gzip_ladder, args.discovery_smoke)) > 1 or args.resume and (args.smoke or args.gzip_ladder or args.discovery_smoke):
        cli.error("smoke/ladder use fresh run directories; resume applies to formal collection only")
    if args.discovery_smoke and (args.discovery_start_block is None or args.discovery_end_block is None or not 0 <= args.discovery_start_block <= args.discovery_end_block):
        cli.error("discovery smoke requires an explicit valid interval")
    if args.gzip_ladder and (not args.fixture or not args.fixture.is_file() or any(level <= 0 for level in args.levels)):
        cli.error("gzip ladder requires an existing --fixture JSON and positive levels")
    source_list = None
    if not args.smoke and not args.gzip_ladder and not args.discovery_smoke:
        try:
            source_list = load_frozen_sources(args.sources)
            if args.project:
                selected = [row for row in source_list["sources"] if row["project_id"] == args.project]
                if len(selected) != 1:
                    raise builder.BuildError("selected project not found in frozen Source list")
                source_list = {**source_list, "sources": selected}
        except (OSError, ValueError, builder.BuildError) as error:
            cli.error(builder.short_error(error))
    builder.load_env()
    _, urls, _ = builder.selected_rpc_settings(args.rpc_provider)
    key = os.environ.get("ETHERSCAN_API_KEY", "")
    if not urls or (not key and not args.gzip_ladder):
        cli.error("configured provider endpoints and ETHERSCAN_API_KEY required; values are never printed")
    if args.smoke or args.gzip_ladder or args.discovery_smoke:
        root = args.dataset / "smoke"
        root.mkdir(parents=True, exist_ok=True)
        prefix = ("gzip_ladder_" if args.gzip_ladder else "discovery_source_" if args.discovery_smoke else "source_") + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ_")
        output = Path(tempfile.mkdtemp(prefix=prefix, dir=root))
    else:
        output = args.dataset.resolve()
        output.mkdir(parents=True, exist_ok=True)
        if args.retry_proxy_material or args.retry_compiler_material:
            if not (output / "source" / args.project / "transactions.jsonl").is_file():
                cli.error("project transaction records not found")
        else:
            with file_lock(output / ".collector_locks" / "metadata.lock"):
                config = collection_config(args, source_list)
                path = output / "collection_config.json"
                if args.resume:
                    if path.exists():
                        previous_config = json.loads(path.read_text())
                        previous_budget = previous_config.get("project_budget", 1000)
                        ignored = {"project_budget"} | ({"selected_projects", "start_block"} if args.serial_project else set())
                        if (args.project_budget > previous_budget or
                                {k: v for k, v in previous_config.items() if k not in ignored} !=
                                {k: v for k, v in config.items() if k not in ignored}):
                            cli.error("resume requires identical frozen sources and collection settings; no data changed")
                        if args.project_budget < previous_budget:
                            history = output / "collection_config_history"
                            history.mkdir(exist_ok=True)
                            with tempfile.NamedTemporaryFile(mode="w", prefix="previous_", suffix=".json", dir=history, delete=False) as evidence:
                                json.dump(previous_config, evidence, indent=2)
                                evidence.write("\n")
                            atomic_json(path, {**previous_config, "project_budget": args.project_budget})
                    if not path.exists() and any((output / name).exists() for name in ("source", "projects.csv", "split.json", "collection_log.csv", "VALIDATION.json", "MANIFEST.sha256")):
                        cli.error("cannot initialize resume over existing collection metadata; no data changed")
                elif path.exists() or (output / "source").exists() or (output / "target").exists():
                    cli.error("existing collection detected; use --resume with matching settings")
                if not path.exists():
                    atomic_json(path, config)
    print(json.dumps({"output": str(output), "provider": args.rpc_provider, "endpoint_count": len(urls), "mode": "gzip_ladder" if args.gzip_ladder else "smoke" if args.smoke else "discovery_smoke" if args.discovery_smoke else "source_only"}), flush=True)
    if args.gzip_ladder:
        if not args.fixture or not args.fixture.is_file() or any(level <= 0 for level in args.levels):
            cli.error("gzip ladder requires an existing --fixture JSON and positive levels")
        from rpc_concurrency_probe import quick_ladder
        from types import SimpleNamespace
        probe = SimpleNamespace(urls=urls, headers={}, provider=args.rpc_provider)
        ladder_args = SimpleNamespace(output=output, levels=args.levels, request_budget=sum(args.levels), delay=0,
                                     memory_limit_mb=args.memory_limit_mb, available_floor_mb=args.available_floor_mb,
                                     watchdog_seconds=args.watchdog_seconds)
        code = quick_ladder(probe, json.loads(args.fixture.read_text()), ladder_args)
        results = json.loads((output / "throughput_summary.json").read_text())
        passed = [row for row in results["levels"] if row["stop_reason"] == "complete" and row["valid_traces"] == row["planned_requests"]]
        best = max(passed, key=lambda row: row["valid_traces_per_second"], default=None)
        builder.write_json(output / "recommendation.json", {"initial_workers": best["workers"] if best else None,
                           "basis": "highest validated short-burst throughput among fully successful tested levels",
                           "cache_warm": True, "sustained_cold_collection_measured": False})
        manifest(output)
        return code
    return guarded_collect(urls, key, args, output, source_list)
