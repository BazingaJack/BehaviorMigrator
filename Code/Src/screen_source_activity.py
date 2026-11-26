#!/usr/bin/env python3
"""invocation counting only; never downloads opcode/callTracer execution traces."""
from __future__ import annotations
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import time
import urllib.error
import urllib.request

from build_dataset import load_env
from validate_rpc import probe_endpoints

ALLOWED_METHODS = {'trace_filter', 'eth_blockNumber', 'eth_getCode', 'eth_getStorageAt', 'eth_getTransactionReceipt'}
STATE_CALL_TYPES = {'call', 'delegatecall', 'callcode'}


def save(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, indent=2); stream.write('\n')


class ScreeningStopped(Exception):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


class Client:
    def __init__(self, output):
        self.urls, self.headers = probe_endpoints('ankr')
        if not self.urls:
            raise ScreeningStopped('ankr_not_configured')
        self.output = output
        self.requests = 0

    def rpc(self, method, params):
        if method not in ALLOWED_METHODS:
            raise ValueError('method is outside Source screening scope')
        self.requests += 1
        started = time.monotonic()
        meta = {'request_index': self.requests, 'method': method, 'accept_encoding': 'gzip'}
        if method == 'trace_filter':
            meta['filter'] = params[0]
        try:
            request = urllib.request.Request(self.urls[0], data=json.dumps({'jsonrpc':'2.0','id':1,'method':method,'params':params}).encode(),
                                             headers={'Content-Type':'application/json','Accept-Encoding':'gzip',**self.headers})
            try:
                response = urllib.request.urlopen(request, timeout=60)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                raw = response.read(); encoding = response.headers.get('Content-Encoding', '')
                meta.update(http_status=response.status, content_encoding=encoding, wire_bytes=len(raw), wire_sha256=hashlib.sha256(raw).hexdigest())
            body = json.loads(gzip.decompress(raw) if encoding.lower()=='gzip' else raw)
            if 'error' in body:
                error = body['error']; message = str(error.get('message','')).lower()
                category = ('rate_limit' if meta['http_status']==429 or 'rate limit' in message or 'too many requests' in message
                            else 'access_denied' if meta['http_status'] in (401,402,403) or error.get('code')==-32053 or any(s in message for s in ('balance','credit','unauthorized','forbidden','not allowed','invalid key'))
                            else 'block_range_limit' if 'block' in message and any(s in message for s in ('range','maximum','limited','exceed'))
                            else 'provider_error')
                meta.update(ok=False, error_code=error.get('code'), error_category=category)
                raise ScreeningStopped(category)
            if meta['http_status'] != 200 or 'result' not in body:
                raise ScreeningStopped('invalid_rpc_response')
            value = body['result']; meta['ok'] = True
            if isinstance(value,list):
                meta['rows_returned'] = len(value)
            return value
        except ScreeningStopped:
            raise
        except Exception as error:
            meta.update(ok=False, error_type=type(error).__name__)
            reason = 'rate_limit' if meta.get('http_status')==429 else 'access_denied' if meta.get('http_status') in (401,402,403) else 'transport_or_protocol_error'
            meta['error_category'] = reason
            raise ScreeningStopped(reason) from None
        finally:
            meta['elapsed_seconds'] = round(time.monotonic()-started,3)
            with (self.output/'requests.jsonl').open('a') as stream:
                stream.write(json.dumps(meta)+'\n')


def number(value):
    return int(value, 16 if value.startswith(('0x','0X')) else 10) if isinstance(value,str) else value


def eligible_invocation(row, addresses, start, end):
    block = number(row.get('blockNumber', -1))
    if not start <= block <= end:
        raise ScreeningStopped('trace_filter_returned_outside_interval')
    if row.get('type') != 'call':
        return False
    action = row.get('action', {})
    if (action.get('to') or '').lower() not in addresses:
        raise ScreeningStopped('trace_filter_returned_wrong_recipient')
    if row.get('type') != 'call' or row.get('error'):
        return False
    call_type = action.get('callType','').lower()
    if call_type == 'staticcall':
        return False
    if call_type not in STATE_CALL_TYPES:
        raise ScreeningStopped('unknown_call_type')
    if not row.get('transactionHash'):
        raise ScreeningStopped('missing_transaction_hash')
    return True


def count_activity(client, addresses, start, end, normal, logs, output, threshold=300, initial_chunk=10000):
    addresses = {a.lower() for a in addresses}
    successful = {r['transactionHash'] for r in logs if not r.get('removed',False) and start <= number(r['blockNumber']) <= end}
    successful.update(r['hash'] for r in normal if r.get('isError')=='0' and r.get('txreceipt_status')=='1')
    admitted = {}
    for row in normal:
        if (row.get('to') or '').lower() in addresses and row['hash'] in successful and start <= number(row['blockNumber']) <= end:
            admitted[row['hash']] = {'transaction_hash':row['hash'],'block':number(row['blockNumber']),'evidence':'successful_direct_transaction'}
    counts = Counter(); receipt_checks = 0
    cursor = start; chunk = initial_chunk; max_chunk = 100000; completed_through = start-1; reason = 'threshold_reached' if len(admitted)>=threshold else 'complete_interval'
    with (output/'counted_transactions.jsonl').open('x') as stream:
        for row in admitted.values():
            stream.write(json.dumps(row)+'\n')
        stream.flush()
        try:
            while cursor <= end and len(admitted) < threshold:
                stop = min(end,cursor+chunk-1); after = 0; page_keys = set(); range_rows = 0
                while True:
                    try:
                        rows = client.rpc('trace_filter',[{'fromBlock':hex(cursor),'toBlock':hex(stop),'toAddress':sorted(addresses),'after':after,'count':1000}])
                    except ScreeningStopped as error:
                        if error.reason=='block_range_limit' and stop>cursor and after==0:
                            chunk = max(1,min(chunk,stop-cursor+1)//2); max_chunk = min(max_chunk,chunk); stop = min(end,cursor+chunk-1); continue
                        raise
                    if not isinstance(rows,list):
                        raise ScreeningStopped('invalid_trace_filter_result')
                    for row in rows:
                        key = (row.get('transactionHash'), tuple(row.get('traceAddress',[])))
                        if key in page_keys:
                            raise ScreeningStopped('trace_filter_duplicate_pagination')
                        page_keys.add(key)
                        counts['trace_filter_rows'] += 1; range_rows += 1
                        if not eligible_invocation(row,addresses,cursor,stop):
                            counts['excluded_non_state_call_rows'] += 1; continue
                        tx = row['transactionHash']
                        if tx in admitted:
                            continue
                        if tx not in successful:
                            receipt = client.rpc('eth_getTransactionReceipt',[tx]); receipt_checks += 1
                            if not receipt or number(receipt.get('status','0x0'))!=1:
                                counts['excluded_unsuccessful_transaction_rows'] += 1; continue
                            if number(receipt['blockNumber']) != number(row['blockNumber']):
                                raise ScreeningStopped('receipt_block_mismatch')
                            successful.add(tx)
                        entry = {'transaction_hash':tx,'block':number(row['blockNumber']),'evidence':'trace_filter_non_static_call_in_successful_transaction',
                                 'call_type':row['action']['callType'],'recipient':row['action']['to'].lower()}
                        admitted[tx] = entry
                        stream.write(json.dumps(entry)+'\n'); stream.flush()
                        if len(admitted)>=threshold:
                            break
                    if len(admitted)>=threshold or len(rows)<1000:
                        break
                    after += len(rows)
                if len(admitted)>=threshold:
                    reason = 'threshold_reached'; break
                completed_through = stop; cursor = stop+1
                if range_rows<200:
                    chunk = min(max_chunk,chunk*2)
                elif range_rows>1500:
                    chunk = max(1,chunk//2)
        except ScreeningStopped as error:
            reason = error.reason
    return {'addresses':sorted(addresses),'observation_interval':{'start':start,'end':end},'source_list_frozen':False,
            'unique_successful_state_call_transactions':len(admitted),'meets_300':True if len(admitted)>=threshold else False if reason=='complete_interval' else None,
            'scan_completed_through':completed_through,'stop_reason':reason,'requests':client.requests,'receipt_queries':receipt_checks,
            'counts':dict(counts),'success_evidence':'successful Etherscan normal transactions / committed Etherscan logs / RPC receipts; events are only a success cache, never the admission count',
            'counting_rule':'deduplicated transaction hashes; CALL/DELEGATECALL/CALLCODE; exclude STATICCALL and errored frames; require successful transaction',
            'debug_trace_requests':0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--address',action='append',required=True)
    parser.add_argument('--start-block',type=int,required=True)
    parser.add_argument('--end-block',type=int,required=True)
    parser.add_argument('--normal',type=Path,required=True)
    parser.add_argument('--logs',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=False)
    load_env(); client = Client(args.output)
    result = count_activity(client,args.address,args.start_block,args.end_block,json.loads(args.normal.read_text())['result'],json.loads(args.logs.read_text())['result'],args.output)
    save(args.output/'summary.json',result);print(json.dumps(result),flush=True)
    return 0 if result['meets_300'] is not None else 1


if __name__=='__main__':
    raise SystemExit(main())
