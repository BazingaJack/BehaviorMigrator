#!/usr/bin/env python3
"""Bounded probe; never collects formal Source data or writes RPC credentials."""
from __future__ import annotations
import argparse
from contextlib import nullcontext
from concurrent.futures import ThreadPoolExecutor
import datetime as dt
import hashlib
import gzip
import json
import os
from pathlib import Path
import tempfile
import time
import urllib.error
import urllib.request
import urllib.parse
import zlib
from build_dataset import load_env, configured_rpc_settings, opcode_trace_options, _numbered_env_urls

def probe_endpoints(provider):
    if provider == "ankr":
        return _numbered_env_urls("ANKR_API_URL"), {}
    if provider == "drpc":
        key = os.environ.get("DRPC_API_KEY", "").strip()
        if not key:
            return [], {}
        if key.startswith(("https://", "http://")):
            return [key], {}
        endpoint = urllib.parse.urlunsplit(("https", "lb.drpc.live", "/ethereum", "", ""))
        return [endpoint], {"Drpc-Key": key}
    return configured_rpc_settings(provider)[1], {}


def create_probe_output(output, new_run=False):
    """Allocate a fresh attempt when requested; preserve strict legacy outputs."""
    if not new_run:
        output.mkdir(parents=True, exist_ok=False)
        return output
    output.mkdir(parents=True, exist_ok=True)
    prefix = dt.datetime.now(dt.timezone.utc).strftime("run_%Y%m%dT%H%M%SZ_")
    return Path(tempfile.mkdtemp(prefix=prefix, dir=output))


def decode_response(body, meta, inspector=None):
    if "error" in body:
        # Provider error messages may echo endpoints; keep only numeric codes.
        meta.update(ok=False, error_code=body["error"].get("code"))
        message = str(body["error"].get("message", "")).lower()
        meta["error_category"] = (
            "rate_limit" if any(s in message for s in ("rate-limit", "rate limit", "too many requests"))
            else "timeout" if any(s in message for s in ("timeout", "timed out"))
            else "tracer_required" if "tracer" in message and "required" in message
            else "access_denied" if meta["http_status"] in (401, 402, 403) or meta["error_code"] == -32053 or any(s in message for s in ("paid", "premium", "unauthorized", "forbidden", "invalid key", "token is invalid", "expired", "balance", "credits", "not allowed", "billing"))
            else "historical_state" if any(s in message for s in ("historical", "missing trie", "pruned", "state is not available", "state unavailable"))
            else "provider_error")
        data = body["error"].get("data")
        if isinstance(data, dict):
            # Save only known diagnostic labels, never arbitrary provider text.
            if data.get("code") == "ErrProjectRateLimitRuleExceeded":
                meta["limit_scope"] = "project"
            details = data.get("details", {})
            if isinstance(details, dict) and details.get("budget") == "heavy-archive":
                meta["limit_budget"] = "heavy-archive"
        return None, meta
    if "result" not in body:
        return None, dict(meta, ok=False, error_category="invalid_response")
    meta["ok"] = True
    result = body["result"]
    return (inspector(result) if inspector else result), meta


def request(url, method, params, timeout=45, headers=None, spool_dir=None, parse_lock=None, inspector=None, max_trace_gz_bytes=None):
    start = time.monotonic()
    meta = {}
    try:
        req = urllib.request.Request(url, data=json.dumps({"jsonrpc":"2.0", "id":1, "method":method, "params":params}).encode(), headers={"Content-Type":"application/json", "Accept-Encoding":"gzip", **(headers or {})})
        try:
            response = urllib.request.urlopen(req, timeout=timeout)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            status = response.status
            compressed = response.headers.get("Content-Encoding", "").lower() == "gzip" if getattr(response, "headers", None) else False
            if spool_dir is None:
                raw = response.read()
                meta = {"http_status": status, "elapsed_seconds": round(time.monotonic()-start, 3), "response_bytes": len(raw), "response_sha256": hashlib.sha256(raw).hexdigest()}
                meta["content_encoding"] = "gzip" if compressed else "identity"
                decoded = gzip.decompress(raw) if compressed else raw
                meta["decoded_bytes"] = len(decoded)
                return decode_response(json.loads(decoded), meta, inspector)
            # Anonymous temporary files live on the output filesystem, never /tmp tmpfs.
            # Download threads hold only 256 KiB; parsing + inspection is serialized.
            digest = hashlib.sha256(); size = 0
            compressor = zlib.compressobj(wbits=31) if max_trace_gz_bytes and not compressed else None
            gz_size = 0
            with tempfile.TemporaryFile(dir=spool_dir) as spool:
                while chunk := response.read(256 * 1024):
                    spool.write(chunk); digest.update(chunk); size += len(chunk)
                    if max_trace_gz_bytes and status == 200:
                        gz_size = size if compressed else gz_size + len(compressor.compress(chunk))
                        if gz_size > max_trace_gz_bytes:
                            return None, {"ok": False, "http_status": status, "error_category": "trace_too_large",
                                          "response_bytes": size, "trace_gz_bytes": gz_size,
                                          "content_encoding": "gzip" if compressed else "identity",
                                          "elapsed_seconds": round(time.monotonic()-start, 3)}
                if compressor is not None:
                    gz_size += len(compressor.flush())
                    if status == 200 and gz_size > max_trace_gz_bytes:
                        return None, {"ok": False, "http_status": status, "error_category": "trace_too_large",
                                      "response_bytes": size, "trace_gz_bytes": gz_size,
                                      "content_encoding": "identity", "elapsed_seconds": round(time.monotonic()-start, 3)}
                fetched = time.monotonic()
                meta = {"http_status": status, "elapsed_seconds": round(fetched-start, 3), "response_bytes": size, "response_sha256": digest.hexdigest()}
                meta["content_encoding"] = "gzip" if compressed else "identity"
                spool.seek(0)
                with parse_lock if parse_lock is not None else nullcontext():
                    parsing = time.monotonic()
                    stream = gzip.GzipFile(fileobj=spool) if compressed else spool
                    value, meta = decode_response(json.load(stream), meta, inspector)
                    meta["decoded_bytes"] = stream.tell()
                    meta["parse_wait_seconds"] = round(parsing-fetched, 3)
                    meta["validation_seconds"] = round(time.monotonic()-parsing, 3)
                    meta["total_seconds"] = round(time.monotonic()-start, 3)
                    return value, meta
    except Exception as error:
        # Retain safe transport diagnostics, never response text or exception text.
        meta.update(ok=False, error_type=type(error).__name__, elapsed_seconds=round(time.monotonic()-start, 3))
        if meta.get("http_status") in (401, 402, 403):
            meta["error_category"] = "access_denied"
        elif meta.get("http_status") == 429:
            meta["error_category"] = "rate_limit"
        elif isinstance(error, json.JSONDecodeError):
            meta.update(error_category="protocol_error", json_error_position=error.pos,
                        json_error_line=error.lineno, json_error_column=error.colno)
        return None, meta


def inspect_opcode(opcode, sample):
    if not isinstance(opcode, dict) or not isinstance(opcode.get("structLogs"), list):
        return {"valid_trace": False, "validation_error": "missing structLogs"}
    logs = opcode["structLogs"]
    raw_gas = opcode.get("gas", 0)
    gas = int(raw_gas, 0) if isinstance(raw_gas, str) else raw_gas
    result = {"steps": len(logs), "failed": opcode.get("failed"), "gas": raw_gas,
              "gas_matches_receipt": gas == sample["gas_used"],
              "required_fields": all(all(k in s for k in ("pc", "op", "depth")) for s in logs),
              "stack_present": any("stack" in s for s in logs),
              "state_access_stack_complete": all("stack" in s for s in logs if s.get("op") in {"SLOAD", "SSTORE"}),
              "memory_omitted": all(not s.get("memory") for s in logs),
              "storage_omitted": all(not s.get("storage") for s in logs),
              "max_depth": max((s.get("depth", 0) for s in logs), default=0)}
    result["valid_trace"] = (all(result[k] for k in ("gas_matches_receipt", "required_fields", "state_access_stack_complete", "memory_omitted", "storage_omitted"))
                             and result["failed"] is False
                             and (result["stack_present"] if logs else sample["gas_used"] == 21000))
    return result


def inspect_call(call, sample):
    if not isinstance(call, dict) or "type" not in call:
        return {"valid_trace": False, "validation_error": "missing call tree"}
    def committed_logs(frame):
        if frame.get("error"):
            return []
        entries = list(frame.get("logs", []))
        for child in frame.get("calls", []):
            entries.extend(committed_logs(child))
        return entries
    def normalized(entries):
        return sorted((l["address"].lower(), tuple(l["topics"]), l["data"]) for l in entries)
    result = {"type": call["type"], "gas_used": call.get("gasUsed"),
              "gas_matches_receipt": int(call.get("gasUsed", "0x0"), 16) == sample["gas_used"],
              "receipt_logs_match": normalized(committed_logs(call)) == normalized(sample["receipt_logs"]),
              "root_success": not bool(call.get("error"))}
    result["valid_trace"] = all(result[k] for k in ("gas_matches_receipt", "receipt_logs_match", "root_success"))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--router", action="append", default=[], help="router fixture address; repeat as needed")
    parser.add_argument("--archive-contract", help="contract address for historical state probes")
    parser.add_argument("--contest-times", type=Path, help="JSON mapping contest IDs to ISO timestamps")
    parser.add_argument("--provider", choices=("zan", "chainnodes", "drpc", "ankr"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--new-run", action="store_true", help="create a fresh run subdirectory under --output, preserving earlier and interrupted attempts")
    parser.add_argument("--samples", type=Path, help="reuse the other provider's public transaction fixture")
    parser.add_argument("--fork-blocks", type=Path, help="reuse previously located blocks and verify their time boundaries")
    parser.add_argument("--prior-checks", type=Path, help="reuse this provider's saved connectivity/archive checks")
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--request-delay", type=float, default=0, help="pause before each trace request; use one worker for a provider-wide interval")
    parser.add_argument("--limit-retries", type=int, default=0, help="bounded retries for provider rate limits and transport errors")
    args = parser.parse_args()
    if args.workers < 1 or not 0 <= args.request_delay <= 60 or args.limit_retries < 0:
        parser.error("invalid worker count, delay or retry count")
    if args.prior_checks and not args.samples:
        parser.error("saved checks require a fixed transaction fixture")
    if not args.prior_checks and (not args.contest_times or not args.archive_contract):
        parser.error("--contest-times and --archive-contract are required without --prior-checks")
    if not args.samples and not args.router:
        parser.error("at least one --router is required without --samples")
    args.output = create_probe_output(args.output, args.new_run)
    if args.new_run:
        print("output", args.output, flush=True)
    load_env()
    urls, rpc_headers = probe_endpoints(args.provider)
    def query(url, method, params, timeout=45):
        return request(url, method, params, timeout=timeout, headers=rpc_headers)
    if not urls:
        parser.error("selected provider has no endpoints")
    prior=json.loads(args.prior_checks.read_text()) if args.prior_checks else None
    if prior and prior["provider"]!=args.provider:
        parser.error("saved checks belong to a different provider")
    endpoint_checks=prior["endpoints"] if prior else []
    if not prior:
        for i,url in enumerate(urls):
            chain,meta=query(url,"eth_chainId",[])
            endpoint_checks.append({"endpoint_index":i,"chain_id":chain,**meta})
    good=[urls[r["endpoint_index"]] for r in endpoint_checks if r["chain_id"]=="0x1"]
    if not good:
        (args.output/"connectivity_archive.json").write_text(json.dumps({"provider":args.provider,"endpoints":endpoint_checks},indent=2)+'\n')
        raise RuntimeError("no configured endpoint passed mainnet connectivity")
    def rpc(method, params):
        for index in range(min(3,len(good))):
            value,meta=query(good[index],method,params)
            if meta["ok"]:
                return value
            if "error_type" not in meta:
                break
        raise RuntimeError(f"{method}: {meta}")
    def before(timestamp):
        low,high=0,int(rpc("eth_blockNumber",[]),16)
        while low<high:
            mid=(low+high+1)//2
            block=rpc("eth_getBlockByNumber",[hex(mid),False])
            if int(block["timestamp"],16)<timestamp:low=mid
            else:high=mid-1
        return low
    contest_times = json.loads(args.contest_times.read_text()) if args.contest_times else {cid: value["contest_start_utc"] for cid, value in prior["fork_blocks"].items()}
    if not prior and (not contest_times or not args.archive_contract):
        parser.error("--contest-times and --archive-contract are required without --prior-checks")
    routers_set = {address.lower() for address in args.router}
    if not args.samples and not routers_set:
        parser.error("at least one --router is required without --samples")
    blocks={}
    known_blocks=prior["fork_blocks"] if prior else json.loads(args.fork_blocks.read_text())["fork_blocks"] if args.fork_blocks else {}
    for cid,date in contest_times.items():
        if prior:
            blocks[cid]=known_blocks[cid]
            continue
        timestamp=int(dt.datetime.fromisoformat(date).timestamp())
        n=known_blocks[cid]["block"] if known_blocks else before(timestamp)
        b=rpc("eth_getBlockByNumber",[hex(n),False]); nxt=rpc("eth_getBlockByNumber",[hex(n+1),False])
        if not int(b["timestamp"],16)<timestamp<=int(nxt["timestamp"],16):
            raise RuntimeError("frozen block is not the last pre-contest block")
        blocks[cid]={"contest_start_utc":date,"block":n,"block_hash":b["hash"],"timestamp":int(b["timestamp"],16),"next_timestamp":int(nxt["timestamp"],16)}
        print(args.provider,"fork_block",cid,n,flush=True)
    archive=prior["archive"] if prior else []
    # The supplied contract must exist before all contest dates. Storage, balance and executable view queries
    # distinguish historical state access from merely serving historical headers.
    weth=args.archive_contract
    for cid,b in ({} if prior else blocks).items():
        for method,params in [("eth_getCode",[weth,hex(b["block"])]),("eth_getStorageAt",[weth,"0x3",hex(b["block"])]),("eth_getBalance",[weth,hex(b["block"])]),("eth_call",[{"to":weth,"data":"0x18160ddd"},hex(b["block"])])]:
            result,meta=query(good[0],method,params)
            archive.append({"contest_id":cid,"method":method,"block":b["block"],"result":result if method!="eth_getCode" else None,"code_bytes":(len(result)-2)//2 if method=="eth_getCode" and result else None,**meta})
    (args.output/"connectivity_archive.json").write_text(json.dumps({"provider":args.provider,"endpoints":endpoint_checks,"fork_blocks":blocks,"archive":archive},indent=2)+'\n')
    if args.samples:
        samples=json.loads(args.samples.read_text())
    else:
        # Timestamp schedules from geth MainnetChainConfig; examine both sides.
        cancun=before(1710338135);prague=before(1746612311)
        epochs=[("pre_cancun",cancun-100),("post_cancun",cancun+100),("pre_prague",prague-100),("post_prague",prague+100),("recent",int(rpc("eth_blockNumber",[]),16)-100)]
        samples=[]
        for epoch,start in epochs:
            simple=[];routers=[]
            for n in range(start,start+60):
                block=rpc("eth_getBlockByNumber",[hex(n),True])
                for tx in block["transactions"]:
                    to=(tx.get("to") or "").lower()
                    if (tx["input"]=="0x" and to and len(simple)<2) or to in routers_set:
                        receipt=rpc("eth_getTransactionReceipt",[tx["hash"]])
                        if receipt["status"]!="0x1":continue
                        row={"epoch":epoch,"transaction_hash":tx["hash"],"to":to,"block":n,"timestamp":int(block["timestamp"],16),"gas_used":int(receipt["gasUsed"],16),"receipt_logs":receipt["logs"],"receipt_status":receipt["status"]}
                        if tx["input"]=="0x" and to not in routers_set and len(simple)<2:
                            if row["gas_used"]==21000:simple.append(row)
                        elif to in routers_set:routers.append(row)
                if len(simple)>=2 and len(routers)>=4:break
            if len(simple)<2 or len(routers)<4:raise RuntimeError("fixture coverage unavailable within 60 blocks")
            routers.sort(key=lambda r:r["gas_used"])
            for kind,chosen in [("simple_transfer",simple),("router",routers[:2]),("large_router",routers[-2:])]:
                samples += [dict(row,kind=kind) for row in chosen]
            print(args.provider,"fixtures",epoch,"6 selected",flush=True)
        (args.output/"samples.json").write_text(json.dumps(samples,indent=2)+'\n')
    def probe(item):
        i,sample=item
        row={k:v for k,v in sample.items() if k!="receipt_logs"}
        row.update(provider=args.provider,endpoint_index=urls.index(good[i%len(good)]))
        def traced_request(params):
            attempts=[]
            for attempt in range(args.limit_retries+1):
                if args.request_delay:
                    time.sleep(args.request_delay)
                endpoint=good[(i+attempt)%len(good)]
                value,meta=query(endpoint,"debug_traceTransaction",params,timeout=150)
                attempts.append(dict(meta,endpoint_index=urls.index(endpoint)))
                if meta["ok"] or not (meta.get("error_code")==-32005 or "error_type" in meta):
                    break
            return value,dict(meta,attempts=attempts)
        opcode,opmeta=traced_request([sample["transaction_hash"],dict(opcode_trace_options(),timeout="120s")])
        row["opcode"]=opmeta
        if opcode is not None:
            row["opcode"].update(inspect_opcode(opcode, sample))
        call,callmeta=traced_request([sample["transaction_hash"],{"tracer":"callTracer","tracerConfig":{"withLog":True},"timeout":"120s"}])
        row["call"]=callmeta
        if call is not None:
            row["call"].update(inspect_call(call, sample))
        print(args.provider,sample["epoch"],sample["kind"],opmeta["ok"],callmeta["ok"],flush=True)
        return row
    with ThreadPoolExecutor(max_workers=min(args.workers,len(good))) as pool:
        results=list(pool.map(probe,enumerate(samples)))
    (args.output/"trace_results.json").write_text(json.dumps(results,indent=2)+'\n')
    print(json.dumps({"provider":args.provider,"samples":len(samples),"opcode_ok":sum(r["opcode"]["ok"] for r in results),"call_ok":sum(r["call"]["ok"] for r in results)}))

if __name__=="__main__":
    main()
