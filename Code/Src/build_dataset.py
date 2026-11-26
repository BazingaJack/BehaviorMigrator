#!/usr/bin/env python3
"""Build the raw dataset."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import gzip
import hashlib
import html
import http.client
from html.parser import HTMLParser
import json
import os
from pathlib import Path, PurePosixPath
import random
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

ROOT = Path(__file__).resolve().parents[2]
from common import cancun_active
DATA = ROOT / "dataset"
ENV = ROOT / ".env"
SOURCIFY = "https://sourcify.dev/server/v2/contract"
ETHERSCAN = "https://api.etherscan.io/v2/api"
COLLECTOR_VERSION = "1.3.0"
EIP1967_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
FIELDS = ["project_id", "project_name", "category", "chain_id", "primary_contract", "related_contracts", "repo_url", "docs_url", "group_id", "status", "reason", "effective_start_block", "effective_end_block", "code_address", "implementation", "compiler_version", "source_origin", "source_hash", "compiled_contract_count", "missing_compile_fields", "target_task_count", "preflight_trace_ok", "candidate_count", "sample_count", "trace_count", "trace_attempt_count"]
LOG_FIELDS = ["time_utc", "project_id", "stage", "item", "status", "reason"]
ADMIN = re.compile(r"^(owner|admin|pause|unpause|grantRole|revokeRole|renounceRole|transferOwnership|acceptOwnership|set[A-Z]|update[A-Z]|initialize|upgrade|authorize|approve|allowance|permit|supportsInterface|multicall|sweep|rescue)")


class BuildError(Exception):
    pass


class TransientError(BuildError):
    """An API or network failure that does not establish project ineligibility."""


def load_env():
    if not ENV.exists():
        return
    for line in ENV.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.removeprefix("export ").split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def write_json(path: Path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
    tmp.replace(path)


def write_jsonl(path: Path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w") as out:
        for row in rows:
            out.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
    temporary.replace(path)


def append_csv(path: Path, row, fields):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=fields)
        if out.tell() == 0:
            writer.writeheader()
        writer.writerow({key: row.get(key, "") for key in fields})


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def address(value: str) -> str:
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", value or ""):
        raise BuildError("invalid Ethereum address")
    return value.lower()


def _numbered_env_urls(prefix: str, include_base: bool = True):
    """Read one provider's base URL and numerically suffixed URL variables."""
    names = []
    if include_base and os.environ.get(prefix, "").strip():
        names.append(prefix)
    numbered = [name for name in os.environ if re.fullmatch(re.escape(prefix) + r"\d+", name)]
    names.extend(sorted(numbered, key=lambda name: int(name.removeprefix(prefix))))
    return list(dict.fromkeys(os.environ[name].strip() for name in names if os.environ.get(name, "").strip()))


def configured_rpc_settings(provider=None):
    """Select the configured provider and its per-endpoint limit.

    ZAN is deliberately preferred when present.  Mixing providers in one
    rotation would make the per-provider rate budget and retry behavior
    ambiguous, so Chainnodes is used only when no ZAN URL is configured.
    """
    if provider:
        prefix, rate = {"zan": ("ZAN_API_URL", 20.0),
                        "chainnodes": ("CHAINNODES_API_URL", 25.0),
                        "ankr": ("ANKR_API_URL", 1500.0)}[provider]
        return provider, _numbered_env_urls(prefix), rate
    zan = _numbered_env_urls("ZAN_API_URL")
    if zan:
        return "zan", zan, 20.0
    chainnodes = _numbered_env_urls("CHAINNODES_API_URL")
    if chainnodes:
        return "chainnodes", chainnodes, 25.0
    return "", [], 25.0


def configured_rpc_urls():
    """Backward-compatible accessor for the selected provider's URLs."""
    return configured_rpc_settings()[1]


def selected_rpc_settings(provider=None):
    """An explicit provider takes precedence over the generic URL override."""
    if provider:
        return configured_rpc_settings(provider)
    override = os.environ.get("BEHAVIOR_RPC_URL", "").strip()
    return ("override", [override], 25.0) if override else configured_rpc_settings()


def all_configured_rpc_urls():
    """Return every configured provider URL for secret redaction only."""
    return list(dict.fromkeys(_numbered_env_urls("ZAN_API_URL") + _numbered_env_urls("CHAINNODES_API_URL") + _numbered_env_urls("ANKR_API_URL")))


def _ankr_secret_values():
    """Also redact an Ankr token when a provider echoes it without its URL."""
    secrets = set(_numbered_env_urls("ANKR_API_URL"))
    for url in list(secrets):
        parsed = urllib.parse.urlparse(url)
        parts = [part for part in parsed.path.split("/") if part]
        if len(parts) > 1:
            secrets.update((parts[-1], urllib.parse.unquote(parts[-1])))
        for name, value in urllib.parse.parse_qsl(parsed.query):
            if value and any(marker in name.lower() for marker in ("key", "token", "auth")):
                secrets.update((value, urllib.parse.quote(value, safe="")))
        secrets.update(value for value in (parsed.username, parsed.password) if value)
    return sorted(secrets, key=len, reverse=True)


def project_addresses(row):
    primary = address(row["primary_contract"])
    related = [address(part.strip()) for part in re.split(r"[|;]", row.get("related_contracts", "")) if part.strip()]
    return list(dict.fromkeys([primary] + related))


def safe_source_path(name: str) -> Path:
    path = PurePosixPath(name)
    if ".." in path.parts or not name or "\\" in name:
        raise BuildError("unsafe source path")
    if path.is_absolute():
        # Solidity metadata may use virtual absolute paths. Keep them inside the
        # version directory while preserving that distinction from relative paths.
        path = PurePosixPath("__absolute__") / path.relative_to("/")
    return Path(*path.parts)


def short_error(error: Exception) -> str:
    # urllib errors can include a URL with an embedded RPC key. Never log it.
    if isinstance(error, urllib.error.HTTPError):
        return f"HTTP {error.code}"
    if isinstance(error, urllib.error.URLError):
        return "network error"
    message = str(error)
    for secret in (*all_configured_rpc_urls(), *_ankr_secret_values(), os.environ.get("BEHAVIOR_RPC_URL", ""), os.environ.get("ETHERSCAN_API_KEY", "")):
        if secret:
            message = message.replace(secret, "[redacted]")
    return re.sub(r"0x[0-9a-fA-F]{64}", "[tx_hash]", message)[:300]


class RateGate:
    def __init__(self, per_second: float):
        self.delay = 1.0 / per_second
        self.next_at = 0.0
        self.lock = threading.Lock()

    def wait(self):
        # Calls through different endpoints may run concurrently, so updates
        # to a shared/global gate must remain atomic.
        with self.lock:
            now = time.monotonic()
            if now < self.next_at:
                time.sleep(self.next_at - now)
            self.next_at = time.monotonic() + self.delay


def rpc_backoff_seconds(error, default_seconds: float) -> float:
    """Read a provider supplied retry delay without trusting arbitrary values."""
    data = error.get("data") if isinstance(error, dict) else None
    candidates = []
    if isinstance(data, dict):
        candidates.extend(data.get(key) for key in ("backoff_seconds", "backoff") if key in data)
        nested = data.get("data")
        if isinstance(nested, dict):
            candidates.extend(nested.get(key) for key in ("backoff_seconds", "backoff") if key in nested)
    elif isinstance(data, str):
        match = re.search(r"backoff[_ -]?seconds\D+(\d+(?:\.\d+)?)", data, re.IGNORECASE)
        if match:
            candidates.append(match.group(1))
    for value in candidates:
        try:
            value = float(value)
        except (TypeError, ValueError):
            continue
        if value >= 0:
            # Avoid an accidental provider value causing an unbounded sleep.
            return min(max(default_seconds, value + 1.0), 600.0)
    return default_seconds


class Client:
    def __init__(self, rpc_url: str | list[str], etherscan_key: str, rpc_rate: float, etherscan_rate: float, rpc_endpoint_rate: float = 25.0):
        self.rpc_urls = list(dict.fromkeys([rpc_url] if isinstance(rpc_url, str) else rpc_url))
        if not self.rpc_urls:
            raise BuildError("at least one RPC URL is required")
        self.rpc_url = self.rpc_urls[0]
        self.rpc_cursor = 0
        self.rpc_state_lock = threading.Lock()
        # One request at a time per endpoint. Different endpoint locks may be
        # held concurrently by worker threads.
        self.rpc_endpoint_locks = [threading.Lock() for _ in self.rpc_urls]
        self.etherscan_key = etherscan_key
        self.rpc_endpoint_rate = float(rpc_endpoint_rate)
        if self.rpc_endpoint_rate <= 0:
            raise BuildError("RPC endpoint rate must be positive")
        # rpc_rate is the aggregate cap; each endpoint has its own provider gate below.
        self.rpc_rate_limit = min(float(rpc_rate), self.rpc_endpoint_rate * len(self.rpc_urls))
        self.rpc_gate = RateGate(self.rpc_rate_limit)
        self.rpc_endpoint_gates = [RateGate(self.rpc_endpoint_rate) for _ in self.rpc_urls]
        self.rpc_cooldown_until = [0.0 for _ in self.rpc_urls]
        self.scan_gate = RateGate(min(etherscan_rate, 5))
        self.web_gate = RateGate(2)

    def request(self, url: str, payload=None, gate=None, timeout=45, attempts=4):
        body = None if payload is None else json.dumps(payload).encode()
        headers = {"User-Agent": "BehaviorMigrator-dataset-builder/1.0"}
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Accept-Encoding"] = "gzip"
        last = None
        for attempt in range(attempts):
            if gate:
                gate.wait()
            try:
                with urllib.request.urlopen(urllib.request.Request(url, data=body, headers=headers), timeout=timeout) as response:
                    stream = gzip.GzipFile(fileobj=response) if response.headers.get("Content-Encoding", "").lower() == "gzip" else response
                    return json.load(stream)
            except urllib.error.HTTPError as error:
                # ZAN may encode a JSON-RPC error such as -32005 in an HTTP
                # 403 response.  Preserve that body so rpc() can rotate the
                # endpoint instead of treating it as an unrecoverable error.
                last = error
                try:
                    stream = gzip.GzipFile(fileobj=error) if error.headers.get("Content-Encoding", "").lower() == "gzip" else error
                    parsed = json.load(stream)
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    parsed = None
                if isinstance(parsed, dict) and ("error" in parsed or "result" in parsed):
                    return parsed
                if error.code not in (429, 500, 502, 503, 504):
                    break
            # Large debug traces can be truncated by an upstream proxy or by
            # the provider before the JSON body is complete.  Treat those
            # transport failures exactly like a timeout so the next endpoint
            # gets a chance; otherwise one IncompleteRead escaped as a generic
            # exception and consumed a sample slot without a replacement.
            except (urllib.error.URLError, TimeoutError, ConnectionError,
                    http.client.RemoteDisconnected, http.client.IncompleteRead,
                    http.client.BadStatusLine, BrokenPipeError,
                    ConnectionResetError, json.JSONDecodeError) as error:
                last = error
                if attempt + 1 < attempts:
                    time.sleep(min(2 ** attempt, 8))
        if isinstance(last, urllib.error.HTTPError) and last.code not in (429, 500, 502, 503, 504):
            raise BuildError(short_error(last))
        raise TransientError(short_error(last))

    def text(self, url: str):
        for attempt in range(3):
            self.web_gate.wait()
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 BehaviorMigrator-research"}), timeout=25) as response:
                    return response.read(2_000_000).decode("utf-8", "replace")
            except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError,
                    ConnectionError, http.client.RemoteDisconnected,
                    http.client.IncompleteRead, http.client.BadStatusLine,
                    ConnectionResetError) as error:
                if attempt == 2:
                    failure = BuildError if isinstance(error, urllib.error.HTTPError) and error.code not in (429, 500, 502, 503, 504) else TransientError
                    raise failure(short_error(error))
                time.sleep(2 ** attempt)

    def rpc(self, method: str, params):
        # A trace retry must visit every configured endpoint before giving up.
        # With ten URLs, a fixed eight-attempt budget would silently skip two.
        attempts = max(8, len(self.rpc_urls) + 2) if method == "debug_traceTransaction" and len(self.rpc_urls) > 1 else max(4, 2 * len(self.rpc_urls))
        last_error = None
        for attempt in range(attempts):
            with self.rpc_state_lock:
                start_index = self.rpc_cursor
                self.rpc_cursor = (self.rpc_cursor + 1) % len(self.rpc_urls)
                now = time.monotonic()
                ready = [(start_index + offset) % len(self.rpc_urls) for offset in range(len(self.rpc_urls)) if self.rpc_cooldown_until[(start_index + offset) % len(self.rpc_urls)] <= now]
                index = ready[0] if ready else min(range(len(self.rpc_urls)), key=lambda i: self.rpc_cooldown_until[i])
            # Holding the endpoint lock across the request guarantees that a
            # single URL is never used concurrently. Other URLs remain free.
            with self.rpc_endpoint_locks[index]:
                with self.rpc_state_lock:
                    wait_until = self.rpc_cooldown_until[index]
                now = time.monotonic()
                if wait_until > now:
                    time.sleep(wait_until - now)
                self.rpc_gate.wait()
                self.rpc_endpoint_gates[index].wait()
                try:
                    response = self.request(self.rpc_urls[index], {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout=180 if method == "debug_traceTransaction" else 45, attempts=1)
                except TransientError as error:
                    last_error = f"RPC {method}: {error}"
                    with self.rpc_state_lock:
                        self.rpc_cooldown_until[index] = time.monotonic() + min(2 ** (attempt // len(self.rpc_urls)), 16)
                    continue
                if response.get("error"):
                    error = response["error"]
                    message = short_error(BuildError(str(error.get("message", ""))))
                    lower_message = message.lower()
                    limited = any(marker in lower_message for marker in ("rate limit", "rate-limit", "too many requests", "cu limit", "request too fast")) or error.get("code") in (429, -32005)
                    temporary = limited or error.get("code") in (-32000, -32603) and "timeout" in message.lower()
                    if temporary:
                        default_backoff = min((5 if method == "debug_traceTransaction" else 2) * 2 ** (attempt // len(self.rpc_urls)), 30)
                        backoff = rpc_backoff_seconds(error, default_backoff)
                        last_error = f"RPC {method}: {error.get('code')} {message[:160]} (cooldown {backoff:.0f}s)"
                        with self.rpc_state_lock:
                            self.rpc_cooldown_until[index] = time.monotonic() + backoff
                        continue
                    raise BuildError(f"RPC {method}: {error.get('code')} {message[:160]}")
                if "result" not in response:
                    raise BuildError(f"RPC {method}: missing result")
                return response["result"]
        raise TransientError(f"{last_error or f'RPC {method}: retries exhausted'} (after {attempts} attempts across {len(self.rpc_urls)} endpoint(s))")

    def scan(self, module: str, action: str, **params):
        query = urllib.parse.urlencode({"chainid": 1, "module": module, "action": action, **params, "apikey": self.etherscan_key})
        for attempt in range(4):
            try:
                response = self.request(f"{ETHERSCAN}?{query}", gate=self.scan_gate, attempts=6)
            except TransientError as error:
                raise TransientError(f"Etherscan {action}: {error}") from error
            if str(response.get("status")) == "1":
                return response["result"]
            message = str(response.get("result", response.get("message", "unknown")))
            if response.get("result") == [] or "No transactions found" in message or "No transactions found" in str(response.get("message", "")):
                return []
            limited = "rate limit" in message.lower() or "too many requests" in message.lower()
            if attempt < 3 and limited:
                time.sleep(2 ** attempt)
                continue
            raise (TransientError if limited else BuildError)(f"Etherscan {action}: {message[:160]}")
        raise BuildError(f"Etherscan {action}: retries exhausted")

    def sourcify(self, chain_id: int, addr: str):
        return self.request(f"{SOURCIFY}/{chain_id}/{addr}?fields=all", gate=self.web_gate)


class TextParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.chunks = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "svg"):
            self.skip += 1
        elif tag in ("p", "div", "h1", "h2", "h3", "li", "br", "section"):
            self.chunks.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "svg") and self.skip:
            self.skip -= 1

    def handle_data(self, data):
        if not self.skip:
            self.chunks.append(data)


def documentation_text(raw: str) -> str:
    parser = TextParser()
    parser.feed(raw)
    return re.sub(r"[ \t]+", " ", html.unescape("".join(parser.chunks)))


def code_at(client: Client, addr: str, block: int) -> str:
    return client.rpc("eth_getCode", [addr, hex(block)])


def implementation_at(client: Client, addr: str, block: int) -> str | None:
    raw = client.rpc("eth_getStorageAt", [addr, EIP1967_SLOT, hex(block)])
    if raw and int(raw, 16) != 0:
        return address("0x" + raw[-40:])
    if addr.lower() in {item.strip().lower() for item in os.environ.get("BEHAVIOR_ARAGON_PROXY_ADDRESSES", "").split(",") if item.strip()}:
        # ERC-897 implementation(); resolve against the historical block.
        result = client.rpc("eth_call", [{"to": addr, "data": "0x5c60da1b"}, hex(block)])
        if not isinstance(result, str) or len(result) < 66 or int(result, 16) == 0:
            raise BuildError("Aragon proxy has no implementation at historical block")
        return address("0x" + result[-40:])
    return None


def block_for_time(client: Client, timestamp: int) -> int:
    low, high = 0, int(client.rpc("eth_blockNumber", []), 16)
    while low < high:
        mid = (low + high) // 2
        item = client.rpc("eth_getBlockByNumber", [hex(mid), False])
        if int(item["timestamp"], 16) < timestamp:
            low = mid + 1
        else:
            high = mid
    return low


def deployment_signature(client: Client, deployed_addr: str, block: int):
    deployed_code = code_at(client, deployed_addr, block)
    if deployed_code == "0x":
        return None
    implementation = implementation_at(client, deployed_addr, block)
    runtime = code_at(client, implementation, block) if implementation else deployed_code
    if runtime == "0x":
        return None
    return (sha(deployed_code.encode()), implementation, sha(runtime.encode()))


def stable_version_window(client: Client, deployed_addr: str, start: int, end: int, probes: int = 8):
    """Choose the longest observed contiguous code version; tie-break toward later blocks."""
    first = deployment_signature(client, deployed_addr, start)
    last = deployment_signature(client, deployed_addr, end)
    blocks = sorted({start + (end - start) * index // (probes - 1) for index in range(probes)})
    signatures = [first if block == start else last if block == end else deployment_signature(client, deployed_addr, block) for block in blocks]
    runs = []
    run_start = 0
    for index in range(1, len(blocks) + 1):
        if index == len(blocks) or signatures[index] != signatures[run_start]:
            if signatures[run_start] is not None:
                runs.append((run_start, index - 1))
            run_start = index
    if not runs:
        raise BuildError("no deployed stable code version inside window")
    left_index, right_index = max(runs, key=lambda pair: (blocks[pair[1]] - blocks[pair[0]], blocks[pair[1]]))
    selected = signatures[left_index]
    left = blocks[left_index]
    right = blocks[right_index]
    if left_index:
        lo, hi = blocks[left_index - 1] + 1, left
        while lo < hi:
            mid = (lo + hi) // 2
            if deployment_signature(client, deployed_addr, mid) == selected:
                hi = mid
            else:
                lo = mid + 1
        left = lo
    if right_index + 1 < len(blocks):
        lo, hi = right, blocks[right_index + 1] - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if deployment_signature(client, deployed_addr, mid) == selected:
                lo = mid
            else:
                hi = mid - 1
        right = lo
    return left, right


def parse_etherscan_source(data):
    raw = data.get("SourceCode", "")
    language = "Vyper" if "vyper" in str(data.get("CompilerVersion", "")).lower() or str(data.get("CompilerType", "")).lower() == "vyper" else "Solidity"
    if raw.startswith("{{") and raw.endswith("}}"):
        raw = raw[1:-1]
    if raw.lstrip().startswith("{"):
        parsed = json.loads(raw)
        if "sources" in parsed:
            sources = parsed["sources"]
            settings = parsed.get("settings", {})
        else:
            sources = parsed
            settings = {}
    else:
        sources = {data.get("ContractName", "Contract") + (".vy" if language == "Vyper" else ".sol"): {"content": raw}}
        settings = {} if language == "Vyper" else {"optimizer": {"enabled": data.get("OptimizationUsed") == "1", "runs": int(data.get("Runs") or 200)}}
        if data.get("EVMVersion") and data["EVMVersion"] != "Default":
            settings["evmVersion"] = data["EVMVersion"]
    normalized = {}
    for name, value in sources.items():
        safe_source_path(name)
        normalized[name] = {"content": value if isinstance(value, str) else value.get("content", "")}
        if not normalized[name]["content"]:
            raise BuildError("missing source content")
    return {"language": language, "sources": normalized, "settings": settings}


def fetch_material(client: Client, chain_id: int, addr: str):
    errors = []
    transient = False
    try:
        value = client.sourcify(chain_id, addr)
        source_input = value.get("stdJsonInput")
        if source_input and source_input.get("sources"):
            return {"origin": "sourcify_v2", "input": source_input, "verified": value, "compiler": value.get("compilation", {}).get("compilerVersion", ""), "name": value.get("compilation", {}).get("name", ""), "fq_name": value.get("compilation", {}).get("fullyQualifiedName", "")}
        errors.append("Sourcify: no standard JSON input")
    except BuildError as error:
        errors.append("Sourcify: " + str(error))
        transient = isinstance(error, TransientError)
    try:
        rows = client.scan("contract", "getsourcecode", address=addr)
        if not rows or not rows[0].get("SourceCode"):
            raise BuildError("unverified or empty source")
        row = rows[0]
        return {"origin": "etherscan_v2", "input": parse_etherscan_source(row), "verified": row, "compiler": row.get("CompilerVersion", ""), "name": row.get("ContractName", ""), "fq_name": ""}
    except (BuildError, json.JSONDecodeError, ValueError) as error:
        errors.append("Etherscan: " + short_error(error))
        transient = transient or isinstance(error, TransientError)
    raise (TransientError if transient else BuildError)("; ".join(errors))


def compile_material(material, solc_binary=None):
    version_match = re.search(r"(\d+\.\d+\.\d+)", material["compiler"])
    if not version_match:
        raise BuildError("unknown compiler version")
    version = version_match.group(1)
    standard_input = json.loads(json.dumps(material["input"]))
    settings = standard_input.setdefault("settings", {})
    settings["outputSelection"] = {"*": {"*": ["abi", "metadata", "storageLayout", "evm.bytecode", "evm.deployedBytecode", "devdoc", "userdoc"], "": ["ast"]}}
    if tuple(map(int, version.split("."))) >= (0, 8, 28):
        settings["outputSelection"]["*"]["*"].append("transientStorageLayout")
    compiler = Path(solc_binary) if solc_binary else Path.home() / ".solcx" / f"solc-v{version}"
    if compiler.is_file():
        completed = subprocess.run([str(compiler), "--standard-json"],
                                   input=json.dumps(standard_input), text=True,
                                   capture_output=True, timeout=180)
        output = json.loads(completed.stdout)
    else:
        try:
            import solcx
        except ImportError as error:
            raise BuildError(f"local solc {version} or py-solc-x required") from error
        if version not in {str(v) for v in solcx.get_installed_solc_versions()}:
            solcx.install_solc(version)
        output = solcx.compile_standard(standard_input, solc_version=version)
    if any(item.get("severity") == "error" for item in output.get("errors", [])):
        raise BuildError("solc reported compilation errors")
    contracts = output.get("contracts", {})
    fq = material.get("fq_name", "")
    if fq and ":" in fq:
        file_name, contract_name = fq.rsplit(":", 1)
    else:
        contract_name = material["name"]
        matches = [(file, contract_name) for file, entries in contracts.items() if contract_name in entries]
        if len(matches) != 1:
            raise BuildError("ambiguous compiled contract")
        file_name = matches[0][0]
    artifact = contracts.get(file_name, {}).get(contract_name)
    if not artifact:
        raise BuildError("compiled target contract missing")
    return standard_input, output, artifact, f"{file_name}:{contract_name}"


def missing_compile_fields(artifact):
    missing = []
    if not artifact.get("abi"):
        missing.append("abi")
    if not artifact.get("evm", {}).get("deployedBytecode", {}).get("sourceMap"):
        missing.append("runtime_source_map")
    if not artifact.get("storageLayout"):
        missing.append("storage_layout")
    return missing


def matches_historical_code(material, artifact, historical_code: str, code_address=None, output=None, fq_name=None) -> bool:
    if material["origin"] == "sourcify_v2":
        verified_code = material["verified"].get("runtimeBytecode", {}).get("onchainBytecode")
        return bool(verified_code) and verified_code.lower() == historical_code.lower()
    compiled = artifact.get("evm", {}).get("deployedBytecode", {})
    expected = compiled.get("object", "").removeprefix("0x")
    actual = historical_code.removeprefix("0x")
    if material.get("input", {}).get("language") == "Vyper":
        if not expected or len(actual) < len(expected) or len(actual) % 2:
            return False
        extra = (len(actual) - len(expected)) // 2
        size = artifact.get("vyperImmutableSize")
        if extra and size is not None and extra != size:
            return False
        if expected.lower() != actual[:len(expected)].lower():
            return False
        if extra and size is None:
            material["vyper_immutables_unverified_length"] = True
        return True
    library_guard = expected.lower().startswith("73" + "00" * 20 + "3014")
    if not library_guard and output and fq_name and ":" in fq_name:
        source_name, contract_name = fq_name.rsplit(":", 1)
        ast = output.get("sources", {}).get(source_name, {}).get("ast", {})
        library_guard = (expected.lower().startswith("73" + "00" * 20) and any(
            node.get("nodeType") == "ContractDefinition" and node.get("name") == contract_name
            and node.get("contractKind") == "library" for node in ast.get("nodes", [])))
    if library_guard:
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}", code_address or "") or actual[2:42].lower() != code_address[2:].lower():
            return False
    if not expected or len(expected) != len(actual):
        return False
    if expected.lower() == actual.lower():
        return True
    # Solidity's metadata trailer can vary across otherwise identical compilation inputs.
    try:
        metadata_bytes = int(actual[-4:], 16) + 2
    except ValueError:
        return False
    cutoff = len(actual) - 2 * metadata_bytes
    if cutoff < 0:
        return False
    ignore = [False] * len(actual)
    if library_guard:
        for index in range(2, 42):
            ignore[index] = True
    for index in range(cutoff, len(actual)):
        ignore[index] = True
    references = list(compiled.get("immutableReferences", {}).values())
    for per_file in compiled.get("linkReferences", {}).values():
        references.extend(per_file.values())
    for spans in references:
        for span in spans:
            lo = int(span["start"]) * 2
            hi = lo + int(span["length"]) * 2
            for index in range(lo, min(hi, len(ignore))):
                ignore[index] = True
    return all(ignore[i] or expected[i].lower() == actual[i].lower() for i in range(len(actual)))


def save_material(base: Path, material, standard_input, output, fq_name: str):
    raw = json.dumps(standard_input, sort_keys=True).encode()
    version_id = sha(raw)[:20]
    folder = base / "contracts" / version_id
    for name, item in standard_input["sources"].items():
        dst = folder / "sources" / safe_source_path(name)
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(item["content"])
    write_json(folder / "standard_input.json", standard_input)
    write_json(folder / "standard_output.json", output)
    provenance = {"origin": material["origin"], "compiler_version": material["compiler"], "fully_qualified_name": fq_name}
    if material.get("vyper_immutables_unverified_length"):
        provenance["vyper_immutables_unverified_length"] = True
        provenance["vyper_immutable_length_basis"] = "compiler did not provide code_layout; runtime prefix matched exactly"
    write_json(folder / "provenance.json", provenance)
    return str(folder.relative_to(DATA)), version_id


def task_candidates(artifact, fq_name: str, docs: str, deployed_addr: str):
    userdoc = artifact.get("userdoc", {}).get("methods", {})
    devdoc = artifact.get("devdoc", {}).get("methods", {})
    items = []
    for entry in artifact.get("abi", []):
        if entry.get("type") != "function" or entry.get("stateMutability") not in ("nonpayable", "payable"):
            continue
        name = entry.get("name", "")
        if ADMIN.match(name):
            continue
        def canonical_type(item):
            kind = item["type"]
            return "(" + ",".join(canonical_type(x) for x in item["components"]) + ")" + kind[5:] if kind.startswith("tuple") else kind
        signature = name + "(" + ",".join(canonical_type(x) for x in entry.get("inputs", [])) + ")"
        method = userdoc.get(signature, {})
        dev = devdoc.get(signature, {})
        description = " ".join(str(x) for x in (method.get("notice", ""), dev.get("details", "")) if x).strip()
        location = []
        if description:
            location.append({"kind": "natspec", "method": signature})
        match = re.search(r"\b" + re.escape(name) + r"\b", docs, re.I) if docs else None
        if match:
            excerpt = re.sub(r"\s+", " ", docs[max(0, match.start() - 100):match.end() + 350]).strip()
            if len(excerpt) >= len(name) + 30:
                location.append({"kind": "project_documentation", "offset": match.start(), "excerpt": excerpt})
        if location:
            items.append({"contract": fq_name, "contract_address": deployed_addr, "function_signature": signature, "specification_locations": location, "description": description})
    return items


def opcode_trace_options():
    # Geth uses enableMemory; some compatible providers document disableMemory.
    return {"disableStorage": True, "disableStack": False, "enableMemory": False, "enableReturnData": False}


def trace_pair(client: Client, tx_hash: str):
    opcode = client.rpc("debug_traceTransaction", [tx_hash, opcode_trace_options()])
    logs = opcode.get("structLogs") if isinstance(opcode, dict) else None
    available = ",".join(sorted({key for step in (logs or [])[:50] for key in step}))
    if not logs or not all(key in logs[0] for key in ("pc", "op", "depth")):
        raise BuildError(f"opcode trace missing pc/op/depth; observed keys: {available}")
    if not any("stack" in step for step in logs):
        raise BuildError(f"opcode trace has no stack data; observed keys: {available}")
    if any(step.get("op") in ("SLOAD", "SSTORE") and "stack" not in step for step in logs):
        raise BuildError("state access step has no stack data")
    call = client.rpc("debug_traceTransaction", [tx_hash, {"tracer": "callTracer", "tracerConfig": {"withLog": True}}])
    if not isinstance(call, dict) or "type" not in call:
        raise BuildError("call trace unavailable")
    return opcode, call


def bounded_parallel_map(function, items, workers: int, ordered: bool = True):
    """Yield results while keeping at most ``workers`` calls in flight."""
    iterator = iter(items)
    if workers <= 1:
        for item in iterator:
            try:
                yield item, function(item), None
            except Exception as error:
                yield item, None, error
        return
    executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="behavior-rpc")
    pending = deque() if ordered else {}
    sequence = 0

    def fill():
        nonlocal sequence
        while len(pending) < workers:
            try:
                item = next(iterator)
            except StopIteration:
                break
            future = executor.submit(function, item)
            if ordered:
                pending.append((item, future))
            else:
                pending[future] = (sequence, item)
                sequence += 1

    try:
        fill()
        while pending:
            if ordered:
                item, future = pending.popleft()
            else:
                completed, _ = wait(tuple(pending), return_when=FIRST_COMPLETED)
                future = min(completed, key=lambda candidate: pending[candidate][0])
                _, item = pending.pop(future)
            try:
                yield item, future.result(), None
            except Exception as error:
                yield item, None, error
            # Fill only after the caller consumes this result. If the caller
            # stops early, no additional large trace is submitted.
            fill()
    finally:
        remaining = (future for _, future in pending) if ordered else iter(pending)
        for future in remaining:
            future.cancel()
        executor.shutdown(wait=True, cancel_futures=True)


def fetch_source_execution(client: Client, primary: str, state, base: Path, resume: bool, tx_hash: str):
    """Fetch and verify one transaction without mutating shared dataset files."""
    tx = client.rpc("eth_getTransactionByHash", [tx_hash])
    receipt = client.rpc("eth_getTransactionReceipt", [tx_hash])
    if not tx or not receipt or receipt.get("status") != "0x1":
        raise BuildError("candidate transaction not successful")
    if int(tx.get("type", "0x0"), 16) == 4:
        raise BuildError("unsupported_eip7702")
    block = int(tx["blockNumber"], 16)
    if code_at(client, primary, block) != state["primary_bytecode"] or implementation_at(client, primary, block) != state["implementation"] or code_at(client, state["code_addr"], block) != state["implementation_bytecode"]:
        raise BuildError("project code version differs at transaction block")
    for related in state["related"]:
        if code_at(client, related["address"], block) != related["deployed_bytecode"] or implementation_at(client, related["address"], block) != related["implementation"] or code_at(client, related["code_addr"], block) != related["runtime_bytecode"]:
            raise BuildError("related code version differs at transaction block")
    saved_pair = saved_trace_pair(base, tx_hash) if resume else None
    opcode, call = saved_pair if saved_pair else trace_pair(client, tx_hash)
    block_info = client.rpc("eth_getBlockByNumber", [hex(block), False])
    return {"transaction": tx, "receipt": receipt, "block": block, "block_info": block_info, "opcode": opcode, "call": call, "saved_pair": bool(saved_pair)}


def saved_trace_pair(base: Path, tx_hash: str):
    """Reuse complete traces from an interrupted Source run."""
    traces = base / "traces"
    paths = [traces / f"{tx_hash}.opcode.json.gz", traces / f"{tx_hash}.calls.json.gz"]
    if not all(path.is_file() for path in paths):
        return None
    try:
        with gzip.open(paths[0], "rt") as stream:
            opcode = json.load(stream)
        with gzip.open(paths[1], "rt") as stream:
            call = json.load(stream)
        logs = opcode.get("structLogs") if isinstance(opcode, dict) else None
        if not logs or not all(key in logs[0] for key in ("pc", "op", "depth")) or not any("stack" in step for step in logs) or not isinstance(call, dict) or "type" not in call:
            return None
        return opcode, call
    except (OSError, ValueError, EOFError, TypeError):
        return None


def read_candidate_cache(path: Path, key: str):
    if not path.is_file():
        return None
    try:
        with gzip.open(path, "rt") as stream:
            cached = json.load(stream)
        if cached.get("key") != key or not isinstance(cached.get("candidates"), dict):
            return None
        return {tx_hash: tuple(value) for tx_hash, value in cached["candidates"].items() if isinstance(value, list) and len(value) == 3}
    except (OSError, ValueError, EOFError, TypeError):
        return None


def write_candidate_cache(path: Path, key: str, candidates):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    try:
        with gzip.open(temporary, "wt") as stream:
            json.dump({"key": key, "candidates": candidates}, stream, ensure_ascii=False, separators=(",", ":"))
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def bounded_candidates(client: Client, addresses, start: int, end: int, limit: int, bucket_count: int, seed: int, log, project_id: str):
    """Build a deterministic, time-stratified pool without enumerating all history."""
    span = end - start + 1
    bucket_count = min(bucket_count, span)
    query_count = max(1, len(addresses) * 2 * bucket_count)
    per_query = min(1000, max(1, (limit + query_count - 1) // query_count))
    candidates = {}
    for bucket in range(bucket_count):
        lo = start + span * bucket // bucket_count
        hi = start + span * (bucket + 1) // bucket_count - 1
        direction = "asc" if bucket % 2 == 0 else "desc"
        for deployed_addr in addresses:
            for action in ("txlist", "txlistinternal"):
                batch = client.scan("account", action, address=deployed_addr, startblock=lo, endblock=hi, page=1, offset=per_query, sort=direction)
                if not isinstance(batch, list):
                    raise BuildError(f"{action}: invalid response")
                log(project_id, "candidate_pool", f"{action}:{lo}-{hi}:{direction}", "ok", f"{len(batch)} rows")
                for item in batch:
                    if not item.get("hash"):
                        continue
                    tx_hash = item["hash"].lower()
                    if tx_hash not in candidates or (candidates[tx_hash][0] == "txlistinternal" and action == "txlist"):
                        candidates[tx_hash] = (action, item, deployed_addr)
    if len(candidates) > limit:
        hashes = sorted(candidates)
        random.Random(seed).shuffle(hashes)
        keep = set(hashes[:limit])
        candidates = {tx_hash: value for tx_hash, value in candidates.items() if tx_hash in keep}
    return candidates


def balanced_sample(groups, limit: int, seed: int):
    rng = random.Random(seed)
    pools = {key: sorted(set(values)) for key, values in groups.items()}
    for pool in pools.values():
        rng.shuffle(pool)
    selected = []
    while len(selected) < limit and any(pools.values()):
        for key in sorted(pools):
            if pools[key] and len(selected) < limit:
                selected.append((key, pools[key].pop()))
    return selected


def call_addresses(frame, found=None):
    found = set() if found is None else found
    if isinstance(frame, dict):
        if frame.get("to") and re.fullmatch(r"0x[0-9a-fA-F]{40}", frame["to"]):
            found.add(frame["to"].lower())
        for child in frame.get("calls", []):
            call_addresses(child, found)
    return found


def logs_for(log_path):
    def log(project, stage, item, status, reason):
        append_csv(log_path, {"time_utc": dt.datetime.now(dt.timezone.utc).isoformat(), "project_id": project, "stage": stage, "item": item, "status": status, "reason": reason}, LOG_FIELDS)
    return log


def preflight_cache_key(row, start_block, end_block, version_probes, rpc_host):
    inputs = {"collector_version": COLLECTOR_VERSION, "candidate": row, "start_block": start_block, "end_block": end_block, "version_probes": version_probes, "rpc_host": rpc_host}
    return sha(json.dumps(inputs, sort_keys=True, ensure_ascii=False).encode())


def valid_preflight_state(state):
    required = {"material", "input", "output", "artifact", "fq_name", "tasks", "code_addr", "related", "effective_start_block", "effective_end_block"}
    return state if isinstance(state, dict) and required <= state.keys() else None


def read_preflight_cache(path: Path, key: str):
    if not path.exists():
        return None
    try:
        with gzip.open(path, "rt") as stream:
            cached = json.load(stream)
        state = cached.get("state") if cached.get("key") == key else None
        return valid_preflight_state(state)
    except (OSError, ValueError, EOFError, TypeError):
        return None


def write_preflight_cache(path: Path, key: str, state):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    try:
        with gzip.open(temporary, "wt") as stream:
            json.dump({"key": key, "state": state}, stream, ensure_ascii=False, separators=(",", ":"))
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def load_prior_preflight(seeds, start_block, end_block, version_probes, rpc_host):
    """Reuse verified gates from the old index; source material must still be rebuilt."""
    base = ROOT / "preflight"
    try:
        config = json.loads((base / "collection_config.json").read_text())
        if config.get("collector_version") not in ("1.0.0", COLLECTOR_VERSION):
            return {}
        if (config.get("start_block"), config.get("end_block"), config.get("version_probes"), config.get("rpc_host")) != (start_block, end_block, version_probes, rpc_host):
            return {}
        with (base / "projects.csv").open(newline="") as stream:
            previous = {item["project_id"]: item for item in csv.DictReader(stream)}
    except (OSError, ValueError, KeyError):
        return {}
    comparable = ("project_id", "project_name", "category", "chain_id", "primary_contract", "related_contracts", "repo_url", "docs_url")
    accepted = {}
    for seed in seeds:
        old = previous.get(seed["project_id"])
        if not old or old.get("status") != "eligible" or old.get("preflight_trace_ok") != "yes":
            continue
        if any((seed.get(field) or "") != (old.get(field) or "") for field in comparable):
            continue
        try:
            lo, hi = int(old["effective_start_block"]), int(old["effective_end_block"])
            if start_block <= lo <= hi <= end_block and address(old["code_address"]):
                accepted[seed["project_id"]] = old
        except (BuildError, ValueError, KeyError):
            continue
    return accepted


def load_cross_provider_preflight(seeds, start_block, end_block, version_probes):
    """Reuse a complete prior preflight state when only the RPC provider changed.

    Preflight eligibility, compiled material, historical version bounds and the
    small trace capability probe are provider-independent facts for this
    dataset window.  A complete cache from the previous provider can therefore
    be promoted to the current provider's cache without repeating those calls.
    """
    comparable = ("project_id", "project_name", "category", "chain_id", "primary_contract", "related_contracts", "repo_url", "docs_url")
    accepted = {}
    cache_dir = ROOT / "preflight" / "cache"
    # A full build records the final project status in dataset/projects.csv,
    # while --preflight-only records status=eligible in preflight/projects.csv.
    # Prefer the current DATA index, then fall back to the standalone index.
    indexes = []
    for base in (DATA, ROOT / "preflight"):
        if base not in indexes:
            indexes.append(base)
    for base in indexes:
        try:
            config = json.loads((base / "collection_config.json").read_text())
            if config.get("collector_version") not in ("1.0.0", COLLECTOR_VERSION):
                continue
            if (int(config["start_block"]), int(config["end_block"]), int(config.get("version_probes", version_probes))) != (start_block, end_block, version_probes):
                continue
            with (base / "projects.csv").open(newline="") as stream:
                previous = {item["project_id"]: item for item in csv.DictReader(stream)}
        except (OSError, ValueError, TypeError, KeyError):
            continue
        for seed in seeds:
            if seed["project_id"] in accepted:
                continue
            old = previous.get(seed["project_id"])
            if not old or old.get("preflight_trace_ok") != "yes" or old.get("status") not in {"eligible", "source", "partial_source", "target", "partial_target"}:
                continue
            if any((seed.get(field) or "") != (old.get(field) or "") for field in comparable):
                continue
            try:
                old_start, old_end = int(old["effective_start_block"]), int(old["effective_end_block"])
                if not (start_block <= old_start <= old_end <= end_block):
                    continue
                expected_code_addr = address(old["code_address"])
            except (BuildError, ValueError, KeyError):
                continue
            candidates = sorted(cache_dir.glob(f"{seed['project_id']}-*.json.gz"), key=lambda path: path.stat().st_mtime, reverse=True)
            for path in candidates:
                try:
                    with gzip.open(path, "rt") as stream:
                        cached = json.load(stream)
                    state = valid_preflight_state(cached.get("state"))
                    if not state or int(state["effective_start_block"]) != old_start or int(state["effective_end_block"]) != old_end:
                        continue
                    if address(state["code_addr"]) != expected_code_addr:
                        continue
                    if (old.get("implementation") or "") != (state.get("implementation") or ""):
                        continue
                    if old.get("target_task_count") and int(old["target_task_count"]) != len(state.get("tasks", [])):
                        continue
                    if old.get("source_hash"):
                        source_hash = sha(json.dumps([state["input"]] + [item["input"] for item in state.get("related", [])], sort_keys=True).encode())
                        if source_hash != old["source_hash"]:
                            continue
                    accepted[seed["project_id"]] = state
                    break
                except (OSError, ValueError, TypeError, KeyError, EOFError, json.JSONDecodeError):
                    continue
    return accepted


def matching_config(path: Path, start_iso: str, end_iso: str):
    try:
        config = json.loads(path.read_text())
        if config.get("start_utc_inclusive") != start_iso or config.get("end_utc_exclusive") != end_iso:
            return None
        start_block, end_block = int(config["start_block"]), int(config["end_block"])
        if end_block < start_block:
            return None
        return config
    except (OSError, ValueError, TypeError, KeyError):
        return None


def cached_window_config(start_iso: str, end_iso: str):
    for path in (DATA / "collection_config.json", ROOT / "preflight" / "collection_config.json"):
        config = matching_config(path, start_iso, end_iso)
        if config:
            return config
    return None


def prior_preflight_outcomes(seeds, start_iso: str, end_iso: str, rpc_host: str | None = None):
    """Load terminal outcomes only when they came from the same RPC provider."""
    comparable = ("project_id", "project_name", "category", "chain_id", "primary_contract", "related_contracts", "repo_url", "docs_url")
    for base in (DATA, ROOT / "preflight"):
        config = matching_config(base / "collection_config.json", start_iso, end_iso)
        if not config:
            continue
        if rpc_host and config.get("rpc_host") != rpc_host:
            # A provider switch (for example Chainnodes -> ZAN) should retry
            # prior deferred/excluded projects instead of inheriting failures
            # caused by the old endpoint's limits.
            continue
        try:
            with (base / "projects.csv").open(newline="") as stream:
                old_rows = {item["project_id"]: item for item in csv.DictReader(stream)}
        except (OSError, KeyError):
            continue
        outcomes = {}
        for seed in seeds:
            old = old_rows.get(seed["project_id"])
            if not old or old.get("status") not in ("excluded", "deferred"):
                continue
            if all((seed.get(field) or "") == (old.get(field) or "") for field in comparable):
                outcomes[seed["project_id"]] = old
        if outcomes:
            return outcomes
    return {}


def preflight(client, row, start_block, end_block, log, version_probes: int = 8, prior=None):
    project_id = row["project_id"]
    primary = address(row["primary_contract"])
    requested_start, requested_end = start_block, end_block
    start_block, end_block = (int(prior["effective_start_block"]), int(prior["effective_end_block"])) if prior else stable_version_window(client, primary, start_block, end_block, version_probes)
    if (start_block, end_block) != (requested_start, requested_end):
        log(project_id, "version_window", primary, "restricted", f"{start_block}-{end_block}")
    first_code = code_at(client, primary, start_block)
    last_code = code_at(client, primary, end_block)
    if first_code == "0x" or first_code != last_code:
        raise BuildError("primary code absent or changed within window")
    first_impl = implementation_at(client, primary, start_block)
    last_impl = implementation_at(client, primary, end_block)
    if first_impl != last_impl:
        raise BuildError("proxy implementation changed within window")
    code_addr = first_impl or primary
    if prior and code_addr != address(prior["code_address"]):
        raise BuildError("historical implementation differs from prior preflight")
    impl_code = code_at(client, code_addr, start_block) if first_impl else first_code
    if first_impl and (impl_code == "0x" or impl_code != code_at(client, code_addr, end_block)):
        raise BuildError("implementation code absent or changed within window")
    material = fetch_material(client, int(row["chain_id"]), code_addr)
    standard_input, output, artifact, fq_name = compile_material(material)
    if not matches_historical_code(material, artifact, impl_code, code_addr, output, fq_name):
        raise BuildError("compiled runtime bytecode does not match historical code")
    proxy = None
    if first_impl:
        proxy_material = fetch_material(client, int(row["chain_id"]), primary)
        proxy_input, proxy_output, proxy_artifact, proxy_fq = compile_material(proxy_material)
        if not matches_historical_code(proxy_material, proxy_artifact, first_code, primary, proxy_output, proxy_fq):
            raise BuildError("proxy compiled bytecode does not match historical code")
        proxy = {"material": proxy_material, "input": proxy_input, "output": proxy_output, "fq_name": proxy_fq}
    docs = ""
    docs_error = None
    try:
        docs = documentation_text(client.text(row["docs_url"]))
    except BuildError as error:
        docs_error = error
        log(project_id, "documentation", row["docs_url"], "missing", str(error))
    tasks = task_candidates(artifact, fq_name, docs, primary)
    related = []
    for deployed_addr in project_addresses(row)[1:]:
        narrowed_start, narrowed_end = (start_block, end_block) if prior else stable_version_window(client, deployed_addr, start_block, end_block, version_probes)
        if (narrowed_start, narrowed_end) != (start_block, end_block):
            log(project_id, "version_window", deployed_addr, "restricted", f"{narrowed_start}-{narrowed_end}")
            start_block, end_block = narrowed_start, narrowed_end
        deployed_code = code_at(client, deployed_addr, start_block)
        if deployed_code == "0x" or deployed_code != code_at(client, deployed_addr, end_block):
            raise BuildError(f"related contract code absent or changed: {deployed_addr}")
        related_impl = implementation_at(client, deployed_addr, start_block)
        if related_impl != implementation_at(client, deployed_addr, end_block):
            raise BuildError(f"related implementation changed: {deployed_addr}")
        related_code_addr = related_impl or deployed_addr
        related_runtime = code_at(client, related_code_addr, start_block)
        if related_runtime == "0x" or related_runtime != code_at(client, related_code_addr, end_block):
            raise BuildError(f"related runtime changed: {deployed_addr}")
        related_material = fetch_material(client, 1, related_code_addr)
        related_input, related_output, related_artifact, related_fq = compile_material(related_material)
        if not matches_historical_code(related_material, related_artifact, related_runtime, related_code_addr, related_output, related_fq):
            raise BuildError(f"related runtime/source mismatch: {deployed_addr}")
        related_proxy = None
        if related_impl:
            proxy_material = fetch_material(client, 1, deployed_addr)
            proxy_input, proxy_output, proxy_artifact, proxy_fq = compile_material(proxy_material)
            if not matches_historical_code(proxy_material, proxy_artifact, deployed_code, deployed_addr, proxy_output, proxy_fq):
                raise BuildError(f"related proxy/source mismatch: {deployed_addr}")
            related_proxy = {"material": proxy_material, "input": proxy_input, "output": proxy_output, "fq_name": proxy_fq}
        tasks.extend(task_candidates(related_artifact, related_fq, docs, deployed_addr))
        related.append({"address": deployed_addr, "code_addr": related_code_addr, "implementation": related_impl, "deployed_bytecode": deployed_code, "runtime_bytecode": related_runtime, "material": related_material, "input": related_input, "output": related_output, "artifact": related_artifact, "fq_name": related_fq, "proxy": related_proxy})
    if not tasks:
        if isinstance(docs_error, TransientError):
            raise TransientError(f"documentation unavailable during preflight: {docs_error}")
        raise BuildError("no state-changing business function with NatSpec or accessible project documentation")
    if prior:
        log(project_id, "prior_preflight", "version_and_trace", "reused", "historical code verified at both interval endpoints; earlier trace gate passed")
    else:
        # Both direct and indirect transactions are sampled in preflight. No target tx hash is persisted.
        probe = []
        for deployed_addr in project_addresses(row):
            probe.extend(client.scan("account", "txlist", address=deployed_addr, startblock=start_block, endblock=end_block, page=1, offset=20, sort="asc"))
            probe.extend(client.scan("account", "txlistinternal", address=deployed_addr, startblock=start_block, endblock=end_block, page=1, offset=20, sort="asc"))
        hashes = [x["hash"] for x in probe if x.get("hash")]
        if not hashes:
            raise BuildError("no historical transactions in window")
        trace_ok = False
        trace_attempts = 0
        transient_trace_error = None
        for tx_hash in dict.fromkeys(hashes):
            try:
                receipt = client.rpc("eth_getTransactionReceipt", [tx_hash])
                if not receipt or receipt.get("status") != "0x1":
                    continue
                trace_attempts += 1
                trace_pair(client, tx_hash)
                trace_ok = True
                break
            except TransientError as error:
                log(project_id, "preflight_trace", "redacted", "deferred", str(error))
                transient_trace_error = error
                # One truncated/overloaded trace should not make the whole
                # project fail its small preflight probe.  Try another hash;
                # the full collector applies the same replacement policy.
                if trace_attempts >= 5:
                    break
                continue
            except BuildError as error:
                log(project_id, "preflight_trace", "redacted", "failed", str(error))
            if trace_attempts >= 5:
                break
        if not trace_ok:
            if transient_trace_error is not None:
                raise TransientError(f"no usable opcode and call trace in preflight: {transient_trace_error}")
            raise BuildError("no usable opcode and call trace in preflight")
    return {"material": material, "input": standard_input, "output": output, "artifact": artifact, "fq_name": fq_name, "docs": docs, "tasks": tasks, "code_addr": code_addr, "implementation": first_impl, "proxy": proxy, "primary_bytecode": first_code, "implementation_bytecode": impl_code, "related": related, "effective_start_block": start_block, "effective_end_block": end_block}


def update_source_progress(row, candidate_count, sample, records, trace_attempt_count=None):
    """Persist counters for retained samples and separately count trace attempts.

    A failed trace is not part of the retained sample.  Keeping that failed
    attempt in ``sample_count`` made the old report show a trace count mismatch
    (and, after resume, even rates above 100%).  Failed candidates remain
    auditable in collection_log.csv and ``trace_attempt_count`` preserves the
    denominator for the success-rate report.
    """
    row["candidate_count"] = int(candidate_count or 0)
    row["sample_count"] = len(sample or [])
    row["trace_count"] = len(records or {})
    row["trace_attempt_count"] = int(trace_attempt_count if trace_attempt_count is not None else len(sample or []))


def read_project_rows(path: Path):
    if not path.is_file():
        return {}
    try:
        with path.open(newline="") as stream:
            return {row["project_id"]: row for row in csv.DictReader(stream) if row.get("project_id")}
    except (OSError, csv.Error, KeyError):
        return {}


def recover_saved_split(dataset: Path):
    """Recover a split from artifact directories when split.json was lost."""
    assignments = {}
    for kind in ("source", "target"):
        folder = dataset / kind
        if folder.is_dir():
            assignments[kind] = sorted(path.name for path in folder.iterdir() if path.is_dir() and re.fullmatch(r"[a-z0-9_]+", path.name))
        else:
            assignments[kind] = []
    if not assignments["source"] and not assignments["target"]:
        return None
    if set(assignments["source"]) & set(assignments["target"]):
        return None
    return {"seed": None, **assignments}


def jsonl_count(path: Path):
    if not path.is_file():
        return 0
    try:
        with path.open() as stream:
            return sum(1 for line in stream if line.strip())
    except OSError:
        return 0


def iter_jsonl(path: Path):
    with path.open() as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def source_resume_complete(dataset: Path, project_id: str, previous: dict | None, sample_limit: int = 100):
    """Return true only when a prior Source is terminal and internally complete.

    ``partial_source`` rows below ``sample_limit`` must remain resumable.  This
    matters for bounded collection rounds, where a project is intentionally
    paused after adding a small batch.  A row at the requested limit is
    terminal even if compile-material warnings keep its status partial; a
    plain ``source`` row below the limit means its bounded candidate pool was
    exhausted successfully.
    """
    if not previous or previous.get("status") not in {"source", "partial_source"}:
        return False
    try:
        sample_count = int(previous.get("sample_count") or 0)
        trace_count = int(previous.get("trace_count") or 0)
    except (TypeError, ValueError):
        return False
    if sample_count <= 0 or sample_count != trace_count:
        return False
    if sample_count < sample_limit and previous.get("status") != "source":
        return False
    base = dataset / "source" / project_id
    transactions = base / "transactions.jsonl"
    if not (base / "build" / "deployment.json").is_file() or jsonl_count(transactions) != trace_count:
        return False
    try:
        for record in iter_jsonl(transactions):
            if not all((dataset / record["trace"][kind]).is_file() for kind in ("opcode", "call")):
                return False
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return False
    return True


def target_resume_complete(dataset: Path, project_id: str, previous: dict | None):
    if not previous or previous.get("status") != "target":
        return False
    try:
        expected = int(previous.get("target_task_count") or 0)
    except (TypeError, ValueError):
        return False
    base = dataset / "target" / project_id
    return expected > 0 and (base / "build" / "deployment.json").is_file() and jsonl_count(base / "tasks.jsonl") == expected


def collect_source(client, row, state, start_block, end_block, args, log):
    project_id = row["project_id"]
    start_block = state["effective_start_block"]
    end_block = state["effective_end_block"]
    primary = address(row["primary_contract"])
    base = DATA / "source" / project_id
    if args.resume and base.exists():
        try:
            saved_deployment = json.loads((base / "build" / "deployment.json").read_text())
            matches = saved_deployment.get("storage_address") == primary and saved_deployment.get("code_address") == state["code_addr"] and saved_deployment.get("valid_block_range") == [start_block, end_block]
        except (OSError, ValueError):
            matches = False
        if not matches:
            shutil.rmtree(base)
    base.mkdir(parents=True, exist_ok=True)
    transactions_path = base / "transactions.jsonl"
    # Create the index before candidate enumeration.  Etherscan/network
    # failures can happen during enumeration itself; an empty file records
    # that the Source was attempted and lets validation report a partial
    # collection instead of a missing artifact.
    if not transactions_path.exists():
        write_jsonl(transactions_path, [])
    material_ref, version_id = save_material(base, state["material"], state["input"], state["output"], state["fq_name"])
    proxy_ref = None
    if state["proxy"]:
        proxy = state["proxy"]
        proxy_ref, _ = save_material(base, proxy["material"], proxy["input"], proxy["output"], proxy["fq_name"])
    project_code_refs = {state["code_addr"]: material_ref, primary: proxy_ref or material_ref}
    for related in state["related"]:
        ref, _ = save_material(base, related["material"], related["input"], related["output"], related["fq_name"])
        project_code_refs[related["code_addr"]] = ref
        if related["proxy"]:
            proxy = related["proxy"]
            proxy_ref, _ = save_material(base, proxy["material"], proxy["input"], proxy["output"], proxy["fq_name"])
            project_code_refs[related["address"]] = proxy_ref
        else:
            project_code_refs[related["address"]] = ref
    write_json(base / "build" / "deployment.json", {"chain_id": 1, "storage_address": primary, "code_address": state["code_addr"], "implementation": state["implementation"], "related_contracts": [{"storage_address": x["address"], "code_address": x["code_addr"], "implementation": x["implementation"]} for x in state["related"]], "valid_block_range": [start_block, end_block], "source_version": version_id})
    # Time-stratified direct/internal candidates cover the window without exhaustively enumerating high-volume projects.
    candidate_seed = args.seed + int(sha(project_id.encode())[:8], 16)
    candidate_key = sha(json.dumps({"strategy": "time_bucket_v1", "addresses": project_addresses(row), "start_block": start_block, "end_block": end_block, "limit": args.candidate_limit, "buckets": args.candidate_buckets, "seed": candidate_seed}, sort_keys=True).encode())
    candidate_cache_path = base / "build" / "candidates.json.gz"
    candidates = read_candidate_cache(candidate_cache_path, candidate_key) if args.resume else None
    if candidates is not None:
        log(project_id, "enumeration_cache", "transactions", "hit", f"{len(candidates)} candidates")
        print(f"    {project_id}: reused {len(candidates)} transaction candidates", flush=True)
    else:
        print(f"    {project_id}: building bounded transaction pool ({args.candidate_buckets} time buckets, limit {args.candidate_limit})", flush=True)
        candidates = bounded_candidates(client, project_addresses(row), start_block, end_block, args.candidate_limit, args.candidate_buckets, candidate_seed, log, project_id)
        write_candidate_cache(candidate_cache_path, candidate_key, candidates)
        print(f"    {project_id}: candidate pool ready ({len(candidates)} transactions)", flush=True)
    groups = defaultdict(list)
    for tx_hash in sorted(candidates):
        action, item, deployed_addr = candidates[tx_hash]
        if action == "txlist" and (item.get("isError") == "1" or item.get("txreceipt_status") == "0"):
            continue
        if not start_block <= int(item["blockNumber"]) <= end_block:
            continue
        # A router call is assigned to the fixed 'indirect' group; the actual inner selector is in callTracer.
        selector = f"{deployed_addr}:{item.get('input', '0x')[:10]}" if action == "txlist" and (item.get("to") or "").lower() == deployed_addr else f"{deployed_addr}:indirect"
        groups[selector].append(tx_hash)
    if not groups:
        # Keep a truthful, inspectable artifact even when Etherscan returned no
        # usable candidates.  The project remains partial, but validation can
        # distinguish an empty collection from a missing collection file.
        write_jsonl(transactions_path, [])
        update_source_progress(row, 0, [], {}, 0)
        raise BuildError("no transaction candidates after window/status filtering")
    existing = {}
    if args.resume and transactions_path.is_file():
        try:
            with transactions_path.open() as stream:
                for line in stream:
                    if line.strip():
                        saved = json.loads(line)
                        if saved.get("tx_hash") and all((DATA / saved["trace"][kind]).is_file() for kind in ("opcode", "call")):
                            existing[saved["tx_hash"]] = saved
        except (OSError, ValueError, KeyError, TypeError):
            existing = {}
    records = dict(existing)
    run_sample_limit = args.sample_limit
    round_trace_attempt_limit = None
    if args.source_batch_size:
        run_sample_limit = min(args.sample_limit, len(existing) + args.source_batch_size)
        round_trace_attempt_limit = max(args.source_batch_size * 4, args.source_batch_size + args.rpc_workers)
        print(
            f"    {project_id}: bounded round target {len(existing)} -> {run_sample_limit}/{args.sample_limit} retained; "
            f"up to {round_trace_attempt_limit} new trace candidate(s)",
            flush=True,
        )
    ordered_candidates = balanced_sample(groups, len(candidates), candidate_seed)
    # Reserve extra candidates for trace failures.  A full opcode trace can be
    # much larger than a call tree; a failed large trace must not permanently
    # reduce the project's sample merely because it occupied the first slot.
    candidate_budget = min(len(ordered_candidates), max(args.sample_limit * 2, args.sample_limit + 50))
    sample = []
    sampling_transient_streak = 0
    sampling_had_transient = False
    transient_limit = max(4, len(getattr(client, "rpc_urls", ())))

    def fetch_candidate_receipt(candidate):
        _, candidate_hash = candidate
        if candidate_hash in existing:
            return existing[candidate_hash].get("receipt", {"status": "0x1"})
        return client.rpc("eth_getTransactionReceipt", [candidate_hash])

    print(f"    {project_id}: checking receipts with {args.rpc_workers} parallel RPC worker(s)", flush=True)
    receipt_results = bounded_parallel_map(fetch_candidate_receipt, ordered_candidates, args.rpc_workers)
    try:
        for (selector, tx_hash), receipt, error in receipt_results:
            if len(sample) >= candidate_budget:
                break
            if error is not None:
                status = "deferred" if isinstance(error, TransientError) else "failed"
                log(project_id, "sampling", tx_hash, status, short_error(error))
                if isinstance(error, TransientError):
                    sampling_had_transient = True
                    sampling_transient_streak += 1
                    if sampling_transient_streak >= transient_limit:
                        log(project_id, "sampling", "project", "deferred", f"stopped after {sampling_transient_streak} consecutive receipt failures")
                        break
                continue
            sampling_transient_streak = 0
            if not receipt or receipt.get("status") != "0x1":
                log(project_id, "sampling", tx_hash, "skipped", "top-level transaction failed")
                continue
            sample.append((selector, tx_hash))
    finally:
        receipt_results.close()
    if not sample:
        write_jsonl(transactions_path, [])
        update_source_progress(row, sum(map(len, groups.values())), [], {}, 0)
        raise BuildError("no successful top-level transaction candidates")
    other_material_refs = {}
    processed_trace_candidates = 0
    trace_transient_streak = 0
    terminal_failures_path = base / "build" / "terminal_trace_failures.json"
    try:
        terminal_trace_failures = set(json.loads(terminal_failures_path.read_text())) if args.resume and terminal_failures_path.is_file() else set()
    except (OSError, ValueError, TypeError):
        terminal_trace_failures = set()

    def fetch_candidate_execution(candidate):
        _, candidate_hash = candidate
        if candidate_hash in existing:
            return None
        return fetch_source_execution(client, primary, state, base, args.resume, candidate_hash)

    def report_trace_progress():
        if processed_trace_candidates == 1 or processed_trace_candidates % 10 == 0:
            saved_count = sum(1 for _, candidate_hash in sample if candidate_hash in records)
            print(f"    {project_id}: trace progress {min(saved_count, args.sample_limit)}/{run_sample_limit} this round ({args.sample_limit} final); {processed_trace_candidates} candidate(s) completed", flush=True)

    execution_candidates = [candidate for candidate in sample if candidate[1] not in existing and candidate[1] not in terminal_trace_failures]
    if sum(1 for _, candidate_hash in sample if candidate_hash in records) >= run_sample_limit:
        execution_candidates = []
    if round_trace_attempt_limit is not None:
        execution_candidates = execution_candidates[:round_trace_attempt_limit]
    print(f"    {project_id}: fetching full traces for up to {len(execution_candidates)} new candidates with {args.rpc_workers} parallel RPC worker(s)", flush=True)
    execution_results = bounded_parallel_map(fetch_candidate_execution, execution_candidates, args.rpc_workers, ordered=False)
    try:
        for (selector, tx_hash), execution, error in execution_results:
            # Existing records outside this project's requested cap should not
            # be copied back into the transaction file on resume.
            if sum(1 for _, candidate_hash in sample if candidate_hash in records) >= run_sample_limit:
                break
            processed_trace_candidates += 1
            if error is not None:
                status = "deferred" if isinstance(error, TransientError) else "failed"
                log(project_id, "trace", tx_hash, status, short_error(error))
                if isinstance(error, TransientError):
                    rows = [records[hash_value] for _, hash_value in sample if hash_value in records]
                    write_jsonl(transactions_path, rows)
                    trace_transient_streak += 1
                    if trace_transient_streak >= transient_limit:
                        log(project_id, "trace", "project", "deferred", f"stopped after {trace_transient_streak} consecutive trace failures")
                        break
                else:
                    terminal_trace_failures.add(tx_hash)
                    write_json(terminal_failures_path, sorted(terminal_trace_failures))
                report_trace_progress()
                continue
            try:
                tx = execution["transaction"]
                receipt = execution["receipt"]
                block = execution["block"]
                block_info = execution["block_info"]
                opcode = execution["opcode"]
                call = execution["call"]
                saved_pair = execution["saved_pair"]
                traces_dir = base / "traces"
                traces_dir.mkdir(exist_ok=True)
                if not saved_pair:
                    with gzip.open(traces_dir / f"{tx_hash}.opcode.json.gz", "wt") as out:
                        json.dump(opcode, out, separators=(",", ":"))
                    with gzip.open(traces_dir / f"{tx_hash}.calls.json.gz", "wt") as out:
                        json.dump(call, out, separators=(",", ":"))
                missing = []
                code_refs = dict(project_code_refs)
                code_by_address = {callee: code_at(client, callee, block) for callee in sorted(call_addresses(call))}
                if any(code.lower().startswith("0xef0100") for code in code_by_address.values()):
                    raise BuildError("unsupported_eip7702")
                for callee in sorted(call_addresses(call) - set(code_refs)):
                    historical_code = code_by_address[callee]
                    if historical_code == "0x":
                        continue
                    cache_key = (callee, sha(historical_code.encode()))
                    if cache_key in other_material_refs:
                        code_refs[callee] = other_material_refs[cache_key]
                        continue
                    try:
                        other = fetch_material(client, 1, callee)
                        other_input, other_output, other_artifact, other_fq = compile_material(other)
                        if not matches_historical_code(other, other_artifact, historical_code, callee, other_output, other_fq):
                            raise BuildError("compiled bytecode differs from historical code")
                        ref, _ = save_material(base, other, other_input, other_output, other_fq)
                        code_refs[callee] = ref
                        other_material_refs[cache_key] = ref
                    except Exception as error:
                        missing.append({"address": callee, "reason": short_error(error)})
                for item in missing:
                    log(project_id, "callee_source", item["address"], "missing", item["reason"])
                records[tx_hash] = {"chain_id": 1, "tx_hash": tx_hash, "block_number": block, "block_hash": tx["blockHash"], "entry_group": selector, "project_address_hit": selector.split(":", 1)[0], "transaction": tx, "receipt": receipt, "cancun": cancun_active(1, block_info.get("timestamp")), "block_context": {key: block_info.get(key) for key in ("timestamp", "baseFeePerGas", "gasLimit", "miner", "difficulty", "mixHash", "number", "hash")}, "trace": {"opcode": str((traces_dir / f"{tx_hash}.opcode.json.gz").relative_to(DATA)), "call": str((traces_dir / f"{tx_hash}.calls.json.gz").relative_to(DATA)), "options": opcode_trace_options()}, "code_versions": code_refs, "code_by_address": code_by_address, "missing_code": missing}
                write_jsonl(transactions_path, [records[hash_value] for _, hash_value in sample if hash_value in records])
                log(project_id, "trace", tx_hash, "reused" if saved_pair else "ok", "saved trace" if saved_pair else "")
                trace_transient_streak = 0
            except Exception as postprocess_error:
                log(project_id, "trace", tx_hash, "failed", short_error(postprocess_error))
            report_trace_progress()
    finally:
        execution_results.close()
    rows = [records[hash_value] for _, hash_value in sample if hash_value in records]
    rows = rows[:args.sample_limit]
    write_jsonl(transactions_path, rows)
    # ``sample`` may contain replacement candidates that failed their trace;
    # only retained rows are the project's sample.  A project is complete when
    # it reaches the requested cap, or when the bounded candidate pool itself
    # contains fewer than that cap and every usable candidate was retained.
    update_source_progress(row, sum(map(len, groups.values())), rows, rows, max(processed_trace_candidates, len(rows)))
    target_reached = len(rows) >= args.sample_limit or (not sampling_had_transient and len(ordered_candidates) <= args.sample_limit and len(rows) == len(sample))
    if not target_reached or row.get("missing_compile_fields"):
        row["status"] = "partial_source"
        if args.source_batch_size and len(rows) >= run_sample_limit and run_sample_limit < args.sample_limit:
            row["reason"] = f"bounded collection round paused at {len(rows)}/{args.sample_limit}; resume to continue"
            log(project_id, "source_collection", "project", "paused", row["reason"])
            print(f"    {project_id}: batch complete at {len(rows)}/{args.sample_limit}; moving to next project", flush=True)
        elif args.source_batch_size and run_sample_limit < args.sample_limit:
            row["reason"] = f"bounded collection round ended at {len(rows)}/{args.sample_limit} after {processed_trace_candidates} new trace attempt(s); resume to continue"
            log(project_id, "source_collection", "project", "paused", row["reason"])
            print(f"    {project_id}: round ended at {len(rows)}/{args.sample_limit}; moving to next project", flush=True)
        else:
            row["reason"] = "sampled trace or compile material incomplete; see collection_log.csv"
    return row


def collect_target(row, state, args):
    base = DATA / "target" / row["project_id"]
    base.mkdir(parents=True, exist_ok=True)
    primary = address(row["primary_contract"])
    material_ref, version_id = save_material(base, state["material"], state["input"], state["output"], state["fq_name"])
    if state["proxy"]:
        proxy = state["proxy"]
        save_material(base, proxy["material"], proxy["input"], proxy["output"], proxy["fq_name"])
    related_refs = {}
    for related in state["related"]:
        ref, related_version = save_material(base, related["material"], related["input"], related["output"], related["fq_name"])
        related_refs[related["address"]] = (ref, related_version)
        if related["proxy"]:
            proxy = related["proxy"]
            save_material(base, proxy["material"], proxy["input"], proxy["output"], proxy["fq_name"])
    docs_path = base / "docs" / "project_documentation.txt"
    docs_path.parent.mkdir(parents=True, exist_ok=True)
    docs_path.write_text(state["docs"])
    write_json(base / "docs" / "source.json", {"url": row["docs_url"], "retrieved_date_utc": dt.datetime.now(dt.timezone.utc).date().isoformat()})
    write_json(base / "build" / "deployment.json", {"chain_id": 1, "storage_address": primary, "code_address": state["code_addr"], "implementation": state["implementation"], "related_contracts": [{"storage_address": x["address"], "code_address": x["code_addr"], "implementation": x["implementation"]} for x in state["related"]], "valid_block_range": [state["effective_start_block"], state["effective_end_block"]], "valid_version": version_id})
    tasks = state["tasks"][:]
    if args.task_limit and len(tasks) > args.task_limit:
        rng = random.Random(args.seed + int(sha(row["project_id"].encode())[:8], 16))
        tasks = rng.sample(tasks, args.task_limit)
    task_rows = []
    for task in tasks:
        signature = task["function_signature"]
        task_ref, task_version = related_refs.get(task["contract_address"], (material_ref, version_id))
        paths = [task_ref + "/standard_input.json"]
        if any(x["kind"] == "project_documentation" for x in task["specification_locations"]):
            paths.append(str(docs_path.relative_to(DATA)))
        task_rows.append({"task_id": f"{row['project_id']}:{task['contract_address']}:{signature}", "project_id": row["project_id"], "target_version": task_version, "contract": task["contract"], "contract_address": task["contract_address"], "function_signature": signature, "specification_files": paths, "specification_locations": task["specification_locations"]})
    write_jsonl(base / "tasks.jsonl", task_rows)
    row["target_task_count"] = len(task_rows)
    return row


def summary(rows, selected, start, end):
    sources = [r for r in rows if r["status"] in ("source", "partial_source")]
    targets = [r for r in rows if r["status"] == "target"]
    candidates = sum(int(r["candidate_count"] or 0) for r in sources)
    sampled = sum(int(r["sample_count"] or 0) for r in sources)
    traced = sum(int(r["trace_count"] or 0) for r in sources)
    attempts = sum(int(r.get("trace_attempt_count") or r.get("sample_count") or 0) for r in sources)
    tasks = sum(int(r["target_task_count"] or 0) for r in targets)
    source_contracts = sum(int(r["compiled_contract_count"] or 0) for r in sources)
    target_contracts = sum(int(r["compiled_contract_count"] or 0) for r in targets)
    source_complete_material = sum(not r.get("missing_compile_fields") for r in sources)
    target_complete_material = sum(not r.get("missing_compile_fields") for r in targets)
    complete = len(selected) >= 20 and len(sources) >= 10 and len(targets) >= 10 and sampled > 0 and traced == sampled and tasks > 0 and all(r["status"] != "partial_source" for r in rows)
    lines = ["# Dataset collection report", "", f"Window: {start} to {end} (exclusive).", "", "| Metric | Count |", "|---|---:|", f"| Eligible projects | {len(selected)} |", f"| Source projects | {len(sources)} |", f"| Source contracts | {source_contracts} |", f"| Sources with complete compilation material | {source_complete_material} |", f"| Target projects | {len(targets)} |", f"| Target contracts | {target_contracts} |", f"| Targets with complete compilation material | {target_complete_material} |", f"| Target tasks | {tasks} |", f"| Source candidates | {candidates} |", f"| Retained transactions | {sampled} |", f"| Successful traces | {traced} |", f"| Trace attempts | {attempts} |", f"| Trace success rate | {traced / attempts:.2%} |" if attempts else "| Trace success rate | N/A |", "", f"Collection checks complete: {complete}.", "Review project relationships, documentation and missing source material before freezing. See projects.csv and collection_log.csv for details."]
    (DATA / "DATASET_SUMMARY.md").write_text("\n".join(lines) + "\n")


def legacy_main():
    global DATA
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start", default="2025-04-01", help="UTC inclusive YYYY-MM-DD")
    parser.add_argument("--end", default="2025-06-30", help="UTC exclusive YYYY-MM-DD")
    parser.add_argument("--seed", type=int, default=20250928)
    parser.add_argument("--sample-limit", type=int, default=100)
    parser.add_argument("--source-batch-size", type=int, default=0, help="maximum new retained transactions per Source in this run; 0 completes each Source before moving on")
    parser.add_argument("--candidate-limit", type=int, default=1000, help="bounded transaction candidate pool per Source project")
    parser.add_argument("--candidate-buckets", type=int, default=12, help="equal block-range buckets used to cover the historical window")
    parser.add_argument("--task-limit", type=int, default=0, help="0 includes all eligible functions")
    parser.add_argument("--page-size", type=int, default=1000)
    parser.add_argument("--rpc-rate", type=float, default=20, help="aggregate RPC requests per second; ZAN endpoints are capped at 20 RPS each and Chainnodes at 25 RPS each")
    parser.add_argument("--rpc-provider", choices=("zan", "chainnodes"), help="use only this provider's configured endpoints, ignoring BEHAVIOR_RPC_URL; default preserves automatic selection")
    parser.add_argument("--rpc-workers", type=int, default=3, help="parallel RPC jobs; each endpoint still handles at most one request at a time")
    parser.add_argument("--etherscan-rate", type=float, default=4)
    parser.add_argument("--max-projects", type=int, default=0, help="0 checks the full seed list")
    parser.add_argument("--preflight-only", action="store_true", help="check candidates and split without full transaction collection")
    parser.add_argument("--resume", action="store_true", help="continue an interrupted full build, preserving its Source/Target assignment and saved traces")
    parser.add_argument("--refresh-preflight", action="store_true", help="ignore saved successful preflight results and check again")
    parser.add_argument("--version-probes", type=int, default=8, help="version checkpoints per project within the 90-day window")
    args = parser.parse_args()
    DATA = ROOT / ("preflight" if args.preflight_only else "dataset")
    if args.resume and args.preflight_only:
        parser.error("--resume applies only to a full dataset build")
    if args.sample_limit <= 0 or args.source_batch_size < 0 or args.candidate_limit < args.sample_limit or args.candidate_buckets <= 0 or args.task_limit < 0 or args.max_projects < 0 or args.version_probes < 2 or not 1 <= args.page_size <= 1000 or args.rpc_rate <= 0 or args.rpc_workers <= 0 or args.etherscan_rate <= 0:
        parser.error("invalid limits or rates")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.start) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.end):
        parser.error("start and end must be YYYY-MM-DD")
    start = dt.datetime.fromisoformat(args.start).replace(tzinfo=dt.timezone.utc)
    end = dt.datetime.fromisoformat(args.end).replace(tzinfo=dt.timezone.utc)
    if end <= start:
        parser.error("end must be after start")
    load_env()
    rpc_provider, rpc_urls, rpc_endpoint_rate = selected_rpc_settings(args.rpc_provider)
    scan_key = os.environ.get("ETHERSCAN_API_KEY", "")
    if not rpc_urls or not scan_key:
        parser.error("ZAN_API_URL[1..N], CHAINNODES_API_URL[1..N] or BEHAVIOR_RPC_URL, and ETHERSCAN_API_KEY are required")
    DATA.mkdir(parents=True, exist_ok=True)
    seed_path = ROOT / "dataset" / "seed_candidates.csv"
    with seed_path.open(newline="") as stream:
        seeds = list(csv.DictReader(stream))
    if args.max_projects:
        seeds = seeds[:args.max_projects]
    if not seeds or len({x["project_id"] for x in seeds}) != len(seeds) or any(not re.fullmatch(r"[a-z0-9_]+", x["project_id"]) for x in seeds):
        parser.error("empty, duplicate or unsafe project IDs")
    client = Client(rpc_urls, scan_key, args.rpc_rate, args.etherscan_rate, rpc_endpoint_rate)
    args.rpc_workers = min(args.rpc_workers, len(client.rpc_urls))
    rpc_host = urllib.parse.urlparse(client.rpc_url).hostname
    print(f"RPC provider: {rpc_provider}; {len(client.rpc_urls)} endpoint(s); {args.rpc_workers} parallel worker(s); aggregate cap {client.rpc_rate_limit:g} RPS; per-endpoint cap {client.rpc_endpoint_rate:g} RPS", flush=True)
    start_iso, end_iso = start.isoformat(), end.isoformat()
    reusable_window = None if args.refresh_preflight else cached_window_config(start_iso, end_iso)
    if reusable_window:
        print(f"Reusing cached block window {reusable_window['start_block']}..{reusable_window['end_block']}; use --refresh-preflight to resolve again.", flush=True)
    if reusable_window:
        if int(reusable_window.get("chain_id", 1)) != 1:
            parser.error("cached collection window is not Ethereum mainnet")
    elif int(client.rpc("eth_chainId", []), 16) != 1:
        parser.error("RPC must be Ethereum mainnet (chain ID 1)")
    if reusable_window and reusable_window.get("rpc_client_version"):
        rpc_client_version = reusable_window["rpc_client_version"]
    else:
        try:
            rpc_client_version = client.rpc("web3_clientVersion", [])
        except BuildError:
            rpc_client_version = "unavailable"
    if reusable_window:
        start_block, end_block = int(reusable_window["start_block"]), int(reusable_window["end_block"])
    else:
        start_block = block_for_time(client, int(start.timestamp()))
        end_block = block_for_time(client, int(end.timestamp())) - 1
    if end_block < start_block:
        parser.error("window has no blocks")
    prior_preflight = {} if args.refresh_preflight else load_prior_preflight(seeds, start_block, end_block, args.version_probes, rpc_host)
    cross_provider_preflight = {} if args.refresh_preflight else load_cross_provider_preflight(seeds, start_block, end_block, args.version_probes)
    prior_outcomes = {} if args.refresh_preflight else prior_preflight_outcomes(seeds, start_iso, end_iso, rpc_host)
    previous_split = None
    previous_rows = {}
    if args.resume:
        try:
            previous_config = json.loads((DATA / "collection_config.json").read_text())
            split_path = DATA / "split.json"
            if split_path.is_file():
                previous_split = json.loads(split_path.read_text())
            else:
                previous_split = recover_saved_split(DATA)
                if previous_split:
                    print("Previous split.json is missing; recovered Source/Target assignments from artifact directories.", flush=True)
                else:
                    print("Previous split.json is missing; a new fixed-seed Source/Target split will be created after preflight.", flush=True)
            previous_rows = read_project_rows(DATA / "projects.csv")
        except (OSError, ValueError) as error:
            parser.error(f"cannot resume without previous collection config: {short_error(error)}")
        comparable = {"chain_id": 1, "start_block": start_block, "end_block": end_block, "version_probes": args.version_probes, "seed": args.seed, "sample_limit_per_source": args.sample_limit, "task_limit_per_target": args.task_limit, "etherscan_page_size": args.page_size}
        candidate_settings_match = previous_config.get("candidate_pool_limit_per_source", 1000) == args.candidate_limit and previous_config.get("candidate_time_buckets", 12) == args.candidate_buckets
        if any(previous_config.get(key) != value for key, value in comparable.items()) or not candidate_settings_match or (previous_split is not None and previous_split.get("seed") not in (None, args.seed)):
            parser.error("previous dataset parameters differ; --resume requires the same window, seed and sampling settings")
    else:
        for generated_dir in ("source", "target"):
            path = DATA / generated_dir
            if path.exists():
                shutil.rmtree(path)
    for generated_file in ("projects.csv", "split.json", "collection_config.json", "DATASET_SUMMARY.md", "VALIDATION.json", "MANIFEST.sha256"):
        (DATA / generated_file).unlink(missing_ok=True)
    log_path = DATA / "collection_log.csv"
    if not args.resume or not log_path.exists():
        with log_path.open("w", newline="") as out:
            csv.DictWriter(out, fieldnames=LOG_FIELDS).writeheader()
    log = logs_for(log_path)
    if args.resume:
        log("dataset", "resume", "full_build", "started", "previous Source/Target assignments and saved artifacts retained")
    config = {"collector_version": COLLECTOR_VERSION, "rpc_client_version": rpc_client_version, "chain_id": 1, "start_utc_inclusive": start.isoformat(), "end_utc_exclusive": end.isoformat(), "start_block": start_block, "end_block": end_block, "version_probes": args.version_probes, "seed": args.seed, "sample_limit_per_source": args.sample_limit, "source_batch_size_this_run": args.source_batch_size, "candidate_pool_limit_per_source": args.candidate_limit, "candidate_time_buckets": args.candidate_buckets, "candidate_pool_strategy": "time_bucket_v1; alternating ascending/descending endpoint samples", "task_limit_per_target": args.task_limit, "etherscan_page_size": args.page_size, "candidate_sources": ["Etherscan txlist", "Etherscan txlistinternal"], "entry_grouping": "deployed address plus top-level selector for direct calls; deployed address plus indirect for router calls", "allocation": "seeded round-robin over shuffled per-group candidates", "trace": {"opcode": opcode_trace_options(), "call": {"tracer": "callTracer", "tracerConfig": {"withLog": True}}, "required_pair": "opcode_structLogs_with_stack_plus_callTracer_withLog", "failure_policy": "record_failure_and_try_replacement_candidate"}, "rpc_provider": rpc_provider, "rpc_host": rpc_host, "rpc_hosts": [urllib.parse.urlparse(url).hostname for url in client.rpc_urls], "rpc_endpoint_count": len(client.rpc_urls), "rpc_parallel_workers": args.rpc_workers, "rpc_endpoint_concurrency": 1, "rpc_endpoint_rate_limit": client.rpc_endpoint_rate, "rpc_rate_per_second": client.rpc_rate_limit, "rpc_rate_mode": f"aggregate; {client.rpc_endpoint_rate:g} RPS per endpoint", "etherscan_rate_per_second": min(args.etherscan_rate, 5), "source_materials": ["Sourcify", "Etherscan fallback"], "compiler": "py-solc-x exact solc version", "preflight_cache": "current-provider cache is keyed by RPC host; complete prior-provider state may be promoted when candidate, window and version probes match"}
    write_json(DATA / "collection_config.json", config)
    print(f"Checking {len(seeds)} candidates, blocks {start_block}..{end_block}", flush=True)
    states = {}
    rows = []
    for seed in seeds:
        row = {key: seed.get(key, "") for key in FIELDS}
        row["group_id"] = seed.get("group_id") or seed["project_id"]
        row["status"] = "excluded"
        try:
            if int(seed["chain_id"]) != 1:
                raise BuildError("only Ethereum mainnet is supported")
            prior_outcome = prior_outcomes.get(seed["project_id"])
            if prior_outcome:
                row.update({"status": prior_outcome["status"], "reason": prior_outcome.get("reason", "")})
                log(seed["project_id"], "preflight_cache", "project", "terminal_reused", row["reason"])
                print(f"  {row['status']} {seed['project_id']} (previous preflight)", flush=True)
                rows.append(row)
                with (DATA / "projects.csv").open("w", newline="") as out:
                    writer = csv.DictWriter(out, fieldnames=FIELDS)
                    writer.writeheader()
                    writer.writerows(rows)
                continue
            cache_key = preflight_cache_key(seed, start_block, end_block, args.version_probes, rpc_host)
            cache_path = ROOT / "preflight" / "cache" / f"{seed['project_id']}-{cache_key}.json.gz"
            state = None if args.refresh_preflight else read_preflight_cache(cache_path, cache_key)
            cache_hit = state is not None
            cache_origin = "current provider"
            if cache_hit:
                log(seed["project_id"], "preflight_cache", "project", "hit", cache_path.name)
            else:
                state = None if args.refresh_preflight else cross_provider_preflight.get(seed["project_id"])
                if state is not None:
                    cache_hit = True
                    cache_origin = "previous provider"
                    log(seed["project_id"], "preflight_cache", "project", "cross_provider_hit", "reused provider-independent Chainnodes/preflight state")
                    try:
                        write_preflight_cache(cache_path, cache_key, state)
                    except (OSError, TypeError, ValueError) as error:
                        log(seed["project_id"], "preflight_cache", "project", "write_failed", short_error(error))
                else:
                    state = preflight(client, seed, start_block, end_block, log, args.version_probes, prior_preflight.get(seed["project_id"]))
                    try:
                        write_preflight_cache(cache_path, cache_key, state)
                    except (OSError, TypeError, ValueError) as error:
                        log(seed["project_id"], "preflight_cache", "project", "write_failed", short_error(error))
            missing = ["primary:" + field for field in missing_compile_fields(state["artifact"])]
            if state["proxy"]:
                proxy_fq = state["proxy"]["fq_name"]
                file_name, contract_name = proxy_fq.rsplit(":", 1)
                proxy_artifact = state["proxy"]["output"].get("contracts", {}).get(file_name, {}).get(contract_name, {})
                missing.extend("proxy:" + field for field in missing_compile_fields(proxy_artifact))
            for related in state["related"]:
                missing.extend(related["address"] + ":" + field for field in missing_compile_fields(related["artifact"]))
            if missing:
                log(seed["project_id"], "compile_material", "primary", "missing", ",".join(missing))
            row.update({"status": "eligible", "reason": "", "effective_start_block": state["effective_start_block"], "effective_end_block": state["effective_end_block"], "code_address": state["code_addr"], "implementation": state["implementation"] or "", "compiler_version": state["material"]["compiler"], "source_origin": state["material"]["origin"], "source_hash": sha(json.dumps([state["input"]] + [x["input"] for x in state["related"]], sort_keys=True).encode()), "compiled_contract_count": sum(len(x) for x in state["output"].get("contracts", {}).values()) + sum(sum(len(y) for y in x["output"].get("contracts", {}).values()) for x in state["related"]), "missing_compile_fields": ",".join(missing), "target_task_count": len(state["tasks"]), "preflight_trace_ok": "yes"})
            states[seed["project_id"]] = state
            source_note = f" (cached: {cache_origin})" if cache_hit else " (prior gates reused)" if seed["project_id"] in prior_preflight else ""
            print(f"  eligible {seed['project_id']}{source_note}", flush=True)
        except Exception as error:
            row["status"] = "deferred" if isinstance(error, TransientError) else "excluded"
            row["reason"] = short_error(error)
            log(seed["project_id"], "preflight", "project", row["status"], row["reason"])
            print(f"  {row['status']} {seed['project_id']}: {row['reason']}", flush=True)
        rows.append(row)
        with (DATA / "projects.csv").open("w", newline="") as out:
            writer = csv.DictWriter(out, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(rows)
    # Keep one project per declared group or identical compilation source.
    for key in ("group_id", "source_hash"):
        seen = set()
        for row in rows:
            project_id = row["project_id"]
            if project_id not in states:
                continue
            if row[key] in seen:
                states.pop(project_id)
                row["status"] = "excluded"
                row["reason"] = f"duplicate {key}"
                log(project_id, "dedup", "project", "excluded", row["reason"])
            else:
                seen.add(row[key])
    eligible = sorted(states)
    if args.resume and previous_split:
        previous_source = set(previous_split["source"])
        previous_target = set(previous_split["target"])
        if previous_source & previous_target:
            parser.error("previous Source/Target split overlaps")
        sources = sorted(set(eligible) & previous_source)
        targets = sorted(set(eligible) & previous_target)
        new_eligible = sorted(set(eligible) - previous_source - previous_target)
        random.Random(args.seed).shuffle(new_eligible)
        rng = random.Random(args.seed + 1)
        for project_id in new_eligible:
            if len(sources) < len(targets):
                sources.append(project_id)
            elif len(targets) < len(sources):
                targets.append(project_id)
            elif rng.randrange(2) == 0:
                sources.append(project_id)
            else:
                targets.append(project_id)
        sources.sort()
        targets.sort()
        for kind, selected in (("source", sources), ("target", targets)):
            folder = DATA / kind
            if folder.is_dir():
                for path in folder.iterdir():
                    if path.is_dir() and path.name not in selected:
                        shutil.rmtree(path)
        selection_stage = "resume: retain prior random assignments; assign newly eligible projects with fixed seed and balance"
    else:
        random.Random(args.seed).shuffle(eligible)
        half = len(eligible) // 2
        sources = sorted(eligible[:half])
        targets = sorted(eligible[half:])
        selection_stage = "resume: reconstructed missing split with fixed seed" if args.resume else "after source/compile/docs/trace preflight"
    write_json(DATA / "split.json", {"seed": args.seed, "source": sources, "target": targets, "groups": {p: next(x["group_id"] for x in rows if x["project_id"] == p) for p in eligible}, "selection_stage": selection_stage})
    if args.preflight_only:
        with (DATA / "projects.csv").open("w", newline="") as out:
            writer = csv.DictWriter(out, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        print(f"Preflight complete: {len(eligible)} eligible; proposed {len(sources)} Source and {len(targets)} Target. See {DATA / 'projects.csv'}", flush=True)
        return
    for row in rows:
        project_id = row["project_id"]
        if project_id in sources:
            previous = previous_rows.get(project_id)
            if args.resume and source_resume_complete(DATA, project_id, previous, args.sample_limit):
                for field in ("candidate_count", "sample_count", "trace_count", "trace_attempt_count"):
                    row[field] = previous.get(field, "")
                row["status"] = previous.get("status", "source")
                row["reason"] = previous.get("reason", "")
                print(f"  cached Source {project_id} ({row['trace_count']}/{row['sample_count']} traces)", flush=True)
                with (DATA / "projects.csv").open("w", newline="") as out:
                    writer = csv.DictWriter(out, fieldnames=FIELDS)
                    writer.writeheader()
                    writer.writerows(rows)
                continue
            row["status"] = "source"
            print(f"  collecting Source {project_id}", flush=True)
            try:
                collect_source(client, row, states[project_id], start_block, end_block, args, log)
            except Exception as error:
                row["status"] = "partial_source"
                row["reason"] = short_error(error)
                log(project_id, "source_collection", "project", "failed", row["reason"])
        elif project_id in targets:
            previous = previous_rows.get(project_id)
            if args.resume and target_resume_complete(DATA, project_id, previous):
                row["status"] = "target"
                row["target_task_count"] = previous.get("target_task_count", "")
                row["reason"] = previous.get("reason", "")
                print(f"  cached Target {project_id} ({row['target_task_count']} tasks)", flush=True)
                with (DATA / "projects.csv").open("w", newline="") as out:
                    writer = csv.DictWriter(out, fieldnames=FIELDS)
                    writer.writeheader()
                    writer.writerows(rows)
                continue
            row["status"] = "target"
            print(f"  writing Target {project_id}", flush=True)
            try:
                collect_target(row, states[project_id], args)
            except Exception as error:
                row["status"] = "partial_target"
                row["reason"] = short_error(error)
                log(project_id, "target_collection", "project", "failed", row["reason"])
        with (DATA / "projects.csv").open("w", newline="") as out:
            writer = csv.DictWriter(out, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(rows)
    summary(rows, eligible, args.start, args.end)
    print(f"Finished: {len(sources)} Source, {len(targets)} Target. See {DATA / 'DATASET_SUMMARY.md'}", flush=True)


def main():
    # The historical builder above remains available to offline compatibility
    # checks. The executable entry never invokes its destructive split workflow.
    from source_collector import main as collect_sources
    return collect_sources()


if __name__ == "__main__":
    raise SystemExit(main())
