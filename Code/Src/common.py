#!/usr/bin/env python3
"""Shared deterministic utilities for the downstream pipeline."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
from collections import Counter
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[2]
INPUT = PROJECT / "downstream" / "input"
OUTPUT = PROJECT / "downstream" / "output"
SCHEMAS = Path(__file__).resolve().parent / "schemas"


def cancun_active(chain_id, timestamp):
    """Known mainnet schedule; other chains require explicit fork metadata.

    Source: ethereum/go-ethereum params/config.go, MainnetChainConfig.CancunTime.
    Cancun is timestamp activated, not a block-height rule.
    """
    if chain_id is None or timestamp is None:
        return None
    chain = int(chain_id, 0) if isinstance(chain_id, str) else chain_id
    time = int(timestamp, 0) if isinstance(timestamp, str) else timestamp
    return time >= 1710338135 if chain == 1 else None


def read_jsonl(path: Path):
    with path.open() as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"{path}:{line_number}: invalid JSON") from error


def write_json(path: Path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def write_jsonl(path: Path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n")
    temporary.replace(path)


def stable_id(prefix: str, value) -> str:
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
    return f"{prefix}_{hashlib.sha256(encoded).hexdigest()[:20]}"


def short_hex(value, width=16):
    if isinstance(value, int):
        value = hex(value)
    value = str(value or "0x0")
    return value if len(value) <= width + 2 else value[: width + 2]


def hex_int(value, default=0):
    try:
        if isinstance(value, int):
            return value
        text = str(value or "0")
        return int(text, 16) if text.startswith("0x") or re.fullmatch(r"[0-9a-fA-F]+", text) else int(text)
    except (TypeError, ValueError):
        return default


def clamp_text(value, limit=240):
    text = re.sub(r"\s+", " ", str(value)).strip()
    if len(text) <= limit:
        return text
    return text[: limit - 17] + "…#" + hashlib.sha256(text.encode()).hexdigest()[:12]


# Minimal Keccak-256 implementation. hashlib.sha3_256 uses the standardized
# SHA-3 padding and therefore cannot produce Ethereum selectors.
_ROTATION = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_ROTATION_CONSTANTS = (1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44)
_PERMUTATION_LANES = (10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1)
_MASK64 = (1 << 64) - 1


def _rot(value, shift):
    if not shift:
        return value & _MASK64
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f(state):
    for constant in _ROUND_CONSTANTS:
        columns = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        for x in range(5):
            delta = columns[(x - 1) % 5] ^ _rot(columns[(x + 1) % 5], 1)
            for y in range(0, 25, 5):
                state[y + x] ^= delta
        lane = state[1]
        for rotation, destination in zip(_ROTATION_CONSTANTS, _PERMUTATION_LANES):
            previous = state[destination]
            state[destination] = _rot(lane, rotation)
            lane = previous
        for y in range(0, 25, 5):
            row = state[y:y + 5]
            for x in range(5):
                state[y + x] ^= (~row[(x + 1) % 5]) & row[(x + 2) % 5]
        state[0] ^= constant


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    padded.extend(b"\x00" * ((rate - len(padded) % rate - 1) % rate))
    padded.append(0x80)
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for lane in range(rate // 8):
            state[lane] ^= int.from_bytes(block[lane * 8:(lane + 1) * 8], "little")
        _keccak_f(state)
    return b"".join(lane.to_bytes(8, "little") for lane in state)[:32]


def selector(signature: str) -> str:
    return "0x" + keccak256(signature.encode())[:4].hex()


def event_topic(signature: str) -> str:
    return "0x" + keccak256(signature.encode()).hex()


def canonical_abi_type(item):
    kind = item.get("type", "")
    if kind.startswith("tuple"):
        suffix = kind[5:]
        return "(" + ",".join(canonical_abi_type(part) for part in item.get("components", [])) + ")" + suffix
    return kind


def abi_signature(item):
    return f"{item.get('name', '')}({','.join(canonical_abi_type(x) for x in item.get('inputs', []))})"


def words(value):
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(value))
    return re.findall(r"[a-z][a-z0-9_]{1,}", value.lower())


_CONCEPTS = {
    "increase": {"increase", "add", "deposit", "supply", "stake", "mint", "accrue", "credit"},
    "decrease": {"decrease", "reduce", "withdraw", "redeem", "burn", "repay", "deduct", "absorb"},
    "transfer": {"transfer", "send", "receive", "pay", "move", "purchase", "buy"},
    "position": {"position", "share", "shares", "balance", "stake", "deposit", "collateral"},
    "debt": {"debt", "borrow", "loan", "repay", "liquidate", "underwater"},
    "reward": {"reward", "rewards", "claim", "incentive", "yield"},
    "permission": {"permission", "approve", "allowance", "authorized", "owner", "governor"},
    "time": {"time", "timestamp", "deadline", "unlock", "maturity"},
    "liquidity": {"liquidity", "reserve", "reserves", "pool"},
}
_TERM_TO_CONCEPT = {term: concept for concept, terms in _CONCEPTS.items() for term in terms}


def semantic_tokens(value):
    result = []
    for token in words(value):
        result.append(token)
        concept = _TERM_TO_CONCEPT.get(token)
        if concept and concept != token:
            result.append("concept_" + concept)
    return result


def sparse_embedding(value, dimensions=2048):
    counts = Counter(semantic_tokens(value))
    vector = Counter()
    for token, count in counts.items():
        index = int.from_bytes(hashlib.blake2b(token.encode(), digest_size=8).digest(), "big") % dimensions
        vector[index] += 1.0 + math.log(count)
    norm = math.sqrt(sum(weight * weight for weight in vector.values())) or 1.0
    return {index: weight / norm for index, weight in vector.items()}


def cosine(left, right):
    if len(left) > len(right):
        left, right = right, left
    return sum(weight * right.get(index, 0.0) for index, weight in left.items())


def ensure_relative(path: Path, root: Path):
    return str(path.resolve().relative_to(root.resolve()))


def atomic_directory_marker(path: Path, state: str, details=None):
    write_json(path / "_STATE.json", {"state": state, "pid": os.getpid(), "details": details or {}})


def project_context_excluded(name):
    """Exclude project-owned tests, deployment scripts and fixtures from model input."""
    parts = str(name).replace("\\", "/").lower().split("/")
    if any(part in {"test", "tests", "script", "scripts", "deploy", "deployment", "deployments", "fixture", "fixtures"} for part in parts[:-1]):
        return True
    base = parts[-1]
    return (base.endswith((".t.sol", ".s.sol", ".test.sol", ".spec.sol", ".test.js", ".test.ts", ".spec.js", ".spec.ts"))
            or bool(__import__("re").match(r"^(?:[Tt]est|[Dd]eploy|[Ff]ixture)(?:[_.-]|[A-Z])", str(name).replace("\\", "/").split("/")[-1]))
            or str(name).replace("\\", "/").split("/")[-1].endswith(("Test.sol", "Tests.sol", "Fixture.sol")))
