"""Decode ABI values without importing a web3 client or reading trace memory."""

from __future__ import annotations

import re


def _array(part):
    match = re.fullmatch(r"(.+)\[([0-9]*)\]", part["type"])
    if match:
        return {**part, "type": match[1]}, int(match[2]) if match[2] else None
    return None


def dynamic(part):
    array = _array(part)
    if array:
        base, length = array
        return length is None or dynamic(base)
    return part["type"] in {"bytes", "string"} or (
        part["type"] == "tuple" and any(dynamic(p) for p in part.get("components", []))
    )


def _size(part):
    if dynamic(part):
        return 32
    array = _array(part)
    if array:
        return array[1] * _size(array[0])
    if part["type"] == "tuple":
        return sum(_size(p) for p in part.get("components", []))
    return 32


def _word(data, offset):
    if offset < 0 or offset + 32 > len(data):
        raise ValueError("ABI word outside payload")
    return int.from_bytes(data[offset:offset + 32], "big")


def _sequence(parts, data, start, depth):
    result = []
    cursor = start
    for part in parts:
        location = start + _word(data, cursor) if dynamic(part) else cursor
        result.append(_value(part, data, location, depth + 1))
        cursor += _size(part)
    return result


def _value(part, data, offset, depth):
    if depth > 64:
        raise ValueError("ABI nesting exceeds decoder limit")
    array = _array(part)
    if array:
        base, length = array
        if length is None:
            length, offset = _word(data, offset), offset + 32
        if length * _size(base) > len(data) - offset:
            raise ValueError("ABI array outside payload")
        return _sequence([base] * length, data, offset, depth)
    kind = part["type"]
    if kind == "tuple":
        return _sequence(part.get("components", []), data, offset, depth)
    value = _word(data, offset)
    if kind == "address":
        if value >= 1 << 160:
            raise ValueError("noncanonical ABI address")
        return f"0x{value:040x}"
    if kind == "bool":
        if value not in (0, 1):
            raise ValueError("noncanonical ABI bool")
        return bool(value)
    if kind.startswith("uint"):
        bits = int(kind[4:] or 256)
        if value >= 1 << bits:
            raise ValueError("noncanonical ABI uint")
        return value
    if kind.startswith("int"):
        bits = int(kind[3:] or 256)
        signed = value - (1 << 256) if value & (1 << 255) else value
        if not -(1 << (bits - 1)) <= signed < 1 << (bits - 1):
            raise ValueError("noncanonical ABI int")
        return signed
    if kind in {"bytes", "string"}:
        length = value
        start = offset + 32
        if start + length > len(data):
            raise ValueError("ABI bytes outside payload")
        raw = data[start:start + length]
        return raw.decode("utf-8") if kind == "string" else "0x" + raw.hex()
    if kind.startswith("bytes") or kind == "function":
        length = 24 if kind == "function" else int(kind[5:])
        if not 1 <= length <= 32 or any(data[offset + length:offset + 32]):
            raise ValueError("noncanonical ABI fixed bytes")
        return "0x" + data[offset:offset + length].hex()
    raise ValueError(f"unsupported ABI type: {kind}")


def decode(parts, payload):
    """Retain names and types alongside JSON-serializable decoded values."""
    if payload is None:
        raise ValueError("ABI payload unavailable")
    data = bytes.fromhex(payload.removeprefix("0x")) if isinstance(payload, str) else payload
    return [
        {"name": part.get("name") or str(index), "type": part["type"],
         "value": value, **({"components": part["components"]} if "components" in part else {})}
        for index, (part, value) in enumerate(zip(parts, _sequence(parts, data, 0, 0)))
    ]


def candidate_words(values):
    """Return ABI-encoded scalar candidates, including nested tuple/array leaves."""
    result = set()

    def visit(part, value):
        array = _array(part)
        if array:
            for child in value:
                visit(array[0], child)
        elif part["type"] == "tuple":
            for child, item in zip(part.get("components", []), value):
                visit(child, item)
        elif part["type"] == "address" or part["type"] == "bytes32":
            result.add(int(value, 16).to_bytes(32, "big"))
        elif part["type"].startswith(("uint", "int")):
            result.add((value % (1 << 256)).to_bytes(32, "big"))

    for part in values:
        visit(part, part["value"])
    return result
