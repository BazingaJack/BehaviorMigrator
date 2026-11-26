#!/usr/bin/env python3
"""Compare Solidity contracts using the confirmed family thresholds.

Inputs are solc standard JSON input/output pairs and fully qualified names.
Only implemented functions of the selected contract and its linearized bases
are counted; interfaces and unrelated contracts in dependency bundles are not.
AST normalization removes compiler locations/IDs/type annotations and consistently
renames user identifiers within each function. Literals, operators, elementary
types, member names and Solidity builtins remain significant. Duplicate functions
are matched one to one. Token comparison uses sets of literal Solidity 5-grams
from those contracts, excluding comments and whitespace (no token renaming).
This module is offline and never reads evaluation labels or invokes a generator.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

VERSION = "source-family/1.0.1"
IGNORED = {"id", "src", "scope", "referencedDeclaration", "typeDescriptions",
           "functionSelector", "documentation", "nameLocation", "overloadedDeclarations",
           "linearizedBaseContracts", "exportedSymbols", "absolutePath",
           "contractDependencies", "baseFunctions", "usedErrors", "usedEvents",
           "functionReturnParameters", "assignments"}
BUILTINS = {"msg", "tx", "block", "abi", "super", "this", "require", "assert",
            "revert", "keccak256", "sha256", "ripemd160", "ecrecover", "addmod",
            "mulmod", "selfdestruct", "suicide", "gasleft", "blockhash", "now"}
LEXER = re.compile(
    r'(?P<space>\s+)|(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)|'
    r'''(?P<string>(?:(?:unicode|hex))?(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'))|'''
    r'(?P<identifier>[A-Za-z_$][A-Za-z0-9_$]*)|'
    r'(?P<number>0[xX][0-9a-fA-F_]+|[0-9][0-9_]*(?:\.[0-9_]+)?(?:[eE][+-]?[0-9_]+)?)|'
    r'(?P<operator>>>=|<<=|>>=|\*\*=|=>|->|\+\+|--|&&|\|\||==|!=|<=|>=|<<|>>|\*\*|'
    r'\+=|-=|\*=|/=|%=|&=|\|=|\^=|[{}()\[\];,.:?~+*/%&|^!<>=-])'
)


def solidity_tokens(text: str) -> list[str]:
    tokens = []
    offset = 0
    while offset < len(text):
        match = LEXER.match(text, offset)
        if not match:
            raise ValueError(f"unsupported Solidity token at character {offset}")
        if match.lastgroup not in {"space", "comment"}:
            tokens.append(match.group())
        offset = match.end()
    return tokens


def normalize_function(function: dict) -> dict:
    names = {}

    def rename(name):
        if not name or name in BUILTINS:
            return name
        return names.setdefault(name, f"identifier_{len(names)}")

    def visit(value):
        if isinstance(value, list):
            return [visit(item) for item in value]
        if not isinstance(value, dict):
            return value
        node_type = value.get("nodeType")
        result = {}
        for key in sorted(value):
            if key in IGNORED:
                continue
            item = value[key]
            if key == "name" and node_type in {
                "FunctionDefinition", "VariableDeclaration", "Identifier",
                "IdentifierPath", "UserDefinedTypeName", "YulIdentifier",
            }:
                result[key] = rename(item)
            elif key == "namePath" and node_type == "UserDefinedTypeName":
                result[key] = ".".join(rename(part) for part in item.split("."))
            else:
                result[key] = visit(item)
        return result

    return visit(function)


def contract_fingerprint(standard_input: dict, output: dict, fq_name: str) -> dict:
    file_name, contract_name = fq_name.rsplit(":", 1)
    contracts = {}
    selected = None
    for source_name, source in output.get("sources", {}).items():
        ast = source.get("ast", {})
        if ast.get("nodeType") != "SourceUnit":
            raise ValueError("solc compact AST required for every supplied source")
        for node in ast.get("nodes", []):
            if node.get("nodeType") == "ContractDefinition":
                contracts[node["id"]] = (source_name, node)
                if source_name == file_name and node.get("name") == contract_name:
                    selected = node
    if selected is None:
        raise ValueError(f"contract missing from compact AST: {fq_name}")
    bases = selected.get("linearizedBaseContracts")
    if not bases or any(base not in contracts for base in bases):
        raise ValueError("complete linearized base contract ASTs required")
    hashes = Counter()
    grams = set()
    included = []
    for base in bases:
        source_name, node = contracts[base]
        if node.get("contractKind") == "interface":
            continue
        source = standard_input["sources"][source_name]["content"].encode("utf-8")
        start, size, _ = map(int, node["src"].split(":"))
        if start < 0 or size <= 0 or start + size > len(source):
            raise ValueError("invalid AST source byte range")
        tokens = solidity_tokens(source[start:start + size].decode("utf-8"))
        grams.update(tuple(tokens[i:i + 5]) for i in range(len(tokens) - 4))
        included.append(f"{source_name}:{node['name']}")
        for function in node.get("nodes", []):
            if function.get("nodeType") != "FunctionDefinition" or not function.get("body"):
                continue
            canonical = json.dumps(normalize_function(function), sort_keys=True, separators=(",", ":"))
            hashes[hashlib.sha256(canonical.encode()).hexdigest()] += 1
    return {"contract": fq_name, "included_contracts": included,
            "function_hashes": hashes, "token_5grams": grams}


def compare(left: dict, right: dict) -> dict:
    left_hashes, right_hashes = left["function_hashes"], right["function_hashes"]
    matched = sum((left_hashes & right_hashes).values())
    smaller = min(sum(left_hashes.values()), sum(right_hashes.values()))
    left_grams, right_grams = left["token_5grams"], right["token_5grams"]
    intersection, union = len(left_grams & right_grams), len(left_grams | right_grams)
    if not smaller or not left_grams or not right_grams:
        raise ValueError("empty function or token evidence; cannot decide family membership")
    ast_hit = matched * 10 >= smaller * 3
    token_hit = intersection * 2 >= union
    return {"tool_version": VERSION,
            "left": {"contract": left["contract"], "included_contracts": left["included_contracts"],
                     "function_count": sum(left_hashes.values()), "token_5gram_count": len(left_grams)},
            "right": {"contract": right["contract"], "included_contracts": right["included_contracts"],
                      "function_count": sum(right_hashes.values()), "token_5gram_count": len(right_grams)},
            "ast": {"matched_functions": matched, "smaller_function_count": smaller,
                    "ratio": matched / smaller, "threshold": 0.3, "threshold_met": ast_hit},
            "tokens": {"intersection": intersection, "union": union,
                       "jaccard": intersection / union, "threshold": 0.5, "threshold_met": token_hit},
            "same_family": ast_hit or token_hit}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for side in ("left", "right"):
        parser.add_argument(f"--{side}-input", type=Path, required=True)
        parser.add_argument(f"--{side}-output", type=Path, required=True)
        parser.add_argument(f"--{side}-contract", required=True, help="source.sol:Contract")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    fingerprints = []
    for side in ("left", "right"):
        fingerprints.append(contract_fingerprint(
            json.loads(getattr(args, f"{side}_input").read_text()),
            json.loads(getattr(args, f"{side}_output").read_text()),
            getattr(args, f"{side}_contract")))
    result = compare(*fingerprints)
    with args.report.open("x") as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
