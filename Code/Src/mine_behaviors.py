#!/usr/bin/env python3
"""Mine observed Source conditions and journaled setup evidence without memory."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import multiprocessing as mp
import os
import pickle
import re
import subprocess
import tempfile
from functools import lru_cache
from multiprocessing.connection import wait
from collections import Counter, defaultdict
from pathlib import Path

from abi_decode import candidate_words, decode
from common import (INPUT, OUTPUT, abi_signature, cancun_active, event_topic,
                    hex_int, keccak256, read_jsonl, selector,
                    stable_id, write_json, write_jsonl)
from evm_trace import (CALL_OPS, Frame, TraceError, address, assign_steps,
                       build_frames, project_packed_state, resolve_context, scan_state, stack)

ANALYZER_VERSION = 'behavior-miner/1.6.5'
LARGE_TRACE_BYTES = 2 * 1024 * 1024
STANDARD_SLOTS = {
    (int.from_bytes(keccak256(label.encode()), 'big') - (1 if label.startswith('eip1967.') else 0)) % (1 << 256): label
    for label in ('eip1967.proxy.implementation', 'eip1967.proxy.admin', 'eip1967.proxy.beacon',
                  'org.zeppelinos.proxy.implementation', 'org.zeppelinos.proxy.admin')
}


def unknown_signature(node):
    kind, payload = node.get('type', 'CALL').upper(), node.get('input', '0x')
    if kind in {'CREATE', 'CREATE2'}:
        return kind
    return kind + ':' + ('empty' if payload == '0x' else payload[:10].lower())


def input_json(path, reason):
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        raise TraceError(reason, f'{path}: {error}') from error
    if not isinstance(value, dict):
        raise TraceError(reason, f'{path}: expected an object')
    return value


def _parse_src(value):
    try:
        start, length, file_id, *_ = str(value).split(':')
        return int(start), int(length), int(file_id)
    except (TypeError, ValueError):
        return None


def _walk_ast(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _walk_ast(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_ast(child)


def _expand_source_map(source_map):
    previous = [0, 0, -1, '', '']
    result = []
    for entry in str(source_map or '').split(';'):
        current = previous[:]
        for index, part in enumerate(entry.split(':')[:5]):
            if part:
                current[index] = int(part) if index < 3 else part
        result.append(tuple(current))
        previous = current
    return result


def _link_spans(bytecode):
    return [span for libraries in bytecode.get('linkReferences', {}).values()
            for spans in libraries.values() for span in spans]


def _pc_to_instruction(bytecode, link_spans=()):
    bytecode = bytecode.removeprefix('0x')
    for span in link_spans:
        start, end = 2 * span['start'], 2 * (span['start'] + span['length'])
        value = bytecode[start:end]
        if not re.fullmatch(r'[0-9a-fA-F]*', value):
            if len(value) != end - start or not value.startswith('__') or not value.endswith('__'):
                raise TraceError('unlinked_library_material', 'invalid declared library placeholder')
            bytecode = bytecode[:start] + '0' * (end - start) + bytecode[end:]
    if '__' in bytecode:
        raise TraceError('unlinked_library_material', 'library placeholders require linkReferences')
    try:
        code = bytes.fromhex(bytecode)
    except ValueError as error:
        raise TraceError('missing_compiled_material', 'unlinked or invalid bytecode') from error
    mapping, pc = {}, 0
    while pc < len(code):
        mapping[pc] = len(mapping)
        op = code[pc]
        pc += 1 + (op - 0x5f if 0x60 <= op <= 0x7f else 0)
    return code, mapping


def _contains(outer, inner):
    return outer and inner and outer[2] == inner[2] and outer[0] <= inner[0] and inner[0] + inner[1] <= outer[0] + outer[1]


def _infer_namespace_types(struct, nodes):
    """Build storageLayout-shaped types from resolved Solidity AST declarations."""
    declarations = {n['id']: n for n in nodes if 'id' in n}
    types, active = {}, set()

    def build(node):
        kind = node.get('nodeType')
        if kind == 'ElementaryTypeName':
            name = node.get('name', '')
            if name in ('string', 'bytes'):
                size, encoding = 32, 'bytes'
            elif name in ('address', 'address payable'):
                size, encoding = 20, 'inplace'
            elif name == 'bool':
                size, encoding = 1, 'inplace'
            else:
                match = re.fullmatch(r'(u?int)(\d*)|bytes(\d+)', name)
                if not match:
                    raise ValueError(f'unsupported elementary type {name}')
                size = int(match.group(3)) if match.group(3) else int(match.group(2) or 256) // 8
                if not 1 <= size <= 32:
                    raise ValueError(f'invalid elementary type {name}')
                encoding = 'inplace'
            key = 'ast:elementary:' + name
            types[key] = {'encoding': encoding, 'numberOfBytes': str(size)}
            return key
        if kind == 'UserDefinedTypeName':
            declaration = declarations.get(node.get('referencedDeclaration'))
            if not declaration:
                raise ValueError(f'unresolved type {node.get("namePath") or node.get("typeDescriptions", {}).get("typeString", "unknown")}')
            return build(declaration)
        if kind == 'UserDefinedValueTypeDefinition':
            return build(node.get('underlyingType') or {})
        if kind in ('ContractDefinition', 'EnumDefinition'):
            size = 20 if kind == 'ContractDefinition' else max(1, ((len(node.get('members', [])) - 1).bit_length() + 7) // 8)
            key = f'ast:{kind}:{node.get("id")}'
            types[key] = {'encoding': 'inplace', 'numberOfBytes': str(size)}
            return key
        if kind not in ('StructDefinition', 'Mapping', 'ArrayTypeName'):
            raise ValueError(f'unsupported AST type {kind or "unknown"}')
        key = f'ast:{kind}:{node.get("id")}'
        if key in active:
            raise ValueError(f'recursive type {node.get("name", key)}')
        if key in types:
            return key
        active.add(key)
        try:
            if kind == 'Mapping':
                info = {'encoding': 'mapping', 'numberOfBytes': '32', 'value': build(node.get('valueType') or {})}
            elif kind == 'ArrayTypeName':
                base = build(node.get('baseType') or {})
                length = node.get('length')
                if length is None:
                    info = {'encoding': 'dynamic_array', 'numberOfBytes': '32', 'base': base}
                else:
                    try:
                        if length.get('nodeType') != 'Literal':
                            raise ValueError()
                        count = int(length['value'], 0) if str(length['value']).startswith('0x') else int(length['value'])
                        if count <= 0:
                            raise ValueError()
                    except (KeyError, TypeError, ValueError):
                        raise ValueError('unresolved static array length') from None
                    base_info = types[base]
                    width = int(base_info['numberOfBytes'])
                    packed = base_info['encoding'] == 'inplace' and width < 32 and not base_info.get('base') and not base_info.get('members')
                    slots = (count + 32 // width - 1) // (32 // width) if packed else count * ((width + 31) // 32)
                    info = {'encoding': 'inplace', 'numberOfBytes': str(slots * 32), 'base': base, 'ast_length': count}
            else:
                slot, offset, members = 0, 0, []
                for member in node.get('members', []):
                    member_type = build(member.get('typeName') or {})
                    info = types[member_type]
                    size = int(info['numberOfBytes'])
                    packed = info['encoding'] == 'inplace' and size < 32 and not info.get('members') and not info.get('base')
                    if not packed or offset + size > 32:
                        if offset:
                            slot, offset = slot + 1, 0
                    members.append({'slot': str(slot), 'offset': offset, 'label': member['name'], 'type': member_type})
                    if packed:
                        offset += size
                        if offset == 32:
                            slot, offset = slot + 1, 0
                    else:
                        slot += (size + 31) // 32
                info = {'encoding': 'inplace', 'numberOfBytes': str((slot + bool(offset)) * 32), 'members': members}
            types[key] = info
            return key
        finally:
            active.remove(key)

    return build(struct), types


def _legacy_ast(node):
    if not isinstance(node, dict):
        return {}
    kind = node.get('name')
    result = {**node.get('attributes', {}), 'nodeType': kind, 'id': node.get('id'), 'src': node.get('src')}
    children = [_legacy_ast(c) for c in node.get('children', [])]
    if kind in ('SourceUnit', 'ContractDefinition'):
        result['nodes'] = children
    elif kind in ('StructDefinition', 'EnumDefinition'):
        result['members'] = children
    elif kind == 'VariableDeclaration' and children:
        result['typeName'] = children[0]
    elif kind == 'Mapping' and len(children) >= 2:
        result['keyType'], result['valueType'] = children[:2]
    elif kind == 'ArrayTypeName' and children:
        result['baseType'] = children[0]
        result['length'] = children[1] if len(children) > 1 else None
    else:
        result['children'] = children
    return result


def _infer_contract_layout(nodes, file_name, contract_name, file_by_id):
    contracts = [n for n in nodes if n.get('nodeType') == 'ContractDefinition' and n.get('name') == contract_name
                 and file_by_id.get((_parse_src(n.get('src')) or (0, 0, None))[2]) == file_name]
    if len(contracts) != 1:
        raise ValueError('contract AST not uniquely found')
    contract = contracts[0]
    by_id = {n['id']: n for n in nodes if n.get('nodeType') == 'ContractDefinition' and n.get('id') is not None}
    bases = contract.get('linearizedBaseContracts')
    if not bases or any(i not in by_id for i in bases):
        raise ValueError('missing linearized base contracts')
    members = [n for i in reversed(bases) for n in by_id[i].get('nodes', [])
               if n.get('nodeType') == 'VariableDeclaration' and n.get('stateVariable')
               and not n.get('constant') and n.get('mutability') not in ('constant', 'immutable')]
    synthetic = {'nodeType': 'StructDefinition', 'id': 'contract-layout', 'members': members}
    root, types = _infer_namespace_types(synthetic, nodes)
    return {'storage': types[root]['members'], 'types': types}


@lru_cache(maxsize=32)
def _compiler_digest(binary):
    return hashlib.sha256(Path(binary).read_bytes()).hexdigest()


@lru_cache(maxsize=128)
def _vyper_layout(binary, file_name, sources_json):
    try:
        digest = _compiler_digest(binary)
    except OSError as error:
        raise ValueError(f'Vyper layout compiler unavailable: {error}') from error
    key = hashlib.sha256(json.dumps([ANALYZER_VERSION, Path(binary).name, digest, file_name, sources_json]).encode()).hexdigest()
    cache = Path(tempfile.gettempdir()) / 'behaviormigrator_vyper_layout' / (key + '.json')
    try:
        return json.loads(cache.read_text())
    except (OSError, ValueError):
        pass
    layout = _compile_vyper_layout(binary, file_name, sources_json)
    try:
        cache.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode='w', dir=cache.parent, delete=False) as output:
            json.dump(layout, output)
            temp = output.name
        os.replace(temp, cache)
    except OSError:
        pass
    return layout


def _old_vyper_layout(binary, root, file_name, sources, run):
    """Infer old root slots and retain only variables confirmed by compiler IR."""
    ast_result = run('ast')
    ir_result = run('ir')
    if ast_result.returncode or ir_result.returncode:
        raise ValueError('Vyper AST or IR compilation failed')
    try:
        ast = json.loads(ast_result.stdout)['ast']
        body = ast if isinstance(ast, list) else ast['body']
    except (ValueError, KeyError, TypeError) as error:
        raise ValueError('invalid Vyper AST output') from error
    source = sources[file_name].encode('utf-8')
    declarations, changes = [], []
    slot = 0
    for node in body:
        if node.get('ast_type') != 'AnnAssign':
            continue
        name = node.get('target', {}).get('id')
        annotation = node.get('annotation', {})
        wrapper = annotation.get('func', {}).get('id')
        if wrapper in {'constant', 'immutable', 'event'} or name == 'implements':
            continue
        if not name:
            raise ValueError('unrecognized Vyper storage declaration')
        typ = annotation
        if wrapper == 'public':
            typ = annotation['args'][0]
        start, length, *_ = map(int, typ['src'].split(':'))
        label = source[start:start + length].decode('utf-8')
        declarations.append((name, slot, label))
        if wrapper != 'public':
            changes.append((start, length, name))
        slot += 1

    def references(ir):
        found = defaultdict(set)
        for number, name in re.findall(r'(?<![\w])([0-9]+)\s*<self\.([A-Za-z_]\w*)>', ir):
            found[name].add(int(number))
        return found

    observed = references(ir_result.stdout)
    missing = {name for name, _, _ in declarations if name not in observed}
    # Public getters expose otherwise unused variables without changing declarations or locks.
    # Compile separately if a complex type cannot have a public getter.
    def probe(selected):
        modified = source
        for start, length, name in reversed(changes):
            if name in selected:
                modified = modified[:start] + b'public(' + modified[start:start + length] + b')' + modified[start + length:]
        (root / file_name).write_bytes(modified)
        try:
            result = run('ir')
            return references(result.stdout) if result.returncode == 0 else {}
        finally:
            (root / file_name).write_bytes(source)
    if missing:
        extra = probe(missing)
        for name, values in extra.items():
            observed[name].update(values)
        for name in missing - extra.keys():
            for found_name, values in probe({name}).items():
                observed[found_name].update(values)

    raw, warnings = {}, []
    for name, expected, label in declarations:
        actual = observed.get(name, set())
        if actual == {expected}:
            raw[name] = {'slot': expected, 'type': label}
        else:
            warnings.append(f'Vyper IR could not verify {name} at slot {expected}; observed {sorted(actual)}')
    return raw, warnings


def _compile_vyper_layout(binary, file_name, sources_json):
    sources = json.loads(sources_json)
    with tempfile.TemporaryDirectory(prefix='mining_vyper_layout_') as directory:
        root = Path(directory)
        for name, content in sources.items():
            path = Path(name)
            if path.is_absolute() or '..' in path.parts:
                raise ValueError('unsafe Vyper source path')
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        def run(fmt):
            try:
                return subprocess.run([binary, '-f', fmt, '-p', str(root), str(root / file_name)],
                                      capture_output=True, text=True, timeout=180)
            except (OSError, subprocess.TimeoutExpired) as error:
                raise ValueError(f'Vyper layout compiler unavailable: {error}') from error
        result = run('layout')
        old_arrays = False
        warnings = []
        if result.returncode:
            if 'Unsupported format type' not in result.stderr + result.stdout:
                raise ValueError('Vyper layout compilation failed')
            verified_versions = {'vyper-v0.1.0-beta.16', 'vyper-v0.1.0-beta.17',
                                 'vyper-v0.2.4', 'vyper-v0.2.8', 'vyper-v0.2.12'}
            if Path(binary).name not in verified_versions:
                raise ValueError('Vyper version without layout has unverified allocation rules')
            raw, warnings = _old_vyper_layout(binary, root, file_name, sources, run)
            old_arrays = True
        else:
            try:
                raw = json.loads(result.stdout)
            except ValueError as error:
                raise ValueError('invalid Vyper layout output') from error
    raw = raw.get('storage_layout', raw)
    if not isinstance(raw, dict):
        raise ValueError('invalid Vyper storage layout')
    types, storage = {}, []
    def build(label):
        label = label.strip()
        # Some 0.3.1 outputs repeat the mapping suffix; use the first balanced type.
        if label.startswith(('HashMap[', 'map(')):
            opening = '[' if label.startswith('HashMap[') else '('
            closing = ']' if opening == '[' else ')'
            start = label.index(opening); depth = 0; comma = None; end = None
            for i in range(start + 1, len(label)):
                ch = label[i]
                if ch in '[(': depth += 1
                elif ch in '])':
                    if depth == 0: end = i; break
                    depth -= 1
                elif ch == ',' and depth == 0: comma = i
            if comma is None or end is None: raise ValueError(f'unknown Vyper type {label}')
            key = 'vyper:' + label[:end + 1]
            types[key] = {'encoding': 'mapping', 'numberOfBytes': '32', 'value': build(label[comma + 1:end]),
                          'vyper_key_supported': bool(re.fullmatch(r'(?:address|bool|u?int(?:\d+)?|bytes32)', label[start + 1:comma].strip()))}
            if not types[key]['vyper_key_supported']:
                warnings.append(f'unsupported Vyper mapping key type: {label[start + 1:comma].strip()}')
            return key
        match = re.fullmatch(r'(.+)\[(\d+)\]', label)
        key = 'vyper:' + label
        if match and match.group(1) not in ('Bytes', 'String'):
            base = build(match.group(1)); count = int(match.group(2))
            if types[base]['encoding'] == 'inplace':
                types[key] = {'encoding': 'inplace', 'numberOfBytes': str(32 if old_arrays else int(types[base]['numberOfBytes']) * count), 'base': base, 'ast_length': count, 'vyper_array': True, 'vyper_hashed_array': old_arrays}
                return key
        scalar = re.fullmatch(r'(?:address|bool|u?int(?:\d+)?|bytes\d+|decimal)', label)
        types[key] = {'encoding': 'inplace' if scalar else 'opaque', 'numberOfBytes': '32'}
        if not scalar:
            warnings.append(f'unsupported Vyper type: {label}')
        return key
    version_match = re.search(r'vyper-v(\d+)\.(\d+)\.(\d+)', Path(binary).name)
    version = tuple(map(int, version_match.groups())) if version_match else None
    for name, entry in raw.items():
        if not isinstance(entry, dict) or 'slot' not in entry or entry.get('location', 'storage') != 'storage': continue
        if entry.get('type') == 'nonreentrant lock' and version and (0, 2, 15) <= version <= (0, 3, 0):
            warnings.append(f'Vyper nonreentrant lock allocation may differ from layout: {name}')
            continue
        storage.append({'label': name, 'slot': str(entry['slot']), 'offset': 0, 'type': build(entry['type'])})
    return {'storage': storage, 'types': types, 'warnings': sorted(set(warnings))}


from proxy_templates import identify_proxy


class Material:
    def __init__(self, dataset: Path, ref: str, creation=False, contract=None):
        self.ref = ref
        self.base = dataset / ref
        provenance = input_json(self.base / 'provenance.json', 'missing_compiled_material')
        self.vyper_immutables_unverified_length = provenance.get('vyper_immutables_unverified_length') is True
        self.fq_name = contract or provenance.get('fully_qualified_name')
        if not isinstance(self.fq_name, str) or ':' not in self.fq_name:
            raise TraceError('missing_compiled_material', 'missing fully qualified contract name')
        self.file_name, self.contract_name = self.fq_name.rsplit(':', 1)
        self.standard_input = input_json(self.base / 'standard_input.json', 'missing_compiled_material')
        self.language = self.standard_input.get('language', 'Solidity')
        self.template_name = provenance.get('template_proxy')
        self.standard_output = input_json(self.base / 'standard_output.json', 'missing_compiled_material')
        self.artifact = self.standard_output.get('contracts', {}).get(self.file_name, {}).get(self.contract_name)
        if not isinstance(self.artifact, dict):
            raise TraceError('missing_compiled_material', self.fq_name)
        self.creation = creation
        bytecode = self.artifact.get('evm', {}).get('bytecode' if creation else 'deployedBytecode', {})
        raw_code = bytecode.get('object', '')
        self.unlinked_spans = [span for span in _link_spans(bytecode)
            if not re.fullmatch(r'[0-9a-fA-F]*', raw_code[2 * span['start']:2 * (span['start'] + span['length'])])]
        self.code, self.pc_map = _pc_to_instruction(raw_code, self.unlinked_spans)
        if self.template_name and (self.language != 'TemplateProxy' or identify_proxy(raw_code) != self.template_name):
            raise TraceError('missing_compiled_material', 'invalid proxy template')
        self.source_map = [] if self.language in {'Vyper', 'TemplateProxy'} else _expand_source_map(bytecode.get('sourceMap', ''))
        self.file_by_id = {v.get('id'): k for k, v in self.standard_output.get('sources', {}).items()}
        self.sources = {name: item.get('content', '').encode('utf-8') for name, item in self.standard_input.get('sources', {}).items()}
        self.generated = set()
        self.nodes = []
        for name, item in self.standard_output.get('sources', {}).items():
            ast = item.get('ast') or item.get('legacyAST', {})
            if ast:
                self.nodes.extend(_walk_ast(ast if 'nodeType' in ast else _legacy_ast(ast)))
        for item in bytecode.get('generatedSources', []):
            self.generated.add(item['id'])
            self.file_by_id[item['id']] = item['name']
            self.sources[item['name']] = item.get('contents', '').encode('utf-8')
            self.nodes.extend(_walk_ast(item.get('ast', {})))
        self.is_library = any(n.get('nodeType') == 'ContractDefinition' and n.get('name') == self.contract_name
                              and self.file_by_id.get((_parse_src(n.get('src')) or (0, 0, None))[2]) == self.file_name
                              and n.get('contractKind') == 'library' for n in self.nodes)
        self.functions = [n for n in self.nodes if n.get('nodeType') in {'FunctionDefinition', 'ModifierDefinition', 'YulFunctionDefinition'}]
        self.statements = [n for n in self.nodes if n.get('nodeType', '').endswith('Statement') and _parse_src(n.get('src'))]
        self._locations = {}
        self._conditions = {}
        self.abi_by_selector = {}
        self.event_by_topic = {}
        for item in self.artifact.get('abi', []):
            if item.get('type') == 'function':
                signature = abi_signature(item)
                self.abi_by_selector[selector(signature)] = (signature, item)
            elif item.get('type') == 'event' and not item.get('anonymous'):
                signature = abi_signature(item)
                self.event_by_topic[event_topic(signature)] = (signature, item)
        self.layout = self.artifact.get('storageLayout', {})
        self.layout_errors = []
        if not self.layout and self.language in {'Solidity', 'Vyper'}:
            try:
                if self.language == 'Solidity':
                    self.layout = _infer_contract_layout(self.nodes, self.file_name, self.contract_name, self.file_by_id)
                else:
                    version = str(provenance.get('compiler_version', '')).removeprefix('vyper:').removeprefix('v').split('+')[0]
                    if not re.fullmatch(r'\d+\.\d+\.\d+(?:-beta\.\d+)?', version):
                        raise ValueError('unknown Vyper compiler version')
                    binary = dataset / 'shared_materials' / 'compilers' / ('vyper-v' + version)
                    self.layout = _vyper_layout(str(binary.resolve()), self.file_name,
                        json.dumps({name: value.decode('utf-8') for name, value in self.sources.items()}, sort_keys=True))
                    self.layout_errors.extend(self.layout.get('warnings', []))
            except (ValueError, KeyError, TypeError) as error:
                self.layout_errors.append(str(error))
        self.transient_layout = self.artifact.get('transientStorageLayout', {})
        self.storage_by_slot = defaultdict(list)
        for item in self.layout.get('storage', []):
            self.storage_by_slot[int(item['slot'])].append(item)
        self._names = {}

    def text(self, src):
        if not src:
            return ''
        start, length, file_id = src
        raw = self.sources.get(self.file_by_id.get(file_id), b'')
        return raw[start:start + length].decode('utf-8', errors='replace')

    def location(self, pc):
        if pc in self._locations:
            return self._locations[pc]
        index = self.pc_map.get(pc)
        if index is None or index >= len(self.source_map):
            return None
        start, length, file_id, jump, modifier = self.source_map[index]
        loc = (start, length, file_id)
        functions = [n for n in self.functions if _contains(_parse_src(n.get('src')), loc)]
        result = {'file': self.file_by_id.get(file_id), 'file_id': file_id, 'start': start, 'length': length,
                'jump': jump, 'modifier_depth': modifier,
                'function': min(functions, key=lambda n: _parse_src(n['src'])[1]) if functions else None,
                'category': 'COMPILER' if file_id < 0 or file_id in self.generated else 'USER' if functions else 'DISPATCH'}
        if result['category'] == 'USER':
            statements = [n for n in self.statements if _contains(_parse_src(n['src']), loc)]
            if statements:
                result['statement'] = min(statements, key=lambda n: _parse_src(n['src'])[1])
        self._locations[pc] = result
        return result

    def function_for_frame(self, frame):
        payload = frame.node.get('input', '0x')
        creation = frame.node.get('type', '').upper() in {'CREATE', 'CREATE2'}
        if creation:
            abi = next((v for v in self.artifact.get('abi', []) if v.get('type') == 'constructor'), {'inputs': []})
            signature, selected, raw = frame.node['type'].upper(), None, payload[2 + len(self.code) * 2:]
            raw = '0x' + raw
        else:
            selected = payload[:10].lower() if len(payload) >= 10 else None
            signature, abi = self.abi_by_selector.get(selected, (unknown_signature(frame.node), {'inputs': [], 'outputs': []}))
            raw = '0x' + payload[10:] if selected else '0x'
        result = {'selector': selected, 'signature': signature, 'name': abi.get('name', 'constructor' if creation else signature),
                  'inputs': abi.get('inputs', []), 'outputs': abi.get('outputs', []),
                  'arguments': [], 'value': frame.msg_value, 'input': payload}
        try:
            result['arguments'] = decode(result['inputs'], raw)
            result['decoded_return'] = decode(result['outputs'], frame.node.get('output', '0x')) if not frame.error else []
            result['abi_decoded'] = selected in self.abi_by_selector or creation
        except (ValueError, TypeError, UnicodeError):
            result['abi_decoded'] = False
        return result

    def matches_code(self, payload, code_address=None):
        actual = bytes.fromhex(payload.removeprefix('0x'))
        bytecode = self.artifact.get('evm', {}).get('bytecode' if self.creation else 'deployedBytecode', {})
        if not self.creation and self.language == 'TemplateProxy':
            return actual == self.code
        if not self.creation and self.language == 'Vyper':
            extra = len(actual) - len(self.code)
            size = self.artifact.get('vyperImmutableSize')
            if extra < 0 or actual[:len(self.code)] != self.code:
                return False
            return extra == 0 or (size == extra if size is not None else self.vyper_immutables_unverified_length)
        library_guard = (not self.creation and self.code.startswith(b'\x73' + bytes(20)) and
                         (self.is_library or self.code.startswith(b'\x73' + bytes(20) + b'\x30\x14')))
        if library_guard:
            if (len(actual) != len(self.code) or not code_address or
                    actual[1:21] != bytes.fromhex(code_address.removeprefix('0x'))):
                return False
        if len(actual) < len(self.code) or not self.creation and len(actual) != len(self.code):
            return False
        ignore = set()
        # Creation bytecode can end with the complete embedded runtime. Its
        # metadata trailer is data copied into the deployed code, not constructor
        # arguments; only ignore it when that compiled runtime is an exact suffix.
        metadata_end = len(self.code)
        embedded_runtime = False
        runtime_start = 0
        if self.creation:
            runtime = self.artifact.get('evm', {}).get('deployedBytecode', {}).get('object', '')
            try:
                runtime_code = bytes.fromhex(runtime.removeprefix('0x'))
                embedded_runtime = bool(runtime_code) and self.code.endswith(runtime_code)
                if embedded_runtime:
                    runtime_start = metadata_end - len(runtime_code)
            except ValueError:
                pass
        if (not self.creation or embedded_runtime) and metadata_end >= 2:
            metadata_bytes = int.from_bytes(actual[metadata_end - 2:metadata_end], 'big') + 2
            compiled_metadata_bytes = int.from_bytes(self.code[metadata_end - 2:metadata_end], 'big') + 2
            start = metadata_end - metadata_bytes
            if (metadata_bytes == compiled_metadata_bytes and start > 0 and start >= runtime_start and
                    0xa0 <= actual[start] <= 0xbf and 0xa0 <= self.code[start] <= 0xbf):
                ignore.update(range(start, metadata_end))
        if library_guard:
            metadata_bytes = int.from_bytes(actual[-2:], 'big') + 2
            if metadata_bytes > len(actual):
                return False
            ignore.update(range(len(actual) - metadata_bytes, len(actual)))
            ignore.update(range(1, 21))
            for span in _link_spans(bytecode):
                ignore.update(range(span['start'], span['start'] + span['length']))
        for spans in bytecode.get('immutableReferences', {}).values() if not self.creation else []:
            for span in spans:
                ignore.update(range(span['start'], span['start'] + span['length']))
        for span in self.unlinked_spans:
            ignore.update(range(span['start'], span['start'] + span['length']))
        return all(left == right or i in ignore for i, (left, right) in enumerate(zip(actual, self.code)))

    def verify_code(self, payload, code_address=None):
        if not self.matches_code(payload, code_address):
            raise TraceError('code_version_mismatch', self.fq_name)

    def linked_values(self, payload):
        raw = bytes.fromhex(payload.removeprefix('0x'))
        return [raw[s['start']:s['start'] + s['length']].hex() for s in self.unlinked_spans]

    def verify_steps(self, frame, payload=None):
        actual = bytes.fromhex(payload.removeprefix('0x')) if payload is not None else self.code
        if frame.steps and int(frame.steps[0][1]['pc']) != 0:
            raise TraceError('incomplete_opcode_trace', f'frame {frame.frame_id} is missing its entry')
        opcodes = {'STOP': 0x00, 'JUMP': 0x56, 'JUMPI': 0x57, 'JUMPDEST': 0x5b,
                   'SLOAD': 0x54, 'SSTORE': 0x55, 'TLOAD': 0x5c, 'TSTORE': 0x5d,
                   'BALANCE': 0x31, 'SELFBALANCE': 0x47, 'CALLER': 0x33, 'ADDRESS': 0x30,
                   'CALLVALUE': 0x34, 'CALL': 0xf1, 'CALLCODE': 0xf2, 'DELEGATECALL': 0xf4,
                   'STATICCALL': 0xfa, 'CREATE': 0xf0, 'CREATE2': 0xf5, 'SELFDESTRUCT': 0xff,
                   'LOG0': 0xa0, 'LOG1': 0xa1, 'LOG2': 0xa2, 'LOG3': 0xa3, 'LOG4': 0xa4}
        if getattr(self, 'template_name', None):
            opcodes.update({'CALLDATASIZE': 0x36, 'CALLDATACOPY': 0x37, 'RETURNDATASIZE': 0x3d,
                            'RETURNDATACOPY': 0x3e, 'GAS': 0x5a, 'RETURN': 0xf3, 'REVERT': 0xfd})
            opcodes.update({f'DUP{i}': 0x7f + i for i in range(1, 17)})
            opcodes.update({f'SWAP{i}': 0x8f + i for i in range(1, 17)})
        for _, step in frame.steps:
            pc = int(step['pc'])
            expected = opcodes.get(step['op'])
            if step['op'].startswith('PUSH'):
                expected = 0x5f + int(step['op'][4:])
            if getattr(self, 'template_name', None) and expected is None:
                raise TraceError('code_version_mismatch', f'{self.fq_name} unknown opcode {step["op"]}')
            if pc not in self.pc_map or pc >= len(actual) or self.code[pc] != actual[pc] or expected is not None and self.code[pc] != expected:
                raise TraceError('code_version_mismatch', f'{self.fq_name} pc {pc}')
        if frame.steps and not frame.error:
            last = frame.steps[-1][1]
            op = self.code[int(last['pc'])]
            after = int(last['pc']) + 1 + (op - 0x5f if 0x60 <= op <= 0x7f else 0)
            if last['op'] not in {'STOP', 'RETURN', 'SELFDESTRUCT'} and after < len(self.code):
                raise TraceError('incomplete_opcode_trace', f'successful frame {frame.frame_id} has no terminal execution')

    def _index_names(self, candidates, transient):
        layout = self.transient_layout if transient else self.layout
        types = dict(layout.get('types') or {})
        namespaces = []
        if not transient:
            if not hasattr(self, '_namespace_types'):
                self._namespace_types, self.namespace_layout_errors = {}, []
                for node in self.nodes:
                    if node.get('nodeType') != 'StructDefinition':
                        continue
                    doc = node.get('documentation') or ''
                    doc = doc.get('text', '') if isinstance(doc, dict) else doc
                    match = re.search(r'@custom:storage-location\s+erc7201:([^\s*]+)', doc)
                    if not match:
                        continue
                    namespace = match.group(1)
                    type_id = next((key for key, info in types.items() if info.get('members') and
                                    info.get('label', '').removeprefix('struct ') == node.get('canonicalName', node.get('name'))), None)
                    if not type_id:
                        try:
                            type_id, inferred = _infer_namespace_types(node, self.nodes)
                            types.update(inferred)
                            self._namespace_types.update(inferred)
                        except ValueError as error:
                            self.namespace_layout_errors.append({'namespace': namespace, 'reason': str(error)})
                            continue
                    namespaces.append((namespace, type_id))
                self._namespaces = namespaces
            types.update(self._namespace_types)
            namespaces = self._namespaces
            self._storage_types = types
        index, arrays, fields = defaultdict(list), [], defaultdict(list)
        name_types = defaultdict(set)
        candidate_set = set(candidates)

        def expand(type_id, base, name, depth, offset=0, can_expand_nested=True):
            info = types.get(type_id, {})
            encoding = info.get('encoding')
            base %= 1 << 256
            if encoding == 'mapping':
                if not info.get('vyper_key_supported', True) or depth >= 2 or depth and not can_expand_nested:
                    return
                for key in candidates:
                    slot_bytes = keccak256(base.to_bytes(32, 'big') + key if getattr(self, 'language', None) == 'Vyper' else key + base.to_bytes(32, 'big'))
                    # Nested mappings are explored only when the first hash was
                    # observed in the trace, preventing quadratic expansion.
                    expand(info['value'], int.from_bytes(slot_bytes, 'big'), name + '[0x' + key.hex() + ']',
                           depth + 1, can_expand_nested=slot_bytes in candidate_set)
            elif info.get('members'):
                for member in info['members']:
                    expand(member['type'], base + int(member['slot']), name + '.' + member['label'], depth, int(member.get('offset', 0)), can_expand_nested)
            elif 'ast_length' in info:
                if info.get('vyper_hashed_array'):
                    base = int.from_bytes(keccak256(base.to_bytes(32, 'big')), 'big')
                element = types[info['base']]
                size = int(element['numberOfBytes'])
                packed = not info.get('vyper_array') and element['encoding'] == 'inplace' and size < 32 and not element.get('base') and not element.get('members')
                for i in range(info['ast_length']):
                    item_slot = i // (32 // size) if packed else i * ((size + 31) // 32)
                    item_offset = (i % (32 // size)) * size if packed else 0
                    expand(info['base'], base + item_slot, f'{name}[{i}]', depth, item_offset, can_expand_nested)
            else:
                size = int(info.get('numberOfBytes', 32))
                if info.get('label'):
                    name_types[name].add(info['label'])
                for slot_offset in range(1 if encoding in {'dynamic_array', 'bytes'} else (size + 31) // 32):
                    index[(base + slot_offset) % (1 << 256)].append(name)
                if encoding == 'inplace' and size < 32 and not info.get('base'):
                    fields[base].append((offset, size, name))
                if encoding == 'dynamic_array':
                    arrays.append((int.from_bytes(keccak256(base.to_bytes(32, 'big')), 'big'), name, info))
        for item in layout.get('storage', []):
            expand(item['type'], int(item['slot']), item['label'], 0, int(item.get('offset', 0)))
        if not transient:
            for namespace, type_id in namespaces:
                first = (int.from_bytes(keccak256(namespace.encode()), 'big') - 1) % (1 << 256)
                base = int.from_bytes(keccak256(first.to_bytes(32, 'big')), 'big') & ~255
                expand(type_id, base, namespace, 0)
        self._indexed_name_types = name_types
        return index, arrays, fields

    def name_slot(self, slot, candidates, transient=False):
        if not transient and slot in STANDARD_SLOTS:
            return [STANDARD_SLOTS[slot]]
        cache_key = (tuple(sorted(candidates)), transient)
        if cache_key not in self._names:
            if len(self._names) >= 2:
                old_key = next(iter(self._names))
                self._names.pop(old_key)
                getattr(self, '_name_types', {}).pop(old_key, None)
            self._names[cache_key] = self._index_names(candidates, transient)
            if not hasattr(self, '_name_types'):
                self._name_types = {}
            self._name_types[cache_key] = self._indexed_name_types
        index, arrays, fields = self._names[cache_key]
        names = index.get(slot)
        if names:
            return list(dict.fromkeys(names))
        layout = self.transient_layout if transient else self.layout
        types = (layout.get('types') or {}) if transient else self._storage_types
        for start, label, info in arrays:
            delta = (slot - start) % (1 << 256)
            if delta >= 1 << 32:
                continue
            base_type = types.get(info.get('base'), {})
            if base_type.get('encoding') not in {None, 'inplace'} or base_type.get('base'):
                continue
            size = int(base_type.get('numberOfBytes', 32))
            if size < 32:
                count = 32 // size
                if re.fullmatch(r'int(?:[0-9]+)?', base_type.get('label', '')):
                    names = [f'{label}[{delta * count + i}]' for i in range(count)]
                    index[slot] = names
                    fields[slot] = [(i * size, size, name) for i, name in enumerate(names)]
                    for name in names:
                        self._name_types[cache_key][name].add(base_type['label'])
                    return names
                return [f'{label}[{delta * count}…{delta * count + count - 1}]']
            width = (size + 31) // 32
            name = f'{label}[{delta // width}]'
            if base_type.get('members'):
                members = [m for m in base_type['members'] if int(m['slot']) == delta % width]
                if members and all(not types.get(m['type'], {}).get('members') and types.get(m['type'], {}).get('encoding') == 'inplace' for m in members):
                    names = [name + '.' + m['label'] for m in members]
                    for member, member_name in zip(members, names):
                        member_type = types.get(member['type'], {}).get('label')
                        if member_type:
                            self._name_types[cache_key][member_name].add(member_type)
                    if any(re.fullmatch(r'int(?:[0-9]+)?', types.get(m['type'], {}).get('label', '')) for m in members):
                        field_rows = [(int(m.get('offset', 0)), int(types[m['type']].get('numberOfBytes', 32)), n)
                                      for m, n in zip(members, names)]
                        if all(size < 32 for _, size, _ in field_rows):
                            index[slot], fields[slot] = names, field_rows
                    return names
                continue
            if base_type.get('label'):
                self._name_types[cache_key][name].add(base_type['label'])
            return [name]
        return [f'unnamed_slot(0x{slot:064x})']

    def slot_type(self, names, candidates, transient=False):
        name_types = getattr(self, '_name_types', {}).get((tuple(sorted(candidates)), transient), {})
        labels = set().union(*(name_types.get(name, set()) for name in names))
        return next(iter(labels)) if len(names) == 1 and len(labels) == 1 else None

    def condition_for(self, loc):
        region = (loc['start'], loc['length'], loc['file_id'])
        if region in self._conditions:
            return self._conditions[region]
        candidates = []
        for node in self.nodes:
            kind = node.get('nodeType')
            expression = node.get('expression', {})
            condition = None
            if kind in {'IfStatement', 'ForStatement', 'WhileStatement', 'DoWhileStatement', 'Conditional'}:
                condition = node.get('condition')
            elif kind == 'ExpressionStatement' and expression.get('nodeType') == 'FunctionCall' and expression.get('expression', {}).get('name') in {'require', 'assert'}:
                node = {**node, 'check_kind': expression['expression']['name']}
                condition = (expression.get('arguments') or [None])[0]
            elif kind == 'BinaryOperation' and node.get('operator') in {'&&', '||'}:
                condition = node
            if condition and (_contains(_parse_src(condition.get('src')), region) or _parse_src(node.get('src')) == region):
                candidates.append((node, condition))
        checks = [pair for pair in candidates if pair[0].get('check_kind') or
                  pair[0].get('nodeType') == 'IfStatement' and not pair[0].get('falseBody') and _reverting_body(pair[0].get('trueBody'))]
        result = min(checks or candidates, key=lambda pair: _parse_src(pair[0]['src'])[1]) if candidates else None
        self._conditions[region] = result
        return result

    def _failure_block(self, pc, node):
        """Only an unambiguous, source-associated linear revert block is evidence."""
        associated = False
        for _ in range(40):
            if pc not in self.pc_map:
                return False
            op = self.code[pc]
            loc = self.location(pc)
            if loc and loc['category'] == 'USER':
                region = (loc['start'], loc['length'], loc['file_id'])
                if not _contains(_parse_src(node['src']), region):
                    return False
                associated = True
            elif loc and loc['category'] == 'COMPILER':
                return False
            if op in {0xfd, 0xfe}:
                return associated
            if op in {0x56, 0x57, 0x00, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xfa, 0xff}:
                return False
            pc += 1 + (op - 0x5f if 0x60 <= op <= 0x7f else 0)
        return False


def _next_user_location(frame, position, material):
    for cursor in range(position + 1, len(frame.steps)):
        _, step = frame.steps[cursor]
        loc = material.location(int(step['pc']))
        if loc and loc['category'] == 'USER' and step['op'] not in {'JUMPDEST', 'JUMP'}:
            return loc
        if step['op'] in CALL_OPS | {'JUMPI', 'REVERT', 'RETURN', 'STOP', 'INVALID', 'SELFDESTRUCT'}:
            break
    return None


def _observed_check_result(frame, position, material, node, condition):
    """Prove a check's local continuation, never infer from final frame status."""
    if any(n.get('nodeType') == 'FunctionCall' for n in _walk_ast(condition)):
        return 'UNKNOWN', None  # Call success/ABI checks can share the source span.
    check_src = _parse_src(node['src'])
    owner = material.location(int(frame.steps[position][1]['pc'])).get('function')
    owner_src = _parse_src(owner.get('src')) if owner else None
    for cursor in range(position + 1, len(frame.steps)):
        _, step = frame.steps[cursor]
        if step.get('error'):
            break
        op = step['op']
        loc = material.location(int(step['pc']))
        region = (loc['start'], loc['length'], loc['file_id']) if loc else None
        if loc and loc['category'] == 'USER' and op != 'JUMPDEST':
            if not _contains(check_src, region):
                if _contains(owner_src, region) and region[0] >= check_src[0] + check_src[1]:
                    return True, 'observed_source_success_continuation'
                break
            if op == 'REVERT':
                return False, 'observed_source_associated_revert'
        if op in CALL_OPS | {'JUMPI', 'SSTORE', 'TSTORE', 'RETURN', 'STOP', 'INVALID', 'SELFDESTRUCT', 'REVERT'} or op.startswith('LOG'):
            break
    return 'UNKNOWN', None


def _reverting_body(node):
    if not node:
        return False
    if node.get('nodeType') == 'Block':
        statements = node.get('statements', [])
        return len(statements) == 1 and _reverting_body(statements[0])
    return node.get('nodeType') == 'RevertStatement'


def failed_instruction_attempts(frame, logs):
    result = []
    for i, step in frame.steps:
        if step['op'] != 'JUMPI' and not step['op'].startswith('LOG'):
            continue
        if not step.get('error') and i + 1 < len(logs) and logs[i + 1]['depth'] == step['depth']:
            continue
        result.append({'op': 'ATTEMPT', 'attempted_op': step['op'], 'pc': int(step['pc']),
            'trace_index': i, 'completed': False,
            'reason': step.get('error') or frame.error or 'no_same_frame_successor'})
    return result


def path_conditions(frame, material, logs, reads):
    decisions, conditions = [], []
    if not material:
        return decisions, conditions
    window_start = frame.begin
    user_context = None
    for position, (i, step) in enumerate(frame.steps):
        location = material.location(int(step['pc']))
        if location and location['category'] == 'USER':
            statement = location.get('statement')
            if statement:
                user_context = {'text': material.text(_parse_src(statement['src'])), 'trace_index': i}
        if step['op'] != 'JUMPI':
            continue
        if step.get('error') or i + 1 >= len(logs) or int(logs[i + 1]['depth']) != int(step['depth']):
            decisions.append({'pc': int(step['pc']), 'trace_index': i, 'taken': None, 'completed': False,
                'category': location['category'] if location else 'UNMAPPED',
                'reason': step.get('error') or frame.error or 'no_same_frame_successor'})
            continue
        values = stack(step)
        loc = location
        if not loc:
            decisions.append({'pc': int(step['pc']), 'taken': values[-2] != 0, 'trace_index': i,
                              'category': 'UNMAPPED', 'condition_resolution': 'vyper_source_analysis_unavailable' if material.language == 'Vyper' else 'missing_source_location'})
            continue
        if loc['category'] == 'DISPATCH':
            continue
        decision = {'pc': int(step['pc']), 'taken': values[-2] != 0, 'trace_index': i, 'category': loc['category']}
        decisions.append(decision)
        pair = material.condition_for(loc) if loc['category'] == 'USER' else None
        if not pair:
            decision['condition_resolution'] = 'compiler_check' if loc['category'] == 'COMPILER' else 'no_source_condition'
            if loc['category'] == 'COMPILER':
                decision.update(generated_function=(loc.get('function') or {}).get('name'), preceding_user_context=user_context)
            continue
        node, condition = pair
        cond_src = _parse_src(condition['src'])
        following = _next_user_location(frame, position, material)
        following_region = (following['start'], following['length'], following['file_id']) if following else None
        partial = bool(_contains(cond_src, following_region))
        boundary_known = following_region is not None and not partial
        outcome, evidence = 'UNKNOWN', None
        if not frame.error and node.get('check_kind'):
            outcome, evidence = True, 'successful_frame_check'
        elif (not frame.error and node.get('nodeType') == 'IfStatement' and not node.get('falseBody')
              and _reverting_body(node.get('trueBody'))):
            outcome, evidence = False, 'successful_frame_reverting_branch'
        elif not partial and node.get('check_kind') and not any(n.get('nodeType') == 'FunctionCall' for n in _walk_ast(condition)):
            failure_taken = material._failure_block(values[-1], node)
            failure_fallthrough = material._failure_block(int(step['pc']) + 1, node)
            if failure_taken != failure_fallthrough:
                outcome = not (decision['taken'] == failure_taken)
                evidence = 'unique_source_associated_failure_successor'
            if outcome == 'UNKNOWN':
                outcome, evidence = _observed_check_result(frame, position, material, node, condition)
        elif not partial:
            true_body = node.get('trueBody') or node.get('body') or node.get('trueExpression')
            false_body = node.get('falseBody') or node.get('falseExpression')
            if true_body and _contains(_parse_src(true_body.get('src')), following_region):
                outcome, evidence = True, 'source_true_successor'
            elif false_body and _contains(_parse_src(false_body.get('src')), following_region):
                outcome, evidence = False, 'source_false_successor'
            elif (node.get('nodeType') == 'IfStatement' and not false_body and _reverting_body(true_body)
                    and following_region and following_region[2] == cond_src[2]
                    and _contains(_parse_src((loc.get('function') or {}).get('src')), following_region)
                    and following_region[0] >= _parse_src(node['src'])[0] + _parse_src(node['src'])[1]):
                outcome, evidence = False, 'source_continuation_after_reverting_branch'
        observed = [r for r in reads if r['frame_id'] == frame.frame_id and window_start <= r['trace_index'] <= i]
        returns = [{'frame_id': c['frame'].frame_id, 'output': c['frame'].node.get('output'), 'successful': not bool(c['frame'].error)}
                   for c in frame.calls if c['frame'] and window_start <= c['frame'].end <= i]
        record = {**decision, 'condition_id': node.get('id'), 'text': material.text(_parse_src(node['src'])),
                  'condition_text': material.text(cond_src), 'outcome': outcome, 'evidence': evidence,
                  'partial': partial, 'window': [window_start, i], 'window_approximate': not boundary_known,
                  'observations': observed, 'call_returns': returns}
        conditions.append(record)
        if boundary_known:
            window_start = i + 1
    # Contradictory source interpretations must not be presented as definite truth.
    grouped = defaultdict(list)
    for record in conditions:
        grouped[(record['pc'], record['taken'], record['condition_id'])].append(record)
    for group in grouped.values():
        if len({r['outcome'] for r in group if isinstance(r['outcome'], bool)}) > 1:
            for record in group:
                if record.get('evidence') not in {'successful_frame_check', 'successful_frame_reverting_branch'}:
                    record.update(outcome='UNKNOWN', evidence=None)
    return decisions, conditions


def reconcile_conditions(instances):
    interpretations = defaultdict(list)
    for instance in instances:
        for condition in instance['conditions']:
            key = (instance['code_version'], condition['pc'], condition['taken'], condition['condition_id'])
            interpretations[key].append(condition)
    conflicts = {key for key, values in interpretations.items()
                 if len({v['outcome'] for v in values if isinstance(v['outcome'], bool)}) > 1}
    for instance in instances:
        for condition in instance['conditions'] + [op for op in instance['timeline'] if op['op'] == 'CHECK']:
            key = (instance['code_version'], condition['pc'], condition['taken'], condition['condition_id'])
            if key in conflicts and condition.get('evidence') not in {'successful_frame_check', 'successful_frame_reverting_branch'}:
                condition.update(outcome='UNKNOWN', evidence=None, interpretation_conflict=True)


class Materials:
    def __init__(self, dataset):
        self.dataset, self.cache = dataset, {}

    def get(self, ref, creation=False):
        if not ref:
            return None
        key = (ref, creation)
        if key not in self.cache:
            self.cache[key] = Material(self.dataset, ref, creation)
        return self.cache[key]

    def creation(self, payload, refs):
        matches = []
        identities = set()
        for ref in sorted(set(refs)):
            source = self.get(ref, True)
            for filename, contracts in source.standard_output.get('contracts', {}).items():
                for name in contracts:
                    key = (ref, True, filename + ':' + name)
                    if key not in self.cache:
                        self.cache[key] = Material(self.dataset, ref, True, key[2])
                    material = self.cache[key]
                    identity = (material.fq_name, material.code)
                    if material.code and material.matches_code(payload) and identity not in identities:
                        matches.append(material)
                        identities.add(identity)
        if len(matches) != 1:
            raise TraceError('missing_creation_material', 'initcode has no unique compiled material')
        return matches[0]


def _decode_event(material, raw):
    topic = (raw.get('topics') or [None])[0]
    found = material.event_by_topic.get(topic) if material else None
    if not found:
        return {'signature': topic, 'decoded': False}
    signature, abi = found
    indexed = iter(raw.get('topics', [])[1:])
    plain = decode([p for p in abi['inputs'] if not p.get('indexed')], raw.get('data', '0x'))
    plain = iter(plain)
    arguments = []
    for part in abi['inputs']:
        if part.get('indexed'):
            value = next(indexed)
            if part['type'] in {'string', 'bytes', 'tuple'} or '[' in part['type']:
                arguments.append({'name': part.get('name'), 'type': part['type'], 'hash': value})
            else:
                arguments.extend(decode([part], value))
        else:
            arguments.append(next(plain))
    return {'signature': signature, 'arguments': arguments, 'decoded': True}


def frame_events(frame, material, logs):
    operations = [(i, s) for i, s in frame.steps if s['op'].startswith('LOG') and not s.get('error')
                  and i + 1 < len(logs) and int(logs[i + 1]['depth']) == int(s['depth'])]
    saved = frame.node.get('logs', [])
    if frame.committed and len(operations) != len(saved):
        raise TraceError('event_alignment_failure', f'LOG/log count differs in {frame.frame_id}')
    result = []
    for number, (i, step) in enumerate(operations):
        values, count = stack(step), int(step['op'][3:])
        topics = [f'0x{v:064x}' for v in list(reversed(values[:-2]))[:count]]
        event = {'trace_index': i, 'topics': topics, 'data_length': values[-2],
                 'address': frame.storage_address, 'reverted': not frame.committed, 'data_unavailable': not frame.committed}
        if frame.committed:
            raw = saved[number]
            if address(raw.get('address', frame.storage_address)) != frame.storage_address or raw.get('topics', []) != topics or len(bytes.fromhex(raw.get('data', '0x')[2:])) != values[-2]:
                raise TraceError('event_alignment_failure', f'LOG/log contents differ at {i}')
            event['data'] = raw.get('data', '0x')
            try:
                event.update(_decode_event(material, raw))
            except (ValueError, IndexError, StopIteration, UnicodeError):
                event['decoded'] = False
        result.append(event)
    return result


def _role_name(name, frame, function):
    aliases = {int(frame.storage_address, 16): 'address(this)', int(frame.sender, 16): 'msg.sender'}
    for argument in reversed(function.get('arguments', [])):
        if argument['type'] == 'address' or argument['type'].startswith(('uint', 'int')) and '[' not in argument['type']:
            aliases[hex_int(argument['value']) if isinstance(argument['value'], str) else argument['value']] = argument['name']
    return re.sub(r'\[0x([0-9a-f]{64})\]', lambda m: '[' + str(aliases.get(int(m[1], 16), '0x' + m[1])) + ']', name)


def _base_name(label):
    return label if label.startswith('unnamed_slot(0x') else re.sub(r'\[[^\]]*\]', '', label)


def build_templates(instances):
    reconcile_conditions(instances)
    grouped = {}
    for instance in instances:
        calls = list(dict.fromkeys((c['pc'], c['callee_function']) for c in instance['calls'] if c['callee_instance_id'] is not None))
        path = sorted({(d['pc'], d['taken']) for d in instance['path']['decisions'] if d.get('completed', True)})
        writes = sorted({'unnamed_slot' if r['label'].startswith('unnamed_slot(0x') else _base_name(r['label']) for r in instance['effects']})
        key = [instance['project_id'], instance['function']['signature'], instance.get('return', {}).get('successful', not bool(instance.get('analysis', {}).get('error'))), writes]
        template_id = stable_id('bt', key)
        if template_id not in grouped:
            grouped[template_id] = {'template_id': template_id, 'project_id': instance['project_id'],
                'code_version': instance['code_version'], 'function': instance['function'],
                'path': {'path_id': instance['path'].get('path_id', stable_id('path', path)), 'decisions': path},
                'conditions': instance['conditions'], 'normalized_behavior': [{'op': 'WRITE_STATE', 'label': name} for name in writes] + [{'op': 'CALL', 'pc': pc, 'callee_function': signature} for pc, signature in calls],
                'effects': instance['effects'], 'events': instance['events'], 'instance_ids': [],
                'analysis': {'analyzer_version': ANALYZER_VERSION, 'canonicalization': 'project, function, success, written variable base names'}}
        grouped[template_id]['instance_ids'].append(instance['instance_id'])
    return sorted(grouped.values(), key=lambda x: x['template_id'])


def storage_slot_material(frame, material_by_frame, materials, refs, slot, candidates, transient=False):
    """Prefer executing code; fall back to the storage owner for delegatecall."""
    material = material_by_frame.get(frame.frame_id)
    names = material.name_slot(slot, candidates, transient) if material else [f'unnamed_slot(0x{slot:064x})']
    if frame.node.get('type') == 'DELEGATECALL' and all(name.startswith('unnamed_slot(') for name in names):
        owner = frame.parent
        while owner and owner.code_address != frame.storage_address:
            owner = owner.parent
        fallback = material_by_frame.get(owner.frame_id) if owner else materials.get(refs.get(frame.storage_address))
        if fallback:
            fallback_names = fallback.name_slot(slot, candidates, transient)
            if not all(name.startswith('unnamed_slot(') for name in fallback_names):
                return fallback, fallback_names
    return material, names


def mine_trace(transaction, opcode, call, materials):
    tx_hash, project = transaction['tx_hash'], transaction['project_id']
    chain = transaction.get('chain_id', 1)
    if hex_int(transaction.get('transaction', {}).get('type')) == 4 or any(str(code).lower().startswith('0xef0100') for code in transaction.get('code_by_address', {}).values()):
        raise TraceError('unsupported_eip7702', tx_hash)
    if opcode.get('failed') or call.get('error') or transaction.get('receipt', {}).get('status', '0x1') not in ('0x1', 1):
        raise TraceError('failed_source_transaction', tx_hash)
    logs = opcode.get('structLogs', [])
    if not logs:
        raise TraceError('empty_opcode_trace', tx_hash)
    # Geth may omit an empty stack. Only frame entries guarantee emptiness.
    logs = [dict(step, stack=[]) if 'stack' not in step and
            (index == 0 or (logs[index - 1].get('op') in CALL_OPS and
             step.get('depth') == logs[index - 1].get('depth', -2) + 1)) else step
            for index, step in enumerate(logs)]
    if any(not all(key in s for key in ('pc', 'op', 'depth', 'stack')) for s in logs):
        raise TraceError('incomplete_opcode_trace', 'pc/op/depth/stack are required at every step')
    root, frames = build_frames(call)
    assign_steps(root, logs)
    resolve_context(root)
    refs = transaction.get('code_versions', {})
    code_by_address = dict(transaction.get('code_by_address', {}))
    created_materials = {}
    material_by_frame, function_by_frame, verified_payloads = {}, {}, {}
    for frame in frames:
        ref = refs.get(frame.code_address)
        creation = frame.node.get('type') in {'CREATE', 'CREATE2'}
        material = (materials.get(ref, creation) if ref else
                    materials.creation(frame.node.get('input', '0x'), refs.values()) if creation and frame.steps else
                    created_materials.get(frame.code_address))
        if frame.steps and (not material or not material.code or not material.source_map and material.language not in {'Vyper', 'TemplateProxy'}):
            raise TraceError('missing_compiled_material', frame.code_address)
        if frame.steps:
            payload = frame.node.get('input', '0x') if creation else code_by_address.get(frame.code_address)
            if payload is None:
                raise TraceError('missing_execution_code', frame.code_address)
            material.verify_code(payload, frame.code_address)
            verified_payloads[frame.frame_id] = payload
            material.verify_steps(frame, payload)
            if creation and not frame.error:
                runtime = frame.node.get('output')
                if runtime is not None:
                    key = (material.ref, False, material.fq_name)
                    if key not in materials.cache:
                        materials.cache[key] = Material(materials.dataset, material.ref, False, material.fq_name)
                    created_materials[frame.storage_address] = materials.cache[key]
                    code_by_address[frame.storage_address] = runtime
        material_by_frame[frame.frame_id] = material
        function_by_frame[frame.frame_id] = material.function_for_frame(frame) if material else {
            'selector': frame.node.get('input', '0x')[:10] if len(frame.node.get('input', '0x')) >= 10 else None,
            'signature': unknown_signature(frame.node),
            'arguments': [], 'value': frame.msg_value, 'input': frame.node.get('input')}
    candidates = set()
    for frame in frames:
        for value in (frame.node.get('from'), frame.code_address, frame.storage_address, frame.sender):
            if value:
                candidates.add(int(address(value), 16).to_bytes(32, 'big'))
        function = function_by_frame[frame.frame_id]
        candidates.update(candidate_words(function.get('arguments', []) + function.get('decoded_return', [])))
    # Keep the key search bounded; original frame/ABI candidates take precedence.
    extra = []
    for i, step in enumerate(logs[:-1]):
        if step['op'] in {'SLOAD', 'KECCAK256', 'SHA3'} and not step.get('error') and logs[i + 1]['depth'] == step['depth']:
            values = stack(logs[i + 1])
            if values:
                extra.append(values[-1].to_bytes(32, 'big'))
    candidates.update(list(dict.fromkeys(extra))[:256])
    candidates.update(i.to_bytes(32, 'big') for i in range(256))
    fork = transaction.get('cancun')
    if fork is None:
        fork = cancun_active(chain, transaction.get('block_context', {}).get('timestamp'))
    journal = scan_state(root, logs, cancun=fork, initial_state=transaction.get('execution_initial_state'))
    frame_by_id = {f.frame_id: f for f in frames}
    packed_layouts = {}
    for row in journal.reads + journal.writes:
        key = row['state_id']
        if key.endswith((':BAL', ':T')):
            continue
        fields = []
        slot = int(key.split(':')[1], 16)
        material, _ = storage_slot_material(frame_by_id[row['frame_id']], material_by_frame, materials, refs, slot, candidates)
        if material:
            cached = material._names.get((tuple(sorted(candidates)), False))
            fields = sorted(set(cached[2].get(slot, []))) if cached else []
            single_signed = (len(fields) == 1 and re.fullmatch(r'int(?:[0-9]+)?',
                             material.slot_type([fields[0][2]], candidates) or ''))
            if (len(fields) < 2 and not single_signed) or any(a[0] + a[1] > b[0] for a, b in zip(fields, fields[1:])):
                fields = []
        if key not in packed_layouts:
            packed_layouts[key] = fields
        elif packed_layouts[key] != fields:
            packed_layouts[key] = []
    project_packed_state(journal, packed_layouts)
    for row in journal.reads + journal.writes:
        frame = frame_by_id[row['frame_id']]
        key = row['state_id']
        if key.endswith(':BAL'):
            material, names = None, [f'balance[0x{int(key.split(":")[0],16):064x}]']
        else:
            transient = key.endswith(':T')
            material, names = storage_slot_material(frame, material_by_frame, materials, refs, int(key.split(':')[1], 16), candidates, transient)
            if row.get('field_name'):
                names = [row['field_name']]
            storage_type = material.slot_type(names, candidates, transient) if material else None
            if storage_type and re.fullmatch(r'u?int(?:[0-9]+)?', storage_type):
                match = re.search(r'\d+', storage_type)
                bits = int(match.group()) if match else 256
                # A non-projected packed slot is a whole word, not a field value.
                if bits == 256 or ':F' in key:
                    row['storage_type'] = storage_type
        row['label'] = ' | '.join(_role_name(name, frame, function_by_frame[frame.frame_id]) for name in names)
        # Preserve the actual mapping keys before frame-local names replace them.
        # Ambiguous slot names must not be presented as a definite key.
        row['key_words'] = re.findall(r'\[0x([0-9a-f]{64})\]', names[0]) if len(names) == 1 else []
        row['variable_names'] = [_base_name(name) for name in names]
    instances, invocations = [], {}
    iid = {f.frame_id: stable_id('bi', [chain, tx_hash, f.frame_id]) for f in frames}
    for frame in frames:
        material, function = material_by_frame[frame.frame_id], function_by_frame[frame.frame_id]
        if material and not hasattr(material, 'namespace_layout_errors'):
            material._index_names(set(), False)
        code_version = stable_id('cv', [material.ref, material.fq_name, material.creation, material.code.hex(),
            material.linked_values(verified_payloads[frame.frame_id]) if frame.frame_id in verified_payloads else []]) if material else None
        decisions, conditions = path_conditions(frame, material, logs, journal.reads)
        reads = [r for r in journal.reads if r['frame_id'] == frame.frame_id]
        writes = [r for r in journal.writes if r['frame_id'] == frame.frame_id]
        events = frame_events(frame, material, logs)
        native_transfers = []
        for index, step in frame.steps:
            if step['op'] != 'SELFDESTRUCT' or step.get('error'):
                continue
            target = address(stack(step)[-1])
            matches = [n for n in frame.notifications if address(n.get('from')) == frame.storage_address and address(n.get('to')) == target]
            if len(matches) == 1:
                amount = hex_int(matches[0]['value']) if matches[0].get('value') is not None else next(
                    (r.get('actual_value') for r in journal.reads if r['frame_id'] == frame.frame_id
                     and r['trace_index'] == index and r.get('kind') == 'implicit_selfdestruct'), None)
                native_transfers.append({'from': frame.storage_address, 'to': target, 'value': amount,
                                         'trace_index': index, 'committed': frame.committed, 'kind': 'SELFDESTRUCT'})
        attempts = failed_instruction_attempts(frame, logs)
        calls = []
        for site in frame.calls:
            child = site['frame']
            calls.append({'trace_index': site['index'], 'pc': int(site['step']['pc']), 'kind': site['step']['op'],
                          'callee_instance_id': iid[child.frame_id] if child else None,
                          'callee_function': function_by_frame[child.frame_id]['signature'] if child else site['step']['op'] + ':unrecorded_failed_precheck',
                          'input': child.node.get('input') if child else None, 'output': child.node.get('output') if child else None,
                          'trace_from': child.node.get('from') if child else frame.storage_address,
                          'to': child.node.get('to') if child else None,
                          'sender': child.sender if child else None,
                          'storage_address': child.storage_address if child else None,
                          'code_address': child.code_address if child else None,
                          'value': child.msg_value if child else None,
                          'successful': site['result'] != 0, 'committed': child.committed if child else False,
                          'error': child.error if child else None,
                          'decoded_return': function_by_frame[child.frame_id].get('decoded_return', []) if child else [],
                          'arguments': function_by_frame[child.frame_id].get('arguments', []) if child else []})
        timeline = [{**r, 'op': 'READ_STATE'} for r in reads] + [{**r, 'op': 'WRITE_STATE'} for r in writes] + [{**c, 'op': 'CALL'} for c in calls] + [{**e, 'op': 'EMIT'} for e in events] + [{**c, 'op': 'CHECK'} for c in conditions]
        timeline.extend(attempts)
        timeline.sort(key=lambda r: (r['trace_index'], r.get('sequence', 10**18)))
        row = {'instance_id': iid[frame.frame_id], 'frame_id': frame.frame_id, 'parent_frame_id': frame.parent.frame_id if frame.parent else None,
               'project_id': project, 'transaction_id': f'{chain}:{tx_hash}', 'call_type': frame.node.get('type'),
               'code_address': frame.code_address, 'storage_address': frame.storage_address, 'sender': frame.sender,
               'trace_from': frame.node.get('from'), 'material_ref': material.ref if material else None,
               'code_version': code_version,
               'function': function, 'begin': frame.begin, 'end': frame.end, 'call_step': frame.call_step,
               'path': {'path_id': stable_id('path', [code_version, function['signature'], sorted({(d['pc'], d['taken']) for d in decisions if d.get('completed', True)})]), 'decisions': decisions},
               'conditions': conditions, 'state_reads': reads, 'state_writes': writes, 'effects': [r for r in writes if r['committed']],
               'calls': calls, 'events': events, 'native_transfers': native_transfers, 'attempts': attempts, 'timeline': timeline,
               'return': {'data': frame.node.get('output'), 'decoded': function.get('decoded_return', []), 'successful': not bool(frame.error)},
               'analysis': {'analyzer_version': ANALYZER_VERSION, 'committed': frame.committed, 'error': frame.error, 'has_instructions': bool(frame.steps),
                            **({'layout_errors': material.layout_errors} if material and getattr(material, 'layout_errors', None) else {}),
                            **({'namespace_layout_errors': material.namespace_layout_errors} if material and material.namespace_layout_errors else {}),
                            **({'language': material.language, 'source_conditions': 'UNKNOWN'} if material and material.language in {'Vyper', 'TemplateProxy'} else {})}}
        invocations[row['instance_id']] = row
        if frame.steps:
            instances.append(row)
    reconcile_conditions(list(invocations.values()))
    edges = []
    for invocation in invocations.values():
        for call_record in invocation['calls']:
            if call_record['callee_instance_id'] is not None:
                edges.append({**call_record, 'type': 'CALL_DEPENDENCY', 'from': invocation['instance_id'],
                              'callee_address': call_record['to'], 'to': call_record['callee_instance_id'],
                              'call_kind': call_record['kind']})
    for read in journal.reads:
        version = journal.versions[read['state_id']][read['version']]
        writer = version['writer']
        if writer and writer != read['frame_id']:
            edges.append({'type': 'STATE_DEPENDENCY', 'from': iid[writer], 'to': iid[read['frame_id']],
                          'state_id': read['state_id'], 'version': read['version'], 'write_trace_index': version['trace_index'],
                          'label': read['label'], 'variable_names': read['variable_names'],
                          'trace_index': read['trace_index'], 'actual_value': read['actual_value'], 'role': 'PROVENANCE', 'read_id': read['read_id']})
    # Persist graph IDs rather than internal Frame IDs throughout the version/read contract.
    versions = {key: [{**v, 'writer': iid[v['writer']] if v['writer'] else None} for v in values] for key, values in journal.versions.items()}
    graph_reads = [{**r, 'consumer': iid[r['frame_id']]} for r in journal.reads]
    graph = {'graph_id': stable_id('tbg', [project, chain, tx_hash]), 'project_id': project, 'chain_id': chain, 'tx_hash': tx_hash,
             'block_number': transaction.get('block_number'),
             'entry_group': transaction.get('entry_group') or f"{root.code_address}:{root.node.get('input', '0x')[:10]}",
             'nodes': list(invocations), 'invocations': invocations, 'edges': edges, 'versions': versions, 'reads': graph_reads,
             'transaction_entry_requirements': [r for r in graph_reads if r['version'] == 0 and not r['state_id'].endswith(':T')],
             'analysis': {'analyzer_version': ANALYZER_VERSION, 'scope': 'single_transaction', 'coverage': dict(journal.counts)}}
    graph['analysis']['coverage'].update({'exact_reads': sum(r['verification'] == 'exact' for r in journal.reads),
        'compared_reads': sum(r['compared_to_known_value'] for r in journal.reads),
        'constraint_verified_reads': sum(r['verification'] == 'constraint' for r in journal.reads),
        'known_version_reads': sum(r['verification'] == 'known_version' for r in journal.reads),
        'unverified_reads': sum(r['verification'] == 'unverified' for r in journal.reads),
        'unnamed_slot_accesses': sum('unnamed_slot(0x' in r['label'] for r in journal.reads + journal.writes),
        'unmapped_decisions': sum(d['category'] == 'UNMAPPED' for v in instances for d in v['path']['decisions']),
        'unknown_conditions': sum(c['outcome'] == 'UNKNOWN' for v in instances for c in v['conditions']),
        'conditions': sum(len(v['conditions']) for v in instances),
        'approximate_windows': sum(c['window_approximate'] for v in instances for c in v['conditions']),
        'partial_conditions': sum(c['partial'] for v in instances for c in v['conditions']),
        'reads': len(journal.reads),
        'storage_accesses': sum(not r['state_id'].endswith(':BAL') for r in journal.reads + journal.writes),
        'storage_keys': len({r['state_id'] for r in journal.reads + journal.writes if not r['state_id'].endswith(':BAL')}),
        'unnamed_slots': len({r['state_id'] for r in journal.reads + journal.writes if 'unnamed_slot(0x' in r['label']}),
        'decisions': sum(d.get('completed', True) for v in instances for d in v['path']['decisions']),
        'failed_jump_attempts': sum(a['attempted_op'] == 'JUMPI' for v in instances for a in v['attempts']),
        'failed_log_attempts': sum(a['attempted_op'].startswith('LOG') for v in instances for a in v['attempts'])})
    graph['analysis']['coverage_ratios'] = coverage_ratios(graph['analysis']['coverage'])
    return instances, graph


def transaction_record(dataset, queue_item):
    try:
        transaction = next((r for r in read_jsonl(dataset / 'source' / queue_item['project_id'] / 'transactions.jsonl') if r.get('tx_hash') == queue_item['tx_hash']), None)
    except (OSError, ValueError) as error:
        raise TraceError('invalid_transaction_input', str(error)) from error
    if transaction is None:
        raise TraceError('missing_transaction', queue_item['tx_hash'])
    return {**transaction, 'project_id': queue_item['project_id']}


def check_trace_size(dataset, transaction, max_trace_gz_mb=8):
    trace = transaction.get('trace', {})
    if not all(isinstance(trace.get(kind), str) for kind in ('opcode', 'call')):
        raise TraceError('invalid_trace_input', 'opcode and call trace paths are required')
    try:
        for kind in ('opcode', 'call'):
            if (dataset / trace[kind]).stat().st_size > max_trace_gz_mb * 1024 * 1024:
                raise TraceError('trace_too_large', kind)
    except OSError as error:
        raise TraceError('invalid_trace_input', str(error)) from error


def mine_transaction(dataset, queue_item, materials, transaction=None, max_trace_gz_mb=8):
    transaction = transaction if transaction is not None else transaction_record(dataset, queue_item)
    check_trace_size(dataset, transaction, max_trace_gz_mb)
    trace = transaction['trace']
    try:
        with gzip.open(dataset / trace['opcode'], 'rt') as stream:
            opcode = json.load(stream)
        with gzip.open(dataset / trace['call'], 'rt') as stream:
            call = json.load(stream)
    except (OSError, ValueError, EOFError) as error:
        raise TraceError('invalid_trace_input', str(error)) from error
    return mine_trace(transaction, opcode, call, materials)


def mining_input_fingerprint(dataset, queue_item, transaction=None):
    """Invalidate caches when evidence or exact compiler materials change."""
    record = transaction if transaction is not None else transaction_record(dataset, queue_item)
    if not isinstance(record.get('trace'), dict) or not all(isinstance(record['trace'].get(kind), str) for kind in ('opcode', 'call')):
        raise TraceError('invalid_trace_input', 'opcode and call trace paths are required')
    digest = hashlib.sha256(json.dumps(record, sort_keys=True, separators=(',', ':')).encode())
    paths = [dataset / record['trace'][kind] for kind in ('opcode', 'call')]
    paths.extend(dataset / ref / name for ref in sorted(set(record.get('code_versions', {}).values()))
                 for name in ('provenance.json', 'standard_input.json', 'standard_output.json'))
    for path in paths:
        digest.update(str(path.relative_to(dataset)).encode())
        try:
            with path.open('rb') as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                    digest.update(chunk)
        except OSError as error:
            raise TraceError('missing_analysis_input', str(error)) from error
    return digest.hexdigest()


def fraction(numerator, denominator):
    return {'numerator': numerator, 'denominator': denominator,
            'ratio': numerator / denominator if denominator else None}


def coverage_ratios(counts):
    denominators = {'unnamed_slot_accesses': 'storage_accesses', 'unnamed_slots': 'storage_keys',
        'unknown_conditions': 'conditions', 'approximate_windows': 'conditions',
        'partial_conditions': 'conditions', 'unmapped_decisions': 'decisions',
        'compared_reads': 'reads', 'constraint_verified_reads': 'reads', 'unverified_reads': 'reads'}
    return {name: fraction(counts.get(name, 0), counts.get(total, 0)) for name, total in denominators.items()}


def growth_report(graphs, templates, batch_size, attempts=None):
    by_tx = defaultdict(set)
    for template in templates:
        for instance_id in template['instance_ids']:
            by_tx[instance_id].add(template['template_id'])
    graph_by_tx = {(g['project_id'], g['tx_hash']): g for g in graphs}
    if attempts is None:
        attempts = [{**{k: g[k] for k in ('project_id', 'tx_hash', 'entry_group')}, 'status': 'success'} for g in graphs]
    projects = defaultdict(list)
    for attempt in attempts:
        projects[attempt['project_id']].append(attempt)
    rows = []
    for project, transactions in projects.items():
        seen, entry_seen, entry_totals = set(), defaultdict(set), defaultdict(Counter)
        groups = sorted({a['entry_group'] for a in transactions})
        for start in range(0, len(transactions), batch_size):
            batch = transactions[start:start + batch_size]
            strata = {}
            observed = set()
            for group in groups:
                attempted = [a for a in batch if a['entry_group'] == group]
                successful = [graph_by_tx[(project, a['tx_hash'])] for a in attempted if a['status'] == 'success']
                failed = [a for a in attempted if a['status'] == 'failed']
                errored = [a for a in attempted if a['status'] == 'error']
                found = {t for graph in successful for node in graph['nodes'] for t in by_tx[node]}
                novel = found - entry_seen[group]
                entry_seen[group] |= found
                entry_totals[group].update(attempted=len(attempted), successful=len(successful), failed=len(failed), errors=len(errored))
                strata[group] = {'attempted_transactions': len(attempted), 'successful_transactions': len(successful),
                    'failed_transactions': len(failed), 'failure_reasons': dict(Counter(a['reason'] for a in failed)),
                    'analysis_errors': len(errored),
                    'new_templates': len(novel), 'cumulative_templates': len(entry_seen[group]),
                    'templates_per_transaction': len(novel) / len(successful) if successful else None,
                    'cumulative_attempted_transactions': entry_totals[group]['attempted'],
                    'cumulative_successful_transactions': entry_totals[group]['successful'],
                    'cumulative_failed_transactions': entry_totals[group]['failed'],
                    'cumulative_analysis_errors': entry_totals[group]['errors']}
                observed |= found
            new = observed - seen
            seen |= observed
            succeeded = sum(s['successful_transactions'] for s in strata.values())
            rows.append({'project_id': project, 'batch': start // batch_size + 1, 'attempted_transactions': len(batch),
                         'successful_transactions': succeeded, 'failed_transactions': sum(s['failed_transactions'] for s in strata.values()),
                         'analysis_errors': sum(s['analysis_errors'] for s in strata.values()),
                         'new_templates': len(new), 'templates_per_transaction': len(new) / succeeded if succeeded else None,
                         'cumulative_templates': len(seen), 'entry_groups': strata,
                         'stop_decision': 'disabled_pending_D4_thresholds'})
    return rows


def mine_one(dataset, item, cache, resume, max_trace_gz_mb, materials=None):
    path = cache / item['project_id'] / f"{item['tx_hash']}.json.gz"
    entry_group = item.get('entry_group') or 'UNKNOWN'
    try:
        transaction = transaction_record(dataset, item)
        tx = transaction.get('transaction', {})
        entry_group = transaction.get('entry_group') or item.get('entry_group') or (
            f"{tx['to']}:{tx.get('input', '0x')[:10]}" if tx.get('to') else 'UNKNOWN')
        check_trace_size(dataset, transaction, max_trace_gz_mb)
        fingerprint = mining_input_fingerprint(dataset, item, transaction)
        cached = None
        if resume and path.is_file():
            try:
                with gzip.open(path, 'rt') as stream:
                    candidate = json.load(stream)
                if candidate.get('analyzer_version') == ANALYZER_VERSION and candidate.get('input_fingerprint') == fingerprint:
                    cached = candidate
            except (OSError, ValueError):
                pass
        if cached is None:
            mined, graph = mine_transaction(dataset, item, materials or Materials(dataset), transaction, max_trace_gz_mb=max_trace_gz_mb)
            cached = {'analyzer_version': ANALYZER_VERSION, 'input_fingerprint': fingerprint, 'instances': mined, 'graph': graph}
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_suffix(path.suffix + f'.{os.getpid()}.tmp')
            try:
                with gzip.open(temporary, 'wt') as stream:
                    json.dump(cached, stream, separators=(',', ':'))
                temporary.replace(path)
            finally:
                temporary.unlink(missing_ok=True)
        return 'success', cached
    except TraceError as error:
        if error.reason == 'trace_too_large':
            return 'skipped', {'project_id': item['project_id'], 'tx_hash': item['tx_hash'], 'reason': error.reason}
        return 'failed', {'project_id': item['project_id'], 'tx_hash': item['tx_hash'], 'entry_group': entry_group,
                          'reason': getattr(error, 'reason', 'analysis_failure'), 'error': str(error)}
    except Exception as error:
        return 'error', {'project_id': item['project_id'], 'tx_hash': item['tx_hash'], 'entry_group': entry_group,
                         'category': 'infrastructure_error' if isinstance(error, OSError) else 'implementation_error',
                         'exception_type': type(error).__name__, 'error': str(error)}


def trace_is_large(dataset, item):
    try:
        record = transaction_record(dataset, item)
        return max((dataset / record['trace'][kind]).stat().st_size for kind in ('opcode', 'call')) >= LARGE_TRACE_BYTES
    except (TraceError, OSError, KeyError, TypeError):
        return True  # Let the worker classify malformed or missing inputs, in isolation.


def _mine_child(dataset, item, cache, resume, max_trace_gz_mb, sender):
    try:
        sender.send(mine_one(dataset, item, cache, resume, max_trace_gz_mb))
    finally:
        sender.close()


def mine_queue(dataset, queue, cache, resume, max_trace_gz_mb, workers):
    """Yield results in input order; large compressed traces run alone."""
    if workers == 1:
        materials = Materials(dataset)
        for item in queue:
            yield mine_one(dataset, item, cache, resume, max_trace_gz_mb, materials)
        return
    context = mp.get_context()
    active, ready = {}, {}
    next_start = next_output = completed = 0
    try:
        while next_output < len(queue):
            while next_start < len(queue) and len(active) < workers and next_start - next_output < workers:
                item = queue[next_start]
                large = trace_is_large(dataset, item)
                if active and (large or any(row[2] for row in active.values()) or
                               any(row[3] == (item['project_id'], item['tx_hash']) for row in active.values())):
                    break
                receiver, sender = context.Pipe(duplex=False)
                process = context.Process(target=_mine_child, args=(dataset, item, cache, resume, max_trace_gz_mb, sender))
                process.start()
                sender.close()
                active[receiver] = (process, next_start, large, (item['project_id'], item['tx_hash']))
                next_start += 1
            for receiver in wait(active):
                process, index, _, _ = active.pop(receiver)
                try:
                    ready[index] = receiver.recv()
                except (EOFError, OSError, ValueError, pickle.UnpicklingError):
                    item = queue[index]
                    ready[index] = ('error', {'project_id': item['project_id'], 'tx_hash': item['tx_hash'],
                        'entry_group': item.get('entry_group') or 'UNKNOWN', 'category': 'infrastructure_error',
                        'exception_type': 'WorkerExit', 'error': 'mining worker exited without a result'})
                finally:
                    receiver.close()
                    process.join()
                completed += 1
                if completed == 1 or completed % 10 == 0 or completed == len(queue):
                    print(f'mining completed {completed}/{len(queue)}', flush=True)
            while next_output in ready:
                yield ready.pop(next_output)
                next_output += 1
    finally:
        for receiver, (process, _, _, _) in active.items():
            if process.is_alive():
                process.terminate()
            process.join()
            receiver.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', type=Path, required=True)
    parser.add_argument('--input', type=Path, default=INPUT / 'historical_behavior_mining.jsonl')
    parser.add_argument('--output', type=Path, default=OUTPUT)
    parser.add_argument('--cache-dir', type=Path)
    parser.add_argument('--limit', type=int, default=0)
    parser.add_argument('--include-incomplete', action='store_true')
    parser.add_argument('--resume', action='store_true')
    parser.add_argument('--strict', action='store_true')
    parser.add_argument('--growth-batch-size', type=int, default=100)
    parser.add_argument('--max-trace-gz-mb', type=float, default=8)
    parser.add_argument('--workers', type=int, default=2, help='mining processes (default: 2; 1 runs serially)')
    args = parser.parse_args()
    if args.growth_batch_size <= 0 or not 0 < args.max_trace_gz_mb < float('inf'):
        parser.error('growth-batch-size and max-trace-gz-mb must be positive and finite')
    if args.workers <= 0:
        parser.error('workers must be positive')
    candidates = list(read_jsonl(args.input))
    queue = [r for r in candidates if args.include_incomplete or r.get('analysis_ready')]
    skipped = len(candidates) - len(queue)
    if args.limit:
        queue = queue[:args.limit]
    cache = args.cache_dir or args.output / 'cache' / 'mining'
    instances, graphs, failures, attempts, errors, size_skips = [], [], [], [], [], []
    results = mine_queue(args.dataset, queue, cache, args.resume, args.max_trace_gz_mb, args.workers)
    for number, (item, (status, result)) in enumerate(zip(queue, results), 1):
        if status == 'success':
            instances.extend(result['instances'])
            graphs.append(result['graph'])
            attempts.append({'project_id': item['project_id'], 'tx_hash': item['tx_hash'],
                             'entry_group': result['graph']['entry_group'], 'status': 'success'})
        elif status == 'skipped':
            size_skips.append(result)
        elif status == 'failed':
            failures.append(result)
            attempts.append({**result, 'status': 'failed'})
        else:
            errors.append(result)
            attempts.append({**result, 'status': 'error'})
        if args.workers == 1 and (number == 1 or number % 10 == 0 or number == len(queue)):
            print(f'mining {number}/{len(queue)}; {len(instances)} instances; {len(failures)} data failures; {len(errors)} errors', flush=True)
    reconcile_conditions(instances + [node for graph in graphs for node in graph['invocations'].values()])
    for graph in graphs:
        graph['analysis']['coverage']['unknown_conditions'] = sum(c['outcome'] == 'UNKNOWN'
            for node in graph['invocations'].values() for c in node['conditions'])
        graph['analysis']['coverage_ratios'] = coverage_ratios(graph['analysis']['coverage'])
    templates = build_templates(instances)
    for name, rows in [('behavior_instances', instances), ('transaction_graphs', graphs), ('behavior_templates', templates), ('mining_failures', failures), ('mining_errors', errors), ('mining_skipped', size_skips)]:
        write_jsonl(args.output / (name + '.jsonl'), rows)
    write_json(args.output / 'mining_growth.json', growth_report(graphs, templates, args.growth_batch_size, attempts))
    coverage = Counter()
    for graph in graphs:
        coverage.update(graph['analysis']['coverage'])
    write_json(args.output / 'mining_summary.json', {'analyzer_version': ANALYZER_VERSION,
        'input_candidates': len(candidates), 'skipped_not_analysis_ready': skipped,
        'not_selected_by_limit': len(candidates) - skipped - len(queue), 'input_transactions': len(queue),
        'skipped_trace_too_large': len(size_skips), 'max_trace_gz_mb': args.max_trace_gz_mb,
        'successful_transactions': len(graphs), 'failed_transactions': len(failures), 'failure_reasons': dict(Counter(f['reason'] for f in failures)),
        'analysis_errors': len(errors), 'implementation_errors': sum(e['category'] == 'implementation_error' for e in errors),
        'infrastructure_errors': sum(e['category'] == 'infrastructure_error' for e in errors),
        'behavior_instances': len(instances), 'behavior_templates': len(templates), 'coverage': dict(coverage),
        'coverage_ratios': coverage_ratios(coverage),
        'transaction_outcomes': {name: fraction(count, len(candidates)) for name, count in (
            ('successful', len(graphs)), ('skipped_trace_too_large', len(size_skips)), ('failed', len(failures)), ('analysis_error', len(errors)), ('skipped_not_analysis_ready', skipped),
            ('not_selected_by_limit', len(candidates) - skipped - len(queue)))},
        'failure_ratios': {reason: fraction(count, len(queue) - len(size_skips)) for reason, count in Counter(f['reason'] for f in failures).items()},
        'call_edges': sum(e['type'] == 'CALL_DEPENDENCY' for g in graphs for e in g['edges']),
        'state_edges': sum(e['type'] == 'STATE_DEPENDENCY' for g in graphs for e in g['edges']),
        'internal_function_boundary_policy': 'one actual EVM call frame; no inferred internal invocations', 'scope': 'single_transaction'})
    if errors or failures and args.strict:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
