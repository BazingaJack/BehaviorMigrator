"""Call-frame alignment and journaled EVM state observations (no memory model)."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from common import hex_int, keccak256

CALL_OPS = {'CALL', 'CALLCODE', 'DELEGATECALL', 'STATICCALL', 'CREATE', 'CREATE2'}


class TraceError(ValueError):
    def __init__(self, reason, detail):
        self.reason = reason
        super().__init__(f'{reason}: {detail}')


def address(value):
    return f'0x{hex_int(value) & ((1 << 160) - 1):040x}' if value is not None else ''


def stack(step):
    try:
        values = [value if isinstance(value, int) else int(value, 16) for value in step['stack']]
        if any(value < 0 or value >= 1 << 256 for value in values):
            raise ValueError('word outside uint256')
        return values
    except (ValueError, TypeError, KeyError) as error:
        raise TraceError('incomplete_opcode_trace', 'invalid stack word') from error


@dataclass
class Frame:
    frame_id: str
    node: dict
    parent: Frame | None
    storage_address: str
    code_address: str
    children: list = field(default_factory=list)
    steps: list = field(default_factory=list)
    call_step: int | None = None
    call_pc: int | None = None
    sender: str = ''
    notifications: list = field(default_factory=list)
    calls: list = field(default_factory=list)
    msg_value: int = 0

    @property
    def error(self):
        return self.node.get('error') or self.node.get('revertReason')

    @property
    def committed(self):
        return not self.error and (self.parent is None or self.parent.committed)

    @property
    def begin(self):
        return self.steps[0][0] if self.steps else self.call_step

    @property
    def end(self):
        return self.steps[-1][0] if self.steps else self.call_step


def build_frames(call, code_versions=None):
    frames = []

    def visit(node, parent, frame_id):
        kind = node.get('type', 'CALL').upper()
        code = address(node.get('to'))
        store = parent.storage_address if parent and kind in {'DELEGATECALL', 'CALLCODE'} else code
        sender = (parent.sender if kind == 'DELEGATECALL' else parent.storage_address) if parent else address(node.get('from'))
        msg_value = parent.msg_value if parent and kind == 'DELEGATECALL' else 0 if kind == 'STATICCALL' else hex_int(node.get('value'))
        frame = Frame(frame_id, node, parent, store, code, sender=sender, msg_value=msg_value)
        frames.append(frame)
        for child in node.get('calls', []):
            if child.get('type', '').upper() == 'SELFDESTRUCT':
                frame.notifications.append(child)
            else:
                frame.children.append(visit(child, frame, f'{frame_id}.{len(frame.children)}'))
        return frame

    root = visit(call, None, 'f0')
    return root, frames


@dataclass
class Invocation:
    steps: list = field(default_factory=list)
    calls: list = field(default_factory=list)


def _observed_tree(logs):
    root = Invocation()
    active = [root]
    owners = []
    base = int(logs[0]['depth']) if logs else 1
    for i, step in enumerate(logs):
        depth = int(step['depth']) - base
        if depth < 0 or depth > len(active) - 1:
            raise TraceError('alignment_failure', f'unexpected depth at {i}')
        active = active[:depth + 1]
        current = active[-1]
        current.steps.append((i, step))
        owners.append(current)
        following = logs[i + 1] if i + 1 < len(logs) else None
        if step['op'] not in CALL_OPS or step.get('error') or following is None:
            continue
        next_depth = int(following['depth']) - base
        if next_depth < depth:
            continue  # The CALL instruction itself faulted before entering a child.
        call = {'index': i, 'step': step, 'child': None, 'result': None}
        if next_depth == depth + 1:
            child = Invocation()
            call['child'] = child
            active.append(child)
        elif next_depth == depth:
            if not following.get('stack'):
                raise TraceError('alignment_failure', f'missing call result at {i}')
            call['result'] = stack(following)[-1]
        else:
            raise TraceError('alignment_failure', f'invalid child depth at {i}')
        current.calls.append(call)
    for invocation in {id(owner): owner for owner in owners}.values():
        for call in invocation.calls:
            if call['child'] is not None:
                end = call['child'].steps[-1][0]
                if end + 1 >= len(logs) or owners[end + 1] is not invocation or not logs[end + 1].get('stack'):
                    raise TraceError('alignment_failure', 'child has no observable parent return')
                call['result'] = stack(logs[end + 1])[-1]
    return root


def _matches(site, frame):
    node = frame.node
    step = site['step']
    kind = step['op']
    if node.get('type', 'CALL').upper() != kind:
        return False
    values = stack(step)
    try:
        if kind in {'CREATE', 'CREATE2'}:
            amount, size = values[-1], values[-3]
        elif kind in {'CALL', 'CALLCODE'}:
            if address(values[-2]) != frame.code_address:
                return False
            amount, size = values[-3], values[-5]
        else:
            if address(values[-2]) != frame.code_address:
                return False
            amount, size = None, values[-4]
        if amount is not None and amount != hex_int(node.get('value')):
            return False
        if size != len(bytes.fromhex(node.get('input', '0x').removeprefix('0x'))):
            return False
        expected = 0 if frame.error else (hex_int(node.get('to')) if kind in {'CREATE', 'CREATE2'} else 1)
        return site['result'] == expected
    except (IndexError, ValueError, TypeError):
        return False


def assign_steps(root, logs):
    """Accept only one complete order-preserving mapping, including omissions."""
    observed = _observed_tree(logs)
    memo = {}

    def solve(frame, invocation):
        key = (id(frame), id(invocation))
        if key in memo:
            return memo[key]
        # State j contains the count (capped at two) and one witness mapping.
        states = {0: (1, [])}
        for site in invocation.calls:
            following = {}

            def add(j, count, witness):
                old = following.get(j)
                following[j] = (min(2, count + (old[0] if old else 0)), witness)

            for j, (count, witness) in states.items():
                if site['child'] is None and site['result'] == 0:
                    add(j, count, witness + [None])
                if j < len(frame.children) and _matches(site, frame.children[j]):
                    child = frame.children[j]
                    nested_count = 1
                    if site['child'] is not None:
                        nested_count = solve(child, site['child'])[0]
                    elif child.children or child.notifications or not child.error and child.node.get('output', '0x') is None:
                        nested_count = 0
                    if nested_count:
                        add(j + 1, count * nested_count, witness + [j])
            states = following
        result = states.get(len(frame.children), (0, []))
        memo[key] = result
        return result

    count, _ = solve(root, observed)
    if count != 1:
        raise TraceError('alignment_ambiguous' if count else 'alignment_failure', 'call tree does not have a unique trace mapping')

    def apply(frame, invocation):
        frame.steps = invocation.steps
        _, mapping = solve(frame, invocation)
        for site, child_index in zip(invocation.calls, mapping):
            child = frame.children[child_index] if child_index is not None else None
            frame.calls.append({**site, 'frame': child})
            if child is not None:
                child.call_step, child.call_pc = site['index'], int(site['step']['pc'])
                if site['child'] is not None:
                    apply(child, site['child'])
    apply(root, observed)
    return root


def resolve_context(root):
    """Recompute contexts after CREATE2 addresses have been recovered from salt."""
    def visit(frame):
        parent = frame.parent
        kind = frame.node.get('type', 'CALL').upper()
        if parent:
            if address(frame.node.get('from')) != parent.storage_address:
                raise TraceError('context_mismatch', f'trace from differs from executing parent: {frame.frame_id}')
            if not frame.code_address and kind == 'CREATE2':
                site = next(c for c in parent.calls if c['frame'] is frame)
                salt = stack(site['step'])[-4].to_bytes(32, 'big')
                init = bytes.fromhex(frame.node.get('input', '0x').removeprefix('0x'))
                frame.code_address = '0x' + keccak256(b'\xff' + bytes.fromhex(parent.storage_address[2:]) + salt + keccak256(init))[-20:].hex()
            frame.storage_address = parent.storage_address if kind in {'DELEGATECALL', 'CALLCODE'} else frame.code_address
            frame.sender = parent.sender if kind == 'DELEGATECALL' else parent.storage_address
        if not frame.storage_address or not frame.code_address:
            raise TraceError('missing_creation_material', f'unresolved address for {frame.frame_id}')
        for child in frame.children:
            visit(child)
    visit(root)


class VersionLog:
    def __init__(self):
        self.versions = {}
        self.current = {}
        self.undo = []
        self.reads = []
        self.writes = []
        self.counts = Counter()
        self.sequence = 0
        self.created = set()
        self.creation_undo = []

    def ensure(self, key, value=None):
        if key not in self.versions:
            self.versions[key] = [{'version': 0, 'writer': None, 'trace_index': -1, 'value': 0 if key.endswith(':T') else value, 'prev': None}]
            self.current[key] = 0

    def value(self, key):
        self.ensure(key)
        return self.versions[key][self.current[key]]['value']

    @staticmethod
    def _check_constraint(value, constraint):
        if value is None or not constraint:
            return
        valid = value >= constraint['value'] if constraint['relation'] == '>=' else value < constraint['value']
        if not valid:
            raise TraceError('state_value_mismatch', 'observed balance contradicts transfer guard')

    def read(self, key, frame, index, value=None, kind='explicit', constraint=None):
        self.ensure(key)
        version = self.versions[key][self.current[key]]
        compared = value is not None and version['value'] is not None
        if value is not None:
            if version['value'] is not None and version['value'] != value:
                raise TraceError('state_value_mismatch', f'{key}@{version["version"]}')
            version['value'] = value
        for recorded in version.get('constraints', []):
            self._check_constraint(version['value'], recorded)
        self._check_constraint(version['value'], constraint)
        if constraint:
            version.setdefault('constraints', []).append(constraint)
        self.sequence += 1
        row = {'read_id': f'r{len(self.reads)}', 'frame_id': frame.frame_id, 'trace_index': index,
               'sequence': self.sequence, 'state_id': key, 'version': version['version'], 'actual_value': value,
               'kind': kind, 'constraint': constraint, 'compared_to_known_value': compared}
        self.reads.append(row)
        return row

    def write(self, key, frame, index, value):
        self.ensure(key)
        before = self.current[key]
        version = len(self.versions[key])
        self.sequence += 1
        row = {'frame_id': frame.frame_id, 'trace_index': index, 'sequence': self.sequence,
               'state_id': key, 'version': version, 'prev': before, 'before_value': self.value(key),
               'actual_value': value, 'committed': frame.committed}
        self.versions[key].append({'version': version, 'writer': frame.frame_id, 'trace_index': index,
                                   'sequence': self.sequence, 'value': value, 'prev': before})
        self.undo.append((key, before))
        self.current[key] = version
        self.writes.append(row)
        return row

    def create(self, account):
        if account not in self.created:
            self.created.add(account)
            self.creation_undo.append(account)

    def rollback(self, checkpoint, creation_checkpoint=0):
        while len(self.undo) > checkpoint:
            key, previous = self.undo.pop()
            self.current[key] = previous
        while len(self.creation_undo) > creation_checkpoint:
            self.created.remove(self.creation_undo.pop())

    def transfer(self, frame, index):
        kind = frame.node.get('type', 'CALL').upper()
        value = hex_int(frame.node.get('value'))
        if kind not in {'CALL', 'CREATE', 'CREATE2'} or not value:
            return
        sender, recipient = address(frame.node.get('from')), frame.storage_address
        if sender == recipient:
            return
        keys = [sender + ':BAL', recipient + ':BAL']
        old = [self.value(key) for key in keys]
        for key in keys:
            self.read(key, frame, index, kind='implicit_transfer')
        self.write(keys[0], frame, index, old[0] - value if old[0] is not None else None)
        self.write(keys[1], frame, index, old[1] + value if old[1] is not None else None)


def scan_state(root, logs, *, cancun=None, initial_state=None):
    journal = VersionLog()
    frames = []
    owners = {}

    def collect(frame):
        frames.append(frame)
        for i, _ in frame.steps:
            owners[i] = frame
        for child in frame.children:
            collect(child)
    collect(root)
    for key, value in (initial_state or {}).items():
        journal.ensure(key, value)
    checkpoints = {}
    starts = {f.steps[0][0]: f for f in frames if f.steps}
    ends = {f.steps[-1][0]: f for f in frames if f.steps}
    sites = {site['index']: (frame, site) for frame in frames for site in frame.calls}
    sd_consumed = set()
    for i, step in enumerate(logs):
        frame = owners[i]
        if i in starts:
            checkpoints[frame.frame_id] = (len(journal.undo), len(journal.creation_undo))
            # Entering initcode proves creation passed the collision/prechecks.
            if frame.node.get('type') in {'CREATE', 'CREATE2'}:
                journal.create(frame.storage_address)
            journal.transfer(frame, i)
        next_same = i + 1 < len(logs) and owners.get(i + 1) is frame
        done = not step.get('error') and next_same
        values = stack(step)
        op = step['op']
        if done and op in {'CALLER', 'ADDRESS', 'CALLVALUE'}:
            observed = stack(logs[i + 1])[-1]
            expected = frame.msg_value if op == 'CALLVALUE' else int(frame.sender if op == 'CALLER' else frame.storage_address, 16)
            if observed != expected:
                raise TraceError('context_mismatch', f'{op} at {i}')
        if done and op in {'SLOAD', 'TLOAD', 'BALANCE', 'SELFBALANCE'}:
            if op in {'SLOAD', 'TLOAD'}:
                key = f'{frame.storage_address}:{values[-1]:064x}' + (':T' if op == 'TLOAD' else '')
            else:
                key = (address(values[-1]) if op == 'BALANCE' else frame.storage_address) + ':BAL'
            journal.read(key, frame, i, stack(logs[i + 1])[-1])
        if done and op in {'SSTORE', 'TSTORE'}:
            key = f'{frame.storage_address}:{values[-1]:064x}' + (':T' if op == 'TSTORE' else '')
            journal.write(key, frame, i, values[-2])
        if i in sites:
            parent, site = sites[i]
            child = site['frame']
            if op in {'CALL', 'CALLCODE', 'CREATE', 'CREATE2'}:
                amount = values[-1] if op in {'CREATE', 'CREATE2'} else values[-3]
                if amount:
                    reached = site['child'] is not None or site['result'] != 0
                    insufficient = child and 'insufficient balance' in str(child.error).lower()
                    if reached or insufficient:
                        key = parent.storage_address + ':BAL'
                        constraint = {'relation': '>=' if reached else '<', 'value': amount}
                        journal.read(key, parent, i, kind='implicit_guard', constraint=constraint)
                    else:
                        journal.counts['unconfirmed_balance_checks'] += 1
            if child and not child.steps and not child.error:
                if child.node.get('type') in {'CREATE', 'CREATE2'}:
                    journal.create(child.storage_address)
                journal.transfer(child, i)
        if op == 'SELFDESTRUCT':
            notifications = [n for n in frame.notifications if address(n.get('from')) == frame.storage_address and address(n.get('to')) == address(values[-1])]
            if len(notifications) == 1:
                notification = notifications[0]
                sd_consumed.add(id(notification))
                sender, target = frame.storage_address, address(values[-1])
                observed = hex_int(notification['value']) if notification.get('value') is not None else None
                amount = observed if observed is not None else journal.value(sender + ':BAL')
                journal.read(sender + ':BAL', frame, i, observed, 'implicit_selfdestruct')
                if sender != target:
                    before = journal.value(target + ':BAL')
                    journal.read(target + ':BAL', frame, i, kind='implicit_selfdestruct')
                    journal.write(sender + ':BAL', frame, i, 0)
                    journal.write(target + ':BAL', frame, i, before + amount if before is not None and amount is not None else None)
                elif cancun is None and sender not in journal.created:
                    journal.write(sender + ':BAL', frame, i, None)
                    journal.counts['unknown_selfdestruct_rules'] += 1
                elif not cancun or sender in journal.created:
                    journal.write(sender + ':BAL', frame, i, 0)
            elif not frame.error:
                raise TraceError('missing_selfdestruct_notification', frame.frame_id)
        if i in ends and frame.error:
            journal.rollback(*checkpoints[frame.frame_id])
    if any(id(n) not in sd_consumed for f in frames for n in f.notifications):
        raise TraceError('alignment_failure', 'unmatched SELFDESTRUCT notification')
    for read in journal.reads:
        version = journal.versions[read['state_id']][read['version']]
        read['actual_value'] = version['value']
        read['verification'] = 'exact' if version['value'] is not None and read['kind'] == 'explicit' else 'constraint' if version['value'] is not None and read['constraint'] else 'known_version' if version['value'] is not None else 'unverified'
    for write in journal.writes:
        chain = journal.versions[write['state_id']]
        write['before_value'] = chain[write['prev']]['value']
        write['actual_value'] = chain[write['version']]['value']
    return journal


def project_packed_state(journal, layouts):
    """Project complete slot version chains onto compiler-described packed fields."""
    for key, fields in layouts.items():
        if not fields or key not in journal.versions:
            continue
        chain = journal.versions.pop(key)
        projections = {}
        for offset, size, name in fields:
            field_key = f'{key}:F{offset}:{size}'
            mask = (1 << (8 * size)) - 1
            def part(value, offset=offset, mask=mask):
                return (value >> (8 * offset)) & mask if value is not None else None
            initial = {**chain[0], 'value': part(chain[0]['value'])}
            projected, mapping = [initial], {0: 0}
            for entry in chain[1:]:
                previous = mapping[entry['prev']]
                old, new = part(chain[entry['prev']]['value']), part(entry['value'])
                if old is not None and new is not None and old == new:
                    mapping[entry['version']] = previous
                    continue
                version = len(projected)
                projected.append({**entry, 'version': version, 'prev': previous, 'value': new})
                mapping[entry['version']] = version
            journal.versions[field_key] = projected
            projections[field_key] = (mapping, part, name)
        reads = []
        for row in journal.reads:
            if row['state_id'] != key:
                reads.append(row)
                continue
            for field_key, (mapping, part, name) in projections.items():
                reads.append({**row, 'read_id': row['read_id'] + ':' + field_key.rsplit(':F', 1)[1],
                              'state_id': field_key, 'version': mapping[row['version']],
                              'actual_value': part(row['actual_value']), 'field_name': name})
        journal.reads = reads
        writes = []
        for row in journal.writes:
            if row['state_id'] != key:
                writes.append(row)
                continue
            for field_key, (mapping, part, name) in projections.items():
                version, previous = mapping[row['version']], mapping[row['prev']]
                if version != previous:
                    writes.append({**row, 'state_id': field_key, 'version': version, 'prev': previous,
                                   'before_value': part(row['before_value']), 'actual_value': part(row['actual_value']),
                                   'field_name': name})
        journal.writes = writes
