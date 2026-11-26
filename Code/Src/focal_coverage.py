"""Measure focal-function source branches after generation has finished."""
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from common import selector


def measure(project, focal, fork_url=None, fork=None, timeout=300):
    """Return None on measurement failure; do not mistake failures for zero coverage."""
    if not isinstance(focal, dict) or not focal.get('contract') or not focal.get('function_signature'):
        return None
    try:
        with tempfile.TemporaryDirectory(prefix='v2-coverage-') as tmp:
            root = Path(tmp) / 'project'
            shutil.copytree(project, root, ignore=shutil.ignore_patterns('out', 'cache', 'broadcast'))
            build = subprocess.run(['forge', 'build', '--ast', '--build-info'], cwd=root,
                                   capture_output=True, timeout=timeout)
            if build.returncode:
                return None
            source_name, contract = focal['contract'].rsplit(':', 1)
            signature = focal['function_signature']
            sig_selector = selector(signature).removeprefix('0x')
            matches = []
            functions = []
            for info in (root / 'out' / 'build-info').glob('*.json'):
                data = json.loads(info.read_text())
                for path, item in data.get('output', {}).get('sources', {}).items():
                    if not (path == source_name or path.endswith('/' + source_name)):
                        continue
                    for node in item.get('ast', {}).get('nodes', []):
                        if node.get('nodeType') != 'ContractDefinition':
                            continue
                        for function in node.get('nodes', []):
                            if function.get('nodeType') == 'FunctionDefinition':
                                functions.append((path, function['src']))
                                if node.get('name') == contract and function.get('functionSelector') == sig_selector:
                                    matches.append((path, function['src']))
            if len(matches) != 1:
                return None
            path, location = matches[0]
            start, length, _ = map(int, location.split(':'))
            source = (root / path).read_bytes()
            first = source[:start].count(b'\n') + 1
            last = source[:start + length].count(b'\n') + 1
            overlapping = set()
            for other_path, other_location in functions:
                if other_path != path or other_location == location:
                    continue
                other_start, other_length, _ = map(int, other_location.split(':'))
                a = source[:other_start].count(b'\n') + 1
                b = source[:other_start + other_length].count(b'\n') + 1
                overlapping.update(range(max(first, a), min(last, b) + 1))
            report = root / 'v2-coverage.info'
            command = ['forge', 'coverage', '--report', 'lcov', '--report-file', str(report)]
            if fork:
                if not fork_url:
                    return None
                command += ['--fork-url', fork_url, '--fork-block-number', str(fork['block'])]
            subprocess.run(command, cwd=root, capture_output=True, timeout=timeout)
            if not report.is_file():
                return None
            records = report.read_text().split('end_of_record')
            relevant = [r for r in records if any(line == 'SF:' + path for line in r.splitlines())]
            if len(relevant) != 1:
                return None
            function_name = contract + '.' + signature.split('(', 1)[0].rsplit('.', 1)[-1]
            hits = [int(line[5:].split(',', 1)[0]) for line in relevant[0].splitlines()
                    if line.startswith('FNDA:') and line[5:].split(',', 1)[1] == function_name]
            branches = []
            for line in relevant[0].splitlines():
                if line.startswith('BRDA:'):
                    number, _, _, branch_hits = line[5:].split(',')
                    if first <= int(number) <= last:
                        if int(number) in overlapping:
                            return None
                        branches.append(branch_hits != '-' and int(branch_hits) > 0)
            return {'covered': sum(branches), 'total': len(branches),
                    'rate': 0.0 if hits and not any(hits) else (sum(branches) / len(branches) if branches else None)}
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        return None
