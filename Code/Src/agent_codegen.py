#!/usr/bin/env python3
"""Isolated dsh adapter generation; only redacted inputs cross the boundary."""
from __future__ import annotations

import hashlib
import json
import os
import queue
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from agent_network import UnixRelay, endpoint, local_url as bridge_url

from common import project_context_excluded, write_json
from llm_client import load_env_file, LLMConfig
from materialize_foundry_projects import safe_source_name


def redacted_sources(context):
    audit = context['redaction_audit']
    if not audit.get('all_focal_bodies_removed') or not audit.get('removed_bodies'):
        raise ValueError('redaction audit is incomplete')
    sources = context['target']['redacted_sources']
    digest = hashlib.sha256(json.dumps(sources, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if digest != audit['source_bundle_sha256']:
        raise ValueError('redacted source bundle hash mismatch')
    if any(project_context_excluded(name) for name in sources):
        raise ValueError("project test, deployment or fixture source in planner input")
    output = dict(sources)
    by_file = {}
    for item in audit['removed_bodies']:
        by_file.setdefault(item['file'], []).append(item)
    for name, records in by_file.items():
        data = output[name].encode()
        for item in sorted(records, key=lambda r: r['start'], reverse=True):
            start, length = item['start'], item['length']
            body = data[start:start + length]
            if not body.startswith(b'{') or len(body) != length:
                raise ValueError('redacted body placeholder is invalid')
            data = data[:start] + b'{ revert(); }' + data[start + length:]
        output[name] = data.decode()
    return output


def clean(text, secrets):
    text = str(text)
    for secret in secrets:
        if secret:
            text = text.replace(secret, '[REDACTED]')
    text = re.sub(r'(?i)https?://[^\s"\']+', '[URL_REDACTED]', text)
    return re.sub(r'(?i)bearer\s+[A-Za-z0-9._~+/=-]+', 'Bearer [REDACTED]', text)


def _stop(proc):
    if proc and proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
        except ProcessLookupError:
            pass


def _tool_paths(version):
    dsh = Path(shutil.which('dsh') or '').resolve()
    node = Path(shutil.which('node') or '').resolve()
    forge = Path(shutil.which('forge') or '').resolve()
    # dsh's resolved entry is <package>/lib/bin.js
    package = dsh.parent.parent
    solc = Path.home() / '.solcx' / f'solc-v{version}'
    if not solc.is_file():
        solc = Path.home() / '.svm' / version / f'solc-{version}'
    if not (dsh.is_file() and node.is_file() and forge.is_file() and solc.is_file() and (package / 'package.json').is_file()):
        raise ValueError('dsh, node, forge or the required locally installed solc is unavailable')
    return package, node, forge, solc


def _start_anvil(fork, fork_url):
    if not fork:
        return None, None
    anvil = shutil.which('anvil')
    if not anvil or not fork_url:
        raise ValueError('fork requires anvil and the configured RPC environment variable')
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    from rpc_proxy import start as start_proxy
    proxy, local_upstream = start_proxy(fork_url)
    local_env = {key: value for key, value in os.environ.items()
                 if key.lower() not in ('http_proxy', 'https_proxy', 'all_proxy')}
    local_env['NO_PROXY'] = local_env['no_proxy'] = '127.0.0.1,localhost,::1'
    proc = subprocess.Popen([anvil, '--host', '127.0.0.1', '--port', str(port), '--fork-url', local_upstream,
                             '--fork-block-number', str(fork['block'])],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                            env=local_env)
    for _ in range(600):
        if proc.poll() is not None:
            proxy.shutdown()
            proxy.server_close()
            raise RuntimeError('local fork failed to start')
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=.1):
                return proc, f'http://127.0.0.1:{port}', proxy
        except OSError:
            time.sleep(.1)
    _stop(proc)
    proxy.shutdown()
    proxy.server_close()
    raise RuntimeError('local fork did not become ready')



class ForkPool:
    """One read-only upstream fork endpoint per Target for this pipeline/suite."""
    def __init__(self):
        self.processes = []
        self.proxies = []
        self.urls = {}
        self.lock = threading.Lock()

    def get(self, project_id, fork, upstream):
        if not fork:
            return None
        key = (project_id, int(fork['block']))
        with self.lock:
            if key not in self.urls:
                proc, url, proxy = _start_anvil(fork, upstream)
                self.processes.append(proc)
                self.proxies.append(proxy)
                self.urls[key] = url
            return self.urls[key]

    def close(self):
        for proc in self.processes:
            _stop(proc)
        self.processes.clear()
        for proxy in self.proxies:
            proxy.shutdown()
            proxy.server_close()
        self.proxies.clear()


def agent_token_cost(usage):
    """dsh inputTokens excludes cacheReadTokens; retain both tariff estimates."""
    if not usage or any(k not in usage for k in ('inputTokens', 'outputTokens', 'cacheReadTokens')):
        return None
    hit = usage['cacheReadTokens']
    miss = usage['inputTokens'] + usage.get('cacheWriteTokens', 0)
    output = usage['outputTokens']
    off_peak = (miss + hit * 0.02 + output * 4) / 1_000_000
    return {'input_cache_hit': hit, 'input_cache_miss': miss, 'output': output,
            'currency': 'CNY', 'off_peak': off_peak, 'peak': off_peak * 2}


def agent_run(*, project, context, plan, prompt, stage, output, version, fork, fork_url,
              env_file, timeout=1800, bwrap='/usr/sbin/bwrap', probe=False):
    """Return candidate; preserve a cumulative per-plan budget and per-invocation records."""
    selection = os.environ.get('BEHAVIOR_EXPERIMENT_MODEL')
    selected = LLMConfig.from_environment(env_file) if selection else None
    if not selected:
        load_env_file(env_file)
    key = selected.api_key if selected else (os.environ.get('BEHAVIOR_LLM_API_KEY') or os.environ.get('DEEPSEEK_API_KEY'))
    if not key:
        raise ValueError('BEHAVIOR_LLM_API_KEY is required for dsh')
    secrets = [key, fork_url, selected.base_url if selected else None]
    root = output / 'agent_runs' / plan['plan_id']
    root.mkdir(parents=True, exist_ok=True)
    ledger_path = root / 'budget.json'
    ledger = json.loads(ledger_path.read_text()) if ledger_path.exists() else {'steps': 0, 'started_at': time.time(), 'runs': 0}
    seconds = timeout - (time.time() - ledger['started_at'])
    if seconds <= 0:
        ledger['exit_reason'] = 'time_limit'
        ledger['time_budget_exhausted'] = True
        ledger['elapsed_seconds'] = round(time.time() - ledger['started_at'], 3)
        write_json(ledger_path, ledger)
        raise ValueError('agent task budget exhausted')
    run_id = ledger['runs'] + 1
    run_dir = root / f'run_{run_id:03d}'
    run_dir.mkdir()
    ledger['runs'] = run_id
    write_json(ledger_path, ledger)
    proc = None
    relays = []
    step_file = None
    start = time.monotonic()
    steps, usage, exit_reason, rc = 0, {}, 'error', None
    usage_steps = []
    snapshots = []
    decision = None
    try:
        package, node, forge, solc = _tool_paths(version)
        with tempfile.TemporaryDirectory(prefix='v2-agent-') as tmp:
            work = Path(tmp)
            (work / 'src').mkdir()
            (work / 'test').mkdir()
            (work / '.snapshots').mkdir()
            (work / '.dsh').mkdir()
            if selected:
                # Secret values are passed only through the child environment.
                patch = '''- id: agent-default-model
  config:
    provider: experiment-gateway
    model: !!js process.env.BEHAVIOR_DSH_MODEL
    reasoningEffort: xhigh
- id: llm-pi-ai
  config:
    providers:
      experiment-gateway:
        apiKeyEnv: BEHAVIOR_DSH_API_KEY
        api: !!js process.env.BEHAVIOR_DSH_API
        baseURL: !!js process.env.BEHAVIOR_DSH_BASE_URL
        models:
          - id: !!js process.env.BEHAVIOR_DSH_MODEL
            reasoningEfforts:
              xhigh: !!js process.env.BEHAVIOR_DSH_EFFORT
'''
            else:
                patch = ''
            patch += '\n- id: tool-web\n  disabled: true\n'
            (work / 'model.patch.yml').write_text(patch)
            for name, content in redacted_sources(context).items():
                dest = work / 'src' / safe_source_name(name)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content)
            for name in ('Adapter.t.sol', 'TargetDeployment.sol'):
                src = project / 'test' / name
                if src.is_file():
                    (work / 'test' / name).write_text(src.read_text())
            config = (project / 'foundry.toml').read_text()
            config = re.sub(r'^solc(?:_version)?\s*=.*$', 'solc = "/tools/solc"', config, flags=re.M)
            (work / 'foundry.toml').write_text(config)
            if plan.get('direct_agent_context'):
                prompt += ('\nThe input has no planned setup, caller, arguments or value. '
                           'Choose them from direct_agent_context and the frozen Target specification.')
            raw_config = json.loads(os.environ['BEHAVIOR_RAW_HISTORY_CONFIG']) if os.environ.get('BEHAVIOR_RAW_HISTORY_CONFIG') else None
            if raw_config:
                (work / 'source_protocols.json').write_text(json.dumps(raw_config['protocols'], ensure_ascii=False, indent=2))
                prompt += ('\nSource protocols are listed in source_protocols.json. Query local history with '
                           '/usr/bin/python3 /tools/raw_history_query.py PROJECT functions, '
                           'PROJECT transactions --function NAME or --sender ADDRESS, '
                           'and PROJECT show TX_HASH. Source evidence is for setup only, never an oracle.')
            (work / 'input.json').write_text(json.dumps({'test_plan': plan, 'fork_context': fork, 'instructions': prompt}, ensure_ascii=False, indent=2))
            step_file = (work / '.step').open('w+')
            step_file.write(str(ledger['steps']))
            step_file.flush()
            local_url = fork_url
            if fork:
                parsed = urlsplit(local_url or '')
                if parsed.scheme != 'http' or parsed.hostname not in ('127.0.0.1', 'localhost', '::1') or parsed.username or parsed.password or parsed.path not in ('', '/') or parsed.query or parsed.fragment:
                    raise ValueError('local fork URL is unavailable or invalid')
            base_url = selected.base_url if selected else (os.environ.get('BEHAVIOR_LLM_BASE_URL') or 'https://api.deepseek.com/anthropic')
            parsed_base, destination = endpoint(base_url)
            if ':' in parsed_base.hostname:
                raise ValueError('LLM endpoint must use a hostname or IPv4 address')
            bridge_dir = work / '.bridge-host'
            bridge_dir.mkdir()
            relays.append(UnixRelay(bridge_dir / 'llm.sock', destination))
            bridge_args = ['18761=/bridge/llm.sock']
            if local_url:
                _, fork_destination = endpoint(local_url)
                relays.append(UnixRelay(bridge_dir / 'rpc.sock', fork_destination))
                bridge_args.append('18762=/bridge/rpc.sock')
                local_url = 'http://127.0.0.1:18762'
            (work / 'hosts').write_text('127.0.0.1 localhost ' + parsed_base.hostname + '\n::1 localhost\n')
            # The PATH wrapper captures adapter before each build/test.
            wrapper = '''#!/bin/sh
action=""
for arg in "$@"; do
  case "$arg" in build|test) action="$arg"; break;; esac
done
if [ -n "$action" ]; then
  seq="$(cat /workspace/.step 2>/dev/null)"
  dir="$(mktemp -d /workspace/.snapshots/XXXXXXXX)"
  printf '%s\\n%s\\n' "$seq" "$action" > "$dir/meta"
  cp /workspace/test/Adapter.t.sol "$dir/Adapter.t.sol" 2>/dev/null || :
fi
'''
            if local_url:
                wrapper += '''if [ "$action" = test ]; then\n  exec /tools/forge-real "$@" --fork-url "$BEHAVIOR_LOCAL_FORK_URL"\nfi\n'''
            wrapper += 'exec /tools/forge-real "$@"\n'
            (work / 'forge').write_text(wrapper)
            (work / 'forge').chmod(0o755)
            command = [bwrap, '--die-with-parent', '--unshare-all', '--cap-add', 'CAP_NET_ADMIN', '--dir', '/usr',
                       '--ro-bind', '/usr/bin', '/usr/bin', '--ro-bind', '/usr/lib', '/usr/lib',
                       '--symlink', 'usr/bin', '/bin', '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib', '/lib64',
                       '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--dir', '/etc', '--dir', '/tools',
                       '--ro-bind', str(package), '/tools/dsh', '--ro-bind', str(node), '/tools/node',
                       '--ro-bind', str(forge), '/tools/forge-real', '--ro-bind', str(solc), '/tools/solc',
                       '--ro-bind', '/usr/sbin/ip', '/tools/ip', '--ro-bind', '/usr/sbin/setpriv', '/tools/setpriv',
                       '--ro-bind', str(Path(__file__).with_name('agent_network.py')), '/tools/agent_network.py',
                       '--ro-bind', str(bridge_dir), '/bridge',
                       '--bind', str(work), '/workspace', '--chdir', '/workspace',
                       '--setenv', 'HOME', '/workspace', '--setenv', 'DSH_HOME', '/workspace/.dsh',
                       '--setenv', 'PATH', '/workspace:/tools:/usr/bin:/bin']
            if raw_config:
                query_log = run_dir / 'raw_queries.jsonl'
                query_log.touch()
                command += ['--bind', str(query_log), '/query-log', '--setenv', 'RAW_HISTORY_QUERY_LOG', '/query-log']
                command += ['--dir', '/source']
                for name in raw_config['projects']:
                    source = Path(raw_config['source_root']) / name
                    if source.is_dir():
                        command += ['--ro-bind', str(source), '/source/' + name]
                command += ['--dir', '/materials']
                for index, source in enumerate(raw_config.get('materials', [])):
                    command += ['--ro-bind', source, '/materials/' + str(index)]
                for name in ('raw_history_query.py', 'common.py', 'abi_decode.py'):
                    command += ['--ro-bind', str(Path(__file__).with_name(name)), '/tools/' + name]
            for file in ('nsswitch.conf',):
                p = Path('/etc') / file
                if p.exists(): command += ['--ro-bind', str(p), '/etc/' + file]
            command += ['--ro-bind', str(work / 'hosts'), '/etc/hosts']
            if Path('/etc/ssl').is_dir(): command += ['--ro-bind', '/etc/ssl', '/etc/ssl']
            command += ['--', '/bin/sh', '-c',
                        ' /tools/ip link set lo up && exec /tools/setpriv --bounding-set=-net_admin /usr/bin/python3 /tools/agent_network.py "$@"',
                        'sandbox', *bridge_args, '--']
            if probe:
                probe_code = """import socket
for port in (18761, 18762):
    with socket.create_connection(('127.0.0.1', port), timeout=2) as s:
        s.sendall(b'probe')
        assert s.recv(5) == b'probe'
try:
    socket.create_connection(('1.1.1.1', 443), timeout=2)
except OSError:
    pass
else:
    raise SystemExit('external network reachable')
print('LLM/RPC relays and external network isolation passed')
"""
                command += ['/bin/sh', '-c', 'test ! -e /home && ! grep -R -l -e secretFocalMarker -e secretHelperMarker -e dummy-key-secret /workspace && /usr/bin/python3 -c "$1"', 'probe', probe_code]
            else:
                command += ['/tools/node', '/tools/dsh/lib/bin.js', '--profile', 'headless',
                            '--patch', '/workspace/model.patch.yml', '--json',
                            'Read input.json. Complete test/Adapter.t.sol in place. Use forge build as needed; do not run tests.']
            local_url_for_llm = bridge_url(base_url, 18761)
            agent_env = {'PATH': '/usr/bin:/bin', 'DEEPSEEK_API_KEY': key, 'DSH_TELEMETRY_MODE': 'DISABLED'}
            if selected:
                agent_env.update(BEHAVIOR_DSH_API_KEY=key, BEHAVIOR_DSH_BASE_URL=local_url_for_llm,
                                 BEHAVIOR_DSH_MODEL=selected.api_model, BEHAVIOR_DSH_EFFORT=selected.reasoning_effort,
                                 BEHAVIOR_DSH_API='openai-responses' if selected.api_mode == 'responses' else 'openai-completions')
            if not selected:
                agent_env['DEEPSEEK_BASE_URL'] = local_url_for_llm
            if local_url:
                agent_env['BEHAVIOR_LOCAL_FORK_URL'] = local_url
            proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                    bufsize=1, start_new_session=True, env=agent_env)
            events = queue.Queue()
            def read_stream(stream, channel):
                for line in iter(stream.readline, ''):
                    events.put((channel, line))
                events.put((channel, None))
            for channel, stream in (('stdout', proc.stdout), ('stderr', proc.stderr)):
                threading.Thread(target=read_stream, args=(stream, channel), daemon=True).start()
            ended = set()
            with (run_dir / 'events.jsonl').open('w') as log:
                while len(ended) < 2 or proc.poll() is None:
                    if time.monotonic() - start >= seconds:
                        exit_reason = 'time_limit'
                        _stop(proc)
                    try:
                        channel, line = events.get(timeout=.1)
                    except queue.Empty:
                        continue
                    if line is None:
                        ended.add(channel)
                        continue
                    safe_line = clean(line, secrets)
                    if channel == 'stderr' and any(phrase in safe_line.lower() for phrase in ('insufficient balance', 'insufficient_balance', 'authentication failed', 'invalid api key')):
                        exit_reason = 'service_error'
                        _stop(proc)
                    if channel == 'stderr':
                        log.write(json.dumps({'type': 'diagnostic', 'text': safe_line.rstrip()}) + '\n')
                        continue
                    try:
                        event = json.loads(safe_line)
                    except ValueError:
                        event = {'type': 'unparsed', 'text': safe_line.rstrip()}
                    if event.get('type') == 'error' and any(phrase in safe_line.lower() for phrase in ('insufficient balance', 'insufficient_balance', 'authentication failed', 'invalid api key')):
                        exit_reason = 'service_error'
                        _stop(proc)
                    log.write(json.dumps(event, ensure_ascii=False) + '\n')
                    if event.get('type') == 'status' and event.get('phase') == 'step_start':
                        steps += 1
                        step_file.seek(0)
                        step_file.write(str(ledger['steps'] + steps))
                        step_file.truncate()
                        step_file.flush()
                    if event.get('type') == 'status' and event.get('phase') == 'step_end':
                        usage_steps.append({'timestamp': time.time(), 'usage': event.get('usage'), 'token_cost': agent_token_cost(event.get('usage')) if not selection or selection == 'deepseek-v4-flash' else None})
                        for k, value in (event.get('usage') or {}).items():
                            if isinstance(value, (int, float)):
                                usage[k] = usage.get(k, 0) + value
            rc = proc.wait()
            if exit_reason == 'error' and rc == 0:
                exit_reason = 'completed'
            snapshot_root = work / '.snapshots'
            if snapshot_root.is_symlink() or not snapshot_root.resolve().is_relative_to(work.resolve()):
                raise ValueError('invalid snapshot directory')
            for snap in sorted(snapshot_root.glob('*/meta'), key=lambda p: p.lstat().st_mtime_ns):
                if snap.is_symlink() or not snap.resolve().is_relative_to(work.resolve()): continue
                source = snap.parent / 'Adapter.t.sol'
                if not source.resolve().is_relative_to(work.resolve()) or source.is_symlink() or not source.is_file(): continue
                candidate = source.read_text(errors='replace')
                if any(secret and secret in candidate for secret in secrets): continue
                meta = snap.read_text().splitlines()
                filename = f'snapshot_{len(snapshots)+1:04d}.sol'
                (run_dir / filename).write_text(candidate)
                snapshots.append({'file': filename, 'step': int(meta[0]) if meta and meta[0].isdigit() else None,
                                  'command': meta[1] if len(meta) > 1 else None})
            adapter = work / 'test' / 'Adapter.t.sol'
            if not adapter.resolve().is_relative_to(work.resolve()) or adapter.is_symlink() or not adapter.is_file():
                raise ValueError('agent did not produce a regular adapter file')
            candidate = adapter.read_text()
            if any(secret and secret in candidate for secret in secrets):
                raise ValueError('agent adapter contains credentials')
            if exit_reason not in ('completed', 'time_limit'):
                raise ValueError('dsh exited unsuccessfully')
            decision_file = work / 'repair_decision.json'
            if decision_file.is_file() and not decision_file.is_symlink():
                try:
                    decision = json.loads(decision_file.read_text()).get('decision')
                    if decision not in ('modified', 'suspected_defect'):
                        decision = None
                except (ValueError, AttributeError):
                    pass
            return candidate
    finally:
        _stop(proc)
        for relay_server in relays:
            relay_server.close()
        if step_file: step_file.close()
        if proc:
            for stream in (proc.stdout, proc.stderr):
                if stream: stream.close()
        ledger['steps'] += steps
        ledger['elapsed_seconds'] = round(time.time() - ledger['started_at'], 3)
        ledger['exit_reason'] = exit_reason
        ledger['time_budget_exhausted'] = exit_reason == 'time_limit' or ledger['elapsed_seconds'] >= timeout
        ledger['usage'] = {k: ledger.get('usage', {}).get(k, 0) + usage.get(k, 0) for k in set(ledger.get('usage', {})) | set(usage)}
        write_json(ledger_path, ledger)
        write_json(run_dir / 'run.json', {'stage': stage, 'task_id': plan['task_id'], 'plan_id': plan['plan_id'],
                   'steps': steps, 'cumulative_steps': ledger['steps'], 'elapsed_seconds': round(time.monotonic()-start, 3),
                   'exit_code': rc, 'exit_reason': exit_reason, 'time_budget_exhausted': ledger['time_budget_exhausted'], 'usage': usage or None, 'usage_steps': usage_steps, 'token_cost': (agent_token_cost(usage) if usage_steps and all(item['token_cost'] is not None for item in usage_steps) else None), 'snapshots': snapshots, 'repair_decision': decision})


def summarize_agent_runs(output, stage):
    records = []
    for file in (output / 'agent_runs').glob('*/run_*/run.json'):
        item = json.loads(file.read_text())
        if item.get('stage') == stage: records.append(item)
    usage = {}
    for row in records:
        for key, value in (row.get('usage') or {}).items(): usage[key] = usage.get(key, 0) + value
    return {'runs': len(records), 'steps': sum(r['steps'] for r in records),
            'elapsed_seconds': round(sum(r['elapsed_seconds'] for r in records), 3),
            'usage': usage or None, 'exit_reasons': {v: sum(r['exit_reason'] == v for r in records) for v in sorted({r['exit_reason'] for r in records})}}
