#!/usr/bin/env python3
"""Run one project's fixed deployment and one-hour ItyFuzz campaign."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time
import tomllib
import urllib.request

from common import write_json, abi_signature, selector
from llm_client import load_env_file
from materialize_foundry_projects import compiler_version, fixed_deployment_source, fixed_deployment_record, foundry_toml, load_target_standard_input, fork_rpc_url, load_fork_config, safe_source_name
from agent_codegen import _stop


def local_process_env():
    """Avoid routing local Anvil RPC traffic through inherited proxies."""
    env = {key: value for key, value in os.environ.items()
           if key.lower() not in ('http_proxy', 'https_proxy', 'all_proxy')}
    env['NO_PROXY'] = env['no_proxy'] = '127.0.0.1,localhost,::1'
    return env


def rpc(url, method, params):
    data = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(urllib.request.Request(url, data, {'Content-Type': 'application/json'}), timeout=120) as response:
        result = json.load(response)
    if 'error' in result:
        raise RuntimeError(str(result['error']))
    return result['result']


def validation_remappings(dataset, project_id):
    path = Path(dataset) / 'target' / project_id / 'build' / 'validation_foundry.toml'
    if not path.is_file():
        return []
    with path.open('rb') as stream:
        return tomllib.load(stream).get('profile', {}).get('default', {}).get('remappings', [])


def expose_remapping_sources(project, remappings):
    """Expose compiler source paths at Foundry's project-root remapping paths."""
    for mapping in sorted(remappings, key=len):
        _, separator, target = mapping.partition('=')
        if not separator:
            continue
        target = target.rstrip('/')
        if target.startswith('src/'):
            target = target[4:]
        if not target or target.startswith('../') or target.startswith('/'):
            continue
        source = project / 'src' / target
        destination = project / target
        if source.exists() and not destination.exists():
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.symlink_to(source, target_is_directory=True)


def transaction_receipt(url, tx):
    for _ in range(100):
        receipt = rpc(url, 'eth_getTransactionReceipt', [tx])
        if receipt is not None:
            return receipt
        time.sleep(.1)
    raise RuntimeError('transaction receipt timed out')


def created(frame):
    found = []
    if frame.get('type', '').upper() in ('CREATE', 'CREATE2') and frame.get('to') and not frame.get('error'):
        found.append(frame['to'].lower())
    for child in frame.get('calls', []):
        found.extend(created(child))
    return found


def trace_calls(work):
    calls = set()
    for path in (work / 'traces').glob('*.json'):
        try:
            for _, item in json.loads(path.read_text()).get('data', []):
                data = item.get('input', '').removeprefix('0x')
                if len(data) >= 8:
                    calls.add((item.get('contract', '').lower(), data[:8].lower()))
        except (ValueError, OSError, TypeError):
            continue
    return sorted(calls)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dataset', type=Path, required=True)
    p.add_argument('--project', required=True)
    p.add_argument('--task', type=Path, required=True, help='one task JSON containing specification_files')
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--tasks', type=Path)
    p.add_argument('--fork-config', type=Path)
    p.add_argument('--env-file', type=Path, required=True)
    p.add_argument('--seed', type=int, default=1)
    p.add_argument('--dry-run', action='store_true')
    args = p.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    record = {'project': args.project, 'condition': 'ityfuzz', 'seed': args.seed, 'budget_seconds': 3600, 'completed': False}
    if args.dry_run:
        print(json.dumps(record))
        return
    start = time.monotonic()
    proc = None
    proxy = None
    stage = 'prepare'
    try:
        row = json.loads(args.task.read_text())
        material = args.dataset / row['specification_files'][0]
        standard = load_target_standard_input(args.dataset, args.project, material)
        provenance = json.loads((material.parent / 'provenance.json').read_text())
        version = compiler_version(provenance)
        rows = json.loads(args.tasks.read_text()) if args.tasks else [row]
        fixed = fixed_deployment_record(args.dataset, args.project)
        source = fixed_deployment_source(args.dataset, args.project)
        if source is None:
            raise ValueError('fixed deployment is missing')
        project = args.output / 'foundry'
        (project / 'test').mkdir(parents=True, exist_ok=True)
        contents = {name: value.get('content', '') for name, value in standard['sources'].items()}
        for name, content in contents.items():
            path = project / 'src' / safe_source_name(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        settings = dict(standard.get('settings', {}))
        settings['remappings'] = settings.get('remappings') or validation_remappings(args.dataset, args.project)
        expose_remapping_sources(project, settings['remappings'])
        (project / 'foundry.toml').write_text(foundry_toml(version, settings, contents))
        (project / 'test/TargetDeployment.sol').write_text(source)
        entries = sorted({fixed.get('contract_entrypoints', {}).get(item['contract'], fixed.get('entrypoint', '_deployTargetFixture()')) for item in rows})
        constructor_visibility = ' public' if tuple(map(int, version.split('.'))) < (0, 7, 0) else ''
        (project / 'test/ItyDeployer.sol').write_text(f'pragma solidity {version};\nimport "./TargetDeployment.sol";\n' + ''.join(f'contract ItyDeployer{i} is TargetDeployment {{ constructor(){constructor_visibility} {{ {entry}; }} }}\n' for i, entry in enumerate(entries)))
        load_env_file(args.env_file)
        fork = load_fork_config(args.fork_config).get(args.project)
        upstream = fork_rpc_url(fork, 'BEHAVIOR_FORK_RPC_URL', required=True)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
        url = f'http://127.0.0.1:{port}'
        command = ['anvil', '--host', '127.0.0.1', '--port', str(port), '--chain-id', '31337', '--disable-code-size-limit', '--gas-limit', '1000000000']
        if fork:
            from rpc_proxy import start as start_proxy
            proxy, local_upstream = start_proxy(upstream)
            command += ['--fork-url', local_upstream, '--fork-block-number', str(fork['block'])]
        stage = 'fork'
        proc = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True, env=local_process_env())
        for _ in range(600):
            try:
                accounts = rpc(url, 'eth_accounts', []); break
            except OSError:
                if proc.poll() is not None: raise RuntimeError('anvil exited')
                time.sleep(.1)
        else:
            raise RuntimeError('anvil did not start')
        for _ in range(600):
            try:
                latest_block = rpc(url, 'eth_blockNumber', [])
                if latest_block is not None:
                    break
            except (OSError, RuntimeError):
                if proc.poll() is not None: raise RuntimeError('anvil exited')
            time.sleep(.1)
        else:
            raise RuntimeError('anvil latest block number was not available')
        stage = 'build'
        subprocess.run(['forge', 'build', '--root', str(project)], check=True,
                       stdout=subprocess.DEVNULL, env=local_process_env())
        needed_libraries = {
            (lib['source'], lib['contract']) for lib in fixed.get('libraries', [])
        }
        for artifact_path in (project / 'out').glob('*/*.json'):
            try:
                artifact = json.loads(artifact_path.read_text())
            except (OSError, ValueError):
                continue
            for source_name, contracts in artifact.get('bytecode', {}).get('linkReferences', {}).items():
                needed_libraries.update((source_name, contract) for contract in contracts)
        linked_libraries = {}
        def write_library_links():
            config_path = project / 'foundry.toml'
            lines = [line for line in config_path.read_text().splitlines()
                     if not line.lstrip().startswith('libraries = ')]
            lines.append('libraries = ' + json.dumps([
                f'{source}:{name}:{address}'
                for (source, name), address in sorted(linked_libraries.items())
            ]))
            config_path.write_text('\n'.join(lines) + '\n')

        while needed_libraries:
            newly_linked = []
            for source_name, contract in sorted(needed_libraries):
                inspect_name = 'src/' + source_name + ':' + contract
                code = subprocess.check_output(
                    ['forge', 'inspect', '--root', str(project), inspect_name, 'bytecode'],
                    text=True, env=local_process_env(),
                ).strip()
                if '_' in code:
                    continue
                tx = rpc(url, 'eth_sendTransaction', [{'from': accounts[0], 'data': code, 'gas': hex(500_000_000)}])
                receipt = transaction_receipt(url, tx)
                if not receipt or int(receipt['status'], 16) != 1:
                    raise RuntimeError(f'library deployment failed: {contract}')
                linked_libraries[(source_name, contract)] = receipt['contractAddress']
                newly_linked.append((source_name, contract))
            if not newly_linked:
                names = ', '.join(f'{source}:{name}' for source, name in sorted(needed_libraries))
                raise RuntimeError(f'could not resolve external library links: {names}')
            needed_libraries.difference_update(newly_linked)
            if needed_libraries:
                write_library_links()
                subprocess.run(['forge', 'build', '--root', str(project)], check=True,
                               stdout=subprocess.DEVNULL, env=local_process_env())
        if linked_libraries:
            write_library_links()
            subprocess.run(['forge', 'build', '--root', str(project)], check=True,
                           stdout=subprocess.DEVNULL, env=local_process_env())
        stage = 'deployment'
        traces, addresses, txs = [], set(), []
        for i in range(len(entries)):
            bytecode = subprocess.check_output(['forge', 'inspect', '--root', str(project), f'ItyDeployer{i}', 'bytecode'], text=True).strip()
            tx = rpc(url, 'eth_sendTransaction', [{'from': accounts[0], 'data': bytecode, 'gas': hex(500_000_000)}])
            receipt = transaction_receipt(url, tx)
            if not receipt or int(receipt['status'], 16) != 1: raise RuntimeError('fixed deployment failed')
            trace = rpc(url, 'debug_traceTransaction', [tx, {'tracer': 'callTracer'}])
            traces.append(trace); txs.append(tx)
            addresses.update(set(created(trace)) - {receipt['contractAddress'].lower()})
        addresses = sorted(addresses)
        if not addresses: raise RuntimeError('deployment created no target contracts')
        artifacts = []
        for path in (project / 'out').glob('*/*.json'):
            try:
                obj = json.loads(path.read_text())
                bytecode = obj.get('bytecode', {}).get('object', '').removeprefix('0x').lower()
                if bytecode and re.fullmatch('[0-9a-f]+', bytecode):
                    artifacts.append((bytecode, path.parent.name + ':' + path.stem))
            except (ValueError, OSError, AttributeError):
                continue
        address_contract = {}
        def identify(frame):
            if frame.get('type', '').upper() in ('CREATE', 'CREATE2') and frame.get('to'):
                code = frame.get('input', '').removeprefix('0x').lower()
                matches = [(len(value), name) for value, name in artifacts if code.startswith(value)]
                if matches:
                    address_contract[frame['to'].lower()] = max(matches)[1]
            for child in frame.get('calls', []): identify(child)
        for trace in traces: identify(trace)
        write_json(args.output / 'deployment.json', {'transactions': txs, 'target_addresses': addresses, 'contracts': address_contract})
        stage = 'fuzz'
        binary = shutil.which('ityfuzz') or str(Path.home() / '.ityfuzz/bin/ityfuzz')
        work = (args.output / 'work').resolve()
        # When --chain-type is present, ItyFuzz ignores --onchain-url and uses
        # its built-in endpoint for that chain (localhost:8545 for `local`).
        # Use its custom-chain mode so the selected ephemeral Anvil port is honored.
        cmd = [binary, 'evm', '-t', ','.join(addresses), '-u', url, '-i', '31337',
               '-e', url, '-n', 'local', '--only-fuzz', ','.join(addresses),
               '--run-forever', '--seed', str(args.seed), '-w', str(work), '--', 'forge', 'build']
        with (args.output / 'ityfuzz.log').open('w') as log:
            try:
                local_env = local_process_env()
                result = subprocess.run(cmd, cwd=project, stdout=log, stderr=subprocess.STDOUT, timeout=3600, env=local_env)
                record['return_code'] = result.returncode
                raise RuntimeError('ItyFuzz exited before its 3600-second budget')
            except subprocess.TimeoutExpired:
                record.update(completed=True, return_code=124)
        record['covered_calls'] = trace_calls(work)
        record['address_contract'] = address_contract
        abi_map = {}
        for path in (project / 'out').glob('*/*.json'):
            try:
                artifact = json.loads(path.read_text())
                name = path.parent.name + ':' + path.stem
                abi_map[name] = {selector(abi_signature(item)).removeprefix('0x'): abi_signature(item) for item in artifact.get('abi', []) if item.get('type') == 'function'}
            except (OSError, ValueError, TypeError):
                continue
        ity_abis = json.loads((work / 'abis.json').read_text()) if (work / 'abis.json').is_file() else {}
        covered = []
        for address, call in record['covered_calls']:
            contract = address_contract.get(address)
            signatures = []
            for group in ity_abis.get(address.removeprefix('0x'), []):
                for entry in group:
                    if call in entry: signatures.append(entry[call])
            if contract and call in abi_map.get(contract, {}): signatures.append(abi_map[contract][call])
            covered.extend({'address': address, 'contract': contract, 'signature': sig, 'selector': call} for sig in sorted(set(signatures)))
        record['covered_functions'] = covered
        record['coverage_basis'] = 'saved ItyFuzz corpus traces; absence is inconclusive'
        record['violations'] = [str(p) for directory in (work, project / 'solutions') if directory.exists()
                                for p in sorted(directory.rglob('*')) if p.is_file() and ('solution' in str(p).lower() or 'bug' in p.name.lower())]
    except Exception as error:
        record['failure_location'] = stage
        record['error'] = re.sub(r'https?://[^\s]+', '[URL]', str(error))[:1000]
    finally:
        _stop(proc)
        if proxy:
            proxy.shutdown()
            proxy.server_close()
        record['elapsed_seconds'] = round(time.monotonic() - start, 3)
        write_json(args.output / 'ITYFUZZ_RECORD.json', record)
    if not record['completed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
