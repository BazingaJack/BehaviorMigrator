#!/usr/bin/env python3
"""Low-cost verified-code screen; no trace_filter, debug traces or collection."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

from build_dataset import load_env, parse_etherscan_source, configured_rpc_settings
from check_source_family import contract_fingerprint, compare


COMPILE_CACHE = {}


class StopScreening(Exception):pass


def save(path, value):
    with path.open('x') as stream:json.dump(value,stream,indent=2);stream.write('\n')


class Client:
    def __init__(self, output):
        load_env();self.output=output;self.key=os.environ.get('ETHERSCAN_API_KEY','');self.urls=configured_rpc_settings('ankr')[1]
        if not self.key or not self.urls:raise StopScreening('missing_local_credentials')
        self.count=0

    def fetch(self,url,label,payload=None):
        for attempt in range(4):
            self.count+=1;started=time.monotonic();meta={'request_index':self.count,**label,'attempt':attempt+1};body=None
            try:
                request=urllib.request.Request(url,data=json.dumps(payload).encode() if payload else None,headers={'User-Agent':'Source-screening/1.0','Accept-Encoding':'gzip',**({'Content-Type':'application/json'} if payload else {})})
                try:response=urllib.request.urlopen(request,timeout=45)
                except urllib.error.HTTPError as error:response=error
                with response:
                    raw=response.read();meta['http_status']=response.status;encoding=response.headers.get('Content-Encoding','')
                meta.update(wire_bytes=len(raw),wire_sha256=hashlib.sha256(raw).hexdigest())
                if meta['http_status'] in (401,402,403):raise StopScreening('authentication_or_billing')
                if meta['http_status']==404:return None
                body=json.loads(gzip.decompress(raw) if encoding.lower()=='gzip' else raw)
                if 'error' in body:
                    message=str(body['error'].get('message','')).lower();meta['error_code']=body['error'].get('code')
                    if meta['error_code']==-32053 or any(t in message for t in ['balance','credit','unauthorized','invalid key','forbidden','billing']):raise StopScreening('authentication_or_billing')
                    raise ValueError('rpc_error')
                if label['service']=='etherscan' and str(body.get('status'))!='1':
                    message=str(body.get('result','')).lower()
                    if 'no transactions found' in message or body.get('result')==[]:return []
                    if any(t in message for t in ['invalid api key','missing api key','balance','credit','not activated']):raise StopScreening('authentication_or_billing')
                    if 'rate limit' in message or 'max rate' in message:raise ValueError('rate_limit')
                    return {'screening_unavailable':True}
                meta['ok']=True
                if label.get('service')=='ankr' and label.get('method')=='eth_blockNumber':meta['observed_block']=int(body['result'],16)
                return body['result'] if label['service'] in ('etherscan','ankr') else body
            except StopScreening as error:
                meta.update(ok=False,error_type=str(error));raise
            except Exception as error:
                meta.update(ok=False,error_type=type(error).__name__)
                if attempt==3:raise StopScreening('same_request_retries_exhausted') from None
            finally:
                meta['elapsed_seconds']=round(time.monotonic()-started,3)
                with (self.output/'requests.jsonl').open('a') as stream:stream.write(json.dumps(meta)+'\n')
            time.sleep(2**attempt)

    def scan(self,action,**params):
        time.sleep(.25)
        url='https://api.etherscan.io/v2/api?'+urllib.parse.urlencode({'chainid':1,'module':'contract' if action in ('getsourcecode','getcontractcreation') else 'logs' if action=='getLogs' else 'account','action':action,**params,'apikey':self.key})
        return self.fetch(url,{'service':'etherscan','action':action,'public_params':params})

    def rpc(self,method,params):
        if method not in ('eth_getCode','eth_getStorageAt','eth_blockNumber'):raise ValueError('method outside low-cost screen')
        return self.fetch(self.urls[0],{'service':'ankr','method':method},{'jsonrpc':'2.0','id':1,'method':method,'params':params})


def executable_code(value):
    """Reuse the collector's compiler-metadata policy, with a CBOR map guard."""
    raw=bytes.fromhex(value.removeprefix('0x'))
    if len(raw)<3:return raw
    size=int.from_bytes(raw[-2:],'big')
    begin=len(raw)-size-2
    if begin<0 or not size or raw[begin]>>5!=5:return raw
    return raw[:begin]


def match_creation(compiled,actual,verified_args,constructor_inputs):
    actual=actual.removeprefix('0x');verified_args=verified_args.removeprefix('0x')
    if not re.fullmatch('[0-9a-fA-F]*',compiled):return None,None
    if len(actual)<len(compiled):return False,None
    code=actual[:len(compiled)];args=actual[len(compiled):]
    if verified_args and args.lower()!=verified_args.lower():return False,None
    if not constructor_inputs and args:return False,None
    if constructor_inputs and (len(args)%64 or len(args)<64*len(constructor_inputs)):return False,None
    return executable_code(compiled)==executable_code(code),args


def bind_immutables(artifact,onchain):
    expected_hex=artifact['object'];actual=bytes.fromhex(onchain.removeprefix('0x'));bindings={}
    if len(expected_hex)!=len(actual)*2:return False,bindings
    for source,libraries in artifact.get('linkReferences',{}).items():
        for name,refs in libraries.items():
            values=[actual[r['start']:r['start']+r['length']] for r in refs]
            if len(set(values))!=1:return False,bindings
            value=values[0].hex();bindings['library:'+source+':'+name]=value
            for ref in refs:
                lo=ref['start']*2;hi=(ref['start']+ref['length'])*2
                existing=expected_hex[lo:hi]
                if re.fullmatch('[0-9a-fA-F]+',existing) and existing.lower()!=value:return False,bindings
                expected_hex=expected_hex[:lo]+value+expected_hex[hi:]
    expected=bytearray.fromhex(expected_hex)
    for declaration,refs in artifact.get('immutableReferences',{}).items():
        values=[actual[r['start']:r['start']+r['length']] for r in refs]
        if len(set(values))!=1:return False,bindings
        bindings[declaration]=values[0].hex()
        for ref in refs:expected[ref['start']:ref['start']+ref['length']]=values[0]
    return executable_code(expected.hex())==executable_code(actual.hex()),bindings


def minimal_proxy_implementation(code):
    match=re.fullmatch(r'0x363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3',code.lower())
    return '0x'+match.group(1) if match else None


def compile_verified(row,out):
    version=re.search(r'\d+\.\d+\.\d+',row['CompilerVersion']).group()
    compiler=Path.home()/'.solcx'/('solc-v'+version)
    if not compiler.exists():
        cache=Path(__file__).resolve().parents[2]/'.cache/solc'
        cache.mkdir(parents=True,exist_ok=True)
        compiler=cache/('solc-v'+version)
        if not compiler.exists():
            prefix='https://raw.githubusercontent.com/ethereum/solc-bin/gh-pages/linux-amd64/'
            with urllib.request.urlopen(prefix+'list.json',timeout=45) as response:index=json.load(response)
            filename=index['releases'][version]
            build=next(entry for entry in index['builds'] if entry['path']==filename)
            with urllib.request.urlopen(prefix+filename,timeout=60) as response:binary=response.read()
            if hashlib.sha256(binary).hexdigest()!=build['sha256'].removeprefix('0x'):raise StopScreening('compiler_checksum_mismatch')
            with compiler.open('xb') as stream:stream.write(binary)
            compiler.chmod(0o755)
            save(cache/('solc-v'+version+'.download.json'),{'url':prefix+filename,'sha256':build['sha256'],'version':version})
    standard=parse_etherscan_source(row)
    standard['settings']['outputSelection']={'*':{'*':['abi','evm.bytecode','evm.deployedBytecode'],'':['ast']}}
    cache_key=hashlib.sha256((version+json.dumps(standard,sort_keys=True)).encode()).hexdigest()
    if cache_key in COMPILE_CACHE:
        previous,output=COMPILE_CACHE[cache_key]
        os.link(previous/'standard_input.json',out/'standard_input.json')
        os.link(previous/'standard_output.json',out/'standard_output.json')
    else:
        save(out/'standard_input.json',standard)
        result=subprocess.run([str(compiler),'--standard-json'],input=json.dumps(standard),text=True,capture_output=True,timeout=180)
        output=json.loads(result.stdout);save(out/'standard_output.json',output)
        COMPILE_CACHE[cache_key]=(out,output)
    errors=[x for x in output.get('errors',[]) if x['severity']=='error']
    if errors:return None,None,None,{'passed':False,'reason':'compilation_errors','error_count':len(errors)}
    matches=[(p,n,c) for p,cs in output['contracts'].items() for n,c in cs.items() if n==row['ContractName']]
    if len(matches)!=1:return None,None,None,{'passed':False,'reason':'ambiguous_compiled_contract'}
    p,n,artifact=matches[0]
    return standard,output,artifact,{'passed':True,'compiler':row['CompilerVersion'],'contract':p+':'+n}


def screen_address(client,address,out,references):
    out.mkdir();start_count=client.count;report={'address':address,'chain_id':1,'status':'pending','checks':{}}
    try:
        rows=client.scan('getsourcecode',address=address);save(out/'etherscan_source.json',rows)
        if not isinstance(rows,list) or not rows or not rows[0].get('SourceCode'):
            alternative=client.fetch('https://sourcify.dev/server/v2/contract/1/'+address+'?fields=all',{'service':'sourcify','address':address})
            save(out/'sourcify_verification.json',alternative)
            if not alternative or not alternative.get('stdJsonInput'):
                report.update(status='skipped',reason='source_unverified_on_etherscan_and_sourcify');return report
            compilation_info=alternative['compilation']
            row={'SourceCode':json.dumps(alternative['stdJsonInput']),'CompilerVersion':compilation_info['compilerVersion'],'ContractName':compilation_info['name'],'ConstructorArguments':''}
            report['verification_origin']='sourcify'
        else:
            row=rows[0];report['verification_origin']='etherscan'
        code=client.rpc('eth_getCode',[address,client.block_tag]);save(out/'runtime.json',{'code':code})
        clone_implementation=minimal_proxy_implementation(code)
        if clone_implementation:
            if row.get('Implementation','').lower()!=clone_implementation:
                report.update(status='pending_decision',reason='minimal_proxy_verified_implementation_mismatch');return report
            impl=screen_address(client,clone_implementation,out/'implementation',references)
            report.update(proxy_kind='EIP-1167',implementation=clone_implementation,implementation_check=impl)
            report['checks'].update(runtime_matches_exact_eip1167_template=True,target_family_exclusion=impl.get('checks',{}).get('target_family_exclusion'))
            if impl['status']!='code_checks_passed':
                report.update(status=impl['status'],reason='implementation_'+impl.get('reason','incomplete'));return report
            report.update(status='code_checks_passed',contract=impl['contract'],family_contract=impl['family_contract'])
            return report
        standard,output,artifact,compilation=compile_verified(row,out);report['compilation']=compilation
        if not compilation['passed']:report.update(status='skipped',reason=compilation['reason']);return report
        creation=client.scan('getcontractcreation',contractaddresses=address);save(out/'creation.json',creation)
        deployment=creation[0] if isinstance(creation,list) and creation else {}
        expected=artifact['evm']['bytecode']['object']
        constructor=next((x.get('inputs',[]) for x in artifact['abi'] if x.get('type')=='constructor'),[])
        creation_match,recovered_args=match_creation(expected,deployment['creationBytecode'],row.get('ConstructorArguments',''),constructor) if deployment.get('creationBytecode') else (None,None)
        report['creation_bytecode_available']=bool(deployment.get('creationBytecode'))
        report['constructor_arguments_from_deployment_record']=recovered_args
        report['constructor_arguments_missing_in_verified_source']=not bool(row.get('ConstructorArguments')) and bool(constructor)
        runtime_match,bindings=bind_immutables(artifact['evm']['deployedBytecode'],code)
        exact_creation=(expected+str(recovered_args)).lower()==deployment['creationBytecode'].removeprefix('0x').lower() if recovered_args is not None else None
        report['checks'].update(creation_bytecode_match=creation_match,creation_bytecode_exact_including_metadata=exact_creation,runtime_match_after_binding_compiler_immutable_references=runtime_match,metadata_policy='ignore trailing_solc_metadata; bind only compiler-declared immutable/link slots; consistent with build_dataset.matches_historical_code')
        report['immutable_bindings_from_observed_runtime']=bindings
        if not runtime_match:
            report.update(status='skipped',reason='runtime_bytecode_mismatch');return report
        report['creation_comparison_is_additional_reference']=True
        if row.get('Proxy')=='1' or row.get('Implementation'):
            implementation=(row.get('Implementation') or '').lower()
            slot=client.rpc('eth_getStorageAt',[address,'0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc',client.block_tag])
            if not implementation or int(slot,16)!=int(implementation,16):
                report.update(status='pending_decision',reason='unsupported_or_ambiguous_proxy_implementation');return report
            impl=screen_address(client,implementation,out/'implementation',references)
            report['implementation_check']=impl
            report['checks']['target_family_exclusion']=impl.get('checks',{}).get('target_family_exclusion')
            if impl['status']!='code_checks_passed':
                report.update(status=impl['status'],reason='implementation_'+impl.get('reason','incomplete'));return report
            report['implementation']=implementation
            report['family_contract']=impl['contract']
        else:
            fingerprint=contract_fingerprint(standard,output,compilation['contract'])
            reports=[compare(fingerprint,ref) for ref in references];save(out/'family_checks.json',reports)
            report['checks']['target_family_exclusion']=not any(r['same_family'] for r in reports)
            if not report['checks']['target_family_exclusion']:
                report.update(status='skipped',reason='target_family');return report
            report['family_contract']=compilation['contract']
        report.update(status='code_checks_passed',contract=compilation['contract'],deployed_block=int(deployment['blockNumber']) if deployment.get('blockNumber') else None)
        return report
    except StopScreening as error:
        report.update(status='stopped',reason=str(error));return report
    finally:
        report['requests']=client.count-start_count
        save(out/'checks.json',report)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);parser.add_argument('--references',type=Path,required=True)
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=False);config=json.loads(args.config.read_text());manifest=json.loads(args.references.read_text())
    references=[contract_fingerprint(json.loads(Path(r['input']).read_text()),json.loads(Path(r['output']).read_text()),r['contract']) for r in manifest]
    client=Client(args.output);client.block_tag=client.rpc('eth_blockNumber',[]);reports=[]
    for index,address in enumerate(config['addresses']):
        report=screen_address(client,address,args.output/f'contract_{index}',references);reports.append(report);print(json.dumps({k:report[k] for k in ('address','status','reason','requests','contract','implementation') if k in report}),flush=True)
        if report['status'] in ('stopped','pending_decision','skipped'):break
    save(args.output/'summary.json',{'protocol':config['protocol'],'reports':reports,'requests':client.count,'trace_requests':0,'frozen':False})
    return 1 if any(r['status'] in ('stopped','pending_decision') for r in reports) else 0


if __name__=='__main__':raise SystemExit(main())
