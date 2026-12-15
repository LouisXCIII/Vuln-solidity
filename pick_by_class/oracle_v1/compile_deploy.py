"""Pilot oracle for AccessControl - PART 1 ONLY: compile + deploy feasibility (PREREG_pilot_oracle_ac.md, sha256 59f7a20d...).
No function is called to cause harm here; this measures only whether each contract compiles with its own solc and deploys
into a local anvil. Reads nothing outside the sample. Resumable.
    python3 -I compile_deploy.py OUT.jsonl WORKER_INDEX N_WORKERS [LIMIT]
"""
import json, os, re, sys, time, subprocess, urllib.request, stat
from eth_abi import encode

S = '/home/user/datasets_ext/fiesta_sample/'
SOLC_DIR = '/opt/solc/'
LIST = json.load(open('/tmp/claude-0/s/831440846204/scratchpad/oracle_ac/solc_list.json'))
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))      # localhost RPC: never via the proxy
GAS = 30_000_000


def solc(ver):
    p = SOLC_DIR + 'solc-' + ver
    if os.path.exists(p):
        return p
    os.makedirs(SOLC_DIR, exist_ok=True)
    fn = LIST['releases'].get(ver)
    if not fn:
        return None
    tmp = p + '.part%d' % os.getpid()
    r = subprocess.run(['curl', '-sS', '-o', tmp, 'https://binaries.soliditylang.org/linux-amd64/' + fn],
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0 or not os.path.exists(tmp) or os.path.getsize(tmp) < 100000:
        if os.path.exists(tmp): os.remove(tmp)
        return None
    os.chmod(tmp, os.stat(tmp).st_mode | stat.S_IEXEC); os.replace(tmp, p)
    return p


def compile_contract(cid):
    d = S + cid + '/'
    meta = json.load(open(d + 'metadata.json'))
    cv = meta.get('CompilerVersion', '')
    if 'vyper' in cv:
        return None, 'vyper'
    m = re.match(r'v?(\d+\.\d+\.\d+)', cv)
    if not m:
        return None, 'no version'
    ver = m.group(1); name = meta['ContractName']
    if os.path.exists(d + 'contract.json'):
        j = json.load(open(d + 'contract.json'))
        sources = {k: {'content': v.get('content', '')} for k, v in (j.get('sources') or {}).items()}
        try:
            import ast as _a
            st = j.get('settings') if isinstance(j.get('settings'), dict) else _a.literal_eval(j.get('settings') or '{}')
        except Exception:
            st = {}
        settings = {k: v for k, v in (st or {}).items() if k in ('optimizer', 'evmVersion', 'remappings', 'viaIR', 'metadata', 'libraries')}
    else:
        fn = 'main.sol' if os.path.exists(d + 'main.sol') else next((f for f in os.listdir(d) if f.endswith('.sol')), None)
        if fn is None:
            return None, 'no source'
        sources = {fn: {'content': open(d + fn, encoding='utf-8', errors='replace').read()}}
        settings = {'optimizer': {'enabled': bool(meta.get('OptimizationUsed')), 'runs': int(meta.get('Runs') or 200)}}
    settings['outputSelection'] = {'*': {'*': ['abi', 'evm.bytecode.object']}}
    sb = solc(ver)
    if sb is None:
        return None, 'no solc %s' % ver
    inp = json.dumps({'language': 'Solidity', 'sources': sources, 'settings': settings})
    try:
        r = subprocess.run([sb, '--standard-json'], input=inp, capture_output=True, text=True, timeout=300)
        out = json.loads(r.stdout)
    except Exception as e:
        return None, 'solc error %s' % repr(e)[:50]
    cs = (out.get('contracts') or {})
    for _f, cc in cs.items():
        if name in cc:
            c = cc[name]; bc = c.get('evm', {}).get('bytecode', {}).get('object', '')
            if not bc:
                return None, 'abstract/no bytecode'
            if '__$' in bc or '__' in bc[:50]:
                return None, 'needs library'
            nctor = sum(1 for f in c['abi'] if f.get('type') == 'constructor' for _ in f['inputs'])
            return dict(abi=c['abi'], bytecode=bc, ver=ver, name=name, ctor_args=nctor), None
    errs = [e.get('formattedMessage', '')[:70] for e in (out.get('errors') or []) if e.get('severity') == 'error']
    return None, 'compile fail: ' + (errs[0].replace('\n', ' ') if errs else 'name not in output')


def value(typ):
    base = re.sub(r'(\[\d*\])+$', '', typ); dims = re.findall(r'\[(\d*)\]', typ)
    if base == 'address':
        v = '0x000000000000000000000000000000000000dEaD'
    elif base.startswith('uint'):
        n = int(base[4:] or 256); v = min(10 ** 18, 2 ** n - 1)
    elif base.startswith('int'):
        n = int(base[3:] or 256); v = min(10 ** 18, 2 ** (n - 1) - 1)
    elif base == 'bool':
        v = False
    elif base == 'string':
        v = 'T'
    elif base == 'bytes':
        v = b''
    elif re.match(r'bytes\d+$', base):
        v = b'\x00' * int(base[5:])
    else:
        raise ValueError(typ)
    for dm in reversed(dims):
        v = [v] * (int(dm) if dm else 1)
    return v


def ctor_calldata(abi):
    ctor = next((f for f in abi if f.get('type') == 'constructor'), None)
    ins = ctor['inputs'] if ctor else []
    if any(i['type'].startswith('tuple') for i in ins):
        raise ValueError('tuple')
    types = [i['type'] for i in ins]
    return encode(types, [value(t) for t in types])


class RPC:
    def __init__(self, port):
        self.url = 'http://127.0.0.1:%d' % port; self.i = 0

    def __call__(self, method, *params):
        self.i += 1
        req = urllib.request.Request(self.url, data=json.dumps({'jsonrpc': '2.0', 'id': self.i, 'method': method, 'params': list(params)}).encode(),
                                     headers={'Content-Type': 'application/json'})
        r = json.loads(OPENER.open(req, timeout=120).read())
        if 'error' in r:
            raise RuntimeError(r['error'].get('message', '')[:80])
        return r['result']


def start_anvil(port):
    p = subprocess.Popen(['/opt/foundry/anvil', '--port', str(port), '--hardfork', 'shanghai', '--disable-code-size-limit',
                          '--gas-limit', str(GAS * 2), '--silent', '--accounts', '2', '--balance', '1000000'],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rpc = RPC(port)
    for _ in range(150):
        try:
            rpc('eth_chainId'); return p, rpc
        except Exception:
            time.sleep(0.1)
    return p, rpc


def deploy_only(rpc, comp):
    """Deploy the compiled contract from the default account. No further calls."""
    dep = rpc('eth_accounts')[0]
    try:
        args = ctor_calldata(comp['abi'])
    except ValueError:
        return 'ctor-args-unsupported', None
    try:
        h = rpc('eth_sendTransaction', {'from': dep, 'data': '0x' + comp['bytecode'] + args.hex(), 'gas': hex(GAS)})
        rc = rpc('eth_getTransactionReceipt', h)
    except Exception as e:
        return 'deploy-error:' + repr(e)[:40], None
    if not rc or rc.get('status') != '0x1' or not rc.get('contractAddress'):
        reason = ''
        try:
            rpc('eth_call', {'from': dep, 'data': '0x' + comp['bytecode'] + args.hex(), 'gas': hex(GAS)}, 'latest')
        except Exception as e:
            reason = repr(e)
        cat = ('ext-call-missing' if 'non-contract' in reason or 'call to non-contract' in reason
               else 'ctor-require' if 'revert' in reason.lower() else 'reverted')
        return 'deploy-reverted:' + cat, None
    addr = rc['contractAddress']
    code = rpc('eth_getCode', addr, 'latest')
    return 'deployed', {'addr': addr, 'code_len': (len(code) - 2) // 2}


def main(out, wi, nw, limit=None):
    man = json.load(open(S + 'SAMPLE_KEYS.json'))
    cids = [k.split('/')[-1] for k in man]
    cids = [c for i, c in enumerate(cids) if i % nw == wi]
    if limit:
        cids = cids[:limit]
    done = set()
    if os.path.exists(out):
        done = {json.loads(l)['cid'] for l in open(out)}
    port = 8545 + wi; proc, rpc = start_anvil(port)
    n = 0
    with open(out, 'a') as fo:
        for cid in cids:
            if cid in done:
                continue
            rec = dict(cid=cid)
            try:
                comp, err = compile_contract(cid)
            except Exception as e:
                comp, err = None, 'exc:' + repr(e)[:50]
            if comp is None:
                rec.update(compiled=False, why=err)
            else:
                rec.update(compiled=True, ver=comp['ver'], name=comp['name'], ctor_args=comp['ctor_args'],
                           n_funcs=sum(1 for f in comp['abi'] if f.get('type') == 'function'))
                try:
                    stage, info = deploy_only(rpc, comp)
                except Exception as e:
                    stage, info = 'deploy-exc:' + repr(e)[:40], None
                    proc.kill(); proc, rpc = start_anvil(port)
                rec['deploy'] = stage
                if info:
                    rec['code_len'] = info['code_len']
            fo.write(json.dumps(rec) + '\n'); fo.flush(); n += 1
            if n % 50 == 0:
                print(wi, n, flush=True)
    proc.kill()
    print('worker', wi, 'done', n, flush=True)


if __name__ == '__main__':
    a = sys.argv
    main(a[1], int(a[2]), int(a[3]), int(a[4]) if len(a) > 4 else None)
