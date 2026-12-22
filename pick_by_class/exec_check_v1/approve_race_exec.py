"""Confirm an approve-race alert by running it, so that the verdict is an observation and not a rater's opinion.

Property (definition A11): with a non-zero allowance in place, approve(spender, new) replaces it directly.
  approve(S, 5); approve(S, 7)  ->  RACE     allowance is now 7
                                    GUARDED  allowance is still 5 (the call reverted or returned false)
                                    OTHER    anything else (for example an approve that adds)
                                    INCONCLUSIVE  the first approve did not set 5 from empty storage (paused, needs a balance, ...)
The deployed (runtime) code runs in a local EVM with EMPTY storage; no constructor, no network, no attacker contract. A contract whose
storage enables a guard later (a switchable flag) is therefore outside what this shows. Only RACE should be used as a positive.

Needs: pip install pyrevm packaging "eth-hash[pycryptodome]"; a folder of solc binaries named by version (0.4.24, 0.8.28, ...).
Usage: python3 -I approve_race_exec.py ALERTS.json OUT.json --solc-dir DIR
ALERTS.json: list of {"path", "line", "code"}; each output row gets res, detail, solc, owner, via ("own" = the contract holding the
function was run; "derived" = that contract has no code of its own, so contracts built from the same file were run).
"""
import argparse, collections, json, multiprocessing as mp, os, re, subprocess

from eth_hash.auto import keccak
from packaging.specifiers import SpecifierSet
from packaging.version import Version
from pyrevm import EVM, AccountInfo

HOLDER, SPENDER, TOKEN = '0x' + '11' * 20, '22' * 20, '0x' + '33' * 20
sel = lambda sig: keccak(sig.encode())[:4].hex()
APPROVE, ALLOWANCE = sel('approve(address,uint256)'), sel('allowance(address,address)')
word = lambda h: h.rjust(64, '0')


def _spec(pragma):
    """One SpecifierSet per `||` alternative of a pragma."""
    out = []
    for alt in pragma.split('||'):
        parts = []
        for op, x in re.findall(r'(\^|~|>=|<=|>|<|=)?\s*v?"?(\d+\.\d+(?:\.\d+)?)', alt):
            if x.count('.') == 1: x += '.0'
            major, minor, _ = map(int, x.split('.'))
            parts.append(f'>={x},<{major}.{minor + 1}.0' if op in ('^', '~') else (op if op and op != '=' else '==') + x)
        out.append(SpecifierSet(','.join(parts)))
    return out


def pick_solc(src, versions):
    """Newest installed version allowed by every pragma; else the closest later one of the same minor (the pragma is blanked)."""
    pragmas = re.findall(r'pragma\s+solidity\s*([^;]+);', src)
    ok = [v for v in versions if all(any(v in s for s in _spec(p)) for p in pragmas)]
    if ok: return str(ok[-1])
    m = re.search(r'0\.(\d+)\.(\d+)', ' '.join(pragmas))
    same = [v for v in versions if m and v.minor == int(m.group(1))]
    later = [v for v in same if v.micro >= int(m.group(2))] or same
    return str(later[0]) if later else None


def compile_file(path, solc_dir, versions):
    src = open(path, errors='replace').read()
    v = pick_solc(src, versions)
    if not v: return None, 'no compiler', None
    text = re.sub(r'pragma\s+solidity[^;]*;', lambda m: ' ' * len(m.group(0)), src).replace('SPDX-License-Identifier', 'SPDX_')
    try: r = subprocess.run([os.path.join(solc_dir, v), '--combined-json', 'bin-runtime', '-'], input=text.encode(), capture_output=True, timeout=40)
    except subprocess.TimeoutExpired: return None, 'compiler timeout', v
    if r.returncode:
        err = [x for x in r.stderr.decode(errors='replace').split('\n') if 'rror' in x]
        return None, 'compile error: ' + (err[0][:150] if err else ''), v
    return json.loads(r.stdout)['contracts'], '', v


def run_property(runtime_hex):
    evm = EVM(gas_limit=30_000_000)
    evm.insert_account_info(TOKEN, AccountInfo(code=bytes.fromhex(runtime_hex)))
    evm.insert_account_info(HOLDER, AccountInfo(balance=10 ** 20))

    def call(data):
        try: return True, bytes(evm.message_call(HOLDER, TOKEN, calldata=bytes.fromhex(data), gas=3_000_000))
        except Exception: return False, b''                              # revert / invalid opcode

    def allowance():
        ok, out = call(ALLOWANCE + word(HOLDER[2:]) + word(SPENDER))
        return int.from_bytes(out[:32], 'big') if ok and len(out) >= 32 else None

    approve = lambda n: call(APPROVE + word(SPENDER) + word(hex(n)[2:]))[0]
    before = allowance(); approve(5); first = allowance()
    if before != 0 or first != 5: return 'INCONCLUSIVE', f'{before}->{first}'
    ok = approve(7); second = allowance()
    return {7: 'RACE', 5: 'GUARDED'}.get(second, 'OTHER'), f'5->{second}, call {"ok" if ok else "reverted"}'


def owner_of(src, line):
    for text in reversed(src.split('\n')[:line]):
        m = re.match(r'\s*(?:abstract\s+)?(?:contract|library|interface)\s+(\w+)', text)
        if m: return m.group(1)
    return None


def check(job):
    row, solc_dir, versions = job
    contracts, why, v = compile_file(row['path'], solc_dir, versions)
    row = dict(row, solc=v)
    if contracts is None: return dict(row, res='NOCOMPILE', detail=why)
    owner = owner_of(open(row['path'], errors='replace').read(), row['line'])
    res = {}
    for name, c in contracts.items():
        code = re.sub(r'__.{38}', '00' * 20, c.get('bin-runtime', ''))   # unlinked libraries
        if APPROVE in code: res[name.split(':')[-1]] = run_property(code)
    if owner in res: got, via = res[owner], 'own'
    else: got, via = (min(res.values(), key=lambda x: x[0] != 'RACE') if res else ('NOCODE', '')), 'derived'
    return dict(row, res=got[0], detail=got[1], owner=owner, via=via, contracts={k: x[0] for k, x in res.items()})


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('alerts'); ap.add_argument('out'); ap.add_argument('--solc-dir', required=True)
    ap.add_argument('--jobs', type=int, default=os.cpu_count()); a = ap.parse_args()
    versions = sorted(Version(x) for x in os.listdir(a.solc_dir))
    with mp.Pool(a.jobs) as pool: out = pool.map(check, [(r, a.solc_dir, versions) for r in json.load(open(a.alerts))], chunksize=2)
    json.dump(out, open(a.out, 'w'), indent=0)
    print(len(out), dict(collections.Counter(x['res'] for x in out)))


if __name__ == '__main__': main()
