"""D1 pilot builder (outside the repo). Reads only completed Zellic sample dirs; writes /home/user/datasets_ext/d1_pilot/."""
import json, os, re, sys, hashlib, random, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11'); sys.path.insert(0, '/home/user/Vuln-solidity')
import acc_v11, acc_v12, ree_v11, ree_v12, ret_v12, int_v13, tod_v14
S = '/home/user/datasets_ext/fiesta_sample/'; OUT = '/home/user/datasets_ext/d1_pilot/'
# verbatim helpers from pick_by_class/build_pick_v1.py (blank, functions, toks, abstract_hash)
def blank(s):
    s = re.sub(r'/\*.*?\*/', lambda m: re.sub(r'[^\n]', ' ', m.group()), s, flags=re.S)
    return re.sub(r'//[^\n]*', lambda m: ' ' * len(m.group()), s)
FN_HEAD = re.compile(r'\b(function\s+([A-Za-z_$][\w$]*)|constructor|fallback|receive|modifier\s+([A-Za-z_$][\w$]*))\s*\(')
def functions(src):
    b = blank(src); out = []
    for m in FN_HEAD.finditer(b):
        name = m.group(2) or m.group(3) or m.group(1).split()[0]
        i = m.end(); depth = 1
        while i < len(b) and depth:
            depth += {'(': 1, ')': -1}.get(b[i], 0); i += 1
        j = i
        while j < len(b) and b[j] not in '{;':
            j += 1
        if j >= len(b) or b[j] == ';':
            continue
        k = j + 1; depth = 1
        while k < len(b) and depth:
            depth += {'{': 1, '}': -1}.get(b[k], 0); k += 1
        out.append(dict(name=name, ls=b.count('\n', 0, m.start()) + 1, le=b.count('\n', 0, k) + 1, head=b[m.start():j], kind=m.group(1).split()[0]))
    return out
TOK = re.compile(r'[A-Za-z_$][\w$]*|0x[0-9a-fA-F]+|\d+(?:\.\d+)?|"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|[^\s\w]')
KEEP = set('''function modifier constructor fallback receive returns return if else for while do break continue require assert revert
emit event error mapping struct enum memory storage calldata public private internal external view pure payable virtual override
constant immutable new delete msg sender value data sig tx origin block timestamp number difficulty prevrandao gasleft this super
address uint int bool bytes string unchecked try catch call delegatecall staticcall send transfer transferFrom approve balanceOf
selfdestruct keccak256 abi encode encodePacked decode ecrecover true false'''.split())
def toks(c): return TOK.findall(blank(c))
def ahash(c): return hashlib.sha1(' '.join(['ID' if (re.match(r'[A-Za-z_$]', t) and t not in KEEP and not re.match(r'u?int\d+$|bytes\d+$', t)) else ('LIT' if re.match(r'\d|0x|["\']', t) else t) for t in toks(c)]).encode()).hexdigest()
def ehash(c): return hashlib.sha1(' '.join(toks(c)).encode('utf-8', 'surrogateescape')).hexdigest()
BODY = [(acc_v11, 'AccessControl'), (acc_v12, 'AccessControl'), (ree_v11, 'Reentrancy'), (ree_v12, 'Reentrancy'), (ret_v12, 'UnusedReturn'),
        (int_v13, 'IntegerOU'), (tod_v14, 'TOD')]
TS = re.compile(r'(block\.timestamp|\bnow\b)[^;\n]{0,40}(==|<|>|%)|(==|<|>|%)[^;\n]{0,40}(block\.timestamp|\bnow\b)|keccak256\([^;]*block\.(timestamp|difficulty|number)')
CTU = re.compile(r'\b([A-Za-z_]\w*)\s*\.\s*(call|delegatecall)\s*[({.]')
def classes(body, params):
    out = set()
    for m, c in BODY:
        try:
            if m.anchors(body):
                out.add(c)
        except Exception:
            pass
    if TS.search(body): out.add('Timestamp')
    if any(g.group(1) in params for g in CTU.finditer(body)): out.add('CallToUnknown')
    return out
pool = []; fam_seen = set(); n_dirs = 0
for h in sorted(os.listdir(S)):
    d = S + h + '/'
    if not os.path.exists(d + '.done'): continue
    n_dirs += 1
    srcs = {}
    if os.path.exists(d + 'contract.json'):
        try: srcs = {p: v.get('content') or '' for p, v in json.load(open(d + 'contract.json')).get('sources', {}).items()}
        except Exception: continue
    elif os.path.exists(d + 'main.sol'):
        srcs = {'main.sol': open(d + 'main.sol', encoding='utf-8', errors='replace').read()}
    meta = json.load(open(d + 'metadata.json')) if os.path.exists(d + 'metadata.json') else {}
    for path, src in srcs.items():
        if re.search(r'(^|/)(@openzeppelin|openzeppelin|@chainlink|node_modules|lib/forge-std|@uniswap|solmate)', path): continue
        L = src.split('\n')
        for f in functions(src):
            if f['kind'] == 'modifier' or re.search(r'\b(view|pure|constant|internal|private)\b', f['head']): continue
            code = '\n'.join(L[f['ls'] - 1:f['le']])
            if len(toks(code)) < 20: continue
            fam = ahash(code)
            if fam in fam_seen: continue
            fam_seen.add(fam)
            params = set(re.findall(r'\b([A-Za-z_]\w*)\s*[,)]', f['head'].split('(', 1)[1] if '(' in f['head'] else ''))
            pool.append(dict(bytecode_hash=h, contract=meta.get('ContractName'), compiler=meta.get('CompilerVersion'), path=path, fn=f['name'],
                             ls=f['ls'], le=f['le'], exact_hash=ehash(code), abstract_hash=fam, fired=sorted(classes(blank(code), params))))
json.dump(pool, open(OUT + 'pool.json', 'w'))
c = collections.Counter(x for p in pool for x in p['fired'])
print('contract dirs read', n_dirs, '| family-distinct public state-changing functions', len(pool), '| firing per class', dict(c.most_common()))
print('rule-silent functions', sum(1 for p in pool if not p['fired']))
