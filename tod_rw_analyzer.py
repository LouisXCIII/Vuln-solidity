#!/usr/bin/env python3
"""tod_rw_analyzer.py — static front-running (TOD) detector from the root cause in Zhang et al. (arXiv 2212.12110):
victim's outcome depends on SHARED STATE that another (attacker) transaction can write first.

For every public/external function f (compact solc AST, full compile or parse-only):
  sources  = state variables read by f (transitively through internal calls/modifiers) that some public/external
             NON-view function of the contract hierarchy writes (incl. f itself: the attacker may call the same fn)
             + EXTERNAL mutable state read through getter calls (getReserves, balanceOf, price/oracle getters, ...)
  taint    = intra-procedural flow of sources into locals (incl. tuple destructuring) and internal-call results
  flagged  = a tainted value reaches a VALUE SINK (transfer/send/call{value}/mint/burn/swap args, or the return
             value) -> 'computation'  |  or a CONDITION (require/assert/if/while/?:) of a function that also has a
             value sink -> 'path'
  feature  = user bound present (param like min/deadline/slippage/limit compared in a condition)  [reported only]
Run: python3 tod_rw_analyzer.py --zhang          (benchmark: attack-level + function-level recall, flag rate)
"""
import os, sys, re, json, glob, argparse
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
SINK_MEMBERS = {'transfer', 'send', 'transferFrom', 'safeTransfer', 'safeTransferFrom', 'safeTransferETH', 'mint', 'burn',
                '_mint', '_burn', '_transfer', 'swap', 'call', 'sendValue', 'deposit', 'withdraw', 'mintTo', 'transferOut'}
SINK_IDENTS = {'_mint', '_burn', '_transfer', '_safeTransfer', '_safeMint', 'safeTransfer', 'safeTransferFrom',
               'safeTransferETH', '_swap', 'payable'}
GETTERS = re.compile(r'^(getReserves|balanceOf|totalSupply|getAmountsOut|getAmountOut|getAmountsIn|getAmountIn|quote|'
                     r'consult|slot0|reserves?\d?|get_dy|get_virtual_price|latestAnswer|latestRoundData|getPrice\w*|'
                     r'price\w*|getRate\w*|exchangeRate\w*|getUnderlyingPrice|totalAssets|convertTo\w+|preview\w+|'
                     r'getPricePerFullShare|pricePerShare|getReward\w*|earned|borrowBalance\w*)$')
BOUND = re.compile(r'(min|deadline|slippage|limit|max|expected|threshold)', re.I)
def kids(n):
    if isinstance(n, dict):
        for k, v in n.items():
            if k in ('typeDescriptions', 'documentation', 'src', 'nameLocation'): continue
            if isinstance(v, dict): yield v
            elif isinstance(v, list):
                for x in v:
                    if isinstance(x, dict): yield x
def walk(n):
    st = [n]
    while st:
        x = st.pop(); yield x; st.extend(kids(x))
def nt(n): return n.get('nodeType') if isinstance(n, dict) else None
class Index:
    def __init__(self, ast):
        self.contracts = {}
        for c in walk(ast):
            if nt(c) == 'ContractDefinition': self.contracts[c.get('name')] = c
    def bases(self, cname, seen=None):
        seen = seen if seen is not None else []
        if cname in seen or cname not in self.contracts: return seen
        seen.append(cname)
        for b in self.contracts[cname].get('baseContracts') or []:
            bn = (b.get('baseName') or {}).get('name') or (b.get('baseName') or {}).get('namePath')
            if bn: self.bases(bn.split('.')[-1], seen)
        return seen
    def members(self, cname):
        svars, funcs, mods = {}, {}, {}
        for b in reversed(self.bases(cname)):              # base first, derived overrides
            for m in self.contracts[b].get('nodes') or []:
                t = nt(m)
                if t == 'VariableDeclaration' and m.get('stateVariable'):
                    svars[m.get('name')] = m.get('id')
                elif t == 'FunctionDefinition':
                    funcs.setdefault(m.get('name') or m.get('kind'), []).append(m)
                elif t == 'ModifierDefinition': mods[m.get('name')] = m
        return svars, funcs, mods
def lhs_base(e):
    while isinstance(e, dict) and nt(e) in ('IndexAccess', 'MemberAccess', 'IndexRangeAccess', 'TupleExpression'):
        if nt(e) == 'TupleExpression':
            return [lhs_base(c) for c in e.get('components') or [] if c]
        e = e.get('baseExpression') or e.get('expression')
    return e.get('name') if nt(e) == 'Identifier' else None
def flat(x):
    if isinstance(x, list):
        for y in x: yield from flat(y)
    elif x: yield x
def direct_rw(fn, svars):
    reads, writes, calls = set(), set(), set(); lhs_ids = set()
    for n in walk(fn):
        t = nt(n)
        if t == 'Assignment':
            for b in flat(lhs_base(n.get('leftHandSide'))):
                if b in svars: writes.add(b)
            for x in walk(n.get('leftHandSide') or {}):
                if nt(x) == 'Identifier': lhs_ids.add(id(x))
            if n.get('operator') not in ('=', None):            # +=, -= also read
                for b in flat(lhs_base(n.get('leftHandSide'))):
                    if b in svars: reads.add(b)
        elif t == 'UnaryOperation' and n.get('operator') in ('++', '--', 'delete'):
            for b in flat(lhs_base(n.get('subExpression'))):
                if b in svars: writes.add(b); reads.add(b)
        elif t == 'FunctionCall':
            ex = n.get('expression') or {}
            if nt(ex) == 'MemberAccess' and ex.get('memberName') in ('push', 'pop'):
                b = lhs_base(ex.get('expression'))
                for bb in flat(b):
                    if bb in svars: writes.add(bb)
            if nt(ex) == 'Identifier': calls.add(ex.get('name'))
        elif t == 'ModifierInvocation':
            mn = (n.get('modifierName') or {}).get('name')
            if mn: calls.add('mod:' + mn)
    own = set()
    for n in walk(fn):                                      # Identifier nodes that are the base of x[msg.sender]...
        if nt(n) == 'IndexAccess':
            chain, e = [], n
            while nt(e) == 'IndexAccess': chain.append(e.get('indexExpression') or {}); e = e.get('baseExpression') or {}
            if nt(e) == 'Identifier' and any(nt(ix) == 'MemberAccess' and ix.get('memberName') == 'sender' and
                                             nt(ix.get('expression')) == 'Identifier' and ix['expression'].get('name') == 'msg'
                                             for ix in chain):
                own.add(id(e))
    for n in walk(fn):
        if nt(n) == 'Identifier' and n.get('name') in svars and id(n) not in lhs_ids and id(n) not in own:
            reads.add(n.get('name'))
    return reads, writes, calls
def is_sink_call(n):
    ex = n.get('expression') or {}
    if nt(ex) == 'FunctionCallOptions' and any(k == 'value' for k in ex.get('names') or []): return True
    if nt(ex) == 'MemberAccess':
        if ex.get('memberName') in SINK_MEMBERS: return True
        inner = ex.get('expression') or {}
        if nt(inner) == 'FunctionCall' and nt(inner.get('expression')) == 'MemberAccess' and inner['expression'].get('memberName') == 'value':
            return True                                    # old .call.value(x)()
    if nt(ex) == 'Identifier' and ex.get('name') in SINK_IDENTS: return True
    return False
def ext_getter(n):
    ex = n.get('expression') or {}
    return nt(ex) == 'MemberAccess' and bool(GETTERS.match(ex.get('memberName') or '')) and \
        not (nt(ex.get('expression')) == 'Identifier' and ex['expression'].get('name') in ('this', 'super'))
class Analyzer:
    def __init__(self, ast):
        self.ix = Index(ast)
    def contract_report(self, cname):
        svars, funcs, mods = self.ix.members(cname)
        allf = [f for fl in funcs.values() for f in fl]
        summ = {}
        for f in allf + list(mods.values()): summ[id(f)] = direct_rw(f, svars)
        byname = {}
        for f in allf: byname.setdefault(f.get('name'), []).append(f)
        def closure(f, seen=None):
            seen = seen or set()
            if id(f) in seen: return set(), set()
            seen.add(id(f)); r, w, calls = summ[id(f)]; r, w = set(r), set(w)
            for c in calls:
                targets = [mods[c[4:]]] if c.startswith('mod:') and c[4:] in mods else byname.get(c, [])
                for g in targets:
                    rr, ww = closure(g, seen); r |= rr; w |= ww
            return r, w
        clo = {id(f): closure(f) for f in allf}
        def public(f): return f.get('visibility') in ('public', 'external') or f.get('kind') in ('fallback', 'receive')
        def mutating(f): return f.get('stateMutability') not in ('view', 'pure', 'constant') and f.get('kind') != 'constructor'
        attacker_writes = set()
        for f in allf:
            if public(f) and mutating(f): attacker_writes |= clo[id(f)][1]
        out = []
        for f in allf:
            if not public(f) or not f.get('body') or f.get('kind') == 'constructor': continue
            reads = clo[id(f)][0]; conflict = reads & attacker_writes
            res = self.function_flow(f, conflict, svars, byname, clo, attacker_writes)
            params = [p.get('name') for p in (f.get('parameters') or {}).get('parameters') or []]
            res.update(contract=cname, name=f.get('name') or f.get('kind'), nparams=len(params),
                       mutability=f.get('stateMutability'), conflict_vars=sorted(conflict))
            res['strict'] = res['flag'] and f.get('stateMutability') not in ('view', 'pure', 'constant')
            res['user_bound'] = any(BOUND.search(p or '') for p in params) and res.get('bound_checked', False)
            out.append(res)
        return out
    def function_flow(self, f, conflict, svars, byname, clo, attacker_writes):
        tainted = set(); ext = False
        params = {p.get('name') for p in (f.get('parameters') or {}).get('parameters') or []}
        def expr_tainted(e):
            nonlocal ext
            for x in walk(e):
                t = nt(x)
                if t == 'Identifier' and (x.get('name') in conflict or x.get('name') in tainted): return True
                if t == 'FunctionCall':
                    if ext_getter(x): ext = True; return True
                    ex = x.get('expression') or {}
                    if nt(ex) == 'Identifier' and ex.get('name') in byname:
                        if any(clo[id(g)][0] & attacker_writes for g in byname[ex['name']]): return True
            return False
        sink_hit = cond_hit = has_sink = bound_checked = False
        conds = []
        stmts = [n for n in walk(f.get('body') or {})]
        # fixpoint over local taint (statement order not tracked; 3 passes)
        for _ in range(3):
            for n in stmts:
                t = nt(n)
                if t == 'VariableDeclarationStatement' and n.get('initialValue') and expr_tainted(n['initialValue']):
                    for d in n.get('declarations') or []:
                        if d: tainted.add(d.get('name'))
                elif t == 'Assignment' and expr_tainted(n.get('rightHandSide') or {}):
                    for b in flat(lhs_base(n.get('leftHandSide'))):
                        if b and b not in svars: tainted.add(b)
        for n in stmts:
            t = nt(n)
            if t == 'FunctionCall':
                ex = n.get('expression') or {}
                if nt(ex) == 'Identifier' and ex.get('name') in ('require', 'assert'):
                    if n.get('arguments'): conds.append(n['arguments'][0])
                if is_sink_call(n):
                    has_sink = True
                    if any(expr_tainted(a) for a in n.get('arguments') or []): sink_hit = True
                    if nt(ex) == 'MemberAccess' and expr_tainted(ex.get('expression') or {}): sink_hit = True
            elif t in ('IfStatement', 'WhileStatement', 'ForStatement', 'Conditional', 'DoWhileStatement'):
                if n.get('condition'): conds.append(n['condition'])
            elif t == 'Return' and n.get('expression') and expr_tainted(n['expression']): sink_hit = True
        for c in conds:
            if expr_tainted(c): cond_hit = True
            if any(nt(x) == 'Identifier' and x.get('name') in params and BOUND.search(x.get('name') or '') for x in walk(c)):
                bound_checked = True
        kind = 'computation' if sink_hit else ('path' if (cond_hit and has_sink) else None)
        return dict(flag=kind is not None, kind=kind, ext_state=ext, has_sink=has_sink, bound_checked=bound_checked)
def analyze_source(src):
    import secondAnalyzer as SA
    comp, ver = SA.compile_with_correct_solidity_version(src)
    if not comp: return None, ver
    ast = next(iter(comp.values())).get('ast')
    if not ast or 'nodeType' not in ast:                     # legacy AST -> ask solc for the compact one
        import subprocess
        exe = SA._fixv3_solc_executable(ver) if ver else None
        if not exe: return None, 'no_solc_' + str(ver)
        inp = {'language': 'Solidity', 'sources': {'f.sol': {'content': src}},
               'settings': {'outputSelection': {'*': {'': ['ast']}}}}
        try:
            out = json.loads(subprocess.run([exe, '--standard-json'], input=json.dumps(inp), capture_output=True, text=True, timeout=180).stdout)
            ast = out.get('sources', {}).get('f.sol', {}).get('ast')
        except Exception:
            ast = None
        if not ast or 'nodeType' not in ast: return None, 'legacy_or_missing_ast'
    A = Analyzer(ast); rep = []
    for cn, c in A.ix.contracts.items():
        if c.get('contractKind') in ('interface',): continue
        rep += A.contract_report(cn)
    return rep, ver
def parse_sig(s):
    m = re.match(r'([^(]*)\((.*)\)', s or '')
    if not m: return s, None
    args = [a for a in m.group(2).split(',') if a.strip()]
    return m.group(1), len(args)
def zhang_eval():
    Z = os.path.join(HERE, 'external_benchmarks/raw_downloads/erebus_redgiant/benchmark')
    cache = {}; fails = {}
    def rep_of(rel):
        if rel in cache: return cache[rel]
        p = os.path.join(Z, 'contracts', rel, 'flattened.sol')
        if not os.path.exists(p): cache[rel] = None; return None
        try: r, v = analyze_source(open(p, encoding='utf-8', errors='ignore').read())
        except Exception as e: r, v = None, 'exc:' + type(e).__name__
        if r is None: fails[rel] = v
        cache[rel] = r; return r
    def flagged(rel, sig, which='flag'):
        r = rep_of(rel)
        if r is None: return None
        name, k = parse_sig(sig); cand = [x for x in r if x['name'] == name and (k is None or x['nparams'] == k)]
        if not cand: return 'notfound'
        return any(x[which] if which != 'flag' else x['flag'] for x in cand)
    atk = sorted(glob.glob(os.path.join(Z, 'attacks/*.metadata.json')))
    det = tot = 0; fn_res = {}
    for a in atk:
        d = json.load(open(a)); hit = False; any_eval = False
        for addr, m in (d.get('contractMetadatas') or {}).items():
            v = m.get('vulnerable')
            if not (v and v.get('function')): continue
            rel = m.get('relativePath')
            for s in v['function']:
                f = flagged(rel, s); fn_res[(rel, s)] = f
                if f in (True, False): any_eval = True
                if f is True: hit = True
        tot += 1; det += hit
    vals = [v for v in fn_res.values()]
    from collections import Counter
    allf = [x for r in cache.values() if r for x in r]
    print('ATTACK-LEVEL recall: %d/%d = %.1f%%   (Securify 6.04%%, Mythril 3.12%%, Oyente 0%%)' % (det, tot, 100 * det / tot))
    print('function-level (unique %d):' % len(vals), dict(Counter(map(str, vals))))
    print('contracts analysed %d | failed %d %s' % (sum(1 for r in cache.values() if r is not None), len(fails), dict(Counter(fails.values()))))
    print('flag rate over ALL public fns in these files: %d/%d = %.1f%%' % (sum(x['flag'] for x in allf), len(allf), 100 * sum(x['flag'] for x in allf) / max(1, len(allf))))
    # strict: only non-view victims; attack counts as detected if any of its labelled NON-view fns is strict-flagged
    sdet = 0
    for a in atk:
        d = json.load(open(a)); hit = False
        for addr, m in (d.get('contractMetadatas') or {}).items():
            v = m.get('vulnerable')
            if v and v.get('function'):
                for sg in v['function']:
                    if flagged(m.get('relativePath'), sg, 'strict') is True: hit = True
        sdet += hit
    print('STRICT attack recall %d/%d = %.1f%% | strict flag rate %d/%d = %.1f%% of public fns' % (sdet, len(atk), 100 * sdet / len(atk),
          sum(x['strict'] for x in allf), len(allf), 100 * sum(x['strict'] for x in allf) / max(1, len(allf))))
    json.dump({k: v for k, v in cache.items()}, open(os.path.join(HERE, 'tod_rw_zhang_reports.json'), 'w'))
    json.dump({'attack_recall': det / tot, 'fn': {'%s|%s' % k: v for k, v in fn_res.items()}}, open(os.path.join(HERE, 'tod_rw_zhang_eval.json'), 'w'), indent=0)
if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--zhang', action='store_true'); A = ap.parse_args()
    if A.zhang: zhang_eval()
