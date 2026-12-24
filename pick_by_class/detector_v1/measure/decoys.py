"""decoys.py JOBS.jsonl OUT.jsonl: decoys for the final kits, made from development contracts. No AI verdict takes part.

JOBS: {path, class, contract, function, src} of development alerts, or {path, class, strip: 1} to look for guarded functions in a file.
SAFE   near twin of a real alert after one repairing edit; counted only if the detector's rules no longer name the function (UnusedReturn: and the run says HANDLED)
         UnusedReturn   the result is required          TOD            the caller passes the minimum
         AccessControl, CallToUnknown  the contract's own guard modifier is added     Timestamp   block time replaced by the block number everywhere
       or a function as published whose guard is what protects it: without the guard the detector alerts
VULN   the alert as published, its effect seen when run; or a guarded function without its guard, with the effect seen when run"""
import json
import multiprocessing
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [HERE, os.path.join(HERE, '..')]
import detector as D
import page

GUARD = re.compile(r'modifier\s+((?:only|auth|requires|is)[A-Za-z]*)\s*(?:\(\s*\))?\s*\{([^}]*)\}')
END = r'\s*(?:\{[^{}]*\})?\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*;'
NAMES = ('minOut', 'amountOutMin', 'minReceived', 'minAmountOut', 'minimumReturn')


def render(source, cls, contract, function, src, solc):
    p = page.page(source, contract, function, src, cap=26000, wr=1200 if cls in ('TOD', 'UnusedReturn') else 3000)
    return p and (p[0], 'compiled with Solidity %s\n' % solc + p[1])


def rules(source):
    e = []; r = D.candidates(source, D.flat(source), D.versions(source), e)
    return (None, None) if r[0] is None or e else r


def handled(source, contract, function):
    """every ERC20 / low-level call of the function: a failure reverts the transaction"""
    with tempfile.NamedTemporaryFile('w', suffix='.sol') as f, D.versions_fixed(D.versions(source)):
        f.write(D.flat(source)); f.flush(); rows = D.ur_exec.check_file(f.name)
    rows = [r for r in rows if r.get('contract') == contract and r.get('function') == function and r.get('kind') in ('ERC20', 'CALL')]
    return bool(rows) and all(r['res'] == 'HANDLED' for r in rows)


def guard(source, contract):
    ok = [m[1] for m in GUARD.finditer(D._COMMENT.sub(' ', source)) if 'msg.sender' in m[2] or '_msgSender' in m[2] or 'Owner' in m[2]]
    U = page.units(D.flat(source)); line, todo = [], [contract]
    while todo:
        n = todo.pop()
        if n in U and n not in line: line.append(n); todo += U[n]['bases']
    here = ' '.join(a for n in line for a, _ in U[n]['mem'])
    return next((g for g in ok if re.search(r'modifier\s+%s\b' % g, here)), None)


def head(src): return src.index('{')


def twin(j, source, k):
    src, cls = j['src'].split('\nfunction ')[0], j['class']
    if source.count(src) != 1: return None
    if cls == 'UnusedReturn':
        new = re.sub(r'(?m)^([ \t]*)((?:[A-Za-z_]\w*(?:\([^()]*\))?)(?:\[[^\]]*\]|\.\w+)*\.(?:transfer|transferFrom|send)%s)' % END, lambda m: m[1] + 'require(' + m[2].rstrip().rstrip(';').rstrip() + ');', src)
        new = re.sub(r'\(\s*bool\s+(\w+)\s*,[^)]*\)\s*=\s*[^;]*\.call[^;]*;', lambda m: m[0] + ('' if re.search(r'require\(\s*%s\b' % m[1], src) else ' require(%s, "call failed");' % m[1]), new)
        new = re.sub(r'(?m)^([ \t]*)((?!require|return|if)[A-Za-z_][^;=\n]*\.call\b[^;=]*);', r'\1(bool ok, ) = \2; require(ok, "call failed");', new); how = 'the result of the call is required'
    elif cls == 'TOD':
        name = NAMES[k % 5]
        new, n = re.subn(r'(\.(?:swapExactTokensFor\w+)\s*\((?:[^(),]|\((?:[^()]|\([^()]*\))*\))+,\s*)[01](\s*,)', r'\g<1>%s\2' % name, src)
        m, n2 = re.subn(r'(\.swapExact(?:ETH|AVAX)For\w+\s*(?:\{[^}]*\}|\.value\((?:[^()]|\([^()]*\))*\))?\s*\(\s*)[01](\s*,)', r'\g<1>%s\2' % name, new); new, n = m, n + n2
        new, n3 = re.subn(r'(amountOutMinimum\s*:\s*)[01]\b', r'\g<1>%s' % name, new); n += n3
        if n != 1: return None
        a = re.search(r'\(([^)]*)\)', new); new = new[:a.end() - 1] + (', ' if a[1].strip() else '') + 'uint256 ' + name + new[a.end() - 1:]; how = 'the caller passes the minimum'
    elif cls == 'Timestamp':
        full = re.sub(r'\bblock\s*\.\s*timestamp\b|\bnow\b', 'block.number', source); return full, re.sub(r'\bblock\s*\.\s*timestamp\b|\bnow\b', 'block.number', src), 'block time replaced by the block number in the whole file'
    else:
        g = guard(source, j['contract'])
        if not g: return None
        new = src[:head(src)].rstrip() + ' ' + g + ' ' + src[head(src):]; how = "the contract's guard %s added" % g
    return None if new == src else (source.replace(src, new), new, how)


def alert_job(a):
    k, j = a; out = []
    try:
        with D.limit(100):
            source = open(j['path'], encoding='utf-8', errors='replace').read(); src = j['src'].split('\nfunction ')[0]
            base = {'class': j['class'], 'contract': j['contract'], 'function': j['function'], 'path': j['path'], 'src': src}
            if j.get('kept'):
                r = D.versions(source); p = render(source, j['class'], j['contract'], j['function'], src, '%d.%d.%d' % r[0])
                if p: out.append(dict(base, truth='VULN', code=p[0], context=p[1], source='execution: the alert as published, effect seen when run'))
            t = twin(j, source, k)
            if t:
                full, new, how = t; found, v = rules(full)
                if found is not None and not [f for f in found if f['contract'] == j['contract'] and f['function'] == j['function']] and (j['class'] != 'UnusedReturn' or handled(full, j['contract'], j['function'])):
                    p = render(full, j['class'], j['contract'], j['function'], new, v)
                    if p and not (j['class'] == 'Timestamp' and re.search(r'timestamp|\bnow\b', p[0] + p[1])): out.append(dict(base, truth='SAFE', twin=1, code=p[0], context=p[1], source='known edit: ' + how))
    except (D.Late, Exception) as e: return [dict(err=repr(e)[:100])]
    return out


FN = re.compile(r'function\s+(\w+)\s*\(([^)]*)\)([^{};]*)\{')
WANT = {'CallToUnknown': lambda n, a, body: 'address' in a and re.search(r'bytes', a) and re.search(r'\.call\b', body), 'AccessControl': lambda n, a, body: re.match(r'(set|update|change)[A-Z]', n) and len(body) < 700}


def strip_job(a):
    k, j = a; out = []
    try:
        with D.limit(100):
            source = open(j['path'], encoding='utf-8', errors='replace').read()
            for m in FN.finditer(source):
                g = re.search(r'\b(only[A-Za-z]+|auth[a-z]*)\b(?:\(\))?', m[3])
                if not g: continue
                d, e = 1, m.end()
                while d and e < len(source): d += (source[e] == '{') - (source[e] == '}'); e += 1
                src = source[m.start():e]
                if not WANT[j['class']](m[1], m[2], src) or source.count(src) != 1: continue
                new = source[m.start():m.start(3)] + m[3].replace(g[0], '', 1) + source[m.end() - 1:e]; full = source.replace(src, new)
                if [f for f in (rules(source)[0] or []) if f['function'] == m[1]]: break
                r = D.scan(full); hit = [f for f in r['alerts'] if f['function'] == m[1] and f['class'] == j['class']]
                if hit:
                    f = hit[0]; base = {'class': j['class'], 'contract': f['contract'], 'function': m[1], 'path': j['path'], 'src': src}
                    p, q = render(source, j['class'], f['contract'], m[1], src, r['solc']), render(full, j['class'], f['contract'], m[1], new, r['solc'])
                    if k % 3 and p: out.append(dict(base, truth='SAFE', twin=1, code=p[0], context=p[1], source='as published; without %s the detector alerts' % g[0]))
                    elif q: out.append(dict(base, truth='VULN', code=q[0], context=q[1], source='known edit: guard %s removed, effect seen when run' % g[0]))
                elif j['class'] == 'CallToUnknown' and r['status'] == 'ok':  # gated by a modifier that compares msg.sender: SAFE by the definition itself
                    U = page.units(D.flat(source))
                    for con in U:
                        if any(D._COMMENT.sub('', src) == D._COMMENT.sub('', b) for _, b in U[con]['mem']) and guard(source, con) == g[1]:
                            p = render(source, j['class'], con, m[1], src, r['solc'])
                            if p: out.append({'class': j['class'], 'contract': con, 'function': m[1], 'path': j['path'], 'src': src, 'truth': 'SAFE', 'code': p[0], 'context': p[1], 'source': 'as published: only a caller that %s accepts gets in' % g[1]})
                            break
                break
    except (D.Late, Exception) as e: return [dict(err=repr(e)[:100])]
    return out


def natural_job(a):
    """one function per file, as published: UnusedReturn whose failing call reverts when run; TOD whose swap takes its minimum from an argument"""
    k, j = a; cls = j['class']
    try:
        with D.limit(100):
            source = open(j['path'], encoding='utf-8', errors='replace').read(); found, v = rules(source)
            if found is None: return []
            alerted = {(f['contract'], f['function']) for f in found}; U = page.units(D.flat(source))
            for con in U:
                for mask, src in U[con]['mem'] if U[con]['kind'] in ('contract', 'abstract') else []:
                    m = re.match(r'function\s+(\w+)\s*\(([^)]*)\)([^{};]*)\{', mask)
                    if not m or (con, m[1]) in alerted: continue
                    if cls == 'UnusedReturn':
                        if not re.search(r'\.(transfer|transferFrom|send|call)\b', mask) or not handled(source, con, m[1]): continue
                        how = 'execution: a failure of any of its calls reverts'
                    else:
                        lim = re.search(r'\buint256\s+(\w*[mM]in\w*)', m[2])
                        if not lim or not re.search(r'public|external', m[3]) or not re.search(r'\.swapExact(?:Tokens\w+\s*\(\s*[^,;]+|(?:ETH|AVAX)\w+\s*(?:\{[^}]*\})?\s*\(\s*)(?:(?<=\()|,)\s*%s\b' % lim[1], mask): continue
                        how = 'as published: the argument %s is the minimum of the swap' % lim[1]
                    p = render(source, cls, con, m[1], src, v)
                    if p: return [{'class': cls, 'contract': con, 'function': m[1], 'path': j['path'], 'src': src, 'truth': 'SAFE', 'code': p[0], 'context': p[1], 'source': how}]
    except (D.Late, Exception) as e: return [dict(err=repr(e)[:100])]
    return []


def one(a): return (strip_job if a[1].get('strip') else natural_job if a[1].get('natural') else alert_job)(a)


if __name__ == '__main__':
    import collections
    J = [json.loads(l) for l in open(sys.argv[1])]; C = collections.Counter()
    with multiprocessing.Pool(4) as p, open(sys.argv[2], 'w') as o:
        for r in p.imap(one, enumerate(J), 2):
            for x in r:
                if 'err' in x: C['err ' + x['err'][:50]] += 1
                else: o.write(json.dumps(x) + '\n'); C[x['class'], x['truth'], x['source'].split(':')[0][:20]] += 1
    for k, v in sorted(C.items(), key=str): print(v, k)
