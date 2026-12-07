"""D217 step 1 (measurement only): mine function / contract bodies across BCCC SourceCodesCleaned1.
python -I m1_mine.py  -> E/_runs/bccc_audit/m1_units.pkl (per unique content: folders, paths, units) + m1_freq.json
Unit = function / constructor / modifier / fallback body, and every top-level contract / library / interface.
Normalised body hash = sha1 of the comment-stripped text with ALL whitespace removed (exact clone; identifiers kept)."""
import sys, os, re, hashlib, pickle, json, collections as C
assert sys.flags.isolated
SRC = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset/SourceCodesCleaned1'
OUT = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset/external_benchmarks/_runs/bccc_audit'
TOK = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', re.S)
def mask(t):
    """comments -> spaces (newlines kept); strings -> "" padded with spaces (offsets kept)."""
    def r(m):
        s = m.group()
        if s[0] in '"\'': return s[0] + re.sub(r'[^\n]', ' ', s[1:-1]) + s[-1]
        return re.sub(r'[^\n]', ' ', s)
    return TOK.sub(r, t)
FN = re.compile(r'\b(function\s+[A-Za-z_$][\w$]*|function|constructor|modifier\s+[A-Za-z_]\w*|fallback|receive)\s*\(')
CT = re.compile(r'\b(contract|library|interface)\s+([A-Za-z_]\w*)[^{;]*\{')
def close(t, i):
    d = 0
    for j in range(i, len(t)):
        c = t[j]
        if c == '{': d += 1
        elif c == '}':
            d -= 1
            if d == 0: return j
    return len(t) - 1
def nh(s): return hashlib.sha1(re.sub(r'\s+', '', s).encode('utf-8', 'surrogateescape')).hexdigest()[:16]
def units(t):
    m = mask(t); nlpos = [i for i, c in enumerate(t) if c == '\n']
    import bisect
    line = lambda p: bisect.bisect_right(nlpos, p - 1) + 1  # 1-based
    U = []
    # contracts (any depth; record depth via brace count before start)
    for x in CT.finditer(m):
        a = x.start(); b = close(m, x.end() - 1)
        depth = m.count('{', 0, a) - m.count('}', 0, a)
        U.append(dict(k='C', kind=x.group(1), name=x.group(2), a=a, b=b, ls=line(a), le=line(b), depth=depth, h=nh(m[a:b + 1])))
    for x in FN.finditer(m):
        if x.group(1) == 'function' and m[max(0, x.start() - 1)] not in ' \n\t;{}': continue
        i = x.end() - 1; d = 0; j = i
        for j in range(i, len(m)):
            d += (m[j] == '(') - (m[j] == ')')
            if d == 0: break
        k = j + 1
        while k < len(m) and m[k] not in '{;': k += 1
        if k >= len(m) or m[k] == ';': continue
        b = close(m, k); a = x.start()
        nm = x.group(1).split()[-1] if ' ' in x.group(1) else x.group(1)
        U.append(dict(k='F', kind=x.group(1).split()[0], name=nm, a=a, b=b, ls=line(a), le=line(b), h=nh(m[a:b + 1]), hb=nh(m[k:b + 1])))
    return U
if __name__ == '__main__':
    idx = {}
    for d in sorted(os.listdir(SRC)):
        p = os.path.join(SRC, d)
        if not os.path.isdir(p): continue
        for f in sorted(os.listdir(p)):
            if not f.endswith('.sol'): continue
            b = open(os.path.join(p, f), 'rb').read(); h = hashlib.sha256(b).hexdigest()
            e = idx.setdefault(h, {'folders': [], 'paths': []}); e['folders'].append(d); e['paths'].append(d + '/' + f)
    print('unique contents', len(idx), 'files', sum(len(e['paths']) for e in idx.values()), flush=True)
    freq = C.Counter(); ffold = C.defaultdict(C.Counter); n = 0
    for h, e in idx.items():
        t = open(os.path.join(SRC, e['paths'][0]), 'rb').read().decode('utf-8', 'ignore').replace('\r\n', '\n').replace('\r', '\n')
        U = units(t); e['units'] = U; e['nlines'] = t.count('\n') + 1
        for u in {(u['k'], u['h']) for u in U}:
            freq[u] += 1
            for fo in set(e['folders']): ffold[u][fo] += 1
        n += 1
        if n % 5000 == 0: print(n, flush=True)
    pickle.dump(idx, open(OUT + '/m1_units.pkl', 'wb'))
    pickle.dump({'freq': freq, 'ffold': dict(ffold)}, open(OUT + '/m1_freq.pkl', 'wb'))
    print('done', len(freq))
