#!/usr/bin/env python3
"""Turn labelled candidates into add-on rows for the v2 training set (schema of release_v2_2026-12-16).

  python3 -I build_addon.py --candidates candidates.jsonl.gz --src SRC --protected prot.json --dev-incidents dev_src.json --out OUT

SRC/<chain>/<folder>/<file>.sol are files of the smart-contract-sanctuary mirrors. A row points at lines of the ORIGINAL file; the
local slicing pipeline cuts it exactly like every other row, so nothing here is tokenised. Every row leaves with weight 0.

Steps: find the function in the file; drop addresses of known incidents and clones of the development incidents; drop functions with
both labels; keep one function per clone cluster (5-gram Jaccard >= 0.8), class and label; mark what may be proposed for training.
use = train_candidate   may be proposed for training after louis approves
      reserve_shape     one alert shape per class kept out of training on purpose
      reserve_graded    graded right but the run did not show the effect, or only one reader: kept to test the trained model
      out_of_balance    its class has no opposite label in the same chain and compiler era, or too many of its own label there
"""
import argparse, collections, gzip, hashlib, json, multiprocessing, os, random, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sol_helpers as H

SEED = 20261223
RESERVED_SHAPES = {'ACC_V15_OPEN_APPROVE', 'ACC_V15_PULL_FROM', 'CTU_V14_ARB_DELEGATECALL', 'TOD_V15_LIQ_ZERO', 'REEN_V14_LIMIT', 'DOS_V14_KING'}
MAX_NEG_PER_POS, MAX_POS_PER_NEG = 1.5, 3.0
squash = lambda t: re.sub(r'\s+', '', H.blank(t))


def opener(p):
    return gzip.open(p, 'rt', encoding='utf-8') if p.endswith('.gz') else open(p, encoding='utf-8')


def contract_span(src, name):
    """1-based line span of the last contract/library called `name`."""
    b = H.blank(src); out = None
    for m in re.finditer(r'\b(?:contract|library)\s+' + re.escape(name) + r'\b[^{;]*\{', b):
        k, d = m.end(), 1
        while k < len(b) and d: d += {'{': 1, '}': -1}.get(b[k], 0); k += 1
        out = (b.count('\n', 0, m.start()) + 1, b.count('\n', 0, k) + 1)
    return out


def bases(src, name, seen=()):
    m = re.search(r'\b(?:contract|library)\s+' + re.escape(name) + r'\s+is\s+([^{]*)\{', H.blank(src))
    got = [re.match(r'\s*([\w.]*)', x)[1] for x in re.split(r',(?![^()]*\))', m[1])] if m else []
    out = [name]
    for g in reversed(got):
        if g and g not in seen: out += [x for x in bases(src, g, tuple(seen) + (name,)) if x not in out]
    return out


def locate(src, fns, c):
    """The function a candidate means, or a reason. Never a guess: two possible functions with different code give a reason."""
    named = [f for f in fns if f['kind'] == 'function' and f['name'] == c['function']]
    if not named: return None, 'no such function'
    body = squash(c['body']) if c.get('body') else None
    if body: named = [f for f in named if body in squash(H.func_text(src, f)) or squash(H.func_text(src, f)) in body]
    if c.get('fn'): named = [f for f in named if hashlib.sha256(re.sub(r'\s+', '', H.func_text(src, f)).encode()).hexdigest() == c['fn']] or named
    pick = []
    for k in bases(src, c['contract']):                       # the contract itself first, then its bases
        s = contract_span(src, k); pick = [f for f in named if s and s[0] <= f['ls'] and f['le'] <= s[1]]
        if pick: break
    pick = pick or (named if body else [])
    if c.get('line') and len(pick) > 1: pick = [f for f in pick if f['ls'] <= c['line'] <= f['le']] or pick
    if not pick: return None, 'not in the contract'
    if len({H.exact_hash(H.func_text(src, f)) for f in pick}) > 1: return None, 'ambiguous overload'
    return pick[0], None


def one_function(src, f):
    """The lines of the row must hold this function only (minified files put many on one line)."""
    return len(re.findall(r'\bfunction\b', H.blank(H.func_text(src, f)))) <= 1


def one_file(job):
    """All candidates of one file -> (rows, why, text entry)."""
    path, prot, cs = job; why, rows = collections.Counter(), []
    raw = open(path, 'rb').read(); s = raw.decode('utf-8', 'replace').replace('\r\n', '\n').replace('\r', '\n'); fns = H.functions(s)
    content = hashlib.sha256(raw).hexdigest(); sha = hashlib.sha1(s.encode('utf-8', 'surrogatepass')).hexdigest(); ge = H.pragma_ge08(s)
    for c in cs:
        addr = c['path'].split('/')[-1][:40].lower(); key = c['cls'] + ' '
        if addr in prot['addr']: why[key + 'address of a known incident'] += 1; continue
        if content in prot['sha']: why[key + 'source of a known incident'] += 1; continue
        f, no = locate(s, fns, c)
        if not f: why[key + 'lost: ' + no] += 1; continue
        if not one_function(s, f): why[key + 'lost: several functions on its lines'] += 1; continue
        code = H.func_text(s, f)
        if c['label'] and H.is_viewish(code) and c['cls'] != 'IntegerOU': why[key + 'lost: positive in a view function'] += 1; continue
        # the defect sits in the modifier: as a function row it would teach that `onlyOwner` means vulnerable
        if c['shape'] == 'ACC_V14_TX_ORIGIN' and c['label'] and 'tx.origin' not in re.sub(r'\s', '', H.blank(code)): why[key + 'positive only through a tx.origin modifier'] += 1; continue
        rows.append(dict(cls=c['cls'], label=c['label'], tier=c['tier'], shape=c['shape'], chain=c['chain'], path=c['path'], contract=c['contract'], func=c['function'],
                         ls=f['ls'], le=f['le'], ge08=ge, era='unknown' if ge is None else 'new' if ge else 'old', code=code, evidence=c['evidence'], origin=c['origin'],
                         depends_on=c.get('depends_on', ''), sha=sha, address=addr, exact=H.exact_hash(code), abstract=H.abstract_hash(code), shingles=H.shingles(code)))
    return rows, why, (sha, (s, content, H.norm_hash(s))) if rows else None


def main():
    ap = argparse.ArgumentParser(); [ap.add_argument(x, required=True) for x in ('--candidates', '--src', '--protected', '--dev-incidents', '--out')]
    a = ap.parse_args(); why = collections.Counter(); rows, texts = [], {}
    prot = json.load(open(a.protected)); cand = [json.loads(l) for l in opener(a.candidates)]; by = collections.defaultdict(list)
    for c in cand: by[os.path.join(a.src, c['chain'], c['path'])].append(c)
    with multiprocessing.Pool() as pool:
        for r, w, t in pool.imap(one_file, [(p, prot, by[p]) for p in sorted(by)], 16):
            rows += r; why += w
            if t: texts[t[0]] = t[1]
    # clones of the development incidents: they are the recall test of the trained model
    dev = json.load(open(a.dev_incidents)); dt, dn = [], []
    for d in dev:
        for f in H.functions(d['text'] or ''):
            if f['name'] in d['functions']: dt.append(H.shingles(H.func_text(d['text'], f))); dn.append(d['id'])
    S = [r.pop('shingles') for r in rows]; hit = H.near(S, dt)
    for i in hit: why[rows[i]['cls'] + ' clone of a development incident'] += 1
    keep = [i for i in range(len(rows)) if i not in hit]; rows, S = [rows[i] for i in keep], [S[i] for i in keep]
    # the same code with both labels in one class: no label can be trusted
    lab = collections.defaultdict(set)
    for r in rows: lab[r['cls'], r['abstract']].add(r['label'])
    keep = [i for i, r in enumerate(rows) if len(lab[r['cls'], r['abstract']]) == 1]
    for r in rows:
        if len(lab[r['cls'], r['abstract']]) == 2: why[r['cls'] + ' both labels on the same code'] += 1
    rows, S = [rows[i] for i in keep], [S[i] for i in keep]
    cl = H.clusters(S); rank = {t: i for i, t in enumerate(('P1', 'N1', 'R1', 'R0', 'N2', 'S0', 'P2', 'N1C'))}
    for r, c in zip(rows, cl): r['cluster'] = c
    order = sorted(range(len(rows)), key=lambda i: (rank[rows[i]['tier']], hashlib.sha256((str(SEED) + rows[i]['path'] + rows[i]['func']).encode()).digest()))
    seen, size, out = set(), collections.Counter((r['cls'], r['label'], r['cluster']) for r in rows), []
    for i in order:
        r = rows[i]; k = (r['cls'], r['label'], r['cluster'])
        if k in seen: why[r['cls'] + ' clone inside the add-on'] += 1; continue
        seen.add(k); r['cluster_size'] = size[k]; out.append(r)
    # groups: rows that share a file or a clone cluster must stay on one side of every split
    par = {}
    def find(x):
        par.setdefault(x, x)
        while par[x] != x: par[x] = par[par[x]]; x = par[x]
        return x
    for r in out: par[find('c%d' % r['cluster'])] = find('f' + r['sha'])
    # what may be proposed for training, balanced inside (class, chain, era)
    rnd = random.Random(SEED); cell = collections.defaultdict(lambda: ([], []))
    for r in out:
        r['use'] = 'reserve_shape' if r['shape'] in RESERVED_SHAPES else 'reserve_graded' if r['tier'] in ('P2', 'N1C') else 'out_of_balance'
        if r['use'] == 'out_of_balance': cell[r['cls'], r['chain'], r['era']][r['label']].append(r)
    for k in sorted(cell):
        neg, pos = cell[k]
        for x, y, m in ((pos, len(neg), MAX_POS_PER_NEG), (neg, len(pos), MAX_NEG_PER_POS)):
            rnd.shuffle(x); x.sort(key=lambda r: rank[r['tier']])
            by = collections.defaultdict(list); [by[r['shape']].append(r) for r in x]      # shapes take turns, so that one shape does not fill the cell
            turn = []
            while any(by.values()): turn += [v.pop(0) for v in by.values() if v]
            for r in turn[:int(m * y + 0.999)]: r['use'] = 'train_candidate'
    os.makedirs(a.out, exist_ok=True); n = collections.Counter(); meta, full = [], []
    for r in sorted(out, key=lambda r: (r['cls'], -r['label'], r['tier'], r['path'], r['ls'])):
        n[r['cls']] += 1; i = 'v24_%s_%04d' % (r['cls'], n[r['cls']]); g = find('f' + r['sha']); fam = 'v24:' + hashlib.sha256(g.encode()).hexdigest()[:12]
        t = texts[r['sha']]
        row = dict(id=i, cls=r['cls'], role='pos' if r['label'] else 'neg_verified', label=str(r['label']), weight='0', tier='V24-' + r['tier'], source='sanctuary_' + r['chain'],
                   family=fam, group=hashlib.sha256(fam.encode()).hexdigest()[:8], cluster='', pair='', file='sanctuary_%s/%s' % (r['chain'], r['path']), func=r['func'],
                   ls=str(r['ls']), le=str(r['le']), ge08=str(r['ge08']), ref='', code=r['code'], callee_code='', gate_note='', provenance='AI_GRADED+RUN' if r['tier'] == 'P1' else
                   'AI_GRADED' if r['tier'] in ('P2', 'N1', 'N1C') else 'RUN_ONLY' if r['tier'] in ('R1', 'R0') else 'GENERATOR', how=r['evidence'], wave='v24', mech=r['shape'], sublabel='', item='', era=r['era'],
                   split='train', contract=r['contract'], address=r['address'], origin=r['origin'], depends_on=r['depends_on'], use=r['use'], cluster_size=r['cluster_size'], content_sha256=t[1],
                   normalized_file_hash=t[2], function_exact_hash=r['exact'], function_abstract_hash=r['abstract'], sha=r['sha'])
        full.append(row); meta.append({k: v for k, v in row.items() if k != 'code'})
    def gz(name, items):
        with open(os.path.join(a.out, name), 'wb') as raw, gzip.GzipFile(fileobj=raw, mode='wb', mtime=0) as z: z.writelines((json.dumps(x, ensure_ascii=False) + '\n').encode('utf-8', 'surrogatepass') for x in items)
    gz('addon_rows.jsonl.gz', full); gz('addon_index.jsonl.gz', meta)
    gz('resolved_addon.jsonl.gz', [dict(id=r['id'], sha=r['sha'], how='sanctuary_file', n_files=1) for r in full])
    gz('files_addon.jsonl.gz', [dict(sha=s, text=texts[s][0]) for s in sorted({r['sha'] for r in full})])
    st = collections.defaultdict(dict)
    for (c, u, l), v in sorted(collections.Counter((r['cls'], r['use'], r['role']) for r in full).items()): st[c][u + '/' + l] = v
    json.dump(dict(rows=len(full), files=len({r['sha'] for r in full}), candidates=len(cand), per_class=st, tiers=dict(sorted(collections.Counter(r['cls'] + ' ' + r['tier'] for r in full).items())), dropped=dict(sorted(why.items()))),
              open(os.path.join(a.out, 'STATS.json'), 'w'), indent=1)
    print(open(os.path.join(a.out, 'STATS.json')).read())


if __name__ == '__main__': main()
