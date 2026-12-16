"""build_release_v2.py (2026-12-16) - package the AGENT_LABEL waves 1-4 as release_v2, in the release_v1 trainset row schema.

Outputs (this folder; data files local only — D2 sources are third-party, licence unverified):
  trainset_v2.jsonl.gz   rows in the trainset_v1_final schema (id, cls, role, label, weight, tier, source, family, group, cluster, pair,
                         file, func, ls, le, ge08, ref, code, callee_code, gate_note) + provenance, how, wave, era, mech, sublabel, item, split
                         (train / val by sha256(family) — 15% val). role pos (label 1) = VULN, neg_verified (label 0) = SAFE for `cls`;
                         field types as release_v1 trainset_v1.jsonl.gz (label int, ls/le int, ge08 bool, group/cluster int).
  resolved_v2.jsonl.gz   {id, sha, how, n_files} and files_v2.jsonl.gz {sha, text}: the full source file of every row, in the format the
                         slices builder (pick_by_class/slices_v2/build_trainset_slices.py --stage run) reads; ls/le are lines of that text.
  eval_agent_gold.jsonl.gz   agreed agent-gold kit rows (train_agent_v1.eval_gold, every class), same schema, split = 'eval_agent_gold'.
  eval_v7v8_reserve.jsonl.gz labelled v7 / v8 D2-reserve items (agreed + tie-break), with IPW weight and stratum, split = 'eval_v7v8'.
  held_sublabels.jsonl.gz    IntegerOU_RECIPIENT_ADD / IntegerOU_PPS / AccessControl_NAMED_CTOR rows (not training labels; A3 / A12).
  MANIFEST.json, STATS.json
Formal-check fixes: rows whose function hash hits pairs_v3 val/test/sealed, GATE98 t2 or DHL>=2025 are dropped (assert on eval files);
train/val rows whose exact or abstract (>=40 tok) code hash is in an eval file are dropped; one row per (cls, exact code) with dup_count /
dup_ids; split by connected component of family + exact/abstract code (split_group), asserted family- and code-disjoint.
Excluded from trainset: unlabelled / UNSURE items, QC items, held sub-labels, rows in features.excluded_ids(), every eval-kit row and
family, every D2-reserve contract. Definitions in force: agent-labels A11 / A23 (TOD includes TOD_APPROVE).
  python3 -I pick_by_class/release_v2_2026-12-16/build_release_v2.py
"""
import os, sys, re, json, gzip, hashlib, collections
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; AL = D + '/pick_by_class/agent_labels_v1'
for p in (D + '/pick_by_class/mutation_v1', AL, D + '/pick_by_class/formal_check_mutation_v2', D + '/pick_by_class/unified_v1'): sys.path.insert(0, p)
_argv = sys.argv; sys.argv = [sys.argv[0]]
import check_external_pool as C
sys.argv = _argv
import mutate_v1 as M
import mutate_v2 as M2
import build_pool_w3 as W3
import retrain_v7 as R7
import train_agent_v1 as TA
import features as FE
from score_v7 import ans

HELD = {'IntegerOU_RECIPIENT_ADD', 'IntegerOU_PPS', 'AccessControl_NAMED_CTOR'}
WAVES = [('1', 'labels_agent_v1.jsonl.gz', 'pool_items.jsonl.gz', ''), ('2', 'labels_agent_v1.jsonl.gz', 'pool_items_w2.jsonl.gz', 'wave2'),
         ('3', 'labels_agent_v1.jsonl.gz', 'pool_items_w3.jsonl.gz', 'wave3'), ('4', 'labels_agent_v1.jsonl.gz', 'pool_items_w4.jsonl.gz', 'wave4')]
FIELDS = ['id', 'cls', 'role', 'label', 'weight', 'tier', 'source', 'family', 'group', 'cluster', 'pair', 'file', 'func', 'ls', 'le', 'ge08',
          'ref', 'code', 'callee_code', 'gate_note']
sha1 = lambda t: hashlib.sha1(t.encode('utf-8', 'surrogatepass')).hexdigest()


def era_of(text):
    v = M.pick_solc(text or '')
    return ('old' if M._vt(v) < (0, 8, 0) else 'new') if v else 'unknown'


def fname(code):
    m = re.search(r'\bfunction\s+(\w+)', M.strip_comments(code)); return m.group(1) if m else ''


class Sources:
    """full file text + 1-based start line for every row id form (pk1 trainset row, ss: smartscan, d2: Zellic D2)."""
    def __init__(self, raw, R2F, T):
        self.raw, self.R2F, self.T, self.d2 = raw, R2F, T, {}

    def d2text(self, sid):
        if sid not in self.d2:
            key, rest = sid.split('|'); fn, si = rest.rsplit('#', 1)
            self.d2[sid] = C.sources_of(os.path.join(W3.ROOT, key, fn))[int(si)]
        return self.d2[sid]

    def get(self, row, code):
        if row.startswith('ss:'):
            _, addr, ls = row.split(':'); text = open(os.path.join(M2.SS, addr + '.sol'), errors='replace').read()
            return text, int(ls), 'smartscan', 'smartscan/' + addr + '.sol'
        if row.startswith('d2:') or row.startswith('d2r:'):
            sid, name, ls = row.split(':', 1)[1].rsplit(':', 2); return self.d2text(sid), int(ls), 'zellic_d2', 'zellic_d2/' + sid
        r = self.raw[row]; text = self.T.get(self.R2F.get(row), '') or ''
        return text, int(r['ls']) if r.get('ls') else None, r.get('source', 'trainset_v1'), r.get('file', '')


def protected_hashes():
    """exact (any length) / abstract (>= 40 tokens) function hashes of pairs_v3 val/test/sealed, GATE98 t2 and DHL >= 2025
    (the reference sets of pick_by_class/formal_check_release_v2/check_release_v2.py)."""
    ref = []
    for r in map(json.loads, gzip.open(D + '/u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt')):
        if r['split'] in ('val', 'test', 'sealed'): ref += [r['before_file'], r['after_file']]
    ref += [C.rd(r['src']) for r in map(json.loads, open(C.EV + '/gate98_2026-12-06/t2_scores.jsonl'))]
    ref += [C.rd(os.path.join(D, f['disk_path'])) for r in json.load(open(D + '/u1/dhl_indep_topup_candidates.json'))['candidates']
            if r['month'] >= '2025-01' for f in r['files'] if os.path.exists(os.path.join(D, f['disk_path']))]
    assert ref, 'no protected reference sources'
    X, A = set(), set()
    for src in ref:
        for e, a in C.fn_hashes(src): X.add(e); a and A.add(a)
    return X, A


def mk(idn, cls, vuln, rec, src, code, extra):
    text, ls, source, file = src
    le = ls + code.rstrip('\n').count('\n') if ls else None
    ok = bool(text and ls and '\n'.join(text.split('\n')[ls - 1:le]).strip() == code.strip())
    row = dict(id=idn, cls=cls, role='pos' if vuln else 'neg_verified', label='1' if vuln else '0', weight='1.0', tier='T4-AGENT', source=source,
               family=rec['family'], group=hashlib.sha256(rec['family'].encode()).hexdigest()[:8], cluster='', pair='', file=file, func=fname(code),
               ls=str(ls or ''), le=str(le or ''), ge08=str(era_of(text) == 'new'), ref='', code=code, callee_code='', gate_note='' if ok else 'span_unverified')
    row.update(extra); return row, text


def main():
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15'); S = Sources(raw, R2F, T)
    excl = FE.excluded_ids(); evalrows = set()
    for k in R7.EVAL_KITS:
        p = os.path.join(D, k, 'KEY_local_do_not_share.tsv')
        if os.path.exists(p): evalrows |= {l.split('\t')[1] for l in open(p).read().split('\n')[1:] if l}
    efam = {raw[r]['family'] for r in evalrows if r in raw}
    reserve = {json.loads(l)['key'] for l in gzip.open(AL + '/out/v7/reserve_fns.jsonl.gz', 'rt')}
    rows, held, files, resolved, why = [], [], {}, [], collections.Counter(); n = 0
    for wv, lf, pf, sub in WAVES:
        O = os.path.join(AL, 'out', sub); code = {o['item']: o['code'] for o in map(json.loads, gzip.open(os.path.join(O, pf), 'rt'))}
        for x in map(json.loads, gzip.open(os.path.join(O, lf), 'rt')):
            if x['label'] not in ('VULN', 'SAFE'): why['unlabelled'] += 1; continue
            if x['stratum'].startswith('qc_'): why['qc'] += 1; continue
            if x['row'] in excl: why['excluded_ids'] += 1; continue
            if x['row'] in evalrows or x['family'] in efam: why['eval_kit_row_or_family'] += 1; continue
            if x['family'].startswith('d2:') and x['family'][3:] in reserve: why['d2_reserve'] += 1; continue
            cls = 'TOD' if x['sublabel'] == 'TOD_APPROVE' else x['cls']
            n += 1; extra = dict(provenance='AGENT_LABEL', how=x['how'], wave=wv, mech=x.get('mech', ''), sublabel=x['sublabel'], item=x['item'])
            r, text = mk('ag2_%06d' % n, cls, x['label'] == 'VULN', x, S.get(x['row'], code[x['item']]), code[x['item']], extra)
            r['era'] = era_of(text); r['split'] = 'val' if int(hashlib.sha256(('rv2' + x['family']).encode()).hexdigest(), 16) % 100 < 15 else 'train'
            if x['sublabel'] in HELD: held.append(r); continue
            if text: h = sha1(text); files[h] = text; resolved.append(dict(id=r['id'], sha=h, how='agent_label_source', n_files='1'))
            rows.append(r)
    # ---- eval: agent-gold kits (agreed, every class) ----
    ev = []; m = 0
    for c in ('UnusedReturn', 'TOD', 'IntegerOU', 'Timestamp', 'AccessControl', 'DoS', 'Reentrancy', 'CallToUnknown'):
        G, _ = TA.eval_gold(c, raw)
        for rid, y in sorted(G.items()):
            m += 1; rr = raw[rid]; text = T.get(R2F.get(rid), '') or ''
            ev.append(dict({k: rr.get(k, '') for k in FIELDS}, id='eg2_%06d' % m, src_id=rid, cls=c, role='pos' if y else 'neg_verified', label='1' if y else '0',
                           tier='T4-AGENT-GOLD', provenance='AGENT_GOLD', era=era_of(text), split='eval_agent_gold'))
    # ---- eval: v7 / v8 reserve kits ----
    ev78 = []; q = 0
    resc = {'d2r:%s:%s:%d' % (x['sid'], x['name'], x['ls']): x for x in map(json.loads, gzip.open(AL + '/out/v7/reserve_fns.jsonl.gz', 'rt'))}
    for kv in ('v7', 'v8'):
        K = os.path.join(AL, 'out', kv, 'kit'); hdr, *kr = [l.split('\t') for l in open(K + '/KEY_local_do_not_share.tsv').read().split('\n') if l]
        a1, a2, a3 = ans(K + '/answers_rater1.tsv'), ans(K + '/answers_rater2.tsv'), ans(K + '/tiebreak/answers.tsv')
        for k in kr:
            k = dict(zip(hdr, k))
            if k['stratum'].startswith('qc_'): continue
            v = [a1.get(k['item']), a2.get(k['item'])]
            if v[0] == v[1] and v[0] in ('VULN', 'SAFE'): y, how = v[0] == 'VULN', 'agreed'
            else:
                cnt = collections.Counter(z for z in v + [a3.get(k['item'], '')] if z in ('VULN', 'SAFE')).most_common(1)
                if not cnt or cnt[0][1] < 2 or (k['class'] == 'TOD' and cnt[0][0] == 'VULN'): continue
                y, how = cnt[0][0] == 'VULN', 'third_rater'
            x = resc[k['row_id']]; q += 1
            r, text = mk('ev78_%06d' % q, k['class'], y, dict(family=k['family']), S.get(k['row_id'], x['code']), x['code'],
                         dict(provenance='AGENT_LABEL_EVAL', how=how, kit=kv, stratum=k['stratum'], ipw_weight=k['weight'], item=k['item'],
                              raters='opus+opus'))
            r['era'] = era_of(text); r['split'] = 'eval_v7v8'; ev78.append(r)
            if text: h = sha1(text); files[h] = text; resolved.append(dict(id=r['id'], sha=h, how='agent_label_source', n_files='1'))
    # ---- leakage guard: no train/val family in any eval set ----
    evfam = {r['family'] for r in ev + ev78}
    leak = [r['id'] for r in rows if r['family'] in evfam]
    assert not leak, 'train/eval family overlap: %d' % len(leak)
    # ---- formal check fixes (formal_check_release_v2, 2026-12-16) ----
    BP = C.BP; ab = lambda code: BP.abstract_hash(code) if len(BP.toks(code)) >= 40 else None
    PX, PA = protected_hashes()
    def prot(code): return BP.exact_hash(code) in PX or (ab(code) or '-') in PA
    n0 = len(rows); rows = [r for r in rows if not prot(r['code'])]; why['protected_fn_hash'] = n0 - len(rows)        # (1)
    assert not [r for r in ev + ev78 if prot(r['code'])], 'protected hit in an eval file'
    eE = {BP.exact_hash(r['code']) for r in ev + ev78}; eA = {ab(r['code']) for r in ev + ev78} - {None}
    n0 = len(rows); rows = [r for r in rows if BP.exact_hash(r['code']) not in eE and ab(r['code']) not in eA]; why['eval_code_clone'] = n0 - len(rows)   # (2)
    keep = {}                                                                                                          # (4) one row per (cls, code)
    for r in sorted(rows, key=lambda r: (r['how'] != 'agreed', r['id'])):
        k = (r['cls'], BP.exact_hash(r['code']))
        if k in keep: keep[k]['dup_count'] += 1; keep[k]['dup_ids'].append(r['id']); continue
        keep[k] = dict(r, dup_count=1, dup_ids=[])
    why['dedup_cls_code'] = len(rows) - len(keep); rows = sorted(keep.values(), key=lambda r: r['id'])
    par = {}                                                                                                           # (3) split by component
    def find(x):
        while par.setdefault(x, x) != x: par[x] = par[par[x]]; x = par[x]
        return x
    for r in rows:
        a = find('F:' + r['family'])
        for k in ['E:' + BP.exact_hash(r['code'])] + (['A:' + ab(r['code'])] if ab(r['code']) else []): par[find(k)] = a
    comp = collections.defaultdict(list)
    for r in rows: comp[find('F:' + r['family'])].append(r['family'])
    for r in rows:
        cid = min(comp[find('F:' + r['family'])])
        r['split'] = 'val' if int(hashlib.sha256(('rv2' + cid).encode()).hexdigest(), 16) % 100 < 15 else 'train'; r['split_group'] = cid
    kept = {r['id'] for r in rows}; resolved = [x for x in resolved if x['id'] in kept or not x['id'].startswith('ag2_')]
    need = {x['sha'] for x in resolved}; files = {h: t for h, t in files.items() if h in need}
    tr = [r for r in rows if r['split'] == 'train']; va = [r for r in rows if r['split'] == 'val']
    assert not ({r['family'] for r in tr} & {r['family'] for r in va}), 'train/val family overlap'
    assert not ({BP.exact_hash(r['code']) for r in tr} & {BP.exact_hash(r['code']) for r in va}), 'train/val exact-code overlap'

    def typed(r):   # field types of release_v1 trainset_v1.jsonl.gz (what the slices builder reads)
        r = dict(r); toi = lambda v: int(v) if str(v).strip().lstrip('-').isdigit() else None
        r['label'] = int(r['label']); r['weight'] = float(r['weight'] or 1.0); r['ls'], r['le'] = toi(r['ls']), toi(r['le'])
        r['group'] = int(str(r['group']), 16) % 10 ** 9 if r['group'] and not str(r['group']).isdigit() else toi(r['group'])
        r['cluster'] = toi(r['cluster']) or 0; r['ge08'] = str(r['ge08']) == 'True'; r['gate_note'] = r['gate_note'] or None
        return r

    def dump(name, L):
        with gzip.open(os.path.join(HERE, name), 'wt') as fo:
            for r in L: fo.write(json.dumps(typed(r) if 'cls' in r else r) + '\n')
    dump('trainset_v2.jsonl.gz', rows); dump('eval_agent_gold.jsonl.gz', ev); dump('eval_v7v8_reserve.jsonl.gz', ev78); dump('held_sublabels.jsonl.gz', held)
    dump('resolved_v2.jsonl.gz', resolved); dump('files_v2.jsonl.gz', [dict(sha=h, text=t) for h, t in sorted(files.items())])
    st = collections.defaultdict(lambda: collections.Counter())
    for r in rows: st['%s|%s|%s' % (r['cls'], r['era'], r['split'])]['VULN' if r['label'] == '1' else 'SAFE'] += 1
    stats = dict(trainset=len(rows), skipped=dict(why), held=len(held), eval_agent_gold=len(ev), eval_v7v8=len(ev78), files=len(files),
                 span_unverified=sum(r['gate_note'] == 'span_unverified' for r in rows), by_cls_era_split={k: dict(v) for k, v in sorted(st.items())},
                 by_cls={c: dict(collections.Counter('VULN' if r['label'] == '1' else 'SAFE' for r in rows if r['cls'] == c)) for c in sorted({r['cls'] for r in rows})},
                 eval_agent_gold_by_cls={c: dict(collections.Counter('VULN' if r['label'] == '1' else 'SAFE' for r in ev if r['cls'] == c)) for c in sorted({r['cls'] for r in ev})},
                 eval_v7v8_by_cls={c: dict(collections.Counter('VULN' if r['label'] == '1' else 'SAFE' for r in ev78 if r['cls'] == c)) for c in sorted({r['cls'] for r in ev78})})
    json.dump(stats, open(os.path.join(HERE, 'STATS.json'), 'w'), indent=1)
    man = {f: dict(bytes=os.path.getsize(os.path.join(HERE, f)), sha256=hashlib.sha256(open(os.path.join(HERE, f), 'rb').read()).hexdigest())
           for f in sorted(os.listdir(HERE)) if f.endswith('.jsonl.gz') or f == 'STATS.json'}
    json.dump(dict(built='2026-12-16', builder='build_release_v2.py', files=man), open(os.path.join(HERE, 'MANIFEST.json'), 'w'), indent=1)
    print(json.dumps({k: v for k, v in stats.items() if k != 'by_cls_era_split'}, indent=1))


if __name__ == '__main__':
    main()
