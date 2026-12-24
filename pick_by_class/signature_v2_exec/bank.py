"""Train a bank on learning rows only:  python3 bank.py ur|ac OUT.json LEARN.jsonl [...]
Folds by family: 0-5 discover, 6-9 calibrate. A conjunction stays if it holds on the calibration families. Two learners on the same rows:
  cover   siglearn.cover (sequential covering, up to 5 atoms)
  main    learned_signature_v1.trainer of main, unchanged (up to 2 atoms, its own thresholds)"""
import os, sys
from siglearn import *
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))      # learned_signature_v1 of main
P = dict(ur=dict(cls='UnusedReturn', max_atoms=4, min_fam=5, min_prec=.97, max_rules=12, cal=.95), ac=dict(cls='AccessControl', max_atoms=5, min_fam=3, min_prec=.7, max_rules=40, cal=.6))
OPEN_WEIGHT = 0.5                                                              # OPEN is weak evidence of safety; GUARDED counts in full


def fold(f): return int(hashlib.sha256(('v2:%s' % f).encode()).hexdigest(), 16) % 10


def prepare(kind, paths):
    if kind == 'ur':
        from ur1 import load_ur
        rows = [r for p in paths for r in load_ur(p)]
    else:
        seen = {}
        for p in paths:
            for r in load(p)[0]:
                if r['key'] not in seen: seen[r['key']] = r
                elif seen[r['key']]['y'] != r['y']: seen[r['key']]['y'] = None
        rows = [r for r in seen.values() if r['y'] is not None]
    pos = [r for r in rows if r['y'] or kind == 'ur']; families(pos)
    absh = lambda r: 'n' + hashlib.md5(re.sub(r'[A-Za-z_]\w*', 'I', squash(r['code'])).encode()).hexdigest()
    for r in rows:
        if 'family' not in r: r['family'] = absh(r)                            # near-copies up to renaming
    c = collections.Counter(r['family'] for r in rows)
    for r in rows: r['w'] = (OPEN_WEIGHT if r['res'] == 'OPEN' else 1) / c[r['family']]
    return rows


def main():
    kind, out = sys.argv[1:3]; o = P[kind]; rows = prepare(kind, sys.argv[3:])
    A = [r for r in rows if fold(r['family']) < 6]; B = [r for r in rows if fold(r['family']) >= 6]
    T = Table(A); V = Table(B, T.atoms); bank = []
    print('rows', len(rows), 'positive', sum(r['y'] for r in rows), 'positive families', len({r['family'] for r in rows if r['y']}), 'atoms', len(T.atoms))
    for k in cover(T, o['max_atoms'], o['min_fam'], o['min_prec'], o['max_rules']):
        a, b = T.X[:, k].all(1), V.X[:, k].all(1); g = lambda t, m: (float(t.w[m & t.y].sum()), float(t.w[m].sum()))
        d, c = g(T, a), g(V, b); keep = c[1] > 0 and c[0] >= 2 and c[0] / c[1] >= o['cal']
        print('keep' if keep else 'drop', [T.atoms[i][2:] for i in k], 'discover %.1f/%.1f' % d, 'calibrate %.1f/%.1f' % c)
        bank.append(dict(id='%s_%02d' % (kind, len(bank)), all=[T.atoms[i] for i in k], discover=d, calibrate=c, keep=keep))
    try:
        from learned_signature_v1 import trainer as M, schema as S
        import tempfile, pathlib
        reg = pathlib.Path(tempfile.mkdtemp()) / 'r.json'; reg.write_text(json.dumps(dict(version=S.REGISTRY_VERSION, registry_id='public-experiment', identities=dict(content_sha256=['0' * 64]))))
        rr = [dict(id=r['key'][:64] + str(i), class_id=o['cls'], label=int(r['y']), split='train', fold=0 if fold(r['family']) < 3 else 1 if fold(r['family']) < 6 else 2,
                   family=str(r['family']), features=r['features'], content_sha256=hashlib.sha256(r['key'].encode()).hexdigest()) for i, r in enumerate(rows)]
        b, rep = M.train_bank(rr, 'a' * 64, S.ProtectedRegistry.load(reg)); m = [dict(id=s.signature_id, all=list(s.all_atoms), calibrate=[s.calibration_tp, s.calibration_fp], lcb=s.calibration_lcb) for s in b.signatures]
        print('main trainer:', len(m), 'signatures'); [print('  ', x['all'], x['calibrate'], round(x['lcb'], 3)) for x in m[:15]]
    except Exception as e: m = None; print('main trainer failed', repr(e)[:300])
    json.dump(dict(cls=o['cls'], parameters=o, open_weight=OPEN_WEIGHT, learned_from=len(rows), cover=bank, main=m), open(out, 'w'), indent=1)


if __name__ == '__main__': main()
