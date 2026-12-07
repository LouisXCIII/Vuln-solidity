"""TRAIN-ONLY comparison of v9 vs v10 encodings on pair_contract_v3 (val/test/sealed rows are skipped from the raw line, never parsed).
Variants:  A = v9 ids (v11 recipe)   B = v10 ids (literal values)   C = B + role channel   D = C + name-class channel
1) ERASURE: a changed region (enclosing function, else the hunk lines) is erased if every channel is identical before/after.
2) ROLE COVERAGE: share of VAR_n/FUNC_n positions that get a resolved role (not UNKNOWN_IDENT).
3) SIGNAL PROBE (cheap linear proxy, CV inside TRAIN, folds grouped by family): antisymmetric logistic regression on
   d = hist(before regions) - hist(after regions); pair accuracy on primary rows with |dlen| <= 10%, next to the LEN rule.
4) FAMILY-LEAK PROBE: how well a bag of units identifies the family (families with >= 15 train files, 5-fold stratified).
Usage: python3 -I eval_v10_train.py PAIR_CONTRACT_V3.jsonl.gz OUT.json"""
import sys, os, gzip, json, difflib, collections, random
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tokenizer_v10 as V
from windows_copy import functions
from role_infer import ROLES
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold, StratifiedKFold

UNK = ROLES.index('UNKNOWN_IDENT')

def region_span(fn_spans, lo, hi):
    for s, e in fn_spans:
        if s <= lo and hi <= e: return s, e
    return lo, hi

def units(ids, roles, names, toks, variant, v9ids):
    if variant == 'A': return [str(i) for i in v9ids]
    if variant == 'B': return [str(i) for i in ids]
    if variant == 'C': return ['%d|%d' % (i, r) for i, r in zip(ids, roles)]
    return ['%d|%d|%d' % (i, r, n) for i, r, n in zip(ids, roles, names)]

def main(src, dst):
    rows = []
    with gzip.open(src, 'rt') as fh:
        for line in fh:
            if '"split": "train"' not in line: continue
            r = json.loads(line)
            if r.get('split') == 'train' and r.get('usable', True): rows.append(r)
    VARS = 'ABCD'
    erased = collections.Counter(); regions = 0; pairs_all_erased = collections.Counter()
    cov = collections.Counter(); role_hist = collections.Counter(); align = collections.Counter()
    pair_feats = []; fam_docs = []
    for r in rows:
        LB, LA = r['before_file'].split('\n'), r['after_file'].split('\n')
        try:
            eb, ea = V.V10Encoder(r['before_file']), V.V10Encoder(r['after_file'])
        except Exception:
            align['encoder_fail'] += 1; continue
        fB, fA = functions(r['before_file']), functions(r['after_file'])
        hunks = [op for op in difflib.SequenceMatcher(a=LB, b=LA, autojunk=False).get_opcodes() if op[0] != 'equal']
        if not hunks: continue
        hb = {v: collections.Counter() for v in VARS}; ha = {v: collections.Counter() for v in VARS}
        all_er = {v: True for v in VARS}; seen = set(); nb = na = 0; ok = True
        for tag, i1, i2, j1, j2 in hunks:
            sb = region_span(fB, i1 + 1, max(i2, i1 + 1)); sa = region_span(fA, j1 + 1, max(j2, j1 + 1))
            sb = (sb[0], min(sb[1], len(LB))); sa = (sa[0], min(sa[1], len(LA)))
            if (sb, sa) in seen: continue
            seen.add((sb, sa))
            try:
                Ib, Rb, Nb, Tb = eb.encode_text_span(*sb); Ia, Ra, Na, Ta = ea.encode_text_span(*sa)
            except ValueError:
                align['misaligned_region'] += 1; ok = False; continue
            v9b = eb._canon.encode_tokens(list(eb._canon.tokenize('\n'.join(LB[sb[0] - 1:sb[1]]))), add_special_tokens=False)
            v9a = ea._canon.encode_tokens(list(ea._canon.tokenize('\n'.join(LA[sa[0] - 1:sa[1]]))), add_special_tokens=False)
            raw_b = list(eb._raw.tokenize('\n'.join(LB[sb[0] - 1:sb[1]]))); raw_a = list(ea._raw.tokenize('\n'.join(LA[sa[0] - 1:sa[1]])))
            regions += 1; nb += len(Ib); na += len(Ia)
            raw_same = raw_b == raw_a and '\n'.join(LB[sb[0] - 1:sb[1]]).split() == '\n'.join(LA[sa[0] - 1:sa[1]]).split()
            for v in VARS:
                ub, ua = units(Ib, Rb, Nb, Tb, v, v9b), units(Ia, Ra, Na, Ta, v, v9a)
                hb[v].update(ub); ha[v].update(ua)
                if ub == ua and not raw_same: erased[v] += 1
                if ub != ua: all_er[v] = False
            for i, rr in zip(Ib, Rb):
                if 32 <= i <= 129: cov['canon_positions'] += 1; cov['canon_resolved'] += rr not in (0, UNK); role_hist[ROLES[rr]] += 1
        if not ok and not seen: continue
        for v in VARS: pairs_all_erased[v] += all_er[v]
        pair_feats.append(dict(fid=r['file_pair_id'], family=r['family'], primary=bool(r['fix_complete_in_file'] and not r['trivial_change']),
                               le10=r['dlen_stratum'] == 'le10', len_b=nb, len_a=na, hb=hb, ha=ha))
        fam_docs.append((r['family'], {v: collections.Counter(units(*eb.encode_text_span(1, min(len(LB), 400)), v,
                                                                  eb._canon.encode_tokens(list(eb._canon.tokenize('\n'.join(LB[:400]))), add_special_tokens=False)))
                                       for v in VARS}))
        for k, x in eb.stats.items(): align[k] += x
    res = dict(n_train_pairs=len(pair_feats), regions=regions, align=dict(align),
               erased_regions={v: erased[v] for v in VARS}, erased_pct={v: round(100 * erased[v] / max(regions, 1), 2) for v in VARS},
               pairs_fully_erased={v: pairs_all_erased[v] for v in VARS},
               role_coverage_of_VAR_FUNC_positions=round(cov['canon_resolved'] / max(cov['canon_positions'], 1), 4),
               role_hist_at_VAR_FUNC_positions=dict(role_hist.most_common()))
    import pickle; pickle.dump(dict(pair_feats=pair_feats, fam_docs=fam_docs), open(dst + '.feats.pkl', 'wb'))
    # ---- 3) signal probe
    fams = np.array([p['family'] for p in pair_feats]); probe = {}
    evalmask = np.array([p['primary'] and p['le10'] for p in pair_feats])
    lenrule = np.array([1.0 if p['len_b'] < p['len_a'] else (0.5 if p['len_b'] == p['len_a'] else 0.0) for p in pair_feats])
    probe['LEN_rule_shorter_is_vuln'] = round(float(lenrule[evalmask].mean()), 4)
    for v in VARS:
        D = [{k: p['hb'][v].get(k, 0) - p['ha'][v].get(k, 0) for k in set(p['hb'][v]) | set(p['ha'][v])} for p in pair_feats]
        accs = []
        for tr, te in GroupKFold(n_splits=5).split(D, groups=fams):
            dv = DictVectorizer(); Xtr = dv.fit_transform([D[i] for i in tr]); Xte = dv.transform([D[i] for i in te])
            from scipy.sparse import vstack
            X = vstack([Xtr, -Xtr]); y = np.r_[np.ones(Xtr.shape[0]), np.zeros(Xtr.shape[0])]
            clf = LogisticRegression(C=0.1, fit_intercept=False, max_iter=2000).fit(X, y)
            s = Xte @ clf.coef_.ravel()
            pa = np.where(s > 0, 1.0, np.where(s == 0, 0.5, 0.0))
            m = evalmask[te]
            if m.sum(): accs.append((float(pa[m].mean()), int(m.sum())))
        tot = sum(n for _, n in accs); probe[v] = round(sum(a * n for a, n in accs) / tot, 4)
    res['signal_probe_pair_acc_primary_le10_grouped_cv'] = probe
    # ---- 4) family-leak probe
    fc = collections.Counter(f for f, _ in fam_docs); keep = [k for k, (f, _) in enumerate(fam_docs) if fc[f] >= 15]
    y = np.array([fam_docs[k][0] for k in keep]); leak = dict(n_docs=len(keep), n_families=len(set(y)),
                                                           majority=round(float(collections.Counter(y).most_common(1)[0][1] / len(y)), 4))
    for v in VARS:
        docs = [fam_docs[k][1][v] for k in keep]; accs = []
        for tr, te in StratifiedKFold(n_splits=5, shuffle=True, random_state=0).split(docs, y):
            dv = DictVectorizer(); Xtr = dv.fit_transform([docs[i] for i in tr]); Xte = dv.transform([docs[i] for i in te])
            clf = LogisticRegression(C=1.0, max_iter=3000).fit(Xtr, y[tr]); accs.append(float((clf.predict(Xte) == y[te]).mean()))
        leak[v] = round(float(np.mean(accs)), 4)
    res['family_leak_probe_acc'] = leak
    json.dump(res, open(dst, 'w'), indent=1)
    print(json.dumps(res, indent=1))

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
