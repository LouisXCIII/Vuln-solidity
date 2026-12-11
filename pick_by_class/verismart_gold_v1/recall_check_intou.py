"""recall_check_intou.py - independent RECALL check of IntegerOU on "VeriSmart clean, n=39" (2026-12-11).

Gold: pick_by_class/verismart_gold_v1/gold_functions.jsonl.gz (expert line labels, VeriSmart S&P 2020), rows vulnerable=True and
overlaps_trainset=False. Nothing is tuned here: the IntegerOU label model is refit exactly as frozen in unified_v1/out/A_full/report.json
(same model kind, same dev rows, same features, the frozen tau_label), the v10 analyzer runs with RULES_V10=1.
Reported: recall of INT_011, of any v10 IntegerOU rule, of the model at the LABEL-AGREE tau. Recall only — the unlabelled functions of
these files are NOT verified safe, so no precision is claimed (their firing rate is printed as a proxy).
Slither did not run on these files, so S: features are absent (as for any file Slither cannot compile).
"""
import os, sys, json, gzip, pickle, hashlib, multiprocessing as mp
import numpy as np
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, D); sys.path.insert(0, D + '/pick_by_class/unified_v1'); sys.path.insert(0, D + '/pick_by_class/rules_v10')
sys.path.insert(0, D + '/pick_by_class/rules_v11_import')
import features as FE
import train_label_model as TL
SRC = D + '/external_benchmarks/raw_downloads/verismart'
TRUE = (True, 'True')


def main():
    os.chdir(D)
    gold = list(map(json.loads, gzip.open(H + '/gold_functions.jsonl.gz', 'rt')))
    clean_vul = lambda r: r['vulnerable'] in TRUE and r['overlaps_trainset'] not in TRUE
    files = sorted({r['file'] for r in gold if clean_vul(r)})
    print('clean vulnerable functions', sum(map(clean_vul, gold)), 'in files', len(files), flush=True)
    T = {f: open(os.path.join(SRC, f), encoding='utf-8', errors='surrogateescape').read() for f in files}
    sha_of = {f: hashlib.sha1(t.encode('utf-8', 'surrogateescape')).hexdigest() for f, t in T.items()}
    import measure_rules as MR
    W = H + '/_work'; os.makedirs(W, exist_ok=True)
    with mp.Pool(4, initializer=MR._init, initargs=({'RULES_V10': '1'}, W), maxtasksperchild=40) as pool:
        F = {o['sha']: o for o in pool.imap_unordered(MR.job, [(sha_of[f], T[f]) for f in files])}
    import ctx_provenance as CP
    recs = []
    for r in gold:
        if r['file'] not in T: continue
        o = F.get(sha_of[r['file']]); t = T[r['file']]; ls, le = int(r['ls']), int(r['le'])
        code = '\n'.join(t.split('\n')[ls - 1:le])
        fs = set()
        if o and not o['fail']:
            fs |= {'R:' + str(x['pid']).split('@')[0] for x in o['findings'] if ls <= x['line'] <= le}
        fs |= FE.ctx_preds(code, t)
        try:
            fc = CP.FileCtx(t); fs.add('P:' + CP.classify(code, fc))
            if CP.lowval_user(code, fc, need_write=True): fs.add('P:user_valuecall_write')
            if CP.access_checked(code, fc): fs.add('P:access_checked')
        except Exception:
            fs.add('P:ERR')
        recs.append(dict(r, feats=fs, fail=bool(not o or o['fail'])))
    rep = json.load(open(D + '/pick_by_class/unified_v1/out/A_full/report.json'))['classes']['IntegerOU']
    kind = rep['model'].split('(')[0]; C = rep['model'].split('C=')[1].rstrip(')'); C = None if C == 'None' else float(C)
    rows = pickle.load(open(D + '/pick_by_class/unified_v1/out/features_v10_pc11.pkl', 'rb'))
    cmap = TL.rule_class_map('v10_pc11'); TL.CURRENT_CLASS[0] = 'IntegerOU'
    dev = [x for x in TL.task(rows, 'IntegerOU', 'A') if x[0]['split'] == 'dev']
    tr, w = TL.train_view(dev, 'full', lambda r: False)
    X, y, V = TL.vectorize(tr); m = TL.fit(X, y, w, kind, C)
    tau = rep['tau_label']
    Xg, _, _ = TL.vectorize([(r, 0, False) for r in recs], V); sc = m.predict_proba(Xg)[:, 1]
    sc = np.array([s if TL.int_ok(r['feats']) else 0.0 for s, r in zip(sc, recs)])
    vul = np.array([clean_vul(r) for r in recs])
    unl = np.array([r['vulnerable'] not in TRUE and r['overlaps_trainset'] not in TRUE for r in recs])
    int011 = np.array(['R:INT_011' in r['feats'] for r in recs])
    anyint = np.array([any(cmap.get(f) == 'IntegerOU' for f in r['feats']) for r in recs])
    lab = sc >= tau if tau is not None else np.zeros(len(recs), bool)
    res = dict(label='VeriSmart clean, n=%d (recall only)' % int(vul.sum()), n_clean_vulnerable=int(vul.sum()),
               analyzer_fail_on_vulnerable=int(sum(r['fail'] for r, v in zip(recs, vul) if v)),
               recall_INT_011=round(float(int011[vul].mean()), 3), recall_any_v10_IntegerOU_rule=round(float(anyint[vul].mean()), 3),
               model=rep['model'], tau_label=tau, recall_model_LABEL_AGREE=round(float(lab[vul].mean()), 3),
               unlabelled_fns_in_these_files=int(unl.sum()),
               proxy_firing_rate_unlabelled=dict(INT_011=round(float(int011[unl].mean()), 3), model_LABEL_AGREE=round(float(lab[unl].mean()), 3)),
               missed_by_model=[dict(cve=r['cve'], fn=r['fn'], rules=sorted(f for f in r['feats'] if f.startswith('R:')),
                                     era=[f for f in r['feats'] if f in ('C:pre08', 'C:post08', 'C:nopragma')], score=round(float(s), 3))
                                for r, v, s in zip(recs, vul, sc) if v and not (tau is not None and s >= tau)])
    json.dump(res, open(H + '/recall_check_intou.json', 'w'), indent=1)
    print(json.dumps({k: v for k, v in res.items() if k != 'missed_by_model'}, indent=1))
    for x in res['missed_by_model']: print('  missed', x['cve'], x['fn'], x['era'], x['score'], x['rules'][:6])


if __name__ == '__main__':
    main()
