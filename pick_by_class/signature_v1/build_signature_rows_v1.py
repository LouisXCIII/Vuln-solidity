"""build_signature_rows_v1.py (formal session, 2026-12-22; user: learn signatures from real attacks / CVE-grade labels)
Builds pick_by_class/signature_v1/signature_rows.jsonl.gz for learned_signature_v1.trainer from release_weak_v1 TRAIN only.

Label policy (anti-circularity): a cell becomes a signature row ONLY when its label does NOT come from the same rule
family that the features encode:
  positive tiers  strong: judge, judge_qa, auditor, dataset_author_manual, dataset_author_rule
                  weak:   aec_agent_gold (blind 2-rater CTU), dhl_exploit (real exploited functions)
  negative tiers  strong negatives only (tier starts with 'neg:'): audited / known-safe
Rule-, tool- and PWS-labelled cells are excluded, so a learned signature is validated against labels that the rules did
not produce. Mutant / synthetic positives are excluded (template shortcuts). Only anchor_slice (pipeline-tokenized) rows are used:
enrich-tokenized rows would turn the C: atoms into a tokenization-recipe detector.

Features (mechanism atoms only, prefix C: curated from the decoded token stream, R: the slice's fired rule id):
  tokens come from vocab_v9 (id -> token, read-only). Curated atoms are order-aware where it matters
  (C:write_after_extcall, C:extcall_in_loop). R:<pid> is the anchor rule that fired inside this slice; for the trusted
  label tiers above the label did not come from that rule, so it is a mechanism observation, not the label.
Forbidden-by-contract fields (source, dataset, family, length, compiler markers, anchor class/tier) are never emitted;
C:pre08/C:post08 only for IntegerOU (compiler-era ablation allowed by the contract).

family = group_id (content lineage; release_weak_v1 has no repository field), fold = sha256(group_id) mod 5.
Output: signature_rows.jsonl.gz + SOURCE_MANIFEST.json + FAMILY_GROUPS.tsv + COUNTS.json + LEAKAGE.json (assertions).
  python3 pick_by_class/signature_v1/build_signature_rows_v1.py
"""
import os, sys, json, gzip, hashlib, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
OUT = os.path.join(D, 'pick_by_class/signature_v1')
CL = ['IntegerOU', 'DoS', 'Reentrancy', 'CallToUnknown', 'DoSGas', 'UncheckedCall', 'TOD', 'Timestamp', 'UnusedReturn', 'AccessControl']
POS_STRONG = {'judge', 'judge_qa', 'auditor', 'dataset_author_manual', 'dataset_author_rule'}
POS_WEAK = {'aec_agent_gold', 'dhl_exploit'}

V = json.load(open(D + '/external_benchmarks/vocab_v9/vocab_v9.json'))
R = {int(i): t for t, i in V['TOKEN'].items()}
CALL = {'call', 'send', 'transfer', 'transferfrom', 'delegatecall', 'callcode', 'staticcall'}
WRITE = {'=', '+=', '-=', '*=', '/=', '|=', '&=', '^=', '++', '--'}


def atoms(r):
    toks = [R.get(i, '<unk>') for i in r['indices']]
    low = [t.lower() for t in toks]
    s = set(low)
    out = set()
    if s & CALL: out.add('C:ext_call')
    if 'delegatecall' in s or 'callcode' in s: out.add('C:delegatecall')
    if 'selfdestruct' in s or 'suicide' in s: out.add('C:selfdestruct')
    if 'value' in s and 'call' in s: out.add('C:value_call')
    if 'timestamp' in s or 'now' in s: out.add('C:timestamp')
    if 'blockhash' in s or ('block' in s and 'number' in s): out.add('C:block_entropy')
    if 'unchecked' in s: out.add('C:unchecked_block')
    if 'require' in s or 'assert' in s: out.add('C:guard_stmt')
    if 'revert' in s or 'throw' in s: out.add('C:revert_stmt')
    if 'msg' in s and 'sender' in s: out.add('C:msg_sender')
    if 'tx' in s and 'origin' in s: out.add('C:tx_origin')
    if 'balance' in s or 'balances' in s: out.add('C:balance_ref')
    if 'owner' in s or 'onlyowner' in s: out.add('C:owner_ref')
    if 'for' in s or 'while' in s: out.add('C:loop')
    if 'push' in s: out.add('C:array_push')
    if 'mapping' in s: out.add('C:mapping_decl')
    if 'payable' in s: out.add('C:payable')
    if 'modifier' in s: out.add('C:modifier_decl')
    if {'+', '-', '*'} & s: out.add('C:arith_op')
    if 'length' in s and ('for' in s or 'while' in s): out.add('C:loop_over_length')
    ci = [k for k, t in enumerate(low) if t in CALL]
    if ci:
        first_call = ci[0]
        if any(t in WRITE for t in low[first_call + 1:]): out.add('C:write_after_extcall')
        li = [k for k, t in enumerate(low) if t in ('for', 'while')]
        if li and any(c > li[0] for c in ci): out.add('C:extcall_in_loop')
        if 'require' not in low[:first_call] and 'assert' not in low[:first_call]: out.add('C:extcall_before_guard')
    return out


def main():
    rows, seen = [], set()
    st = collections.Counter()
    src = D + '/pick_by_class/release_weak_v1/train.jsonl.gz'
    for line in gzip.open(src, 'rt'):
        r = json.loads(line)
        if r.get('tokenization_source') != 'anchor_slice':   # enrich-tokenized rows would make C: atoms encode the
            continue                                          # tokenization recipe, not the mechanism (the §7 shortcut)
        w, ww, y, yw = r['w'], r.get('w_weak') or [0] * 10, r['y'], r.get('y_weak') or [0] * 10
        tier, wt = r.get('tier') or [''] * 10, r.get('weak_tier') or [''] * 10
        cells = []
        for c in range(10):
            if w[c] > 0 and y[c] == 1 and tier[c] in POS_STRONG: cells.append((c, 1, tier[c], float(w[c])))
            elif w[c] == 0 and ww[c] > 0 and yw[c] == 1 and wt[c] in POS_WEAK: cells.append((c, 1, wt[c], float(ww[c])))
            elif w[c] > 0 and y[c] == 0 and str(tier[c]).startswith('neg:'): cells.append((c, 0, tier[c], float(w[c])))
        if not cells: continue
        feats = sorted(atoms(r))
        pid = str(r['anchor'].get('pattern_id') or '')
        if pid and pid != 'FN_ENTRY' and not pid.startswith('TOPUP'): feats = sorted(set(feats) | {'R:' + pid})
        g = str(r['group_id'])
        fold = int(hashlib.sha256(g.encode()).hexdigest(), 16) % 5
        wl = [int(yw[c] == 1 and ww[c] > 0 and wt[c] not in POS_WEAK) for c in range(10)]   # a current rule/PWS label already marks it positive
        for c, lab, src_tier, wgt in cells:
            era = str(r.get('pragma_era') or '')
            f = feats if CL[c] != 'IntegerOU' else sorted(set(feats) | ({'C:post08' if era in ('0.8', '>0.8') else 'C:pre08'} if era else set()))
            rid = '%s#%s' % (r['row_id'], CL[c])
            if rid in seen: st['dup_skipped'] += 1; continue
            seen.add(rid)
            rows.append(dict(id=rid, class_id=CL[c], label=lab, split='train', fold=fold, family=g, group_id=g,
                             near_duplicate_cluster=g, features=f, content_sha256=r['content_sha256'],
                             label_source=src_tier, label_tier=src_tier, label_weight=wgt, weak_label=wl[c],
                             pragma_era=era, solc_version=r.get('solc_version'), ast_mode=r.get('ast_mode')))
            st['%s_%s' % (CL[c], 'pos' if lab else 'neg')] += 1
    out = os.path.join(OUT, 'signature_rows.jsonl.gz')
    with gzip.open(out, 'wt') as fo:
        for r in rows: fo.write(json.dumps(r, sort_keys=True) + '\n')
    fams = collections.defaultdict(set)
    for r in rows: fams[r['family']].add(r['fold'])
    assert all(len(v) == 1 for v in fams.values()), 'family crosses folds'
    with open(os.path.join(OUT, 'FAMILY_GROUPS.tsv'), 'w') as fo:
        fo.write('family\tfold\tn_rows\n')
        nf = collections.Counter(r['family'] for r in rows)
        for f in sorted(fams): fo.write('%s\t%d\t%d\n' % (f, next(iter(fams[f])), nf[f]))
    sha = lambda p: hashlib.sha256(open(p, 'rb').read()).hexdigest()
    json.dump(dict(st), open(os.path.join(OUT, 'COUNTS.json'), 'w'), indent=1, sort_keys=True)
    json.dump({'input': {'path': 'pick_by_class/release_weak_v1/train.jsonl.gz', 'sha256': sha(src)},
               'outputs': {p: sha(os.path.join(OUT, p)) for p in ('signature_rows.jsonl.gz', 'FAMILY_GROUPS.tsv', 'COUNTS.json')}},
              open(os.path.join(OUT, 'SOURCE_MANIFEST.json'), 'w'), indent=1, sort_keys=True)
    json.dump({'assertions': ['family==group_id==fold key: no family/group crosses folds (checked)',
                              'split=train only (release_weak_v1 train file)',
                              'rule/tool/PWS-labelled cells excluded (anti-circularity)',
                              'protected matching is done by the trainer against protected_registry.json'],
               'rows': len(rows), 'families': len(fams)}, open(os.path.join(OUT, 'LEAKAGE.json'), 'w'), indent=1, sort_keys=True)
    print('rows', len(rows), 'families', len(fams))
    for k in sorted(st): print(' ', k, st[k])


if __name__ == '__main__':
    main()
