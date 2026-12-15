"""score_batches.py (2026-12-15) - PREREG_agent_labels_v1 §4-5 + A2: QC, agreement, acceptance, mechanism tags.

Reads out/KEY_agent_labels_v1.tsv, out/pool_items.jsonl.gz and out/batches/<batch>/answers_rater{1,2}.tsv (and answers_rater3.tsv
for tie-breaks when present). A batch counts only when both rater sheets are complete. Per batch: each rater's QC agreement with the
480-dev gold (UNSURE = wrong); a batch with a rater below 0.85 is flagged RERATE and contributes no labels. Pool items: both raters
agree VULN/SAFE -> label; otherwise a tie-break item (out/tiebreak/<cls>/items.md + empty answers.tsv, KEY-free) unless a third
answer exists; majority of three VULN/SAFE answers wins, else unlabelled. Every label: provenance AGENT_LABEL, mechanism tag (A2).
  python3 -I pick_by_class/agent_labels_v1/score_batches.py
Writes out/labels_agent_v1.jsonl.gz, out/score.json, out/SCORE.md, out/tiebreak/<cls>/.
"""
import os, sys, re, json, gzip, hashlib, shutil, collections
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D + '/pick_by_class/mutation_v1')
import mutate_v1 as M
import validity_kit as V

OUT = os.path.join(HERE, 'out'); KEYF, POOLF = 'KEY_agent_labels_v1.tsv', 'pool_items.jsonl.gz'   # --wave 2 switches to out/wave2 (A12)


def mech(c, code, pragma=''):
    s = M.strip_comments(code); hd = s[:s.find('{')] if '{' in s else s
    if c == 'IntegerOU':                                                 # A3 tags
        old = bool(re.search(r'0\.[4-7]\.|\^0\.[4-7]|0\.[4-7]\b', pragma or ''))
        if old and re.search(r'function\s+_?transfer(?:From)?\b', hd) and re.search(r'\w+\s*\[\s*(?:_?to|recipient|dst|_recipient)\s*\]\s*(?:\+=|=\s*\w+\s*\[[^\]]*\]\s*\+)', s) \
                and re.search(r'(?:require|if)\s*\([^;]*\w+\s*\[\s*(?:msg\.sender|_?from|sender|_sender)\s*\]\s*(?:>=|<|>)', s): return 'recipient_add'
        if re.search(r'profitPerShare_|payoutsTo_|tokenPriceIncremental_', s): return 'profit_per_share'
        return 'other'
    if c == 'TOD':
        if re.search(r'function\s+\w*(?:approve|allowance)\w*', hd, re.I) or re.search(r'\ballowed\s*\[[^\]]*\]\s*\[[^\]]*\]\s*=(?!=)|\b_approve\s*\(', s): return 'approve_race'
        if re.search(r'swap|amountOutMin|minOut|minAmount|deadline|slippage|getReserves|getAmountOut', s, re.I): return 'slippage_deadline'
        if re.search(r'claim|bid|answer|winner|reveal|commit|register|first', s, re.I): return 'displacement'
        if re.search(r'setPrice|price\s*=|rate\s*=|buyPrice|sellPrice', s, re.I): return 'price_change'
        return 'other'
    if c == 'UnusedReturn':
        L = [l for l in s.split('\n') if l.strip()]
        bare = lambda l: re.match(r'^\s*(?!require|if|return|emit|assert|bool|\()[A-Za-z_][\w.]*(?:\[[^\]]*\])*(?:\([^()]*\))?\s*\.\s*', l)
        if any(bare(l) and re.search(r'\.\s*(?:transfer\s*\([^;]*,[^;]*\)|transferFrom\s*\()', l) for l in L): return 'erc20_raw'
        idx = [i for i, l in enumerate(L) if bare(l) and re.search(r'\.\s*(?:send\s*\(|call\b)', l)]
        if idx:
            rest = [l for l in L[idx[-1] + 1:] if l.strip() not in ('}', '};')]
            return 'eth_send_call_last' if not rest else 'eth_send_call_mid'
        return 'other'
    if c == 'Reentrancy':
        b = s[s.find('{'):] if '{' in s else s
        if re.search(r'\b(view|pure)\b', hd): return 'read_only'
        cm = re.search(r'(msg\.sender|\w+)\s*\)?\s*\.\s*call\s*(?:\.value|\{[^}]*value)', b)
        if cm and (cm.group(1) == 'msg.sender' or re.search(r'\b' + re.escape(cm.group(1)) + r'\b', hd)) and re.search(r'(?<![=!<>])[-+]?=(?!=)', b[cm.end():]): return 'caller_control_before_update'
        if re.search(r'\b[A-Z]\w*\s*\(\s*\w+\s*\)\s*\.\s*\w+\s*\(|\b(?:token|weth|router|pool|vault|oracle)\w*\s*\.\s*\w+\s*\(', b, re.I): return 'trusted_callee'
        return 'other'
    if c == 'AccessControl':
        old05 = bool(re.search(r'0\.[1-4]\.', pragma or ''))
        nm = re.search(r'function\s+([A-Z]\w*)\s*\(', hd)
        if old05 and nm and not re.search(r'\)\s*[^{]*\b(?!public|external|internal|private|payable|view|pure|constant|returns)[a-z]\w*\b', hd.split(')', 1)[-1] if ')' in hd else '') \
                and re.search(r'\b(?:owner|admin|ceo|dev)\w*\s*=(?!=)', s, re.I): return 'named_ctor_candidate'
        if re.search(r'tx\.origin', s): return 'tx_origin_auth'
        if re.search(r'initiali[sz]e', hd, re.I): return 'initializer'
        if re.search(r'\b_?(?:mint|burn)\w*\s*\(', s): return 'unguarded_mint_burn'
        if re.search(r'\b(?:owner|admin|ceo|operator)\w*\s*=(?!=)', s, re.I): return 'unguarded_owner_write'
        if re.search(r'\[\s*msg\.sender\s*\]\s*[-+]?=(?!=)', s): return 'per_user_write'
        return 'other'
    if c == 'DoS':
        loop = re.search(r'\b(?:for|while)\s*\(', s)
        if loop and re.search(r'\.\s*(?:transfer|send|call)\b', s[loop.start():]): return 'push_payment_loop'
        if loop and re.search(r'\.length\b', s[loop.start():loop.start() + 200]): return 'unbounded_loop_gas'
        if re.search(r'(?:require|assert)\s*\([^;]*\.\s*(?:transfer|send|call)\b|\.\s*transfer\s*\([^,()]*\)\s*;', s): return 'external_call_revert'
        return 'other'
    if c == 'CallToUnknown':
        if re.search(r'\.\s*delegatecall\s*\(', s): return 'delegatecall_param'
        m_ = re.search(r'(\w+)\s*\.\s*call\s*[({]', s)
        if m_ and re.search(r'\b' + re.escape(m_.group(1)) + r'\b', hd): return 'arbitrary_target'
        if re.search(r'\.\s*call\s*\(\s*\w+\s*\)', s): return 'arbitrary_calldata'
        return 'other'
    return 'n/a'


def read_ans(p):
    if not os.path.exists(p): return None
    A = {}
    for l in open(p).read().split('\n')[1:]:
        if not l.strip(): continue
        f = (l.split('\t') + ['', '', ''])
        A[f[0]] = f[1].strip().upper()
    return A


def main():
    global OUT, KEYF, POOLF
    wv = sys.argv[sys.argv.index('--wave') + 1] if '--wave' in sys.argv else '1'
    if wv in ('2', '3'):
        OUT = os.path.join(HERE, 'out', 'wave' + wv); KEYF, POOLF = 'KEY_agent_labels_w%s.tsv' % wv, 'pool_items_w%s.jsonl.gz' % wv
    key = {l.split('\t')[0]: l.split('\t') for l in open(os.path.join(OUT, KEYF)).read().split('\n')[1:] if l}
    code = {o['item']: o for o in map(json.loads, gzip.open(os.path.join(OUT, POOLF), 'rt'))}
    byb = collections.defaultdict(list)
    for it, k in key.items(): byb[k[6]].append(it)
    R = dict(batches={}, classes={}); labels = []; tie = collections.defaultdict(list)
    TB = {}                                                            # third-rater answers written into out/tiebreak/<cls>/answers.tsv
    for c_ in (os.listdir(os.path.join(OUT, 'tiebreak')) if os.path.isdir(os.path.join(OUT, 'tiebreak')) else []):
        TB.update({k: v for k, v in (read_ans(os.path.join(OUT, 'tiebreak', c_, 'answers.tsv')) or {}).items() if v})
    for b in sorted(byb):
        BD = os.path.join(OUT, 'batches', b); a1, a2 = read_ans(os.path.join(BD, 'answers_rater1.tsv')), read_ans(os.path.join(BD, 'answers_rater2.tsv'))
        a3 = dict(TB, **(read_ans(os.path.join(BD, 'answers_rater3.tsv')) or {}))
        its = byb[b]; c = key[its[0]][2]
        done = lambda A: A is not None and all(A.get(i) for i in its)
        if not (done(a1) and done(a2)):
            R['batches'][b] = dict(status='incomplete', r1=sum(1 for i in its if a1 and a1.get(i)), r2=sum(1 for i in its if a2 and a2.get(i)), n=len(its)); continue
        qc = [i for i in its if key[i][3].startswith('qc_')]
        qa = [round(sum(A[i] == key[i][3][3:] for i in qc) / max(1, len(qc)), 3) for A in (a1, a2)]
        pool = [i for i in its if not key[i][3].startswith('qc_')]
        both = [(a1[i], a2[i]) for i in pool if a1[i] in ('VULN', 'SAFE') and a2[i] in ('VULN', 'SAFE')]
        st = ('RERATE' if min(qa) < 0.85 else 'ok') if qc else ('RERATE' if not both or V.ac1(both) < 0.60 else 'ok')
        R['batches'][b] = dict(status=st, cls=c, qc_r1=qa[0], qc_r2=qa[1], n_pool=len(pool), ac1=round(V.ac1(both), 3) if both else None)
        if st != 'ok': continue
        for i in pool:
            v = [a1[i], a2[i]]; how = 'agreed'
            if not (v[0] == v[1] and v[0] in ('VULN', 'SAFE')):
                if c == 'CallToUnknown' and 'UNSURE' in v:
                    lab = None; how = 'unlabelled'
                elif a3.get(i):
                    cnt = collections.Counter(x for x in v + [a3[i]] if x in ('VULN', 'SAFE'))
                    top = cnt.most_common(1)[0] if cnt else (None, 0)
                    lab = top[0] if top[1] >= 2 else None; how = 'third_rater' if lab else 'unlabelled'
                    if OUT.endswith('wave3') and c == 'TOD' and how == 'third_rater':   # A17: assumption-based TOD tie-breaks
                        lab, how = None, 'unlabelled_assumption'
                else:
                    tie[c].append(i); lab = None; how = 'pending_tiebreak'
            else:
                lab = v[0]
            mt = mech(c, code[i]['code'], code[i].get('pragma', ''))
            labels.append(dict(item=i, row=key[i][1], cls=c, label=lab, how=how, mech=mt, sublabel={('TOD', 'approve_race'): 'TOD_APPROVE', ('IntegerOU', 'recipient_add'): 'IntegerOU_RECIPIENT_ADD', ('IntegerOU', 'profit_per_share'): 'IntegerOU_PPS',
                                         ('AccessControl', 'named_ctor_candidate'): 'AccessControl_NAMED_CTOR'}.get((c, mt), c),
                               r1=a1[i], r2=a2[i],
                               stratum=key[i][3], family=key[i][4], split=key[i][5], batch=b, provenance='AGENT_LABEL'))
    for c in sorted({x['cls'] for x in labels}):
        L = [x for x in labels if x['cls'] == c]
        frac = lambda sel: '%d/%d' % (sum(x['label'] == 'VULN' for x in sel), sum(x['label'] in ('VULN', 'SAFE') for x in sel))
        R['classes'][c] = dict(n=len(L), how=dict(collections.Counter(x['how'] for x in L)),
                               vuln_by_stratum={s: frac([x for x in L if x['stratum'] == s]) for s in sorted({x['stratum'] for x in L})},
                               vuln_by_mech={m: frac([x for x in L if x['mech'] == m]) for m in sorted({x['mech'] for x in L})})
    drift = {}                                                         # A3: VULN rate per tag x batch x rater
    for c in sorted({x['cls'] for x in labels}):
        for m in sorted({x['mech'] for x in labels if x['cls'] == c}):
            row = {}
            for b in sorted({x['batch'] for x in labels if x['cls'] == c}):
                L = [x for x in labels if x['cls'] == c and x['mech'] == m and x['batch'] == b]
                if L: row[b] = dict(n=len(L), r1=round(sum(x['r1'] == 'VULN' for x in L) / len(L), 2), r2=round(sum(x['r2'] == 'VULN' for x in L) / len(L), 2))
            flags = [r for r in ('r1', 'r2') if (lambda v: len(v) > 1 and max(v) - min(v) > 0.3)([x[r] for x in row.values() if x['n'] >= 5])]
            if flags: row['FLAG'] = flags
            drift['%s/%s' % (c, m)] = row
    R['drift'] = drift
    prev = {}                                                          # A16: prevalence from the uniform stratum only, Wilson 95%
    for c in sorted({x['cls'] for x in labels}):
        U = [x for x in labels if x['cls'] == c and x['stratum'] == 'D2_uniform' and x['label']]
        if U:
            k, n, z = sum(x['label'] == 'VULN' for x in U), len(U), 1.96; p_ = k / n; d_ = 1 + z * z / n
            h = z * ((p_ * (1 - p_) + z * z / (4 * n)) / n) ** 0.5
            prev[c] = dict(vuln=k, n=n, p=round(p_, 3), ci95=[round(max(0, (p_ + z * z / (2 * n) - h) / d_), 3), round((p_ + z * z / (2 * n) + h) / d_, 3)])
    R['prevalence_uniform'] = prev
    for c, its in tie.items():                                         # KEY-free tie-break sheets for the third rater (Sonnet 5.5)
        TD = os.path.join(OUT, 'tiebreak', c)
        old = read_ans(os.path.join(TD, 'answers.tsv')) or {}
        if any(old.values()): continue                                 # a sheet with answers is never overwritten
        shutil.rmtree(TD, ignore_errors=True); os.makedirs(TD)
        shutil.copy(os.path.join(OUT, 'batches', key[its[0]][6], 'DEFINITIONS.md'), os.path.join(TD, 'DEFINITIONS.md'))
        order = sorted(its, key=lambda i: hashlib.md5(('3' + i).encode()).hexdigest())
        open(os.path.join(TD, 'items.md'), 'w').write('# Tie-break — %s\nRead DEFINITIONS.md first. Judge each function only for the class named in its header.\n\n' % c +
                                                     '\n'.join('## %s · class under question: %s · file pragma: %s\n```solidity\n%s\n```\n' % (i, c, code[i]['pragma'], V.hide(code[i]['code'])) for i in order))
        open(os.path.join(TD, 'answers.tsv'), 'w').write('item\tverdict(VULN/SAFE/UNSURE)\tconfidence(high/medium/low)\tnote\n' + ''.join('%s\t\t\t\n' % i for i in order))
    with gzip.open(os.path.join(OUT, 'labels_agent_v1.jsonl.gz'), 'wt') as fo:
        for x in labels: fo.write(json.dumps(x) + '\n')
    R['tiebreak_pending'] = {c: len(v) for c, v in tie.items()}
    json.dump(R, open(os.path.join(OUT, 'score.json'), 'w'), indent=1)
    lines = ['# Agent labels v1 — score (AGENT_LABEL)', '', '| batch | status | QC r1 | QC r2 | AC1 | pool |', '|---|---|---|---|---|---|']
    for b, v in sorted(R['batches'].items()):
        lines.append('| %s | %s | %s | %s | %s | %s |' % (b, v['status'], v.get('qc_r1', ''), v.get('qc_r2', ''), v.get('ac1', ''), v.get('n_pool', v.get('n', ''))))
    lines += ['', '```', json.dumps(R['classes'], indent=1), 'tie-break pending: %s' % R['tiebreak_pending'], '', 'drift (tag x batch: n, r1 VULN, r2 VULN):', json.dumps(R['drift'], indent=None), '```']
    open(os.path.join(OUT, 'SCORE.md'), 'w').write('\n'.join(lines) + '\n'); print('\n'.join(lines))


if __name__ == '__main__':
    main()
