#!/usr/bin/env python3
"""build_split_v9.py - v9 SPLIT BUILDER over the finalized labels of label_unified_v9.py (deterministic, streaming, python -I).

python3 -I build_split_v9.py --work <labeller work dir> --out <dataset dir> [--seed 9]

Steps (V9_REDTEAM_LABELS F2/F3/F4/F13/F15, N3/N6; task decisions):
  1. pass 1 over <work>/final/part_*.jsonl.gz -> compact per-row arrays (seq, content, class masks/weights, era, length) + per-content
     facts. Contents flagged LEAK (MUST/SHOULD/SEALED), sealed file norm hit, sealed POSITIVE function verbatim, or a specific
     (dataset frequency < 20, len >= 60) sealed NEGATIVE function verbatim are dropped (F2).
  2. group_id = union-find over contents of: near-dup cluster (redteam_labels neardup_groups.tsv.gz, J >= 0.9), template_id (BCCC
     injected templates, row level, and synthetic templates), contest/DAppSCAN family, synthetic host.
  3. split by iterative stratification over GROUPS (Sechidis et al. 2011, group label vectors = per-class row counts):
       eval-eligible groups (>= 1 row with an eval_allowed human positive) -> test / val / train (--eval-frac);
       other groups -> val / train (--other-frac). A group bigger than --max-eval-group-rows never goes to test (reported).
     held-out synthetic templates (train_allowed 0) -> split 'synthetic_heldout' (probe only, never train).
  4. test rows keep ONLY eval labels: eval_allowed human positives (J1-direct / J2) and N5 known negatives (N6); every other class
     entry is masked; rows without any eval entry are not written. A test row whose token sequence also occurs in train/val is
     dropped (leak by identical slice, e.g. library functions).
  5. per split, one row per token sequence (J5: labels were already OR-combined in finalize); dup_count kept.
  6. train/val: template cap (<= 200 positive rows per (template_id, class) at full weight, the rest x 0.1; F13) and the N3 negative
     cap (negative weight <= 4 x positive weight per class, stratified by pragma era x length bucket, hash-threshold sampling, so the
     negatives follow the positives' era/length mix: F1 / F15).
  7. outputs: <out>/{train,val,test,synthetic_heldout}.jsonl.gz, MANIFEST.json (md5s), COUNTS.json/.tsv (class x tier x split),
     LEAKAGE.json, SHORTCUT.json (pragma-era AUC per class, era tables, length AUC), SOLC_MASK.json.
"""
import sys, os, re, json, gzip, hashlib, argparse, time, array, collections as C
assert sys.flags.isolated, 'run with python3 -I'
sys.dont_write_bytecode = True
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
E = D + '/external_benchmarks'
RL = E + '/_runs/v9_all/redteam_labels'
VERSION = 'build_split_v9/1'
CL10 = ['IntegerOU', 'DoS', 'Reentrancy', 'CallToUnknown', 'DoSGas', 'UncheckedCall', 'TOD', 'Timestamp', 'UnusedReturn', 'AccessControl']
CI = {c: i for i, c in enumerate(CL10)}
GROUPS = ['SC01', 'SC05', 'SC06', 'SC08', 'SC10']
CLASS_TO_GROUP = {'AccessControl': 'SC01', 'TOD': 'SC01', 'Reentrancy': 'SC05', 'IntegerOU': 'SC08', 'DoS': 'SC10', 'DoSGas': 'SC10',
                  'UncheckedCall': 'SC06', 'UnusedReturn': 'SC06', 'CallToUnknown': 'SC06', 'Timestamp': None}
ERA_ORD = {'<0.4': 3, '0.4': 4, 'none': 4, 'other': 4, '0.5': 5, '0.6': 6, '0.7': 7, '0.8': 8, '>0.8': 9}
ERAS = ['<0.4', '0.4', 'none', 'other', '0.5', '0.6', '0.7', '0.8', '>0.8']
EI = {e: i for i, e in enumerate(ERAS)}
LEN_B = [64, 128, 256, 512]
COARSE = {'<0.4': 0, '0.4': 0, 'none': 0, 'other': 0, '0.5': 1, '0.6': 1, '0.7': 1, '0.8': 2, '>0.8': 2}   # N3 matching bins (old/mid/new)
EB = [COARSE[e] for e in ERAS]
SPLITS = ['train', 'val', 'test', 'synthetic_heldout']
SOLC_IDS = [4547, 4548, 4549, 4550, 4551, 4552, 4553]


def make_eval_ok(es):
    """D277: same allow-list as label_unified_v9.eval_eligible, read from LABEL_REPORT config (single source)."""
    def ok(tier, src):
        if tier in es['tiers']: return True
        src = src or ''; ds, _, sub = src.partition(':')
        if src.startswith('v8_gold:'): ds = 'v8_gold:' + sub.split(':')[0]
        if any(ds == d and tier == t for d, t in es['ds_tier']): return True
        return ds == 'cgt' and tier == 'dataset_author_manual' and sub.split(':')[0] in es['cgt_human_subs']
    return ok


def eval_src(tier, src):
    s = (src or '').split(':')
    return tier + ':' + (':'.join(s[:2]) if s[0] in ('cgt', 'salzano2025', 'v8_gold') else s[0])


def lenb(n):
    for i, b in enumerate(LEN_B):
        if n < b: return i
    return len(LEN_B)


def h01(*parts):
    return int.from_bytes(hashlib.sha1('|'.join(map(str, parts)).encode()).digest()[:8], 'big') / 2.0 ** 64


def md5f(p):
    h = hashlib.md5()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()


def jgz_read(path):
    with gzip.open(path, 'rt') as f:
        for l in f: yield json.loads(l)


def rss_mb():
    for l in open('/proc/self/status'):
        if l.startswith('VmRSS'): return int(l.split()[1]) // 1024
    return -1


class UF:
    def __init__(self, n): self.p = list(range(n))
    def f(self, x):
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]; x = self.p[x]
        return x
    def u(self, a, b):
        a, b = self.f(a), self.f(b)
        if a != b:
            if b < a: a, b = b, a
            self.p[b] = a


def iterative_stratification(items, fracs, names, seed):
    """items: {key: [count per label]} ; fracs: list of split fractions; returns {key: split name}. Sechidis et al. 2011, with
    count-valued labels (a group carries several positives) and deterministic tie-breaking (hash of key, then split order)."""
    L = len(next(iter(items.values()))) if items else 0
    tot = [sum(v[l] for v in items.values()) for l in range(L)]
    need = [[f * tot[l] for l in range(L)] for f in fracs]
    nsize = [f * sum(max(1, sum(v)) for v in items.values()) for f in fracs]
    rem = dict(items); out = {}
    order = lambda k: h01(seed, k)
    while rem:
        cnt = [sum(1 for v in rem.values() if v[l] > 0) for l in range(L)]
        cand = [l for l in range(L) if cnt[l] > 0]
        if not cand:
            for k in sorted(rem, key=order):                       # unlabelled groups: by remaining desired size
                s = max(range(len(fracs)), key=lambda j: (nsize[j], -j))
                out[k] = names[s]; nsize[s] -= max(1, sum(rem[k]))
            break
        l = min(cand, key=lambda x: (cnt[x], x))
        for k in sorted([k for k, v in rem.items() if v[l] > 0], key=order):
            v = rem.pop(k)
            s = max(range(len(fracs)), key=lambda j: (need[j][l], nsize[j], -j))
            out[k] = names[s]
            for q in range(L): need[s][q] -= v[q]
            nsize[s] -= max(1, sum(v))
    return out


def auc_from_hist(pos, neg):
    """AUC of an ordinal score from two histograms {value: count}: P(pos > neg) + 0.5 P(tie)."""
    P, N = sum(pos.values()), sum(neg.values())
    if not P or not N: return None
    keys = sorted(set(pos) | set(neg)); below = 0; s = 0.0
    for k in keys:
        s += pos.get(k, 0) * (below + 0.5 * neg.get(k, 0)); below += neg.get(k, 0)
    return round(s / (P * N), 4)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--work', required=True); ap.add_argument('--out', required=True)
    ap.add_argument('--seed', default='9')
    ap.add_argument('--eval-frac', default='0.35,0.15,0.50', help='test,val,train fractions of eval-eligible groups')
    ap.add_argument('--other-frac', default='0.05,0.95', help='val,train fractions of the other groups')
    ap.add_argument('--max-eval-group-rows', type=int, default=0, help='0 = 5%% of all rows')
    ap.add_argument('--neg-ratio', type=float, default=4.0)
    ap.add_argument('--strata', choices=['hier', 'coarse', 'era', 'era_len'], default='hier',
                    help='N3 matching strata. hier (default) = pragma minor, and positive weight of a minor without negatives is matched inside its '
                         'coarse bin old(<=0.4,none)/mid(0.5-0.7)/new(>=0.8); coarse = bins only; era = minor only; era_len = minor x length')
    ap.add_argument('--template-cap', type=int, default=200); ap.add_argument('--template-excess-w', type=float, default=0.1)
    ap.add_argument('--solc-mask-id', type=int, default=4, help='<mask>; -1 keeps raw ids (indices were already masked by the labeller)')
    a = ap.parse_args()
    t0 = time.time(); W = a.work; O = a.out; os.makedirs(O, exist_ok=True)
    parts = sorted(p for p in os.listdir(W + '/final') if p.startswith('part_') and p.endswith('.jsonl.gz'))
    lab = json.load(open(W + '/LABEL_REPORT.json'))
    eval_ok = make_eval_ok(lab['config']['eval_sources'])
    bad_eval = C.Counter()
    # ------------------------------------------------------------------ pass 1: compact arrays
    cidx = {}; cinfo = []
    SEQ = array.array('q'); CON = array.array('i'); POS = array.array('H'); NEG = array.array('H'); EVM = array.array('H'); ERA = array.array('B')
    NT = array.array('H'); WP = array.array('f'); WN = array.array('f'); TPL = array.array('i')
    tpl_ids = {}; tpl_list = []
    fnneg_freq = C.Counter()
    for p in parts:
        for r in jgz_read(W + '/final/' + p):
            s = r['content_sha256']
            if s not in cidx:
                cidx[s] = len(cinfo); ct = r['content']
                cinfo.append(dict(sha=s, family=ct.get('family'), synth=ct.get('synth'), leak=ct.get('leak'), sealed=ct.get('sealed') or {},
                                  src_kind=ct.get('src_kind'), kind=ct.get('kind'), tpls=set(), rows=0, evpos=[0] * 10, pos=[0] * 10))
                for h in set((ct.get('sealed') or {}).get('fn_neg') or []) | set((ct.get('sealed') or {}).get('fn_pos') or []): fnneg_freq[h] += 1
            ci = cidx[s]; inf = cinfo[ci]; inf['rows'] += 1
            pm = nm = em = 0; wp = [0.0] * 10; wn = [0.0] * 10
            for c, v in r['pos'].items():
                i = CI[c]; pm |= 1 << i; wp[i] = v['w']; inf['pos'][i] += 1
                if v['eval'] and eval_ok(v['tier'], v.get('src')): em |= 1 << i; inf['evpos'][i] += 1
                elif v['eval']: bad_eval['pos|%s|%s' % (v['tier'], v.get('src'))] += 1
            for c, v in r['neg'].items():
                i = CI[c]; nm |= 1 << i; wn[i] = v['w']
            t = r.get('template_id')
            if t is None and inf['synth']: t = 'syn:' + inf['synth']['template_id']
            if t is not None:
                inf['tpls'].add(t)
                if t not in tpl_ids: tpl_ids[t] = len(tpl_list); tpl_list.append(t)
            SEQ.append(int(r['seq'], 16) - (1 << 63)); CON.append(ci); POS.append(pm); NEG.append(nm); EVM.append(em)
            ERA.append(EI.get(r['pragma_era'], 1)); NT.append(min(65535, r['n_tokens'])); WP.extend(wp); WN.extend(wn)
            TPL.append(tpl_ids[t] if t is not None else -1)
    N = len(SEQ); print('pass1 rows %d contents %d rss %d MB (%.0fs)' % (N, len(cinfo), rss_mb(), time.time() - t0), flush=True)
    # eval negatives (N5) need their own mask: second light read of neg eval flags
    NEV = array.array('H', bytes(2 * N)); k = 0
    for p in parts:
        for r in jgz_read(W + '/final/' + p):
            m = 0
            for c, v in r['neg'].items():
                if v['eval']: m |= 1 << CI[c]
            NEV[k] = m; k += 1
    # ------------------------------------------------------------------ content drops (F2)
    # sealed POSITIVE / NEGATIVE function verbatim (len >= 60) counts only when it is specific: corpus frequency < 20 (redteam_labels feats over all 178k staged
    # contents, = leak.py rule), max'ed with the frequency inside this dataset (contents added after D256 are not in feats)
    import glob
    want = set(fnneg_freq); corpus_freq = C.Counter()
    for fp in sorted(glob.glob(RL + '/feats/feat_*.jsonl.gz')):
        for r in jgz_read(fp):
            for h in {f[3] for f in r['fns'] if f[4] >= 60} & want: corpus_freq[h] += 1
    for h in want: fnneg_freq[h] = max(fnneg_freq[h], corpus_freq[h])
    drop = C.Counter(); dropped = set()
    for i, inf in enumerate(cinfo):
        sd = inf['sealed']; why = None
        if inf['leak'] in ('MUST', 'SHOULD', 'SEALED'): why = 'leak_' + inf['leak']
        elif sd.get('file'): why = 'sealed_file_norm'
        elif any(fnneg_freq[h] < 20 for h in sd.get('fn_pos') or []): why = 'sealed_positive_fn_specific'
        elif any(fnneg_freq[h] < 20 for h in sd.get('fn_neg') or []): why = 'sealed_negative_fn_specific'
        if why: dropped.add(i); drop[why] += 1
    # ------------------------------------------------------------------ groups (F3)
    uf = UF(len(cinfo)); keyrep = {}
    def link(i, key):
        if key in keyrep: uf.u(i, keyrep[key])
        else: keyrep[key] = i
    nd = {}
    with gzip.open(RL + '/neardup_groups.tsv.gz', 'rt') as f:
        next(f)
        for l in f:
            s, g, _ = l.rstrip('\n').split('\t')
            if s in cidx: nd[s] = g
    for i, inf in enumerate(cinfo):
        link(i, 'c:' + inf['sha'])
        if inf['sha'] in nd: link(i, 'nd:' + nd[inf['sha']])
        if inf['family']: link(i, 'fam:' + inf['family'])
        if inf['synth']: link(i, 'c:' + inf['synth']['host'])
        for t in inf['tpls']: link(i, 'tpl:' + t)
    groots = C.defaultdict(list)
    for i in range(len(cinfo)): groots[uf.f(i)].append(i)
    gid = {}
    for r_, mem in groots.items():
        g = 'g_' + min(cinfo[i]['sha'] for i in mem)[:16]
        for i in mem: gid[i] = g
    # ------------------------------------------------------------------ split assignment
    max_rows = a.max_eval_group_rows or max(1, int(0.05 * N))
    ev_items, ot_items, forced = {}, {}, C.Counter()
    for r_, mem in sorted(groots.items(), key=lambda x: gid[x[1][0]]):
        mem = [i for i in mem if i not in dropped]
        if not mem: continue
        g = gid[mem[0]]
        ev = [sum(cinfo[i]['evpos'][c] for i in mem) for c in range(10)]
        po = [sum(cinfo[i]['pos'][c] for i in mem) for c in range(10)]
        rows = sum(cinfo[i]['rows'] for i in mem)
        if sum(ev) and rows <= max_rows: ev_items[g] = ev
        else:
            if sum(ev): forced['eval_group_too_big_to_test'] += 1; forced['eval_rows_in_forced_groups'] += sum(ev)
            ot_items[g] = po
    ef = [float(x) for x in a.eval_frac.split(',')]; of = [float(x) for x in a.other_frac.split(',')]
    gsplit = iterative_stratification(ev_items, ef, ['test', 'val', 'train'], a.seed)
    gsplit.update(iterative_stratification(ot_items, of, ['val', 'train'], a.seed + 'o'))
    CSPLIT = array.array('b', [-1] * len(cinfo))
    for i in range(len(cinfo)):
        if i in dropped: continue
        sname = gsplit[gid[i]]
        if cinfo[i]['synth'] and not cinfo[i]['synth'].get('train_allowed', 1): sname = 'synthetic_heldout'
        CSPLIT[i] = SPLITS.index(sname)
    print('groups %d (eval-eligible %d) rss %d MB' % (len(groots), len(ev_items), rss_mb()), flush=True)
    # ------------------------------------------------------------------ per-row split, dedup per split, test-vs-train sequence leak
    KEEP = array.array('b', bytes(N)); DUPN = C.Counter()
    seen = [dict() for _ in SPLITS]; trainval = set()
    for k in range(N):
        sp = CSPLIT[CON[k]]
        if sp < 0: continue
        if sp in (0, 1): trainval.add(SEQ[k])
    rowstat = C.Counter()
    for k in range(N):
        sp = CSPLIT[CON[k]]
        if sp < 0: rowstat['drop_content_leak_sealed'] += 1; continue
        if sp == 2:
            if not (EVM[k] or NEV[k]): rowstat['test_row_without_eval_label'] += 1; continue
            if SEQ[k] in trainval: rowstat['test_row_seq_in_trainval'] += 1; continue
        d = seen[sp]
        if SEQ[k] in d: DUPN[d[SEQ[k]]] += 1; rowstat['dup_seq_in_split:' + SPLITS[sp]] += 1; continue
        d[SEQ[k]] = k; KEEP[k] = 1
    del seen
    # ------------------------------------------------------------------ template cap (F13) and N3 negative cap (train / val)
    tplcnt = C.Counter(); TPLX = set()
    for k in range(N):
        if KEEP[k] and TPL[k] >= 0 and CSPLIT[CON[k]] in (0, 1):
            for c in range(10):
                if POS[k] >> c & 1:
                    tplcnt[(TPL[k], c)] += 1
                    if tplcnt[(TPL[k], c)] > a.template_cap: TPLX.add((k, c))
    strat = lambda e, n: (EB[e], 0) if a.strata == 'coarse' else (e, lenb(n) if a.strata == 'era_len' else 0)
    PW = C.defaultdict(float); NWS = C.defaultdict(float)          # (split, class, stratum) -> weight
    for k in range(N):
        sp = CSPLIT[CON[k]]
        if not KEEP[k] or sp not in (0, 1): continue
        st = strat(ERA[k], NT[k])
        for c in range(10):
            if POS[k] >> c & 1: PW[(sp, c, st)] += WP[10 * k + c] * (a.template_excess_w if (k, c) in TPLX else 1.0)
            elif NEG[k] >> c & 1: NWS[(sp, c, st)] += WN[10 * k + c]     # eval flags matter only in test: N5 rows are capped too
    # N3: per (split, class, era x length stratum) the negative weight is brought to neg_ratio x positive weight: subsample by hash
    # threshold where negatives are abundant (f <= 1), up-weight (row weight capped at 1.0) where they are scarce (f > 1).
    want = {key: a.neg_ratio * PW.get(key, 0.0) for key in NWS}
    if a.strata == 'hier':                                           # unmatched minor -> other minors of the same coarse bin, by their neg weight
        for (sp, c, st), pw in list(PW.items()):
            if NWS.get((sp, c, st), 0.0) > 0: continue
            sib = [(k_, nw) for k_, nw in NWS.items() if k_[0] == sp and k_[1] == c and EB[k_[2][0]] == EB[st[0]] and nw > 0]
            tot = sum(nw for _, nw in sib)
            for k_, nw in sib: want[k_] += a.neg_ratio * pw * nw / tot
    rate = {key: (want[key] / nw) if nw > 0 else 0.0 for key, nw in NWS.items()}
    unmatched = C.defaultdict(lambda: [0.0, 0.0])                   # (split, class) -> [pos weight in strata without negatives, total]
    for (sp, c, st), pw in PW.items():
        unmatched[(sp, c)][1] += pw
        if NWS.get((sp, c, st), 0.0) <= 0 and not (a.strata == 'hier' and any(
                k_[0] == sp and k_[1] == c and EB[k_[2][0]] == EB[st[0]] and nw > 0 for k_, nw in NWS.items())): unmatched[(sp, c)][0] += pw
    # ------------------------------------------------------------------ pass 2: write
    outs = {s: gzip.GzipFile(filename='', fileobj=open(O + '/%s.jsonl.gz.tmp' % s, 'wb'), mode='wb', mtime=0, compresslevel=6) for s in SPLITS}
    cnt = C.Counter(); era_tab = C.defaultdict(C.Counter); era_w = C.defaultdict(C.Counter); len_tab = C.defaultdict(C.Counter); era_pre = C.defaultdict(C.Counter)
    k = 0
    for p in parts:
        for r in jgz_read(W + '/final/' + p):
            kk = k; k += 1
            if not KEEP[kk]: continue
            ci = CON[kk]; sp = CSPLIT[ci]; sname = SPLITS[sp]; inf = cinfo[ci]
            y = [0] * 10; w = [0.0] * 10; ev = [0] * 10; tier = [''] * 10; join = [''] * 10; nreason = [''] * 10
            yw = [0] * 10; ww = [0.0] * 10; wtier = [''] * 10
            st = strat(ERA[kk], NT[kk])
            esrc = [''] * 10
            for c, v in r['pos'].items():
                i = CI[c]; y[i] = 1; w[i] = v['w']; ev[i] = int(bool(v['eval']) and eval_ok(v['tier'], v.get('src'))); tier[i] = v['tier']; join[i] = v.get('join', '')
                esrc[i] = eval_src(v['tier'], v.get('src'))
                if (kk, i) in TPLX: w[i] = round(w[i] * a.template_excess_w, 4); join[i] += '+template_cap'
            for c, v in r['neg'].items():
                i = CI[c]
                if y[i]: continue
                nreason[i] = v['reason']; tier[i] = 'neg:' + v['reason']; ev[i] = v['eval']; w[i] = v['w']
                if sp in (0, 1):
                    era_pre[(sname, i)]['neg', ERAS[ERA[kk]]] += 1
                    f = rate.get((sp, i, st), 0.0)
                    if f <= 1.0:
                        if h01(a.seed, r['row_id'], c) >= f: w[i] = 0.0; tier[i] = 'neg_capped:' + v['reason']
                    else:
                        w[i] = round(min(1.0, w[i] * f), 4)
            for c, v in r['weak'].items():
                i = CI[c]; yw[i] = 1; ww[i] = v['w']; wtier[i] = v['tier']
            slip = r.get('tod_slippage', 0.0)
            if sname == 'test':                                         # N6: only eval labels in test
                for i in range(10):
                    if not ev[i]: y[i] = 0; w[i] = 0.0; tier[i] = ''; join[i] = ''; nreason[i] = ''
                yw = [0] * 10; ww = [0.0] * 10; wtier = [''] * 10; slip = 0.0
                if not any(ev): cnt['test_row_empty_after_mask'] += 1; continue
            og = [0] * 5; om = [0] * 5
            for gi, g in enumerate(GROUPS):
                mem = [CI[c] for c, gg in CLASS_TO_GROUP.items() if gg == g]
                if any(y[i] and w[i] > 0 for i in mem): og[gi] = 1; om[gi] = 1
                elif all(w[i] > 0 and not y[i] for i in mem): om[gi] = 1
            for i in range(10):
                if y[i] and w[i] > 0:
                    cnt[(sname, CL10[i], 'pos', tier[i])] += 1; era_tab[(sname, i)]['pos', ERAS[ERA[kk]]] += 1; len_tab[(sname, i)]['pos', NT[kk] // 32] += 1
                    era_w[(sname, i)]['pos', ERAS[ERA[kk]]] += w[i]
                elif w[i] > 0:
                    cnt[(sname, CL10[i], 'neg', nreason[i])] += 1; era_tab[(sname, i)]['neg', ERAS[ERA[kk]]] += 1; len_tab[(sname, i)]['neg', NT[kk] // 32] += 1
                    era_w[(sname, i)]['neg', ERAS[ERA[kk]]] += w[i]
                if y[i] and w[i] > 0 and ev[i]: cnt[(sname, CL10[i], 'eval_pos', esrc[i])] += 1
                if not y[i] and w[i] > 0 and ev[i]: cnt[(sname, CL10[i], 'eval_neg', nreason[i])] += 1
                if yw[i]: cnt[(sname, CL10[i], 'weak', wtier[i])] += 1
                if y[i] and sp in (0, 1): era_pre[(sname, i)]['pos', ERAS[ERA[kk]]] += 1
            if slip: cnt[(sname, 'TOD', 'tod_slippage', 'tod_slippage')] += 1
            cnt[(sname, '*', 'rows', '*')] += 1
            idx = r['indices']
            if a.solc_mask_id >= 0: idx = [a.solc_mask_id if i in SOLC_IDS else i for i in idx]
            o = dict(row_id=r['row_id'], content_sha256=r['content_sha256'], file_name=r['file_name'], chunk=r.get('chunk'), split=sname,
                     group_id=gid[ci], indices=idx, token_lines=r['token_lines'], edges=r['edges'], line_order=r['line_order'],
                     slice_lines=r['slice_lines'], n_tokens=r['n_tokens'], solc_masked=r['solc_masked'],
                     anchor=dict(line=r['anchor_line'], vuln_type=r['anchor_vuln_type'], cls=r['anchor_class'], pattern_id=r['anchor_pattern_id'],
                                 tier=r['anchor_tier']),
                     slice_method=r['slice_method'], tokenization_source=r['tokenization_source'], fn=r['fn'],
                     y=y, w=w, eval=ev, tier=tier, join=join, y_weak=yw, w_weak=ww, weak_tier=wtier, tod_slippage=slip,
                     owasp_y=og, owasp_mask=om, prov=r['prov'] if sname != 'test' else {c: v for c, v in r['prov'].items() if c in CI and ev[CI[c]]},
                     pragma_era=r['pragma_era'], ast_mode=r['ast_mode'], solc_version=r['solc_version'], template_id=r['template_id'],
                     src_kind=inf['src_kind'], family=inf['family'], dup_count=1 + DUPN.get(kk, 0))
            outs[sname].write((json.dumps(o, sort_keys=True, separators=(',', ':')) + '\n').encode())
    for s, g in outs.items():
        fo = g.fileobj; g.close(); fo.close(); os.replace(O + '/%s.jsonl.gz.tmp' % s, O + '/%s.jsonl.gz' % s)
    # ------------------------------------------------------------------ reports
    split_groups = C.defaultdict(set); split_contents = C.defaultdict(set); split_seqs = C.defaultdict(set); split_nd = C.defaultdict(set)
    for kk in range(N):
        if not KEEP[kk]: continue
        ci = CON[kk]; s = SPLITS[CSPLIT[ci]]
        split_groups[s].add(gid[ci]); split_contents[s].add(ci); split_seqs[s].add(SEQ[kk])
        if cinfo[ci]['sha'] in nd: split_nd[s].add(nd[cinfo[ci]['sha']])
    def ov(d, a_, b_): return len(d[a_] & d[b_])
    sealed_in = C.Counter()
    for ci in set().union(*split_contents.values()) if split_contents else set():
        sd = cinfo[ci]['sealed']
        if sd.get('file'): sealed_in['file_norm'] += 1
        if any(fnneg_freq[h] < 20 for h in sd.get('fn_pos') or []): sealed_in['fn_pos_specific'] += 1
        elif sd.get('fn_pos'): sealed_in['fn_pos_common(freq>=20,kept)'] += 1
        if cinfo[ci]['leak']: sealed_in['leak_' + cinfo[ci]['leak']] += 1
        if sd.get('fn_neg'): sealed_in['fn_neg_common(freq>=20,kept)'] += 1
    leak = {'contents_dropped': dict(drop), 'eval_flags_rejected_by_allow_list': dict(bad_eval),
            'eval_sources_allow_list': lab['config']['eval_sources'], 'row_filters': dict(rowstat), 'forced': dict(forced),
            'overlap_test_train': {'groups': ov(split_groups, 'test', 'train'), 'contents': ov(split_contents, 'test', 'train'),
                                   'token_seqs': ov(split_seqs, 'test', 'train'), 'neardup_clusters': ov(split_nd, 'test', 'train')},
            'overlap_test_val': {'groups': ov(split_groups, 'test', 'val'), 'contents': ov(split_contents, 'test', 'val'),
                                 'token_seqs': ov(split_seqs, 'test', 'val'), 'neardup_clusters': ov(split_nd, 'test', 'val')},
            'overlap_val_train': {'groups': ov(split_groups, 'val', 'train'), 'contents': ov(split_contents, 'val', 'train'),
                                  'neardup_clusters': ov(split_nd, 'val', 'train')},
            'sealed_hits_in_output': dict(sealed_in),
            'groups_per_split': {s: len(v) for s, v in split_groups.items()}, 'contents_per_split': {s: len(v) for s, v in split_contents.items()}}
    json.dump(leak, open(O + '/LEAKAGE.json', 'w'), indent=1, sort_keys=True)
    sc = {}
    for (sname, i), tab in sorted(era_tab.items()):
        pos = C.Counter({ERA_ORD[e]: n for (k_, e), n in tab.items() if k_ == 'pos'}); neg = C.Counter({ERA_ORD[e]: n for (k_, e), n in tab.items() if k_ == 'neg'})
        tp = era_pre.get((sname, i), C.Counter())
        pos0 = C.Counter({ERA_ORD[e]: n for (k_, e), n in tp.items() if k_ == 'pos'}); neg0 = C.Counter({ERA_ORD[e]: n for (k_, e), n in tp.items() if k_ == 'neg'})
        lt = len_tab.get((sname, i), C.Counter())
        lp = C.Counter({b: n for (k_, b), n in lt.items() if k_ == 'pos'}); ln_ = C.Counter({b: n for (k_, b), n in lt.items() if k_ == 'neg'})
        tw = era_w.get((sname, i), C.Counter())
        posw = C.Counter({ERA_ORD[e]: n for (k_, e), n in tw.items() if k_ == 'pos'}); negw = C.Counter({ERA_ORD[e]: n for (k_, e), n in tw.items() if k_ == 'neg'})
        au, auw = auc_from_hist(pos, neg), auc_from_hist(posw, negw)
        sc['%s|%s' % (sname, CL10[i])] = dict(
            pragma_auc=au, pragma_auc_weighted=auw,
            pos_weight_share_in_strata_without_negatives=(lambda u: round(u[0] / u[1], 4) if u[1] else None)(unmatched.get((SPLITS.index(sname), i), [0, 0])),
            pragma_shortcut=None if auw is None else round(max(auw, 1 - auw), 4), pragma_target_le_0_7=None if auw is None else max(auw, 1 - auw) <= 0.7, pragma_auc_before_neg_cap=auc_from_hist(pos0, neg0), length_auc=auc_from_hist(lp, ln_),
            era_pos={e: n for (k_, e), n in sorted(tab.items()) if k_ == 'pos'}, era_neg={e: n for (k_, e), n in sorted(tab.items()) if k_ == 'neg'},
            era_neg_before_cap={e: n for (k_, e), n in sorted(tp.items()) if k_ == 'neg'})
    json.dump(sc, open(O + '/SHORTCUT.json', 'w'), indent=1, sort_keys=True)
    rows = sorted(cnt.items(), key=lambda x: tuple(map(str, x[0])))
    json.dump({'|'.join(k): v for k, v in rows}, open(O + '/COUNTS.json', 'w'), indent=1, sort_keys=True)
    with open(O + '/COUNTS.tsv', 'w') as f:
        f.write('split\tclass\tkind\ttier\trows\n')
        for k_, v in rows: f.write('\t'.join(map(str, k_)) + '\t%d\n' % v)
    json.dump({'solc_token_ids': SOLC_IDS, 'tokens': ['<SOLC_LT_0_4>', '<SOLC_0_4>', '<SOLC_0_5>', '<SOLC_0_6>', '<SOLC_0_7>', '<SOLC_0_8>', '<SOLC_UNK>'],
               'replaced_by': a.solc_mask_id, 'note': 'D271: the <SOLC_*> tokens encode the compiler version (pragma-era shortcut); they are '
               'replaced by <mask> (id 4) in `indices`; `solc_masked` counts them per row. With --solc-mask-id -1 keep and mask at train time.'},
              open(O + '/SOLC_MASK.json', 'w'), indent=1)
    man = {'version': VERSION, 'script_md5': md5f(os.path.abspath(__file__)), 'labeller_report_md5': md5f(W + '/LABEL_REPORT.json'),
           'labeller_script_md5': lab.get('script_md5'), 'labeller_inputs_md5': lab.get('inputs_md5'),
           'neardup_groups_md5': md5f(RL + '/neardup_groups.tsv.gz'), 'final_parts': {p: md5f(W + '/final/' + p) for p in parts},
           'args': vars(a), 'classes': CL10, 'owasp_groups': GROUPS, 'class_to_group': CLASS_TO_GROUP, 'eras': ERAS,
           'outputs': {f: md5f(O + '/' + f) for f in sorted(os.listdir(O)) if f.endswith(('.jsonl.gz', '.json', '.tsv')) and f != 'MANIFEST.json'},
           'row_schema': {'y/w/eval/tier/join': 'per class in `classes` order; w=0 = unlabelled/masked; y=1 primary positive, y=0 & w>0 negative',
                          'y_weak/w_weak/weak_tier': 'weak column (never eval)', 'tod_slippage': 'D266 weak column weight',
                          'owasp_y/owasp_mask': 'per OWASP group; Timestamp has no group', 'eval': '1 = eval_allowed label (test uses only these)'},
           'elapsed_s': round(time.time() - t0, 1), 'rss_mb_end': rss_mb()}
    json.dump(man, open(O + '/MANIFEST.json', 'w'), indent=1, sort_keys=True)
    print(json.dumps(leak['overlap_test_train']), json.dumps(leak['contents_per_split']), 'rss %d MB' % rss_mb())


if __name__ == '__main__':
    main()
