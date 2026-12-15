"""build_kit.py - human gold sampler (2026-12-11). Two blind human raters; no rule ids, no sources, no agent verdicts are shown.

Per class, a DEV set and a HOLD set, each stratified (default 60 = 25 positives / 15 rule-hit OtherLogic / 10 rule-silent OtherLogic /
10 neg_after_fix-or-neg_verified of the class; a short stratum is filled from the others and the shortfall is recorded):
  positives            dataset positives of the class (what the labels claim)
  rule_hit_otherlogic  "hard negatives" on which a rule of the class fires  → measures negative contamination
  rule_silent_other    hard negatives on which no rule of the class fires   → measures what the rules miss
  neg_fix              neg_after_fix / neg_verified rows of the class        → measures the fixed-side negatives
RULE SAMPLES (--rule-samples R1,R2,..): for each candidate rule, a UNIFORM random sample of the functions it fires on (any dataset label),
  50 dev + 20 hold by default, stratum 'rule_sample:<R>' (its class = the rule's class). This is the unbiased estimate of the rule's precision
  that PREREG_label_grade_v1 gates on; the label-stratified sets above over-represent positives and are secondary.
HOLD = family folds 3-4 AND family never dumped by any rule ledger or blind audit (ledgers and blind audits dumped dev rows only).
Caveat recorded in MANIFEST: the agent relabels (relabel_*_v1) read every positive of TOD / AC / IntegerOU / Timestamp in all folds;
the raters never see those verdicts.
Outputs (pick_by_class/human_gold_v1/):
  DEFINITIONS.md, items_rater1.md, items_rater2.md (same items, different order), answers_rater1.tsv / answers_rater2.tsv (blank sheets),
  MANIFEST.json, KEY_local_do_not_share.tsv (item → row id, class, stratum, split; gitignored, never pushed)
  python3 -I pick_by_class/human_gold_v1/build_kit.py [--per 60] [--classes IntegerOU,Timestamp,UnusedReturn,AccessControl,TOD,Reentrancy,DoS,BadRandomness]
"""
import os, re, sys, json, gzip, glob, random, pickle, hashlib, argparse, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, D + '/pick_by_class/unified_v1')
import features as FE
import train_label_model as TL

DEF = {
 'IntegerOU': 'SWC-101. VULNERABLE if an arithmetic operation can overflow/underflow and WRAP (Solidity < 0.8 without SafeMath on that operation, or inside `unchecked`, or an explicit narrowing cast / assembly arithmetic) with operands a user can influence, and the wrapped value matters (balances, amounts, bounds, allocations, timing). NOT: guarded by a preceding require/if, SafeMath, constants/trusted-only operands, ≥0.8 checked arithmetic outside unchecked (a revert is not a wrap).',
 'Timestamp': 'SWC-116. VULNERABLE if block.timestamp / now gates an outcome by exact ==/!= (not a "last update == now → skip" guard), or on a window ≲15 minutes where a block producer\'s few-second influence changes who wins or gets paid. Timestamp used as RANDOMNESS also counts here. NOT: deadlines, sale windows, vesting, lock-ups, cooldowns in hours/days, timestamps only recorded.',
 'BadRandomness': 'SWC-120. VULNERABLE if blockhash / block.number / block.difficulty / prevrandao / block.timestamp (or a hash of them) is used as a source of randomness that decides an outcome (winner, payout, draw, NFT traits). NOT: used only as an id/nonce, or only for deadlines.',
 'UnusedReturn': 'SWC-104 / CWE-252. VULNERABLE if the boolean return of an ERC20 transfer/transferFrom (raw, not SafeERC20), of address.send, or of a low-level call is ignored and the function goes on (e.g. updates accounting) as if it succeeded. NOT: SafeERC20, require(...) around it, the result captured and checked, calls whose failure reverts anyway.',
 'AccessControl': 'OWASP SC01 / SWC-105/106/115/124. VULNERABLE if an actor who should not be allowed can perform a privileged action through THIS function because an authorization check is missing, wrong (inverted, tx.origin, wrong variable, one path unchecked) or bypassable; includes unprotected initializers, acting on another user\'s assets without ownership/approval checks, callbacks that do not verify the caller, replayable signatures. NOT: functions that only affect the caller\'s own assets, permissionless-by-design actions, "the admin could rug" (centralization).',
 'TOD': 'SWC-114. VULNERABLE if the outcome of THIS function for its caller or another user depends on transaction order in a way an attacker can exploit by placing a transaction before/after/around a pending one: displacement (first-come claims, bids, answers), sandwich (swap/deposit/mint/redeem with no or a too-weak user bound: missing/zero minOut, missing deadline, bound computed on-chain from manipulable state), races (approve race, front-running a price or parameter change). NOT: accounting/logic bugs, access control, reentrancy.',
 'Reentrancy': 'SWC-107. VULNERABLE if the function makes an external call that can hand control to an attacker (ETH call to an untrusted address, token transfer with hooks ERC777/721/1155, call into a user-supplied contract) and state the attacker can exploit is updated after the call or read stale by a re-entered function, with no effective lock. NOT: calls only to fixed trusted contracts, transfer/send with 2300 gas, functions with an effective nonReentrant.',
 'DoS': 'SWC-113/128. VULNERABLE if an attacker or ordinary user can make this function (or one depending on the state it writes) unusable for others for a long time: unbounded loops over user-growable collections, a revert in a loop on a send to an attacker-controlled recipient, strict equality on a balance anyone can change, an attacker-triggerable revert, gas griefing. NOT: admin-only growth with no realistic abuse, reverts that only hurt the caller.'}
# 2026-12-15, written before PREREG_label_grade_v5 was frozen; source: the strict CTU definition agreed with the formal session
# 2026-12-02 (spec §31, memory ctu-strict-definition).
DEF['CallToUnknown'] = ('SWC-112 / arbitrary external call. VULNERABLE if an untrusted caller controls the TARGET address or the CALLDATA '
                        '(selector or arguments) of an external call or delegatecall made by THIS function on a path reachable without a '
                        'gate, so the attacker can make the contract call arbitrary code or arbitrary functions with the contract\'s '
                        'authority (its token approvals, balances, ETH, or its storage via delegatecall). NOT: calls to fixed, trusted or '
                        'owner-set targets (proxy forwarding), callbacks that can only harm the caller, unchecked payers or receivers, '
                        'gated or privileged functions, constructors.')
CLS_DEFAULT = ['IntegerOU', 'Timestamp', 'UnusedReturn', 'AccessControl', 'TOD', 'Reentrancy', 'DoS', 'BadRandomness']


def inspected_families(rows_by_id):
    """families of every row that a ledger, a dump or a blind audit printed for development (dev rows only so far)."""
    fams = set()
    for p in glob.glob(D + '/pick_by_class/rules_v10/ledger/**/*.md', recursive=True) + glob.glob(D + '/pick_by_class/rules_v10/v10_*/cases_*.md'):
        for rid in re.findall(r'^### (pk1_\d+)', open(p, errors='replace').read(), re.M):
            if rid in rows_by_id: fams.add(rows_by_id[rid]['family'])
    for p in glob.glob(D + '/pick_by_class/rules_v10/blind_audit_v*/KEY_do_not_show_auditor.tsv'):
        for l in open(p).read().split('\n')[1:]:
            f = l.split('\t')
            if len(f) > 1 and f[1] in rows_by_id: fams.add(rows_by_id[f[1]]['family'])
    return fams


def main():
    global H
    ap = argparse.ArgumentParser(); ap.add_argument('--per', type=int, default=60); ap.add_argument('--classes', default=','.join(CLS_DEFAULT))
    ap.add_argument('--seed', type=int, default=20261211)
    ap.add_argument('--rule-samples', default='INT_011,RET_V10_ERC20,TIME_V10_ENTROPY,TOD_DEFI_NODEADLINE')
    ap.add_argument('--rule-dev', type=int, default=50); ap.add_argument('--rule-hold', type=int, default=20)
    ap.add_argument('--exclude-keys', default='', help='comma-separated KEY tsv files of earlier kits: their row ids are never sampled again')
    ap.add_argument('--out-dir', default=H); ap.add_argument('--tag', default='v10_pc12')
    ap.add_argument('--inject', default='', help='comma-separated TSV files (row_id, rule, class, ...): pseudo-rules such as unified_v1/out/agree_<R>.tsv, sampled like rules')
    a = ap.parse_args()
    H = a.out_dir; os.makedirs(H, exist_ok=True)
    seen = set()
    for kp in [x for x in a.exclude_keys.split(',') if x]:
        for l in open(kp).read().split('\n')[1:]:
            f_ = l.split('\t')
            if len(f_) > 1: seen.add(f_[1])
    os.chdir(D)
    X = set()
    for p in FE.EXCL: X |= {l.split('\t')[0] for l in open(p) if l.strip()}
    raw = {r['id']: r for r in map(json.loads, gzip.open('pick_by_class/expand_v1/trainset_v1.jsonl.gz', 'rt')) if r['id'] not in X}
    feats = {r['id']: r for r in pickle.load(open(D + '/pick_by_class/unified_v1/out/features_%s.pkl' % a.tag, 'rb'))}
    cmap = TL.rule_class_map(a.tag)
    for ip in [x for x in a.inject.split(',') if x]:            # pseudo-rules (family agreement, 2026-12-13)
        for l in open(ip).read().split('\n')[1:]:
            q = l.split('\t')
            if len(q) >= 3 and q[0] in feats:
                feats[q[0]]['feats'] = set(feats[q[0]]['feats']) | {'R:' + q[1]}; cmap['R:' + q[1]] = q[2]
    rand = {l.split('\t')[0] for l in open('pick_by_class/relabel_rand_v1/relabel_rand_v1.tsv').read().split('\n')[1:] if l}
    insp = inspected_families(raw)
    U2R = collections.defaultdict(set)
    for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'):
        u = json.loads(l)
        for lb in (u.get('labels') or []) + (u.get('context_of') or []): U2R[u['file_sha']].add(lb['row_id'])
    R2F = {rid: f for f, rs in U2R.items() for rid in rs}
    files = {}
    for l in gzip.open('pick_by_class/slices_v1/_work/files.jsonl.gz', 'rt'):
        o = json.loads(l)
        m = re.search(r'pragma\s+solidity[^;]*;', o['text']); files[o['sha']] = m.group(0) if m else '(no pragma line in the file)'
    rng = random.Random(a.seed); items = []; manifest = {'per_set': a.per, 'seed': a.seed, 'classes': {}}
    quota = [('positives', 25), ('rule_hit_otherlogic', 15), ('rule_silent_other', 10), ('neg_fix', 10)]
    scale = a.per / 60.0
    for c in [x for x in a.classes.split(',') if x]:
        pools = collections.defaultdict(lambda: collections.defaultdict(list))
        for rid, r in raw.items():
            f = feats.get(rid)
            if not f or not f['ok'] or not r.get('code'): continue
            split = f['split']
            if split == 'hold' and r.get('family') in insp: continue        # hold gold: never-inspected families only
            if rid in seen: continue
            cl = FE.NORM.get(r['cls'], r['cls'])
            if c == 'BadRandomness': is_pos = rid in rand and r['role'] == 'pos'
            else: is_pos = r['role'] == 'pos' and cl == c and not (c == 'Timestamp' and rid in rand)
            if is_pos: s = 'positives'
            elif r['cls'] == 'OtherLogic':
                s = 'rule_hit_otherlogic' if any(cmap.get(x) == c for x in f['feats']) else 'rule_silent_other'
            elif cl == c and r['role'] in ('neg_after_fix', 'neg_verified'): s = 'neg_fix'
            else: continue
            pools[split][s].append(rid)
        manifest['classes'][c] = {}
        for split in ('dev', 'hold'):
            got, short = {}, 0
            for s, q in quota:
                q = int(round(q * scale)); L = sorted(pools[split][s]); rng.shuffle(L); got[s] = L[:q]; short += max(0, q - len(L))
            for s, _ in quota:                                       # fill a shortfall from the other strata
                if short <= 0: break
                rest = [x for x in sorted(pools[split][s]) if x not in got[s]]; rng.shuffle(rest)
                take = rest[:short]; got[s] += take; short -= len(take)
            manifest['classes'][c][split] = {s: dict(selected=len(got[s]), pool=len(pools[split][s])) for s, _ in quota}
            for s, L in got.items():
                for rid in L: items.append(dict(rid=rid, cls=c, stratum=s, split=split))
    taken = {(it['rid'], it['cls']) for it in items}
    for rule in [x for x in a.rule_samples.split(',') if x]:
        c = cmap.get('R:' + rule)
        if c is None or c not in DEF: continue
        manifest.setdefault('rule_samples', {})[rule] = {}
        for split, q in (('dev', a.rule_dev), ('hold', a.rule_hold)):
            pool = sorted(rid for rid, r in raw.items() if feats.get(rid) and feats[rid]['ok'] and feats[rid]['split'] == split and r.get('code')
                          and 'R:' + rule in feats[rid]['feats'] and (rid, c) not in taken and rid not in seen
                          and not (split == 'hold' and r.get('family') in insp))
            rng.shuffle(pool); pick = pool[:q]
            manifest['rule_samples'][rule][split] = dict(selected=len(pick), pool=len(pool))
            for rid in pick: items.append(dict(rid=rid, cls=c, stratum='rule_sample:' + rule, split=split)); taken.add((rid, c))
    rng.shuffle(items)
    for i, it in enumerate(items, 1): it['item'] = 'G%04d' % i
    def block(it):
        r = raw[it['rid']]
        code = re.sub(r'//[^\n]*(?:vuln|bug|attack|exploit|fix|@audit|overflow|underflow|reentr|front.?run|gameable|hack)[^\n]*', '//', r['code'], flags=re.I)
        code = re.sub(r'/\*.*?\*/', '/* */', code, flags=re.S)
        return '## %s · class under question: %s · file pragma: %s\n```solidity\n%s\n```\n' % (it['item'], it['cls'], files.get(R2F.get(it['rid']), '(unknown)'), code[:6000])
    for rater, seed in (('rater1', 1), ('rater2', 2)):
        order = sorted(items, key=lambda it: hashlib.md5(('%d%s' % (seed, it['item'])).encode()).hexdigest())
        open(os.path.join(H, 'items_%s.md' % rater), 'w').write('# Human gold v1 — %s\nRead DEFINITIONS.md first. Judge each function only for the class named in its header.\n\n' % rater
                                                              + '\n'.join(block(it) for it in order))
        with open(os.path.join(H, 'answers_%s.tsv' % rater), 'w') as fo:
            fo.write('item\tverdict(VULN/SAFE/UNSURE)\tconfidence(high/medium/low)\tnote\n')
            for it in order: fo.write('%s\t\t\t\n' % it['item'])
    with open(os.path.join(H, 'KEY_local_do_not_share.tsv'), 'w') as fo:
        fo.write('item\trow_id\tclass\tstratum\tsplit\tsource\tfamily\n')
        for it in items:
            r = raw[it['rid']]; fo.write('%s\t%s\t%s\t%s\t%s\t%s\t%s\n' % (it['item'], it['rid'], it['cls'], it['stratum'], it['split'], r['source'], r.get('family')))
    L = ['# Definitions for the human gold (read before rating)', '',
         'For each item: decide whether THIS function contains a vulnerability of THE CLASS NAMED in its header. Judge from the code shown;',
         'if the verdict depends on code that is not shown, answer UNSURE and say what is missing in the note. Do not look anything up in the',
         'project, the dataset or any tool output. Write VULN, SAFE or UNSURE, a confidence, and an optional short note.', '']
    for c in sorted({it['cls'] for it in items}): L += ['## ' + c, DEF[c], '']
    open(os.path.join(H, 'DEFINITIONS.md'), 'w').write('\n'.join(L))
    manifest.update(items=len(items), hold_rule='family folds 3-4 and family not in any ledger/blind-audit dump',
                    inspected_families_excluded_from_hold=len(insp),
                    caveat='agent relabels (relabel_*_v1) read every positive of TOD/AC/IntegerOU/Timestamp in all folds; raters never see them',
                    shown_to_raters='code (comments with hint words blanked), class name + definition, file pragma; NOT rule ids, source, labels, agent verdicts')
    json.dump(manifest, open(os.path.join(H, 'MANIFEST.json'), 'w'), indent=1)
    gi = os.path.join(D, '.gitignore'); g = open(gi).read() if os.path.exists(gi) else ''
    if 'KEY_local_do_not_share' not in g: open(gi, 'a').write('\n# human gold answer key: local only\npick_by_class/human_gold_v1/KEY_local_do_not_share.tsv\n')
    print('items', len(items)); print(json.dumps(manifest['classes'], indent=0)[:3000])


if __name__ == '__main__':
    main()
