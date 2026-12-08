"""neg_audit.py sample|score - measure how contaminated the OtherLogic negative pool is, and correct rule precision for it.

The blocker behind every weak-class precision number in rules_v10/RULES_*.md. Those numbers count a rule firing inside an OtherLogic row
as a false positive, because PLAN_DATASET.md:43 declares OtherLogic ("audit findings outside CL10") a hard negative for all nine heads.
Nothing verified that. An audit whose headline finding was "incorrect reward accounting" says nothing about whether the same function also
pushes a payment that reverts, or has an unguarded setter. If a fraction u of the OtherLogic rows that a rule fires on do carry the
mechanism, then

  precision_true  =  TP / (TP + FP * (1 - u))          and     lift_true = lift_measured / (1 - u + u * ...)

and with FP ~= 180 and TP ~= 23 (DoS PUSH_OTHER on dev), u = 0.5 moves precision from 0.11 to 0.20, u = 0.9 moves it to 0.56. No rule
change discriminates between those worlds; only reading the code does. Until u is measured per rule family, the precision column is
uninterpretable and so is any decision to promote or drop a rule.

Design. The sample is blind and contains controls: half the rows are ones the rule fired on, half are OtherLogic rows of the same class
pool that it did NOT fire on, shuffled under a fixed seed. The reviewer sees only the function code and one question, phrased as the class
definition, with no rule id, no pattern name and no indication of which half a row came from. Scoring then gives both numbers that matter:

  u_fired     = P(mechanism present | rule fired)       -> the precision correction for this rule
  u_notfired  = P(mechanism present | rule did not fire) -> the contamination of the negative pool itself, i.e. how wrong
                                                            "OtherLogic = hard negative for every head" is as a training label

u_notfired is the more consequential of the two: it is a direct estimate of label noise on 2,179 rows carrying weight 0.5 in the trainset.

Usage
  python3 -I pick_by_class/rules_v11/neg_audit.py sample <tag> <class> <pid_regex> [--n 60] [--seed 0] [--out-tag name]
      writes pick_by_class/rules_v11/<tag>/audit_<name>_review.md   (give this to the reviewer; no answers in it)
             pick_by_class/rules_v11/<tag>/audit_<name>_key.tsv     (do not open before reviewing)
  python3 -I pick_by_class/rules_v11/neg_audit.py score <tag> <name> <answers.tsv>
      answers.tsv: "<case_no>\t<YES|NO|UNSURE>" per line, as filled in by the reviewer.

Two independent reviewers plus a third for disagreements, as in RULES_WEAK_LABELS_99_PLAN section 6.3; UNSURE is never read as NO.
"""
import sys, os, re, json, random, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common_v11 as C

QUESTION = {
 'DoS': 'Can an outside party make this function, or the shared process it advances, permanently fail or stall for other users\n'
        '  (for example: a payment that reverts on failure sent to an address someone else controls, or a loop over a collection\n'
        '  that anyone can grow)? Judge the mechanism only, not whether an audit reported it.',
 'DoSGas': 'Can the gas this function needs be pushed past the block limit by an outside party (a loop bound that grows with\n'
           '  storage anyone can add to, with no cap and no pagination)?',
 'Reentrancy': 'Does this function hand control to a contract an attacker could control (low-level call with value, a token or NFT\n'
               '  receiver hook, a call to an address taken from a parameter or mutable storage) while state that was read before the\n'
               '  call, or that the call depends on, is still stale, with no effective lock?',
 'AccessControl': 'Can any caller reach a privileged effect here (changing owner/roles, minting, upgrading, delegatecall, moving funds\n'
                  '  or another account\'s assets) without a check on msg.sender that holds on every path?',
 'TOD': 'Can the result of this function for one caller be changed by another transaction ordered before it (a term, price, allowance\n'
        '  or reward this function reads, which another externally callable function writes)?',
 'IntegerOU': 'Can an arithmetic operation here wrap or truncate with attacker-reachable values, with the result then used for a state\n'
              '  write, a transfer, a mint or an index (compiler before 0.8, an unchecked block, or a narrowing cast)?',
 'Timestamp': 'Does a block value (timestamp, number, difficulty, blockhash) decide a payout, a winner, an amount or a permission here,\n'
              '  rather than only being recorded?',
 'UnusedReturn': 'Is the success flag or the returned value of a call dropped here (a low-level call whose bool is never checked, or an\n'
                 '  ERC20 transfer/approve whose bool return is ignored), with no later check on it?',
 'CallToUnknown': 'Does a delegatecall/callcode, or a call whose target and data both come from caller input, let a caller direct this\n'
                  '  contract at code of their choosing?',
}


def rowset(tag, cls, rx, only_split='all', split_by='group'):
    rows, R2F, F = C.load_rows(), C.row_to_file(), C.load_findings(tag)
    fired, notfired = [], []
    for r in rows:
        if r['cls'] != 'OtherLogic' or not r.get('ls'):
            continue
        if only_split != 'all' and C.split_of(r, split_by) != only_split:
            continue
        o = F.get(R2F.get(r['id']))
        if not o or o['fail']:
            continue
        ls, le = int(r['ls']), int(r['le'])
        hit = [x for x in o['findings'] if ls <= x['line'] <= le and x['cls'] == cls and rx.search(str(x['pid']))]
        (fired if hit else notfired).append((r, [x['pid'] for x in hit]))
    return fired, notfired


ap = argparse.ArgumentParser()
sub = ap.add_subparsers(dest='cmd', required=True)
s1 = sub.add_parser('sample'); s1.add_argument('tag'); s1.add_argument('cls'); s1.add_argument('pid_regex')
s1.add_argument('--n', type=int, default=60); s1.add_argument('--seed', type=int, default=0); s1.add_argument('--out-tag', default=None)
s1.add_argument('--split', default='all', choices=['all', 'dev', 'hold'], help='restrict the pool to one split (default: both)')
s1.add_argument('--split-by', default='group', choices=['family', 'group'])
s2 = sub.add_parser('score'); s2.add_argument('tag'); s2.add_argument('name'); s2.add_argument('answers')
a = ap.parse_args()
C.chdir_root()          # both subcommands resolve OUTDIR relative to the dataset root

OUTDIR = 'pick_by_class/rules_v11/%s' % a.tag

if a.cmd == 'sample':
    name = a.out_tag or (a.cls + '_' + re.sub(r'\W+', '', a.pid_regex)[:20])
    fired, notfired = rowset(a.tag, a.cls, re.compile(a.pid_regex), a.split, a.split_by)
    print('pool: fired=%d  not_fired=%d  (OtherLogic rows with a usable span and a compiled file)' % (len(fired), len(notfired)))
    if not fired:
        sys.exit('no OtherLogic row matches %s / %s - nothing to audit' % (a.cls, a.pid_regex))
    rnd = random.Random(a.seed)
    half = a.n // 2
    pick = [(r, p, 1) for r, p in rnd.sample(fired, min(half, len(fired)))] + \
           [(r, p, 0) for r, p in rnd.sample(notfired, min(a.n - half, len(notfired)))]
    rnd.shuffle(pick)
    os.makedirs(OUTDIR, exist_ok=True)
    with open('%s/audit_%s_review.md' % (OUTDIR, name), 'w') as fo:
        fo.write('# Blind mechanism review - %s (%d cases)\n\n' % (a.cls, len(pick)))
        fo.write('For each case answer YES / NO / UNSURE to this one question, from the code alone:\n\n> %s\n\n'
                 'You are not told whether any tool flagged a case, and the cases are in random order. UNSURE is a valid answer and\n'
                 'must not be used as NO. Record answers as "<case number><TAB>YES|NO|UNSURE" in a plain file.\n\n---\n'
                 % QUESTION.get(a.cls, 'Is the %s mechanism present in this function?' % a.cls))
        for i, (r, _p, _f) in enumerate(pick, 1):
            fo.write('\n## Case %d\n\n' % i)
            fo.write('pragma era: %s | lines %s-%s\n\n```solidity\n%s\n```\n' %
                     (C.era(r), r.get('ls'), r.get('le'), (r.get('code') or '').rstrip()))
            if r.get('callee_code'):
                fo.write('\nCallees referenced by this function:\n\n```solidity\n%s\n```\n' % r['callee_code'].rstrip())
            fo.write('\nAnswer %d: ____\n' % i)
    with open('%s/audit_%s_key.tsv' % (OUTDIR, name), 'w') as fo:
        fo.write('case\trow_id\tfired\tpids\tsource\ttier\tfamily\tera\n')
        for i, (r, p, f) in enumerate(pick, 1):
            fo.write('%d\t%s\t%d\t%s\t%s\t%s\t%s\t%s\n' % (i, r['id'], f, ','.join(map(str, p)), r.get('source'),
                                                           r.get('tier'), r.get('family'), C.era(r)))
    json.dump(dict(tag=a.tag, cls=a.cls, pid_regex=a.pid_regex, n=len(pick), seed=a.seed,
                   pool_fired=len(fired), pool_notfired=len(notfired)),
              open('%s/audit_%s_meta.json' % (OUTDIR, name), 'w'), indent=1)
    print('wrote %s/audit_%s_review.md  and  _key.tsv (%d fired / %d control)'
          % (OUTDIR, name, sum(f for _, _, f in pick), sum(1 - f for _, _, f in pick)))

else:
    key = {}
    for l in open('%s/audit_%s_key.tsv' % (OUTDIR, a.name)):
        p = l.rstrip('\n').split('\t')
        if p[0] != 'case':
            key[int(p[0])] = int(p[2])
    ans = {}
    for l in open(a.answers):
        p = l.replace(',', '\t').split('\t')
        if len(p) >= 2 and p[0].strip().isdigit():
            ans[int(p[0].strip())] = p[1].strip().upper()
    meta = json.load(open('%s/audit_%s_meta.json' % (OUTDIR, a.name)))
    k = collections.Counter()
    for c, f in key.items():
        v = ans.get(c)
        if v not in ('YES', 'NO', 'UNSURE'):
            k['missing'] += 1
            continue
        k[('fired' if f else 'ctrl') + '_' + v] += 1
    print('class %s  rule %s  (n reviewed %d, missing %d)' % (meta['cls'], meta['pid_regex'], len(ans), k['missing']))
    for grp, label in (('fired', 'rule fired   '), ('ctrl', 'rule silent  ')):
        y, nn, un = k[grp + '_YES'], k[grp + '_NO'], k[grp + '_UNSURE']
        d = y + nn
        lo, hi = C.wilson(y, d) if d else (0, 1)
        print('  %s YES %3d  NO %3d  UNSURE %3d   mechanism present = %s  Wilson95 [%.3f, %.3f]'
              % (label, y, nn, un, C.fmt(y / d) if d else '-', lo, hi))
    u_f = k['fired_YES'] / max(1, k['fired_YES'] + k['fired_NO'])
    u_c = k['ctrl_YES'] / max(1, k['ctrl_YES'] + k['ctrl_NO'])
    print('\n  u_fired    = %.3f  -> of every 100 "false positives" of this rule, about %d carry the mechanism' % (u_f, round(u_f * 100)))
    print('  u_notfired = %.3f  -> the OtherLogic pool itself carries the mechanism at this rate; as a hard negative for this head it is'
          % u_c)
    print('                      wrong on about %d of its %d rows' % (round(u_c * meta['pool_notfired']), meta['pool_notfired']))
    print('\n  corrected precision multiplier for this rule: FP_effective = FP * (1 - %.3f) = FP * %.3f' % (u_f, 1 - u_f))
    print('  (apply to the TP/FP columns of rules_v11/<tag>/rule_lift.json; report the Wilson interval, not the point estimate)')
