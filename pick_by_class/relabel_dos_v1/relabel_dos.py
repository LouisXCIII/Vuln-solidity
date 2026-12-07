"""relabel_dos.py - PROPOSAL only (trainset is not edited): classify the audit-sourced DoS positives of the expanded trainset by mechanism
from the issue title, with the frozen OWASP text rules R1-R10 (external_benchmarks/fixv3_research/OWASP_TAXONOMY_PLAN.md §4, map_v1) plus a
DoS-mechanism split. User OK 2026-12-08 ("đồng ý"). Output relabel_dos_v1.tsv for a human blind check and the user's decision."""
import json, gzip, re, collections
R_ = [('R1', 'SC07', r'flash ?loan|flashswap|flash swap|flashmint'),
      ('R2', 'SC02', r'(price|oracle).{0,40}(manipulat|skew|inflat|deflat)|spot price|getreserves|slot0|twap|stale (price|oracle)|latestrounddata|price feed|sandwich.{0,20}(price|oracle)'),
      ('R3', 'SC05', r're-?entran|reenter|read-only reentrancy|cross-function reentr'),
      ('R4', 'SC01', r'access control|onlyowner|missing (modifier|auth)|unauthori[sz]ed|anyone can (call|mint|withdraw|set)|tx\.origin|unprotected (initiali[sz]e|function)|privilege|permissionless .{0,20}(mint|burn|upgrade)'),
      ('R5', 'SC06', r'unchecked (return|call|transfer)|return value .{0,20}(ignored|not checked)|low-level call .{0,30}(not checked|unchecked)|safetransfer|send\(\) .{0,20}fail'),
      ('R6', 'SC08', r'(?<!stack )overflow|underflow|unsafe cast|downcast|truncat.{0,20}(uint|int)'),
      ('R7', 'SC09', r'randomness|random number|predictable (seed|random)|block\.(timestamp|difficulty|prevrandao).{0,30}random|blockhash'),
      ('R8', 'SC10', r'denial of service|\bdos\b|dos+ed|unbounded (loop|array)|out of gas|gas limit|grief|block stuffing|revert.{0,30}(forever|permanently)|stuck funds|lock(ed)? funds'),
      ('R9', 'SC04', r'(missing|lack of|no|insufficient) (input )?(validation|check|sanity check)|zero address|address\(0\)|(amount|parameter|argument|index|length) .{0,20}(not (validated|checked)|unchecked)|bounds check|slippage (check|protection) missing'),
      ('R10', 'SC03', r'(incorrect|wrong|flawed|broken) (calculation|accounting|logic|state|reward|fee|share|rate)|rounding|precision loss|business logic|invariant|double (count|claim|spend)|front-?run|transaction order|first deposit(or)?|share inflation')]
PREC = ['SC05', 'SC01', 'SC06', 'SC08', 'SC09', 'SC02', 'SC10', 'SC04', 'SC03', 'SC07']   # SC07 never primary unless alone (plan §4.2-3)
CLASSIC = re.compile(r'unbounded|loop|iterat|out of gas|gas limit|block gas|array .{0,20}(grow|large|length)|push|blacklist|callback|receiver|'
                     r'revert(s|ing)? (on|when) (receiv|transfer)|cannot receive|strict equal|balance ==|donat|dust|return ?bomb|63/64|griefing')
REVERTISH = re.compile(r'revert|stuck|lock|frozen|freez|unable|cannot|can\'t|impossible|prevent|halt|brick|permanent|fail|break|disable|paus|dos')
def classify(t):
    tl = t.lower(); hits = [(rid, cat) for rid, cat, p in R_ if re.search(p, tl)]
    cats = sorted({c for _, c in hits}, key=PREC.index); prim = cats[0] if cats else 'UNMAPPED'
    if 'SC10' in cats and CLASSIC.search(tl): mech = 'DoS_classic'
    elif CLASSIC.search(tl): mech = 'DoS_classic'
    elif 'SC10' in cats or REVERTISH.search(tl): mech = 'DoS_logic_revert'
    else: mech = 'not_DoS_by_title'
    prop = {'DoS_classic': 'keep_DoS', 'DoS_logic_revert': 'keep_DoS_logic(review)'}.get(mech, 'relabel_or_drop(review)')
    if mech == 'not_DoS_by_title' and prim not in ('UNMAPPED', 'SC10'): prop = 'relabel_to_' + prim + '(review)'
    return ','.join(r for r, _ in hits), prim, mech, prop
if __name__ == '__main__':
    A = json.load(open('audit_findings_all.json')); idx = {}
    for a in A: idx.setdefault((a['contest'], a.get('function')), []).append(a['title'])
    X = set()
    for p in ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv', 'pick_by_class/exclusions_v1_1.tsv', 'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv', 'pick_by_class/expand_v1/exclusions_tokid_v1.tsv'):
        X |= {l.split('\t')[0] for l in open(p) if l.strip()}
    R = [r for r in map(json.loads, gzip.open('pick_by_class/expand_v1/trainset_v1.jsonl.gz', 'rt')) if r['id'] not in X and r['cls'] == 'DoS' and r['role'] == 'pos' and r['source'].startswith('audit')]
    c = collections.Counter(); out = ['row_id\tsource\tref\tfunc\ttitle\towasp_rules\tprimary\tmechanism\tproposal']
    for r in R:
        t = (idx.get((r['ref'].split(':')[0], r['func'])) or [''])[0]; rr, prim, mech, prop = classify(t)
        c[(mech, prop if prop.startswith('relabel_to') is False else 'relabel_to_*')] += 1; c['primary=' + prim] += 1
        out.append('\t'.join([r['id'], r['source'], r['ref'], r['func'], t.replace('\t', ' '), rr, prim, mech, prop]))
    open('pick_by_class/relabel_dos_v1/relabel_dos_v1.tsv', 'w').write('\n'.join(out) + '\n')
    for k, v in sorted(c.items(), key=lambda x: str(x[0])): print(v, k)
