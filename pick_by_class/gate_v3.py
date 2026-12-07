"""Evidence gates v3 = v2, but a MECHANISM check (external call, loop, unchecked low-level call, ignored return, block time,
unchecked/downcast arithmetic, caller-controlled call) may also be satisfied inside the same-file functions this function calls
(callee_code, 2 levels, stored by build_pick_v1.py). Entry-level checks stay on the entry function: privileged head,
existing access check, claim-function match, claim wording, view/pure. Rescued rows carry gate_note='via callee'.
For CallToUnknown via a callee, the entry must pass one of its own parameters (or msg.data) into the call of a callee that
performs call/delegatecall/functionCall on one of ITS parameters.
Usage: python3 -I pick_by_class/gate_v3.py [pick_by_class/out/picks_v1.jsonl.gz]
Output: out/picks_v1_gated3.jsonl.gz, out/gate_v3_stats.json  (rows without callee_code behave exactly like v2)"""
import os, sys, re, json, gzip, collections
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import build_pick_v1 as BP
import gate_v1 as G1
import gate_v2 as G2

MECH = ('no external call', 'no loop', 'no unchecked low-level', 'no ignored return', 'no block time', 'without unchecked/downcast',
        'no arithmetic', 'no call whose target/data', 'loops bounded by caller input')

def callee_taint_call(entry_code, callee_code):
    head, body = G1.split(entry_code); ps = list(G1.params(head)) + ['msg.data']
    for f in re.split(r'\n(?=\s*(?:function|modifier)\b)', callee_code):
        m = re.search(r'\b(?:function|modifier)\s+(\w+)\s*\(([^)]*)\)', f)
        if not m: continue
        cps = [p.split()[-1] for p in m.group(2).split(',') if len(p.split()) >= 2]
        if not cps: continue
        cb = BP.blank(f)
        hit = re.search(r'(?:\b(?:%s)\b[^;]*?\.\s*(?:call|delegatecall|staticcall)\s*[({]|\.\s*(?:call|delegatecall|staticcall)\s*(?:\{[^}]*\})?\s*\([^;]*\b(?:%s)\b|functionCall\w*\s*\([^;]*\b(?:%s)\b)'
                        % (('|'.join(map(re.escape, cps)),) * 3), cb)
        if hit and re.search(r'\b%s\s*\([^;]*\b(?:%s)\b' % (re.escape(m.group(1)), '|'.join(map(re.escape, ps))), body): return True
    return False

def gate3(r, cl):
    keep, nc, why = G2.gate2(r, cl)
    if keep or not r.get('callee_code') or not any(k in why for k in MECH): return keep, nc, why, ''
    if r['cls'] == 'CallToUnknown' or nc == 'CallToUnknown':
        if 'no call whose target/data' in why and callee_taint_call(r['code'], r['callee_code']): return True, nc, '', 'via callee'
        return keep, nc, why, ''
    r2 = dict(r); r2['code'] = r['code'] + '\n' + r['callee_code']
    k2, nc2, why2 = G2.gate2(r2, cl)
    return (True, nc2, '', 'via callee') if k2 else (False, nc, why, '')

def main():
    src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, 'out', 'picks_v1.jsonl.gz')
    out = os.path.join(os.path.dirname(src), 'picks_v1_gated3.jsonl.gz'); cl = G2.claims()
    per = collections.defaultdict(collections.Counter); via = collections.Counter(); src_ok = collections.defaultdict(collections.Counter)
    with gzip.open(out, 'wt') as fo:
        for line in gzip.open(src, 'rt'):
            r = json.loads(line)
            if r['label'] == 1 and r['cls'] in BP.CL10:
                keep, nc, w, note = gate3(r, cl)
                if nc != r['cls']: r['cls_orig'] = r['cls']; r['cls'] = nc
                if note: r['gate_note'] = note; via[r['cls']] += 1
                if not keep: r['status_before_gate'] = r['status']; r['status'] = 'gate_fail'; r['gate_reason'] = w
                per[r['cls']][r['status']] += 1
                if r['status'] == 'safe': src_ok[r['cls']][r['source']] += 1
            fo.write(json.dumps(r, ensure_ascii=False) + '\n')
    res = dict(per_class={c: dict(v) for c, v in sorted(per.items())}, rescued_via_callee=dict(via),
               safe_by_source={c: dict(v) for c, v in sorted(src_ok.items())})
    json.dump(res, open(os.path.join(os.path.dirname(src), 'gate_v3_stats.json'), 'w'), indent=1, ensure_ascii=False)
    for c in sorted(per): print('%-13s safe %4d  check %4d  gate_fail %4d  rescued via callee %3d' % (c, per[c]['safe'], per[c]['check'], per[c]['gate_fail'], via[c]))

if __name__ == '__main__':
    main()
