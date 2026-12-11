r"""dfhl_context_recall.py - G75. Do the shipped context gates keep the functions that were REALLY exploited?
T1-EXPLOIT gold (DeFiHackLabs < 2025): the (victim, entry function, classes) rows of dfhl_px_full.json. For each
exploited function of a class with a context gate, the gate is evaluated on every same-named function body in
the victim's verified sources; kept if any passes. A gate that drops real exploits is harmful for labels however
precise it is elsewhere."""
import sys, os, re, json, glob, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools'); sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
from ab_rule import blank
from ctx_provenance import FileCtx, lowval_user, classify
from ctx_integer import exploitable_ops_v3
SRC = '/home/user/dfhl_sources_px'
IO = '/tmp/claude-0/s/831440846204/scratchpad/io'
GATES = {'Reentrancy': lambda b, fc: lowval_user(b, fc, True), 'IntegerOU': lambda b, fc: exploitable_ops_v3(b, fc) > 0}


def bodies(vdir, name, cache):
    out = []
    for p in glob.glob(os.path.join(SRC, vdir, '**', '*.sol'), recursive=True):
        if p not in cache:
            txt = blank(open(p, encoding='utf-8', errors='replace').read()); cache[p] = (txt, FileCtx(txt))
        txt, fc = cache[p]
        for m in re.finditer(r'\bfunction\s+' + re.escape(name) + r'\s*\(', txt):
            b = txt.find('{', m.end()); s = txt.find(';', m.end())
            if b == -1 or (s != -1 and s < b): continue
            d, e = 0, None
            for i in range(b, len(txt)):
                if txt[i] == '{': d += 1
                elif txt[i] == '}':
                    d -= 1
                    if d == 0: e = i; break
            if e: out.append((txt[m.start():e + 1], fc, p))
    return out


def main():
    rows = json.load(open(IO + '/dfhl_px_full.json'))
    idx = {r['victim']: r for r in json.load(open(os.path.join(SRC, 'index.json'))) if r.get('status') == 'ok'}
    c = collections.Counter(); ex = collections.defaultdict(list); cache = {}
    for r in rows:
        cls = set(r.get('classes') or []) & set(GATES)
        if not cls or r['victim'] not in idx: continue
        bs = bodies(idx[r['victim']]['dir'], r['fn'], cache)
        for cl in cls:
            if not bs: c[(cl, 'fn not found')] += 1; continue
            ok = any(GATES[cl](b, fc) for b, fc, p in bs)
            c[(cl, 'kept' if ok else 'dropped')] += 1
            if not ok:
                extra = '/'.join(sorted({classify(b, fc) for b, fc, p in bs})) if cl == 'Reentrancy' else ''
                ex[cl].append('%s %s %-22s %s' % (r['victim'][:10], r.get('date'), r['fn'], extra))
    for cl in GATES:
        k, d, nf = c[(cl, 'kept')], c[(cl, 'dropped')], c[(cl, 'fn not found')]
        print('%-11s exploited functions: kept %d, dropped %d (keep rate %.2f), not found %d' % (cl, k, d, k / max(1, k + d), nf))
        for x in ex[cl][:15]: print('      dropped', x)


if __name__ == '__main__':
    main()
