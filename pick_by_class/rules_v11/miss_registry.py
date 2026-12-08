"""miss_registry.py - dump EVERY miss to a durable file, symmetric to fp_registry.py.

A miss is an annotated function where no anchor of that class fired (an L1 miss). Two kinds matter and are
distinguished in the output, because they have different causes and different fixes:

  wrong_class  some anchor of ANOTHER class fired in the span (an L2 hit). The region was found and the class was
               named wrongly. Measured at 56% of DAppSCAN misses - the dominant failure mode on real code, and
               not a detector problem but a discrimination problem.
  no_anchor    nothing fired at all. A genuine vocabulary or logic gap.

Writes, per benchmark:
  miss_registry_<bench>.tsv.gz   class, kind, path, function, span, annotated lines, classes that DID fire, decl
  miss_samples_<bench>.md        readable code, grouped by class and kind

Usage: python3 -I pick_by_class/rules_v11/miss_registry.py <out-tag-dir> <bench> <kind> [--per 5]
"""
import os, sys, json, gzip, re, collections, argparse, importlib.util as _u

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _common_v11 as C
_spec = _u.spec_from_file_location('em', os.path.join(HERE, 'ext_measure.py'))
em = _u.module_from_spec(_spec)
_spec.loader.exec_module(em)
sys.path.insert(0, C.D)
from label_unified_v9 import blank_comments_keep_bytes as CLEAN


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('tag'); ap.add_argument('bench'); ap.add_argument('kind')
    ap.add_argument('--per', type=int, default=5); ap.add_argument('--out', default=HERE)
    a = ap.parse_args()

    R = {o['path']: o for o in map(json.loads, gzip.open(os.path.join(a.tag, 'ext_findings.jsonl.gz'), 'rt'))}
    GT = em._load_gt_dappscan(a.bench, 50) if a.kind == 'dappscan' else em.load_gt(a.bench, a.kind)
    src = {}

    def lines_of(p):
        if p not in src:
            try:
                src[p] = CLEAN(open(os.path.join(a.bench, p), encoding='utf-8', errors='replace').read()).split('\n')
            except Exception:
                src[p] = None
        return src[p]

    rows, tally = [], collections.Counter()
    for e in GT:
        o = R.get(e['path'])
        if o is None or not o['spans']:
            continue
        L = lines_of(e['path'])
        if not L:
            continue
        ann = collections.defaultdict(lambda: (set(), set()))      # span -> (classes, annotated lines)
        for v in e['vulnerabilities']:
            c = C.norm_cls(em.CAT2CLS.get(v['category']) or '')
            if not c:
                continue
            for ln in v['lines']:
                h = [(s, t) for _n, s, t in o['spans'] if s <= ln <= t]
                if h:
                    sp = min(h, key=lambda q: q[1] - q[0])
                    ann[sp][0].add(c); ann[sp][1].add(ln)
        byspan = {(s, t): _n for _n, s, t in o['spans']}
        for sp, (classes, alines) in ann.items():
            s, t = sp
            got = {x['cls'] for x in o['findings'] if s <= x['line'] <= t and x['cls']}
            decl = '\n'.join(L[s - 1:min(t, s + 22)]).split('{')[0].replace('\n', ' ')
            decl = re.sub(r'\s+', ' ', decl).strip()[:200]
            for c in classes:
                if c in got:
                    continue
                kind = 'wrong_class' if got else 'no_anchor'
                tally[(c, kind)] += 1
                rows.append((c, kind, e['path'], str(byspan.get(sp, '?')), '%d-%d' % (s, t),
                             ','.join(str(x) for x in sorted(alines)[:8]), '|'.join(sorted(got)), decl))

    name = os.path.basename(a.tag.rstrip('/'))
    reg = os.path.join(a.out, 'miss_registry_%s.tsv.gz' % name)
    with gzip.open(reg, 'wt') as w:
        w.write('class\tkind\tpath\tfunction\tspan\tann_lines\tfired_classes\tdecl\n')
        for r in rows:
            w.write('\t'.join(r) + '\n')
    print('wrote %s  (%d misses)' % (reg, len(rows)))

    by = collections.defaultdict(list)
    for r in rows:
        by[(r[0], r[1])].append(r)
    out = ['# Miss samples - %s' % name, '',
           'An L1 miss: an annotated function where no anchor of its class fired. `wrong_class` means some other',
           "class's anchor did fire (the region was found, the class was named wrongly); `no_anchor` means nothing",
           'fired at all. Complete index: `%s`.' % os.path.basename(reg), '',
           '| class | wrong_class | no_anchor | total |', '|---|---:|---:|---:|']
    for cls in sorted({k[0] for k in tally}, key=lambda c: -(tally[(c, 'wrong_class')] + tally[(c, 'no_anchor')])):
        w_, n_ = tally[(cls, 'wrong_class')], tally[(cls, 'no_anchor')]
        out.append('| %s | %d | %d | %d |' % (cls, w_, n_, w_ + n_))
    for (cls, kind), n in tally.most_common():
        out += ['', '---', '', '## %s / %s - %d' % (cls, kind, n), '']
        for r in by[(cls, kind)][:a.per]:
            s, t = (int(x) for x in r[4].split('-'))
            L = lines_of(r[2])
            al = {int(x) for x in r[5].split(',') if x}
            out += ['**%s :: %s** L%s, fired=%s' % (r[2].split('/')[-1], r[3], r[4], r[6] or '(none)'),
                    '', '```solidity']
            for j, ln in enumerate(L[s - 1:min(t, s - 1 + 22)]):
                if ln.strip():
                    out.append('%s%5d %s' % ('>>' if (s + j) in al else '  ', s + j, ln.rstrip()[:120]))
            out += ['```', '']
    p = os.path.join(a.out, 'miss_samples_%s.md' % name)
    open(p, 'w').write('\n'.join(out) + '\n')
    print('wrote %s' % p)


if __name__ == '__main__':
    main()
