"""fp_registry.py - dump EVERY false-positive case to a durable file, so the places a rule fires wrongly can be
studied later instead of being re-derived from aggregate counts each time.

A "FP" here is the repo's own definition: the rule fired inside a function carrying NO annotation of that class.
That is not the same as a genuine false positive (the negative pool is contaminated - see neg_audit.py and
RESEARCH_fp_rootcause_all_labels_2026-12-08.md section 0), which is exactly why the raw cases have to be kept:
only reading them separates a genuine FP from an unannotated true positive from a definition mismatch.

Writes, per benchmark:
  fp_registry_<bench>.tsv.gz   every FP: class, pid, path, function, span, firing line, is_view, one code line
  fp_samples_<bench>.md        readable code for the pids carrying the most FP mass, for actual reading

Usage: python3 -I pick_by_class/rules_v11/fp_registry.py <out-tag-dir> <bench> <kind> [--top 12] [--per 6]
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

VIEW = re.compile(r'\b(view|pure)\b')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('tag'); ap.add_argument('bench'); ap.add_argument('kind')
    ap.add_argument('--top', type=int, default=12); ap.add_argument('--per', type=int, default=6)
    ap.add_argument('--out', default=HERE)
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

    rows, mass = [], collections.Counter()
    for e in GT:
        o = R.get(e['path'])
        if o is None or not o['spans']:
            continue
        L = lines_of(e['path'])
        if not L:
            continue
        ann = collections.defaultdict(set)
        for v in e['vulnerabilities']:
            c = C.norm_cls(em.CAT2CLS.get(v['category']) or '')
            if not c:
                continue
            for ln in v['lines']:
                h = [(s, t) for _n, s, t in o['spans'] if s <= ln <= t]
                if h:
                    ann[min(h, key=lambda q: q[1] - q[0])].add(c)
        for _n, s, t in o['spans']:
            if ann.get((s, t)):
                continue                       # annotated: not a FP by this definition
            isview = bool(VIEW.search('\n'.join(L[s - 1:min(t, s + 22)]).split('{')[0]))
            for x in o['findings']:
                if not (s <= x['line'] <= t and x['cls']):
                    continue
                code = (L[x['line'] - 1].strip() if 1 <= x['line'] <= len(L) else '')[:200]
                rows.append((x['cls'], x['pid'], e['path'], str(_n), '%d-%d' % (s, t), str(x['line']),
                             '1' if isview else '0', code.replace('\t', ' ')))
                mass[(x['cls'], x['pid'])] += 1

    name = os.path.basename(a.tag.rstrip('/'))
    reg = os.path.join(a.out, 'fp_registry_%s.tsv.gz' % name)
    with gzip.open(reg, 'wt') as w:
        w.write('class\tpid\tpath\tfunction\tspan\tline\tis_view\tcode\n')
        for r in rows:
            w.write('\t'.join(r) + '\n')
    print('wrote %s  (%d FP cases, %d distinct pids)' % (reg, len(rows), len(mass)))

    by = collections.defaultdict(list)
    for r in rows:
        by[(r[0], r[1])].append(r)
    out = ['# FP samples - %s' % name, '',
           'Raw cases for the pids carrying the most FP mass. A case here fired in a function with NO annotation',
           'of its class; reading it is what separates a genuine FP from an unannotated true positive from a',
           'definition mismatch. Complete index: `%s`.' % os.path.basename(reg), '',
           '| class | pid | FP | share |', '|---|---|---:|---:|']
    tot = sum(mass.values())
    for (cls, pid), n in mass.most_common(a.top):
        out.append('| %s | `%s` | %d | %.1f%% |' % (cls, pid, n, 100.0 * n / max(1, tot)))
    for (cls, pid), n in mass.most_common(a.top):
        out += ['', '---', '', '## %s / `%s` - %d FP' % (cls, pid, n), '']
        for r in by[(cls, pid)][:a.per]:
            s, t = (int(x) for x in r[4].split('-'))
            L = lines_of(r[2])
            out += ['**%s :: %s** L%s, view=%s' % (r[2].split('/')[-1], r[3], r[5], r[6]), '', '```solidity']
            for j, ln in enumerate(L[s - 1:min(t, s - 1 + 22)]):
                if ln.strip():
                    out.append('%s%5d %s' % ('>>' if s + j == int(r[5]) else '  ', s + j, ln.rstrip()[:120]))
            out += ['```', '']
    p = os.path.join(a.out, 'fp_samples_%s.md' % name)
    open(p, 'w').write('\n'.join(out) + '\n')
    print('wrote %s' % p)


if __name__ == '__main__':
    main()
