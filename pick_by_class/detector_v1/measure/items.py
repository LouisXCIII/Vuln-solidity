"""items.py CLUSTERS.jsonl OUT.jsonl [--n N] [--skip N] [--classes A,B] [--groups g,h]: alerts for ai_grading_kit/kit.py build, in the order of the clusters.

The page a grader sees: the function, then the state, types, modifiers and helpers it reaches, and other functions that write the same state (page.py,
used for all rounds since filter version 1). It never names the rule, the group or the filter's answer. `id` keeps the link to the cluster."""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import page


def item(r):
    source = open(r['path'], encoding='utf-8', errors='replace').read()
    p = page.page(source, r['contract'], r['function'], r['src'], cap=26000,
                  wr=1200 if r['class'] in ('TOD', 'UnusedReturn') else 3000)
    if not p and r['function'] in ('', 'fallback'):                         # `function () payable {..}` of old compilers
        p = page.page(source, r['contract'], 'function', r['src'], cap=26000, wr=1200)
    code, context = p or (r['src'], '')
    return dict(id='%s%05d' % (r['class'][:2], r['order']), code=code, context=('compiled with Solidity %s\n' % r['solc'] + context), **{'class': r['class']}), bool(p)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('clusters'); ap.add_argument('out'); ap.add_argument('--n', type=int, default=10 ** 9); ap.add_argument('--skip', type=int, default=0)
    ap.add_argument('--classes', default=''); ap.add_argument('--groups', default=''); a = ap.parse_args()
    rows = [json.loads(l) for l in open(a.clusters)]
    if a.classes: rows = [r for r in rows if r['class'] in a.classes.split(',')]
    if a.groups: rows = [r for r in rows if r['group'] in a.groups.split(',')]
    rows = rows[a.skip:a.skip + a.n]; bare = 0; size = []
    with open(a.out, 'w') as f:
        for r in rows:
            x, ok = item(r); bare += not ok; size.append(len(x['code']) + len(x['context']))
            f.write(json.dumps(x) + '\n')
    print(len(rows), 'items,', bare, 'without a page,', sum(size) // 4, 'tokens, longest', max(size or [0]) // 4)


if __name__ == '__main__': main()
