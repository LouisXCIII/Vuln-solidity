"""Known samples for one grading run, and the check of the graders class by class. Standard library only; needs kit.py of ai_grading_kit.

  python3 decoys.py pick known_samples.jsonl pages.jsonl decoys.jsonl --seed 7 [--vuln 30] [--safe 30]
  python3 kit.py build --alerts pages.jsonl --decoys decoys.jsonl --out KIT --graders opus,sonnet --seed 7
  python3 kit.py score KIT
  python3 decoys.py check KIT

`pick` takes samples of the classes that occur in pages.jsonl, leaves out those with the same function text as a page, and tops the
total up to the 61 SAFE and 30 VULN that kit.py wants, with other classes when needed. Pages with "complete": false are refused.
`check`: a class counts only if each grader is wrong on at most 10 % of its known samples on each side, UNSURE counted as wrong, with at
least 20 samples on that side. kit.py has to accept the whole run as well. One class that fails does not void the others.
"""
import argparse
import collections
import csv
import hashlib
import json
import os
import random
import re
import sys

MAX_WRONG, MIN_SIDE, KIT_SAFE, KIT_VULN = 0.10, 20, 61, 30


def read(path):
    with open(path, encoding='utf-8') as f:
        return [json.loads(l) for l in f if l.strip()]


def code_key(code):
    code = re.sub(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|//[^\n]*|/\*[\s\S]*?\*/', lambda m: m[0] if m[0][0] in '"\'' else ' ', code)
    return hashlib.sha256(re.sub(r'\s+', '', code).encode()).hexdigest()


def pick(known, pages, seed, n_vuln, n_safe):
    if any(p.get('complete') is False for p in pages):
        sys.exit('refused: some pages are not complete, take them out first')
    avoid, classes = {code_key(p['code']) for p in pages}, sorted({p['class'] for p in pages})
    rnd, out, rest = random.Random(seed), [], []
    for c in classes:
        for truth, n in (('VULN', n_vuln), ('SAFE', n_safe)):
            pool = [k for k in known if k['class'] == c and k['truth'] == truth and code_key(k['code']) not in avoid]
            rnd.shuffle(pool)
            need = [k for k in pool if k['needs_context']][:n // 2]          # up to half are decided by code outside the function
            pool = need + [k for k in pool if k not in need]
            if len(pool) < MIN_SIDE:
                print('WARNING: only %d %s samples for %s; its labels cannot count' % (len(pool), truth, c))
            out += pool[:n]
            rest += pool[n:]
    other = [k for k in known if k['class'] not in classes]
    rnd.shuffle(other)
    rest += other                                                           # a run of one class is topped up with other classes
    for truth, least in (('SAFE', KIT_SAFE), ('VULN', KIT_VULN)):
        more = [k for k in rest if k['truth'] == truth]
        out += more[:max(0, least - sum(k['truth'] == truth for k in out))]
    share = -(-3 * len(pages) // 7)                                         # kit.py: at least 30 % of all items are known samples
    rest = [k for k in rest if k not in out]
    return out + rest[:max(0, share - len(out))]


def check(kit):
    key, got = read(os.path.join(kit, 'key', 'KEY.jsonl')), {}
    for g in key[0]['uid']:
        for b in sorted(os.listdir(os.path.join(kit, 'graders', g))):
            with open(os.path.join(kit, 'graders', g, b, 'answers.tsv'), encoding='utf-8', newline='') as f:
                got.update({(g, r[0]): r[1].strip() for r in csv.reader(f, delimiter='\t', quoting=csv.QUOTE_NONE) if len(r) > 1})
    table = collections.defaultdict(lambda: [0, 0])
    for k in key:
        for g, uid in k['uid'].items():
            if k['truth']:
                cell = table[k['cls'], g, k['truth']]
                cell[0] += 1
                cell[1] += got.get((g, uid)) != k['truth']
    result = {}
    for c in sorted({k['cls'] for k in key if not k['truth']}):
        bad = []
        for g in key[0]['uid']:
            for truth in ('VULN', 'SAFE'):
                n, wrong = table[c, g, truth]
                if n < MIN_SIDE or wrong > MAX_WRONG * n:
                    bad.append('%s wrong on %d of %d %s samples' % (g, wrong, n, truth))
        result[c] = not bad
        print('%-14s %s' % (c, 'labels may count' if not bad else 'WEIGHT 0: ' + '; '.join(bad)))
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('pick')
    p.add_argument('known'); p.add_argument('pages'); p.add_argument('out')
    p.add_argument('--seed', type=int, required=True); p.add_argument('--vuln', type=int, default=30); p.add_argument('--safe', type=int, default=30)
    sub.add_parser('check').add_argument('kit')
    a = ap.parse_args()
    if a.cmd == 'check':
        return 0 if all(check(a.kit).values()) else 1
    chosen = pick(read(a.known), read(a.pages), a.seed, a.vuln, a.safe)
    with open(a.out, 'w', encoding='utf-8') as f:
        f.writelines(json.dumps(k, ensure_ascii=False) + '\n' for k in chosen)
    print(collections.Counter((k['class'], k['truth']) for k in chosen))
    return 0


if __name__ == '__main__':
    sys.exit(main())
