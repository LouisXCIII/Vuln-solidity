"""Label functions with the frozen student.  python3 apply_safe.py BANK.json OUT.jsonl CALLS.jsonl TOD.jsonl
A function gets SAFE for a class only if every site of the class in it is SAFE to the student and
  calls: no other call in it drops a success value and no transfer without a return value is in it;  swap: no router call of another kind.
Everything else is left out. The outcome of the experiment is copied next to the label (`run`), it is not used by the student."""
import collections
import json
import sys

import student as S

CLASS = {'ERC20': 'UnusedReturn', 'CALL': 'UncheckedCall'}


def sure(r, bank): return any(set(s) <= set(r['features']) for s in bank[S.task(r)]['signatures'])


def functions(paths, bank):
    """-> every function with a site: {.., classes, student: bool, run: SAFE | NOT_SAFE | UNDECIDED, baseline: bool}"""
    by = collections.defaultdict(list)
    for p in paths:
        for l in open(p):
            r = json.loads(l)
            if r.get('features') and r.get('fsrc'): by[r['path'], r['fsrc'], S.task(r)].append(r)
    for (path, fsrc, t), rows in by.items():
        y = [S.teacher(r) for r in rows]
        extra = any(r.get('drops') or r.get('others') or r.get('kind') == 'VOID' for r in rows)
        yield dict(path=path, fsrc=fsrc, task=t, contract=rows[0]['contract'], function=rows[0]['function'], solc=rows[0]['solc'], code=rows[0]['code'],
                   classes=sorted({CLASS[r['kind']] for r in rows if r['kind'] in CLASS}) if t == 'calls' else ['TOD'], sites=len(rows),
                   student=not extra and all(sure(r, bank) for r in rows), baseline=all(S.baseline(r) for r in rows),
                   run='NOT_SAFE' if 0 in y else 'SAFE' if None not in y else 'UNDECIDED', res=sorted({r['res'] for r in rows}),
                   fates=sorted({S.fate(r) or '' for r in rows}))


if __name__ == '__main__':
    bank = json.load(open(sys.argv[1])); n = collections.Counter()
    with open(sys.argv[2], 'w') as o:
        for f in functions(sys.argv[3:], bank):
            for c in f['classes']: n[c, 'SAFE' if f['student'] else 'silent', f['run']] += 1
            o.write(json.dumps(f) + '\n')
    for k, v in sorted(n.items()): print(*k, v)
