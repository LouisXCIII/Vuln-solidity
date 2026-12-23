"""SOLC_DIR=DIR python3 proof_files.py FILES.txt OUT.jsonl [JOBS]    rows of proofs.verdicts for whole .sol files. label null = do not know, never a sign of a bug.
DoS failed its blind test (98 of 100, at most 1 miss allowed), so its rows are left out unless ALL_CLASSES=1 is set, which is only for repeating the test."""
import collections
import json
import multiprocessing as mp
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, '..', 'exec_check_v1')]
import proofs as P
import unused_return_exec as X

PASSED = {'Reentrancy', 'IntegerOU'}


def one(path):
    try:
        src = open(path, errors='replace').read()
        if src.count('SPDX-License-Identifier') > 1: src = src.replace('SPDX-License-Identifier', 'SPDX_License_Identifier')
        for v in X.U.candidate_versions({'a.sol': src}):
            for opt in (False, True):
                out, why = X._solc(v, src, opt)
                if out or 'tack too deep' not in why: break
            if out: break
        else: return [dict(path=path, error='does not compile')]
        return [dict(r, path=path, solc='%d.%d.%d' % v) for r in P.verdicts(out['sources']['a.sol']['ast'], src, v) if r['class'] in PASSED or os.environ.get('ALL_CLASSES')]
    except Exception as e:
        import traceback; return [dict(path=path, error=repr(e)[:100] + traceback.format_exc()[-160:])]


if __name__ == '__main__':
    paths, n = [x for x in open(sys.argv[1]).read().split('\n') if x], collections.Counter()
    with mp.Pool(int(sys.argv[3]) if len(sys.argv) > 3 else os.cpu_count(), X.load_rules, (os.path.join(HERE, '..', 'rules_v13'),), maxtasksperchild=200) as pool, open(sys.argv[2], 'w') as o:
        for rows in pool.imap_unordered(one, paths, 4):
            for r in rows: o.write(json.dumps(r) + '\n'); n[r.get('class', 'file'), r.get('label') or r.get('error', 'no label')[:200]] += 1
    for k, v in n.most_common(25): print(*k, v)
