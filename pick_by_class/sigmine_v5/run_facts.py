"""run_facts.py (2026-12-15) - firing pools of the cloud sigmine candidates on OUR corpus (input to PREREG_label_grade_v5).

Runs vendor_e2b42de/facts_slither.py (Slither IR facts, unmodified copy) over every source file behind a trainset row that is not in
features.excluded_ids() (audit files with imports are inlined by project_context_v10 when nothing is missing, as measure_rules
--project-context), with prlimit --as=8000000000 and <= 4 jobs. Each function row is mapped to the trainset rows of that file whose
ls..le contains it; a signature fires on a row when all its `all` atoms are > 0 and none of its `none` atoms is.
  python3 -I pick_by_class/sigmine_v5/run_facts.py [--jobs 4]          # facts (cached in out/facts.jsonl.gz), then firing pools
Writes out/facts.jsonl.gz, out/firing.tsv (row_id, sig, class, split, family), out/REPORT.md.
"""
import os, sys, re, json, gzip, argparse, subprocess, collections
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D + '/pick_by_class/mutation_v1')
import mutate_v1 as M

PY = '/home/deployer/.venvs/slither/bin/python'
CANDS = ['SIG_REEN_PROVENANCE', 'SIG_REEN_CALLER_TOKEN', 'SIG_TOD_SPOT_MANIPULABLE', 'SIG_CTU_ARB_CALL', 'SIG_AC_OWNER_WRITE',
         'SIG_AC_ACVAR_WRITE', 'SIG_AC_INIT', 'SIG_TS_COMPARE_V2']


def sigs():
    out = {}
    for l in open(os.path.join(HERE, 'vendor_e2b42de', 'seed_v1.jsonl')):
        l = l.strip()
        if l.startswith('{'): s = json.loads(l); out[s['id']] = s
    return out


def fires(s, facts):
    return all(facts.get(a, 0) > 0 for a in s.get('all', [])) and not any(facts.get(a, 0) > 0 for a in s.get('none', [])) \
        and (not s.get('any') or any(facts.get(a, 0) > 0 for a in s['any']))


def split_of(r, feats):
    return feats[r['id']]['split'] if r['id'] in feats else ('dev' if M.FE.fold_of(r) < 3 else 'hold')


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--jobs', type=int, default=4); a = ap.parse_args(); a.jobs = min(a.jobs, 4)
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15')
    OUT = os.path.join(HERE, 'out'); SRC = os.path.join(OUT, '_src'); os.makedirs(SRC, exist_ok=True)
    cache = os.path.join(OUT, 'facts.jsonl.gz')
    files = sorted({R2F[r] for r in raw if r in R2F and R2F[r] in T})
    if not os.path.exists(cache):
        paths, off = [], {}
        for f in files:
            txt, o = T[f], 0
            if re.search(r'^\s*import\b', txt, re.M):
                fl = M.flat_text(f, U2R, raw)
                if fl: txt, o = fl
            p = os.path.join(SRC, f[:16] + '.sol'); open(p, 'w', encoding='utf-8', errors='surrogateescape').write(txt); paths.append(p); off[f[:16]] = o
        json.dump(off, open(os.path.join(OUT, 'offsets.json'), 'w'))
        lst = os.path.join(OUT, 'files.txt'); open(lst, 'w').write('\n'.join(paths) + '\n')
        r = subprocess.run(['prlimit', '--as=8000000000', PY, '-I', os.path.join(HERE, 'vendor_e2b42de', 'facts_slither.py'), '--list', lst,
                            '--solc-dir', os.path.expanduser('~/.solcx'), '--out', cache, '--jobs', str(a.jobs)], cwd=OUT,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        open(os.path.join(OUT, 'facts_run.log'), 'wb').write(r.stdout)
    off = json.load(open(os.path.join(OUT, 'offsets.json')))
    S = sigs(); byfile = collections.defaultdict(list)
    for r_ in raw.values():
        if r_['id'] in R2F and r_.get('ls'): byfile[R2F[r_['id']][:16]].append(r_)
    fire = collections.defaultdict(set); nrows = 0; covered = set()
    for l in gzip.open(cache, 'rt'):
        o = json.loads(l)
        if 'ls' not in o: continue                                        # compile-failure record
        k = os.path.basename(o['file'])[:16]; o_ = off.get(k, 0); nrows += 1
        ls, le = o['ls'] - o_, o['le'] - o_
        for r_ in byfile.get(k, []):
            if int(r_['ls']) <= ls <= le <= int(r_['le']):
                covered.add(r_['id'])
                for sid in CANDS:
                    if sid in S and fires(S[sid], o['facts']): fire[sid].add(r_['id'])
    with open(os.path.join(OUT, 'firing.tsv'), 'w') as fo:
        fo.write('row_id\tsig\tclass\tsplit\tfamily\n')
        for sid in CANDS:
            for rid in sorted(fire[sid]):
                fo.write('%s\t%s\t%s\t%s\t%s\n' % (rid, sid, S[sid]['cls'], split_of(raw[rid], feats), raw[rid]['family']))
    rep = ['# sigmine candidates on the local corpus (facts_slither e2b42de)', '',
           'files %d, function rows %d, trainset rows covered %d of %d' % (len(files), nrows, len(covered), len(raw)), '',
           '| signature | class | fires (rows) | dev | hold | not in any gold kit (dev / hold) | dataset positives of the class among firings |', '|---|---|---|---|---|---|---|']
    for sid in CANDS:
        F_ = fire[sid]; c = S[sid]['cls'] if sid in S else '?'
        dev = [r for r in F_ if split_of(raw[r], feats) == 'dev']; hold = [r for r in F_ if split_of(raw[r], feats) == 'hold']
        rep.append('| %s | %s | %d | %d | %d | %d / %d | %d |' % (sid, c, len(F_), len(dev), len(hold), sum(r not in gold for r in dev), sum(r not in gold for r in hold),
                                                             sum(1 for r in F_ if M.FE.NORM.get(raw[r]['cls'], raw[r]['cls']) == c and raw[r]['role'] == 'pos')))
    open(os.path.join(OUT, 'REPORT.md'), 'w').write('\n'.join(rep) + '\n'); print('\n'.join(rep))


if __name__ == '__main__':
    main()
