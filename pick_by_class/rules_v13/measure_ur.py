"""measure_ur.py (2026-12-22) - rules v12 against v13 (ur_typed.py) on the UnusedReturn labels that already exist for D2 contracts.

Reads the answered v7 and v8 kits and the wave-3 labels (AI raters, definition A11), compiles the D2 contract behind each item and
prints, per set, the alerts of both rules on VULN and SAFE items and how often v13 abstains. All three sets have been scored before,
so the numbers are DEVELOPMENT numbers, not a certificate. It opens nothing under zellic_d3 / zellic_d4 and no protected set.
  python3 -I pick_by_class/rules_v13/measure_ur.py [--data DATASET_DIR] [--solc-dir ~/.solcx] [--jobs 4] [--show]
--show also prints the code and the compiler's types of every item to look at: v12 alerts that v13 drops, v13 alerts on SAFE
items, VULN items without a v13 alert, and items that do not compile.
Writes out/ur_v13_items.tsv (ids, labels, decisions; no source code) and out/ur_v13_summary.json.
"""
import argparse
import collections
import glob
import gzip
import json
import multiprocessing
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ur_typed as U

DATA = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
LABELS = 'pick_by_class/agent_labels_v1/out'
UR = [p for p, c in U.CLASS.items() if c == 'UnusedReturn']


def answers(path):
    if not os.path.exists(path):
        return {}
    return {l.split('\t')[0]: (l.split('\t') + [''])[1].strip().upper() for l in open(path).read().split('\n')[1:] if l.strip()}


def kit_labels(kit):
    """row id -> (label, stratum) as score_v8.py labels UnusedReturn: the raters agree, or two of three do after the tie-break."""
    head, *rows = [l.split('\t') for l in open(os.path.join(kit, 'KEY_local_do_not_share.tsv')).read().split('\n') if l]
    raters = [answers(os.path.join(kit, f)) for f in ('answers_rater1.tsv', 'answers_rater2.tsv', 'tiebreak/answers.tsv')]
    out = {}
    for k in (dict(zip(head, r)) for r in rows):
        if k['class'] != 'UnusedReturn' or k['stratum'].startswith('qc_'):
            continue
        votes = collections.Counter(a.get(k['item'], '') for a in raters)
        lab = next((v for v in ('VULN', 'SAFE') if votes[v] >= 2), None)
        if lab:
            out[k['row_id']] = (lab, k['stratum'])
    return out


def wave3_labels(folder):
    out = {}
    for x in map(json.loads, gzip.open(os.path.join(folder, 'labels_agent_v1.jsonl.gz'), 'rt')):
        if x['cls'] == 'UnusedReturn' and x['label'] in ('VULN', 'SAFE') and x['row'].startswith('d2:'):
            out[x['row']] = (x['label'], x['stratum'])
    return out


def load_unit(path):
    """-> ([(name, source)] in the order of check_external_pool.sources_of, recorded compiler, remappings)"""
    t = open(path, encoding='utf-8', errors='ignore').read()
    compiler, remap = '', []
    if not path.endswith('.json'):
        return [(os.path.basename(path), t)], compiler, remap
    try:
        s = j = json.loads(t)
    except ValueError:
        return [('main.sol', t)], compiler, remap
    if isinstance(j, dict):
        compiler = str(j.get('CompilerVersion') or j.get('compiler') or '')
        s = j.get('SourceCode', j)
    if isinstance(s, str):
        s2 = s.strip()
        try:
            s = json.loads(s2[1:-1] if s2.startswith('{{') else s2)
        except ValueError:
            return [('main.sol', s)], compiler, remap
    src = s.get('sources', s) if isinstance(s, dict) else {}
    st = s.get('settings') if isinstance(s, dict) else None
    remap = (st.get('remappings') if isinstance(st, dict) else None) or []
    files = [(n, v.get('content', '') if isinstance(v, dict) else str(v)) for n, v in src.items()] if isinstance(src, dict) else []
    return [(n, c) for n, c in files if c], compiler, remap


def job(arg):
    root, folder, fname, rows = arg
    path = os.path.join(root, folder, fname)
    if not os.path.isfile(path):
        return [(r, None, None, 'source_missing') for r, *_ in rows]
    files, compiler, remap = load_unit(path)
    facts, status = U.analyze(dict(files), compiler, remap)
    out = []
    for r, idx, name, ls in rows:
        if idx >= len(files):
            out.append((r, None, None, 'source_missing')); continue
        fn, src = files[idx]
        end = function_end(src, name, ls)
        if not end:
            out.append((r, None, None, 'function_missing')); continue
        code = '\n'.join(src.split('\n')[ls - 1:end])
        inside = U.in_lines(facts and facts[fn], ls, end)
        pick = lambda pids: sorted(p for p in pids if p in UR)
        out.append((r, pick(U.detect(code, on=False)), pick(U.detect(code, inside, on=True)), status))
    return out


def function_end(src, name, ls):
    """Last line of the function that starts on line ls (comments and strings blanked before counting braces)."""
    b = re.sub(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', lambda m: re.sub(r'[^\n]', ' ', m.group(0)), src)
    lines = b.split('\n')
    if ls > len(lines) or name.split()[0] not in ' '.join(lines[ls - 1:ls + 2]):
        return None
    i, depth = sum(len(l) + 1 for l in lines[:ls - 1]), 0
    while i < len(b):
        if b[i] == '{': depth += 1
        elif b[i] == '}':
            depth -= 1
            if depth == 0:
                return b.count('\n', 0, i) + 1
        i += 1
    return None


def show(kind, name, row, label, p12, p13, status, root):
    print('\n## %s | %s | %s | v12 %s | v13 %s | %s | %s' % (kind, name, label, p12, p13, status, row))
    sid, fname_, ls = row.split(':', 1)[1].rsplit(':', 2)
    folder, f = sid.split('|', 1); fname, idx = f.rsplit('#', 1); ls = int(ls)
    files, compiler, remap = load_unit(os.path.join(root, folder, fname))
    path, src = files[int(idx)]; end = function_end(src, fname_, ls)
    print('\n'.join(src.split('\n')[ls - 1:end]))
    if not status.startswith('ok'):
        print('   pragmas %s, solc tried %s' % (sorted({m for _, t in files for m in re.findall(r'pragma\s+solidity\s+([^;]+);', t)}), U.candidate_versions(dict(files), compiler)))
        return
    ast = U._solc(tuple(map(int, status.split()[1].split('.'))), dict(files), remap, 120)[0][path]; raw = src.encode('utf-8', 'replace')
    for n in U._walk(ast):
        c = U._callee(n) if n['nodeType'] == 'FunctionCall' else {}
        line = raw.count(b'\n', 0, int(n['src'].split(':')[0])) + 1
        if ls <= line <= end and c.get('memberName') in ('transfer', 'transferFrom', 'send', 'call'):
            print('   type, line %d: .%s is %s' % (line - ls + 1, c['memberName'], c['typeDescriptions'].get('typeString')))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--data', default=DATA); ap.add_argument('--solc-dir', default=U.SOLC_DIR); ap.add_argument('--jobs', type=int, default=4)
    ap.add_argument('--show', action='store_true')
    a = ap.parse_args()
    U.SOLC_DIR = os.path.expanduser(a.solc_dir)
    if not U.installed():
        sys.exit('STOP: no solc-vX.Y.Z (>= 0.4.12) in ' + U.SOLC_DIR)
    root, lab = os.path.join(a.data, 'external_benchmarks/zellic_d2/files'), os.path.join(a.data, LABELS)
    sets = {'wave3 (design)': wave3_labels(os.path.join(lab, 'wave3')), 'v7 (design)': kit_labels(os.path.join(lab, 'v7/kit')),
            'v8': kit_labels(os.path.join(lab, 'v8/kit'))}
    units = collections.defaultdict(list)
    for row in sorted({r for s in sets.values() for r in s}):
        sid, name, ls = row.split(':', 1)[1].rsplit(':', 2)                 # d2:<folder>|<file>#<index>:<function>:<line>
        folder, f = sid.split('|', 1); fname, idx = f.rsplit('#', 1)
        units[(root, folder, fname)].append((row, int(idx), name, int(ls)))
    res = {}
    with multiprocessing.get_context('fork').Pool(a.jobs) as pool:
        for part in pool.imap_unordered(job, [k + (v,) for k, v in sorted(units.items())]):
            res.update({r: (p12, p13, st) for r, p12, p13, st in part})
    out = os.path.join(HERE, 'out'); os.makedirs(out, exist_ok=True)
    summary, looks = {}, []
    with open(os.path.join(out, 'ur_v13_items.tsv'), 'w') as fo:
        fo.write('set\trow_id\tstratum\tlabel\tv12\tv13\tcompile\n')
        for name, L in sets.items():
            c = collections.Counter(); why = collections.Counter()
            for row, (y, stratum) in sorted(L.items()):
                p12, p13, st = res[row]
                fo.write('\t'.join((name, row, stratum, y, ','.join(p12 or []), ','.join(p13 or []), st)) + '\n')
                if p12 is None:
                    c['unusable'] += 1; why[st] += 1; continue
                ok = st.startswith('ok')
                c[y] += 1; c['compiled'] += ok; why['ok' if ok else st] += 1
                c['v12_' + y] += bool(p12); c['v13_' + y] += bool(p13)
                c['v12_compiled_' + y] += bool(p12) and ok
                kind = ('NOT COMPILED' if not ok else 'DROPPED' if p12 and not p13 else 'SAFE ALERT' if p13 and y == 'SAFE' else
                        'MISSED' if y == 'VULN' and not p13 else None)
                if a.show and kind:
                    looks.append((kind, name, row, y, p12, p13, st, root))
                c['dropped_' + y] += bool(p12) and not p13 and ok; c['added_' + y] += bool(p13) and not p12
            summary[name] = dict(c, compile_status=dict(why))
            pr = lambda k: '%d right, %d wrong' % (c[k + '_VULN'], c[k + '_SAFE'])
            print('\n%s: %d VULN, %d SAFE, %d without source' % (name, c['VULN'], c['SAFE'], c['unusable']))
            print('  v12 alerts               ', pr('v12'))
            print('  v12 alerts that compile  ', pr('v12_compiled'))
            print('  v13 alerts               ', pr('v13'))
            print('  removed by v13 (compiled) %d VULN, %d SAFE; added by v13 %d VULN, %d SAFE' % (c['dropped_VULN'], c['dropped_SAFE'], c['added_VULN'], c['added_SAFE']))
            print('  compile', dict(why))
    json.dump(summary, open(os.path.join(out, 'ur_v13_summary.json'), 'w'), indent=1)
    for x in looks:
        show(*x)


if __name__ == '__main__':
    main()
