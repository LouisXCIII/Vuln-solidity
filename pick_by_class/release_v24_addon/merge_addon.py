#!/usr/bin/env python3
"""Check the v2.4 add-on against everything that only exists on louis's machine, then write the rows that may join the training set.

  python3 -I merge_addon.py --addon DIR --registry protected_registry.json \\
      --train trainset_v2.jsonl.gz --eval val.jsonl.gz eval_agent_gold.jsonl.gz eval_v7v8_reserve.jsonl.gz \\
      --sealed-src external_benchmarks/zellic_d3/files  [more folders] --out OUT [--approval APPROVAL.json]

Row files need a `code` field with the function text (release_v2 format). Nothing from an evaluation or sealed file is printed or
copied: the report holds counts and add-on ids only.

Removed: any identity in the registry; exact or near clone (5-gram Jaccard >= 0.8) of an --eval row or of a function in --sealed-src;
exact or abstract copies of a training row (same label: duplicate, other label: conflict, listed in the report).
A near clone of a training row is kept but takes that row's group, so that no later split can separate them.
--exclude FILE: one row id, address, group or hash per line (the exclusion list of the local session). Add-on rows that match are removed;
training rows that match are only counted, because this script never writes the training file.
A missing input stops the script. --skip NAME=REASON lets one check be left out; the reason is written in the report.

Without --approval every weight stays 0 and the output cannot change a model. APPROVAL.json is written by louis:
  {"approved_by": "louis", "date": "2026-..", "weights": {"V24-P1": 0.9, "V24-N1": 0.9, "V24-N2": 0.8}, "slippage_is_tod": true}
A name may also be tier/class, such as "V24-P1/IntegerOU": 0.88; it goes before the tier alone. Tiers that are not named keep weight 0. Reserved rows never get a weight. `slippage_is_tod` must be set (point T1) before a TOD row counts.
"""
import argparse, collections, glob, gzip, hashlib, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sol_helpers as H

IDENTITIES = ('content_sha256', 'normalized_file_hash', 'function_exact_hash', 'function_abstract_hash')
CHECKS = ('registry', 'train', 'eval', 'sealed-src')
MIN_TOK = 40                                                    # the registry leaves shorter functions out; so does the clone check on whole folders


def rows_of(p):
    with (gzip.open(p, 'rt', encoding='utf-8') if p.endswith('.gz') else open(p, encoding='utf-8')) as f:
        return [json.loads(l) for l in f if l.strip()]


def write(p, items):
    with open(p, 'wb') as raw, gzip.GzipFile(fileobj=raw, mode='wb', mtime=0) as z:
        z.writelines((json.dumps(x, ensure_ascii=False) + '\n').encode('utf-8', 'surrogatepass') for x in items)


def sources(path):
    """Texts in one file: a .sol file, or a contract.json with the sources inside."""
    t = open(path, encoding='utf-8', errors='replace').read()
    if not path.endswith('.json'): return [t]
    out = []
    def walk(x):
        if isinstance(x, dict): [walk(v) for v in x.values()]
        elif isinstance(x, list): [walk(v) for v in x]
        elif isinstance(x, str):
            if x[:2] == '{{' or x[:1] == '{' and '"content"' in x:
                try: walk(json.loads(x[1:-1] if x[:2] == '{{' else x)); return
                except ValueError: pass
            if 'function' in x and '{' in x: out.append(x)
    try: walk(json.loads(t))
    except ValueError: return [t]
    return out


def identities(path):
    """{identity type: set of values} from a protected-registry-v1 file, whatever wraps the four lists."""
    got = {k: set() for k in IDENTITIES}
    def walk(x):
        if isinstance(x, dict):
            t = x.get('type') or x.get('identity_type') or x.get('kind')
            if t in got and isinstance(x.get('value'), str): got[t].add(x['value'])
            for k, v in x.items():
                if k in got and isinstance(v, (list, dict)): got[k].update(s for s in v if isinstance(s, str))
                else: walk(v)
        elif isinstance(x, list): [walk(v) for v in x]
    walk(json.load(open(path, encoding='utf-8')))
    return got


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--addon', required=True); ap.add_argument('--out', required=True); ap.add_argument('--registry')
    ap.add_argument('--train', nargs='+'); ap.add_argument('--eval', nargs='+'); ap.add_argument('--sealed-src', nargs='+')
    ap.add_argument('--exclude', nargs='+'); ap.add_argument('--approval'); ap.add_argument('--skip', action='append', default=[], metavar='NAME=REASON')
    a = ap.parse_args(); skip = dict(s.partition('=')[::2] for s in a.skip)
    bad = [k for k in skip if k not in CHECKS or not skip[k].strip()]
    if bad: sys.exit('refused: --skip needs one of %s and a reason, got %s' % (', '.join(CHECKS), bad))
    given = dict(zip(CHECKS, (a.registry, a.train, a.eval, a.sealed_src)))
    miss = [k for k in CHECKS if not given[k] and k not in skip]
    if miss: sys.exit('refused: no input for: ' + ', '.join('--' + k for k in miss))
    rows = rows_of(os.path.join(a.addon, 'addon_rows.jsonl.gz')); text = {f['sha']: f['text'] for f in rows_of(os.path.join(a.addon, 'files_addon.jsonl.gz'))}
    for r in rows:                                               # the package arrived whole, and this copy of the helpers agrees with it
        if '\n'.join(text[r['sha']].split('\n')[int(r['ls']) - 1:int(r['le'])]) != r['code'] or H.exact_hash(r['code']) != r['function_exact_hash']:
            sys.exit('refused: the lines or the hash of %s do not match its file' % r['id'])
    drop, info = {}, {}
    def out(r, why): drop.setdefault(r['id'], why)
    sh = [H.shingles(r['code']) for r in rows]
    ban = {w.lower() for p in a.exclude or () for w in open(p, encoding='utf-8').read().split()}; info['exclusion entries'] = len(ban)
    if a.exclude and not ban: sys.exit('refused: the exclusion list is empty')
    names = ('id', 'address', 'group', 'family', 'sha') + IDENTITIES
    hit = lambda r: any({str(r.get(k) or '').lower(), '0x' + str(r.get(k) or '').lower()} & ban for k in names)
    for r in rows:
        if hit(r): out(r, 'exclusion list')
    if a.registry:
        reg = identities(a.registry); info['registry identities'] = {k: len(v) for k, v in reg.items()}
        if not all(reg.values()): sys.exit('refused: the registry has no %s; a silent mismatch would pass everything' % [k for k in reg if not reg[k]])
        for r in rows:
            for k in IDENTITIES:
                if r[k] in reg[k]: out(r, 'registry: ' + k)
    if a.eval:
        ev = [x for p in a.eval for x in rows_of(p) if x.get('code')]
        if not ev: sys.exit('refused: no --eval row has a `code` field')
        info['eval rows'] = len(ev); ex = {H.exact_hash(x['code']) for x in ev}
        for r in rows:
            if r['function_exact_hash'] in ex: out(r, 'eval: same code')
        for i in H.near(sh, [H.shingles(x['code']) for x in ev]): out(rows[i], 'eval: near clone')
    if a.sealed_src:
        n = 0; fs = [p for d in a.sealed_src for p in sorted(glob.glob(os.path.join(d, '**', '*'), recursive=True)) if p.endswith(('.sol', '.json')) and os.path.isfile(p)]
        if not fs: sys.exit('refused: no .sol or .json under --sealed-src')
        batch = []
        def flush():
            for i in H.near(sh, batch): out(rows[i], 'sealed source: near clone')
            batch.clear()
        for p in fs:
            for s in sources(p):
                for f in H.functions(s):
                    c = H.func_text(s, f)
                    if len(H.toks(c)) >= MIN_TOK: batch.append(H.shingles(c)); n += 1
            if len(batch) > 20000: flush()
        flush(); info['sealed files'], info['sealed functions'] = len(fs), n
    conflicts = []
    if a.train:
        tr = [x for p in a.train for x in rows_of(p) if x.get('code')]
        if not tr: sys.exit('refused: no --train row has a `code` field')
        info['train rows'], info['train rows on the exclusion list'] = len(tr), sum(map(hit, tr)); by = collections.defaultdict(list)
        for x in tr: by[H.abstract_hash(x['code'])].append(x)
        for r in rows:
            same = [x for x in by.get(r['function_abstract_hash'], ()) if x['cls'] == r['cls']]
            if any(str(x['label']) != r['label'] for x in same): conflicts.append(dict(addon=r['id'], train=[x['id'] for x in same][:5])); out(r, 'train: same code, other label')
            elif same: out(r, 'train: already there')
        near = H.near(sh, [H.shingles(x['code']) for x in tr])
        info['kept near clones of a training row (group shared)'] = sum(rows[i]['id'] not in drop for i in near)
        # one add-on group may touch several training groups: every row of the add-on group follows the first one
        to = {}
        for i, (j, _) in sorted(near.items()): to.setdefault(rows[i]['group'], tr[j])
        for r in rows:
            if r['group'] in to: x = to[r['group']]; r['family'], r['group'] = x.get('family') or r['family'], x.get('group') or r['group']
    ok = json.load(open(a.approval)) if a.approval else None
    if ok is not None and not (ok.get('approved_by') and ok.get('date') and isinstance(ok.get('weights'), dict) and isinstance(ok.get('slippage_is_tod'), bool)):
        sys.exit('refused: the approval needs approved_by, date, weights and slippage_is_tod')
    kept = []
    for r in rows:
        if r['id'] in drop: continue
        w = 0
        if ok and r['use'] == 'train_candidate' and not (r['depends_on'] == 'T1' and not ok['slippage_is_tod']): w = float(ok['weights'].get(r['tier'] + '/' + r['cls'], ok['weights'].get(r['tier'], 0)))
        if not 0 <= w <= 1: sys.exit('refused: weight outside [0, 1]')
        r['weight'] = str(w); kept.append(r)
    # a class whose weighted rows are all on one side teaches the source, not the bug
    side = collections.defaultdict(lambda: [0.0, 0.0])
    for r in kept: side[r['cls'], r['source'], r['era']][int(r['label'])] += float(r['weight'])
    for r in kept:
        if float(r['weight']) and min(side[r['cls'], r['source'], r['era']]) == 0: r['weight'] = '0'; info['weight set to 0, one-sided cell'] = info.get('weight set to 0, one-sided cell', 0) + 1
    os.makedirs(a.out, exist_ok=True); used = [r for r in kept if float(r['weight'])]; shas = {r['sha'] for r in kept}
    write(os.path.join(a.out, 'addon_checked.jsonl.gz'), kept); write(os.path.join(a.out, 'addon_train.jsonl.gz'), used)
    write(os.path.join(a.out, 'files_addon.jsonl.gz'), [dict(sha=s, text=text[s]) for s in sorted(shas)])
    write(os.path.join(a.out, 'resolved_addon.jsonl.gz'), [dict(id=r['id'], sha=r['sha'], how='sanctuary_file', n_files=1) for r in kept])
    rep = dict(addon_rows=len(rows), kept=len(kept), with_weight=len(used), skipped_checks=skip, approval=ok, inputs=info,
               dropped=dict(sorted(collections.Counter(drop.values()).items())), dropped_ids=drop, label_conflicts=conflicts,
               per_class={c: dict(sorted(collections.Counter('%s/%s' % (r['use'], r['role']) for r in kept if r['cls'] == c).items())) for c in sorted({r['cls'] for r in kept})},
               weight_per_class={c: [round(sum(float(r['weight']) for r in used if r['cls'] == c and r['label'] == y), 1) for y in '01'] for c in sorted({r['cls'] for r in used})})
    json.dump(rep, open(os.path.join(a.out, 'REPORT.json'), 'w'), indent=1, ensure_ascii=False)
    print(json.dumps({k: v for k, v in rep.items() if k not in ('dropped_ids', 'label_conflicts')}, indent=1, ensure_ascii=False))
    print('skipped checks: %s' % (', '.join(skip) or 'none'))
    if not ok: print('NO APPROVAL FILE: every weight is 0, nothing here may be trained on')


if __name__ == '__main__': main()
