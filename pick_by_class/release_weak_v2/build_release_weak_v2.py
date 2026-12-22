#!/usr/bin/env python3
"""build_release_weak_v2.py - release_weak_v2 = release_weak_v1 with every enrich row REBUILT by the corpus pipeline. v1 is only read.

Why: rows written by enrich_integrate_v9 have no edges, no token_lines and other tokenizer flags, and they are almost all positives
(CallToUnknown 100 %, TOD ~30 %, Reentrancy ~20 % of positives). train_cloud_v9.V9Data turns the missing edges into an empty graph, so the
model can read "enrich row" from its input and answer "vulnerable" without looking at the code.

  1. plan      python3 build_release_weak_v2.py plan --v1 DIR --work W --sources DIR [DIR ...] [--source-map weak_rows_map.tsv --map-root DIR]
               drops mutants, finds the .sol of every enrich row, writes W/src/*.sol and W/regen_labels.jsonl.gz + W/PLAN.json
  2. (yours)   run the corpus pipeline on W/src with the SAME command and flags as the corpus and the 2026-12-21 pilot
               (build_unified_v9.clean + UFIX + run_mode_internal_v9, FNANCHOR=1, PIPELINE_FIX_V3_PARSEONLY=1). It is not in this repo.
               Expected layout (label_unified_v9.iter_sample_run): RUN/slices/integrated_dataset_SLICED.csv, RUN/hints/<file>.json,
               RUN/hints/_slice_text/<sha1>.json, and the staged .sol files the run really read (--staged).
  3. assemble  python3 build_release_weak_v2.py assemble --v1 DIR --work W --run RUN --staged SRC --out V2
               moves each v1 label onto the new slices of the same function and writes V2/{train,val}.jsonl.gz + V2/BUILD_MANIFEST.json
  4. check     python3 leak_check.py --data V2 --out V2/LEAK.json

Rules
  - A label moves by function, never by line number: cleaning can shift lines. The function is found by name + hash of its text without
    comments and spaces; if the text changed, by name when that name is unique in the file. Otherwise the label is lost and counted.
  - Inside the function it goes to slices whose anchor has the label's class, and to the FunctionEntry slice (rule J2 of label_unified_v9).
  - A label that finds no slice is LOST and counted. The enrich row is never kept as a fallback, because that would put the leak back.
  - Solc marker ids are masked as in label_unified_v9. Slices without edges / token_lines from the pipeline are dropped and counted.
  - A sequence that is positive anywhere is negative nowhere (rule F4). Sequences or groups present in val are dropped from train.
  - val is copied byte for byte. Holdout and split_assignment files are never opened."""
import argparse, collections, csv, gzip, hashlib, importlib.util, json, os, re, shutil, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import leak_check as LC
ROOT = os.path.dirname(os.path.dirname(HERE))
CL10, CI = LC.CL10, {c: i for i, c in enumerate(LC.CL10)}
SOLC_IDS, SOLC_MASK = frozenset(range(4547, 4554)), 4          # label_unified_v9.CONFIG solc_token_ids / solc_mask_id
csv.field_size_limit(10 ** 9)


def class_map():
    p = os.path.join(ROOT, 'external_benchmarks/_runs/v9_all/redteam_labels/class_map_v9_proposal.py')
    s = importlib.util.spec_from_file_location('class_map_v9_proposal', p); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
    return m.ANCHOR


def anchor_class(ANCHOR, vt, line):                                                     # = label_unified_v9.anchor_class
    c = ANCHOR.get(vt)
    if c == 'Timestamp_if_time_source_else_None':
        return 'Timestamp' if re.search(r'(?<![\w.])now(?![\w(])|\bblock\s*\.\s*timestamp\b', line or '') else None
    return c


def normalize(raw):                                                                    # = v11_repro.normalize (FIX_V4 off)
    t = re.sub(r'/\*.*?\*/', lambda m: '\n' * m.group(0).count('\n'), raw, flags=re.S)
    t = re.sub(r'//[^\n]*', '', t)
    return '\n'.join(x for x in t.split('\n') if x.strip()) + '\n'


def blank_comments(code):                                                              # = label_unified_v9.blank_comments_keep_bytes
    out, i, n = [], 0, len(code)
    blank = lambda s: ''.join(ch if ch == '\n' else ' ' * len(ch.encode('utf-8', 'surrogateescape')) for ch in s)
    while i < n:
        c = code[i]
        if code.startswith('//', i): j = code.find('\n', i); j = n if j < 0 else j; out.append(blank(code[i:j])); i = j; continue
        if code.startswith('/*', i): j = code.find('*/', i + 2); j = n if j < 0 else j + 2; out.append(blank(code[i:j])); i = j; continue
        if c in '"\'':
            j = i + 1
            while j < n and code[j] != c and code[j] != '\n': j += 2 if code[j] == '\\' else 1
            out.append(code[i:j + 1]); i = j + 1; continue
        out.append(c); i += 1
    return ''.join(out)


def body_hash(lines, a, b):
    return hashlib.sha1(re.sub(r'\s+', '', blank_comments('\n'.join(lines[a - 1:b]))).encode('utf-8', 'surrogateescape')).hexdigest()


def read_text(p):
    with open(p, 'rb') as f: return f.read().decode('utf-8', 'surrogateescape')


def read_json(p):
    with open(p, encoding='utf-8') as f: return json.load(f)


def write_json(p, o):
    with open(p, 'w', encoding='utf-8') as f: json.dump(o, f, indent=1)


def sha256f(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()


def sha256t(t):
    return hashlib.sha256(t.encode('utf-8', 'surrogateescape')).hexdigest()


def write_gz(path, rows):
    with open(path + '.tmp', 'wb') as fb, gzip.GzipFile(filename='', fileobj=fb, mode='wb', mtime=0) as g:
        for r in rows: g.write((json.dumps(r, sort_keys=True, separators=(',', ':')) + '\n').encode())
    os.replace(path + '.tmp', path)


def name_in(lines, name, a):
    """The function's name must stand on its first lines, otherwise the span belongs to another version of the file."""
    if not (0 < a <= len(lines)): return False
    head = '\n'.join(lines[a - 1:a + 2])
    return re.search(r'(?<![\w$])%s(?![\w$])' % re.escape(name or ''), head) is not None if name else False


# ------------------------------------------------------------------------------------------------------------------------ plan
def plan(a):
    os.makedirs(a.work + '/src', exist_ok=True); st = collections.Counter(); lost = collections.Counter(); rows = []
    for r in LC.rows_of(a.v1 + '/train.jsonl.gz'):
        if LC.is_mutant(r): st['mutant_rows_dropped'] += 1; continue
        if not LC.is_enrich(r): st['corpus_rows_kept'] += 1; continue
        st['enrich_rows'] += 1; r.pop('edges', None); r.pop('token_lines', None); r.pop('indices', None); rows.append(r)
    st['enrich_rows_val'] = sum(LC.is_enrich(r) for r in LC.rows_of(a.v1 + '/val.jsonl.gz'))
    if st['enrich_rows_val']: raise SystemExit('val holds %d enrich rows; this builder copies val unchanged. Stop.' % st['enrich_rows_val'])
    if a.pilot_per_class:                                                 # the same few files per class on every run; never use the result for training
        files = collections.defaultdict(set)
        for r in rows:
            for c, y, _ in LC.targets(r): files[c, y].add((LC.h01('pilot', r['content_sha256']), r['content_sha256']))
        pick = {s for v in files.values() for _, s in sorted(v)[:a.pilot_per_class]}; rows = [r for r in rows if r['content_sha256'] in pick]
        st['PILOT_rows'] = len(rows)
    need = {r['file_name'] for r in rows}; idx = collections.defaultdict(set)
    if a.source_map:
        with open(a.source_map, newline='') as f:
            for m in csv.DictReader(f, delimiter='\t'):
                if m['file_name'] in need: idx[m['file_name']].add(os.path.join(a.map_root, m['source_path']))
    for base in a.sources:
        for dp, _, fns in os.walk(base):
            for b in fns:
                if b in need: idx[b].add(os.path.join(dp, b))
    out = []; staged = {}; cache = {}
    for r in rows:
        k = (r['file_name'], r['content_sha256'])
        if k not in cache:
            # the v1 span indexes the text whose sha256 is content_sha256: the raw file or its v11_repro.normalize form
            hit = None; cands = [p for p in sorted(idx[k[0]]) if os.path.exists(p)]; texts = {}
            for p in cands:
                raw = read_text(p); texts[sha256t(raw)] = raw
                for t in (raw, normalize(raw)):
                    if sha256t(t) == k[1]: hit = hit or (raw, [t], 'sha')
            if hit is None and len(texts) == 1:                          # one version on disk, other bytes: accept only if the name is on the span
                raw = next(iter(texts.values())); hit = (raw, [raw, normalize(raw)], 'name')
            cache[k] = hit or ('no_source' if not cands else 'ambiguous_source')
        h = cache[k]
        if isinstance(h, str): st[h] += 1; why = h
        else:
            fn = r.get('fn'); base = None
            if fn: base = next((t for t in h[1] if name_in(t.split('\n'), fn[0], int(fn[1]))), None)
            why = 'no_fn' if not fn else 'fn_not_at_span' if base is None else None
            if why: st[why] += 1
        if why:
            for c, y, w in LC.targets(r): lost['%s|%s|%s' % (CL10[c], 'pos' if y else 'neg', why)] += 1
            continue
        raw = h[0]; name = 'v2_%s.sol' % sha256t(raw)[:24]; staged[name] = raw; st['source_by_' + h[2]] += 1
        out.append(dict(r, staged_name=name, fn_hash=body_hash(base.split('\n'), int(fn[1]), int(fn[2])), v1_row_id=r['row_id']))
    for nme, t in staged.items():
        with open(a.work + '/src/' + nme, 'wb') as f: f.write(t.encode('utf-8', 'surrogateescape'))
    write_gz(a.work + '/regen_labels.jsonl.gz', out)
    rep = dict(stats=dict(st), labels_lost_before_run=dict(sorted(lost.items())), files_to_run=len(staged), rows_to_rebuild=len(out))
    write_json(a.work + '/PLAN.json', rep); print(json.dumps(rep, indent=1)); return rep


# -------------------------------------------------------------------------------------------------------------------- assemble
def run_slices(run, staged, names):
    """(file, csv rows, hints, slice records, text) in the format of label_unified_v9.iter_sample_run."""
    by = collections.defaultdict(list)
    with open(run + '/slices/integrated_dataset_SLICED.csv', newline='') as f:
        for r in csv.DictReader(f):
            if r['file_name'] in names: by[r['file_name']].append(r)
    for fn in sorted(by):
        text = read_text(os.path.join(staged, fn)); hp = '%s/hints/%s.json' % (run, fn); hints = read_json(hp) if os.path.exists(hp) else {}
        rp = '%s/hints/_slice_text/%s.json' % (run, hashlib.sha1(blank_comments(text).encode('utf-8', 'surrogateescape')).hexdigest())
        yield fn, by[fn], hints, read_json(rp)['slices'] if os.path.exists(rp) else [], text


def locate(lab, spans, lines):
    """-> (span, how) in the staged file."""
    same = [s for s in spans if s[0] == lab['fn'][0]]
    exact = [s for s in same if body_hash(lines, s[1], s[2]) == lab['fn_hash']]
    if len({(s[1], s[2]) for s in exact}) == 1: return exact[0], 'text'
    if exact: return None, 'fn_duplicated'
    if len({(s[1], s[2]) for s in same}) == 1: return same[0], 'name'
    return None, 'fn_overloaded_and_changed' if same else 'fn_missing'


def merge(dst, src, c):
    """Copy label c of row src onto row dst. Positive beats weak positive beats negative; within a kind the larger weight wins."""
    def rank(r): return (2, r['w'][c]) if r['w'][c] > 0 and r['y'][c] else (1, r['w_weak'][c]) if r['w_weak'][c] > 0 and r['y_weak'][c] else (0, r['w'][c]) if r['w'][c] > 0 else (-1, 0)
    if rank(src) <= rank(dst): return
    for k in ('y', 'w', 'eval', 'tier', 'y_weak', 'w_weak', 'weak_tier'):
        if src.get(k) is not None and dst.get(k) is not None: dst[k][c] = src[k][c]
    if CL10[c] in (src.get('prov') or {}): dst['prov'][CL10[c]] = src['prov'][CL10[c]]


def assemble(a):
    if os.path.realpath(a.out) == os.path.realpath(a.v1): raise SystemExit('--out must not be the v1 directory')
    ANCHOR = class_map(); st = collections.Counter(); lost = collections.Counter(); moved = collections.Counter()
    labs = collections.defaultdict(list)
    for r in LC.rows_of(a.work + '/regen_labels.jsonl.gz'): labs[r['staged_name']].append(r)
    vseq = set(); vgrp = set()
    for r in LC.rows_of(a.v1 + '/val.jsonl.gz'): vseq.add(LC.seq_hash(r['indices'])); vgrp.add(str(r['group_id']))
    new = {}; seen_files = set()
    def lose(lab, why, cs=None):
        for c, y, w in LC.targets(lab):
            if cs is None or c in cs: lost['%s|%s|%s' % (CL10[c], 'pos' if y else 'neg', why)] += 1
    for fn, rows, hints, recs, text in run_slices(a.run, a.staged, set(labs)):
        seen_files.add(fn); lines = text.split('\n'); spans = [(s[0], int(s[1]), int(s[2])) for s in hints.get('injected') or []]
        q = collections.defaultdict(list); sl = []
        for x in recs: q[(x['anchor_line'], x['vuln_type'])].append(x)
        for k, r in enumerate(rows):
            al = int(float(r['anchor_line'] or 0)); vt = r['anchor_vuln_type']; l = q.get((al, vt)); rec = l.pop(0) if l else {}
            if not 0 < al <= text.rstrip('\n').count('\n') + 1: st['slice_beyond_eof_dropped'] += 1; continue      # label_rules_v9.keep_row
            ids = [int(x) for x in r['indices'].split(',') if x.strip()]; tl = rec.get('token_lines')
            if r.get('tokenization_source') != 'anchor_slice': st['slice_not_anchor_slice_dropped'] += 1; continue
            if not rec.get('edges'): st['slice_without_edges_dropped'] += 1; continue
            if not tl or len(tl) != len(ids): st['slice_token_lines_bad_dropped'] += 1; continue
            sl.append(dict(k=k, line=al, vt=vt, cls=anchor_class(ANCHOR, vt, lines[al - 1] if 0 < al <= len(lines) else ''), rec=rec, csv=r,
                           ids=[SOLC_MASK if i in SOLC_IDS else i for i in ids], nsolc=sum(i in SOLC_IDS for i in ids)))
        for lab in labs[fn]:
            if str(lab['group_id']) in vgrp: st['label_rows_group_in_val'] += 1; lose(lab, 'group_in_val'); continue
            sp, how = locate(lab, spans, lines)
            if sp is None: lose(lab, how); continue
            st['fn_found_by_' + how] += 1; inside = [s for s in sl if sp[1] <= s['line'] <= sp[2]]
            for c, y, w in LC.targets(lab):
                tgt = [s for s in inside if s['cls'] == CL10[c]]
                fe = [s for s in inside if s['vt'] == 'FunctionEntry']
                if fe: tgt = tgt + [min(fe, key=lambda s: (s['line'], s['k']))]
                if not tgt: lose(lab, 'no_slice', {c}); continue
                ok = 0
                for s in tgt:
                    h = LC.seq_hash(s['ids'])
                    if h in vseq: continue
                    ok += 1
                    if h not in new:
                        r, rec = s['csv'], s['rec']; sha = sha256t(text)
                        new[h] = dict(row_id='%s:%04d' % (sha[:24], s['k']), content_sha256=sha, file_name=fn, chunk=None, split='train', group_id=lab['group_id'],
                                      indices=s['ids'], token_lines=rec['token_lines'], edges=rec['edges'], line_order=rec.get('line_order'),
                                      slice_lines=[int(x) for x in (r.get('slice_lines') or '').split(',') if x.strip().lstrip('-').isdigit()],
                                      n_tokens=len(s['ids']), solc_masked=s['nsolc'], anchor=dict(line=s['line'], vuln_type=s['vt'], cls=s['cls'],
                                      pattern_id=r.get('anchor_pattern_id', ''), tier=r.get('anchor_tier', '')), slice_method=r.get('slice_method', ''),
                                      tokenization_source=r['tokenization_source'], fn=[sp[0], sp[1], sp[2]], y=[0] * 10, w=[0.0] * 10, eval=[0] * 10,
                                      tier=[''] * 10, join=[''] * 10, y_weak=[0] * 10, w_weak=[0.0] * 10, weak_tier=[''] * 10, tod_slippage=0.0, prov={},
                                      pragma_era=lab.get('pragma_era'), ast_mode=hints.get('ast_mode') or 'none', solc_version=hints.get('solc_version'),
                                      template_id=None, src_kind=lab.get('src_kind'), family=lab.get('family'), dup_count=1, v2_origin='regen', v1_row_ids=[])
                    d = new[h]; merge(d, lab, c); d['join'][c] = 'J2_regen'
                    if lab['v1_row_id'] not in d['v1_row_ids']: d['v1_row_ids'].append(lab['v1_row_id'])
                if ok: moved['%s|%s' % (CL10[c], 'pos' if y else 'neg')] += 1
                else: lose(lab, 'sequence_in_val', {c})
    for fn in set(labs) - seen_files:
        for lab in labs[fn]: lose(lab, 'file_not_in_run')
    # sequences that already exist as corpus rows: labels are merged into the corpus row; F4: positive anywhere -> negative nowhere
    pos = collections.defaultdict(set)
    is_pos = lambda r, c: (r['w'][c] > 0 and r['y'][c] == 1) or (r['w_weak'][c] > 0 and r['y_weak'][c] == 1)
    for h, r in new.items(): pos[h] |= {c for c in range(10) if is_pos(r, c)}
    keep = lambda r: not LC.is_enrich(r) and not LC.is_mutant(r)
    for r in LC.rows_of(a.v1 + '/train.jsonl.gz'):
        if keep(r) and LC.seq_hash(r['indices']) in new: pos[LC.seq_hash(r['indices'])] |= {c for c in range(10) if is_pos(r, c)}
    def f4(r, h):
        for c in pos.get(h, ()):
            if not is_pos(r, c) and r['w'][c] > 0: r['w'][c] = 0.0; st['F4_negative_removed'] += 1
        return r
    used = set()
    def owasp(r):                                                       # group targets, same rule as build_split_v9
        G = {'SC01': ('AccessControl', 'TOD'), 'SC05': ('Reentrancy',), 'SC06': ('UncheckedCall', 'UnusedReturn', 'CallToUnknown'), 'SC08': ('IntegerOU',), 'SC10': ('DoS', 'DoSGas')}
        r['owasp_y'] = []; r['owasp_mask'] = []
        for g in ('SC01', 'SC05', 'SC06', 'SC08', 'SC10'):
            m = [CI[c] for c in G[g]]; p = any(r['y'][i] and r['w'][i] > 0 for i in m)
            r['owasp_y'].append(int(p)); r['owasp_mask'].append(int(p or all(r['w'][i] > 0 and not r['y'][i] for i in m)))
        return r
    def stream():
        for r in LC.rows_of(a.v1 + '/train.jsonl.gz'):
            if not keep(r): continue
            h = LC.seq_hash(r['indices'])
            if h in new:
                for c in range(10): merge(r, new[h], c)
                used.add(h); st['regen_merged_into_corpus_row'] += 1; r = owasp(f4(r, h))
            st['corpus_rows'] += 1; yield r
        for h in sorted(set(new) - used): st['regen_rows'] += 1; yield owasp(f4(new[h], h))
    os.makedirs(a.out, exist_ok=True)
    write_gz(a.out + '/train.jsonl.gz', stream()); shutil.copyfile(a.v1 + '/val.jsonl.gz', a.out + '/val.jsonl.gz')
    man = dict(stats=dict(sorted(st.items())), labels_moved=dict(sorted(moved.items())), labels_lost=dict(sorted(lost.items())),
               sha256={s: sha256f('%s/%s.jsonl.gz' % (a.out, s)) for s in ('train', 'val')}, plan=read_json(a.work + '/PLAN.json'))
    write_json(a.out + '/BUILD_MANIFEST.json', man); print(json.dumps({k: man[k] for k in man if k != 'plan'}, indent=1)); return man


def main():
    ap = argparse.ArgumentParser(); s = ap.add_subparsers(dest='cmd', required=True)
    p = s.add_parser('plan'); p.add_argument('--v1', required=True); p.add_argument('--work', required=True); p.add_argument('--sources', nargs='+', required=True)
    p.add_argument('--source-map'); p.add_argument('--map-root', default='.')
    p.add_argument('--pilot-per-class', type=int, default=0, help='small part: N files per class with positives and N with negatives')
    p = s.add_parser('assemble')
    for k in ('v1', 'work', 'run', 'staged', 'out'): p.add_argument('--' + k, required=True)
    a = ap.parse_args(); (plan if a.cmd == 'plan' else assemble)(a)


if __name__ == '__main__': main()
