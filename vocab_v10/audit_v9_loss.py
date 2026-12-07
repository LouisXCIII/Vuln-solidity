"""TRAIN-only audit: what information does the v11/v9 tokenizer erase between the vulnerable and the fixed side of a pair?
Unit of comparison = each changed region, viewed the way the model sees it: the enclosing function (or modifier/constructor)
if the hunk lies inside one, else the hunk lines themselves (state variables, events, inheritance...).
For each changed region: canonical (model) tokens before vs after, and raw tokens (canonicalisation off) before vs after.
A region is ERASED if the raw tokens differ but the canonical tokens are identical; a pair is ERASED if every changed region is.
Every raw token that changes is classified: ident_kept (in vocab), ident_canon (-> VAR_n/FUNC_n), number, hex, string, other.
Non-train rows are skipped from their text before json parsing (never materialised).
Usage: python3 -I audit_v9_loss.py PAIR_CONTRACT_V3.jsonl.gz OUT.json"""
import sys, os, gzip, json, re, difflib, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import load_tok as L
from windows_copy import functions

CAN = load = None
t_can, t_raw = L.make(True), L.make(False)
VOCAB = set(json.load(open(os.path.join(L.HERE, 'src', 'vocab_v9.json')))['TOKEN'])
IDENT = re.compile(r'^[A-Za-z_]\w*$'); NUM = re.compile(r'^\d'); HEXRE = re.compile(r'^0x[0-9a-fA-F]+$')

def classify(raw_tok):
    if raw_tok == '<STR>' or raw_tok.startswith('"') or raw_tok.startswith("'"): return 'string'
    if raw_tok in ('<HEX>',) or HEXRE.match(raw_tok): return 'hex'
    if raw_tok in ('<NUM>', '<ADDR>') or NUM.match(raw_tok): return 'number'
    if IDENT.match(raw_tok): return 'ident_kept' if raw_tok in VOCAB else 'ident_canon'
    return 'other'

def region_text(lines, fn_spans, lo, hi):
    """enclosing function span for line range [lo,hi] (1-based), else the lines themselves"""
    for s, e in fn_spans:
        if s <= lo and hi <= e: return '\n'.join(lines[s - 1:e]), 'function'
    return '\n'.join(lines[lo - 1:hi]), 'outside'

def main(src, dst):
    st = collections.Counter(); per_class = collections.Counter(); only_class = collections.Counter(); examples = collections.defaultdict(list)
    pair_erased = 0; pairs = 0; regions = 0; regions_erased = 0
    with gzip.open(src, 'rt') as fh:
        for line in fh:
            if '"split": "train"' not in line: continue
            r = json.loads(line)
            if r.get('split') != 'train' or not r.get('usable', True): continue
            LB, LA = r['before_file'].split('\n'), r['after_file'].split('\n')
            fB, fA = functions(r['before_file']), functions(r['after_file'])
            sm = difflib.SequenceMatcher(a=LB, b=LA, autojunk=False)
            hunks = [op for op in sm.get_opcodes() if op[0] != 'equal']
            if not hunks: st['no_line_diff'] += 1; continue
            pairs += 1; all_erased = True; seen = set()
            for tag, i1, i2, j1, j2 in hunks:
                lo_b, hi_b = i1 + 1, max(i2, i1 + 1); lo_a, hi_a = j1 + 1, max(j2, j1 + 1)
                tb, kb = region_text(LB, fB, lo_b, min(hi_b, len(LB)))
                ta, ka = region_text(LA, fA, lo_a, min(hi_a, len(LA)))
                if (tb, ta) in seen: continue
                seen.add((tb, ta)); regions += 1; st['region_' + kb] += 1
                cb, ca = list(t_can.tokenize(tb)), list(t_can.tokenize(ta))
                rb, ra = list(t_raw.tokenize(tb)), list(t_raw.tokenize(ta))
                if rb == ra: st['region_raw_identical'] += 1; continue   # whitespace/comment-only change
                changed = []
                for op, a1, a2, b1, b2 in difflib.SequenceMatcher(a=rb, b=ra, autojunk=False).get_opcodes():
                    if op != 'equal': changed += rb[a1:a2] + ra[b1:b2]
                classes = {classify(x) for x in changed}
                for c in classes: per_class[c] += 1
                if cb == ca:
                    regions_erased += 1
                    key = '+'.join(sorted(classes)); only_class[key] += 1
                    if len(examples[key]) < 6:
                        examples[key].append(dict(fid=r['file_pair_id'], family=r['family'], kind=kb,
                                                  changed_raw=[x for x in changed][:16]))
                else:
                    all_erased = False
            pair_erased += all_erased
    out = dict(pairs_train=pairs, pairs_all_regions_erased=pair_erased, pct_pairs_erased=round(100 * pair_erased / max(pairs, 1), 2),
               regions=regions, regions_erased=regions_erased, pct_regions_erased=round(100 * regions_erased / max(regions, 1), 2),
               regions_by_kind={k: v for k, v in st.items()}, regions_with_changed_token_class=dict(per_class),
               erased_regions_by_changed_classes=dict(only_class.most_common()), examples=examples)
    json.dump(out, open(dst, 'w'), indent=1)
    print(json.dumps({k: v for k, v in out.items() if k != 'examples'}, indent=1))
    for k, ex in examples.items():
        print('\n##', k)
        for e in ex[:4]: print('  ', e['family'], e['kind'], e['changed_raw'])

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
