#!/usr/bin/env python3
"""
function_keys.py
================================================================================
(2026-11-12) KHOA HAM dung de phat hien ro ri do trung lap ham giua tap huan luyen va
tap kiem tra (xem reports/Ro ri do trung lap ham.md).

khoa = token cua HAM chua anchor (eval_token_v2_tfidf.function_source + tokenize che do
       '+delims': bo chu thich, doi ten dinh danh nhat quan VAR_n / FUNC_n, giu tu khoa,
       ham dung san va TUNG toan tu) + '||' + loai anchor.
Hai slice cung khoa = cung 1 ham (sau chuan hoa) bi bao cung 1 loai loi -> neu 1 o train,
1 o test thi la ro ri.

Dung trong Python:
    from function_keys import slice_keys
    keys = slice_keys(df, src_dir)       # df can cot file_name, anchor_line, anchor_vuln_type
CLI (in ra file khoa, moi dong 1 khoa, theo thu tu dong cua CSV, chi cac slice co anchor):
    python3 function_keys.py --csv <slices.csv> --src <thu muc .sol da stage> --out keys.txt
So sanh 2 tap:
    python3 function_keys.py --csv A.csv --src A_src --compare-csv B.csv --compare-src B_src
================================================================================
"""
import argparse
import os
import re

import numpy as np

import eval_token_v2_tfidf as E

DEFAULT_VOCAB = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'external_benchmarks', 'handlabel_slices_v2', 'vocab_run.json')


def keep_words(vocab_path=DEFAULT_VOCAB):
    import json
    with open(vocab_path, encoding='utf-8') as f:
        v = json.load(f)
    return {t for t in v.get('TOKEN', v) if re.fullmatch(r'[A-Za-z_$][\w$]*', t) and not re.fullmatch(r'(?:VAR|FUNC)_\d+', t)}


def slice_keys(df, src_dir, keep=None):
    keep = keep if keep is not None else keep_words()
    cache, out = {}, []
    for name, line, t in zip(df['file_name'], df['anchor_line'].fillna(0).astype(int), df['anchor_vuln_type'].fillna('')):
        if name not in cache:
            with open(os.path.join(src_dir, name), encoding='utf-8', errors='replace') as f:
                cache[name] = E._COMMENT_RE.sub(lambda m: re.sub(r'[^\n]', ' ', m.group()), f.read()).split('\n')
        out.append(' '.join(E.tokenize(E.function_source(cache[name], line), keep, '+delims')) + '||' + str(t))
    return np.array(out, dtype=object)


def _load(csv):
    import pandas as pd
    df = pd.read_csv(csv, low_memory=False)
    return df[df['tokenization_source'] == 'anchor_slice'].reset_index(drop=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--csv', required=True)
    ap.add_argument('--src', required=True)
    ap.add_argument('--out', default=None)
    ap.add_argument('--compare-csv', default=None)
    ap.add_argument('--compare-src', default=None)
    a = ap.parse_args()
    keep = keep_words()
    ka = slice_keys(_load(a.csv), a.src, keep)
    print(f"{len(ka)} slice, {len(set(ka))} khoa khac nhau")
    if a.out:
        with open(a.out, 'w', encoding='utf-8') as f:
            f.write('\n'.join(ka) + '\n')
    if a.compare_csv:
        kb = slice_keys(_load(a.compare_csv), a.compare_src, keep)
        hit = np.isin(kb, list(set(ka)))
        print(f"tap so sanh: {int(hit.sum())}/{len(kb)} slice ({100 * hit.mean():.1f}%) co khoa trung voi tap --csv")


if __name__ == '__main__':
    main()
