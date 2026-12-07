#!/usr/bin/env python3
"""
eval_token_v2_tfidf.py
================================================================================
(2026-11-11) Do xem viec bo token hien tai GOP toan tu co lam mat thong tin khong,
TRUOC khi sua tokenizer.py / chay lai pipeline.

Bo token hien tai (v1, 455 token): moi toan tu so hoc -> <ARITH>, moi phep so sanh
-> <CMP>, moi phep gan -> <ASSIGN>, ( va ) -> <PAREN>, { va } -> <BLOCK>,
'.' ';' ',' -> <PUNC>, moi so -> <NUM>.

Cach do (cung bai toan, cung fold, cung TF-IDF + logistic regression voi
train_gold_slices.py): lay MA NGUON cua ham chua anchor (bo chu thich, dong anchor
boc VULN_START / VULN_END), tach token bang 1 bo tach nho trong file nay o cac che do:
    v1like   gop toan tu / ngoac / dau cau / so GIONG v1          (moc cong bang)
    +ops     nhu v1like nhung giu NGUYEN tung toan tu (+ - * / < >= == += ...)
    +delims  them: ngoac co chieu ( ) { }, tach rieng . ; ,
    v2       them: so chia nhom theo do lon (0, 1, 2, nho, vua, lon)
va so voi 'slice_v1' = cot indices cua CSV (slice that cua pipeline, token v1).
Dinh danh trong moi che do deu doi ten nhat quan VAR_n / FUNC_n nhu v1; tu khoa va
ham dung san (co trong vocab v1) giu nguyen.

CACH DUNG:
    python3 eval_token_v2_tfidf.py
Khong sua tokenizer.py; khong can GPU.
================================================================================
"""
import argparse
import json
import os
import re

import numpy as np
from sklearn.metrics import average_precision_score
from sklearn.model_selection import StratifiedGroupKFold

import train_gold_slices as G

_COMMENT_RE = re.compile(r'//[^\n]*|/\*.*?\*/', re.S)
_FUNC_RE = re.compile(r'\b(?:function\b|constructor\s*\(|modifier\s+\w|fallback\s*\(|receive\s*\()')
_LEX_RE = re.compile(
    r'(?P<str>"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\')'
    r'|(?P<addr>0x[0-9a-fA-F]{40}\b)'
    r'|(?P<hex>0x[0-9a-fA-F]+)'
    r'|(?P<num>\d[\d_]*(?:\.\d+)?(?:[eE]\d+)?)'
    r'|(?P<word>[A-Za-z_$][\w$]*)'
    r'|(?P<op>>>>=|>>=|<<=|\*\*|\+\+|--|\+=|-=|\*=|/=|%=|\|=|&=|\^=|==|!=|<=|>=|&&|\|\||<<|>>|=>|->|[-+*/%=<>!&|^~?:\[\](){}.;,])')

_ARITH = {'+', '-', '*', '/', '**', '++', '--'}
_CMP = {'<', '>', '<=', '>=', '==', '!='}
_ASSIGN = {'=', '+=', '-=', '*=', '/=', '%=', '|=', '&=', '^=', '>>=', '<<=', '>>>='}
MODES = ('v1like', '+ops', '+delims', 'v2')


def _number_bucket(text):
    try:
        v = float(text.replace('_', ''))
    except ValueError:
        return 'NUM_BIG'
    if v in (0, 1, 2):
        return f'NUM_{int(v)}'
    return 'NUM_SMALL' if v <= 255 else 'NUM_MED' if v <= 1e6 else 'NUM_BIG'


def tokenize(code, keep_words, mode):
    """Chuoi token cua `code` theo che do `mode`; dinh danh -> VAR_n / FUNC_n theo thu tu xuat hien."""
    keep_ops, keep_delims, bucket_nums = mode != 'v1like', mode in ('+delims', 'v2'), mode == 'v2'
    names, out = {}, []
    for m in _LEX_RE.finditer(code):
        kind, text = m.lastgroup, m.group()
        if kind == 'str':
            out.append('<STR>')
        elif kind == 'addr':
            out.append('<ADDR>')
        elif kind == 'hex':
            out.append('<HEX>')
        elif kind == 'num':
            out.append(_number_bucket(text) if bucket_nums else '<NUM>')
        elif kind == 'word':
            if text in keep_words:
                out.append(text)
            else:
                is_call = code[m.end():m.end() + 8].lstrip().startswith('(')
                key = ('FUNC' if is_call else 'VAR', text)
                if key not in names:
                    names[key] = f"{key[0]}_{sum(1 for k in names if k[0] == key[0]) + 1}"
                out.append(names[key])
        elif text in _ARITH:
            out.append(text if keep_ops else '<ARITH>')
        elif text in _CMP:
            out.append(text if keep_ops else '<CMP>')
        elif text in _ASSIGN:
            out.append(text if keep_ops else '<ASSIGN>')
        elif text in '()':
            out.append(text if keep_delims else '<PAREN>')
        elif text in '{}':
            out.append(text if keep_delims else '<BLOCK>')
        elif text in '.;,':
            out.append(text if keep_delims else '<PUNC>')
        else:
            out.append(text)
    return out


def function_source(lines, anchor_line):
    """Ma cua ham chua anchor_line (tinh tu 1), dong anchor boc VULN_START / VULN_END; khong thay ham thi +-15 dong."""
    a = min(max(anchor_line - 1, 0), len(lines) - 1)
    start = a
    while start > 0 and not _FUNC_RE.search(lines[start]):
        start -= 1
    end = None
    if _FUNC_RE.search(lines[start]):
        depth, seen = 0, False
        for i in range(start, len(lines)):
            depth += lines[i].count('{') - lines[i].count('}')
            seen = seen or '{' in lines[i]
            if (seen and depth <= 0) or (not seen and ';' in lines[i]):
                end = i
                break
    if end is None or end < a:
        start, end = max(a - 15, 0), min(a + 15, len(lines) - 1)
    return '\n'.join((' VULN_START ' + lines[i] + ' VULN_END ') if i == a else lines[i] for i in range(start, end + 1))


def main():
    base = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'external_benchmarks', 'handlabel_slices')
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--csv', default=os.path.join(base, 'handlabel_slices.csv'))
    ap.add_argument('--vocab', default=os.path.join(base, 'vocab_run.json'))
    ap.add_argument('--src', default=os.path.join(base, 'src', 'NonVulnerable'))
    ap.add_argument('--seeds', default='42')
    ap.add_argument('--folds', type=int, default=5)
    ap.add_argument('--max-len', type=int, default=512)
    ap.add_argument('--group-jaccard', type=float, default=0.7)
    ap.add_argument('--output', default=os.path.join(base, 'token_v2_tfidf_results.json'))
    args = ap.parse_args()
    args.context = False

    df, X, aux, y, groups, types_, _, _ = G.load_data(args)
    anchor_types = df['anchor_vuln_type'].fillna('').values
    certain = (y == 1) | (df['file_dasp'].fillna('').astype(str).values == '')
    aux_lin = G.linear_aux(aux, None)
    with open(args.vocab, encoding='utf-8') as f:
        vocab = json.load(f)
    keep_words = {t for t in vocab.get('TOKEN', vocab) if re.fullmatch(r'[A-Za-z_$][\w$]*', t)
                  and not re.fullmatch(r'(?:VAR|FUNC)_\d+', t)}

    cache, sources = {}, []
    for name, line in zip(df['file_name'], df['anchor_line'].fillna(0).astype(int)):
        if name not in cache:
            with open(os.path.join(args.src, name), encoding='utf-8', errors='replace') as f:
                cache[name] = _COMMENT_RE.sub(lambda m: re.sub(r'[^\n]', ' ', m.group()), f.read()).split('\n')
        sources.append(function_source(cache[name], line))
    texts = {'slice_v1': df['indices'].astype(str).str.replace(',', ' ').values}
    for mode in MODES:
        toks = [tokenize(s, keep_words, mode) for s in sources]
        texts[mode] = np.array([' '.join(t) for t in toks], dtype=object)
        print(f"{mode:8s} so loai token: {len({w for t in toks for w in t}):5d} | token/mau trung vi: {int(np.median([len(t) for t in toks]))}")
    names = list(texts)

    results = {'args': vars(args), 'n_slices': len(y), 'runs': []}
    for seed in [int(s) for s in args.seeds.split(',')]:
        folds = list(StratifiedGroupKFold(args.folds, shuffle=True, random_state=seed).split(X, y, groups))
        prob = {m: np.full(len(y), np.nan) for m in names}
        pred = {m: np.zeros(len(y), bool) for m in names}
        for k, (trva, te) in enumerate(folds, 1):
            g = np.unique(groups[trva])       # cung cach tach val voi train_gold_slices.py
            val_groups = set(np.random.RandomState(seed * 100 + k).choice(g, max(1, int(0.15 * len(g))), replace=False))
            is_val = np.array([x in val_groups for x in groups[trva]])
            tr, va = trva[~is_val], trva[is_val]
            line = []
            for m in names:
                p_va, p_te, _ = G.train_tfidf(texts[m], aux_lin, y, tr, va, te)
                th = G.best_threshold(y[va], p_va)
                prob[m][te], pred[m][te] = p_te, p_te >= th
                line.append(f"{m} {average_precision_score(y[te], p_te):.3f}")
            print(f"[seed {seed} fold {k}/{len(folds)}] AP_test: " + ' | '.join(line), flush=True)
        for m in names:
            rows = G.report(f"{m} (seed {seed})", y, prob[m], pred[m], anchor_types, certain)
            results['runs'].append({'model': m, 'seed': seed, 'table': rows})
        with open(args.output, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=1)

    print(f"\n== Tom tat (dong '(tat ca)', trung binh qua {len(args.seeds.split(','))} seed)")
    for m in names:
        ap_ = [r['table'][0]['AP'] for r in results['runs'] if r['model'] == m]
        f1_ = [r['table'][0]['F1'] for r in results['runs'] if r['model'] == m]
        print(f"  {m:9s} AP {np.mean(ap_):.3f} | F1 {np.mean(f1_):.3f}")
    print(f"Da ghi {args.output}")


if __name__ == '__main__':
    main()
