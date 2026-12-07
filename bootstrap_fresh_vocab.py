#!/usr/bin/env python3
"""
bootstrap_fresh_vocab.py
================================================================================
vocab_v7_final.json hien da GAN NHU DAY (100,171/100,189 slot, chi con 18
WAITING) - toan bo do la con so tich luy TU TRUOC KHI co identifier
canonicalization (item #2, cai_thien.txt). Neu chay full corpus tiep tuc tren
vocab nay: (1) embedding table van to nhu cu (~100K hang) du >99% khong con
dung den, mat het loi ich giam vocab da do (93.5%); (2) gan het cho de mo
rong, rui ro tran vocab neu gap token hop le chua co san.

Script nay tao vocab MOI, NHO, dung dinh dang VocabUpdater (metadata/TOKEN/
WAITING) de dam bao tuong thich - gom san:
  - 5 token dac biet (pad/unk/sos/eos/mask)
  - Cac token gop nhom operator (<PAREN>,<PUNC>,<ARITH>,<ASSIGN>,<CMP>,
    <BLOCK>,<WS>,<space>,<newline>,<tab>)
  - Literal token (<NUM>,<ADDR>,<HEX>,<STR>)
  - VULN_START/VULN_END (marker anchor) + "_" (modifier placeholder)
  - SOLIDITY_RESERVED_WORDS + PRESERVED_FUNCTION_NAMES (tu tokenizer.py)
  - VAR_1..max_canonical_vars, FUNC_1..max_canonical_funcs (danh sach co
    dinh, sinh boi canonicalization) + <VAR_OVF>/<FUNC_OVF>
  - 1 buffer WAITING rong de VocabUpdater co the them token moat that su
    can thiet (ten preserved chua liet ke het, punctuation hiem...)

CACH DUNG:
    python3 bootstrap_fresh_vocab.py --output vocab_v8_canonical.json
================================================================================
"""
import argparse
import json
from datetime import datetime
from pathlib import Path

from tokenizer import SOLIDITY_RESERVED_WORDS, PRESERVED_FUNCTION_NAMES


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", default="vocab_v8_canonical.json")
    ap.add_argument("--max-canonical-vars", type=int, default=64)
    ap.add_argument("--max-canonical-funcs", type=int, default=32)
    ap.add_argument("--waiting-buffer-size", type=int, default=4000)
    args = ap.parse_args()

    special_tokens = ['<pad>', '<unk>', '<sos>', '<eos>', '<mask>']
    grouped_tokens = [
        '<PAREN>', '<PUNC>', '<ARITH>', '<ASSIGN>', '<CMP>', '<BLOCK>', '<WS>',
        '<space>', '<newline>', '<tab>',
    ]
    literal_tokens = ['<NUM>', '<ADDR>', '<HEX>', '<STR>']
    # normalize_token() chi gop nhom ;,. -> <PUNC> | +-*/ -> <ARITH> | = -> <ASSIGN>
    # | <> -> <CMP> | {} -> <BLOCK> | () -> <PAREN>. Cac ky tu don con lai ma
    # primary_tokenizer co the sinh ra (xem 'single_char' pattern) KHONG duoc
    # gop nhom, di thang vao vocab nhu chinh no - seed san de tranh <unk> som
    # luc moi bat dau chay (da doi chieu, deu co that trong vocab_v7_final.json).
    ungrouped_operators = ['!', '&', '|', '^', '%', '~', '?', ':', '[', ']']
    marker_tokens = ['VULN_START', 'VULN_END', '_']
    canonical_tokens = (
        [f'VAR_{i}' for i in range(1, args.max_canonical_vars + 1)]
        + [f'FUNC_{i}' for i in range(1, args.max_canonical_funcs + 1)]
        + ['<VAR_OVF>', '<FUNC_OVF>']
    )
    reserved = sorted(SOLIDITY_RESERVED_WORDS)
    # _canonicalize_identifiers() so khop PRESERVED_FUNCTION_NAMES khong phan
    # biet hoa/thuong (tok.lower() in PRESERVED_FUNCTION_NAMES) NHUNG giu
    # nguyen tok THEO DUNG CASE xuat hien trong code goc (out.append(tok),
    # khong phai tok.lower()) - vd ca "onlyOwner" (thuong dung nhat) lan
    # "OnlyOwner"/"burn"/"Burn" deu duoc giu nguyen nhung la 2 CHUOI KHAC
    # NHAU trong vocab. Seed san ca dang lowercase LAN Title-case (chu dau
    # viet Hoa) - 2 quy uoc dat ten pho bien nhat trong corpus nay (da thay
    # qua vi du that: "onlyOwner", "Burn", "Mint", "Ownable").
    preserved_funcs = set()
    for name in PRESERVED_FUNCTION_NAMES:
        preserved_funcs.add(name)
        preserved_funcs.add(name[0].upper() + name[1:])
    preserved_funcs = sorted(preserved_funcs)

    ordered = (
        special_tokens + grouped_tokens + literal_tokens + ungrouped_operators
        + marker_tokens + canonical_tokens + reserved + preserved_funcs
    )
    # Loai trung (vd 1 tu vua nam trong reserved vua nam trong preserved_funcs)
    seen = set()
    dedup_ordered = []
    for t in ordered:
        if t not in seen:
            seen.add(t)
            dedup_ordered.append(t)

    token_to_id = {t: i for i, t in enumerate(dedup_ordered)}
    n_token = len(token_to_id)

    waiting_start = n_token
    waiting_end = n_token + args.waiting_buffer_size - 1
    waiting_to_id = {
        f'token_{i:05d}': waiting_start + i
        for i in range(args.waiting_buffer_size)
    }

    vocab = {
        "metadata": {
            "total_tokens": n_token,
            "token_count": n_token,
            "waiting_count": len(waiting_to_id),
            "placeholder_count": 0,
            "max_index": waiting_end,
            "last_updated": datetime.now().isoformat(),
            "version": "8.0-canonical-fresh",
            "preprocessing_enabled": True,
            "frequency_capping_enabled": False,
            "punctuation_grouping_enabled": True,
            "statistics": {
                "note": "Fresh vocab bootstrapped after item #2 (identifier "
                        "canonicalization, cai_thien.txt) - xem "
                        "bootstrap_fresh_vocab.py va SOLIDITY_RESERVED_WORDS/"
                        "PRESERVED_FUNCTION_NAMES trong tokenizer.py cho danh "
                        "sach day du token duoc seed san.",
            },
            "config": {
                "min_freq": 20,
                "initial_vocab_size": n_token,
                "waiting_buffer_size": args.waiting_buffer_size,
                "total_vocab_capacity": waiting_end + 1,
                "waiting_start_id": waiting_start,
                "waiting_end_id": waiting_end,
                "coverage_target": 0.95,
                "punctuation_grouping": True,
                "auto_adjusted": False,
            },
            "updater_info": {
                "description": "Use VocabUpdater to dynamically expand vocab from WAITING buffer",
                "mechanism": "Track new tokens -> promote to TOKEN -> remove from WAITING",
                "integration": "See VocabUpdater_v2.py",
                "safety": "WAITING IDs don't overlap with TOKEN (by construction)",
            },
            "updater_stats": {
                "tokens_promoted": 0,
                "waiting_consumed": 0,
                "update_count": 0,
                "last_update": None,
                "saves_performed": 0,
            },
        },
        "TOKEN": token_to_id,
        "WAITING": waiting_to_id,
    }

    out_path = Path(args.output)
    out_path.write_text(json.dumps(vocab, indent=2, ensure_ascii=False))
    print(f"Da tao vocab moi: {out_path}")
    print(f"  TOKEN: {n_token:,} (special={len(special_tokens)}, grouped={len(grouped_tokens)}, "
          f"literal={len(literal_tokens)}, marker={len(marker_tokens)}, "
          f"canonical={len(canonical_tokens)}, reserved={len(reserved)}, "
          f"preserved_funcs={len(preserved_funcs)}, sau dedup={n_token})")
    print(f"  WAITING: {len(waiting_to_id):,} slot du de mo rong")
    print(f"  Tong dung luong: {waiting_end + 1:,} (so voi vocab_v7_final.json cu: 100,189)")


if __name__ == "__main__":
    main()
