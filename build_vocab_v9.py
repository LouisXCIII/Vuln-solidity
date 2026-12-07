#!/usr/bin/env python3
"""
build_vocab_v9.py  (2026-11-13, Kien truc su vocab - Ban 1)
================================================================================
Dung vocab_v9.json bang cach NOI THEM (append-only) token moi vao CUOI vocab goc
(mac dinh: vocab_v6_ops = dong ho "run" ma pipeline da sua dang dung: 426 token
seed cua bootstrap_fresh_vocab.py + 30 token promote o 426..455 + 30 toan tu o
4426..4455 + 'assembly' 4456). Giu nguyen dinh dang VocabUpdater
(metadata/TOKEN/WAITING) va GIU NGUYEN bo dem WAITING (456..4425) de VocabUpdater
van chay nhu thiet ke goc cua chu nhiem.

Bat bien (kiem tra trong --check):
  1. moi token cu: id KHONG doi; WAITING khong doi;
  2. id moi lien tiep tu max_id(goc)+1, khong trung TOKEN/WAITING;
  3. build tat dinh: khong timestamp, thu tu co dinh -> md5 on dinh (chay 2 lan cung md5);
  4. (neu dua --tokenizer) moi hang so V9 trong tokenizer deu co trong vocab.

Moi nhom token gan voi 1 co cua tokenizer (mac dinh TAT). Token cua co dang tat chi
la hang khong dung trong bang embedding (khong doi chuoi id cua du lieu cu).

Dung:
  python3 build_vocab_v9.py                       # dung + kiem tra
  python3 build_vocab_v9.py --check --tokenizer <dir chua tokenizer.py ban v9>
================================================================================
"""
import argparse
import hashlib
import json
import os
import sys
from collections import OrderedDict

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(HERE, 'external_benchmarks', 'vocab_v9')
DEFAULT_BASE = os.path.join(OUT_DIR, 'base_vocab_v6_ops.json')
BASE_MD5 = '42a0e1aa5c1135b78269c8b849b0f83c'  # md5 cua vocab_v6_ops.json (scratchpad Ban 1, 2026-11-12)
BUILD_STAMP = '2026-11-13T00:00:00'            # co dinh -> md5 on dinh

# NGUON (khai bao theo yeu cau Giam doc, T002): v9 KHONG dem tan suat tren bat ky corpus nao. Moi token moi lay tu
# dac ta Solidity/Yul, PRESERVED_FUNCTION_NAMES cua chu nhiem, GENERIC_ANCHORS (12 kind). Phu thuoc corpus DUY NHAT
# nam o base: 30 token id 426..455 do VocabUpdater promote (min_freq=20) trong lan chay handlabel_slices_v5
# (2.323 file nhan tay, ca phia TUNE lan TEST) - chi la ten preserved viet camelCase + 9 manh thap phan; ghi ro o day.
SOURCE_CORPUS = OrderedDict([
    ('new_tokens', 'none - spec-only (Solidity docs: units/globals/Yul/style guide; tokenizer.PRESERVED_FUNCTION_NAMES; '
                   'ANCHOR_GENERIC KINDS); KHONG doc sealed test, KHONG doc pool held-out'),
    ('base_corpus_dependence', 'ids 426..455 cua vocab_v6_ops: promote theo tan suat trong lan chay handlabel_slices_v5 '
                               '(external_benchmarks/handlabel_slices_v5/vocab_run.json md5 792da8448b7ab6245d665f3cf05749ce)'),
])
# P5 "option 3" (2026-11-13): GIU moi id, khong dung lai base; nguon goc tung id 426..455 (chi ghi MANIFEST,
# khong ghi vao vocab -> md5 vocab_v9.json khong doi). So lan sinh = 2.000 file pool (A+B), FIX_V3+KEEP_OPS.
FROZEN_STATUS = 'FROZEN-final 2026-11-13 (P5 option 3): khong them/bot/doi id nua; ban sau phai la v10 append-only'
BASE_PROVENANCE = OrderedDict([
    ('onlyOwner', 'SPEC OZ Ownable'), ('balanceOf', 'SPEC EIP-20/EIP-721'), ('totalSupply', 'SPEC EIP-20'),
    ('transferFrom', 'SPEC EIP-20/EIP-721'), ('onlyAdministrator', 'CORPUS (PoWH/P3D clone) - han che'),
    ('safeAdd', 'SPEC SafeMath kieu cu'), ('increaseApproval', 'SPEC OZ StandardToken 1.x'),
    ('decreaseApproval', 'SPEC OZ StandardToken 1.x'), ('0.4', 'DEPRECATED decimal'), ('burnFrom', 'SPEC OZ ERC20Burnable'),
    ('ownerOf', 'SPEC EIP-721'), ('0.00000001', 'DEPRECATED decimal'), ('transferOwnership', 'SPEC OZ Ownable'),
    ('0.000000001', 'DEPRECATED decimal'), ('0.01', 'DEPRECATED decimal'), ('safeSub', 'SPEC SafeMath kieu cu'),
    ('isContract', 'SPEC OZ Address'), ('0.0000001', 'DEPRECATED decimal'),
    ('approveAndCall', 'SPEC ethereum.org token tutorial / MiniMe (receiveApproval)'),
    ('renounceOwnership', 'SPEC OZ Ownable'), ('_transferOwnership', 'SPEC OZ Ownable'),
    ('mintToken', 'CORPUS (ethereum.org MyAdvancedToken) - han che'), ('safeTransfer', 'SPEC OZ SafeERC20'),
    ('safeMul', 'SPEC SafeMath kieu cu'), ('safeTransferFrom', 'SPEC OZ SafeERC20 / EIP-721'),
    ('SafeTransfer', 'CORPUS case-variant (CapWords, giu theo V9_PRESERVED_CANON)'), ('0.5', 'DEPRECATED decimal'),
    ('0.1', 'DEPRECATED decimal'), ('0.9', 'DEPRECATED decimal'),
    ('OnlyOwner', 'CORPUS case-variant (CapWords, giu theo V9_PRESERVED_CANON)'),
])
# Chay chinh thuc (dataset cong bo, moi run chinh thuc): BAT BUOC dong bang vocab.
FROZEN_RUN_ENV = OrderedDict([('VOCAB_V9_FROZEN', '1'), ('PYTHONHASHSEED', '0')])

# (co tokenizer, ly do, danh sach token) - THU TU NAY LA HOP DONG ID, CHI DUOC NOI THEM O CUOI.
GROUPS = [
    ('TOKENIZER_KEEP_UNITS', 'don vi ether/thoi gian thanh token rieng (Ban 1)',
     ['wei', 'gwei', 'szabo', 'finney', 'ether', 'seconds', 'minutes', 'hours', 'days', 'weeks', 'years']),
    ('TOKENIZER_V9_PRESERVED_CANON', 'cach viet chuan camelCase cua ten preserved chua co id (bootstrap chi seed '
     'lowercase + Title-case, vd "Safediv" - khong ai viet; "safeDiv" thi khong co)',
     ['transfer', 'transferFrom', 'approve', 'approveAndCall', 'balanceOf', 'allowance', 'totalSupply',
      'transferOwnership', 'renounceOwnership', '_transferOwnership', 'onlyOwner', 'Ownable', 'mul', 'div', 'add',
      'sub', 'mod', 'pow', 'sqrt', 'safeMul', 'safeDiv', 'safeAdd', 'safeSub', 'burn', 'burnFrom', 'mint',
      'mintToken', 'pause', 'unpause', 'increaseApproval', 'decreaseApproval', 'safeTransfer', 'safeTransferFrom',
      'safeApprove', 'checkAndCallSafeTransfer', 'isContract', 'ownerOf', 'onlyAdministrator', 'withdraw',
      'deposit', 'kill', 'fallback', 'receive', 'claimOwnership', 'freezeAccount']),
    ('TOKENIZER_V9_PRESERVED_CANON', 'dang CapWords (event/contract theo Solidity style guide: Transfer, TransferFrom)',
     None),  # sinh tu nhom tren: c[0].upper() + c[1:]
    ('TOKENIZER_V9_RESERVED_EXT', 'builtin Solidity/Yul bi canonical hoa nham thanh VAR_n/FUNC_n',
     ['encodePacked', 'encodeWithSignature', 'encodeWithSelector', 'encodeCall', 'blockhash', 'gasleft',
      'gasprice', 'callcode', 'selector', 'sig', 'prevrandao', 'interfaceId', 'creationCode', 'runtimeCode',
      'mload', 'mstore', 'mstore8', 'sload', 'sstore', 'extcodesize', 'extcodehash', 'extcodecopy',
      'returndatasize', 'returndatacopy', 'calldataload', 'calldatasize', 'calldatacopy', 'codesize', 'codecopy',
      'create', 'create2']),
    ('TOKENIZER_V9_SPLIT_PUNCT', 'tach <PAREN>/<BLOCK>/<PUNC>: mo/dong ngoac, "." khac ";" khac ","',
     ['(', ')', '{', '}', '.', ';', ',']),
    ('TOKENIZER_V9_NUM_BUCKETS', 'nhom literal so theo gia tri',
     ['<NUM_0>', '<NUM_1>', '<NUM_SMALL>', '<NUM_2300>', '<NUM_MID>', '<NUM_POW10>', '<NUM_LARGE>', '<NUM_DEC>']),
    ('TOKENIZER_V9_SEMANTIC_IDS', 'vai tro bao mat cua dinh danh (theo than lenh, roi theo ten)',
     ['<SEM_ACL>', '<SEM_REENT_GUARD>', '<SEM_PAUSE>', '<SEM_ONLY_MOD>', '<SEM_BAL>', '<SEM_ALLOW>']),
    ('TOKENIZER_V9_MARKERS', 'phien ban solc (slicer chen sau <sos>)',
     ['<SOLC_LT_0_4>', '<SOLC_0_4>', '<SOLC_0_5>', '<SOLC_0_6>', '<SOLC_0_7>', '<SOLC_0_8>', '<SOLC_UNK>']),
    ('TOKENIZER_V9_MARKERS', 'loai anchor generic (ANCHOR_GENERIC, slicer chen sau VULN_START)',
     ['<GK_FUNC_HEADER>', '<GK_EXT_CALL>', '<GK_VALUE>', '<GK_PRIV_OP>', '<GK_WRITE_AFTER_CALL>',
      '<GK_STATE_WRITE>', '<GK_VOLATILE>', '<GK_ARITH>', '<GK_LOOP>', '<GK_GUARD_SENDER>', '<GK_GUARD_STATE>',
      '<GK_INTERNAL_CALL>']),
]

# Token goc giu id nhung KHONG NEN sinh nua (ghi metadata, khong xoa - append-only).
DEPRECATED_RULES = {
    'decimal_literal_fragment': 'so thap phan bi promote truoc FIX_V3 (vd "0.4", "0.00000001") - nay la <NUM>/<NUM_DEC>',
    'never_emitted_lowercase_builtin': 'encodepacked/encodewithsignature/encodewithselector: Solidity viet camelCase, '
                                       'danh sach reserved cu so khop phan biet hoa/thuong -> khong bao gio sinh',
    'never_emitted_titlecase_seed': 'ban Title-case cua bootstrap ("Safetransferfrom", "Balanceof") khong phai '
                                    'cach viet that (that la "SafeTransferFrom", "BalanceOf")',
    'case_duplicate': 'bien the hoa/thuong cua ten preserved - V9_PRESERVED_CANON gop ve mixedCase/CapWords',
}


def md5_bytes(b):
    return hashlib.md5(b).hexdigest()


def classify_deprecated(tok_map, canonical):
    import re
    canon_lower = {c.lower(): c for c in canonical}
    out = OrderedDict()
    for tok, i in sorted(tok_map.items(), key=lambda kv: kv[1]):
        if re.fullmatch(r'\d*\.\d*', tok) and any(ch.isdigit() for ch in tok):
            out[tok] = 'decimal_literal_fragment'
        elif tok in ('encodepacked', 'encodewithsignature', 'encodewithselector'):
            out[tok] = 'never_emitted_lowercase_builtin'
        elif tok.lower() in canon_lower:
            c = canon_lower[tok.lower()]
            if tok not in (c, c[:1].upper() + c[1:]):
                out[tok] = 'never_emitted_titlecase_seed' if tok == tok[:1].upper() + tok[1:].lower() \
                    else 'case_duplicate'
    return out


def build(base_path):
    raw = open(base_path, 'rb').read()
    base = json.loads(raw, object_pairs_hook=OrderedDict)
    tok = OrderedDict(sorted(base['TOKEN'].items(), key=lambda kv: kv[1]))
    wait = base['WAITING']
    used = set(tok.values()) | set(wait.values())
    next_id = max(used) + 1
    added = []  # (token, id, flag, reason)
    for flag, reason, toks in GROUPS:
        if toks is None:
            toks = [c[:1].upper() + c[1:] for c in GROUPS[1][2] if c[:1] != '_']
        for t in toks:
            if t in tok:
                continue
            assert next_id not in used
            tok[t] = next_id
            used.add(next_id)
            added.append((t, next_id, flag, reason))
            next_id += 1
    canonical = GROUPS[1][2]
    meta = OrderedDict(base['metadata'])
    meta['total_tokens'] = len(tok)
    meta['token_count'] = len(tok)
    meta['waiting_count'] = len(wait)
    meta['max_index'] = max(used)
    meta['last_updated'] = BUILD_STAMP
    meta['version'] = '9.0-append'
    meta['v9'] = OrderedDict([
        ('base_file', os.path.basename(base_path)), ('base_md5', md5_bytes(raw)),
        ('base_version', base['metadata'].get('version')), ('base_token_count', len(base['TOKEN'])),
        ('base_max_id', max(base['TOKEN'].values())),
        ('first_new_id', added[0][1] if added else None), ('last_new_id', added[-1][1] if added else None),
        ('embedding_rows_needed', max(used) + 1),
        ('flags', OrderedDict((t, f) for t, _, f, _ in added)),
        ('deprecated', classify_deprecated(base['TOKEN'], canonical)),
        ('deprecated_rules', DEPRECATED_RULES),
        ('note', 'append-only tu vocab_v6_ops; WAITING 456..4425 giu nguyen; id moi > moi id cu va > WAITING'),
        ('source_corpus', SOURCE_CORPUS),
        ('official_runs_require', FROZEN_RUN_ENV),
    ])
    out = OrderedDict([('metadata', meta), ('TOKEN', tok), ('WAITING', wait)])
    return base, out, added


def check(base, out, added, tokenizer_dir=None):
    errs = []
    bt, nt = base['TOKEN'], out['TOKEN']
    for k, v in bt.items():
        if nt.get(k) != v:
            errs.append(f'id cu doi: {k} {v} -> {nt.get(k)}')
    if out['WAITING'] != base['WAITING']:
        errs.append('WAITING bi doi')
    if len(set(nt.values())) != len(nt):
        errs.append('trung id trong TOKEN')
    if set(nt.values()) & set(out['WAITING'].values()):
        errs.append('TOKEN va WAITING trung id')
    ids = [i for _, i, _, _ in added]
    start = max(max(bt.values()), max(base['WAITING'].values(), default=-1)) + 1
    if ids and ids != list(range(start, start + len(ids))):
        errs.append('id moi khong lien tiep')
    if tokenizer_dir:
        sys.path.insert(0, tokenizer_dir)
        import tokenizer as tk  # noqa: E402  (ban v9 cua tokenizer.py - chi doc hang so)
        need = (set(tk.V9_RESERVED_EXT_WORDS) | set(tk.V9_PRESERVED_CANONICAL.values())
                | {tk.v9_preserved_canonical(c[:1].upper() + c[1:]) for c in tk.V9_PRESERVED_CANONICAL.values()}
                | set(tk.V9_SPLIT_PUNCT_SET)
                | set(tk.V9_NUM_BUCKET_TOKENS) | set(tk.V9_SEM_TOKENS) | set(tk.V9_SOLC_TOKENS) | set(tk.V9_GK_TOKENS)
                | set(tk.UNIT_TOKENS) | set(tk.KEEP_OPS_SET) | {'assembly', '<NUM>', '<STR>', '<unk>', 'VULN_START'})
        miss = sorted(t for t in need if t not in nt)
        if miss:
            errs.append(f'tokenizer co the sinh token chua co id: {miss}')
    return errs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--base', default=DEFAULT_BASE)
    ap.add_argument('--out', default=os.path.join(OUT_DIR, 'vocab_v9.json'))
    ap.add_argument('--check', action='store_true', help='chi kiem tra file --out da co')
    ap.add_argument('--tokenizer', default=None, help='thu muc chua tokenizer.py ban v9 (kiem tra hang so)')
    args = ap.parse_args()
    raw = open(args.base, 'rb').read()
    if md5_bytes(raw) != BASE_MD5:
        sys.exit(f'LOI: md5 vocab goc {md5_bytes(raw)} != {BASE_MD5}')
    base, out, added = build(args.base)
    data = (json.dumps(out, indent=2, ensure_ascii=False) + '\n').encode('utf-8')
    if args.check:
        on_disk = open(args.out, 'rb').read()
        if on_disk != data:
            sys.exit('LOI: file tren dia khac ban dung lai (khong tat dinh hoac bi sua tay)')
    else:
        os.makedirs(os.path.dirname(args.out), exist_ok=True)
        open(args.out, 'wb').write(data)
        lines = ['# CHANGELOG vocab_v9 (sinh boi build_vocab_v9.py - khong sua tay)', '',
                 f'Goc: {os.path.basename(args.base)} md5 {BASE_MD5}, {len(base["TOKEN"])} token, '
                 f'id lon nhat {max(base["TOKEN"].values())}; WAITING {len(base["WAITING"])} (giu nguyen).',
                 f'Moi: {len(out["TOKEN"])} token, them {len(added)} (id {added[0][1]}..{added[-1][1]}). '
                 f'md5 vocab_v9.json: {md5_bytes(data)}', '', '| id | token | co tokenizer | ly do |', '|---|---|---|---|']
        lines += [f'| {i} | `{t}` | {f} | {r} |' for t, i, f, r in added]
        lines += ['', '## Token goc giu id nhung khong nen sinh nua', '']
        lines += [f'- `{t}`: {r}' for t, r in out['metadata']['v9']['deprecated'].items()]
        open(os.path.join(os.path.dirname(args.out), 'CHANGELOG.md'), 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
        manifest = OrderedDict([
            ('vocab_file', os.path.basename(args.out)), ('vocab_md5', md5_bytes(data)),
            ('token_count', len(out['TOKEN'])), ('embedding_rows', out['metadata']['max_index'] + 1),
            ('base_file', os.path.basename(args.base)), ('base_md5', BASE_MD5),
            ('builder', 'build_vocab_v9.py'), ('build_stamp', BUILD_STAMP),
            ('status', FROZEN_STATUS), ('base_provenance_426_455', BASE_PROVENANCE),
            ('disabled_flags', OrderedDict([('TOKENIZER_V9_SEMANTIC_IDS', 'TAT cho moi build chinh thuc va loai khoi ablation '
                '(quyet dinh Giam doc, phieu T003): cham mu 41/72 = 0.57 [0.45, 0.68]; lam mat danh tinh dinh danh '
                '(SWC-105 trung token voi ma dung). Id <SEM_*> 4541..4546 giu nguyen nhung khong bao gio sinh. Thu lai = v10 '
                '(vai tro tu luong du lieu AST + cham mu moi).')])),
            ('frozen_verified', 'vocab_v9/frozen_smoke.py: VOCAB_V9_FROZEN=1 -> token la 25 lan = <unk>, md5 vocab khong doi'),
            ('source_corpus', SOURCE_CORPUS), ('official_runs_require', FROZEN_RUN_ENV),
            ('frozen_how', 'tokenizer v9 (tokenizer_v9.patch): VOCAB_V9_FROZEN=1 -> SolidityTokenizer.vocab_readonly=True '
                           '(khong promote WAITING) va finalize() khong ghi lai vocab; chay run_952k_21features.py '
                           '--shared-vocab vocab_v9.json nhu thuong'),
        ])
        open(os.path.join(os.path.dirname(args.out), 'MANIFEST_vocab.json'), 'w', encoding='utf-8').write(
            json.dumps(manifest, indent=2, ensure_ascii=False) + '\n')
    errs = check(base, out, added, args.tokenizer)
    bp = [k for k, v in base['TOKEN'].items() if 426 <= v <= 455]
    if sorted(bp) != sorted(BASE_PROVENANCE):
        errs.append('BASE_PROVENANCE khong khop 30 token id 426..455')
    print(f'vocab_v9: {len(out["TOKEN"])} token (+{len(added)}), id moi {added[0][1]}..{added[-1][1]}, '
          f'md5 {md5_bytes(data)}')
    if errs:
        print('KIEM TRA THAT BAI:\n  ' + '\n  '.join(errs))
        sys.exit(1)
    print('KIEM TRA: OK (id cu giu nguyen, WAITING giu nguyen, id moi lien tiep, khong trung)')


if __name__ == '__main__':
    main()
