import hashlib
import os
import re
import os as _os_keepops
# 2026-11-13: bat bang bien moi truong; mac dinh TAT (giu hanh vi cu, tai tao duoc cac bo du lieu cu)
KEEP_OPS = _os_keepops.environ.get('TOKENIZER_KEEP_OPS', '0') == '1'
KEEP_OPS_SET = {'+', '-', '*', '/', '%', '**', '=', '+=', '-=', '*=', '/=', '%=', '|=', '&=', '^=', '**=', '<<=', '>>=', 
                '<', '>', '<=', '>=', '==', '!=', '&&', '||', '!', '&', '|', '^', '~', '<<', '>>', '++', '--', '=>'}
# 2026-11-13: PIPELINE_FIX_V3=1 (xem main_anchor_COMPLETE.py) - (1) bo chu thich BIET CHUOI (truoc day regex
# '//[^\n]*' cat "https://..." -> mat nua chuoi, dau nhay khong dong); (2) lexer nhan chuoi ky tu "..."/'...'
# thanh 1 token -> normalize_token tra '<STR>' (truoc day noi dung chuoi tach thanh identifier -> VAR_n,
# '<STR>' xuat hien 0 lan). Mac dinh TAT.
FIX_V3 = _os_keepops.environ.get('PIPELINE_FIX_V3', '0') == '1'
_STR_LITERAL_RE = r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|'
def _remove_comments_string_aware(code: str) -> str:
    """Bo // ... va /* ... */ ngoai chuoi ky tu; chuoi giu nguyen. Chu thich khoi -> 1 dau cach
    (giu cac '\n' ben trong) de khong dinh 2 token lai voi nhau."""
    out, i, n = [], 0, len(code)
    while i < n:
        c = code[i]
        if c == '/' and i + 1 < n and code[i + 1] == '/':
            j = code.find('\n', i)
            i = n if j < 0 else j
            continue
        if c == '/' and i + 1 < n and code[i + 1] == '*':
            j = code.find('*/', i + 2)
            j = n if j < 0 else j + 2
            out.append(' ' + '\n' * code.count('\n', i, j))
            i = j
            continue
        if c in '"\'':
            j = i + 1
            while j < n and code[j] != c and code[j] != '\n':
                j += 2 if code[j] == '\\' else 1
            out.append(code[i:j + 1])
            i = j + 1
            continue
        out.append(c)
        i += 1
    return ''.join(out)
import json
import pandas as pd
import logging
import csv
import torch
import chardet
from datetime import datetime
from tqdm import tqdm
from collections import Counter, defaultdict
from multiprocessing import Pool
from functools import partial
from pathlib import Path
from nltk.tokenize import RegexpTokenizer
from dataclasses import dataclass, field
from typing import List, Dict, Tuple, Optional, Set, Union, Iterator, Any
import argparse
import sys
import yaml
import time
import traceback
from contextlib import contextmanager
# VOCABUPDATER INTEGRATION
try:
    from VocabUpdater_v2 import VocabUpdater
    VOCABUPDATER_AVAILABLE = True
    VOCABUPDATER_VERSION = "FIXED"
except ImportError:
    try:
        # Fallback to old version with warning
        from VocabUpdater_v2 import VocabUpdater
        VOCABUPDATER_AVAILABLE = True
        VOCABUPDATER_VERSION = "OLD"
        logging.warning("  Using old VocabUpdater - vocab may not persist correctly!")
    except ImportError:
        VOCABUPDATER_AVAILABLE = False
        VOCABUPDATER_VERSION = "NONE" 
# ============================================================================
# IDENTIFIER CANONICALIZATION (item #2, cai_thien.txt)
# ----------------------------------------------------------------------------
# Muc tieu: dinh danh (bien/tham so) do NGUOI DUNG tu dat ten (vd `owner` ->
# `_owner`, `amount` -> `_value`) hien di thang vao vocab NHU LA TOKEN RIENG,
# la nguyen nhan chinh khien vocab phinh len ~100K token va tang mai theo so
# luong file (open-vocabulary). Thay bang VAR_1, VAR_2... (theo thu tu xuat
# hien MOI slice/file - RESET moi lan tokenize(), khong dung chung qua cac
# file) giup 2 doan code cau truc giong het nhau nhung dat ten bien khac nhau
# tro thanh CUNG 1 sequence token -> model hoc pattern/cau truc thay vi hoc
# thuoc ten bien, va vocab khong con tang vo han.
#
# KHONG canonical hoa: (1) keyword/type/global cua chinh ngon ngu Solidity
# (function, uint256, msg.sender...) - day la ngu phap, khong phai dinh danh
# nguoi dung dat; (2) mot danh sach TEN HAM pho bien/lien quan bao mat
# (transfer, withdraw, burn, onlyOwner...) - day la tin hieu THAT su co ich
# de phan biet lop lo hong (xem BOILERPLATE_MARKERS trong
# remove_nonvuln_label_conflicts.py va boilerplate_patterns trong
# anchor_slicing_integration.py - dung chung logic "ten ham nay co y nghia,
# dung xoa/thay the no").
# ============================================================================
SOLIDITY_RESERVED_WORDS = {
    # Keywords / control flow / khai bao
    'pragma', 'solidity', 'import', 'as', 'from', 'contract', 'interface',
    'library', 'abstract', 'is', 'using', 'function', 'constructor',
    'modifier', 'event', 'struct', 'enum', 'mapping', 'public', 'private',
    'internal', 'external', 'view', 'pure', 'payable', 'constant',
    'immutable', 'override', 'virtual', 'indexed', 'anonymous', 'unchecked',
    'memory', 'storage', 'calldata', 'returns', 'return', 'if', 'else',
    'for', 'while', 'do', 'break', 'continue', 'throw', 'revert', 'require',
    'assert', 'emit', 'new', 'delete', 'try', 'catch', 'let', 'var',
    'true', 'false', 'null',
    # Value type & so bien the (uintN/intN/bytesN)
    'address', 'bool', 'string', 'bytes', 'byte', 'fixed', 'ufixed',
    'int', 'uint',
    # Global / builtin object
    'msg', 'block', 'tx', 'this', 'super', 'abi', 'type', 'now',
    # Builtin member pho bien (msg.*, block.*, address.*...)
    'sender', 'value', 'data', 'gas', 'origin', 'timestamp', 'number',
    'difficulty', 'gaslimit', 'coinbase', 'chainid', 'basefee',
    'balance', 'code', 'codehash', 'push', 'pop', 'length',
    # Builtin function
    'keccak256', 'sha256', 'sha3', 'ripemd160', 'ecrecover', 'addmod',
    'mulmod', 'selfdestruct', 'suicide', 'call', 'delegatecall',
    'staticcall', 'send', 'transfer',
    'encode', 'encodepacked', 'encodewithsignature', 'encodewithselector',
    'decode',
    # FIX (phat hien qua demo_single_contract_pipeline.py): primary_tokenizer
    # tach "<VULN_START>"/"<VULN_END>" (marker anchor, chen boi
    # anchor_slicing_integration.py) thanh 3 token rieng "<", "VULN_START"/
    # "VULN_END", ">" - neu khong loai o day, tu "VULN_START"/"VULN_END" se
    # bi canonical hoa nham thanh VAR_N, mat het y nghia danh dau vi tri
    # loi (khong con on dinh giua cac slice). "_" la placeholder BAT BUOC
    # cua modifier Solidity (danh dau "chay code ham goc tai day") - cung
    # bi mat neu de canonical hoa nham thanh VAR_N.
    'VULN_START', 'VULN_END', '_',
} | {f'int{n}' for n in range(8, 257, 8)} \
  | {f'uint{n}' for n in range(8, 257, 8)} \
  | {f'bytes{n}' for n in range(1, 33)}
# Ten ham/modifier pho bien mang tin hieu that (khong canonical hoa), so
# sanh khong phan biet hoa/thuong. Gom chuan thu vien (SafeMath/Ownable/
# ERC20/Pausable) + hanh dong hay lien quan lo hong (withdraw/deposit/kill).
PRESERVED_FUNCTION_NAMES = {
    'transfer', 'transferfrom', 'approve', 'approveandcall', 'balanceof',
    'allowance', 'totalsupply', 'transferownership', 'renounceownership',
    '_transferownership', 'onlyowner', 'ownable', 'mul', 'div', 'add',
    'sub', 'mod', 'pow', 'sqrt', 'safemul', 'safediv', 'safeadd', 'safesub',
    'burn', 'burnfrom', 'mint', 'minttoken', 'pause', 'unpause',
    'increaseapproval', 'decreaseapproval', 'safetransfer',
    'safetransferfrom', 'safeapprove', 'checkandcallsafetransfer',
    'iscontract', 'ownerof', 'onlyadministrator', 'withdraw', 'deposit',
    'kill', 'fallback', 'receive', 'claimownership', 'freezeaccount',
}
IDENTIFIER_RE = re.compile(r'^[a-zA-Z_][a-zA-Z0-9_]*$')
# 2026-11-13 (FIX_V3): so thap phan / khoa hoc / co dau '_' (1e18, 2.5e3, 1_000) + don vi (1 ether, 30 days) la
# 1 token so -> <NUM>. Truoc day '\b\d+\.?\d*\b' khong khop '1e18' (khong co ranh gioi tu giua '1' va 'e')
# -> ca literal bi BO (`x = 1e18` thanh `VAR = ;`), con don vi 'ether' thanh VAR_n.
_NUM_UNITS = r'(?:wei|gwei|szabo|finney|ether|seconds|minutes|hours|days|weeks|years)'
# TOKENIZER_KEEP_UNITS=1 (2026-11-13, mac dinh TAT): KHONG gop don vi vao so; 'ether','wei','gwei','finney','szabo',
# 'seconds','minutes','hours','days','weeks','years' thanh token rieng (khong canonical hoa). Can them cac token
# nay vao vocab (neu khong -> <unk>).
KEEP_UNITS = FIX_V3 and _os_keepops.environ.get('TOKENIZER_KEEP_UNITS', '0') == '1'
UNIT_TOKENS = ('wei', 'gwei', 'szabo', 'finney', 'ether', 'seconds', 'minutes', 'hours', 'days', 'weeks', 'years')
_UNIT_SUFFIX = '' if KEEP_UNITS else r'(?:\s+' + _NUM_UNITS + r')?'
_NUM_LITERAL_RE = r'\b\d[\d_]*(?:\.\d+)?(?:[eE]-?\d+)?' + _UNIT_SUFFIX + r'\b|'
_NUM_TOKEN_RE = re.compile(r'^\d[\d_]*(?:\.\d+)?(?:[eE]-?\d+)?' + _UNIT_SUFFIX + r'$')
if FIX_V3:
    # 'assembly' (khoi inline assembly) khong phai ten bien -> khong canonical hoa thanh VAR_n
    SOLIDITY_RESERVED_WORDS = SOLIDITY_RESERVED_WORDS | {'assembly'}
if KEEP_UNITS:
    SOLIDITY_RESERVED_WORDS = SOLIDITY_RESERVED_WORDS | set(UNIT_TOKENS)
# ============================================================================
# 2026-11-13 VOCAB V9 (Kien truc su vocab, Ban 1) - MOI co mac dinh TAT -> tat het thi hanh vi giong het ban cu.
# Token moi deu co id NOI THEM (append-only) trong vocab_v9.json (xem external_benchmarks/vocab_v9/CHANGELOG).
#   TOKENIZER_V9_SPLIT_PUNCT=1   ( ) { } . ; , thanh token rieng (truoc day <PAREN>/<BLOCK>/<PUNC> gop mo/dong, '.'/';'/',')
#   TOKENIZER_V9_NUM_BUCKETS=1   (can PIPELINE_FIX_V3=1) <NUM> -> <NUM_0> <NUM_1> <NUM_SMALL> <NUM_2300> <NUM_MID>
#                                <NUM_POW10> <NUM_LARGE> <NUM_DEC> theo GIA TRI (da nhan don vi neu '1 ether' gop)
#   TOKENIZER_V9_RESERVED_EXT=1  builtin bi canonical hoa nham: encodePacked/encodeWithSignature/encodeWithSelector/
#                                encodeCall (danh sach cu viet thuong -> khong bao gio khop), blockhash, gasleft,
#                                gasprice, callcode, selector, sig, prevrandao, opcode Yul (mload, sstore, ...)
#   TOKENIZER_V9_PRESERVED_CANON=1  ten preserved -> 1 cach viet chuan (OnlyOwner/onlyowner/ONLYOWNER -> onlyOwner)
#   TOKENIZER_V9_SEMANTIC_IDS=1  dinh danh co vai tro bao mat -> token ngu nghia thay vi VAR_n:
#                                <SEM_ACL> (so sanh voi msg.sender/tx.origin THEO THAN LENH, hoac ten owner/admin/...),
#                                <SEM_REENT_GUARD>, <SEM_PAUSE>, <SEM_ONLY_MOD>, <SEM_BAL>, <SEM_ALLOW>
#   TOKENIZER_V9_MARKERS=1       nhan <SOLC_0_x> va <GK_KIND> (slicer chen) la 1 token nguyen khoi
#   VOCAB_V9_FROZEN=1            vocab chi doc: khong promote WAITING -> id khong doi giua cac lan chay
# ============================================================================
V9_SPLIT_PUNCT = _os_keepops.environ.get('TOKENIZER_V9_SPLIT_PUNCT', '0') == '1'
V9_NUM_BUCKETS = FIX_V3 and _os_keepops.environ.get('TOKENIZER_V9_NUM_BUCKETS', '0') == '1'
V9_RESERVED_EXT = _os_keepops.environ.get('TOKENIZER_V9_RESERVED_EXT', '0') == '1'
V9_PRESERVED_CANON = _os_keepops.environ.get('TOKENIZER_V9_PRESERVED_CANON', '0') == '1'
V9_SEMANTIC_IDS = _os_keepops.environ.get('TOKENIZER_V9_SEMANTIC_IDS', '0') == '1'
V9_MARKERS = _os_keepops.environ.get('TOKENIZER_V9_MARKERS', '0') == '1'
CAP_V2 = _os_keepops.environ.get('TOKENIZER_CAP_V2', '0') == '1'   # encode()/encode_tokens() obey max_length incl. <sos>/<eos>
V9_FROZEN = _os_keepops.environ.get('VOCAB_V9_FROZEN', '0') == '1'
V9_SPLIT_PUNCT_SET = ('(', ')', '{', '}', '.', ';', ',')
# Builtin Solidity/Yul (docs.soliditylang.org: Units and Global Variables; Yul EVM dialect)
V9_RESERVED_EXT_WORDS = (
    'encodePacked', 'encodeWithSignature', 'encodeWithSelector', 'encodeCall',
    'blockhash', 'gasleft', 'gasprice', 'callcode', 'selector', 'sig', 'prevrandao',
    'interfaceId', 'creationCode', 'runtimeCode',
    'mload', 'mstore', 'mstore8', 'sload', 'sstore', 'extcodesize', 'extcodehash', 'extcodecopy',
    'returndatasize', 'returndatacopy', 'calldataload', 'calldatasize', 'calldatacopy',
    'codesize', 'codecopy', 'create', 'create2',
)
if V9_RESERVED_EXT:
    SOLIDITY_RESERVED_WORDS = SOLIDITY_RESERVED_WORDS | set(V9_RESERVED_EXT_WORDS)
# Cach viet chuan cua PRESERVED_FUNCTION_NAMES (theo OpenZeppelin/ERC20; cach viet pho bien nhat trong corpus)
V9_PRESERVED_CANONICAL = {
    'transfer': 'transfer', 'transferfrom': 'transferFrom', 'approve': 'approve',
    'approveandcall': 'approveAndCall', 'balanceof': 'balanceOf', 'allowance': 'allowance',
    'totalsupply': 'totalSupply', 'transferownership': 'transferOwnership',
    'renounceownership': 'renounceOwnership', '_transferownership': '_transferOwnership',
    'onlyowner': 'onlyOwner', 'ownable': 'Ownable', 'mul': 'mul', 'div': 'div', 'add': 'add',
    'sub': 'sub', 'mod': 'mod', 'pow': 'pow', 'sqrt': 'sqrt', 'safemul': 'safeMul', 'safediv': 'safeDiv',
    'safeadd': 'safeAdd', 'safesub': 'safeSub', 'burn': 'burn', 'burnfrom': 'burnFrom', 'mint': 'mint',
    'minttoken': 'mintToken', 'pause': 'pause', 'unpause': 'unpause',
    'increaseapproval': 'increaseApproval', 'decreaseapproval': 'decreaseApproval',
    'safetransfer': 'safeTransfer', 'safetransferfrom': 'safeTransferFrom', 'safeapprove': 'safeApprove',
    'checkandcallsafetransfer': 'checkAndCallSafeTransfer', 'iscontract': 'isContract',
    'ownerof': 'ownerOf', 'onlyadministrator': 'onlyAdministrator', 'withdraw': 'withdraw',
    'deposit': 'deposit', 'kill': 'kill', 'fallback': 'fallback', 'receive': 'receive',
    'claimownership': 'claimOwnership', 'freezeaccount': 'freezeAccount',
}


def v9_preserved_canonical(tok: str) -> str:
    """Gop bien the hoa/thuong ve 2 dang chuan theo Solidity style guide: mixedCase cho ham/modifier
    (transferFrom, onlyOwner) va CapWords cho event/contract (Transfer, TransferFrom, Ownable)."""
    c = V9_PRESERVED_CANONICAL.get(tok.lower(), tok)
    if tok[:1].isupper():
        c = c[:1].upper() + c[1:]
    return c


V9_SEM_TOKENS = ('<SEM_ACL>', '<SEM_REENT_GUARD>', '<SEM_PAUSE>', '<SEM_ONLY_MOD>', '<SEM_BAL>', '<SEM_ALLOW>')
_V9_SEM_ACL_NAMES = {'owner', 'owners', 'admin', 'admins', 'administrator', 'administrators', 'pendingowner',
                     'newowner', 'ceoaddress', 'cfoaddress', 'cooaddress', 'governance', 'governor', 'minter',
                     'minters', 'operator', 'operators', 'authorized', 'whitelist', 'whitelisted', 'isowner',
                     'isadmin', 'numowners'}
# 'lock'/'locked' KHONG dua vao: hay la khoa token theo thoi gian (kiem tra sem_audit.py tren pool)
_V9_SEM_GUARD_NAMES = {'nonreentrant', 'noreentrancy', 'noreentrant', 'reentrancyguard', 'reentrancylock',
                       'mutex', 'notentered', 'reentrancymutex', 'reentrancy'}
_V9_SEM_PAUSE_NAMES = {'paused', 'whennotpaused', 'whenpaused', 'ispaused', 'notpaused', 'stopped', 'halted',
                       'stopinemergency', 'whennotstopped'}
_V9_SEM_ALLOW_NAMES = {'allowed', 'allowances', 'approvals', 'allowedtransfer'}
_V9_ACCESS_SENDERS = (('msg', 'sender'), ('tx', 'origin'))


def _v9_strip(name: str) -> str:
    s = name.strip('_').lower()
    return s[2:] if s.startswith('m_') else s


def v9_semantic_role(name: str) -> Optional[str]:
    """Vai tro theo TEN (chi dung khi khong suy ra duoc theo than lenh). Tra None neu khong co vai tro."""
    s = _v9_strip(name)
    if name == '_status' or s in _V9_SEM_GUARD_NAMES:
        return '<SEM_REENT_GUARD>'
    if s in _V9_SEM_PAUSE_NAMES:
        return '<SEM_PAUSE>'
    if s in _V9_SEM_ACL_NAMES:
        return '<SEM_ACL>'
    if re.match(r'^only[A-Z_]', name) and s != 'onlypayloadsize':
        return '<SEM_ONLY_MOD>'
    if s in _V9_SEM_ALLOW_NAMES:
        return '<SEM_ALLOW>'
    if 'balance' in s:
        return '<SEM_BAL>'
    return None


def v9_acl_by_body(tokens: List[str]) -> Set[str]:
    """Dinh danh dong vai tro chu the quyen THEO THAN LENH (SWC-105/106/115; OZ Ownable):
      require/assert ( ... msg.sender|tx.origin == X ... )   va   X == msg.sender (2 chieu)
      if ( msg.sender|tx.origin != X ) throw|revert|return      (kieu 0.4)
      require/assert/if ( X [ msg.sender ] )                     (mapping bool quyen)
    Chi xet token khong rong. '==' ngoai require/assert/if-throw KHONG tinh (vd 'if (_affCode == msg.sender)')."""
    nz = [t for t in tokens if t.strip()]
    n = len(nz)
    out: Set[str] = set()
    def is_sender(k):
        return 0 <= k and k + 2 < n and nz[k + 1] == '.' and (nz[k], nz[k + 2]) in _V9_ACCESS_SENDERS
    def cmp_len(k):  # do dai toan tu so sanh tai k: '=='/'!=' (KEEP_OPS) hoac '=' '=' / '!' '=' (che do cu)
        if k < n and nz[k] in ('==', '!='):
            return 1, nz[k]
        if k + 1 < n and nz[k] in ('=', '!') and nz[k + 1] == '=':
            return 2, nz[k] + '='
        return 0, None
    def stmt_head(k):  # tu dau tien cua cau lenh chua vi tri k (lui toi ; { } )
        j = k - 1
        while j >= 0 and nz[j] not in (';', '{', '}'):
            j -= 1
        return nz[j + 1] if j + 1 < n else None
    def if_throws(k):  # sau dau ')' dong if gan nhat la throw/revert/return ?
        depth = 0
        for j in range(k, min(n, k + 40)):
            if nz[j] == '(':
                depth += 1
            elif nz[j] == ')':
                if depth == 0:
                    nxt = nz[j + 1:j + 3]
                    return bool(nxt) and (nxt[0] in ('throw', 'revert', 'return') or
                                          (nxt[0] == '{' and len(nxt) > 1 and nxt[1] in ('throw', 'revert')))
                depth -= 1
        return False
    for k in range(n):
        if not is_sender(k):
            continue
        head = stmt_head(k)
        cands = []
        c, op = cmp_len(k + 3)                      # msg.sender OP X
        if c and k + 3 + c < n and IDENTIFIER_RE.match(nz[k + 3 + c]):
            cands.append((op, nz[k + 3 + c]))
        for c in (1, 2):                            # X OP msg.sender
            j = k - c
            if j >= 1 and cmp_len(j)[0] == c and IDENTIFIER_RE.match(nz[j - 1]):
                cands.append((cmp_len(j)[1], nz[j - 1]))
        for op, x in cands:
            if op == '==' and head in ('require', 'assert'):
                out.add(x)
            elif op == '==' and head == 'if' and if_throws(k):
                out.add(x)
            elif op == '!=' and head == 'if' and if_throws(k):
                out.add(x)
        # require/assert/if ( X [ msg . sender ] )
        if k >= 4 and nz[k - 1] == '[' and IDENTIFIER_RE.match(nz[k - 2]) and nz[k - 3] == '(' \
                and nz[k - 4] in ('require', 'if', 'assert') and k + 4 < n and nz[k + 3] == ']' and nz[k + 4] == ')':
            out.add(nz[k - 2])
    return {x for x in out if x not in SOLIDITY_RESERVED_WORDS and x.lower() not in PRESERVED_FUNCTION_NAMES}


V9_NUM_BUCKET_TOKENS = ('<NUM_0>', '<NUM_1>', '<NUM_SMALL>', '<NUM_2300>', '<NUM_MID>', '<NUM_POW10>',
                        '<NUM_LARGE>', '<NUM_DEC>')
_V9_UNIT_SCALE = {'wei': 1, 'gwei': 10**9, 'szabo': 10**12, 'finney': 10**15, 'ether': 10**18, 'seconds': 1,
                  'minutes': 60, 'hours': 3600, 'days': 86400, 'weeks': 604800, 'years': 31536000}


def v9_num_bucket(token: str) -> str:
    """Nhom literal so theo GIA TRI (Russell et al. 2018 giu so nho, gop so lon; o day them 2300 = gas stipend
    cua send/transfer, va 10^k = don vi token/ether). '1 ether' (khi gop don vi) tinh ra wei."""
    from fractions import Fraction
    parts = token.split()
    num = parts[0].replace('_', '')
    try:
        if 'e' in num or 'E' in num:
            m, e = re.split('[eE]', num)
            v = Fraction(m) * (Fraction(10) ** int(e))
        else:
            v = Fraction(num)
    except (ValueError, ZeroDivisionError):
        return '<NUM>'
    if len(parts) > 1 and parts[-1] in _V9_UNIT_SCALE:
        v *= _V9_UNIT_SCALE[parts[-1]]
    if v.denominator != 1:
        return '<NUM_DEC>'
    v = int(v)
    if v == 0:
        return '<NUM_0>'
    if v == 1:
        return '<NUM_1>'
    if v == 2300:
        return '<NUM_2300>'
    if v >= 1000 and str(v).rstrip('0') == '1':
        return '<NUM_POW10>'
    if v <= 32:
        return '<NUM_SMALL>'
    if v <= 10**6:
        return '<NUM_MID>'
    return '<NUM_LARGE>'


V9_SOLC_TOKENS = ('<SOLC_LT_0_4>', '<SOLC_0_4>', '<SOLC_0_5>', '<SOLC_0_6>', '<SOLC_0_7>', '<SOLC_0_8>', '<SOLC_UNK>')
V9_GENERIC_KINDS = ('FUNC_HEADER', 'EXT_CALL', 'VALUE', 'PRIV_OP', 'WRITE_AFTER_CALL', 'STATE_WRITE', 'VOLATILE',
                    'ARITH', 'LOOP', 'GUARD_SENDER', 'GUARD_STATE', 'INTERNAL_CALL')
V9_GK_TOKENS = tuple(f'<GK_{k}>' for k in V9_GENERIC_KINDS)
_V9_MARKER_RE = r'<SOLC_[A-Z0-9_]+>|<GK_[A-Z_]+>|'


def v9_solc_token(source_or_version: str) -> str:
    """Token phien ban solc cho slicer chen sau <sos>: nhan '0.8.19' (phien ban compile thuc te - uu tien)
    hoac toan van file (doc 'pragma solidity'). Chi 1.4% slice fixv3b con dong pragma nen KHONG the de tokenizer tu thay."""
    s = source_or_version or ''
    m = re.search(r'pragma\s+solidity\s+([^;]+);', s)
    txt = m.group(1) if m else s
    v = re.search(r'(\d+)\.(\d+)(?:\.(\d+))?', txt)
    if not v:
        return '<SOLC_UNK>'
    major, minor = int(v.group(1)), int(v.group(2))
    if major != 0:
        return '<SOLC_UNK>'
    if minor < 4:
        return '<SOLC_LT_0_4>'
    return f'<SOLC_0_{minor}>' if minor <= 8 else '<SOLC_0_8>'


# ============================================================================
# CONFIGURATION
# ============================================================================
@dataclass
class Config:
    """Enhanced configuration with validation"""
    vocab_file: str
    max_length: int  # Must be provided - no default
    min_freq: int = 20  # Lowered from 50 to reduce <unk> rate
    max_vocab_size: int = 35000
    placeholder_start: int = 23586
    num_processes: int = 16  #  Multiprocessing not implemented
    output_dir: str = "data"
    use_multiprocessing: bool = True  # Not implemented yet
    output_csv: str = "enhanced_data_v3.csv"
    processed_files_json: str = "data/processed_files_v3.json"
    # parameters
    chunk_size: int = 8192
    max_retries: int = 3
    cache_size: int = 1000
    enable_fallback: bool = True
    log_level: str = "INFO"
    enable_preprocessing: bool = True
    enable_strict_validation: bool = True
    enable_token_coverage_analysis: bool = True
    overlap_size: int = 256
    # VocabUpdater parameters
    use_vocab_updater: bool = True  # Enable VocabUpdater
    vocab_auto_save: bool = True  #  Auto-save vocab after promotions 
    vocab_save_interval: int = 50  #  Save every N promotions (optimized)
    vocab_backup_on_update: bool = True  # Backup before updates
    #  compatibility parameters
    use_grouped_tokens: bool = True  # Auto-detect from vocab
    vocab_version: str = None  # Auto-detect from vocab metadata
    waiting_strategy: str = None  # Auto-detect: 'frequency' or 'sequential'
    # Identifier canonicalization (item #2, cai_thien.txt)
    enable_identifier_canonicalization: bool = True
    max_canonical_vars: int = 64   # VAR_1..VAR_64 moi slice, qua so nay -> <VAR_OVF>
    max_canonical_funcs: int = 32  # FUNC_1..FUNC_32 moi slice, qua so nay -> <FUNC_OVF>
    def __post_init__(self):
        """Validate configuration"""
        if self.min_freq <= 0:
            raise ValueError("min_freq must be positive")
        if self.max_vocab_size < 1000:  # Changed from <= to < for testing
            raise ValueError(f"max_vocab_size too small (minimum 1000, got {self.max_vocab_size})")
        if self.max_length <= 100:
            raise ValueError("max_length too small")
        # Calculate safe max placeholders
        self.safe_max_placeholders = self.max_vocab_size - self.placeholder_start - 100
        if self.safe_max_placeholders <= 0:
            raise ValueError(
                f"placeholder_start ({self.placeholder_start}) too close to "
                f"max_vocab_size ({self.max_vocab_size})"
            )
# LOGGING SETUP
def setup_logger():
    """Setup enhanced logger with rotation"""
    logger = logging.getLogger(__name__)
    logger.setLevel(logging.INFO)
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    log_dir = os.environ.get("TOKENIZER_LOG_DIR", "logs")
    file_handler = None
    try:
        os.makedirs(log_dir, exist_ok=True)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        file_handler = logging.FileHandler(
            os.path.join(log_dir, f"tokenizer_v3_{timestamp}.log"),
            encoding='utf-8'
        )
        file_handler.setFormatter(formatter)
    except OSError:
        # Kaggle inputs and packaged datasets are read-only. Tokenization must
        # remain usable when file logging is unavailable.
        file_handler = None
    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    logger.handlers = []
    if file_handler is not None:
        logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    return logger
logger = setup_logger()
# Log VocabUpdater availability after logger initialization
if VOCABUPDATER_AVAILABLE:
    logger.info(" VocabUpdater loaded successfully")
else:
    logger.warning("  VocabUpdater not available")
    logger.warning("  Falling back to old placeholder logic")
class TokenizerError(Exception):
    """Base exception for tokenizer errors"""
    pass
class VocabOverflowError(TokenizerError):
    """Raised when vocab size exceeds limit"""
    pass
class InvalidTokenError(TokenizerError):
    """Raised when token is invalid"""
    pass
class ProcessingError(TokenizerError):
    """Custom exception for processing errors"""
    def __init__(self, message: str, file_path: str = None, original_error: Exception = None):
        self.file_path = file_path
        self.original_error = original_error
        super().__init__(message)
#  SOLIDITY PREPROCESSOR
ANCHOR_MARKER_TOKENS = {'<VULN_START>': 'VULN_START', '<VULN_END>': 'VULN_END'}


class SolidityPreprocessor:
    """
    Enhanced preprocessor with configurable rules
    """
    def __init__(self, enable_preprocessing: bool = True, aggressive: bool = False):
        self.enable_preprocessing = enable_preprocessing
        self.aggressive = aggressive
        self.logger = logger
        # Basic patterns
        self.removal_patterns = {
            'single_line_comments': r'//[^\n]*',
            'multi_line_comments': r'/\*.*?\*/',
            'natspec_comments': r'///[^\n]*',
            'spdx_license': r'//\s*SPDX-License-Identifier:[^\n]*',
        }
        # Aggressive patterns (only if aggressive=True)
        if aggressive:
            self.removal_patterns.update({
                'import_statements': r'import\s+[^;]+;',
                'pragma_directives': r'pragma\s+[^;]+;',
                'interface_blocks': r'interface\s+\w+\s*\{[^}]*\}',
                'type_definitions': r'type\s+\w+\s*=\s*[^;]+;',
                'using_for_statements': r'using\s+\w+\s+for\s+[^;]+;',
                'event_declarations': r'event\s+\w+\s*\([^)]*\)\s*;',
                'emit_statements': r'emit\s+\w+\s*\([^)]*\)\s*;',
            })
        # Token cache for performance
        self._token_cache = {}
        self.cache_stats = {
            'hits': 0,
            'misses': 0,
            'total_calls': 0
        }
        self.cache_size_limit = 1000  # Cache code < 1000 chars
        # Validation should happen in SolidityTokenizer.__init__() after vocab load
        # Statistics
        self.stats = {
            'total_files_preprocessed': 0,
            'total_lines_removed': 0,
            'total_chars_removed': 0,
            'patterns_removed': defaultdict(int)
        }
    def preprocess(self, code: str) -> str:
        """
        Preprocess code with configurable aggressiveness
        """
        if not self.enable_preprocessing:
            return code
        original_lines = len(code.split('\n'))
        original_chars = len(code)
        processed_code = code
        # Remove comments first
        processed_code = self._remove_comments(processed_code)
        # Remove other patterns if aggressive
        if self.aggressive:
            # Interface blocks
            processed_code = self._remove_pattern(
                processed_code,
                self.removal_patterns.get('interface_blocks', ''),
                'interface_blocks'
            )
            # Other patterns
            for pattern_name in ['event_declarations', 'emit_statements', 
                                'type_definitions', 'import_statements', 
                                'pragma_directives', 'using_for_statements']:
                if pattern_name in self.removal_patterns:
                    processed_code = self._remove_pattern(
                        processed_code,
                        self.removal_patterns[pattern_name],
                        pattern_name
                    )
        # Clean empty lines
        processed_code = self._clean_empty_lines(processed_code)
        # Update statistics
        self.stats['total_files_preprocessed'] += 1
        removed_lines = original_lines - len(processed_code.split('\n'))
        removed_chars = original_chars - len(processed_code)
        self.stats['total_lines_removed'] += removed_lines
        self.stats['total_chars_removed'] += removed_chars
        return processed_code
    def _remove_comments(self, code: str) -> str:
        """Remove all comments"""
        if FIX_V3:
            self.stats['patterns_removed']['multi_line_comments'] += 1
            self.stats['patterns_removed']['single_line_comments'] += 1
            return _remove_comments_string_aware(code)
        # Multi-line comments
        code = re.sub(
            self.removal_patterns['multi_line_comments'], 
            '', 
            code, 
            flags=re.DOTALL
        )
        self.stats['patterns_removed']['multi_line_comments'] += 1
        # Single line comments
        code = re.sub(self.removal_patterns['single_line_comments'], '', code)
        self.stats['patterns_removed']['single_line_comments'] += 1
        return code
    def _remove_pattern(self, code: str, pattern: str, pattern_name: str) -> str:
        """Remove specific pattern"""
        if not pattern:
            return code
        matches = list(re.finditer(pattern, code, re.DOTALL | re.MULTILINE))
        if matches:
            self.stats['patterns_removed'][pattern_name] += len(matches)
            code = re.sub(pattern, '', code, flags=re.DOTALL | re.MULTILINE)
        return code
    def _clean_empty_lines(self, code: str) -> str:
        """Remove excessive empty lines"""
        # Replace multiple newlines with double newline
        code = re.sub(r'\n\s*\n\s*\n+', '\n\n', code)
        # Remove trailing whitespace
        code = '\n'.join(line.rstrip() for line in code.split('\n'))
        return code.strip()
    def get_stats(self) -> Dict:
        """Get preprocessing statistics"""
        return dict(self.stats)
    def log_stats(self):
        """Log preprocessing statistics"""
        if self.stats['total_files_preprocessed'] > 0:
            self.logger.info("=" * 60)
            self.logger.info("PREPROCESSING STATISTICS")
            self.logger.info("=" * 60)
            self.logger.info(f"Total files: {self.stats['total_files_preprocessed']}")
            self.logger.info(f"Lines removed: {self.stats['total_lines_removed']:,}")
            self.logger.info(f"Chars removed: {self.stats['total_chars_removed']:,}")
            if self.stats['patterns_removed']:
                self.logger.info("\nPatterns removed:")
                for pattern, count in sorted(
                    self.stats['patterns_removed'].items(), 
                    key=lambda x: x[1], 
                    reverse=True
                ):
                    self.logger.info(f"  - {pattern}: {count:,}")
#  TOKENIZER
class SolidityTokenizer:
    def _detect_vocab_version(self):
        """
        Detect vocab version and structure.
        Sets flags for compatibility with v6.3 grouped tokens.
        """
        vocab_path = Path(self.config.vocab_file)
        if not vocab_path.exists():
            self.logger.warning(f"Vocab file not found: {vocab_path}")
            self.vocab_version = "unknown"
            self.use_grouped_tokens = False
            self.waiting_strategy = "unknown"
            return
        try:
            with open(vocab_path, 'r', encoding='utf-8') as f:
                vocab_data = json.load(f)
            metadata = vocab_data.get('metadata', {})
            # Detect version
            self.vocab_version = metadata.get('version', 'unknown')
            # Detect if using grouped tokens (v6.3 style)
            token_dict = vocab_data.get('TOKEN', {})
            self.use_grouped_tokens = '<WS>' in token_dict
            # Detect WAITING strategy
            config_dict = metadata.get('config', {})
            updater_info = metadata.get('updater_info', {})
            # Try multiple sources for strategy
            self.waiting_strategy = (
                updater_info.get('strategy') or
                config_dict.get('waiting_strategy') or
                'unknown'
            )
            # Get actual placeholder_start from vocab
            if 'waiting_start_id' in config_dict:
                self.config.placeholder_start = config_dict['waiting_start_id']
            # Update config with detected values
            self.config.use_grouped_tokens = self.use_grouped_tokens
            self.config.vocab_version = self.vocab_version
            self.config.waiting_strategy = self.waiting_strategy
            # Log detection results
            self.logger.info(" Vocab Detection Results:")
            self.logger.info(f"   - Version: {self.vocab_version}")
            self.logger.info(f"   - Style: {'GROUPED (v6.3)' if self.use_grouped_tokens else 'INDIVIDUAL (old)'}")
            self.logger.info(f"   - WAITING strategy: {self.waiting_strategy}")
            self.logger.info(f"   - Placeholder start: {self.config.placeholder_start}")
            # Validate detection
            if self.use_grouped_tokens and '<WS>' not in token_dict:
                self.logger.error(" Grouped tokens flag set but <WS> not found in vocab!")
        except Exception as e:
            self.logger.error(f"Error detecting vocab version: {e}")
            import traceback
            traceback.print_exc()
            self.vocab_version = "error"
            self.use_grouped_tokens = False
            self.waiting_strategy = "unknown"
    def __init__(self, config: Config):
        """Initialize SolidityTokenizer with VocabUpdater integration"""
        self.config = config
        self.logger = logger
        #  Detect vocab version & structure FIRST
        self._detect_vocab_version()
        # Initialize preprocessor
        self.preprocessor = SolidityPreprocessor(
            enable_preprocessing=config.enable_preprocessing,
            aggressive=False
        )
        # VocabUpdater Integration
        if VOCABUPDATER_AVAILABLE and config.use_vocab_updater:
            self.logger.info("🔧 Initializing VocabUpdater...")
            try:
                self.vocab_updater = VocabUpdater(
                    vocab_path=config.vocab_file,
                    min_freq=config.min_freq,
                    auto_save=config.vocab_auto_save,
                    backup_on_update=config.vocab_backup_on_update,
                    save_interval=config.vocab_save_interval
                )
                # Sync vocab from VocabUpdater
                self.vocab = self.vocab_updater.token_to_id
                self.reverse_vocab = self.vocab_updater.id_to_token
                # Get initial stats
                vocab_stats = self.vocab_updater.get_statistics()
                self.logger.info(" VocabUpdater initialized:")
                self.logger.info(f"   - Vocab size: {len(self.vocab):,}")
                self.logger.info(f"   - WAITING buffer: {vocab_stats['waiting_tokens']:,}")
                self.logger.info(f"   - Pending tokens: {vocab_stats['pending_tokens']:,}")
                # Placeholder info (for compatibility)
                self.placeholder_start = len(self.vocab)
                self.placeholder_count = vocab_stats['tokens_promoted']
                self.max_placeholders = vocab_stats['waiting_tokens']
                # Use VocabUpdater mode
                self.use_vocab_updater = True
                #  Initialize waiting_tokens
                self.waiting_tokens = {}
                #  Initialize waiting_tokens
                self.waiting_tokens = {}
                #  Initialize waiting_tokens
                self.waiting_tokens = {}
            except Exception as e:
                self.logger.error(f" VocabUpdater initialization failed: {e}")
                self.logger.warning("   Falling back to old placeholder logic")
                self.use_vocab_updater = False
                self.vocab_updater = None
        else:
            self.use_vocab_updater = False
            self.vocab_updater = None
            if not VOCABUPDATER_AVAILABLE:
                self.logger.info("VocabUpdater not available, using old placeholder logic")
            else:
                self.logger.info("VocabUpdater disabled in config")
        #Fallback if not using VocabUpdater
        if not self.use_vocab_updater:
            # Vocabulary (old style)
            self.vocab = {}
            self.reverse_vocab = {}
            self.waiting_tokens = {}
            # Placeholder management (old style)
            self.placeholder_start = config.placeholder_start
            self.placeholder_count = 0
            self.max_placeholders = config.safe_max_placeholders
            # Load vocab old way
            self._initialize_vocab()
        # STATS & COUNTERS INITIALIZATION
        self.stats = {
            'total_tokens_processed': 0,
            'unk_count': 0,
            'placeholder_count': 0,
            'vocab_hits': 0,
            'fallback_used': 0,
            'oov_prevented': 0,
            'tokens_promoted': 0,
        }
        self.waiting_counts = Counter()
        self.token_counts = Counter()
        self._token_cache = {}
        self.cache_stats = {
            'hits': 0,
            'misses': 0,
            'total_calls': 0,
            'size': 0
        }
        self.cache_size_limit = 1000
        # Auto-save tracking
        if hasattr(self, 'use_vocab_updater') and self.use_vocab_updater:
            self.promoted_since_save = 0
            self.save_interval = config.vocab_save_interval
        # Initialize patterns and tokenizers
        self._initialize_patterns()
        self._initialize_tokenizers()
        if V9_FROZEN:
            # 2026-11-13 (VOCAB_V9_FROZEN): vocab chi doc - token chua co -> <unk>, KHONG promote WAITING
            # (promote theo thu tu gap trong tung lan chay lam id 456+ khac nhau giua cac lan chay).
            self.vocab_readonly = True
    def _initialize_vocab(self):
        """Initialize or load vocabulary"""
        if self.use_vocab_updater:
            # VocabUpdater handles this
            return
        vocab_path = Path(self.config.vocab_file)
        if vocab_path.exists():
            self.logger.info(f"Loading vocabulary from {vocab_path}")
            with open(vocab_path, 'r', encoding='utf-8') as f:
                vocab_data = json.load(f)
            self.vocab = vocab_data.get('TOKEN', {})
            self.waiting_tokens = vocab_data.get('WAITING', {})
            # Build reverse vocab
            self.reverse_vocab = {v: k for k, v in self.vocab.items()}
            # Calculate current placeholder count
            placeholder_indices = [
                idx for idx in self.vocab.values() 
                if idx >= self.placeholder_start
            ]
            if placeholder_indices:
                max_placeholder_idx = max(placeholder_indices)
                self.placeholder_count = max_placeholder_idx - self.placeholder_start + 1
            self.logger.info(f"Loaded {len(self.vocab):,} tokens")
            self.logger.info(f"Current placeholder count: {self.placeholder_count:,}")
            self.logger.info(f"Max safe placeholders: {self.max_placeholders:,}")
        else:
            self.logger.info("Initializing new vocabulary")
            self._create_base_vocab()
    def _create_base_vocab(self):
        """Create base vocabulary with special tokens"""
        # Special tokens
        special_tokens = {
            '<pad>': 0,
            '<unk>': 1,
            '<sos>': 2,
            '<eos>': 3,
            '<mask>': 4,
            '<space>': 5,
            '<newline>': 6,
            '<tab>': 7,
            '<VULN_START>': 100,
            '<VULN_END>': 101, 
        }
        # Common Solidity tokens
        solidity_tokens = {
            # Operators
            '>': 8, '<': 9, '_': 10, '(': 12, ')': 13, ';': 14,
            '=': 16, ',': 17, '.': 18, '{': 19, '}': 20,
            '+': 37, '!': 47, '*': 51, '-': 58, '/': 71, '|': 72,
            # Keywords
            'address': 21, 'uint256': 22, 'function': 23, 'public': 24,
            'returns': 27, 'uint': 28, 'msg': 29, 'sender': 30,
            'return': 31, 'require': 34, 'bool': 35, 'owner': 36,
            'if': 38, 'from': 39, 'internal': 44, 'string': 45,
            'constant': 46, 'true': 48, 'indexed': 49, 'event': 55,
            'contract': 54, 'mapping': 63, 'view': 64, 'bytes32': 66,
            'bytes': 67, 'pure': 77, 'emit': 78, 'is': 79,
            'else': 80, 'assert': 82, 'false': 83, 'external': 88,
            'memory': 89, 'storage': 90,
            # Generic tokens
            '<NUM>': 91,
            '<ADDR>': 92,
            '<HEX>': 93,
            '<STR>': 94,
        }
        self.vocab = {**special_tokens, **solidity_tokens}
        self.reverse_vocab = {v: k for k, v in self.vocab.items()}
        self.logger.info(f"Created base vocab with {len(self.vocab)} tokens")
    def _initialize_patterns(self):
        """Initialize enhanced regex patterns for better token coverage"""
        self.patterns = {
            # Literals
            'hex_literal': r'0x[0-9a-fA-F]+',
            'number': r'\d+',
            'address_literal': r'0x[0-9a-fA-F]{40}',
            # Identifiers
            'identifier': r'[a-zA-Z_][a-zA-Z0-9_]*',
            # Operators and punctuation
            'comparison': r'(==|!=|<=|>=|&&|\|\||<<|>>)',
            'assignment': r'(\+=|-=|\*=|/=|%=)',
            'single_char': r'[(){}\[\];,.<>+\-*/=!&|^%~?:]',
            # Whitespace
            'whitespace': r'[\s]+',
        }
        # Compile patterns
        self.compiled_patterns = {
            name: re.compile(pattern) 
            for name, pattern in self.patterns.items()
        }
    def _initialize_tokenizers(self):
        """Initialize primary and fallback tokenizers"""
        # Primary tokenizer - Solidity-aware
        solidity_pattern = (
            # 2026-11-10: marker anchor la 1 token nguyen khoi - truoc day bi
            # tach thanh '<' 'VULN_START' '>' -> moi anchor them 2 <CMP> gia.
            r'<VULN_START>|<VULN_END>|'
            + (_V9_MARKER_RE if V9_MARKERS else '')   # 2026-11-13 (V9): <SOLC_0_x>/<GK_KIND> = 1 token
            + (_STR_LITERAL_RE if FIX_V3 else '') +   # 2026-11-13 (FIX_V3): chuoi ky tu = 1 token -> <STR>
            r'\b0x[0-9a-fA-F]+\b|'  # Hex literals
            + (_NUM_LITERAL_RE if FIX_V3 else '') +   # 2026-11-13 (FIX_V3): 1e18 / 2.5e3 / 1 ether -> 1 token
            r'\b\d+\.?\d*\b|'        # Numbers
            r'\b[a-zA-Z_][a-zA-Z0-9_]*\b|'  # Identifiers
            # 2026-11-13: che do giu toan tu (TOKENIZER_KEEP_OPS=1) - toan tu nhieu ky tu la 1 token
            + (r'\*\*=?|<<=?|>>=?|==|!=|<=|>=|&&|\|\||\+\+|--|\+=|-=|\*=|/=|%=|\|=|&=|\^=|=>|' if KEEP_OPS else '') +
            r'[(){}\[\];,.<>+\-*/=!&|^%~?:]|'  # Operators
            r'[\s]+'                 # Whitespace
        )
        self.primary_tokenizer = RegexpTokenizer(solidity_pattern)
        # Fallback tokenizer
        if self.config.enable_fallback:
            from nltk.tokenize import WordPunctTokenizer
            self.fallback_tokenizer = WordPunctTokenizer()
        else:
            self.fallback_tokenizer = None
    def get_or_create_token_index(self, token: str) -> int:
        """
        Get or create token index.
        Uses VocabUpdater if available, falls back to old logic.
        """
        # VocabUpdater Mode
        if self.use_vocab_updater:
            # Check if token in vocab
            if token in self.vocab:
                self.stats['vocab_hits'] += 1
                return self.vocab[token]
            # 2026-09-09: che do READ-ONLY (bat khi chay song song nhieu
            # tien trinh - xem PipelineConfig.ENABLE_PARALLEL_PROCESSING).
            # BAT BUOC bo qua track/promote hoan toan: promote_token() ghi
            # truc tiep vao token_to_id/waiting_to_id dung chung trong tien
            # trinh nay - neu nhieu worker doc lap cung promote, ho se gan
            # CUNG 1 ID cho CAC TOKEN KHAC NHAU (moi worker co ban vocab
            # snapshot rieng, tu tang ID doc lap) -> hong du lieu ngam
            # (1 ID mang 2 nghia tuy dong duoc worker nao xu ly). Vocab da
            # ~90k token bao hoa nen anh huong chat luong la nho.
            if getattr(self, 'vocab_readonly', False):
                self.stats['unk_count'] += 1
                return self.vocab['<unk>']
            # Track token with VocabUpdater
            token_id = self.vocab_updater.track_token(token)
            if token_id != -1:
                self.stats['vocab_hits'] += 1
                return token_id
            # Check if can promote
            if self.vocab_updater.can_promote_token(token):
                success, new_id = self.vocab_updater.promote_token(token)
                if success:
                    # Sync vocab (VocabUpdater already saved to disk if auto_save=True)
                    self.vocab = self.vocab_updater.token_to_id
                    self.reverse_vocab = self.vocab_updater.id_to_token
                    # Update stats
                    self.stats['placeholder_count'] += 1
                    self.stats['tokens_promoted'] += 1
                    self.logger.debug(f" Promoted '{token}' → ID {new_id}")
                    return new_id
                else:
                    self.logger.warning(f"  Cannot promote '{token}' - WAITING buffer exhausted")
                    self.stats['oov_prevented'] += 1
                    self.stats['unk_count'] += 1
                    return self.vocab['<unk>']
            # Not enough frequency yet
            self.stats['unk_count'] += 1
            return self.vocab['<unk>']
        # Fallback Logic 
        else:
            # Token đã có trong vocab
            if token in self.vocab:
                self.stats['vocab_hits'] += 1
                return self.vocab[token]
            # Đếm số lần xuất hiện
            self.waiting_counts[token] += 1
            # Chưa đủ min_freq → <unk>
            if self.waiting_counts[token] < self.config.min_freq:
                self.stats['unk_count'] += 1
                return self.vocab['<unk>']
            # STRATEGY-DEPENDENT ALLOCATION
            if self.waiting_strategy is not None:
                if self.waiting_strategy == 'frequency':
                    # Frequency strategy: token should be pre-allocated
                    if token in self.waiting_tokens:
                        return self.waiting_tokens[token]
                    else:
                        # Not in WAITING → <unk>
                        self.logger.debug(
                            f"Token '{token}' not in WAITING buffer "
                            f"(frequency strategy) → <unk>"
                        )
                        self.stats['unk_count'] += 1
                        return self.vocab['<unk>']
                elif self.waiting_strategy == 'sequential':
                    # Sequential: find and use placeholder
                    # Look for <WAIT_XXXXX> placeholders
                    for placeholder, idx in list(self.waiting_tokens.items()):
                        if placeholder.startswith('<WAIT_'):
                            # Replace placeholder with actual token
                            del self.waiting_tokens[placeholder]
                            self.waiting_tokens[token] = idx
                            self.reverse_vocab[idx] = token
                            self.stats['placeholder_count'] += 1
                            self.logger.debug(
                                f"Allocated '{token}' → {placeholder} (ID {idx})"
                            )
                            return idx
                    # No placeholder available
                    self.logger.warning(
                        f"WAITING buffer exhausted for '{token}' → <unk>"
                    )
                    self.stats['oov_prevented'] += 1
                    self.stats['unk_count'] += 1
                    return self.vocab['<unk>']
            # Đủ min_freq → cấp placeholder
            if token not in self.waiting_tokens:
                if self.placeholder_count >= self.max_placeholders:
                    self.logger.warning(
                        f"Placeholder overflow, token '{token}' → <unk>"
                    )
                    self.stats['oov_prevented'] += 1
                    return self.vocab['<unk>']
                token_idx = self.placeholder_start + self.placeholder_count
                self.placeholder_count += 1
                self.stats['placeholder_count'] += 1
                if token_idx >= self.config.max_vocab_size:
                    raise VocabOverflowError(
                        f"Index {token_idx} exceeds max_vocab_size"
                    )
                self.waiting_tokens[token] = token_idx
                self.reverse_vocab[token_idx] = token
            return self.waiting_tokens[token]
    def _canonicalize_identifiers(self, tokens: List[str]) -> List[str]:
        """
        (Item #2, cai_thien.txt) Thay dinh danh do nguoi dung dat ten bang
        VAR_N / FUNC_N, danh so RIENG cho lan goi nay (moi slice/file mot bo
        dem moi) - xem docstring o dau file (SOLIDITY_RESERVED_WORDS /
        PRESERVED_FUNCTION_NAMES) de biet ly do giu nguyen mot so ten.

        tokens: raw token list TRUOC normalize_token (con nguyen '(' ')' rieng
        le, chua bi gop thanh <PAREN>...).
        """
        var_map: Dict[str, str] = {}
        func_map: Dict[str, str] = {}
        out = []
        n = len(tokens)
        # 2026-11-13 (V9_SEMANTIC_IDS): vai tro theo THAN LENH tinh truoc tren ca slice
        acl_body = v9_acl_by_body(tokens) if V9_SEMANTIC_IDS else set()
        for i, tok in enumerate(tokens):
            if not IDENTIFIER_RE.match(tok):
                out.append(tok)
                continue
            if tok in SOLIDITY_RESERVED_WORDS:
                out.append(tok)
                continue
            # FIX: modifier dung dang "bare" trong signature ham (vd
            # "function f() external onlyOwner {") KHONG co dau "(" theo
            # sau - truoc day chi giu nguyen ten preserved khi co "(" nen
            # dang bare nay van bi canonical hoa nham thanh VAR_N, mat dung
            # tin hieu quan trong nhat (ten modifier bao ve). Kiem tra
            # preserved-name TRUOC, khong phu thuoc is_call_like.
            if tok.lower() in PRESERVED_FUNCTION_NAMES:
                # 2026-11-13 (V9_PRESERVED_CANON): 1 cach viet chuan -> het trung lap hoa/thuong trong vocab
                out.append(v9_preserved_canonical(tok) if V9_PRESERVED_CANON else tok)
                continue
            if V9_SEMANTIC_IDS:
                role = '<SEM_ACL>' if tok in acl_body else v9_semantic_role(tok)
                if role:
                    out.append(role)
                    continue
            # Tim token khong-rong tiep theo (bo qua whitespace) de biet co
            # phai "ten_ham(" khong.
            j = i + 1
            while j < n and not tokens[j].strip():
                j += 1
            is_call_like = j < n and tokens[j] == '('
            if is_call_like:
                if tok not in func_map:
                    if len(func_map) >= self.config.max_canonical_funcs:
                        out.append('<FUNC_OVF>')
                        continue
                    func_map[tok] = f'FUNC_{len(func_map) + 1}'
                out.append(func_map[tok])
            else:
                if tok not in var_map:
                    if len(var_map) >= self.config.max_canonical_vars:
                        out.append('<VAR_OVF>')
                        continue
                    var_map[tok] = f'VAR_{len(var_map) + 1}'
                out.append(var_map[tok])
        return out

    def normalize_token(self, token: str) -> str:
        """
            SAFE: Normalize with fallback if grouped token missing
        """
        # Marker anchor -> dung ten token co san trong vocab (VULN_START/VULN_END)
        if token in ANCHOR_MARKER_TOKENS:
            return ANCHOR_MARKER_TOKENS[token]
        # Strings
        if (token.startswith('"') and token.endswith('"')) or \
           (token.startswith("'") and token.endswith("'")):
            return '<STR>'
        # Numbers
        if V9_MARKERS and token.startswith(('<SOLC_', '<GK_')) and token.endswith('>'):
            return token
        if V9_NUM_BUCKETS and (re.match(r'^\d+$', token) or _NUM_TOKEN_RE.match(token)):
            return v9_num_bucket(token)
        if re.match(r'^\d+$', token):
            return '<NUM>'
        if FIX_V3 and _NUM_TOKEN_RE.match(token):
            return '<NUM>'
        # Hex
        if re.match(r'^0x[0-9a-fA-F]+$', token):
            if len(token) == 42:
                return '<ADDR>'
            return '<HEX>'
        # Whitespace
        if token.isspace():
            if self.use_grouped_tokens:
                return '<WS>'
            else:
                if '\t' in token:
                    return '<tab>'
                elif '\n' in token:
                    return '<newline>'
                else:
                    return '<space>'
        if self.use_grouped_tokens and KEEP_OPS and token in KEEP_OPS_SET:
            # 2026-11-13 (TOKENIZER_KEEP_OPS=1): giu nguyen toan tu so hoc / so sanh / gan / logic
            # (truoc day '+=' va '-=' cung thanh <ARITH> <ASSIGN>, '==' thanh <ASSIGN> <ASSIGN>).
            return token
        if V9_SPLIT_PUNCT and token in V9_SPLIT_PUNCT_SET:
            # 2026-11-13 (V9_SPLIT_PUNCT): giu mo/dong ngoac va '.'/';'/',' rieng (truoc day <PAREN>/<BLOCK>/<PUNC>)
            return token
        if self.use_grouped_tokens:
            # Check if grouped tokens exist in vocab before returning
            if token in {';', ',', '.'}:
                return '<PUNC>' if '<PUNC>' in self.vocab else token
            if token in {'+', '-', '*', '/'}:
                return '<ARITH>' if '<ARITH>' in self.vocab else token
            if token == '=':
                return '<ASSIGN>' if '<ASSIGN>' in self.vocab else token
            if token in {'<', '>', '<=', '>=', '==', '!='}:
                return '<CMP>' if '<CMP>' in self.vocab else token
            if token in {'{', '}'}:
                return '<BLOCK>' if '<BLOCK>' in self.vocab else token
            if token in {'(', ')'}:
                return '<PAREN>' if '<PAREN>' in self.vocab else token
        # Clean token
        cleaned = token.strip()
        if not cleaned:
            return '<unk>'
        return cleaned
    def tokenize(self, code: str, max_length: Optional[int] = None) -> List[str]:
        """
        Enhanced tokenization with fallback and caching (FIXED)
        """
        if max_length is None:
            max_length = self.config.max_length
        if isinstance(max_length, bool) or not isinstance(max_length, int) or max_length < 0:
            raise ValueError("max_length must be a non-negative integer")
        # Cache entries are length- and recipe-specific.  Hashing only the code
        # returned a stale truncated sequence when callers requested another
        # max_length, and mutable config fields could silently reuse old output.
        self.cache_stats['total_calls'] += 1
        processed_code = self.preprocessor.preprocess(code)
        code_hash = hashlib.md5(processed_code.encode('utf-8')).hexdigest()
        cache_key = (
            code_hash,
            max_length,
            bool(self.config.enable_identifier_canonicalization),
            bool(self.config.enable_preprocessing),
            bool(self.use_grouped_tokens),
            FIX_V3,
            KEEP_OPS,
            KEEP_UNITS,
            V9_SPLIT_PUNCT,
            V9_NUM_BUCKETS,
            V9_RESERVED_EXT,
            V9_PRESERVED_CANON,
            V9_SEMANTIC_IDS,
            V9_MARKERS,
        )
        if cache_key in self._token_cache:
            self.cache_stats['hits'] += 1
            return list(self._token_cache[cache_key])
        self.cache_stats['misses'] += 1
        # ---- TOKENIZE ----
        try:
            tokens = self.primary_tokenizer.tokenize(processed_code)
        except Exception as e:
            self.logger.warning(f"Primary tokenizer failed: {e}, using fallback")
            if self.fallback_tokenizer:
                tokens = self.fallback_tokenizer.tokenize(processed_code)
                self.stats['fallback_used'] += 1
            else:
                tokens = processed_code.split()
        # ---- CANONICALIZE IDENTIFIERS (item #2, cai_thien.txt) ----
        if self.config.enable_identifier_canonicalization:
            tokens = self._canonicalize_identifiers(tokens)
        # ---- NORMALIZE ----
        normalized_tokens = [self.normalize_token(t) for t in tokens if t.strip()]
        self.token_counts.update(normalized_tokens)
        if len(normalized_tokens) > max_length:
            normalized_tokens = normalized_tokens[:max_length]
        self.stats['total_tokens_processed'] += len(normalized_tokens)
        # ---- SAVE TO CACHE (QUAN TRỌNG) ----
        if len(processed_code) <= self.cache_size_limit:
            self._token_cache[cache_key] = tuple(normalized_tokens)
            self.cache_stats['size'] = len(self._token_cache)
            # Dict insertion order provides a small FIFO cache.  The name used
            # to say LRU, but reads do not refresh insertion order.
            max_cache_entries = min(self.config.cache_size, 1000)
            if len(self._token_cache) > max_cache_entries:
                self._token_cache.pop(next(iter(self._token_cache)))
                self.cache_stats['size'] = len(self._token_cache)
            return list(self._token_cache[cache_key])
        return normalized_tokens
    def encode(self, code: str, add_special_tokens: bool = True) -> List[int]:
        self.logger.warning(
            "encode(code) is deprecated. "
            "Use tokenize() + encode_tokens() instead."
        )
        # TOKENIZER_CAP_V2=1: Config.max_length is the final model sequence length, so space for <sos>/<eos>
        # is reserved before tokenization. Off (default): legacy ids (content capped at max_length, then <sos>/<eos>).
        special_count = 2 if add_special_tokens else 0
        content_limit = self.config.max_length - special_count if CAP_V2 else self.config.max_length
        if content_limit < 0:
            raise ValueError("max_length is too small for requested special tokens")
        tokens = self.tokenize(code, max_length=content_limit)
        return self.encode_tokens(tokens, add_special_tokens=add_special_tokens)

    def encode_tokens(self, tokens: List[str], add_special_tokens: bool = True) -> List[int]:
        """
        Encode pre-tokenized tokens to indices. With TOKENIZER_CAP_V2=1, ``Config.max_length``
        includes the optional <sos>/<eos> tokens and content is truncated before IDs are emitted.
        """
        tokens = list(tokens)
        if CAP_V2:
            special_count = 2 if add_special_tokens else 0
            content_limit = self.config.max_length - special_count
            if content_limit < 0:
                raise ValueError("max_length is too small for requested special tokens")
            tokens = tokens[:content_limit]
        indices = []
        if add_special_tokens:
            indices.append(self.vocab['<sos>'])
        for token in tokens:
            idx = self.get_or_create_token_index(token)
            if self.config.enable_strict_validation:
                if idx >= self.config.max_vocab_size:
                    raise VocabOverflowError(
                        f"Token '{token}' has index {idx} >= "
                        f"max_vocab_size {self.config.max_vocab_size}"
                    )
            indices.append(idx)
        if add_special_tokens:
            indices.append(self.vocab['<eos>'])
        return indices
    def decode(self, indices: List[int]) -> str:
        output = []
        for idx in indices:
            token = self.reverse_vocab.get(idx)
            if token is None:
                continue
            if token == '<space>':
                output.append(' ')
            elif token == '<newline>':
                output.append('\n')
            elif token == '<tab>':
                output.append('\t')
            elif token.startswith('<') and token.endswith('>'):
                # Skip special tokens like <sos>, <eos>, <unk>
                continue
            else:
                output.append(token)
        return ''.join(output)
    def update_vocab(self, promote_threshold: Optional[int] = None):
        if V9_FROZEN:  # 2026-11-13 (T003 MINOR): vocab dong bang -> khong promote, khong ghi file
            self.logger.info(" VOCAB_V9_FROZEN: update_vocab() bi bo qua")
            return
        """
        Update vocabulary by promoting frequent waiting tokens
        """
        if promote_threshold is None:
            promote_threshold = self.config.min_freq
        self.logger.info("=" * 60)
        self.logger.info("UPDATING VOCABULARY")
        self.logger.info("=" * 60)
        # Find tokens to promote
        tokens_to_promote = {
            token: count
            for token, count in self.waiting_counts.items()
            if count >= promote_threshold and token in self.waiting_tokens
        }
        self.logger.info(
            f"Promoting {len(tokens_to_promote):,} tokens from WAITING to TOKEN"
        )
        # Promote tokens
        for token in tokens_to_promote:
            idx = self.waiting_tokens[token]
            self.vocab[token] = idx
            del self.waiting_tokens[token]
            del self.waiting_counts[token]
        # Log stats
        self.logger.info(f"TOKEN: {len(self.vocab):,} tokens")
        self.logger.info(f"WAITING: {len(self.waiting_tokens):,} tokens")
        self.logger.info(f"Placeholder count: {self.placeholder_count:,}")
        self.logger.info(
            f"Remaining capacity: {self.max_placeholders - self.placeholder_count:,}"
        )
        # Save vocabulary
        self.save_vocab()
    def save_vocab(self, custom_path: Optional[str] = None):
        if V9_FROZEN:  # 2026-11-13 (T003 MINOR): vocab dong bang -> khong ghi lai metadata/md5
            self.logger.info(" VOCAB_V9_FROZEN: save_vocab() bi bo qua")
            return
        """
             Save vocabulary (works for both modes)
        """
        from datetime import datetime
        # VocabUpdater mode
        if self.use_vocab_updater:
            if not hasattr(self, 'vocab_updater'):
                self.logger.warning("VocabUpdater not initialized, cannot save")
                return
            try:
                self.vocab_updater.save()
                #  Validate save
                import json
                with open(self.config.vocab_file, 'r', encoding='utf-8') as f:
                    saved_data = json.load(f)
                saved_token_count = len(saved_data.get('TOKEN', {}))
                current_token_count = len(self.vocab_updater.token_to_id)
                if saved_token_count != current_token_count:
                    self.logger.error(
                        f" Save validation FAILED: "
                        f"saved {saved_token_count} tokens but have {current_token_count} in memory"
                    )
                else:
                    self.logger.info(f" Vocab saved & validated: {saved_token_count:,} tokens")
            except Exception as e:
                self.logger.error(f" Failed to save vocab: {e}")
                raise  # Re-raise to alert user
            return
        save_path = Path(custom_path or self.config.vocab_file)
        save_path.parent.mkdir(parents=True, exist_ok=True)
        # Get max index
        all_indices = list(self.vocab.values()) + list(self.waiting_tokens.values())
        max_idx = max(all_indices) if all_indices else 0
        vocab_data = {
            'metadata': {
                'total_tokens': len(self.vocab) + len(self.waiting_tokens),
                'token_count': len(self.vocab),
                'waiting_count': len(self.waiting_tokens),
                'placeholder_count': self.placeholder_count if hasattr(self, 'placeholder_count') else 0,
                'max_index': max_idx,
                'last_updated': datetime.now().isoformat(),
                'version': '6.3-compatible',
                'preprocessing_enabled': self.config.enable_preprocessing,
                'config': {
                    'min_freq': self.config.min_freq,
                    'max_vocab_size': self.config.max_vocab_size,
                    'placeholder_start': self.placeholder_start if hasattr(self, 'placeholder_start') else 0,
                }
            },
            'TOKEN': self.vocab,
            'WAITING': self.waiting_tokens
        }
        with open(save_path, 'w', encoding='utf-8') as f:
            json.dump(vocab_data, f, indent=2, ensure_ascii=False)
        self.logger.info(f" Vocabulary saved to {save_path}")
        self.logger.info(f"  - TOKEN: {len(self.vocab):,}")
        self.logger.info(f"  - WAITING: {len(self.waiting_tokens):,}")
        self.logger.info(f"  - Max index: {max_idx:,}")
    def _validate_saved_vocab(self, vocab_path: Path):
        """
        Validate that saved vocabulary has no OOV issues
        """
        with open(vocab_path, 'r', encoding='utf-8') as f:
            vocab_data = json.load(f)
        max_idx = vocab_data['metadata']['max_index']
        max_vocab_size = vocab_data['metadata']['config']['max_vocab_size']
        if max_idx >= max_vocab_size:
            raise VocabOverflowError(
                f"Validation failed: max_index ({max_idx}) >= "
                f"max_vocab_size ({max_vocab_size})"
            )
        self.logger.info("✓ Vocabulary validation passed")
    def analyze_coverage(self, sample_codes: List[str]) -> Dict:
        """Measure coverage after token-to-ID mapping, not from raw strings."""
        self.logger.info("Analyzing tokenizer coverage...")
        total_tokens = 0
        unk_tokens = 0
        covered_tokens = set()
        unknown_token_types = set()
        unique_tokens = set()
        unk_id = self.vocab.get('<unk>', 1)
        for code in tqdm(sample_codes, desc="Analyzing coverage"):
            tokens = self.tokenize(code)
            # read-only lookup: encode_tokens() can track/promote WAITING tokens and save the vocab
            indices = [self.vocab.get(tok, unk_id) for tok in tokens]
            unique_tokens.update(tokens)
            total_tokens += len(indices)
            for token, idx in zip(tokens, indices):
                if idx == unk_id:
                    unk_tokens += 1
                    unknown_token_types.add(token)
                else:
                    covered_tokens.add(token)
        coverage_rate = len(covered_tokens) / len(unique_tokens) * 100 if unique_tokens else 0
        unk_rate = unk_tokens / total_tokens * 100 if total_tokens else 0
        results = {
            'total_tokens': total_tokens,
            'unique_tokens': len(unique_tokens),
            'covered_tokens': len(covered_tokens),
            'unknown_token_types': len(unknown_token_types),
            'coverage_rate': coverage_rate,
            'unk_tokens': unk_tokens,
            'unk_rate': unk_rate,
        }
        self.logger.info("=" * 60)
        self.logger.info("COVERAGE ANALYSIS")
        self.logger.info("=" * 60)
        for key, value in results.items():
            if isinstance(value, float):
                self.logger.info(f"{key}: {value:.2f}%")
            else:
                self.logger.info(f"{key}: {value:,}")
        return results
    def get_stats(self) -> Dict:
        """Get tokenizer statistics"""
        return {
            **self.stats,
            'vocab_size': len(self.vocab),
            'waiting_size': len(self.waiting_tokens),
            'placeholder_usage': f"{self.placeholder_count}/{self.max_placeholders}",
            'placeholder_usage_percent': self.placeholder_count / self.max_placeholders * 100,
        }
    def log_stats(self):
        """Log tokenizer statistics"""
        stats = self.get_stats()
        self.logger.info("=" * 60)
        self.logger.info("TOKENIZER STATISTICS")
        self.logger.info("=" * 60)
        for key, value in stats.items():
            if isinstance(value, float):
                self.logger.info(f"{key}: {value:.2f}")
            else:
                self.logger.info(f"{key}: {value}")
    def get_cache_stats(self) -> Dict[str, Any]:
        """Get token cache statistics"""
        total = self.cache_stats['total_calls']
        hit_rate = self.cache_stats['hits'] / total if total > 0 else 0
        return {
            'total_calls': total,
            'cache_hits': self.cache_stats['hits'],
            'cache_misses': self.cache_stats['misses'],
            'hit_rate': hit_rate,
            'cache_size': self.cache_stats['size'],
            'memory_estimate_mb': self.cache_stats['size'] * 200 * 8 / (1024 * 1024)
        }
    def clear_cache(self):
        """Clear token cache"""
        self._token_cache.clear()
        self.cache_stats['size'] = 0
        self.logger.info("Token cache cleared")
    def print_cache_stats(self):
        """Print cache statistics"""
        stats = self.get_cache_stats()
        self.logger.info(f"Token Cache Stats:")
        self.logger.info(f"  Total calls: {stats['total_calls']}")
        self.logger.info(f"  Cache hits: {stats['cache_hits']} ({stats['hit_rate']:.1%})")
        self.logger.info(f"  Cache size: {stats['cache_size']} entries")
        self.logger.info(f"  Memory: ~{stats['memory_estimate_mb']:.1f} MB")
    # VOCABULARY MANAGEMENT & STATISTICS
    def print_vocab_stats(self):
        """Print vocabulary statistics"""
        if not hasattr(self, 'use_vocab_updater') or not self.use_vocab_updater:
            self.logger.info("VocabUpdater not active, no stats to print")
            return
        vocab_stats = self.vocab_updater.get_statistics()
        print("\n" + "="*80)
        print(" VOCABULARY STATISTICS")
        print("="*80)
        print(f"Final vocab size:       {len(self.vocab):,}")
        print(f"WAITING buffer left:    {vocab_stats['waiting_tokens']:,}")
        print(f"Tokens promoted:        {self.stats['tokens_promoted']:,}")
        print(f"Pending tokens:         {vocab_stats['pending_tokens']:,}")
        print(f"UNK tokens:             {self.stats['unk_count']:,}")
        print(f"Vocab hits:             {self.stats['vocab_hits']:,}")
        if vocab_stats['top_pending']:
            print("\n Top Pending Tokens (ready to promote):")
            for i, (token, count) in enumerate(vocab_stats['top_pending'], 1):
                print(f"  {i:2d}. '{token}': {count:,} occurrences")
        if vocab_stats['waiting_tokens'] < 1000:
            print("\n  WARNING: WAITING buffer is low!")
            print(f"   Only {vocab_stats['waiting_tokens']:,} tokens left")
        print("="*80)
    def get_vocab_info(self) -> Dict:
        """Get comprehensive vocab information"""
        if not hasattr(self, 'use_vocab_updater') or not self.use_vocab_updater:
            return {
                'vocab_size': len(self.vocab),
                'mode': 'fallback',
                'unk_count': self.stats['unk_count'],
                'vocab_hits': self.stats['vocab_hits']
            }
        vocab_stats = self.vocab_updater.get_statistics()
        return {
            'vocab_size': len(self.vocab),
            'waiting_buffer': vocab_stats['waiting_tokens'],
            'tokens_promoted': self.stats['tokens_promoted'],
            'pending_tokens': vocab_stats['pending_tokens'],
            'unk_count': self.stats['unk_count'],
            'vocab_hits': self.stats['vocab_hits'],
            'mode': 'vocabupdater',
            'top_pending': vocab_stats['top_pending'][:5]
        }
    def validate_vocab_compatibility(self) -> bool:
        """Validate vocab structure and report real OK/WARN/ERROR counts."""
        self.logger.info("\n" + "="*80)
        self.logger.info("VALIDATING VOCAB COMPATIBILITY")
        self.logger.info("="*80)
        if not self.vocab:
            self.logger.error("Vocab is empty")
            return False

        checks = []
        version = getattr(self, 'vocab_version', 'unknown')
        checks.append(("WARN" if version in (None, 'unknown', 'error') else "OK",
                       f"Vocab version: {version}"))

        if getattr(self, 'use_grouped_tokens', False):
            has_ws = '<WS>' in self.vocab
            has_punc = '<PUNC>' in self.vocab
            if has_ws and has_punc:
                checks.append(("OK", "Grouped tokens detected"))
            elif has_ws:
                checks.append(("WARN", "Partial grouped tokens: <PUNC> is missing"))
            else:
                checks.append(("ERROR", "Grouped-token flag is set but <WS> is missing"))
        else:
            has_individual_ws = '<space>' in self.vocab or '<newline>' in self.vocab
            checks.append(("OK" if has_individual_ws else "WARN",
                           "Individual whitespace tokens detected" if has_individual_ws else
                           "No individual whitespace tokens found"))

        strategy = getattr(self, 'waiting_strategy', None)
        if strategy in ('frequency', 'sequential'):
            checks.append(("OK", f"WAITING strategy: {strategy}"))
        elif strategy in (None, 'unknown'):
            checks.append(("WARN", "WAITING strategy is not declared"))
        else:
            checks.append(("ERROR", f"Unknown WAITING strategy: {strategy}"))

        waiting_count = len(getattr(self, 'waiting_tokens', {}) or {})
        checks.append(("OK" if waiting_count else "WARN",
                       f"WAITING buffer: {waiting_count:,} tokens" if waiting_count else
                       "WAITING buffer is empty"))

        if V9_FROZEN or getattr(self, 'vocab_readonly', False):
            checks.append(("OK", "Vocab is read-only; placeholder allocation is disabled"))
        else:
            start = getattr(self.config, 'placeholder_start', 0)
            max_token_id = max(self.vocab.values())
            if start > max_token_id:
                checks.append(("OK", f"Placeholder start {start:,} is after max token ID {max_token_id:,}"))
            else:
                checks.append(("ERROR", f"Placeholder start {start:,} overlaps token IDs through {max_token_id:,}"))

        for status, message in checks:
            self.logger.info(f"[{status}] {message}")
        failures = sum(1 for status, _ in checks if status == "ERROR")
        warnings = sum(1 for status, _ in checks if status == "WARN")
        self.logger.info("="*80)
        if failures:
            self.logger.error(f"VALIDATION FAILED ({failures} errors, {warnings} warnings)")
            return False
        if warnings:
            self.logger.warning(f"VALIDATION PASSED WITH WARNINGS ({warnings})")
        else:
            self.logger.info("VALIDATION PASSED")
        return True
    def validate_vocab_persistence(self) -> bool:
        """
        Validate that promoted tokens are actually saved to disk.
        Returns:
            True if vocab file matches in-memory state
        """
        if not self.use_vocab_updater:
            return True  # Not using VocabUpdater, skip validation
        try:
            import json
            from pathlib import Path
            vocab_path = Path(self.config.vocab_file)
            if not vocab_path.exists():
                self.logger.error(f" Vocab file not found: {vocab_path}")
                return False
            # Load file
            with open(vocab_path, 'r', encoding='utf-8') as f:
                saved_data = json.load(f)
            # Compare
            saved_tokens = set(saved_data.get('TOKEN', {}).keys())
            memory_tokens = set(self.vocab_updater.token_to_id.keys())
            if saved_tokens != memory_tokens:
                missing_in_file = memory_tokens - saved_tokens
                extra_in_file = saved_tokens - memory_tokens
                if missing_in_file:
                    self.logger.error(f" {len(missing_in_file)} tokens in memory but NOT in file:")
                    for token in list(missing_in_file)[:5]:
                        self.logger.error(f"   - '{token}'")
                if extra_in_file:
                    self.logger.warning(f"  {len(extra_in_file)} tokens in file but NOT in memory")
                return False
            self.logger.info(f" Vocab persistence validated: {len(saved_tokens):,} tokens")
            return True
        except Exception as e:
            self.logger.error(f" Validation failed: {e}")
            return False
    def finalize(self):
        """
        Finalize tokenizer session.
        Batch promote pending tokens and save vocab.
        Call this at the end of processing.
        """
        self.logger.info("\n" + "="*80)
        self.logger.info(" FINALIZING TOKENIZER")
        self.logger.info("="*80)
        if V9_FROZEN:
            # 2026-11-13 (VOCAB_V9_FROZEN): khong promote, khong ghi lai file vocab (md5 run vocab = md5 vocab goc)
            self.logger.info(" VOCAB_V9_FROZEN: bo qua promote/luu vocab")
        elif hasattr(self, 'use_vocab_updater') and self.use_vocab_updater:
            try:
                promoted = self.vocab_updater.batch_promote_pending()
                if promoted:
                    self.logger.info(f" Final batch promotion: {len(promoted):,} tokens")
                    self.vocab = self.vocab_updater.token_to_id
                    self.reverse_vocab = self.vocab_updater.id_to_token
                    self.stats['tokens_promoted'] += len(promoted)
                self.save_vocab()
                self.print_vocab_stats()
            except Exception as e:
                self.logger.error(f"Error during finalization: {e}")
        else:
            self.logger.info("VocabUpdater not active, skipping finalization")
        self.logger.info("="*80)
        self.logger.info(" Tokenizer finalized")
        self.logger.info("="*80)
# DATA PROCESSOR
class DataProcessor:
    """
    Process Solidity contracts and create training dataset
    """
    def __init__(self, base_dir: str, config: Config):
        """Initialize DataProcessor"""
        self.base_dir = Path(base_dir)
        self.config = config
        self.logger = logger
        # Initialize tokenizer
        self.tokenizer = SolidityTokenizer(config)
        # Load processed files
        self.processed_files_path = Path(config.processed_files_json)
        self.processed_files = self._load_processed_files()
        # Stats
        self.stats = {
            'total_files': 0,
            'processed_files': 0,
            'skipped_files': 0,
            'error_files': 0,
            'total_contracts': 0
        }
    def _load_processed_files(self) -> set:
        """Load set of already processed files"""
        if self.processed_files_path.exists():
            try:
                with open(self.processed_files_path, 'r') as f:
                    data = json.load(f)
                    return set(data.get('processed_files', []))
            except Exception as e:
                self.logger.warning(f"Error loading processed files: {e}")
        return set()
    def _save_processed_files(self):
        """Save processed files list"""
        try:
            self.processed_files_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.processed_files_path, 'w') as f:
                json.dump({
                    'processed_files': list(self.processed_files),
                    'count': len(self.processed_files)
                }, f, indent=2)
        except Exception as e:
            self.logger.error(f"Error saving processed files: {e}")
    def process_contract(self, sol_file: Path, update_vocab: bool = False) -> list:
        """
        Process a single contract file
        Returns:
            List of (contract_name, indices, code, unk_ratio, tokens, label, seq_len)
        """
        file_key = str(sol_file.relative_to(self.base_dir))
        # Skip if already processed
        if file_key in self.processed_files:
            self.stats['skipped_files'] += 1
            return []
        try:
            # Read file
            with open(sol_file, 'r', encoding='utf-8', errors='ignore') as f:
                code = f.read()
            # Check if empty
            if not code.strip():
                self.logger.debug(f"Empty file: {sol_file.name}")
                self.processed_files.add(file_key)
                self.stats['skipped_files'] += 1
                return []
            # Tokenize
            tokens = self.tokenizer.tokenize(code)
            # Calculate UNK ratio
            # unk_id = self.tokenizer.vocab.get('<unk>', -1)
            # unk_count = tokens.count(unk_id) if unk_id != -1 else 0
            # unk_ratio = unk_count / len(tokens) if len(tokens) > 0 else 0
            unk_count = tokens.count('<unk>')
            unk_ratio = unk_count / len(tokens) if tokens else 0
            # Create record
            contract_name = sol_file.stem
            label = 0  # Default label
            indices = self.tokenizer.encode_tokens(tokens)
            result = [(
                contract_name,
                indices,
                code,
                unk_ratio,
                tokens,
                label,
                len(indices)
            )]
            # Mark as processed
            self.processed_files.add(file_key)
            self.stats['processed_files'] += 1
            self.stats['total_contracts'] += 1
            return result
        except Exception as e:
            self.logger.error(f"Error processing {sol_file.name}: {e}")
            self.stats['error_files'] += 1
            return []
    def process_all_contracts(self, update_vocab: bool = False) -> list:
        """
        Process all contracts in base directory
        Returns:
            List of all processed records
        """
        self.logger.info(f"\nProcessing contracts in: {self.base_dir}")
        # Find all .sol files
        sol_files = list(self.base_dir.rglob("*.sol"))
        self.stats['total_files'] = len(sol_files)
        self.logger.info(f"Found {len(sol_files):,} Solidity files")
        if len(sol_files) == 0:
            self.logger.warning("No .sol files found!")
            return []
        # Process files
        all_results = []
        for i, sol_file in enumerate(sol_files, 1):
            if i % 100 == 0:
                self.logger.info(f"Progress: {i:,}/{len(sol_files):,} files")
            results = self.process_contract(sol_file, update_vocab)
            all_results.extend(results)
        # Save processed files list
        self._save_processed_files()
        # Log stats
        self.logger.info(f"\n Processing Stats:")
        self.logger.info(f"  Total files: {self.stats['total_files']:,}")
        self.logger.info(f"  Processed: {self.stats['processed_files']:,}")
        self.logger.info(f"  Skipped: {self.stats['skipped_files']:,}")
        self.logger.info(f"  Errors: {self.stats['error_files']:,}")
        self.logger.info(f"  Contracts: {self.stats['total_contracts']:,}")
        return all_results
    def save_tensors(self, csv_path: Path, indices_path: Path, labels_path: Path):
        """Save tokenized data as PyTorch tensors"""
        try:
            import pandas as pd
            import torch
            df = pd.read_csv(csv_path, encoding='utf-8')
            # Parse indices
            indices_list = []
            labels_list = []
            for idx, row in df.iterrows():
                try:
                    # Parse indices string
                    indices_str = row['indices']
                    if isinstance(indices_str, str):
                        indices = eval(indices_str)  # Safe for list of ints
                    else:
                        indices = indices_str
                    indices_list.append(indices)
                    labels_list.append(row['label'])
                except Exception as e:
                    self.logger.warning(f"Error parsing row {idx}: {e}")
                    continue
            # Convert to tensors
            # Pad sequences to same length
            max_len = max(len(seq) for seq in indices_list)
            padded_indices = []
            for seq in indices_list:
                if len(seq) < max_len:
                    seq = seq + [0] * (max_len - len(seq))
                elif len(seq) > max_len:
                    seq = seq[:max_len]
                padded_indices.append(seq)
            indices_tensor = torch.tensor(padded_indices, dtype=torch.long)
            labels_tensor = torch.tensor(labels_list, dtype=torch.long)
            # Save
            torch.save(indices_tensor, indices_path)
            torch.save(labels_tensor, labels_path)
            self.logger.info(f"\n Saved tensors:")
            self.logger.info(f"  Indices: {indices_path} {indices_tensor.shape}")
            self.logger.info(f"  Labels: {labels_path} {labels_tensor.shape}")
        except Exception as e:
            self.logger.error(f"Error saving tensors: {e}")
    def validate_dataset(self, csv_path: Path):
        """Validate generated dataset"""
        try:
            import pandas as pd
            df = pd.read_csv(csv_path, encoding='utf-8')
            self.logger.info(f"\n Dataset Validation:")
            self.logger.info(f"  Total records: {len(df):,}")
            self.logger.info(f"  Columns: {list(df.columns)}")
            # Check for nulls
            nulls = df.isnull().sum()
            if nulls.any():
                self.logger.warning(f"  Null values found:\n{nulls[nulls > 0]}")
            else:
                self.logger.info(f"   No null values")
            # Check sequence lengths
            if 'sequence_length' in df.columns:
                avg_len = df['sequence_length'].mean()
                max_len = df['sequence_length'].max()
                min_len = df['sequence_length'].min()
                self.logger.info(f"  Sequence lengths:")
                self.logger.info(f"    Avg: {avg_len:.1f}")
                self.logger.info(f"    Max: {max_len:,}")
                self.logger.info(f"    Min: {min_len:,}")
            # Check UNK ratio
            if 'unk_ratio' in df.columns:
                avg_unk = df['unk_ratio'].mean()
                self.logger.info(f"  Avg UNK ratio: {avg_unk*100:.2f}%")
                if avg_unk > 0.1:
                    self.logger.warning(f"    High UNK ratio!")
        except Exception as e:
            self.logger.error(f"Validation error: {e}")
    def finalize(self):
        """Finalize processing - DataProcessor specific cleanup"""
        self.logger.info("\n" + "="*80)
        self.logger.info(" FINALIZING DATA PROCESSOR")
        self.logger.info("="*80)
        # Save processed files one last time
        self._save_processed_files()
        # Finalize tokenizer
        if hasattr(self.tokenizer, 'finalize'):
            self.tokenizer.finalize()
        # Log final stats
        self.logger.info("\n Final Processing Statistics:")
        self.logger.info(f"  Total files scanned:    {self.stats['total_files']:,}")
        self.logger.info(f"  Successfully processed: {self.stats['processed_files']:,}")
        self.logger.info(f"  Skipped (cached):       {self.stats['skipped_files']:,}")
        self.logger.info(f"  Errors:                 {self.stats['error_files']:,}")
        self.logger.info(f"  Total contracts:        {self.stats['total_contracts']:,}")
        self.logger.info("="*80)
        self.logger.info(" DataProcessor finalized")
        self.logger.info("="*80)
def parse_args():
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(
        description="Enhanced Solidity Tokenizer v3.0"
    )
    parser.add_argument(
        '--vocab_file',
        type=str,
        default='/home/deployer/Desktop/projectAI/buildVocab/vocab_v7_final.json',
        help='Path to vocabulary file'
    )
    parser.add_argument(
        '--min_freq',
        type=int,
        default=20,
        help='Minimum frequency for token promotion'
    )
    parser.add_argument(
        '--max_vocab_size',
        type=int,
        default=35000,
        help='Maximum vocabulary size'
    )
    parser.add_argument(
        '--max_length',
        type=int,
        default=512,
        help='Maximum sequence length'
    )
    parser.add_argument(
        '--num_processes',
        type=int,
        default=16,
        help='Number of processes for multiprocessing'
    )
    parser.add_argument(
        '--output_dir',
        type=str,
        default='data',
        help='Output directory'
    )
    parser.add_argument(
        '--output_csv',
        type=str,
        default='enhanced_data_v3.csv',
        help='Output CSV file name'
    )
    parser.add_argument(
        '--base_dir',
        type=str,
        nargs='*',
        help='Base directory or directories containing Solidity files'
    )
    parser.add_argument(
        '--use_multiprocessing',
        action='store_true',
        default=True,
        help='Enable multiprocessing'
    )
    parser.add_argument(
        '--enable_preprocessing',
        action='store_true',
        default=True,
        help='Enable preprocessing'
    )
    parser.add_argument(
        '--enable_validation',
        action='store_true',
        default=True,
        help='Enable strict validation'
    )
    parser.add_argument(
        '--enable_coverage_analysis',
        action='store_true',
        default=True,
        help='Enable token coverage analysis'
    )
    parser.add_argument(
        '--validate_only',
        action='store_true',
        default=False,
        help='Only validate existing CSV without processing'
    )
    parser.add_argument(
        '--analysis_only',
        action='store_true',
        default=False,
        help='Only analyze directory structure without processing'
    )
    parser.add_argument(
        '--skip_vocab_update',
        action='store_true',
        default=False,
        help='Skip vocabulary update'
    )
    return parser.parse_args()
def main():
    """Main function"""
    try:
        args = parse_args()
        # Create config
        config = Config(
            vocab_file=args.vocab_file,
            min_freq=args.min_freq,
            max_vocab_size=args.max_vocab_size,
            placeholder_start=23586,
            max_length=args.max_length,
            num_processes=args.num_processes,
            output_dir=args.output_dir,
            use_multiprocessing=args.use_multiprocessing,
            output_csv=args.output_csv,
            processed_files_json=f"{args.output_dir}/processed_files_v3.json",
            enable_preprocessing=args.enable_preprocessing,
            enable_strict_validation=args.enable_validation,
            enable_token_coverage_analysis=args.enable_coverage_analysis,
        )
        # Log configuration
        logger.info("=" * 60)
        logger.info("ENHANCED SOLIDITY TOKENIZER v3.0")
        logger.info("=" * 60)
        logger.info(f"Preprocessing: {config.enable_preprocessing}")
        logger.info(f"Strict validation: {config.enable_strict_validation}")
        logger.info(f"Coverage analysis: {config.enable_token_coverage_analysis}")
        logger.info(f"Min frequency: {config.min_freq}")
        logger.info(f"Max vocab size: {config.max_vocab_size}")
        logger.info(f"Max sequence length: {config.max_length}")
        logger.info(f"Safe max placeholders: {config.safe_max_placeholders:,}")
        logger.info("=" * 60)
        # Validate-only mode
        if args.validate_only:
            logger.info("Running validation-only mode")
            csv_path = Path(args.output_csv)
            if not csv_path.exists():
                logger.error(f"CSV file not found: {csv_path}")
                return
            processor = DataProcessor(base_dir=".", config=config)
            processor.validate_dataset(csv_path)
            logger.info("Validation completed successfully")
            return
        # Default directories
        base_dirs = ["/home/deployer/Desktop/projectAI/buildVocab/SourceCodes"]
        directories = args.base_dir if args.base_dir else base_dirs
        # Validate directories
        valid_directories = []
        for directory in directories:
            if os.path.exists(directory):
                valid_directories.append(directory)
                logger.info(f" Found base directory: {directory}")
            else:
                logger.warning(f" Base directory not found: {directory}")
        if not valid_directories:
            logger.error("No valid base directories found")
            return
        # Analysis-only mode
        if args.analysis_only:
            logger.info("Running analysis-only mode")
            for base_dir in valid_directories:
                processor = DataProcessor(base_dir=base_dir, config=config)
                contract_dirs = processor.get_all_labeled_directories()
                for dir_path in contract_dirs:
                    contract_paths = list(dir_path.rglob("*.sol"))
                    logger.info(
                        f"Directory {dir_path.name}: "
                        f"{len(contract_paths)} .sol files"
                    )
            return
        # Process all directories
        all_csv_data = []
        main_processor = None
        for base_dir in valid_directories:
            logger.info(f"\nProcessing: {base_dir}")
            processor = DataProcessor(base_dir=base_dir, config=config)
            csv_data = processor.process_all_contracts(
                update_vocab=not args.skip_vocab_update
            )
            all_csv_data.extend(csv_data)
            if main_processor is None:
                main_processor = processor
        # Save results
        if all_csv_data:
            output_csv = Path(config.output_csv)
            output_csv.parent.mkdir(parents=True, exist_ok=True)
            logger.info(f"\nSaving {len(all_csv_data)} records to {output_csv}")
            with output_csv.open('w', encoding="utf-8", newline='') as f:
                writer = csv.writer(f, quoting=csv.QUOTE_MINIMAL)
                writer.writerow([
                    "contract_name", "indices", "source_code", "unk_ratio",
                    "tokens", "label", "sequence_length"
                ])
                writer.writerows(all_csv_data)
            logger.info(f"✓ Saved {len(all_csv_data)} records")
            # Validate dataset
            if config.enable_strict_validation and main_processor:
                main_processor.validate_dataset(output_csv)
            # Save tensors
            if main_processor:
                main_processor.save_tensors(
                    output_csv,
                    Path(config.output_dir) / "indices.pt",
                    Path(config.output_dir) / "labels.pt"
                )
            # Coverage analysis
            if config.enable_token_coverage_analysis and main_processor:
                logger.info("\nRunning coverage analysis...")
                # Sample some codes for analysis
                df = pd.read_csv(output_csv, encoding='utf-8', nrows=100)
                sample_codes = df['source_code'].tolist()
                main_processor.tokenizer.analyze_coverage(sample_codes)
            logger.info("\n" + "=" * 60)
            logger.info("PROCESSING COMPLETED SUCCESSFULLY")
            logger.info("=" * 60)
        else:
            logger.warning("No valid contracts processed")
    except VocabOverflowError as e:
        logger.error(f"CRITICAL ERROR - Vocab Overflow: {e}")
        logger.error("This should not happen with the fixed tokenizer!")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Error in main: {e}")
        logger.error(f"Traceback: {traceback.format_exc()}")
        sys.exit(1)
if __name__ == "__main__":
    main()