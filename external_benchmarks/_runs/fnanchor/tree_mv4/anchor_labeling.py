#!/usr/bin/env python3
"""
anchor_labeling.py
================================================================================
(2026-11-11) Xu ly "nguyen nhan 1": nhan cap SLICE phai dang tin. Module nay bo
sung cho ket qua cua vulnerability_analyzer 3 thu, KHONG doi cach cac luat cu
phat hien:

1. HANG DO TIN (v.label_tier) cho tung anchor, theo do dung do tren nhan tay
   (Salzano + SmartBugs, cap ham; can duoi = coi ham khong co nhan la sai, can
   tren = chi tinh bao dong tren 650 contract da xac nhan sach):
     'A'  >= ~60% dung  -> dung lam NHAN DUONG cho slice
     'B'  ~40-60%       -> nhan duong yeu
     'C'  con lai       -> van cat slice (khong mat lo hong) nhung khong gan nhan
     'N'  anchor "an toan" (xem muc 3) -> NHAN AM dang tin
2. Bo do SO NGAU NHIEN KHONG AN TOAN (RAND_001, loai 'BadRandomness'):
   blockhash / block.difficulty / block.coinbase, hoac now / block.timestamp /
   block.number di vao phep % hay ham bam. Truoc day cac dong nay bi xep nham
   vao Timestamp (do: chi 14% dung) va 72 dong nhan bad_randomness cua Salzano +
   SmartBugs khong co lop nao.
3. Anchor AN TOAN (chi khi bat: bien moi truong EMIT_SAFE_ANCHORS=1) - mau AM
   KHO lay tu chinh code, thay cho thu muc NonVulnerable cua BCCC (69% sai):
     SAFE_EXC   loi goi cap thap ma ket qua DUOC kiem tra  (am cho MishandledException)
     SAFE_INT   phep toan qua SafeMath (.add/.sub/.mul)     (am cho IntegerUO)
     SAFE_REEN  chuyen ETH bang transfer()/send() (2300 gas) hoac call.value
                trong ham co khoa chong goi lai             (am cho Reentrancy)
     SAFE_TIME  now chi duoc ghi lai (x = now;) hoac dua vao su kien   (am cho Timestamp)
     SAFE_DOS   vong lap co can la hang so, hoac nam trong ham internal/private
                                                             (am cho DenialOfService/GasException)
     SAFE_ACC   thao tac dac quyen (gan owner, selfdestruct) trong ham CO modifier
                only* hoac co kiem tra msg.sender              (am cho WeakAccessMod)
   Loai cua anchor la 'Safe_<Lop>' de khong lan voi anchor lo hong.
   Do tren nhan tay (ty le anchor an toan roi vao ham co loi lop do): SAFE_INT 0,8%,
   SAFE_REEN 1,0%, SAFE_EXC 2,1%, SAFE_ACC 0-0,3%, SAFE_DOS 4-6%, SAFE_TIME 4-5%.
   Voi Timestamp / DoS / WeakAccessMod KHONG tim duoc luat duong dat hang A (tot nhat
   46-51% can duoi) - 3 lop nay chi co hang B lam nhan duong yeu.

Goi tu UltimateVulnerabilityAnalyzer._detect_vulnerabilities_enhanced_hybrid():
    vulns = enrich_anchors(vulns, func_source, func_name, self.source_code, make_result)
================================================================================
"""
import os
import re

TIER_POSITIVE, TIER_WEAK, TIER_UNLABELED, TIER_NEGATIVE = 'A', 'B', 'C', 'N'
# P (dong +-1) so voi nhan tay Salzano + SmartBugs o bo luat v2 (f6e173a), deep.py 2026-11-12: <= 0.02
ZERO_PRECISION_PATTERNS = {'RET_001', 'RET_003', 'ACC_CTX', 'ACC_009', 'ACC_002', 'ACC_005', 'TOD_001', 'TOD_004',
                           'TOD_006', 'INT_003', 'INT_004', 'INT_007', 'REEN_007', 'REEN_011', 'REEN_014', 'DOS_007'}
SAFE_PREFIX = 'Safe_'

_SAFEMATH_FILE_RE = re.compile(r'using\s+SafeMath|library\s+SafeMath|\bsafe(?:Add|Sub|Mul)\s*\(')
_FUNC_PARAMS_RE = re.compile(r'(?:function\s*\w*|constructor|modifier\s+\w+)\s*\(([^)]*)\)')
_PAYOUT_RE = re.compile(r'\.transfer\s*\(|\.send\s*\(|\.call\s*(?:\.gas\s*\([^()]*\)\s*)?\.value|\.call\s*\{[^}]*value|selfdestruct|suicide')
_EXTERNAL_CALL_RE = re.compile(r'\.transfer\s*\(|\.send\s*\(|\.call\b')
_TIME_RE = re.compile(r'\b(?:now|block\s*\.\s*timestamp)\b')
_CONDITION_RE = re.compile(r'\b(?:if|require|assert|while)\s*\(|[<>]=?')
_STANDALONE_CALL_RE = re.compile(r'^\s*(?:if|require|assert|return|while)\b|=\s*[\w\.\[\]\(\)]*\.call\b')
_ENTROPY_STRONG_RE = re.compile(r'\bblockhash\s*\(|\bblock\s*\.\s*(?:blockhash|difficulty|coinbase|prevrandao)\b')
_ENTROPY_WEAK_RE = re.compile(r'\b(?:now|block\s*\.\s*(?:timestamp|number))\b')
_HASH_OR_MOD_RE = re.compile(r'%|\b(?:keccak256|sha3|sha256)\s*\(')
_LOWLEVEL_CALL_RE = re.compile(r'\.\s*(?:send|call|delegatecall|callcode)\b\s*(?=[\.\(\{])')
_CHECKED_PREFIX_RE = re.compile(r'(?:\b(?:if|require|assert|while)\s*\(|\breturn\b|[!&|]\s*$)')
_SAFEMATH_CALL_RE = re.compile(r'\.\s*(?:add|sub|mul)\s*\(')
_ETH_TRANSFER_RE = re.compile(r'\.\s*(?:transfer|send)\s*\(\s*[^,()]*(?:\([^()]*\)[^,()]*)*\)')   # 1 tham so = chuyen ETH
_CALL_VALUE_RE = re.compile(r'\.call\s*(?:\.gas\s*\([^()]*\)\s*)?\.value\s*\(|\.call\s*\{[^}]*\bvalue\b')
_REENTRANCY_GUARD_RE = re.compile(r'nonReentrant|noReentran|ReentrancyGuard|\block(?:ed)?\b', re.IGNORECASE)
_COMMENT_RE = re.compile(r'//.*')
_NOW_RE = re.compile(r'\b(?:now|block\s*\.\s*timestamp)\b')
_NOW_ASSIGN_RE = re.compile(r'^[\w\.\[\]]+\s*=\s*(?:now|block\s*\.\s*timestamp)\s*;$')
_EVENT_CALL_RE = re.compile(r'^(?:emit\s+)?[A-Z]\w*\s*\(')
_LOOP_RE = re.compile(r'\b(?:for|while)\s*\(')
_CONST_BOUND_RE = re.compile(r'[<>]=?\s*\d+\s*;')
_INTERNAL_RE = re.compile(r'\b(?:internal|private)\b')
_CALLER_CHECK_RE = re.compile(r'msg\.sender\s*[!=]=|[!=]=\s*msg\.sender|\bonly\w+|\bauth\w*')
_PRIVILEGED_RE = re.compile(r'\b(?:owner|admin|creator)\w*\s*=(?!=)|\bselfdestruct\s*\(|\bsuicide\s*\(')


def _code_lines(func_source):
    """(chi so dong, ma da bo chu thich //) - bo dong trong va dong trong khoi /* */."""
    in_block = False
    for idx, raw in enumerate(func_source.split('\n')):
        line = raw
        if in_block:
            if '*/' not in line:
                continue
            line, in_block = line.split('*/', 1)[1], False
        line = re.sub(r'/\*.*?\*/', '', line)
        if '/*' in line:
            line, in_block = line.split('/*', 1)[0], True
        code = _COMMENT_RE.sub('', line).strip()
        if code:
            yield idx, code


def _params(func_source):
    m = _FUNC_PARAMS_RE.search(func_source)
    if not m:
        return set()
    return {p.split()[-1] for p in m.group(1).split(',') if p.strip() and len(p.split()) >= 2}


def _anchor_line(v, lines):
    rel = getattr(v, '_rel_line', None)
    if rel is not None and 0 <= rel < len(lines):
        return _COMMENT_RE.sub('', lines[rel]).strip()
    text = getattr(v, 'code_snippet', None) or (v.evidence[0] if getattr(v, 'evidence', None) else '') or ''
    return str(text).split('\n', 1)[0].strip()


def return_value_checked(var, func_source):
    """Bien `var` (giu ket qua 1 loi goi cap thap) co duoc KIEM TRA trong ham khong
    (dieu kien, return, so sanh, phu dinh, &&/||, hoac la bien tra ve co ten)."""
    v = re.escape(var)
    header = func_source.split('{', 1)[0]
    if re.search(r'\breturns\s*\([^)]*\b' + v + r'\b', header):
        return True
    checks = (r'\b(?:if|while|require|assert)\s*\([^;{]*\b' + v + r'\b', r'\breturn\b[^;]*\b' + v + r'\b',
              r'\b' + v + r'\s*[=!]=', r'[=!]=\s*' + v + r'\b', r'!\s*' + v + r'\b',
              r'(?:&&|\|\|)\s*' + v + r'\b', r'\b' + v + r'\s*(?:&&|\|\||\?)')
    return any(re.search(c, func_source) for c in checks)


_ASSIGNED_CALL_RE = re.compile(r'^(?:\(\s*)?(?:(?:bool|var)\s+)?(\w+)\s*(?:,[^)]*\))?\s*=(?!=)[^;]*\.\s*(?:call|send|delegatecall|callcode)\b')


def assign_tier(v, line, func_source, file_has_safemath, params):
    """Hang do tin cua 1 anchor - cac nguong lay tu phep do tren nhan tay (xem docstring module)."""
    pid = v.pattern_id or ''
    # (2026-11-12, phuong an C) luat co P ~ 0 so voi nhan tay Salzano/SmartBugs va khong dong gop do phu:
    # van sinh slice (lam mau am / ung vien) nhung KHONG BAO GIO la nhan duong.
    if pid in ZERO_PRECISION_PATTERNS:
        return TIER_UNLABELED
    if pid.startswith('TOD_T') and getattr(v, '_tod_tier', None):   # (2026-11-13) RULES_TOD_V2: tier do tod_v2 dat
        return v._tod_tier
    if pid == 'TOD_003' and os.environ.get('RULES_TOD_V2', '0') == '1':
        return TIER_UNLABELED                                # gia spot: chi ung vien (khong biet TWAP hay spot)
    uses_param = any(re.search(r'\b' + re.escape(p) + r'\b', line) for p in params)
    # (2026-11-12, buoc 5) chon tren TUNE: TOD_008/TOD_009 P(dong | file co nhan front_running) = 1.00 -> nhan yeu;
    # ACC_013 (tx.origin trong dieu kien) P dong 0.24, 3.9% trong contract sach -> nhan yeu
    if pid in ('TOD_008', 'TOD_009', 'ACC_013'):
        return TIER_WEAK
    if pid in ('REEN_010', 'REEN_015', 'EXC_007', 'ACC_012', 'TIME_010', 'TOD_010'):
        return TIER_POSITIVE                                 # kiem dinh theo dinh nghia: 98-100% tren mau moi, P >= 0.89
    if pid == 'INT_012':
        # (2026-11-12) do tren anchor trong contract Salzano SACH: chi ~1/3 anchor hop ly -> khong dung lam nhan duong
        return TIER_UNLABELED
    if pid == 'EXC_006':                                     # dung rieng: 84-94%; trong if/require: 2%
        assigned = _ASSIGNED_CALL_RE.match(line)
        if assigned:                                         # 'bool ok = x.call(..)' -> tuy ok co duoc kiem tra
            return TIER_UNLABELED if return_value_checked(assigned.group(1), func_source) else TIER_POSITIVE
        return TIER_UNLABELED if _STANDALONE_CALL_RE.search(line) else TIER_POSITIVE
    if pid in ('INT_008', 'INT_009'):                        # khong SafeMath + toan hang la tham so: 61-81%
        return TIER_POSITIVE if (not file_has_safemath and uses_param) else TIER_WEAK
    if pid == 'INT_011':                                     # 25%; co msg.value: 30-75%; chi phep nhan: 13%
        return TIER_WEAK if 'msg.value' in line else TIER_UNLABELED
    if pid in ('TIME_001', 'TIME_003'):                      # dieu kien + ham co chuyen tien: 52-85%
        in_condition = bool(_TIME_RE.search(line) and _CONDITION_RE.search(line))
        if _HASH_OR_MOD_RE.search(line):
            return TIER_UNLABELED                            # thuc ra la so ngau nhien (RAND_001)
        if in_condition and _PAYOUT_RE.search(func_source):
            return TIER_WEAK
        return TIER_WEAK if (pid == 'TIME_001' and in_condition) else TIER_UNLABELED
    if pid in ('DOS_001', 'GAS_002'):                        # vong lap + goi ngoai: 31-81%; ham view: 15%
        return TIER_WEAK if _EXTERNAL_CALL_RE.search(func_source) else TIER_UNLABELED
    if pid in ('ACC_003', 'DOS_005'):                         # RAND_001: phu 92% dong bad_randomness nhung chi 15-37% dung -> 'C'
        return TIER_WEAK
    return TIER_UNLABELED


def detect_bad_randomness(func_source, func_name, make_result):
    """RAND_001: nguon ngau nhien ma tho dao / nguoi goi doan truoc duoc."""
    out = []
    for idx, code in _code_lines(func_source):
        strong = _ENTROPY_STRONG_RE.search(code)
        weak = _ENTROPY_WEAK_RE.search(code) and _HASH_OR_MOD_RE.search(code)
        if not (strong or weak):
            continue
        r = make_result('BadRandomness', 'RAND_001', code, f"Predictable randomness source in {func_name}")
        r._rel_line = idx
        out.append(r)
    return out


def detect_safe_anchors(func_source, func_name, file_has_safemath, make_result):
    """Mau AM kho: cung thao tac voi lo hong nhung DA duoc bao ve."""
    out = []
    header = func_source.split('{', 1)[0]
    guarded = bool(_REENTRANCY_GUARD_RE.search(header))
    internal = bool(_INTERNAL_RE.search(header))
    caller_checked = bool(_CALLER_CHECK_RE.search(func_source))

    def add(cls, pid, idx, code, why):
        r = make_result(SAFE_PREFIX + cls, pid, code, f"{why} in {func_name}")
        r._rel_line = idx
        r.label_tier = TIER_NEGATIVE
        out.append(r)

    for idx, code in _code_lines(func_source):
        m = _LOWLEVEL_CALL_RE.search(code)
        if m and _CHECKED_PREFIX_RE.search(code[:m.start()]):
            add('MishandledException', 'SAFE_EXC', idx, code, 'Checked low-level call')
        if file_has_safemath and _SAFEMATH_CALL_RE.search(code):
            add('IntegerUO', 'SAFE_INT', idx, code, 'SafeMath arithmetic')
        if _ETH_TRANSFER_RE.search(code) and not _CALL_VALUE_RE.search(code):
            add('Reentrancy', 'SAFE_REEN', idx, code, '2300-gas ETH transfer')
        elif guarded and _CALL_VALUE_RE.search(code):
            add('Reentrancy', 'SAFE_REEN', idx, code, 'call.value under reentrancy guard')
        if _NOW_RE.search(code) and (_NOW_ASSIGN_RE.match(code) or
                                     (_EVENT_CALL_RE.match(code) and not re.search(r'[<>]=?', code))):
            add('Timestamp', 'SAFE_TIME', idx, code, 'Timestamp only recorded')
        if _LOOP_RE.search(code) and (_CONST_BOUND_RE.search(code) or internal):
            add('DenialOfService', 'SAFE_DOS', idx, code, 'Bounded or internal loop')
        if caller_checked and _PRIVILEGED_RE.search(code):
            add('WeakAccessMod', 'SAFE_ACC', idx, code, 'Privileged operation behind caller check')
    return out


def enrich_anchors(vulns, func_source, func_name, file_source, make_result, emit_safe=None):
    """
    Them RAND_001 (+ anchor an toan neu bat) va gan label_tier cho moi ket qua.
    make_result(vuln_type, pattern_id, code_line, description) -> VulnerabilityResult.
    """
    if emit_safe is None:
        emit_safe = os.environ.get('EMIT_SAFE_ANCHORS', '0') == '1'
    file_has_safemath = bool(_SAFEMATH_FILE_RE.search(file_source or ''))
    vulns = list(vulns) + detect_bad_randomness(func_source, func_name, make_result)
    lines = func_source.split('\n')
    params = _params(func_source)
    for v in vulns:
        v.label_tier = assign_tier(v, _anchor_line(v, lines), func_source, file_has_safemath, params)
    if emit_safe:
        # khong sinh anchor an toan trung dong voi 1 anchor lo hong CUNG lop co hang A/B
        # (anchor hang C khong duoc gan nhan nen khong mau thuan - vd TIME_003 bat moi dong co now)
        taken = {(v.vuln_type, getattr(v, '_rel_line', None)) for v in vulns
                 if getattr(v, 'label_tier', '') in (TIER_POSITIVE, TIER_WEAK)}
        taken |= {('DenialOfService', r) for t, r in list(taken) if t == 'GasException'}
        for s in detect_safe_anchors(func_source, func_name, file_has_safemath, make_result):
            cls = s.vuln_type[len(SAFE_PREFIX):]
            if (cls, s._rel_line) not in taken and not (cls == 'MishandledException' and ('UnusedReturn', s._rel_line) in taken):
                vulns.append(s)
    return vulns
