#!/usr/bin/env python3
"""
analyzer_rules_v4.py  (2026-11-13)
================================================================================
Bo luat / bo loc bo sung cho vulnerability_analyzer + anchor_slicing_integration,
CHI bat khi bien moi truong ANALYZER_RULES_V4=1 (mac dinh TAT = hanh vi cu).
Giu nguyen thiet ke: .sol -> AST -> anchor (luat, hang A/B/C/N) -> PDG slice.
Xem external_benchmarks/fixv3_research/RULES.md (so do TUNE/TEST/doc lap).

  V4-TIME-MOD   modifier duoc quet them cac luat Timestamp (TIME_001/002/003, chi dong
                DIEU KIEN) - truoc day modifier chi duoc quet loi goi cap thap + tx.origin.
  V4-TIME-HELP  TIME_011: loi goi ham tro giup tra ve GIA TRI thoi gian (getNow(), today(),
                blockTime()... than ham CHI la 'return <bieu thuc so co now/block.timestamp>;',
                khong phai ham bool kieu hasEnded())
                nam trong dieu kien / phep so sanh.
  V4-TIME-DER   TIME_012: phep so sanh tren bien CUC BO gan truc tiep tu now/block.timestamp
                (uint t = now; ... if (t > end)).
  V4-REEN-GUARD bo loc Reentrancy theo modifier: thay '\\b(?:only|lock)\\w+' (khop ca
                onlyWhenRefundsNotEnabled) bang: modifier co than la MUTEX, hoac modifier co
                than KIEM TRA msg.sender (truc tiep hoac qua 1 ham duoc goi). Modifier khong
                dinh nghia trong file (ke thua tu import) -> giu hanh vi cu (ten only*/lock*).
  V4-BOILER     bo loc boilerplate khong ap ten onlyAdministrator / ownable cho anchor tx.origin
                (ACC_012/ACC_013) - than modifier onlyAdministrator chinh la noi chua tx.origin.
  V4-ACC-ETH    ACC_014 (SWC-105): ham public/external, khong modifier phan quyen, khong kiem
                tra msg.sender, chuyen ETH cho NGUOI GOI hoac dia chi la THAM SO voi so tien
                la this.balance / bien trang thai / tham so (khong phai msg.value, khong phai
                so du rieng [msg.sender]).
================================================================================
"""
import os
import re

ENABLED = os.environ.get('ANALYZER_RULES_V4', '0') == '1'

_STR_RE = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'')
_TS_RE = re.compile(r'(?<![\w\.])now(?!\s*\()(?![\w])|\bblock\s*\.\s*timestamp\b')
_COND_RE = re.compile(r'\b(?:if|require|assert|while)\s*\(|[<>]=?|[!=]=|\?')
# kiem tra NGUOI GOI (dung cho than ham va than modifier)
_SENDER_CHECK_RE = re.compile(
    r'msg\s*\.\s*sender\s*[!=]=|[!=]=\s*msg\s*\.\s*sender\b'          # owner == msg.sender
    r'|\[\s*msg\s*\.\s*sender\s*\]'                                   # roles[msg.sender]
    r'|\b(?:require|assert|if)\s*\(\s*!?\s*[\w\.]+\s*\([^;{}]*\bmsg\s*\.\s*sender\b'   # require(isOwner(msg.sender))
    r'|\btx\s*\.\s*origin\s*[!=]=|[!=]=\s*tx\s*\.\s*origin\b')
# modifier: them moi dieu kien co nhac toi msg.sender
_MOD_SENDER_CHECK_RE = re.compile(_SENDER_CHECK_RE.pattern + r'|\b(?:require|assert|if)\s*\([^;]*\bmsg\s*\.\s*sender\b')
_KEYWORDS = {'if', 'require', 'assert', 'revert', 'while', 'for', 'return', 'emit', 'throw', 'keccak256', 'sha3',
             'sha256', 'uint', 'uint256', 'address', 'bool', 'bytes32', 'payable'}


_TOKEN_RE = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', re.S)


def blank(code):
    """Bo chu thich + thay chuoi bang "" (giu so dong). Mot luot theo THU TU XUAT HIEN (nhu lexer Solidity):
    truoc day xoa /*..*/ truoc '//' nen dong '//******* Ownable' mo 1 khoi chu thich gia va xoa code toi '*/'
    ke tiep (bao loi boi chuyen gia ACC, cgt__fd8d568e...sol)."""
    def repl(m):
        s = m.group()
        if s.startswith('//'):
            return ''
        if s.startswith('/*'):
            return re.sub(r'[^\n]', ' ', s)
        return '""'
    code = _TOKEN_RE.sub(repl, code)
    return re.sub(r'\b_msgSender\s*\(\s*\)', 'msg.sender', code)   # OpenZeppelin Context


def _block_end(t, i):
    """t[i] == '{' -> chi so ngay sau '}' tuong ung."""
    depth = 0
    for j in range(i, len(t)):
        if t[j] == '{':
            depth += 1
        elif t[j] == '}':
            depth -= 1
            if depth == 0:
                return j + 1
    return len(t)


def definitions(source, kind):
    """{ten: [than (chuoi tu '{' toi '}')]} cua moi 'modifier'/'function' CO than trong file."""
    t = blank(source or '')
    out = {}
    for m in re.finditer(r'\b' + kind + r'\s+([A-Za-z_]\w*)\s*(?:\([^)]*\))?[^;{]*\{', t):
        b = m.end() - 1
        out.setdefault(m.group(1), []).append(t[b:_block_end(t, b)])
    return out


class FileInfo:
    """Thong tin cap file, tinh 1 lan cho moi analyzer (cache tren doi tuong analyzer)."""

    def __init__(self, source):
        self.mods = definitions(source, 'modifier')
        self.funcs = definitions(source, 'function')
        self.time_helpers = self._time_helpers()
        self.contracts = set(re.findall(r'\b(?:contract|library)\s+([A-Za-z_]\w*)', blank(source or '')))

    def _checks_sender(self, body, depth=0):
        if _MOD_SENDER_CHECK_RE.search(body):
            return True
        if depth >= 1:
            return False
        for name in set(re.findall(r'\b([A-Za-z_]\w*)\s*\(', body)) - _KEYWORDS:
            if any(self._checks_sender(b, depth + 1) for b in self.funcs.get(name, [])):
                return True
        return False

    def is_access_modifier(self, name):
        bodies = self.mods.get(name)
        if not bodies:
            return None                                   # khong dinh nghia trong file
        return any(self._checks_sender(b) for b in bodies)

    @staticmethod
    def _is_mutex_body(body):
        pre, _, post = body.partition('_;')
        if not _:
            return False
        # dang 'inSwap = true; _; inSwap = false;' (co dat roi tra lai quanh '_;', vd lockTheSwap)
        for m in re.finditer(r'\b([A-Za-z_]\w*)\s*=(?!=)\s*(true|1)\s*;', pre):
            if re.search(r'\b' + re.escape(m.group(1)) + r'\s*=(?!=)\s*(?:false|0)\s*;', post):
                return True
        for m in re.finditer(r'\b([A-Za-z_]\w*)\s*=(?!=)\s*([^;]+);', pre):
            v = m.group(1)
            if re.search(r'\b(?:require|assert|if)\s*\([^;]*\b' + re.escape(v) + r'\b', pre[:m.start()]):
                return True
        return False

    def is_mutex_modifier(self, name):
        return any(self._is_mutex_body(b) for b in self.mods.get(name, []))

    def _time_helpers(self):
        out = set()
        for name, bodies in self.funcs.items():
            for b in bodies:
                inner = b.strip()[1:-1].strip()
                m = re.fullmatch(r'return\s+([^;]+);', inner)
                # chi ham tra ve GIA TRI thoi gian (getNow, today, blockTime); ham tra ve bool
                # (hasEnded: 'return now > end;') da co anchor TIME_001/003 o chinh dong do
                if m and _TS_RE.search(m.group(1)) and not re.search(r'[<>]=?|[!=]=|&&|\|\||!', m.group(1)):
                    out.add(name)
        return out


def get_info(analyzer):
    info = getattr(analyzer, '_v4_info', None)
    if info is None:
        info = FileInfo(getattr(analyzer, 'source_code', '') or '')
        analyzer._v4_info = info
    return info


def header_modifiers(header):
    """Cac ten co the la modifier sau danh sach tham so trong header ham."""
    h = blank(header)
    i = h.find('(')
    if i < 0:
        return []
    depth, j = 0, i
    for j in range(i, len(h)):
        if h[j] == '(':
            depth += 1
        elif h[j] == ')':
            depth -= 1
            if depth == 0:
                break
    tail = re.sub(r'\breturns\s*\([^)]*\)', ' ', h[j + 1:])
    tail = re.sub(r'\([^)]*\)', ' ', tail)
    return re.findall(r'\b([A-Za-z_]\w*)\b', tail)


def reentrancy_exempt(header, info, guard_re):
    """True -> bo anchor Reentrancy cua ham (thay cho bo loc only*/lock* cu)."""
    if guard_re.search(header):
        return True                                       # nonReentrant, noReentrancy, lock, locked ...
    for name in header_modifiers(header):
        legacy = bool(re.match(r'(?:only|lock)\w+', name))   # bo loc cu chi xet ten only*/lock*
        if name in info.mods:
            if info.is_mutex_modifier(name):
                return True                               # khoa mutex that (moi ten, vd preventReentrancy)
            if legacy and info.is_access_modifier(name):
                return True                               # only* THAT SU kiem tra msg.sender
        elif legacy:
            return True                                   # khong dinh nghia trong file -> giu hanh vi cu
    return False


def code_lines(func_source):
    """(chi so dong, ma da bo chu thich/chuoi) - giu so dong."""
    for idx, line in enumerate(blank(func_source).split('\n')):
        code = line.strip()
        if code:
            yield idx, code


def time_condition_lines(func_source):
    """Dong co now/block.timestamp NAM TRONG dieu kien / phep so sanh."""
    return {idx for idx, code in code_lines(func_source) if _TS_RE.search(code) and _COND_RE.search(code)}


def detect_time_helper_calls(func_source, info):
    """TIME_011: dong goi ham tro giup thoi gian trong dieu kien / so sanh."""
    if not info.time_helpers:
        return []
    pat = re.compile(r'\b(?:' + '|'.join(map(re.escape, sorted(info.time_helpers))) + r')\s*\(\s*\)')
    out = []
    for idx, code in code_lines(func_source):
        if idx == 0 and re.match(r'function\b', code):
            continue
        if pat.search(code) and _COND_RE.search(pat.sub('T', code)):
            out.append((idx, code))
    return out


_DECL_TS_RE = re.compile(r'^(?:u?int\d*|var)\s+([A-Za-z_]\w*)\s*=\s*(?:now|block\s*\.\s*timestamp)\s*;')


def detect_derived_time_compare(func_source):
    """TIME_012: so sanh tren bien cuc bo 'uint t = now;' (sau dong gan, trong cung ham)."""
    lines = list(code_lines(func_source))
    out, seen = [], set()
    for k, (idx, code) in enumerate(lines):
        m = _DECL_TS_RE.match(code)
        if not m:
            continue
        v = re.escape(m.group(1))
        cmp_re = re.compile(r'(?<![\w\.])' + v + r'\s*(?:[<>]=?|[!=]=)(?!=)|(?:[<>]=?|[!=]=)\s*' + v + r'(?![\w\.\[(])')
        reassign = re.compile(r'(?<![\w\.])' + v + r'\s*(?:[+\-*/]?=)(?!=)')
        for idx2, code2 in lines[k + 1:]:
            if reassign.search(code2):
                break
            if cmp_re.search(code2) and idx2 not in seen:
                seen.add(idx2)
                out.append((idx2, code2))
    return out


_ETH_SEND_RE = re.compile(
    r'(?P<to>[A-Za-z_][\w\.\[\]]*?(?:\([^()]*\))?)\s*\.\s*(?:transfer|send)\s*\((?P<amt>[^;]*)\)\s*;?'
    r'|(?P<to2>[A-Za-z_][\w\.\[\]]*?)\s*\.\s*call\s*(?:\.\s*gas\s*\([^()]*\)\s*)?\.\s*value\s*\((?P<amt2>[^()]*(?:\([^()]*\)[^()]*)*)\)'
    r'|(?P<to3>[A-Za-z_][\w\.\[\]]*?)\s*\.\s*call\s*\{[^}]*\bvalue\s*:\s*(?P<amt3>[^,}]+)')
_BALANCE_RE = re.compile(r'\bthis\s*\.\s*balance\b|address\s*\(\s*this\s*\)\s*\.\s*balance\b')


def _params(header):
    m = re.search(r'\(([^)]*)\)', header)
    names = []
    for part in (m.group(1).split(',') if m else []):
        toks = part.split()
        if len(toks) >= 2:
            names.append(toks[-1])
    return set(names)


def detect_unprotected_eth_transfer(func_source, info, state_vars):
    """ACC_014 (SWC-105 Unprotected Ether Withdrawal)."""
    t = blank(func_source)
    header = t.split('{', 1)[0]
    if not re.match(r'\s*function\b', header):
        return []                                         # constructor / modifier / fallback khong ten
    if re.search(r'\b(?:internal|private|view|pure|constant)\b', header):
        return []
    if re.match(r'\s*function\s*\(', header):
        return []                                         # fallback
    for name in header_modifiers(header):
        if name in info.mods:
            if info.is_access_modifier(name):
                return []
        elif re.match(r'only|is[A-Z]|auth|admin|owner', name, re.I):
            return []
    body = t[len(header):]
    if _SENDER_CHECK_RE.search(body):
        return []
    params = _params(header)
    out = []
    for idx, code in code_lines(func_source):
        if idx == 0:
            continue
        m = _ETH_SEND_RE.search(code)
        if not m:
            continue
        to = (m.group('to') or m.group('to2') or m.group('to3') or '').replace(' ', '')
        amt = (m.group('amt') or m.group('amt2') or m.group('amt3') or '').strip()
        if not amt or ',' in amt:
            continue                                      # token.transfer(a, b) - khong phai ETH
        if 'msg.value' in amt.replace(' ', ''):
            continue
        to_attacker = to in ('msg.sender', 'tx.origin') or to in params or \
            any(re.fullmatch(r'(?:address|payable)\(' + re.escape(p) + r'\)', to) for p in params)
        if not to_attacker:
            continue
        amt_ids = set(re.findall(r'\b([A-Za-z_]\w*)\b', amt))
        amt_ok = bool(_BALANCE_RE.search(amt)) or bool(amt_ids & (params | set(state_vars)))
        if not amt_ok:
            continue
        out.append((idx, code))
    return out


# ============================================================================
# Vong 2 (2026-11-13): sua theo yeu cau dieu phoi + ket qua nhan yeu BCCC
# ============================================================================
def strip_comment(line):
    """Bo chu thich '//' / '/* */' cuoi dong (khong dung vao chuoi). Slicer so khop snippet voi van ban
    DA xoa chu thich -> snippet con chu thich lam anchor bi doi ve dong 'function' (RESEARCH 5.3)."""
    out, i, n, q = [], 0, len(line), None
    while i < n:
        c = line[i]
        if q:
            out.append(c)
            if c == '\\' and i + 1 < n:
                out.append(line[i + 1]); i += 2; continue
            if c == q:
                q = None
        elif c in '"\'':
            q = c; out.append(c)
        elif line.startswith('//', i):
            break
        elif line.startswith('/*', i):
            j = line.find('*/', i + 2)
            if j < 0:
                break
            i = j + 2; continue
        else:
            out.append(c)
        i += 1
    return ''.join(out).strip()


def clean_snippets(vulns):
    for v in vulns:
        if getattr(v, '_rel_line', None) is None:
            continue
        if getattr(v, 'code_snippet', None):
            first = v.code_snippet.split('\n', 1)[0]
            c = strip_comment(first)
            if c and c != first.strip():
                v.code_snippet = c
        ev = getattr(v, 'evidence', None)
        if isinstance(ev, list) and ev and isinstance(ev[0], str) and '\n' not in ev[0]:
            c = strip_comment(ev[0])
            if c:
                ev[0] = c
    return vulns


_EOA_CHECK_RE = re.compile(r'\bmsg\s*\.\s*sender\s*[!=]=\s*tx\s*\.\s*origin\b|\btx\s*\.\s*origin\s*[!=]=\s*msg\s*\.\s*sender\b')


def is_eoa_check_only(line):
    """'require(msg.sender == tx.origin)' = chan contract goi vao, KHONG phai phan quyen (SWC-115)."""
    rest = _EOA_CHECK_RE.sub(' ', blank(line))
    return bool(_EOA_CHECK_RE.search(blank(line))) and not re.search(r'\btx\s*\.\s*origin\b', rest)


def text_modifiers(source):
    """[(ten, dong bat dau 1-based, van ban modifier)] tach bang van ban (file khong bien dich duoc)."""
    t = blank(source or '')
    out = []
    for m in re.finditer(r'\bmodifier\s+([A-Za-z_]\w*)\s*(?:\([^)]*\))?[^;{]*\{', t):
        b = m.end() - 1
        e = _block_end(t, b)
        out.append((m.group(1), t.count('\n', 0, m.start()) + 1, source[m.start():e]))
    return out


# ---- TIME_012 mo rong: bien cuc bo / tham so mang gia tri thoi gian (lan theo def-use 1 ham + 1 buoc goi)
def time_params(info, source):
    """{ten ham: {chi so tham so}} ma MOI loi goi trong file deu truyen now/block.timestamp/ham thoi gian."""
    t = blank(source or '')
    helpers = info.time_helpers
    src_re = re.compile(_TS_RE.pattern + (r'|\b(?:' + '|'.join(map(re.escape, helpers)) + r')\s*\(\s*\)' if helpers else ''))
    out = {}
    for name in info.funcs:
        calls = [m for m in re.finditer(r'(?<![\w\.])' + re.escape(name) + r'\s*\(', t)
                 if not re.search(r'function\s*$', t[max(0, m.start() - 20):m.start()])]
        if not calls:
            continue
        idxs = None
        for m in calls:
            i, depth = m.end(), 1
            while i < len(t) and depth:
                depth += {'(': 1, ')': -1}.get(t[i], 0); i += 1
            args, depth, cur = [], 0, ''
            for ch in t[m.end():i - 1]:
                if ch == ',' and depth == 0:
                    args.append(cur); cur = ''; continue
                depth += {'(': 1, ')': -1}.get(ch, 0); cur += ch
            args.append(cur)
            here = {k for k, a in enumerate(args) if src_re.fullmatch(a.strip() or 'x')}   # chi khi truyen DUNG now
            idxs = here if idxs is None else idxs & here
        if idxs:
            out[name] = idxs
    return out


def _param_names(header):
    m = re.search(r'\(([^)]*)\)', header)
    return [part.split()[-1] if part.split() else '' for part in (m.group(1).split(',') if m else [])]


def detect_time_taint_compare(func_source, info, tparams):
    """TIME_012 (mo rong): so sanh tren bien cuc bo duoc gan tu bieu thuc co now/block.timestamp/ham
    thoi gian/bien da nhiem (vd 'uint elapsed = now - start;'), hoac tren tham so ma moi noi goi
    deu truyen now. Bo qua bien bi gan lai bang bieu thuc khong co thoi gian."""
    t = blank(func_source)
    header = t.split('{', 1)[0]
    hm = re.match(r'\s*function\s+([A-Za-z_]\w*)', header)
    tainted = set()
    if hm and hm.group(1) in tparams:
        names = _param_names(header)
        tainted |= {names[k] for k in tparams[hm.group(1)] if k < len(names) and names[k]}
    helpers = info.time_helpers
    lines = list(code_lines(func_source))
    out, seen = [], set()
    def src_in(expr):
        # chi lan qua bieu thuc 'kieu thoi gian': + - / va .add/.sub/.div (khong *, %, ham khac)
        if re.search(r'[*%]|\?', expr) or re.search(r'(?<!\.)\b(?!(?:add|sub|div|uint\d*)\b)[A-Za-z_]\w*\s*\(', expr.replace('.add(', '+').replace('.sub(', '-').replace('.div(', '/')) \
                and not (helpers and re.fullmatch(r'\s*(?:' + '|'.join(map(re.escape, helpers)) + r')\s*\(\s*\)\s*', expr)):
            return False
        if _TS_RE.search(expr):
            return True
        if helpers and re.search(r'\b(?:' + '|'.join(map(re.escape, helpers)) + r')\s*\(\s*\)', expr):
            return True
        return any(re.search(r'(?<![\w\.])' + re.escape(v) + r'(?![\w])', expr) for v in tainted)
    for idx, code in lines:
        if idx == 0:
            continue
        m = re.match(r'^(?:u?int\d*\s+|var\s+)?([A-Za-z_]\w*)\s*=(?!=)\s*([^;]+);', code)
        if m and not re.search(r'[<>]=?|[!=]=|&&|\|\|', m.group(2)):
            v = m.group(1)
            if src_in(m.group(2)):
                tainted.add(v)
            elif v in tainted:
                tainted.discard(v)
            continue
        if not tainted:
            continue
        for v in tainted:
            ve = re.escape(v)
            if re.search(r'(?<![\w\.])' + ve + r'\s*(?:[<>]=?|[!=]=)(?!=)|(?:[<>]=?|[!=]=)\s*' + ve + r'(?![\w\.\[(])', code) \
                    and idx not in seen:
                seen.add(idx); out.append((idx, code)); break
    return out


# ---- REEN_016: diem goi ham noi bo co loi goi cap thap chuyen gas, sau do ham goi GHI trang thai
_LOWLEVEL_GAS_RE = re.compile(r'\.\s*call\s*(?:\.\s*value\s*\(|\.\s*gas\s*\(|\{[^}]*\bvalue\b)')


def detect_cross_function_reentrancy(func_source, info, state_vars, guard_re):
    t = blank(func_source)
    header = t.split('{', 1)[0]
    if re.search(r'\b(?:view|pure|constant)\b', header) or guard_re.search(header) \
            or re.search(r'\b(?:only|lock)\w+', header) \
            or any(info.is_mutex_modifier(m) for m in header_modifiers(header) if m in info.mods):
        return []                                         # khoa mutex ten bat ky (vd 'mutex') - phat hien qua phep thu bay
    callees = {}
    for name, bodies in info.funcs.items():
        for b in bodies:
            if _LOWLEVEL_GAS_RE.search(b) and not guard_re.search(b) and not re.search(r'\.\s*gas\s*\(\s*\d', b):
                callees[name] = True
    if not callees:
        return []
    call_re = re.compile(r'(?<![\w\.])(' + '|'.join(map(re.escape, callees)) + r')\s*\(')
    lines = list(code_lines(func_source))
    for k, (idx, code) in enumerate(lines):
        if idx == 0 or not call_re.search(code) or _LOWLEVEL_GAS_RE.search(code):
            continue
        for idx2, code2 in lines[k + 1:]:
            m = re.match(r'^(?:\}\s*)?([A-Za-z_]\w*)\s*(?:\[[^=;]*\]|\.\w+)*\s*(?:[\+\-\*/]?=(?!=)|\+\+|--)', code2)
            if m and m.group(1) in state_vars:
                return [(idx, code)]
    return []


# ---- ACC_016: ham public dat chu so huu ma khong kiem tra nguoi goi (SWC-105/118), anchor tai dong khai bao
_OWNER_NAME = re.compile(r'(?i)owner|admin|creator|ceo|manager|authority|governor')


def detect_unprotected_owner_set(func_source, info, contract_name, state_vars):
    t = blank(func_source)
    header = t.split('{', 1)[0]
    hm = re.match(r'\s*function\s+([A-Za-z_]\w*)\s*\(', header)
    if not hm or is_constructor(func_source, contract_name):
        return []                                         # constructor (ten trung contract) / constructor() / fallback
    if re.search(r'\b(?:internal|private|view|pure|constant)\b', header):
        return []
    for name in header_modifiers(header):
        if name in info.mods:
            if info.is_access_modifier(name) or info.is_mutex_modifier(name):
                return []
            body = ' '.join(info.mods[name])
            if re.search(r'\b(?:require|assert|if)\s*\(', body):
                return []                                 # modifier co dieu kien (vd only_uninitialized) -> khong chac
        elif re.match(r'(?i)only|is[A-Z]|auth|admin|owner|init', name):
            return []
    body = t[len(header):]
    if _SENDER_CHECK_RE.search(body):
        return []
    params = set(_param_names(header))
    for idx, code in code_lines(func_source):
        m = re.match(r'^([A-Za-z_]\w*)\s*=(?!=)\s*(msg\s*\.\s*sender|[A-Za-z_]\w*)\s*;', code)
        if not m or m.group(1) not in state_vars or not _OWNER_NAME.search(m.group(1)):
            continue
        if not (re.match(r'msg\s*\.\s*sender', m.group(2)) or m.group(2) in params):
            continue
        v = re.escape(m.group(1))
        if re.search(r'\b(?:require|assert|if)\s*\([^;]*\b' + v + r'\b', body):
            return []                                     # chi dat 1 lan (require(owner == 0))
        return [(0, header.strip().split('\n')[0].strip())]
    return []


# ---- Vong 3: kiem tra precision TUNG pattern (RULES.md bang "precision pass")
# Bo han (sai loai / anchor o dong header / khong phai lo hong theo SWC): xem RULES.md
# chi con hang C (giu do phu dong gold, khong lam nhan): INT_003 (1/8 dung), DOS_005 (1/8)
DEMOTE_C_PIDS = frozenset({'INT_003', 'DOS_005', 'TOD_008', 'REEN_010'})
DROP_PIDS = frozenset({
    'TOD_001', 'TOD_004', 'TOD_007', 'ACC_001', 'ACC_002', 'ACC_005', 'ACC_010',   # chi theo TEN ham, anchor o header
    'TOD_006',                      # thuc ra la Timestamp (TIME_001 da bat cung dong)
    'TIME_005',                     # khop 150 ky tu, anchor sai dong; RAND_001 da bat ngau nhien
    'BUG_001',                      # trung ACC_009 (selfdestruct), sai lop ExternalBug
    'INT_004',                      # chia truoc nhan: mat do chinh xac, khong phai tran so
    'BUG_005', 'REEN_011', 'CTU_005',   # khoi assembly: tokenizer bo than assembly, gan nhu khong dung loai
    'DOS_007',                      # 'delete x;': khong phai DoS tai dong do
    'INT_010', 'INT_007',           # phep % / ** hang so: khong phai tran so (0/8, 2/8)
    'REEN_005', 'REEN_007', 'GAS_007', 'DOS_004',   # anchor o header / sai loai (2/8, 0/8, 1/8, 2/8)
})
_CHECKED_CALL_PREFIX = re.compile(r'(?:\b(?:if|require|assert|while)\s*\(\s*!?\s*|\breturn\s+|&&\s*|\|\|\s*|=\s*!?\s*)[^;]*$')


def call_result_checked(func_source, rel):
    """Ket qua loi goi cap thap o dong rel co duoc dung/kiem tra khong (tinh ca cau lenh nhieu dong,
    tuple '(bool ok, ) = x.call(..)', bien kiem tra o dong sau)."""
    lines = blank(func_source).split('\n')
    if rel is None or rel >= len(lines):
        return False
    # cau lenh chua dong rel: lui toi ; { } truoc do
    cm = re.search(r'\.\s*(?:call|send|delegatecall|callcode)\b', lines[rel])
    before = '\n'.join(lines[:rel] + [lines[rel][:cm.start()] if cm else lines[rel]])
    start = max(before.rfind(';'), before.rfind('{'), before.rfind('}')) + 1
    stmt_prefix = before[start:]
    if re.search(r'\b(?:if|require|assert|while)\s*\(|\breturn\b|&&|\|\||[!=]=|\bbool\b[^;]*=|\(\s*bool', stmt_prefix):
        if not re.search(r'\(\s*bool\s+(\w+)|\bbool\s+(\w+)\s*=', stmt_prefix):
            return True
    vm = re.search(r'\(\s*bool\s+(\w+)|\bbool\s+(\w+)\s*=|\b(\w+)\s*=(?!=)\s*$', stmt_prefix.rstrip().rstrip('(').rstrip())
    var = next((g for g in (vm.groups() if vm else ()) if g), None)
    if var:
        rest = '\n'.join(lines[rel + 1:])
        return bool(re.search(r'\b(?:if|require|assert|while)\s*\([^;]*\b' + re.escape(var) + r'\b|\breturn\b[^;]*\b'
                              + re.escape(var) + r'\b|!\s*' + re.escape(var) + r'\b', rest))
    return False


def is_constructor(func_source, contract_names):
    """contract_names: ten contract/library trong file (str hoac tap). Ham trung ten 1 contract = constructor kieu cu."""
    names = {contract_names} if isinstance(contract_names, str) else set(contract_names or ())
    h = blank(func_source).split('{', 1)[0]
    if re.match(r'\s*constructor\b', h):
        return True
    m = re.match(r'\s*function\s+([A-Za-z_]\w*)', h)
    return bool(m and m.group(1) in names)


def has_caller_check(func_source, info):
    t = blank(func_source)
    header = t.split('{', 1)[0]
    if _SENDER_CHECK_RE.search(t[len(header):]):
        return True
    for name in header_modifiers(header):
        if name in info.mods:
            if info.is_access_modifier(name):
                return True
        elif re.match(r'(?i)only|is[A-Z]|auth|admin|owner|ifAdmin', name):
            return True
    return False


_RAND_STRONG = re.compile(r'\bblockhash\s*\(|\bblock\s*\.\s*(?:blockhash|difficulty|coinbase|prevrandao)\b')


def rand_is_randomness(line, func_source):
    """RAND_001 chi giu khi gia tri thuc su dung lam so ngau nhien (bo hash lam id / tham so modifier / oraclize)."""
    t = blank(line)
    head = blank(func_source).split('{', 1)[0]
    if re.match(r'\s*(?:function|modifier)\b', t) or 'msg.data' in t.replace(' ', ''):
        return False
    if re.search(r'function\s+oraclize_|function\s+__callback', head):
        return False
    if _RAND_STRONG.search(t):
        return True
    # nguon yeu (now / block.number): chi khi bi ep thanh so, lay du, hoac gan vao bien ten ngau nhien
    return bool(re.search(r'%|\bu?int\d*\s*\(\s*(?:keccak256|sha3|sha256)|(?i:rand|seed|lucky|dice|winner|entropy)\w*\s*=', t))


_RECORD_TIME_RE = re.compile(r'^(?:[A-Za-z_][\w\.\[\]]*\s+)?[A-Za-z_][\w\.\[\]]*\s*=\s*(?:now|block\s*\.\s*timestamp)\s*;$'
                             r'|^(?:emit\s+)?[A-Z]\w*\s*\([^;]*\)\s*;$')


def time_record_only(line):
    """'x = now;' / 'uint t = now;' / su kien(..now..): chi GHI LAI thoi gian, khong phai phu thuoc (SWC-116)."""
    t = blank(line).strip()
    return bool(_RECORD_TIME_RE.match(t)) and not re.search(r'[<>]=?|[!=]=|%|\?', t)


def txorigin_compared(line):
    """tx.origin nam trong phep so sanh (==/!=) voi thu khac msg.sender -> kiem tra quyen bang tx.origin (SWC-115)."""
    rest = _EOA_CHECK_RE.sub(' ', blank(line))
    return bool(re.search(r'\btx\s*\.\s*origin\s*[!=]=|[!=]=\s*tx\s*\.\s*origin\b', rest))


def acc_ctx_attacker_gain(line, func_source):
    """ACC_CTX chi giu khi thao tac dac quyen co loi cho NGUOI GOI BAT KY (SWC-105/106): selfdestruct,
    delegatecall, ghi bien quyen (khong phai truong struct), hoac chuyen ETH toi msg.sender / tham so."""
    t = blank(line)
    head = blank(func_source).split('{', 1)[0]
    if re.search(r'\b(?:private|internal)\b', head):
        return False
    if re.search(r'\b(?:selfdestruct|suicide)\s*\(|\.\s*(?:delegatecall|callcode)\b', t):
        return True
    t = re.sub(r'\b(?:address|payable)\s*\(\s*([\w\.\[\]]+)\s*\)', r'\1', t)
    t = re.sub(r'\(\s*([\w\.\[\]]+)\s*\)\s*\.', r'\1.', t)
    m = re.search(r'([A-Za-z_][\w\.\[\]]*?)\s*\.\s*(?:transfer|send|call)\b', t)
    if m:
        params = set(_param_names(head))
        to = m.group(1).replace(' ', '')
        return to in ('msg.sender', 'tx.origin') or to in params
    if re.search(r'\.\s*\w*(?:owner|admin|creator)\w*\s*(?:\[[^\]]*\]\s*)?=(?!=)', t, re.I):
        return False                                   # records[key].owner = ... (truong struct)
    return True


_STANDALONE_MATH = re.compile(r'^\s*[A-Za-z_][\w\.\[\]]*\s*\.\s*(?:add|sub|mul|div|mod)\s*\([^;]*\)\s*;\s*$'
                              r'|^\s*\w*Math\s*\.\s*(?:add|sub|mul|div|mod)\s*\([^;]*\)\s*;\s*$')


def ret003_standalone(line):
    """RET_003 chi khi ket qua phep SafeMath bi BO (cau lenh dung rieng 'a.sub(b);' - kieu Slither unused-return)."""
    return bool(_STANDALONE_MATH.match(blank(line)))
