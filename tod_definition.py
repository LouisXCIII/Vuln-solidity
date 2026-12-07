"""
tod_definition.py  (2026-11-12)
================================================================================
Dinh nghia (SWC-114, Transaction Order Dependence) - ket qua phu thuoc thu tu giao dich
ma ke dung truoc (front-runner) loi dung duoc:
  T1 DUA APPROVE (ERC20): ham approve / approveAndCall / _approve GHI DE allowance bang gia tri moi
     (allowed[a][b] = v), khong co bien phap chan (require(v == 0 || allowed[a][b] == 0),
     if (v != 0 && allowed[a][b] != 0) throw/return). increase/decreaseApproval, transferFrom
     (cap nhat tuong doi) KHONG tinh.
  T2 DUA DAP AN: so sanh hash cua DU LIEU NGUOI GOI GUI LEN (tham so) voi gia tri luu san, sau do
     tra thuong / chuyen tien cho msg.sender - ai thay dap an trong mempool deu chep duoc.
     Hash co gom msg.sender (commit-reveal gan voi nguoi goi) KHONG tinh.
KHONG LOI: dau gia / dat cuoc thong thuong, han chot, so ngau nhien (thuoc lop khac).
================================================================================
"""
import os
import re

_ALLOW_WRITE = re.compile(r'\b(\w*allow\w*)\s*\[([^\]]*)\]\s*\[([^\]]*)\]\s*=(?!=)\s*([^;]*);', re.I)
_HASH = r'(?:keccak256|sha3|sha256|ripemd160)'


def _blank(code):
    code = re.sub(r'/\*.*?\*/', lambda m: re.sub(r'[^\n]', ' ', m.group()), code, flags=re.S)
    code = re.sub(r'//[^\n]*', '', code)
    return re.sub(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', '""', code)


def _params(text):
    head = text.split('{', 1)[0]
    if '(' not in head:
        return []
    inner = head.split('(', 1)[1].rsplit(')', 1)[0]
    inner = inner.split(')', 1)[0]
    out = []
    for part in inner.split(','):
        toks = [t for t in re.findall(r'[A-Za-z_]\w*', part) if t not in ('memory', 'calldata', 'storage', 'payable')]
        if len(toks) >= 2:
            out.append(toks[-1])
    return out


def detect(func_source, file_source=None):
    """[(chi so dong trong func_source, dong ma)] dong vi pham dinh nghia TOD."""
    if os.environ.get('RULES_TOD_V2', '0') == '1':
        # (2026-11-13) TOD_DEF v2: dung T1/T2 cua tod_v2 (bo ecrecover ==, code chet if(1==2), hash co now/block,
        # hash lam khoa mapping, ham only*, struct allowance). Xem CLASS_TOD.md.
        import tod_v2
        src = file_source if (file_source and func_source in file_source) else func_source
        raw = func_source.split('\n')
        return [(h['rel'], raw[h['rel']].strip() if h['rel'] < len(raw) else '')
                for h in tod_v2.detect_function(func_source, src) if h['pid'] in ('TOD_T1', 'TOD_T2')]
    text = _blank(func_source)
    raw = func_source.split('\n')
    head = re.match(r'\s*function\s+([A-Za-z_]\w*)', text)
    fname = head.group(1) if head else ''
    params = _params(text)
    out = set()
    # T1 dua approve
    if re.fullmatch(r'_?approve(?:AndCall\w*)?|approveAnd\w*', fname, re.I):
        mitigated = re.search(r'\w*allow\w*\s*\[[^\]]*\]\s*\[[^\]]*\]\s*[!=]=\s*0\b|\b0\s*[!=]=\s*\w*allow\w*\s*\[', text, re.I) or \
            re.search(r'\ballowance\s*\([^)]*\)\s*[!=]=\s*0', text)
        if not mitigated:
            for m in _ALLOW_WRITE.finditer(text):
                rhs = m.group(4)
                if re.search(r'\b' + re.escape(m.group(1)) + r'\s*\[', rhs) or re.search(r'\.(?:add|sub)\s*\(|[+\-]', rhs):
                    continue                     # cap nhat tuong doi
                if re.fullmatch(r'\s*0\s*', rhs):
                    continue
                out.add(text.count('\n', 0, m.start()))
    # T2 dua dap an
    for m in re.finditer(r'==', text):
        stmt_s = max(text.rfind(';', 0, m.start()), text.rfind('{', 0, m.start()), text.rfind('}', 0, m.start())) + 1
        stmt_e = text.find(';', m.end())
        stmt_e = len(text) if stmt_e < 0 else stmt_e
        stmt = text[stmt_s:stmt_e]
        if not re.search(r'\b' + _HASH + r'\s*\(', stmt):
            continue
        hashed = ' '.join(re.findall(r'\b' + _HASH + r'\s*\(([^;]*?)\)\s*(?:==|\)|$)', stmt)) or stmt
        if not any(re.search(r'(?<![\w\.])' + re.escape(p) + r'(?![\w])', hashed) for p in params):
            continue
        if re.search(r'\bmsg\.sender\b', hashed):
            continue                             # gan voi nguoi goi: khong chep duoc
        rest = text[m.end():]
        if re.search(r'msg\.sender\s*\.\s*(?:transfer|send|call)\b|\.transfer\s*\(\s*msg\.sender|\bwinner\s*=\s*msg\.sender', rest):
            out.add(text.count('\n', 0, m.start()))
    return [(i, raw[i].strip() if i < len(raw) else '') for i in sorted(out)]
