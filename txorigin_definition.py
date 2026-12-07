"""
txorigin_definition.py  (2026-11-12)
================================================================================
Dinh nghia (SWC-115) - dong code dung tx.origin de QUYET DINH QUYEN:
  (a) tx.origin duoc SO SANH (==, !=) voi mot dia chi KHONG PHAI msg.sender
      (vd. require(tx.origin == owner), if (holder == tx.origin), administrator != tx.origin)
  (b) tx.origin la CHU TAI SAN / QUYEN bi dung: doi so dau cua _approve/approve/_transfer/
      transfer/_burn/burn/spend/withdraw..., hoac X[tx.origin] bi tru (-=) / bi xoa
  (c) X[tx.origin] nam trong dieu kien require/assert/if (danh sach trang/quyen theo tx.origin)
KHONG tinh: kiem tra "nguoi goi la tai khoan thuong" (tx.origin == msg.sender, ke ca bien
cuc bo gan = msg.sender), gan/ghi nhan (owner = tx.origin, balances[tx.origin] = N), gui tien
cho tx.origin (tx.origin.send/transfer), su kien, lam hat giong ngau nhien.
================================================================================
"""
import re

_ORIGIN = r'tx\s*\.\s*origin\b'
_OPERAND = r'[\w\.]+(?:\s*\([^()]*\))?(?:\s*\[[^\]]*\])*'
_CMP_RIGHT = re.compile(_ORIGIN + r'\s*(?:==|!=)\s*(' + _OPERAND + ')')
_CMP_LEFT = re.compile(r'(' + _OPERAND + r')\s*(?:==|!=)\s*' + _ORIGIN)
_OWNER_ARG = re.compile(r'\b(?:_?approve\w*|_?transfer|_?burn\w*|_?spend\w*|_?withdraw\w*|_?lock\w*|_?freeze\w*)\s*\(\s*'
                        + _ORIGIN + r'\s*[,)]', re.I)
_DEBIT = re.compile(r'\[\s*' + _ORIGIN + r'\s*\]\s*(?:-=|=\s*0\s*;)|\bdelete\s+[\w\.]+\s*\[\s*' + _ORIGIN)
_COND_INDEX = re.compile(r'\b(?:require|assert|if|while)\s*\(([^;{]*\[\s*' + _ORIGIN + r'\s*\][^;{]*)')
_SENDER_ALIAS = re.compile(r'\b([A-Za-z_]\w*)\s*=\s*msg\.sender\s*;')


def _blank(code):
    """Bo comment va noi dung chuoi, giu nguyen so dong."""
    code = re.sub(r'/\*.*?\*/', lambda m: re.sub(r'[^\n]', ' ', m.group()), code, flags=re.S)
    code = re.sub(r'//[^\n]*', '', code)
    return re.sub(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', '""', code)


def _is_sender(operand, aliases):
    op = re.sub(r'\s+', '', operand)
    op = re.sub(r'^address\((.*)\)$', r'\1', op)
    return op == 'msg.sender' or op in aliases


def line_is_auth(line, aliases=()):
    """True neu 1 dong (da bo comment) dung tx.origin de quyet dinh quyen."""
    if not re.search(_ORIGIN, line):
        return False
    for m in _CMP_RIGHT.finditer(line):
        if not _is_sender(m.group(1), aliases):
            return True
    for m in _CMP_LEFT.finditer(line):
        left = m.group(1)
        if left.endswith('tx.origin'):
            continue
        if not _is_sender(left, aliases):
            return True
    if _OWNER_ARG.search(line) or _DEBIT.search(line):
        return True
    m = _COND_INDEX.search(line)
    if m:
        return True
    return False


def detect(func_source, file_source=None):
    """[(chi so dong trong func_source, dong ma)] cac dong dung tx.origin de quyet dinh quyen."""
    text = _blank(func_source)
    aliases = set(_SENDER_ALIAS.findall(text))
    out = []
    for idx, line in enumerate(text.split('\n')):
        if line_is_auth(line, aliases):
            out.append((idx, func_source.split('\n')[idx].strip()))
    return out
