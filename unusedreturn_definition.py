"""
unusedreturn_definition.py  (2026-11-12)
================================================================================
Dinh nghia UnusedReturn (SWC-104 mo rong cho loi goi co kieu; Slither 'unchecked-transfer'):
  cau lenh goi ham transfer / transferFrom / approve cua CONTRACT KHAC (token ERC20) ma ket qua
  bool bi BO QUA (khong nam trong require/assert/if, khong gan cho bien). Token co the bao that
  bai bang cach tra ve false thay vi revert -> bo qua ket qua = coi nhu da chuyen.
  Chi tinh khi khai bao ham do trong file (cung so tham so) co 'returns (bool'; neu file khong co
  khai bao nao cung so tham so thi theo chuan ERC20 (co tra ve bool).
KHONG LOI: addr.transfer(v) 1 tham so (chuyen ETH, tu revert); super./this.; ham noi bo;
  safeTransfer (SafeERC20); khai bao khong tra ve gi (token cu, ERC721 transfer).
================================================================================
"""
import re

_ARITY = {'transfer': 2, 'transferFrom': 3, 'approve': 2}


def _blank(code):
    code = re.sub(r'/\*.*?\*/', lambda m: re.sub(r'[^\n]', ' ', m.group()), code, flags=re.S)
    code = re.sub(r'//[^\n]*', '', code)
    return re.sub(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', '""', code)


def _split_args(s):
    depth, cur, out = 0, '', []
    for ch in s:
        if ch in '([':
            depth += 1
        elif ch in ')]':
            depth -= 1
        if ch == ',' and depth == 0:
            out.append(cur)
            cur = ''
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return out


def _returns_bool(fn, arity, ftext):
    """True / False theo khai bao trong file; None neu khong co khai bao cung so tham so."""
    found = None
    for m in re.finditer(r'\bfunction\s+' + fn + r'\s*\(([^)]*)\)([^;{]*)[;{]', ftext):
        n = len([a for a in m.group(1).split(',') if a.strip()])
        if n != arity:
            continue
        if re.search(r'\breturns\s*\(\s*bool\b', m.group(2)):
            return True
        found = False
    return found


def detect(func_source, file_source=None):
    """[(chi so dong trong func_source, dong ma)] cau lenh bo qua ket qua transfer/transferFrom/approve."""
    text = _blank(func_source)
    ftext = _blank(file_source or func_source)
    raw = func_source.split('\n')
    out = set()
    # cau lenh bat dau sau ; { } (hoac sau 'else' / ')' cua if khong ngoac) va ket thuc bang ;
    for m in re.finditer(r'(?:^|[;{}]|\belse\b|\)\s*(?=[A-Za-z_]))\s*'
                         r'((?:[A-Za-z_]\w*(?:\s*\([^()]*\))?(?:\s*\[[^\]]*\])*\s*\.\s*)+)(transfer|transferFrom|approve)\s*\(', text):
        obj = re.sub(r'\s+', '', m.group(1)).rstrip('.')
        fn = m.group(2)
        if re.match(r'(?:super|this|msg|SafeERC20)\b', obj):
            continue
        # vi tri dong ngoac cua loi goi
        o = m.end() - 1
        depth, j = 0, o
        for j in range(o, len(text)):
            depth += text[j] == '('
            depth -= text[j] == ')'
            if depth == 0:
                break
        if not re.match(r'\s*;', text[j + 1:]):
            continue                             # khong phai ca cau lenh (vd. .transfer(..) && ...)
        before = text[max(0, m.start() - 30):m.start(1)]
        if re.search(r'(?:=|return|require\s*\(|assert\s*\(|if\s*\(|!)\s*$', before):
            continue
        args = _split_args(text[o + 1:j])
        if len(args) != _ARITY[fn]:
            continue                             # addr.transfer(v): chuyen ETH
        rb = _returns_bool(fn, _ARITY[fn], ftext)
        if rb is False:
            continue
        out.add(text.count('\n', 0, m.start(1)))
    return [(i, raw[i].strip() if i < len(raw) else '') for i in sorted(out)]
