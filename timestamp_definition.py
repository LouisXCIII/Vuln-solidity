"""
timestamp_definition.py  (2026-11-12)
================================================================================
Dinh nghia (SWC-116, "quy tac 15 giay"; tho dao xe dich block.timestamp toi ~900 giay)
- dong dung now / block.timestamp la LOI khi xe dich do du lam doi ket qua:
  V1 NGAU NHIEN: thoi gian gop vao gia tri dung lam so ngau nhien - nam trong keccak256/sha3/
     sha256/ripemd160 ma ket qua bi ep thanh so (uint(..)) hoac lay du (%), trong phep lay du /
     addmod / mulmod / xor, gan cho bien ten seed/rand/random/entropy/lucky, hoac truyen vao ham
     ten *seed*/*rand*. Bien cuc bo 'x = now' ma x duoc dung nhu tren cung tinh.
  V2 CHIA DU: now % N voi N < 1 ngay (vd. now % 15 == 0).
  V3 CUA SO NGAN: so sanh thoi gian voi moc + hang so < 900 giay (vd. now > last + 30 seconds,
     now.sub(last) > 300). Hang so co ten (ONE_MINUTE) duoc tra trong file.
KHONG LOI: han chot / moc dai (ICO, vesting, khoa token, >= 15 phut hoac do bien trang thai dat),
luu / emit / log thoi gian, tinh gia/lai theo thoi gian troi qua, ma dinh danh (hash lam id).
Don vi xet: CAU LENH (tu ; { } truoc do toi ; sau do), danh dau cac dong co thoi gian trong cau lenh.
================================================================================
"""
import re

_TS = r'(?:(?<![\w\.])now(?![\w])|\bblock\s*\.\s*timestamp\b)'
_TS_RE = re.compile(_TS)
_HASH = r'(?:keccak256|sha3|sha256|ripemd160)'
_RANDNAME = re.compile(r'(?i)seed|rand|entropy|lucky|dice')
_UNIT = {'seconds': 1, 'second': 1, 'minutes': 60, 'minute': 60, 'hours': 3600, 'hour': 3600,
         'days': 86400, 'day': 86400, 'weeks': 604800, 'week': 604800, 'years': 31536000}
_UNIT_RE = '|'.join(sorted(_UNIT, key=len, reverse=True))
_FUNC_RAND = False


def _blank(code):
    code = re.sub(r'/\*.*?\*/', lambda m: re.sub(r'[^\n]', ' ', m.group()), code, flags=re.S)
    code = re.sub(r'//[^\n]*', '', code)
    return re.sub(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', '""', code)


def file_constants(file_source):
    """Ten -> so giay cua cac hang so thoi gian khai bao trong file (ONE_MINUTE = 1 minutes;)."""
    out = {}
    for m in re.finditer(r'\b([A-Za-z_]\w*)\s*=\s*([\d\s\*\(\)]+(?:' + _UNIT_RE + r')?)\s*;', _blank(file_source or '')):
        v = const_seconds(m.group(2), {})
        if v is not None:
            out[m.group(1)] = v
    return out


def const_seconds(expr, consts):
    """So giay cua bieu thuc hang so ('30 seconds', '(35*24*60*60)', 'ONE_MINUTE'); None neu khong phai hang so."""
    e = expr.strip()
    e = re.sub(r'\b(\d+)\s*(' + _UNIT_RE + r')\b', lambda m: f"({m.group(1)}*{_UNIT[m.group(2)]})", e)
    e = re.sub(r'\b([A-Za-z_]\w*)\b', lambda m: str(consts[m.group(1)]) if m.group(1) in consts else m.group(0), e)
    if not re.fullmatch(r'[\d\s\*\+\(\)]+', e) or not re.search(r'\d', e) or '**' in e.replace(' ', '') or len(e) > 120:
        return None                              # khong cho luy thua: tranh tinh so khong lo tu file la
    try:
        return int(eval(e, {'__builtins__': {}}, {}))   # chi chu so, + * ( ) - da kiem tra o tren
    except Exception:
        return None


def _paren_end(t, i):
    depth = 0
    for j in range(i, len(t)):
        depth += t[j] == '('
        depth -= t[j] == ')'
        if depth == 0:
            return j
    return len(t) - 1


def _random_use(stmt, alt):
    """Cau lenh dung thoi gian (hoac bien mang thoi gian) lam so ngau nhien."""
    for m in re.finditer(r'\b' + _HASH + r'\s*\(', stmt):
        j = _paren_end(stmt, m.end() - 1)
        if not re.search(alt, stmt[m.end():j]):
            continue
        before = stmt[max(0, m.start() - 40):m.start()]
        if re.search(r'u?int\d*\s*\(\s*(?:u?int\d*\s*\(\s*)?$', before) or '%' in stmt or \
                re.search(r'\b(?:addmod|mulmod)\b', stmt) or _RANDNAME.search(stmt[:m.start()]):
            return True
    if re.search(r'(?:' + alt + r')\s*\)*\s*\^|[%^]\s*\(*\s*(?:u?int\d*\s*\()?\s*(?:' + alt + r')', stmt) or \
            re.search(r'(?:' + alt + r')\s*\)+\s*%', stmt):
        return True                              # ts nam trong bieu thuc bi lay du / xor (khong phai 'now % N' tran)
    for m in re.finditer(r'\b(?:addmod|mulmod)\s*\(', stmt):
        if re.search(alt, stmt[m.end():_paren_end(stmt, m.end() - 1)]):
            return True
    for m in re.finditer(r'([A-Za-z_]\w*)\s*(?:=(?!=)|\()', stmt):       # moi vi tri, ke ca long nhau
        if _RANDNAME.search(m.group(1)) and re.search(alt, stmt[m.end():]):
            return True
    return False


def _short_window(stmt, consts):
    """So sanh thoi gian voi moc + hang so < 900 giay, hoac (thoi gian - moc) so voi hang so < 900."""
    s = re.sub(r'=>|<<|>>', '  ', stmt)
    s = re.sub(r'\[[^\[\]]*\]', '[]', s)
    for m in re.finditer(r'(<=|>=|<(?!=)|>(?!=))', s):
        left, right = s[:m.start()], s[m.end():]
        lt, rt = _TS_RE.search(left[-60:]), _TS_RE.search(right[:60])
        if not lt and not rt:
            continue
        other = right[:80] if lt else left[-80:]
        tsside = left[-80:] if lt else right[:80]
        # moc + c (phia ben kia)
        for c in re.finditer(r'(?:\+\s*|\.add\s*\()\s*([\w\s\*\(\)]+?)(?=\)|$|&&|\|\||;|,)', other):
            v = const_seconds(c.group(1), consts)
            if v is not None and 0 < v < 900:
                return True
        # (ts - moc) cmp c / ts.sub(moc) cmp c
        if re.search(_TS + r'\s*(?:-\s*[\w\.\[\]]+|\.\s*sub\s*\([^()]*\))', tsside):
            c = re.match(r'\s*([\w\s\*\(\)]+?)(?=\)|$|&&|\|\||;|,)', other) if lt else \
                re.search(r'([\w\s\*\(\)]+?)\s*$', other)
            if c:
                v = const_seconds(c.group(1), consts)
                if v is not None and 0 < v < 900:
                    return True
    return False


def detect(func_source, file_source=None):
    """[(chi so dong trong func_source, dong ma)] dong dung thoi gian vi pham dinh nghia."""
    global _FUNC_RAND
    text = _blank(func_source)
    raw = func_source.split('\n')
    head = re.match(r'\s*(?:function|modifier)\s+([A-Za-z_]\w*)', text)
    _FUNC_RAND = bool(head and _RANDNAME.search(head.group(1)))
    consts = file_constants(file_source or func_source)
    ts_vars = set(re.findall(r'\b([A-Za-z_]\w*)\s*=(?!=)\s*(?:u?int\d*\s*\(\s*)?' + _TS + r'\s*\)?\s*;', text))
    alt = _TS + ''.join('|(?<![\\w\\.])' + re.escape(v) + '(?![\\w])' for v in ts_vars)
    out = set()
    # tach cau lenh: ranh gioi ; { }
    bounds = [-1] + [m.start() for m in re.finditer(r'[;{}]', text)] + [len(text)]
    for a, b in zip(bounds, bounds[1:]):
        stmt = text[a + 1:b + 1]
        if not re.search(alt, stmt):
            continue
        hit = _random_use(stmt, alt)
        if not hit and _TS_RE.search(stmt):
            hit = any((const_seconds(m.group(1), consts) or 0) < 86400
                      for m in re.finditer(_TS + r'[^;%]*?%\s*(\d+(?:\s*(?:' + _UNIT_RE + r'))?)', stmt)) or \
                _short_window(stmt, consts)
        if not hit and _TS_RE.search(stmt):
            # V2 khop chinh xac: ts == X (khong tinh '!=': chi chan 2 lan trong cung 1 khoi)
            hit = re.search(_TS + r'\s*\)?\s*==(?!=)|==\s*\(?\s*' + _TS, stmt) is not None
        if not hit and _TS_RE.search(stmt) and _FUNC_RAND:
            hit = re.search(r'\breturn\b', stmt) is not None   # ham ten *rand*/*seed* tra ve thoi gian
        if hit:
            for m in re.finditer(alt, stmt):
                out.add(text.count('\n', 0, a + 1 + m.start()))
            if ts_vars and _random_use(stmt, alt):   # dong gan 'x = now' cua bien dung lam ngau nhien
                for v in ts_vars:
                    if re.search(r'(?<![\w\.])' + re.escape(v) + r'(?![\w])', stmt):
                        for mm in re.finditer(r'\b' + re.escape(v) + r'\s*=(?!=)\s*(?:u?int\d*\s*\(\s*)?' + _TS, text):
                            out.add(text.count('\n', 0, mm.start()))
    return [(i, raw[i].strip() if i < len(raw) else '') for i in sorted(out)]
