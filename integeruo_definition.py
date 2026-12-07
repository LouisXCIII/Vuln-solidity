"""
integeruo_definition.py  (2026-11-12)
================================================================================
Dinh nghia HEP (phuong an A) - phep so hoc nguyen co the TRAN/HUT voi mot dau vao
tiep can duoc, xet cac kiem tra nhin thay trong ham:
  * chi xet code bien dich < 0.8 (pragma), hoac trong khoi unchecked { } (>= 0.8)
  * tham so cua ham (ca internal/private) coi la tuy y; bien cuc bo suy ra tu tham so cung vay
  CONG (a + b, a += b): loi neu 1 toan hang la tham so/suy ra tu tham so, CHUA bi so sanh
      (<, <=, >, >=) truoc do, khong co kiem tra tran (a + b >= a, c >= a), khong phai so tien ETH
      (msg.value). Cong hang so / bien dem (x++, x += 1) KHONG loi.
  TRU (a - b, a -= b, a--): loi neu TRUOC do khong co dieu kien nao so sanh a voi b (hoac bi danh
      cua b), tru cac truong hop: ca hai la hang so; b tinh tu a (phi = f(gia)); totalSupply -= v
      khi v da duoc so voi so du; x.length - 1 ngay sau push/length++ hoac trong vong lap i < x.length.
  NHAN (a * b, a *= b): loi neu 1 toan hang la tham so/suy ra tu tham so chua bi so sanh, khong co
      kiem tra c / a == b.
  KHONG loi: hang so (constant, CHU_HOA, so, don vi thoi gian/ether, decimals), hai phan tu cua
      cung 1 mapping so du (bao toan tong cung), con tro bo nho trong ham co assembly.
================================================================================
"""
import re

_UNITS = r'(?:wei|gwei|szabo|finney|ether|seconds|minutes|hours|days|weeks|years)'
_ATOM = r'(?:[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*(?:\s*\([^()]*\))?(?:\s*\[[^\[\]]*(?:\[[^\[\]]*\][^\[\]]*)*\])*(?:\s*\.\s*[A-Za-z_]\w*)*|\d[\w\.]*(?:\s+' + _UNITS + r')?|\([^()]*(?:\([^()]*\)[^()]*)*\))'
_BIN = re.compile(r'(' + _ATOM + r')\s*(\*\*|[+\-*])(?![+\-=*])\s*(' + _ATOM + r')')
_COMPOUND = re.compile(r'(' + _ATOM + r')\s*([+\-*])=\s*([^;]*)')
_INCDEC = re.compile(r'(' + _ATOM + r')\s*(\+\+|--)|(\+\+|--)\s*(' + _ATOM + r')')
_REL = re.compile(r'(?<![=<>!])(?:<=|>=|<(?![<=])|>(?![>=]))(?!=)')
_TYPES = r'(?:u?int\d*|bool|address(?:\s+payable)?|bytes\d*|string|var)'


def _blank(code):
    code = re.sub(r'/\*.*?\*/', lambda m: re.sub(r'[^\n]', ' ', m.group()), code, flags=re.S)
    code = re.sub(r'//[^\n]*', '', code)
    return re.sub(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', '""', code)


def _norm(x):
    return re.sub(r'\s+', '', x or '')


def compiler_checked(file_source):
    """True neu pragma >= 0.8 (phep so hoc tu kiem tra tran)."""
    m = re.search(r'pragma\s+solidity\s*([^;]*);', file_source or '')
    if not m:
        return False
    vers = [tuple(int(p) for p in v.split('.')[:2]) for v in re.findall(r'\d+\.\d+(?:\.\d+)?', m.group(1))]
    return bool(vers) and min(vers) >= (0, 8)


def constant_names(file_source):
    names = set(re.findall(r'\bconstant\s+(?:public\s+|private\s+|internal\s+)*([A-Za-z_]\w*)\s*=', file_source or ''))
    names |= set(re.findall(r'\b' + _TYPES + r'\s+(?:public\s+|private\s+|internal\s+)*constant\s+([A-Za-z_]\w*)', file_source or ''))
    # bien trang thai khoi tao luc khai bao va khong bao gio bi gan lai -> hang so thuc te
    src = file_source or ''
    decl = re.compile(r'^\s*' + _TYPES + r'\s+(?:(?:public|private|internal)\s+)*([A-Za-z_]\w*)\s*=[^=;]*;')
    depth, state_init = 0, []
    for line in src.split('\n'):              # chi bien trang thai (do sau 1), khong lay bien cuc bo
        if depth == 1:
            m = decl.match(line)
            if m:
                state_init.append(m.group(1))
        depth += line.count('{') - line.count('}')
    for name in state_init:
        writes = re.findall(r'\b' + re.escape(name) + r'\s*(?:[+\-*/]?=(?!=)|\+\+|--)|(?:\+\+|--)\s*' + re.escape(name) + r'\b', src)
        if len(writes) <= 1:                     # chi lan khoi tao
            names.add(name)
    return names | {'decimals'}


def _is_const(expr, consts):
    e = _norm(expr).strip('()')
    if not e:
        return True
    idents = re.findall(r'[A-Za-z_]\w*', re.sub(r'\d[\w\.]*', '', e))
    idents = [i for i in idents if not re.fullmatch(_UNITS + '|u?int\\d*', i)]
    return all(i in consts or re.fullmatch(r'[A-Z][A-Z0-9_]+', i) for i in idents)


def _params(text):
    head = text.split('{', 1)[0]
    if '(' not in head:
        return set()
    inner = head.split('(', 1)[1]
    depth, out = 1, ''
    for ch in inner:
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
            if depth == 0:
                break
        out += ch
    names = set()
    for part in out.split(','):
        toks = re.findall(r'[A-Za-z_]\w*', part)
        toks = [t for t in toks if t not in ('memory', 'storage', 'calldata', 'payable', 'indexed')]
        # chi tham so kieu so nguyen (ke ca mang so nguyen): bytes/string/address/bool khong mang do lon
        if len(toks) >= 2 and re.fullmatch(r'u?int\d*', toks[0]):
            names.add(toks[-1])
    return names


def _derived(text, params):
    """Bien cuc bo gan tu bieu thuc chua tham so (lan truyen 2 vong)."""
    tainted = set(params)
    _SOURCES.clear()
    local_names = set(re.findall(r'\b(?:u?int\d*|var)\s+(?:memory\s+|storage\s+)?([A-Za-z_]\w*)', text))
    assigns = [(n, r) for n, r in re.findall(r'\b([A-Za-z_]\w*)\s*=(?!=)\s*([^;]*);', text) if n in local_names]
    for _ in range(2):
        for name, rhs in assigns:
            if 'msg.value' in rhs:
                continue
            rhs = _strip_index(rhs)
            call = re.fullmatch(r'\s*([A-Za-z_][\w\.]*)\s*\(.*\)\s*', rhs, re.S)
            if call and not re.search(r'(?:^|\.)(?:u?int\d*|add|sub|mul|div|pow|safe\w+)$', call.group(1)):
                continue                         # ket qua ham khac: khong biet do lon, coi la bi chan
            if '?' in rhs:                       # bo dieu kien cua bieu thuc ba ngoi
                rhs = rhs.split('?', 1)[1]
            hit = [t for t in tainted if re.search(r'\b' + re.escape(t) + r'\b', rhs)]
            if hit:
                tainted.add(name)
                roots = set()
                for t in hit:
                    roots |= _SOURCES.get(t, {t})
                _SOURCES[name] = roots
    for m in re.finditer(r'\bfor\s*\([^;]*;\s*([A-Za-z_]\w*)\s*<=?\s*([^;]*);', text):
        if any(re.search(r'(?<![\w\.])' + re.escape(t) + r'\b', _strip_index(m.group(2))) for t in tainted):
            tainted.add(m.group(1))
    return tainted


def _clauses(text):
    """Cac menh de co phep so sanh <, <=, >, >= (tach theo ; { } && || ?)."""
    t = re.sub(r'=>', ' ', text)
    t = re.sub(r'<<|>>', ' ', t)
    return [c for c in re.split(r'[;{}?]|&&|\|\|', t) if _REL.search(c)]


def _mentions(clause, atom):
    a = _norm(atom)
    if not a:
        return False
    return re.search(r'(?<![\w\.])' + re.escape(a) + r'(?![\w])', _norm(clause)) is not None


def _bare(side):
    """1 ve cua phep so sanh, cat o ngoac khong can bang (vd. 'if(a' -> 'a', 'b)throw' -> 'b')."""
    s = _norm(side)
    depth, cut = 0, len(s)
    for i, ch in enumerate(s):                   # ve phai: cat o ')' du
        depth += ch in '(['
        depth -= ch in ')]'
        if depth < 0:
            cut = i
            break
    s = s[:cut]
    depth, start = 0, 0
    for i in range(len(s) - 1, -1, -1):          # ve trai: cat sau '(' du
        depth += s[i] in ')]'
        depth -= s[i] in '(['
        if depth < 0:
            start = i + 1
            break
    s = s[start:]
    s = re.sub(r'^!+', '', s)
    while s.startswith('(') and s.endswith(')'):
        s = s[1:-1]
    return s


_PAIRS = []
_ALL_PARAMS = []


def _match_paren(t, i):
    depth = 0
    for j in range(i, len(t)):
        depth += t[j] == '('
        depth -= t[j] == ')'
        if depth == 0:
            return j
    return -1


def _match_brace(t, i):
    depth = 0
    for j in range(i, len(t)):
        depth += t[j] == '{'
        depth -= t[j] == '}'
        if depth == 0:
            return j
    return -1


def directional_pairs(bt):
    """[(ve_nho, ve_lon)] tu cac dieu kien da qua truoc vi tri dang xet."""
    out = []
    for m in re.finditer(r'\b(require|assert|if|while)\s*\(', bt):
        o = m.end() - 1
        c = _match_paren(bt, o)
        if c < 0:
            continue                             # dieu kien cua chinh cau lenh dang xet (chua dong)
        cond = bt[o + 1:c]
        neg = m.group(1) == 'if' and re.match(r'\s*\{?\s*(?:throw|revert|return)\b', bt[c + 1:]) is not None
        if m.group(1) in ('if', 'while') and not neg:
            rest = bt[c + 1:]
            ws = len(rest) - len(rest.lstrip())
            if rest.lstrip().startswith('{'):
                close = _match_brace(bt, c + 1 + ws)
                if close >= 0:                   # khoi then da dong truoc vi tri dang xet
                    if re.match(r'\s*else\b', bt[close + 1:]):
                        neg = True               # dang o nhanh else: dieu kien bi dao
                    else:
                        continue                 # da ra khoi khoi if: dieu kien khong con hieu luc
            elif ';' in rest:
                continue                         # if khong ngoac, cau lenh then da ket thuc
        if '||' in cond and not neg:
            continue
        parts = re.split(r'&&', cond) if not neg else re.split(r'\|\|', cond)
        for part in parts:
            t = re.sub(r'=>|<<|>>', ' ', part)
            mm = re.search(r'(<=|>=|<(?!=)|>(?!=))', t)
            if not mm:
                continue
            left, right = _bare(t[:mm.start()]), _bare(t[mm.end():])
            small, big = (left, right) if mm.group(1) in ('<', '<=') else (right, left)
            if neg:
                small, big = big, small
            out.append((small, big))
    return out


def _bounded(atom, before_clauses):
    """Toan hang bi chan tren: la ve NHO cua 1 dieu kien da qua (so voi thu khac 0)."""
    a = _bare(atom)
    for small, big in _PAIRS:
        if small == a and (re.search(r'[A-Za-z_]', big) or re.search(r'[1-9]', big)):
            return True
    return False


def _bounded_any(atom, before_clauses):
    """Toan hang da bi so sanh (la nguyen 1 ve cua <, <=, >, >=) voi thu khac 0 truoc do."""
    a = _bare(atom)
    for c in before_clauses:
        if not _mentions(c, atom):
            continue
        sides = _REL.split(_norm(c))
        if len(sides) != 2:
            continue
        for i, side in enumerate(sides):
            if _bare(side) == a:
                other = _bare(sides[1 - i])
                if re.search(r'[A-Za-z_]', other) or re.search(r'[1-9]', other):
                    return True
    return False


def _aliases(text, atom):
    out = {_norm(atom)}
    for m in re.finditer(r'\b' + re.escape(_norm(atom)) + r'\s*=(?!=)\s*([^;]*);', text):
        out.add(_norm(m.group(1)))
    return out


def _strip_index(x):
    """Bo noi dung trong [...]: chi so mapping/mang khong quyet dinh do lon cua gia tri."""
    prev = None
    while prev != x:
        prev, x = x, re.sub(r'\[[^\[\]]*\]', '[]', x)
    return x


def _strip_calls(x):
    """f(args) -> f(): ket qua ham khac khong lay do lon tu doi so (giu ep kieu uint(x), SafeMath)."""
    prev = None
    while prev != x:
        prev = x
        x = re.sub(r'\b(?!u?int\d*\b|add\b|sub\b|mul\b|pow\b|safe\w*\b)([A-Za-z_]\w*)\s*\([^()]*\)', r'\1#', x)
    return x


def _tainted_atom(atom, tainted):
    atom = _strip_calls(_strip_index(atom))
    return any(re.search(r'(?<![\w\.])' + re.escape(t) + r'\b', atom) for t in tainted)


_SOURCES = {}


def _free(x, tainted, before):
    """Toan hang mang gia tri tu tham so ma chua bi gioi han (moi dinh danh bi nhiem deu chua bi so sanh)."""
    if not _tainted_atom(x, tainted):
        return False
    if _id_bounded(_norm(x), before):
        return False
    xs = _strip_calls(_strip_index(x))
    ids = [t for t in tainted if re.search(r'(?<![\w\.])' + re.escape(t) + r'\b', xs)]
    if ids and all(_id_bounded(t, before) or _MEM.search(t) for t in ids):
        return False                             # moi dinh danh bi nhiem deu da bi chan / la con tro bo nho
    return True


_MEM = re.compile(r'(?i)(?:ptr|^_?len$|len$|length$|offset$)')


def _id_bounded(t, before):
    if _bounded(t, before):
        return True
    src = _SOURCES.get(t)
    return bool(src) and all(_bounded(r, before) for r in src)


def _overflow_check(clause, a, b):
    """Menh de dang (a + b) so voi a hoac b: a + b >= a, a + b > b, a + b < a ..."""
    c = _norm(clause)
    for s in (_norm(a) + '+' + _norm(b), _norm(b) + '+' + _norm(a)):
        if s in c:
            rest = c.replace(s, '', 1)
            if _mentions(rest, a) or _mentions(rest, b):
                return True
    return False


def _result_checked(text, res, a, b):
    """require/assert(res >= a) hoac if (res < a) throw/revert: kiem tra tran tren bien ket qua."""
    for m in re.finditer(r'\b(?:require|assert)\s*\(([^;]*)\)\s*;|\bif\s*\(([^;{]*)\)\s*(?:\{\s*)?(?:throw|revert)', text):
        cond = m.group(1) or m.group(2) or ''
        if _REL.search(cond) and _mentions(cond, res) and (_mentions(cond, a) or _mentions(cond, b)):
            return True
    return False


def _same_mapping(a, b):
    ma, mb = re.match(r'([\w\.]+)\s*\[', a or ''), re.match(r'([\w\.]+)\s*\[', b or '')
    return bool(ma and mb and ma.group(1) == mb.group(1))


def _unsafe_add(a, b, text, pos, consts, tainted, before):
    if _same_mapping(a, b):
        return False
    allc = _clauses(text)
    if any(_overflow_check(c, a, b) for c in allc):                   # a + b >= a ...
        return False
    for x, y in ((a, b), (b, a)):
        if 'msg.value' in x or re.search(r'\.balance\b|\.value\b', x):
            continue
        if _is_const(x, consts):
            continue
        if _free(x, tainted, before):
            # SafeMath: c = a + b; assert(c >= a)
            stmt = text[max(text.rfind(';', 0, pos), text.rfind('{', 0, pos)) + 1:pos]
            m = re.search(r'([A-Za-z_]\w*)\s*=\s*[^=]*$', stmt)
            if m and _result_checked(text, m.group(1), a, b):
                return False
            return True
    return False


def _unsafe_mul(a, b, text, pos, consts, tainted, before):
    if _is_const(a, consts) and _is_const(b, consts):
        return False
    if re.fullmatch(r'\(?\s*[01]\s*\)?', _norm(a)) or re.fullmatch(r'\(?\s*[01]\s*\)?', _norm(b)):
        return False
    if re.search(r'/\s*' + re.escape(_norm(a)) + r'\s*==|/\s*' + re.escape(_norm(b)) + r'\s*==', _norm(text)):
        return False
    stmt = text[max(text.rfind(';', 0, pos), text.rfind('{', 0, pos)) + 1:pos]
    m = re.search(r'([A-Za-z_]\w*)\s*=\s*[^=]*$', stmt)
    if m and re.search(re.escape(m.group(1)) + r'/(?:' + re.escape(_norm(a)) + '|' + re.escape(_norm(b)) + ')==', _norm(text)):
        return False
    for x, y in ((a, b), (b, a)):
        if re.search(r'\b' + re.escape(_norm(y)) + r'\s*=(?!=)\s*[^;]*/\s*' + re.escape(_norm(x)) + r'\s*;', text):
            return False                         # c = a / b; b * c <= a
    for x in (a, b):
        if 'msg.value' in x or _is_const(x, consts):
            continue
        if _free(x, tainted, before):
            return True
    return False


def _unsafe_sub(a, b, text, pos, consts, before_text, before):
    if _is_const(a, consts) and _is_const(b, consts):
        return False
    na, nb = _norm(a), _norm(b)
    # x.length - 1 sau push / length++ / trong vong lap i < x.length / x.length > 0
    if na.endswith('.length') and re.fullmatch(r'\d+', nb):
        base = re.escape(na[:-len('.length')])
        if re.search(base + r'\.(?:push\s*\(|length\s*(?:\+\+|\+=))', _norm(before_text)):
            return False
    nbt = _norm(before_text)
    stmt_cut = max(before_text.rfind(';'), before_text.rfind('{'), before_text.rfind('}'))
    prior = _norm(before_text[:stmt_cut + 1]) if stmt_cut >= 0 else ''
    if na.endswith('.length') and re.fullmatch(r'\d+', nb):
        base = na[:-len('.length')]
        if re.search(re.escape(na) + r'(?:==|!=|>=?)', nbt) or re.search(r'(?<![\w\.])' + re.escape(base) + r'\[', prior):
            return False                         # mang da duoc kiem tra rong / da doc 1 phan tu -> khong rong
    if re.fullmatch(r'\d+', nb) and re.search(r'(?<![\w\.])' + re.escape(na) + r'(?:==|!=)0(?!\d)', nbt):
        return False                             # x-- sau 'if (x == 0) ...'
    if nb.startswith('(') and na in nb and re.search(r'[%/]', nb):
        return False                             # a - (a % k), a - a / k
    if re.match(r'.*' + re.escape(na) + r'>=?(\w+)\?\1:' + re.escape(na) + '$', nb) or \
            re.match(re.escape(na) + r'>=?(\w+)\?\1:', nb):
        return False                             # a -= a >= k ? k : a
    if re.fullmatch(r'block\.number|block\.timestamp|now', na):
        return False                             # thoi diem hien tai - moc qua khu / hang so
    if re.search(r'(?i)(?:ptr|offset)$', re.sub(r'.*\.', '', na)) and _is_const(b, consts):
        return False                             # con tro / offset bo nho - hang so
    stmt = text[max(text.rfind(';', 0, pos), text.rfind('{', 0, pos)) + 1:pos]
    m_res = re.search(r'([A-Za-z_]\w*)\s*=\s*[^=]*$', stmt)
    if m_res and _result_checked(text, m_res.group(1), a, b):
        return False                             # assert((z = a - b) <= a)
    if re.search(r'(?i)totalsupply', na) and re.search(r'(?i)balance', nb):
        return False                             # tong cung - so du 1 tai khoan
    bset = _aliases(before_text, b)
    for c in before:
        if _mentions(c, a) and any(_mentions(c, x) for x in bset if x):
            return False
        if na.endswith('.length') or re.fullmatch(r'\d+', nb):
            if _mentions(c, a) and re.search(r'[A-Za-z_\d]', _norm(c).replace(na, '')):
                return False
    # b tinh tu a: phi = f(gia)
    for m in re.finditer(r'\b' + re.escape(nb) + r'\s*=(?!=)\s*([^;]*);', before_text):
        if _mentions(m.group(1), a) or (re.search(r'\(', m.group(1)) and na in _norm(m.group(1))):
            return False
    if re.search(r'(?i)totalsupply|supply$', na) and _bounded(b, before):
        return False
    return True


def unsafe_ops(text, file_source='', consts=None, params=None):
    """Vi tri (offset trong text) cac phep so hoc vi pham dinh nghia."""
    consts = constant_names(file_source) if consts is None else consts
    params = _params(text) if params is None else params
    _ALL_PARAMS[:] = re.findall(r'([A-Za-z_]\w*)\s*(?=[,)])', text.split('{', 1)[0].split('(', 1)[-1]) if '(' in text.split('{', 1)[0] else []
    tainted = _derived(text, params)
    body_start = text.find('{') + 1 if '{' in text else 0
    out = []

    def ctx(pos):
        bt = text[body_start:pos]
        # dieu kien chan chi tinh tu cac cau lenh TRUOC (khong lay nua dau cua chinh cau lenh dang xet)
        cut = max(bt.rfind(';'), bt.rfind('{'), bt.rfind('}'))
        prior = bt[:cut + 1] if cut >= 0 else ''
        _PAIRS[:] = directional_pairs(prior)
        return bt, _clauses(prior)

    for m in _COMPOUND.finditer(text):
        if m.start() < body_start:
            continue
        a, op, b = m.group(1), m.group(2), _cut_expr(m.group(3))
        bt, before = ctx(m.start())
        if op == '+':
            if re.fullmatch(r'\s*\d+\s*', b):
                continue
            if _unsafe_add(a, b, text, m.start(), consts, tainted, before):
                out.append(m.start())
        elif op == '-':
            if _unsafe_sub(a, b, text, m.start(), consts, bt, before):
                out.append(m.start())
        elif _unsafe_mul(a, b, text, m.start(), consts, tainted, before):
            out.append(m.start())
    for m in _INCDEC.finditer(text):
        if m.start() < body_start:
            continue
        a = m.group(1) or m.group(4)
        op = m.group(2) or m.group(3)
        if op == '--':
            bt, before = ctx(m.start())
            if _unsafe_sub(a, '1', text, m.start(), consts, bt, before):
                out.append(m.start())
        else:
            na = _norm(a)
            small = re.search(r'\buint(8|16|32)\s+' + re.escape(na) + r'\b', text)
            loop = re.search(r'\bfor\s*\([^;]*;\s*' + re.escape(na) + r'\s*<=?\s*([^;]*);', text)
            if small and loop:
                bound = _strip_index(loop.group(1))
                pnames = [pp for pp in params if re.search(r'(?<![\w\.])' + re.escape(pp) + r'\b', bound)]
                if pnames or re.search(r'\.length', bound) and any(re.search(r'\b' + re.escape(pp) + r'\s*\.\s*length', bound) for pp in _ALL_PARAMS):
                    out.append(m.start())
    t2 = re.sub(r'\+\+|--', '  ', text)
    t2 = re.sub(r'[+\-*]=', '  ', t2)
    for m in re.finditer(r'\*\*|[+\-*]', t2):
        if m.start() < body_start:
            continue
        op = m.group()
        a, a_start = _left_atom(t2, m.start())
        b = _right_atom(t2, m.end())
        if not a or not b or a in ('return', 'else', 'case', 'emit'):
            continue                             # dau am mot ngoi
        if re.fullmatch(r'\d+(?:\.\d+)?[eE]', a):
            continue                             # 1e-5
        if op in ('+', '*') and t2[:a_start].rstrip().endswith(('%', '/')):
            continue                             # (x % n) + 1: ve trai da bi chan
        bt, before = ctx(m.start())
        if op == '+':
            bad = _unsafe_add(a, b, text, m.start(), consts, tainted, before)
        elif op == '-':
            bad = _unsafe_sub(a, b, text, m.start(), consts, bt, before)
        elif op == '*':
            bad = _unsafe_mul(a, b, text, m.start(), consts, tainted, before)
        else:
            bad = _free(b, tainted, before)
        if bad:
            out.append(m.start())
    return sorted(set(out))


def _cut_expr(x):
    depth = 0
    for i, ch in enumerate(x):
        depth += ch in '(['
        depth -= ch in ')]'
        if depth < 0 or ch in '{;':
            return x[:i].strip()
    return x.strip()


def _left_atom(t, p):
    i = p - 1
    while i >= 0 and t[i] in ' \t':
        i -= 1
    end = i + 1
    while i >= 0:
        ch = t[i]
        if ch in ')]':
            depth = 0
            while i >= 0:
                if t[i] in ')]':
                    depth += 1
                elif t[i] in '([':
                    depth -= 1
                    if depth == 0:
                        break
                i -= 1
            i -= 1
        elif ch.isalnum() or ch in '_.':
            i -= 1
        else:
            break
    return t[i + 1:end].strip(), i + 1


def _right_atom(t, q):
    i, n = q, len(t)
    while i < n and t[i] in ' \t':
        i += 1
    start = i
    while i < n:
        ch = t[i]
        if ch in '([':
            depth = 0
            while i < n:
                if t[i] in '([':
                    depth += 1
                elif t[i] in ')]':
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            i += 1
        elif ch.isalnum() or ch in '_.':
            i += 1
        else:
            break
    return t[start:i].strip()


def detect(func_source, file_source=''):
    """[(chi so dong trong func_source, dong ma)] co phep so hoc tran duoc theo dinh nghia."""
    if compiler_checked(_blank(file_source)) and 'unchecked' not in func_source:
        return []
    text = _blank(func_source)
    lines = func_source.split('\n')
    seen, out = set(), []
    for p in unsafe_ops(text, _blank(file_source)):
        idx = text.count('\n', 0, p)
        if idx not in seen:
            seen.add(idx)
            out.append((idx, lines[idx].strip() if idx < len(lines) else ''))
    return sorted(out)
