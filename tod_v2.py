"""
tod_v2.py  (2026-11-13, Chuyen gia TOD - co RULES_TOD_V2=1)
================================================================================
Luat TOD (SWC-114) theo DANG CON, anchor dat tai CAU QUYET DINH (khong phai header).
Xem dinh nghia day du: external_benchmarks/fixv3_research/CLASS_TOD.md

  TOD_T1  dua approve ERC20: ham approve/_approve GHI DE allowance = tham so,
          khong chan (v == 0 || allowance == 0). Anchor: dong ghi allowance.
          Tier B neu file KHONG co increase/decreaseAllowance(Approval); co -> tier C.
  TOD_T2  dua dap an: so hash(tham so) voi gia tri luu san (state/hang), hash KHONG
          gan msg.sender, khong phai ecrecover/ngau nhien, nhanh dung -> nguoi goi
          huong loi (chuyen ETH/token, winner = msg.sender...). Anchor: dong so sanh.
  TOD_T3  doc "dieu khoan" (gia/ti le) la bien trang thai V ma HAM KHAC ghi, roi
          tinh so tien chuyen/ghi co cho nguoi goi tu V va msg.value/tham so, khong
          co tham so chan (min/max/expected/deadline). Anchor: dong tinh/chuyen.
  TOD_T4  ai den truoc duoc tra: tra cho msg.sender mot khoan luu trong bien trang
          thai V, ham khong kiem tra nguoi goi, va (V do ham khac ghi HOAC ham dat
          co 1 lan: claimed = true / V = 0 / winner = msg.sender). Anchor: dong tra.
  TOD_T5  swap/addLiquidity/removeLiquidity goi ra ngoai voi min-out = literal 0
          (hoac min lay tu getAmountsOut ngay trong giao dich) -> bi kep (sandwich).
          Anchor: dong goi. (deadline = block.timestamp ma min khac 0: TOD_T5D tier C)

Moi ket qua kem 'writers': cac dong (0-based trong FILE) cua ham canh tranh ghi
cung bien trang thai (setReward, setPrice, transferFrom...) -> tieu chi slice TOD.

API:
    ctx = FileContext(file_source)
    detect_function(func_source, func_start_line0, ctx)
        -> [dict(rel=idx, pid, sub, tier, code, var, writers=[line0...])]
    detect_file(file_source) -> [dict(line0, pid, sub, tier, code, func, writers)]
Khong chay code hop dong; chi doc van ban.
================================================================================
"""
import os
import re

# D24 (nguoi dung): TOD_010 (approve) TAT. Ton trong: T1 mac dinh tier C (van sinh anchor/slice, khong la nhan duong).
# Chi khi nguoi dung chon T1 la duong: TOD_V2_T1B=1 -> tier B (khi contract khong co increaseAllowance).
T1_TIER_B = os.environ.get('TOD_V2_T1B', '0') == '1'
# v1.4 (Director): anchor T1 o header approve (mac dinh); TOD_T1_ANCHOR=write -> quy uoc cu (dong ghi).
T1_ANCHOR = os.environ.get('TOD_T1_ANCHOR', 'header')
# T401 (2026-11-14): T1 bang allowance khong mang ten 'allow'; T3 qua SafeMath .mul/.div va ban sao cuc bo cua gia. Mac dinh TAT.
TOD_T401 = os.environ.get('TOD_T401', '0') == '1'

HASH = r'(?:keccak256|sha3|sha256|ripemd160)'
_HASH_RE = re.compile(r'\b' + HASH + r'\s*\(')
_FUNC_RE = re.compile(r'\b(function\s+[A-Za-z_]\w*|function(?=\s*\()|constructor|fallback|receive|modifier\s+[A-Za-z_]\w*)\s*\(')
_CONTRACT_RE = re.compile(r'\b(contract|library|interface)\s+([A-Za-z_]\w*)[^{;]*\{')
_STATE_DECL_RE = re.compile(
    r'^\s*(?:mapping\s*\(.*\)|[A-Za-z_][\w\.]*(?:\s*\[[^\]]*\])*)\s+'
    r'(?:(?:public|private|internal|constant|immutable|payable|override)\s+)*([A-Za-z_]\w*)\s*(?:=[^=]|;)')
_NOT_DECL = re.compile(r'^\s*(?:function|modifier|event|struct|enum|using|constructor|return|emit|if|for|while|require|'
                       r'assert|revert|import|pragma|contract|library|interface|error|else|delete)\b')
_CONSTANT_DECL = re.compile(r'\b(?:constant|immutable)\b')
_DEAD_IF = re.compile(r'\bif\s*\(\s*(?:false|(\d+)\s*==\s*(\d+)|(\d+)\s*!=\s*\3|(\w+)\s*!=\s*\4)\s*\)')
_AUTH_HEADER = re.compile(r'\bonly\w*|\bauth\w*\b|\bisOwner\b|\bownerOnly\b|\bisAdmin\b|\bonlyAdmin\b|\brequiresAuth\b', re.I)
_SENDER_CHECK = re.compile(r'msg\.sender\s*[!=]=|[!=]=\s*msg\.sender|_msgSender\(\)\s*[!=]=|[!=]=\s*_msgSender\(\)|'
                           r'\bhasRole\s*\(|\bisOwner\s*\(|\b_checkOwner\s*\(|\bisAuthorized\s*\(')
_SENDER = r'(?:msg\.sender|_msgSender\(\)|payable\s*\(\s*msg\.sender\s*\))'
_BOUND_PARAM = re.compile(r'(?:min|max|expect|limit|slippage|deadline|worst|price|rate|quote)', re.I)
_ROUTER_FN = re.compile(r'\.\s*(swap\w*|addLiquidity\w*|removeLiquidity\w*|exactInput\w*|exactOutput\w*|exchange\w*|zapIn\w*)\s*(?:\{[^}]*\}\s*)?\(')


def blank(code):
    """xoa chu thich va noi dung chuoi, GIU so dong va (gan dung) vi tri."""
    code = re.sub(r'/\*.*?\*/', lambda m: re.sub(r'[^\n]', ' ', m.group()), code, flags=re.S)
    code = re.sub(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', lambda m: '"' + ' ' * (len(m.group()) - 2) + '"', code)
    code = re.sub(r'//[^\n]*', lambda m: ' ' * len(m.group()), code)
    return code


def match_close(text, i, o='{', c='}'):
    depth = 0
    for j in range(i, len(text)):
        if text[j] == o:
            depth += 1
        elif text[j] == c:
            depth -= 1
            if depth == 0:
                return j
    return -1


def call_args(text, open_paren):
    """danh sach doi so (chuoi) cua loi goi bat dau tu dau '(' tai open_paren."""
    e = match_close(text, open_paren, '(', ')')
    if e < 0:
        return [], len(text)
    inner = text[open_paren + 1:e]
    out, depth, cur = [], 0, ''
    for ch in inner:
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        if ch == ',' and depth == 0:
            out.append(cur.strip())
            cur = ''
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out, e


def _params(header):
    if '(' not in header:
        return []
    s = header.index('(')
    e = match_close(header, s, '(', ')')
    inner = header[s + 1:e if e > 0 else len(header)]
    out = []
    for part in inner.split(','):
        toks = [t for t in re.findall(r'[A-Za-z_]\w*', part)
                if t not in ('memory', 'calldata', 'storage', 'payable', 'indexed')]
        if len(toks) >= 2:
            out.append(toks[-1])
    return out


def _wb(name):
    return r'(?<![\w\.])' + re.escape(name) + r'(?!\w)'


class FileContext(object):
    """Thong tin cap file: ham, bien trang thai, noi ghi tung bien, modifier co kiem tra nguoi goi."""

    def __init__(self, file_source):
        self.src = file_source or ''
        self.text = blank(self.src)
        self.lines = self.text.split('\n')
        self.funcs = self._functions()
        self.state_vars, self.constants = self._state_vars()
        self.auth_modifiers = {f['name'] for f in self.funcs
                               if f['kind'] == 'modifier' and _SENDER_CHECK.search(f['body'])}
        self.writes = {}       # var -> [(func_index, line0)]
        for k, f in enumerate(self.funcs):
            if f['kind'] in ('modifier',):
                continue
            for v, l0 in self._writes_in(f):
                self.writes.setdefault(v, []).append((k, l0))
        self.has_allowance_alt = bool(re.search(
            r'function\s+(?:increaseAllowance|decreaseAllowance|increaseApproval|decreaseApproval|'
            r'safeIncreaseAllowance|safeDecreaseAllowance|approveIncrease|addApproval|subApproval)\b', self.text))
        self.dead = self._dead_ranges()
        # file test (forge/ds-test/hardhat): khong trien khai -> khong sinh anchor TOD
        self.is_test = bool(re.search(r'import\s+[^;]*(?:forge-std|ds-test|hardhat/console)', self.src) or
                            re.search(r'\bcontract\s+\w+\s+is\s+(?:[\w\s,]*,\s*)?(?:Test|DSTest)\b', self.text))

    def _functions(self):
        out = []
        for m in _FUNC_RE.finditer(self.text):
            p = m.end() - 1
            pe = match_close(self.text, p, '(', ')')
            if pe < 0:
                continue
            j = pe + 1
            while j < len(self.text) and self.text[j] not in '{;':
                j += 1
            if j >= len(self.text) or self.text[j] == ';':
                continue                         # khai bao truu tuong / interface
            e = match_close(self.text, j)
            if e < 0:
                continue
            kw = m.group(1).split()
            kind = kw[0] if kw[0] in ('function', 'modifier') else kw[0]
            name = kw[1] if len(kw) > 1 else ('' if kind == 'function' else kind)
            header = self.text[m.start():j]
            out.append(dict(name=name, kind=kind, header=header, start=m.start(), body_start=j, end=e,
                            line0=self.text.count('\n', 0, m.start()), body=self.text[j:e + 1],
                            params=_params(header)))
        return out

    def _state_vars(self):
        names, consts, depth, in_contract = set(), set(), 0, False
        for line in self.lines:
            if depth == 1:
                for part in re.split(r'(?<=;)', line):
                    if not part.strip() or _NOT_DECL.match(part):
                        continue
                    m = _STATE_DECL_RE.match(part)
                    if m:
                        names.add(m.group(1))
                        if _CONSTANT_DECL.search(part.split('=')[0]):
                            consts.add(m.group(1))
            depth += line.count('{') - line.count('}')
        return names, consts

    def _writes_in(self, f):
        out = []
        body = f['body']
        base = self.text.count('\n', 0, f['body_start'])
        for m in re.finditer(r'(?<![\w\.])([A-Za-z_]\w*)((?:\s*\[[^\]]*\]|\s*\.\s*\w+)*)\s*(?:[+\-*/%|&^]?=(?!=)|\+\+|--)', body):
            v = m.group(1)
            if v in self.state_vars:
                out.append((v, base + body.count('\n', 0, m.start())))
        for m in re.finditer(r'\b(?:delete\s+|(?:\+\+|--)\s*)([A-Za-z_]\w*)', body):
            if m.group(1) in self.state_vars:
                out.append((m.group(1), base + body.count('\n', 0, m.start())))
        for m in re.finditer(r'(?<![\w\.])([A-Za-z_]\w*)\s*\.\s*(?:push|pop)\s*\(', body):
            if m.group(1) in self.state_vars:
                out.append((m.group(1), base + body.count('\n', 0, m.start())))
        return out

    def _dead_ranges(self):
        """[(line0_start, line0_end)] cua khoi/cau lenh sau 'if(false)', 'if(1==2)', 'if(x != x)'."""
        out = []
        for m in _DEAD_IF.finditer(self.text):
            if m.group(1) is not None and m.group(1) == m.group(2):
                continue                         # if(1==1): khong chet
            i = m.end()
            while i < len(self.text) and self.text[i].isspace():
                i += 1
            if i < len(self.text) and self.text[i] == '{':
                e = match_close(self.text, i)
            else:
                e = self.text.find(';', i)
            if e < 0:
                continue
            out.append((self.text.count('\n', 0, m.start()), self.text.count('\n', 0, e)))
        return out

    def is_dead(self, line0):
        return any(a <= line0 <= b for a, b in self.dead)

    def func_at(self, line0):
        best = None
        for k, f in enumerate(self.funcs):
            if f['line0'] <= line0 <= self.text.count('\n', 0, f['end']):
                if best is None or f['start'] > self.funcs[best]['start']:
                    best = k
        return best

    def protected(self, f):
        """ham co kiem tra nguoi goi (modifier co msg.sender, ten only*, hoac msg.sender == trong than)."""
        mods = set(re.findall(r'\b([A-Za-z_]\w*)\b', f['header'].split(')', 1)[-1] if ')' in f['header'] else ''))
        if mods & self.auth_modifiers or _AUTH_HEADER.search(f['header'].split(')', 1)[-1] if ')' in f['header'] else ''):
            return True
        return bool(_SENDER_CHECK.search(f['body']))

    def other_writers(self, var, fidx):
        out = []
        for k, l0 in self.writes.get(var, []):
            if k == fidx:
                continue
            g = self.funcs[k]
            if g['kind'] in ('constructor',) or (g['kind'] == 'function' and self._is_ctor_name(g)):
                continue
            hdr_tail = g['header'].split(')', 1)[-1] if ')' in g['header'] else ''
            if re.search(r'\b(?:view|pure)\b', hdr_tail):
                continue
            out.append(l0)
        return out

    def _is_ctor_name(self, g):
        # constructor kieu cu: ten ham trung ten contract chua no
        for m in _CONTRACT_RE.finditer(self.text):
            s = m.end() - 1
            e = match_close(self.text, s)
            if s <= g['start'] <= e and m.group(2) == g['name']:
                return True
        return False


def _public(f):
    tail = f['header'].split(')', 1)[-1] if ')' in f['header'] else ''
    if f['kind'] in ('modifier', 'constructor'):
        return False
    if f['kind'] == 'function' and re.search(r'\b(?:internal|private|view|pure|constant)\b', tail):
        return False
    return True


def _view(f):
    tail = f['header'].split(')', 1)[-1] if ')' in f['header'] else ''
    return bool(re.search(r'\b(?:view|pure|constant)\b', tail))


def _stmt_bounds(text, pos):
    s = max(text.rfind(';', 0, pos), text.rfind('{', 0, pos), text.rfind('}', 0, pos)) + 1
    e = text.find(';', pos)
    b = text.find('{', pos)
    if b >= 0 and (e < 0 or b < e):
        e = b
    return s, (len(text) if e < 0 else e)


def _hash_args(stmt):
    out = []
    for m in _HASH_RE.finditer(stmt):
        args, _ = call_args(stmt, m.end() - 1)
        out.append(', '.join(args))
    return out


_GAIN_RE = re.compile(
    _SENDER + r'\s*\.\s*(?:transfer|send|call)\b'
    r'|\.\s*(?:transfer|safeTransfer|transferFrom|mint|_mint)\s*\([^;]*' + _SENDER +
    r'|\b_?(?:mint|transfer)\s*\(\s*' + _SENDER +
    r'|\b\w*(?:winner|owner|solver|champion|leader|king|claimer)\w*\s*=\s*' + _SENDER +
    r'|\b\w*(?:balance|balances|balanceOf|credit|reward)\w*\s*\[\s*' + _SENDER + r'\s*\]\s*(?:\+=|=)', re.I)


def _header_protected(ctx, f):
    tail = f['header'].split(')', 1)[-1] if ')' in f['header'] else ''
    mods = set(re.findall(r'\b([A-Za-z_]\w*)\b', tail))
    return bool(mods & ctx.auth_modifiers or _AUTH_HEADER.search(tail))


def _t2(ctx, fidx, f):
    out = []
    if not _public(f) or _header_protected(ctx, f):
        return out
    body = f['body']
    base_line = ctx.text.count('\n', 0, f['body_start'])
    params = f['params']
    if not params:
        return out
    # bien cuc bo mang hash cua tham so: bytes32 h = sha256(password);
    alias = {}
    for m in re.finditer(r'\b(?:bytes32|bytes|uint\d*|var)\s+([A-Za-z_]\w*)\s*=\s*([^;]*)', body):
        if _HASH_RE.search(m.group(2)):
            alias[m.group(1)] = m.group(2)
    sender_locals = {m.group(1) for m in re.finditer(r'\b([A-Za-z_]\w*)\s*=\s*[^;=]*\[\s*' + _SENDER + r'\s*\][^;]*;', body)}
    for m in re.finditer(r'==|!=', body):
        s, e = _stmt_bounds(body, m.start())
        stmt = body[s:e]
        if not re.search(r'\b(?:require|assert|if)\s*\(', stmt):
            continue
        if 'ecrecover' in stmt or re.search(r'\becrecover\b|\b\w*[rR]ecover\w*\s*\(|\bcheckMembership\s*\(|\bverify\w*\s*\(', body[max(0, s - 400):e]):
            continue
        lhs_rhs = re.split(r'==|!=', stmt.split('(', 1)[-1], maxsplit=1)
        if len(lhs_rhs) != 2:
            continue
        sides = []
        for side in lhs_rhs:
            hashed = ' '.join(_hash_args(side))
            side_nokey = re.sub(r'\[[^\]]*\]', '[]', side)      # hash dung lam KHOA mapping khong phai so dap an
            for a, expr in alias.items():
                if re.search(_wb(a), side_nokey):
                    hashed += ' ' + ' '.join(_hash_args(expr))
            sides.append((side, hashed))
        for (side, hashed), (other, _) in ((sides[0], sides[1]), (sides[1], sides[0])):
            if not hashed:
                continue
            if not any(re.search(_wb(p), hashed) for p in params):
                continue
            if re.search(r'msg\.sender|_msgSender|tx\.origin|\bnow\b|block\.|blockhash', hashed):
                continue                          # gan nguoi goi (commit-reveal) / so ngau nhien
            if any(re.search(_wb(p), other) for p in params):
                continue                          # hai ve deu do nguoi goi dua: kiem tra tu than / chu ky
            if re.search(r'\[\s*' + _SENDER + r'\s*\]', other):
                continue                          # cam ket theo tung nguoi goi
            if any(re.search(_wb(lv), other) for lv in sender_locals):
                continue                          # struct nap tu mapping theo msg.sender (HTLC): chi nguoi nhan dinh san
            if re.fullmatch(r'\s*\)?\s*(?:0|""|bytes32\s*\(\s*0\s*\)|0x0+|address\s*\(\s*0\s*\))\s*\)?\s*', other):
                continue                          # so voi rong: kiem tra dau vao
            rest = body[e:]
            rest_off = e
            if re.match(r'\s*\bif\b', stmt) or re.search(r'\bif\s*\(', stmt):
                ob = body.find('{', m.end())
                semi = body.find(';', m.end())
                if ob >= 0 and (semi < 0 or ob < semi) and '!=' not in m.group():
                    ce = match_close(body, ob)
                    rest = body[ob:ce + 1 if ce > 0 else len(body)]
                    rest_off = ob
                elif '!=' not in m.group():
                    rest = body[m.end():(semi + 1 if semi > 0 else len(body))]
                    rest_off = m.end()
            gm = _GAIN_RE.search(rest[:3000])
            if not gm:
                continue
            action0 = base_line + body.count('\n', 0, rest_off + gm.start())   # (G4) cau loi ich/tra thuong
            line0 = base_line + body.count('\n', 0, m.start())
            if ctx.is_dead(line0):
                continue
            var = next((v for v in re.findall(r'[A-Za-z_]\w*', other) if v in ctx.state_vars), None)
            writers = ctx.other_writers(var, fidx) if var else []
            out.append(dict(line0=line0, pid='TOD_T2', sub='T2_hash_answer', tier='B', var=var, writers=writers,
                            action=[action0]))
            break
        if out:
            break
    if out:
        return out
    # T2b khoa bang bi mat (hashlock): bytes32 h = sha256(password); amount = balances[h]; msg.sender.send(amount)
    # -> mat khau nam trong mempool, ai thay cung nop truoc duoc (cung co che voi T2).
    for a, expr in alias.items():
        hashed = ' '.join(_hash_args(expr))
        if not any(re.search(_wb(p), hashed) for p in params):
            continue
        if re.search(r'msg\.sender|_msgSender|tx\.origin|\bnow\b|block\.|blockhash', hashed):
            continue
        km = re.search(r'(?<![\w\.])([A-Za-z_]\w*)\s*\[\s*' + re.escape(a) + r'\s*\]', body)
        if not km or km.group(1) not in ctx.state_vars:
            continue
        pm = _PAYOUT_AMT.search(body[km.end():])
        if not pm:          # phai TRA TIEN (dang ky ten -> khong tinh)
            continue
        dm = re.search(r'\b' + re.escape(a) + r'\s*=\s*', body)
        line0 = base_line + body.count('\n', 0, dm.start() if dm else km.start())
        if ctx.is_dead(line0):
            continue
        out.append(dict(line0=line0, pid='TOD_T2', sub='T2_hashlock', tier='C', var=km.group(1),     # tier C: mu 3/6
                        action=[base_line + body.count('\n', 0, km.end() + pm.start())],
                        writers=ctx.other_writers(km.group(1), fidx)[:3]))
        break
    return out


_ALLOW2 = re.compile(r'(?<![\w\.])(\w*allow\w*)\s*\[([^\]]*)\]\s*\[([^\]]*)\]\s*=(?!=)\s*([^;]*);', re.I)
_ALLOW_STRUCT = re.compile(r'\.\s*(\w*allow\w*)\s*\[([^\]]*)\]\s*=(?!=)\s*([^;]*);', re.I)


def _allowance_tables(ctx):
    """(T401) ten bien trang thai la BANG ALLOWANCE: ten chua 'allow', HOAC mapping 2 tang duoc doc/ghi theo
    [from][msg.sender] trong ham transferFrom/_spendAllowance (EIP-20 chi co dinh ten HAM, khong co dinh ten bien)."""
    if 'allow_tables' in ctx.__dict__:
        return ctx.allow_tables
    names = set()
    for g in ctx.funcs:
        if re.fullmatch(r'_?transferFrom\w*|_spendAllowance|_useAllowance', g['name'] or ''):
            for m in re.finditer(r'(?<![\w\.])([A-Za-z_]\w*)\s*\[[^\]]*\]\s*\[\s*(?:msg\.sender|_msgSender\(\)|spender|_spender)\s*\]', g['body']):
                if m.group(1) in ctx.state_vars:
                    names.add(m.group(1))
    ctx.allow_tables = names
    return names


def _t1(ctx, fidx, f):
    out = []
    if f['kind'] != 'function' or not re.fullmatch(r'_?approve(?:AndCall\w*)?|approveAnd\w*', f['name'], re.I):
        return out
    if _view(f):
        return out
    body = f['body']
    params = f['params']
    tabs = _allowance_tables(ctx)
    if TOD_T401 and tabs:
        alt = '|'.join(re.escape(t) for t in sorted(tabs))
        if re.search(r'\b(?:' + alt + r')\s*(?:\[[^\]]*\]\s*)+[!=]=\s*0\b|\b0\s*[!=]=\s*(?:' + alt + r')\s*\[', body) or \
           any(re.search(r'\b(?:' + alt + r')\s*(?:\[[^\]]*\]\s*)+==\s*' + re.escape(p) + r'\b', body) for p in params):
            return out                            # guard ==0 / compare-and-set tren bang co ten khac
    if re.search(r'\w*allow\w*\s*(?:\[[^\]]*\]\s*)+[!=]=\s*0\b|\b0\s*[!=]=\s*\w*allow\w*\s*\[|'
                 r'\ballowance\s*\([^)]*\)\s*[!=]=\s*0\b|\b0\s*[!=]=\s*allowance\s*\(', body, re.I):
        return out
    if any(re.search(r'\w*allow\w*\s*(?:\[[^\]]*\]\s*)+==\s*' + re.escape(p) + r'\b|\b' + re.escape(p) +
                     r'\s*==\s*\w*allow\w*\s*\[', body, re.I) for p in params):
        return out                                # compare-and-set: approve(spender, expectedOld, new)
    base_line = ctx.text.count('\n', 0, f['body_start'])
    ms = list(_ALLOW2.finditer(body)) + list(_ALLOW_STRUCT.finditer(body))
    if TOD_T401 and tabs:
        ms += [m for m in re.finditer(r'(?<![\w\.])(' + '|'.join(re.escape(t) for t in sorted(tabs)) +
                                      r')\s*\[([^\]]*)\]\s*\[([^\]]*)\]\s*=(?!=)\s*([^;]*);', body)
               if 'allow' not in m.group(1).lower()]
    for m in ms:
        rhs = m.groups()[-1].strip()
        if rhs not in params:
            continue
        pre = body[max(0, m.start() - 60):m.start()]
        if re.search(r'\bif\s*\(\s*' + re.escape(rhs) + r'\s*==\s*0\s*\)\s*$', pre):
            continue                              # chi ghi khi gia tri moi = 0 (dat lai) -> khong dua                              # chi tinh ghi de bang tham so (khong tuong doi, khong 0)
        line0 = base_line + body.count('\n', 0, m.start())
        if ctx.is_dead(line0):
            continue
        # giao dich canh tranh: transferFrom tieu allowance
        writers = []
        for k, g in enumerate(ctx.funcs):
            if k != fidx and re.fullmatch(r'_?transferFrom\w*|_spendAllowance', g['name'] or ''):
                gl = ctx.text.count('\n', 0, g['body_start'])
                tn = re.escape(m.group(1))
                mm = (re.search(r'\b' + tn + r'\s*(?:\[[^\];]*\]\s*)+(?:-=|=(?!=))', g['body']) or
                      re.search(r'\w*allow\w*\s*(?:\[[^\];]*\]\s*)+(?:-=|=(?!=))', g['body'], re.I) or
                      re.search(r'\w*allow\w*\s*\[', g['body'], re.I))
                writers.append(gl + (g['body'].count('\n', 0, mm.start()) if mm else 0))
        # (v1.4, quyet dinh Director) anchor o HEADER cua approve (loi la ngu nghia 'ghi de tuyet doi' cua ca ham);
        # cau ghi quyet dinh + guard truoc no -> crit (slicer giu lai)
        guards = [base_line + i for i, ln in enumerate(body.split('\n')) if re.match(r'\s*(?:require|assert|if)\s*\(', ln)
                  and base_line + i < line0]
        hdr = T1_ANCHOR != 'write'
        out.append(dict(line0=f['line0'] if hdr else line0, pid='TOD_T1', sub='T1_approve', action=[line0],
                        crit=sorted(set(guards[-3:] + [line0])) if hdr else [],
                        tier='B' if (T1_TIER_B and not ctx.has_allowance_alt) else 'C', var=m.group(1), writers=writers[:2]))
        break
    return out


_PAYOUT_AMT = re.compile(_SENDER + r'\s*\.\s*(?:transfer|send)\s*\(|' + _SENDER +
                         r'\s*\.\s*call\s*(?:\.gas\s*\([^()]*\)\s*)?\.value\s*\(|' + _SENDER + r'\s*\.\s*call\s*\{\s*value\s*:')


def _payouts(body):
    """[(pos, amount_expr)] chuyen ETH cho nguoi goi."""
    out = []
    for m in _PAYOUT_AMT.finditer(body):
        if m.group().rstrip().endswith(':'):
            e = body.find('}', m.end())
            out.append((m.start(), body[m.end():e]))
        else:
            args, _ = call_args(body, m.end() - 1)
            out.append((m.start(), args[0] if args else ''))
    return out


def _t4(ctx, fidx, f):
    out = []
    if not _public(f) or ctx.protected(f):
        return out
    body = f['body']
    if re.search(r'\[\s*' + _SENDER + r'\s*\]', body):
        return out                                # so du rieng cua nguoi goi: rut tien binh thuong
    params = set(f['params'])
    locals_ = set(re.findall(r'\b(?:uint\d*|int\d*|address|bool|bytes\d*|var)\s+(?:payable\s+)?([A-Za-z_]\w*)\s*[=;]', body))
    base_line = ctx.text.count('\n', 0, f['body_start'])
    for pos, amt in _payouts(body):
        names = [n for n in re.findall(r'(?<![\w\.])[A-Za-z_]\w*', amt)]
        if any(n in params or n in locals_ for n in names) or re.search(r'\bmsg\.value\b', amt):
            continue                              # so tien do nguoi goi dua / hoan tien msg.value
        svars = [n for n in names if n in ctx.state_vars and n not in ctx.constants]
        if not svars:
            continue
        var = svars[0]
        writers = ctx.other_writers(var, fidx)
        oneshot = re.search(r'(?<![\w\.])(?:\w*(?:claimed|paid|done|finished|solved|ended|over|won|closed|taken|' + r'used|redeemed)\w*)\s*=\s*true|' + _wb(var) + r'\s*=\s*0\s*;|\w*winner\w*\s*=\s*' + _SENDER, body, re.I)
        if not oneshot:
            continue
        if re.search(r'\bmsg\.value\s*>=?\s*' + _wb(var) + r'|' + _wb(var) + r'\s*<=?\s*msg\.value', body):
            continue                              # nguoi goi tra >= V: mua / king-of-hill, khong phai giai thuong                              # khong phai giai thuong 1 lan (vd phi thuong cho keeper moi lan goi)
        if re.search(r'\b(?:blockhash|block\.(?:blockhash|difficulty|prevrandao|coinbase))\b|' + HASH + r'\s*\([^;]*(?:\bnow\b|block\.)|%', body):
            continue                              # thang thua do so ngau nhien -> BadRandomness, khong phai TOD
        line0 = base_line + body.count('\n', 0, pos)
        if ctx.is_dead(line0):
            continue
        out.append(dict(line0=line0, pid='TOD_T4', sub='T4_first_come', tier='C', var=var, writers=writers[:3]))   # tier C: mu 2/6
        break
    return out


_CREDIT = re.compile(r'(?:' + _PAYOUT_AMT.pattern + r')|\b\w*(?:balance|balances|balanceOf|tokens|credit)\w*\s*\[\s*' + _SENDER +
                     r'\s*\]\s*(?:\+=|=)|(?<![A-Z])\b_?(?:transfer|mint)\s*\(\s*(?:address\s*\(\s*this\s*\)\s*,\s*|this\s*,\s*|\w+\s*,\s*)?' + _SENDER +
                     r'|\.\s*(?:transfer|mint|safeTransfer)\s*\(\s*' + _SENDER)
_TERMS_EXCLUDE = re.compile(r'(?:balance|allow|supply|decimals|total|sold|raised|count|index|length|nonce|time|start|end|'
                            r'deadline|block|cap|limit|min|max|paused|stage|phase|state)', re.I)


def _t3(ctx, fidx, f):
    out = []
    if not _public(f) or ctx.protected(f):
        return out
    body = f['body']
    params = f['params']
    if any(_BOUND_PARAM.search(p) for p in params):
        return out                                # nguoi goi tu chan gia
    base_line = ctx.text.count('\n', 0, f['body_start'])
    stmts = []
    for m in re.finditer(r'[^;{}]+;', body):
        stmts.append((m.start(), m.group()))
    price_alias = {}
    if TOD_T401:
        for pos, st in stmts:
            am = re.match(r'\s*(?:uint\d*\s+|var\s+)?([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*;', st)
            if am and am.group(2) in ctx.state_vars and am.group(1) not in ctx.state_vars:
                price_alias[am.group(1)] = am.group(2)   # uint p = tokenPrice;
    for pos, st in stmts:
        if not (re.search(r'[*/]', st) or (TOD_T401 and re.search(r'\.\s*(?:mul|div)\s*\(', st))):
            continue
        if not (re.search(r'\bmsg\.value\b', st) or any(re.search(_wb(p), st) for p in params)):
            continue
        rhs = st.split('=', 1)[1] if re.search(r'[^=!<>]=[^=]', st) else st
        names = re.findall(r'(?<![\w\.])[A-Za-z_]\w*(?!\s*\()', rhs)
        if TOD_T401:
            rhs = re.sub(r'(?<![\w\.])(' + '|'.join(map(re.escape, price_alias)) + r')(?!\w)', lambda q: price_alias[q.group(1)], rhs) if price_alias else rhs
            names = [price_alias.get(n, n) for n in names]
        terms = [n for n in names if n in ctx.state_vars and n not in ctx.constants and not _TERMS_EXCLUDE.search(n)]
        terms = [n for n in terms if re.search(_wb(n) + r'\s*[*/]|[*/]\s*' + _wb(n), rhs) or
                 (TOD_T401 and re.search(r'\.\s*(?:mul|div)\s*\(\s*' + _wb(n), rhs))]
        if not terms:
            continue
        var, writers = None, []
        for n in terms:
            w = ctx.other_writers(n, fidx)
            if w:
                var, writers = n, w
                break
        if not var:
            continue
        # chan gia tri trong than ham: require(price == expectedPrice) / so voi tham so
        if any(re.search(r'\b(?:require|if|assert)\s*\([^;]*' + _wb(var) + r'[^;]*' + _wb(p), body) or
               re.search(r'\b(?:require|if|assert)\s*\([^;]*' + _wb(p) + r'[^;]*' + _wb(var), body) for p in params):
            continue
        line0 = base_line + body.count('\n', 0, pos + len(st) - len(st.lstrip()))
        lm = re.match(r'\s*(?:uint\d*\s+|var\s+)?([A-Za-z_]\w*)\s*=[^=]', st)
        if _CREDIT.search(st):
            hit = line0
        elif lm and lm.group(1) not in ctx.state_vars:
            loc = lm.group(1)
            later = [p2 for p2, s2 in stmts if p2 > pos and re.search(_wb(loc), s2) and _CREDIT.search(s2)]
            if not later:
                continue
            hit = line0
        else:
            continue
        if ctx.is_dead(hit):
            continue
        out.append(dict(line0=hit, pid='TOD_T3', sub='T3_terms_change', tier='B', var=var, writers=writers[:3]))
        break
    return out


# vi tri doi so min-out (0-based) theo ten ham router
_MINOUT = [
    (re.compile(r'swapExact(?:ETH|AVAX|BNB|FTM|MATIC)ForTokens\w*', re.I), [0]),
    (re.compile(r'swapExactTokensFor\w*', re.I), [1]),
    (re.compile(r'addLiquidity(?:ETH|AVAX|BNB)\w*', re.I), [2, 3]),
    (re.compile(r'addLiquidity$', re.I), [4, 5]),
    (re.compile(r'removeLiquidity(?:ETH|AVAX|BNB)\w*', re.I), [2, 3]),
    (re.compile(r'removeLiquidity$', re.I), [3, 4]),
    (re.compile(r'exchange(?:_underlying)?$', re.I), [3]),
]
_ZERO = re.compile(r'\s*(?:0|uint(?:256)?\s*\(\s*0\s*\)|0x0+)\s*')


def _t5(ctx, fidx, f):
    out = []
    if f['kind'] in ('modifier',) or _view(f):
        return out
    body = f['body']
    base_line = ctx.text.count('\n', 0, f['body_start'])
    for m in _ROUTER_FN.finditer(body):
        name = m.group(1)
        args, _ = call_args(body, m.end() - 1)
        hit, sub = False, None
        if re.match(r'addLiquidity', name, re.I) and re.search(r'\bcreatePair\s*\(|\b_?create\w*Pair\s*\(|\bdeploy\w*Pool\s*\(|\bcreatePool\s*\(', body[:m.start()]):
            continue                              # pool tao trong cung giao dich: khong ai chen truoc duoc
        tail = body[m.end():m.end() + 1200]
        if re.search(r'sqrtPriceLimitX96\s*:\s*(?!0\b)\w', tail[:800]):
            continue                              # V3: gioi han gia (sqrtPriceLimitX96) chan truot gia
        am = re.search(r'(?:\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*=\s*[^;=]*$)', body[max(0, m.start() - 200):m.start()])
        if am and am.group(1) and re.search(r'\b(?:require|if|assert)\s*\([^;]*\b(?:' + re.escape(am.group(1)) + r'|amountReceived|received|amountOut)\b[^;]*[<>]', tail):
            continue                              # ket qua swap duoc so voi nguong ngay sau do (chan truot gia sau giao dich)
        if re.match(r'exact(?:Input|Output)', name, re.I):
            if re.search(r'amountOutMinimum\s*:\s*0\b|amountInMaximum\s*:\s*(?:type\s*\(\s*uint\d*\s*\)\s*\.\s*max|uint\d*\s*\(\s*-\s*1\s*\))', body[m.end():m.end() + 800]):
                hit = True
            elif len(args) == 1 and args[0] and re.fullmatch(r'[A-Za-z_]\w*', args[0]):
                pm = re.search(_wb(args[0]) + r'\s*=\s*[^;]*?\(([^;]*)\)\s*;', body)
                if pm and re.search(r'\bamountOutMinimum\s*:\s*0\b', pm.group(1)):
                    hit = True
        else:
            idxs = next((ix for rx, ix in _MINOUT if rx.fullmatch(name)), None)
            if idxs is None or len(args) <= max(idxs):
                continue
            if all(_ZERO.fullmatch(args[i]) for i in idxs):
                hit = True
            else:
                # min-out tu getAmountsOut / getAmountOut trong cung giao dich (spot price) -> van kep duoc
                mins = [args[i] for i in idxs]
                for mn in mins:
                    root = re.match(r'([A-Za-z_]\w*)', mn)
                    if root and re.search(r'\b' + re.escape(root.group(1)) + r'\s*=\s*[^;]*\bgetAmounts?Out\s*\(', body) \
                            and not re.search(r'[*/]', mn):
                        hit, sub = True, 'spot'
                        break
            if not hit and len(args) >= 1 and re.search(r'\b(?:block\.timestamp|now)\s*$', args[-1]) and \
                    re.match(r'swap|addLiq|removeLiq', name, re.I):
                line0 = base_line + body.count('\n', 0, m.start())
                if not ctx.is_dead(line0):
                    out.append(dict(line0=line0, pid='TOD_T5D', sub='T5_deadline_now', tier='C', var=None, writers=[]))
                continue
        if not hit:
            continue
        line0 = base_line + body.count('\n', 0, m.start())
        if ctx.is_dead(line0):
            continue
        out.append(dict(line0=line0, pid='TOD_T5', sub='T5_sandwich' + ('_spot' if sub else ''), tier='B', var=None, writers=[],
                        action=[line0]))      # (G4) hanh dong = chinh loi goi router
    return out


def _t6(ctx, fidx, f):
    """T6 nuoc di khong che (SWC-136 odds_even; Atzei et al. 2017 'keeping secrets'): ham public khong kiem tra
    nguoi goi luu (msg.sender, tham so CHUA bam) vao o trang thai S[i]; ham khac / sau do doc >= 2 o S[..].field de
    quyet dinh tra tien -> nguoi choi sau (hoac ke chen truoc) thay nuoc cua nguoi truoc. Anchor: cau luu nuoc. Tier C."""
    out = []
    if not _public(f) or ctx.protected(f) or not f['params']:
        return out
    body = f['body']
    base_line = ctx.text.count('\n', 0, f['body_start'])
    for m in re.finditer(r'(?<![\w\.])([A-Za-z_]\w*)\s*\[[^\]]*\]\s*=\s*[A-Za-z_]\w*\s*\(([^;]*)\)\s*;', body):
        S, args = m.group(1), m.group(2)
        if S not in ctx.state_vars or not re.search(_SENDER, args) or _HASH_RE.search(args):
            continue
        if not any(re.search(_wb(p), args) for p in f['params']):
            continue
        if not re.search(r'\b' + re.escape(S) + r'\s*\[\s*\w+\s*\]\s*\.\s*\w+\s*[-+%*/<>=!]+[^;]*\b' + re.escape(S) + r'\s*\[', ctx.text):
            continue                              # khong co phep ket hop nuoc cua 2 nguoi choi
        if not re.search(r'\b' + re.escape(S) + r'\s*\[[^\]]*\]\s*\.\s*\w+\s*\.\s*(?:send|transfer)\s*\(', ctx.text):
            continue                              # khong tra tien cho nguoi choi luu trong S
        line0 = base_line + body.count('\n', 0, m.start())
        if not ctx.is_dead(line0):
            out.append(dict(line0=line0, pid='TOD_T6', sub='T6_unhidden_move', tier='C', var=S, writers=[]))
        break
    return out


_PRIV_NAME = re.compile(r'owner|admin|creator|manager|controller|governance|operator|minter|authority|dev|wallet|beneficiary|ceo|cfo|coo|fee|seller|team|marketing|treasury|founder', re.I)


def _t7(ctx, fidx, f):
    """T7 nguoi den SAU CUNG thang (last-contributor / king-of-the-hill, Fomo3D 2018): ham public khong kiem tra
    nguoi goi gan W = msg.sender (W trang thai, khong phai bien quyen); ham khac tra tien cho W hoac doi
    msg.sender == W roi tra, sau moc block/thoi gian -> ai duoc xep cuoi trong block chot thang. Anchor: W = msg.sender. Tier C."""
    out = []
    if not _public(f) or ctx.protected(f):
        return out
    body = f['body']
    base_line = ctx.text.count('\n', 0, f['body_start'])
    for m in re.finditer(r'(?<![\w\.])([A-Za-z_]\w*)\s*=\s*' + _SENDER + r'\s*;', body):
        W = m.group(1)
        if W not in ctx.state_vars or _PRIV_NAME.search(W):
            continue
        pay = False
        for k, g in enumerate(ctx.funcs):
            if k == fidx or not _public(g):
                continue
            gb = g['body']
            if re.search(_wb(W) + r'\s*\.\s*(?:send|transfer)\s*\(', gb) or \
               (re.search(r'msg\.sender\s*[!=]=\s*' + _wb(W) + r'|' + _wb(W) + r'\s*[!=]=\s*msg\.sender', gb) and _PAYOUT_AMT.search(gb)):
                if re.search(r'\bblock\.number\b|\bnow\b|block\.timestamp', gb):
                    pay = True
                    break
        if not pay:
            continue
        line0 = base_line + body.count('\n', 0, m.start())
        if not ctx.is_dead(line0):
            out.append(dict(line0=line0, pid='TOD_T7', sub='T7_last_wins', tier='C', var=W,
                            writers=[l for k2, l in ctx.writes.get(W, []) if k2 != fidx][:2]))
        break
    return out


DETECTORS = (_t1, _t2, _t3, _t4, _t5, _t6, _t7)


def detect_file(file_source, ctx=None):
    ctx = ctx or FileContext(file_source)
    raw = (file_source or '').split('\n')
    out = []
    if ctx.is_test:
        return out
    for k, f in enumerate(ctx.funcs):
        if f['kind'] == 'modifier':
            continue
        got = []
        for det in DETECTORS:
            try:
                got.extend(det(ctx, k, f))
            except Exception:
                continue
        # T2 thang T4 tren cung ham (cung la tra thuong, nhung loi la dap an)
        if any(g['pid'] == 'TOD_T2' for g in got):
            got = [g for g in got if g['pid'] != 'TOD_T4']
        seen = set()
        for g in got:
            if g['line0'] in seen:
                continue
            seen.add(g['line0'])
            g['func'] = f['name']
            g['func_line0'] = f['line0']
            g['code'] = raw[g['line0']].strip() if g['line0'] < len(raw) else ''
            out.append(g)
    return out


_CACHE = {}


def crit_lines(writers, cache):
    """Dong 1-based (giao dien chung cua slicer: vuln._crit_lines): signature ham canh tranh, toi da 2 guard
    require/if/assert dung truoc, va cau ghi - toi da 2 ham."""
    ctx = cache.get('ctx')
    if ctx is None:
        return []
    out, seen = [], set()
    for w in writers:
        k = ctx.func_at(w)
        if k is None or k in seen or len(seen) >= 2:
            continue
        seen.add(k)
        f = ctx.funcs[k]
        hl = ctx.text.count('\n', 0, f['body_start'])
        guards = [i for i in range(f['line0'], w) if re.match(r'\s*(?:require|assert|if)\s*\(', ctx.lines[i])][-2:]
        out += sorted(set(range(f['line0'], hl + 1)) | set(guards) | {w})
    return [x + 1 for x in out]


def detect_function(func_source, file_source):
    """Cho analyzer: func_source la CHUOI CON chinh xac cua file_source bat dau tu tu khoa 'function'
    (vulnerability_analyzer._get_function_source_text). -> [dict(rel, pid, sub, tier, code, writers, ...)]
    rel = chi so dong trong func_source; writers = dong 1-based trong file."""
    if not func_source or not file_source:
        return []
    if _CACHE.get('src') is not file_source:
        _CACHE.clear()
        ctx = FileContext(file_source)
        _CACHE.update(src=file_source, ctx=ctx, res=detect_file(file_source, ctx))
    pos = file_source.find(func_source)
    if pos < 0:
        return []
    start0 = file_source.count('\n', 0, pos)
    out = []
    for g in _CACHE['res']:
        if g['func_line0'] == start0:
            d = dict(g)
            d['rel'] = g['line0'] - start0
            d['writers1'] = [w + 1 for w in g['writers']]
            d['action1'] = [a + 1 for a in g.get('action', [])]   # (G4, C112 §8) dong hanh dong T1/T2/T5, 1-based file goc
            d['crit1'] = sorted(set([c + 1 for c in g.get('crit', [])] + crit_lines(g['writers'], _CACHE)))
            out.append(d)
    return out
