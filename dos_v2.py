"""
dos_v2.py  (2026-11-13, Chuyen gia DoS/Gas, Ban 2) - RULES_DOS_V2=1, mac dinh TAT. Xem CLASS_DOS.md.
================================================================================
Tach DenialOfService va GasException theo dinh nghia (VULN_KNOWLEDGE 1.6/1.7, 4.2):
  DoS = mot nguoi KHAC (khong co quyen) chu dong chan duoc chuc nang cua nguoi khac.
  Gas = ton gas / phu thuoc luong gas co dinh, khong can ke tan cong chu dong chan.
Moi dong chi mang MOT lop.

Dang con DUONG (anchor tai cau quyet dinh):
  DOS_D1  (SWC-113, Slither calls-loop) loi goi that-bai-thi-revert TRONG vong lap, nguoi nhan la phan tu
          mang do nguoi dung bat ky them vao -> 1 nguoi nhan revert la ca vong lap revert. Anchor: dong loi goi.
  DOS_D2  (SWC-128) vong lap co can = do dai mang storage / bien dem storage ma nguoi dung bat ky tang duoc
          (push / length++ / dem++ trong ham khong co quyen, khong co tran hang so), ham thay doi trang thai.
          Anchor: header vong lap. _crit_lines: cau push + header ham push.
  DOS_D3  (SWC-113, OWASP SC10:2025 king-of-the-hill) tra tien that-bai-thi-revert NGOAI vong lap toi bien
          dia chi storage do nguoi goi bat ky dat (= msg.sender). Anchor: dong tra tien. _crit_lines: cau gan.
  GAS_G126 (SWC-126) ham public khong kiem tra nguoi goi chuyen tiep data (tham so bytes) qua .call, that bai
          KHONG revert, ham ghi trang thai, khong co gasleft(). Anchor: dong .call.
  GAS_G2  gas co dinh: .gas(N) / {gas: N} voi N la hang so. Anchor: dong goi.
  GAS_GFB fallback/receive payable can > 2300 gas (ghi storage / goi ra ngoai / goi ham ghi trang thai):
          transfer()/send() toi contract nay luon that bai (HuangGai DosByComplexFallback). Anchor: header.
  GAS_G1  (Slither costly-loop / calls-loop) vong lap tren mang storage KHONG do nguoi dung tang, than co
          ghi storage hoac goi ra ngoai, trong ham thay doi trang thai. Anchor: header vong lap.
Dang con AM (Safe_DenialOfService, tier N; chi sinh khi EMIT_SAFE_ANCHORS=1):
  DOS_N1  pull-payment: chuyen cho msg.sender so du cua chinh no (x[msg.sender]) -> chi tu chan minh.
  DOS_N2  vong lap can hang so (so / bien constant / && i < hang), hoac mang co tran hang so khi push.
  DOS_N3  vong lap tren mang tham so / memory, hoac bi chan boi tham so (phan trang).
  DOS_N4  vong lap trong ham view/pure.
NGOAI PHAM VI: pause/khoa cua owner (D5 - ben "chan" la ben duoc tin cay; centralization), msg-value-loop
(loi logic). Khong sinh anchor.
detect_function(func_source, file_source) -> [dict(rel, pid, sub, cls, tier, code, crit1)]
================================================================================
"""
import os
import re

ENABLED = os.environ.get('RULES_DOS_V2', '0') == '1'

# tier theo quy tac PREREG (can duoi Wilson95 >= 0,80 -> A; P >= 0,60 -> B; con lai C), cham mu kho 54k pool M,
# nguoi cham = Phan bien Nhan (ids-only, 345 muc): D1 31/32 [0,84] A; D2 19/31 = 0,61 B; D3 19/32 = 0,59 C;
# G1 18/30 = 0,60 B; G2 30/30 [0,89] A; GFB 29/30 [0,83] A; G126 1/9 C. Xem CLASS_DOS.md.
# GFB: dung dinh nghia (29/30) nhung KHONG phai lo hong cua chinh contract do: loi nam o ben GUI dung transfer()/send()
# (ConsenSys Diligence 2019 "Stop using transfer()", EIP-1884); tren CGT DEV GFB ban 221/658 file -> giu hang C (ung vien).
# Quyet dinh nay lay SAU khi xem CGT DEV (duoc phep: DEV), da khai bao trong CLASS_DOS.md.
TIER_PROPOSED = {'DOS_D1': 'A', 'DOS_D1_LOOP_REVERT': 'C', 'DOS_D2': 'B', 'DOS_D3': 'C', 'GAS_G126': 'C', 'GAS_G2': 'A', 'GAS_GFB': 'C', 'GAS_G1': 'B'}
# (2026-11-14, sau khi /tmp bi xoa) file nhan cham mu 345 muc da MAT -> precision mu khong con kiem chung duoc.
# Theo chi dao giam doc: moi anchor V2 giu hang C (ung vien) cho den khi cham mu lai. TIER_PROPOSED chi de tham khao,
# KHONG duoc noi vao code; doi TIER = TIER_PROPOSED chi sau khi co ket qua cham lai (n >= 30 / luat, file duoi /home).
TIER = {k: 'C' for k in TIER_PROPOSED}
# (2026-12-08) RULES_V10=1 (pick_by_class/rules_v10/RULES_DoS.md): push payments that revert on failure, outside loops, to a receiver
# other than the caller (research note DOS-03 / DOS-07). The receiver class is in the pid:
#   DOS_V10_PUSH_USER    receiver is (an element of) storage that another, unprivileged caller sets from msg.sender (king-of-the-hill,
#                        previous owner/bidder held in a mapping) -> label candidate
#   DOS_V10_PUSH_ADMIN   receiver is an owner/admin/fee/dev/treasury-like or privileged-set address -> anchor only
#   DOS_V10_PUSH_OTHER   any other non-caller receiver -> anchor only
#   DOS_V10_TOKEN_RCV    ERC20 transfer/safeTransfer to a non-caller receiver in an open state-changing function (blacklistable
#                        token, paused token) -> anchor only
# Receivers that are msg.sender / tx.origin / this, a local derived from msg.sender, or a mapping read keyed by msg.sender are DOS_SELF
# (the caller can only block itself) and never fire. Default off.
RULES_V10 = os.environ.get('RULES_V10', '0') == '1'
RULES_V11 = os.environ.get('RULES_V11', '0') == '1'
for _p in ('DOS_V10_PUSH_USER', 'DOS_V10_PUSH_ADMIN', 'DOS_V10_PUSH_OTHER', 'DOS_V10_TOKEN_RCV'):
    TIER[_p] = 'C'
_V10_ADMIN_NAME = re.compile(r'(?i)owner|admin|creator|dev|wallet|beneficiar|team|fee|treasur|organi[sz]er|vault|governance|manager|'
                             r'operator|developer|founder|platform|marketing|charity|house|bank|ceo|cfo|coo|reserve|recipient')
_V10_TOKEN_XFER = re.compile(r'([A-Za-z_][\w\.\[\]\(\)]*?)\s*\.\s*(?:safeTransfer|transfer)\s*\(\s*([^,()]+?)\s*,')
CLS = {'DOS_D1': 'DenialOfService', 'DOS_D1_LOOP_REVERT': 'DenialOfService', 'DOS_D2': 'DenialOfService', 'DOS_D3': 'DenialOfService',
       'DOS_V10_PUSH_USER': 'DenialOfService', 'DOS_V10_PUSH_ADMIN': 'DenialOfService', 'DOS_V10_PUSH_OTHER': 'DenialOfService',
       'DOS_V10_TOKEN_RCV': 'DenialOfService',
       'GAS_G126': 'GasException', 'GAS_G2': 'GasException', 'GAS_GFB': 'GasException', 'GAS_G1': 'GasException',
       'DOS_N1': 'Safe_DenialOfService', 'DOS_N2': 'Safe_DenialOfService', 'DOS_N3': 'Safe_DenialOfService',
       'DOS_N4': 'Safe_DenialOfService'}
V2_PIDS = frozenset(k for k in CLS if not k.startswith('DOS_N'))
NEG_PIDS = frozenset(k for k in CLS if k.startswith('DOS_N'))
# ung vien regex cu: giu lam ung vien hang C (khong bao gio la nhan) khi RULES_DOS_V2
OLD_PIDS = frozenset({'DOS_001', 'DOS_002', 'DOS_003', 'DOS_005', 'DOS_006', 'GAS_001', 'GAS_002', 'GAS_005', 'GAS_006'})

_FUNC_RE = re.compile(r'\b(function\s+[A-Za-z_]\w*|function(?=\s*\()|constructor|fallback|receive|modifier\s+[A-Za-z_]\w*)\s*\(')
_CONTRACT_RE = re.compile(r'\b(contract|library|interface)\s+([A-Za-z_]\w*)[^{;]*\{')
_ADMIN_HEADER = re.compile(r'\bonly\w*|\bauth\w*\b|\bisOwner\b|\bownerOnly\b|\bisAdmin\w*|\brequiresAuth\b|\brestricted\b|'
                           r'\bisManager\b|\bisOperator\b|\bwhenOwner\b|\bownable\b|\bpermission\w*', re.I)
_SENDER_EQ = re.compile(r'msg\.sender\s*([!=]=)\s*([A-Za-z_][\w\.\[\]\(\)]*)|([A-Za-z_][\w\.\[\]\(\)]*)\s*([!=]=)\s*msg\.sender')
_ROLE_CHECK = re.compile(r'\b(?:require|assert|if)\s*\(\s*!?\s*(?:\w+\s*\.\s*)?\w*(?:admin|owner|auth|whitelist|operator|manager|'
                         r'minter|signer|governor|controller|allowed|approved|hasRole|isOwner|isAdmin)\w*\s*[\[\(]\s*[^;]*msg\.sender', re.I)
_KEYWORDS = {'require', 'assert', 'revert', 'if', 'for', 'while', 'return', 'emit', 'keccak256', 'sha3', 'sha256', 'uint',
             'uint256', 'address', 'payable', 'bytes32', 'int', 'bool', 'super', 'this', 'abi', 'new', 'delete', 'type'}
# chi so / truong long nhau 1 muc: a[b[i]].x
_IDX = r'(?:\s*\[(?:[^\[\]]|\[[^\]]*\])*\]|\s*\.\s*\w+)*'


def blank(code):
    """xoa chu thich va noi dung chuoi, GIU so dong va vi tri."""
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


def split_top(s, sep):
    out, depth, cur = [], 0, ''
    for ch in s:
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        if ch == sep and depth == 0:
            out.append(cur)
            cur = ''
        else:
            cur += ch
    out.append(cur)
    return out


def _params(header):
    """{ten: kieu} cua tham so ham."""
    if '(' not in header:
        return {}
    s = header.index('(')
    e = match_close(header, s, '(', ')')
    inner = header[s + 1:e if e > 0 else len(header)]
    out = {}
    for part in split_top(inner, ','):
        toks = [t for t in re.findall(r'[A-Za-z_][\w\.]*(?:\s*\[\s*\w*\s*\])*', part)
                if t not in ('memory', 'calldata', 'storage', 'payable', 'indexed')]
        if len(toks) >= 2:
            out[toks[-1]] = ' '.join(toks[:-1])
    return out


def _wb(name):
    return r'(?<![\w\.])' + re.escape(name) + r'(?!\w)'


def _tail(f):
    h = f['header']
    s = h.find('(')
    e = match_close(h, s, '(', ')') if s >= 0 else -1
    return h[e + 1:] if e > 0 else ''


class Ctx(object):
    def __init__(self, src):
        self.src = src or ''
        self.text = blank(self.src)
        self.lines = self.text.split('\n')
        self.contracts = []
        for m in _CONTRACT_RE.finditer(self.text):
            s = m.end() - 1
            e = match_close(self.text, s)
            self.contracts.append((m.group(1), m.group(2), s, e if e > 0 else len(self.text)))
        self.funcs = self._functions()
        self.arrays, self.mapping_arrays, self.uints, self.constants, self.addr_vars, self.state_vars = self._state()
        self._memo = {}
        self.auth_mods = {f['name'] for f in self.funcs if f['kind'] == 'modifier' and self._sender_checked(f['body'])}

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
                continue
            e = match_close(self.text, j)
            if e < 0:
                continue
            kw = m.group(1).split()
            kind = kw[0]
            name = kw[1] if len(kw) > 1 else ('' if kind == 'function' else kind)
            header = self.text[m.start():j]
            cname = ''
            for ck, cn, cs, ce in self.contracts:
                if cs <= m.start() <= ce:
                    cname = cn
            out.append(dict(name=name, kind=kind, header=header, start=m.start(), body_start=j, end=e,
                            line0=self.text.count('\n', 0, m.start()), body=self.text[j:e + 1],
                            params=_params(header), contract=cname))
        return out

    def _state(self):
        """bien trang thai o cap contract (ngoai than ham)."""
        t = list(self.text)
        for f in self.funcs:
            for k in range(f['body_start'] + 1, f['end']):
                if t[k] != '\n':
                    t[k] = ' '
        flat = ''.join(t)
        arrays, marr, uints, consts, addrs, svars = set(), set(), set(), set(), set(), set()
        # truong struct: mang / dia chi trong struct coi la storage
        for m in re.finditer(r'\bstruct\s+\w+\s*\{([^}]*)\}', flat):
            for d in m.group(1).split(';'):
                a = re.search(r'\[\s*\]\s+([A-Za-z_]\w*)\s*$', d.strip())
                if a:
                    arrays.add(a.group(1))
                a = re.search(r'\baddress(?:\s+payable)?\s+([A-Za-z_]\w*)\s*$', d.strip())
                if a:
                    addrs.add(a.group(1))
        flat = re.sub(r'\bstruct\s+\w+\s*\{[^}]*\}', lambda m: re.sub(r'[^\n]', ' ', m.group()[:-1]) + ';', flat)
        for stmt in re.split(r'[;{}]', flat):
            s = ' '.join(stmt.split())
            if not s or re.match(r'(?:function|modifier|event|struct|enum|using|constructor|import|pragma|contract|library|'
                                 r'interface|error|return|emit)\b', s):
                continue
            s0 = re.split(r'(?<![=!<>])=(?![>=])', s)[0]
            m = re.match(r'(mapping\s*\(.*\)|[A-Za-z_][\w\.]*(?:\s*\[\s*\w*\s*\])*)\s+(?:(?:public|private|internal|constant|'
                         r'immutable|payable|override)\s+)*([A-Za-z_]\w*)\s*$', s0.strip())
            if not m:
                continue
            typ, name = m.group(1), m.group(2)
            svars.add(name)
            if re.search(r'\b(?:constant|immutable)\b', s0):
                consts.add(name)
                continue
            if typ.startswith('mapping'):
                if re.search(r'=>\s*[\w\.]+(?:\s*\[\s*\w*\s*\])*\s*\[\s*\]\s*\)+\s*$', typ):
                    marr.add(name)
                continue
            if re.search(r'\[\s*\]\s*$', typ):
                arrays.add(name)
            elif re.match(r'u?int\d*$', typ):
                uints.add(name)
            elif re.match(r'address(?:\s+payable)?$', typ):
                addrs.add(name)
        return arrays, marr, uints, consts, addrs, svars

    @staticmethod
    def _sender_checked(body):
        """kiem tra nguoi goi THAT (msg.sender == X, X khong phai tx.origin / 0) hoac vai tro theo msg.sender."""
        for m in _SENDER_EQ.finditer(body):
            other = (m.group(2) or m.group(3) or '').replace(' ', '')
            while other.endswith(')') and other.count(')') > other.count('('):
                other = other[:-1]
            while other.startswith('(') and other.count('(') > other.count(')'):
                other = other[1:]
            if re.match(r'(?:tx\.origin|address\(0\)|0x0*|0)$', other):
                continue
            return True
        return bool(_ROLE_CHECK.search(body))

    def is_ctor(self, f):
        if f['kind'] == 'constructor':
            return True
        return f['kind'] == 'function' and any(f['name'] == cn for _, cn, _, _ in self.contracts)

    def protected(self, f):
        tail = _tail(f)
        mods = set(re.findall(r'\b([A-Za-z_]\w*)\b', tail))
        if mods & self.auth_mods or _ADMIN_HEADER.search(tail):
            return True
        return self._sender_checked(f['body'])

    def visibility_external(self, f):
        if f['kind'] in ('modifier', 'constructor') or self.is_ctor(f):
            return False
        if f['kind'] in ('fallback', 'receive') or (f['kind'] == 'function' and not f['name']):
            return True
        return not re.search(r'\b(?:internal|private)\b', _tail(f))

    def view(self, f):
        return bool(re.search(r'\b(?:view|pure|constant)\b', _tail(f)))

    def func_at_pos(self, pos):
        best = None
        for f in self.funcs:
            if f['start'] <= pos <= f['end'] and (best is None or f['start'] > best['start']):
                best = f
        return best

    def reachable_open(self, f, depth=0):
        k = ('ro', f['start'], depth)
        if k not in self._memo:
            self._memo[k] = self._reachable_open(f, depth)
        return self._memo[k]

    def reachable_any(self, f, depth=0):
        k = ('ra', f['start'], depth)
        if k not in self._memo:
            self._memo[k] = self._reachable_any(f, depth)
        return self._memo[k]

    def _reachable_open(self, f, depth=0):
        """ham f co the bi goi boi nguoi dung BAT KY (public khong quyen, hoac internal duoc ham do goi)."""
        if self.is_ctor(f) or f['kind'] == 'modifier':
            return False
        if self.visibility_external(f):
            return not self.protected(f)
        if depth >= 2 or not f['name'] or self.protected(f):
            return False
        for g in self.funcs:
            if g is f or g['kind'] == 'modifier':
                continue
            if re.search(r'(?<![\w\.])' + re.escape(f['name']) + r'\s*\(', g['body']) and self.reachable_open(g, depth + 1):
                return True
        return False

    def _reachable_any(self, f, depth=0):
        """ham f co duoc goi tu ben ngoai (ke ca ham co quyen) - chuc nang ton tai."""
        if self.is_ctor(f) or f['kind'] == 'modifier':
            return False
        if self.visibility_external(f):
            return True
        if depth >= 2 or not f['name']:
            return False
        for g in self.funcs:
            if g is f or g['kind'] == 'modifier':
                continue
            if re.search(r'(?<![\w\.])' + re.escape(f['name']) + r'\s*\(', g['body']) and self.reachable_any(g, depth + 1):
                return True
        return False


def _cap_bounded(ctx, f, arr):
    """ham push co tran (SWC-128 khac phuc: gioi han kich thuoc): so sanh arr.length voi hang so, bien constant hoac
    bien trang thai (do admin dat) - khong tinh tran la tham so (nguoi goi tu chon)."""
    b = f['body']
    vals = [m.group(2) for m in re.finditer(_wb(arr) + r'\s*\.\s*length\s*(<=?|>=?)\s*([A-Za-z_][\w\.]*|\d+)', b)]
    vals += [m.group(1) for m in re.finditer(r'([A-Za-z_][\w\.]*|\d+)\s*(>=?|<=?)\s*' + _wb(arr) + r'\s*\.\s*length', b)]
    for val in vals:
        root = val.split('.')[0]
        if val.isdigit() or root in ctx.constants or root in ctx.state_vars or re.match(r'[A-Z_][A-Z0-9_]+$', val):
            return True
    return False


def growable(ctx, name, counter=False):
    k = ('gr', name, counter)
    if k not in ctx._memo:
        ctx._memo[k] = _growable(ctx, name, counter)
    return ctx._memo[k]


def _growable(ctx, name, counter=False):
    """(True, [(dong 0-based push, ham push)], self_only) neu nguoi dung BAT KY tang duoc mang / bien dem 'name'.
    self_only=True neu moi cho push vao mapping-mang deu dung khoa msg.sender (chi tu lam phinh mang cua minh)."""
    sites, self_only = [], True
    if counter:
        pat = r'(?:' + _wb(name) + r'\s*(?:\+\+|\+=)|\+\+\s*' + _wb(name) + r'|' + _wb(name) + r'\s*=\s*' + _wb(name) + r'\s*\+)'
    else:
        pat = _wb(name) + r'((?:\s*\[[^\]]*\])*)\s*\.\s*(?:push\s*\(|length\s*(?:\+\+|\+=))|' + _wb(name) + r'\s*\[\s*' + \
            _wb(name) + r'\s*\.\s*length\s*\+\+'
    for m in re.finditer(pat, ctx.text):
        f = ctx.func_at_pos(m.start())
        if f is None or ctx.is_ctor(f) or ctx.view(f):
            continue
        if not ctx.reachable_open(f):
            continue
        if not counter and _cap_bounded(ctx, f, name):
            continue
        key = (m.group(1) or '') if (not counter and m.lastindex) else ''
        if not re.search(r'\[\s*(?:msg\.sender|_msgSender\(\))\s*\]', key or ''):
            self_only = False
        sites.append((ctx.text.count('\n', 0, m.start()), f))
    return bool(sites), sites, (self_only if sites else False)


_REVERT_CALL = [
    re.compile(r'([A-Za-z_][\w\.\[\]\(\)]*?)\s*\.\s*transfer\s*\(\s*([^,()]*(?:\([^()]*\)[^,()]*)*)\)'),          # 1 doi so = ETH
    re.compile(r'\b(?:require|assert)\s*\(\s*([A-Za-z_][\w\.\[\]\(\)]*?)\s*\.\s*(?:send|call)\b'),
    re.compile(r'\bif\s*\(\s*!\s*([A-Za-z_][\w\.\[\]\(\)]*?)\s*\.\s*(?:send|call)\b[^;{]*\)\s*\{?\s*(?:throw|revert)'),
]
_TYPED_CALL = re.compile(r'\b[A-Z]\w*\s*\(\s*([A-Za-z_][\w\.\[\]]*)\s*\)\s*\.\s*([a-zA-Z_]\w*)\s*\(')


def _norm_rcv(r):
    r = re.sub(r'\s+', '', r)
    r = re.sub(r'^(?:address|payable)\((.*)\)$', r'\1', r)
    r = re.sub(r'^(?:address|payable)\((.*)\)$', r'\1', r)
    return r


def _revert_calls(seg):
    """[(offset, nguoi nhan)] loi goi ma that bai thi revert ca giao dich."""
    out = []
    for k, pat in enumerate(_REVERT_CALL):
        for m in pat.finditer(seg):
            if k == 0 and ',' in (m.group(2) or ''):
                continue
            out.append((m.start(), _norm_rcv(m.group(1))))
    # (bool ok, ) = x.call{..}(..); require(ok)
    for m in re.finditer(r'\(\s*bool\s+(\w+)\s*,?[^)]*\)\s*=\s*([A-Za-z_][\w\.\[\]\(\)]*?)\s*\.\s*call\b', seg):
        if re.search(r'\b(?:require|assert)\s*\(\s*' + re.escape(m.group(1)) + r'\b|if\s*\(\s*!\s*' + re.escape(m.group(1)) + r'\b[^;]*(?:revert|throw)', seg[m.end():]):
            out.append((m.start(), _norm_rcv(m.group(2))))
    for m in _TYPED_CALL.finditer(seg):
        out.append((m.start(), _norm_rcv(m.group(1))))
    return out


def _loops(ctx, f):
    """[dict(pos=header tuyet doi, kind, init, cond, bs, be, body)]"""
    out = []
    b0 = f['body_start']
    body = f['body']
    for m in re.finditer(r'\b(for|while)\s*\(', body):
        p = m.end() - 1
        pe = match_close(body, p, '(', ')')
        if pe < 0:
            continue
        hdr = body[p + 1:pe]
        j = pe + 1
        while j < len(body) and body[j].isspace():
            j += 1
        if j < len(body) and body[j] == '{':
            be = match_close(body, j)
        else:
            be = body.find(';', j)
        if be < 0:
            continue
        if m.group(1) == 'for':
            parts = split_top(hdr, ';')
            if len(parts) < 3:
                continue
            init, cond = parts[0], parts[1]
        else:
            init, cond = '', hdr
            if body[j:j + 1] == ';':
                continue                         # do { } while(..);
        out.append(dict(pos=b0 + m.start(), kind=m.group(1), init=init, cond=cond, bs=b0 + j, be=b0 + be,
                        body=body[j:be + 1]))
    return out


def _locals(f):
    body = f['body']
    mem = set(re.findall(r'\[\s*\w*\s*\]\s+(?:memory|calldata)\s+([A-Za-z_]\w*)', body))
    sto = dict(re.findall(r'\b[A-Za-z_][\w\.]*(?:\s*\[\s*\w*\s*\])*\s+storage\s+([A-Za-z_]\w*)\s*=\s*([^;]+);', body))
    decl = set(re.findall(r'\b(?:u?int\d*|bool|address(?:\s+payable)?|bytes\d*|string|var|[A-Z]\w*)(?:\s*\[\s*\w*\s*\])*\s+'
                          r'(?:memory\s+|storage\s+|calldata\s+)?([A-Za-z_]\w*)\s*(?=[=;,)])', body))
    return mem, sto, decl


def _bound(ctx, f, lp):
    """phan loai can vong lap -> (loai, ten, khoa) ; loai in CONST, PARAM, MEMORY, STORAGE, COUNTER, UNKNOWN."""
    params = f['params']
    mem, sto, decl = _locals(f)
    body = f['body']
    cond = lp['cond']
    conj = [c.strip() for c in re.split(r'&&', cond) if c.strip()]
    pre = ctx.text[f['body_start']:lp['pos']]
    alias = {}
    for v, rhs in re.findall(r'\b([A-Za-z_]\w*)\s*=\s*([^;=][^;]*);', pre + ';' + lp['init']):
        alias[v] = rhs.strip()
    kinds = []
    for c in conj:
        m = re.match(r'^\(?\s*([A-Za-z_]\w*)\s*(<=?)\s*(.+?)\s*\)?$', c) or None
        rhs = None
        if m:
            rhs = m.group(3)
        else:
            m2 = re.match(r'^\(?\s*(.+?)\s*(>=?)\s*([A-Za-z_]\w*)\s*\)?$', c)
            if m2 and re.match(r'^[A-Za-z_]\w*$', m2.group(3)) and not re.match(r'^\d+$', m2.group(3)):
                if re.match(r'^\d+$', m2.group(1).strip()) is None and m2.group(3) not in params:
                    rhs = m2.group(1)
                    if re.match(r'^[A-Za-z_]\w*$', m2.group(1).strip()) and m2.group(1).strip() in alias.keys() | {'i', 'j', 'k'}:
                        rhs = None
            m3 = re.match(r'^\(?\s*([A-Za-z_]\w*)\s*>=?\s*(\d+)\s*\)?$', c)
            if m3:
                ini = re.search(_wb(m3.group(1)) + r'\s*=\s*([^;,]+)', lp['init']) or \
                    re.search(_wb(m3.group(1)) + r'\s*=\s*([^;,]+)', pre)
                rhs = ini.group(1) if ini else None
                if rhs:
                    rhs = re.sub(r'\s*-\s*1\s*$', '', rhs)
        if rhs is None:
            continue
        rhs = rhs.strip()
        for _ in range(2):
            a = re.match(r'^([A-Za-z_]\w*)$', rhs)
            if a and a.group(1) in alias and a.group(1) not in ctx.state_vars:
                av = alias[a.group(1)]
                nass = len(re.findall(_wb(a.group(1)) + r'\s*(?:[+\-*/]?=(?!=)|\+\+|--)|(?:\+\+|--)\s*' + _wb(a.group(1)), body))
                if '.length' in av or (re.match(r'^\d+$', av.strip()) and nass <= 1):
                    rhs = av
        rhs = re.sub(r'\s+', '', rhs)
        rhs = re.sub(r'(?:[+\-]\d+)$', '', rhs)
        if re.match(r'^\d+$', rhs) or rhs in ctx.constants or re.match(r'^[A-Z_][A-Z0-9_]*$', rhs):
            kinds.append(('CONST', rhs, ''))
            continue
        lm = re.match(r'^([A-Za-z_][\w\.\[\]\(\)]*?)\.length$', rhs)
        if lm:
            path = lm.group(1)
            root = re.split(r'[\.\[]', path)[0]
            last = re.findall(r'([A-Za-z_]\w*)(?:\[[^\]]*\])*$', path)
            last = last[0] if last else root
            if root in params:
                kinds.append(('PARAM', root, ''))
            elif root in mem or (root in decl and root not in sto and root not in ctx.state_vars):
                kinds.append(('MEMORY', root, ''))
            else:
                if root in sto:
                    tgt = re.split(r'[\.\[]', re.sub(r'\s+', '', sto[root]))[0]
                    name = last if last != root else tgt
                    key = re.findall(r'\[([^\]]*)\]', re.sub(r'\s+', '', sto[root]))
                else:
                    name = last
                    key = re.findall(r'\[([^\]]*)\]', path)
                if name in ctx.arrays or name in ctx.mapping_arrays or root in ctx.state_vars or root in sto:
                    kinds.append(('STORAGE', name, key[0] if key else ''))
                else:
                    kinds.append(('UNKNOWN', name, ''))
            continue
        a = re.match(r'^([A-Za-z_]\w*)$', rhs)
        if a:
            v = a.group(1)
            if v in params:
                kinds.append(('PARAM', v, ''))
            elif v in ctx.uints:
                kinds.append(('COUNTER', v, ''))
            else:
                kinds.append(('UNKNOWN', v, ''))
            continue
        if any(p in re.findall(r'[A-Za-z_]\w*', rhs) for p in params):
            kinds.append(('PARAM', rhs, ''))
            continue
        kinds.append(('UNKNOWN', rhs, ''))
    if any(k[0] == 'CONST' for k in kinds):
        return ('CONST',) + next(k for k in kinds if k[0] == 'CONST')[1:]
    if any(k[0] in ('PARAM', 'MEMORY') for k in kinds):
        return next(k for k in kinds if k[0] in ('PARAM', 'MEMORY'))
    if re.search(r'\bgasleft\s*\(|\bmsg\.gas\b', cond):
        return ('CONST', 'gasleft', '')
    for k in kinds:
        if k[0] in ('STORAGE', 'COUNTER'):
            return k
    return kinds[0] if kinds else ('UNKNOWN', '', '')


def _state_changing(ctx, f, seg):
    if re.search(r'\.\s*(?:transfer|send|call|push|pop|delegatecall)\s*[\(\{\.]|\bdelete\b|\bselfdestruct\b|\bemit\b', seg) or \
            _TYPED_CALL.search(seg):
        return True
    mem, sto, decl = _locals(f)
    for m in re.finditer(r'(?<![\w\.])([A-Za-z_]\w*)(' + _IDX + r')\s*(?:[+\-*/%|&^]?=(?!=)|\+\+|--)', seg):
        v = m.group(1)
        if v in ctx.state_vars or v in sto:
            return True
    for m in re.finditer(r'(?<![\w\.])([a-zA-Z_]\w*)\s*\(', seg):
        n = m.group(1)
        if n in _KEYWORDS:
            continue
        for g in ctx.funcs:
            if g['name'] == n and g['kind'] == 'function' and not ctx.view(g) and g is not f:
                return True
    return False


def _costly_body(ctx, f, seg):
    if re.search(r'\.\s*(?:transfer|send|call|delegatecall)\s*[\(\{\.]', seg) or _TYPED_CALL.search(seg):
        return True
    mem, sto, decl = _locals(f)
    for m in re.finditer(r'(?<![\w\.])([A-Za-z_]\w*)(' + _IDX + r')\s*(?:[+\-*/%|&^]?=(?!=)|\+\+|--)', seg):
        if m.group(1) in ctx.state_vars or m.group(1) in sto:
            return True
    return bool(re.search(r'\.\s*(?:push|pop)\s*\(|\bdelete\b', seg))


def _addr_writers(ctx, name):
    k = ('aw', name)
    if k not in ctx._memo:
        ctx._memo[k] = _addr_writers0(ctx, name)
    return ctx._memo[k]


def _addr_writers0(ctx, name):
    """dong (0-based) ghi bien dia chi 'name' = msg.sender trong ham ma nguoi dung bat ky goi duoc."""
    out = []
    pat = r'(?:' + _wb(name) + r'|\.\s*' + re.escape(name) + r')\s*=(?!=)\s*(?:payable\s*\(\s*|address\s*\(\s*)*(?:msg\.sender|_msgSender\(\))'
    for m in re.finditer(pat, ctx.text):
        f = ctx.func_at_pos(m.start())
        if f is None or ctx.is_ctor(f) or not ctx.reachable_open(f):
            continue
        if re.search(r'\b(?:address|var)(?:\s+payable)?\s*$', ctx.text[max(0, m.start() - 30):m.start()]):
            continue                                 # khai bao bien cuc bo 'address addr = msg.sender'
        out.append(ctx.text.count('\n', 0, m.start()))
    return out


def _v10_user_set(ctx, name):
    """(RULES_V10) True when storage `name` (or an element of it) is assigned, in a function any caller can reach, from msg.sender or from
    a local that holds msg.sender (`newOwner = msg.sender; owners[id] = newOwner`)."""
    k = ('v10us', name)
    if k in ctx._memo:
        return ctx._memo[k]
    res = False
    for m in re.finditer(r'(?:' + _wb(name) + r'|\.\s*' + re.escape(name) + r')\s*(?:\[[^\]]*\]\s*)*=(?!=)\s*([^;]+);', ctx.text):
        f = ctx.func_at_pos(m.start())
        if f is None or ctx.is_ctor(f) or not ctx.reachable_open(f) or ctx.protected(f):
            continue
        rhs = m.group(1)
        if re.search(r'msg\.sender|_msgSender', rhs):
            res = True; break
        body = f['body']
        locs = {v for v, r in re.findall(r'\b([A-Za-z_]\w*)\s*=\s*([^;=][^;]*);', body) if re.search(r'msg\.sender|_msgSender', r)}
        if re.sub(r'^(?:payable|address)\s*\(\s*|\s*\)$', '', rhs.strip()) in locs:
            res = True; break
    ctx._memo[k] = res
    return res


def _header_lines(ctx, f):
    hl = ctx.text.count('\n', 0, f['body_start'])
    return list(range(f['line0'], hl + 1))


def detect_file(src, ctx=None):
    ctx = ctx or Ctx(src)
    hits = []

    def add(pid, pos, f, crit=(), meta=''):
        l0 = ctx.text.count('\n', 0, pos)
        hits.append(dict(pid=pid, line0=l0, func_line0=f['line0'], func=f['name'], crit0=sorted(set(crit)), meta=meta))

    for f in ctx.funcs:
        if f['kind'] == 'modifier' or ctx.is_ctor(f):
            continue
        view = ctx.view(f)
        live = ctx.reachable_any(f)
        loops = _loops(ctx, f)
        loop_spans = [(lp['pos'], lp['be']) for lp in loops]
        # ---------- vong lap
        for lp in loops:
            kind, name, key = _bound(ctx, f, lp)
            seg = lp['body']
            if view:
                add('DOS_N4', lp['pos'], f, meta=kind)
                continue
            if kind == 'CONST':
                add('DOS_N2', lp['pos'], f, meta=name)
            elif kind in ('PARAM', 'MEMORY'):
                add('DOS_N3', lp['pos'], f, meta=name)
            d2 = False
            if kind in ('STORAGE', 'COUNTER') and live:
                ok, sites, self_only = growable(ctx, name, counter=(kind == 'COUNTER'))
                if ok and self_only and re.search(r'msg\.sender|_msgSender', key or ''):
                    ok = False                       # chi lam phinh mang cua chinh minh
                fseg = ctx.text[f['body_start']:f['end']]
                if ok and _state_changing(ctx, f, fseg):
                    d2 = True
                    crit = []
                    for l0, g in sites[:2]:
                        crit += _header_lines(ctx, g)[:3] + [l0]
                    add('DOS_D2', lp['pos'], f, crit, meta=name)
            # D1: loi goi that-bai-thi-revert trong than, nguoi nhan theo chi so vong lap
            cm = re.match(r'\s*\(?\s*([A-Za-z_]\w*)\s*[<>!]', lp['cond'])
            idx = re.findall(r'([A-Za-z_]\w*)\s*(?:\+\+|--|\+=|-=)|(?:\+\+|--)\s*([A-Za-z_]\w*)', ctx.text[lp['pos']:lp['bs']])
            ivar = cm.group(1) if cm else (next((a or b) for a, b in idx) if idx else None)
            d1_found = False
            if ivar and live:
                lalias = {v: re.sub(r'\s+', '', r) for v, r in re.findall(r'\b([A-Za-z_]\w*)\s*=\s*([^;=][^;]*);', seg)}
                for off, rcv in _revert_calls(seg):
                    r = rcv
                    root = re.split(r'[\.\[]', r)[0]
                    if root in lalias:
                        r = lalias[root] + r[len(root):]
                    if not re.search(r'\[[^\]]*\b' + re.escape(ivar) + r'\b', r):
                        continue
                    if re.search(r'msg\.sender|tx\.origin', r):
                        continue
                    arrs = [a for a in re.findall(r'([A-Za-z_]\w*)\s*\[[^\]]*\b' + re.escape(ivar) + r'\b', r)]
                    arrs += [a for a in re.findall(r'\b([A-Za-z_]\w*)\s*\[\s*' + re.escape(ivar) + r'\s*\]', r)]
                    user = False
                    crit = []
                    for a in set(arrs) | ({name} if kind in ('STORAGE',) else set()):
                        if a in ctx.arrays or a in ctx.mapping_arrays:
                            ok, sites, so = growable(ctx, a)
                            if ok:
                                user = True
                                for l0, g in sites[:2]:
                                    crit += _header_lines(ctx, g)[:3] + [l0]
                    if not user:
                        # nguoi nhan la truong dia chi struct do msg.sender dat (players[i].addr)
                        fld = re.findall(r'\.\s*([A-Za-z_]\w*)$', r)
                        if fld and _addr_writers(ctx, fld[0]):
                            user = True
                            crit += _addr_writers(ctx, fld[0])[:2]
                    if user:
                        add('DOS_D1', lp['bs'] + off, f, crit, meta=rcv)
                        d1_found = True
                        break
                    # V11: SWC-113 also exists when a constructor/admin seeded
                    # storage recipient list is processed atomically. A single
                    # reverting recipient can block every other payment even if
                    # arbitrary users cannot grow the list.
                    if RULES_V11:
                        storage_arrays = {a for a in arrs if a in ctx.arrays or a in ctx.mapping_arrays}
                        single_iteration = bool(re.search(r'(?:<\s*2\b|<=\s*1\b)', lp['cond']))
                        if storage_arrays and not single_iteration:
                            add('DOS_D1_LOOP_REVERT', lp['bs'] + off, f, (), meta=rcv)
                            d1_found = True
                            break
            if not d2 and not d1_found and kind in ('STORAGE', 'COUNTER') and live and _costly_body(ctx, f, seg) and \
                    _state_changing(ctx, f, ctx.text[f['body_start']:f['end']]):
                add('GAS_G1', lp['pos'], f, meta=name)
        if view:
            continue
        body = f['body']
        b0 = f['body_start']
        # ---------- D3: King of Ether (ngoai vong lap)
        if live and not ctx.protected(f):
            for off, rcv in _revert_calls(body):
                pos = b0 + off
                if any(s <= pos <= e for s, e in loop_spans):
                    continue
                root = re.split(r'[\.\[]', rcv)[0]
                if root in ('msg', 'tx', 'this', '') or root in f['params'] or re.search(r'msg\.sender|tx\.origin', rcv):
                    continue
                mem, sto, decl = _locals(f)
                cand = None
                if rcv in ctx.addr_vars and rcv in ctx.state_vars:
                    cand = rcv
                elif root in sto and '.' in rcv:
                    cand = rcv.split('.')[-1]
                elif '.' in rcv and rcv.split('.')[-1] in ctx.addr_vars and root in ctx.state_vars:
                    cand = rcv.split('.')[-1]
                if not cand or re.match(r'(?i)_?(?:owner|admin|creator|dev|wallet|beneficiary|team|fee\w*)$', cand):
                    continue
                sder = {v for v, r in re.findall(r'\b([A-Za-z_]\w*)\s*=\s*([^;=][^;]*);', body) if re.search(r'msg\.sender|_msgSender', r)}
                keys = re.findall(r'\[\s*([^\]]*)\]', rcv)
                if any(re.search(r'msg\.sender|_msgSender', k) or k.strip() in sder for k in keys):
                    continue                         # nguoi nhan tra theo khoa cua chinh nguoi goi: chi tu chan minh
                w = _addr_writers(ctx, cand)
                if not w:
                    continue
                add('DOS_D3', pos, f, w[:2], meta=rcv)
        # ---------- (RULES_V10) push payment that must succeed, to a non-caller receiver (outside loops; loops are D1)
        if RULES_V10 and live and not view:
            sder = {v for v, r in re.findall(r'\b([A-Za-z_]\w*)\s*=\s*([^;=][^;]*);', body) if re.search(r'msg\.sender|_msgSender', r)}
            d3pos = {h['line0'] for h in hits if h['pid'] == 'DOS_D3' and h['func'] == f['name']}
            for off, rcv in _revert_calls(body):
                pos = b0 + off
                if any(s <= pos <= e for s, e in loop_spans) or ctx.text.count('\n', 0, pos) in d3pos:
                    continue
                root = re.split(r'[\.\[]', rcv)[0]
                keys = re.findall(r'\[\s*([^\]]*)\]', rcv)
                if root in ('msg', 'tx', 'this', '', 'super') or re.search(r'msg\.sender|_msgSender|tx\.origin', rcv) or \
                        root in sder or any(re.search(r'msg\.sender|_msgSender', k) or k.strip() in sder for k in keys):
                    continue                         # DOS_SELF: the caller can only block itself
                if root in f['params']:
                    continue                         # receiver chosen by the caller in this call
                name = rcv.split('.')[-1] if '.' in rcv else root
                al = re.search(r'\b' + re.escape(root) + r'\s*=(?!=)\s*(?:payable\s*\(\s*|address\s*\(\s*)*([A-Za-z_]\w*)', body) if '.' not in rcv else None
                if al and al.group(1) in ctx.state_vars:
                    name = al.group(1)               # local alias of storage: address old = ownerOf[id]; old.transfer(..)
                base = re.sub(r'\[.*$', '', name)
                if _v10_user_set(ctx, base):
                    pid = 'DOS_V10_PUSH_USER'        # checked first: ownerOf[id] set from msg.sender is user-set despite the name
                elif _V10_ADMIN_NAME.search(base) or ctx.protected(f):
                    pid = 'DOS_V10_PUSH_ADMIN'
                else:
                    pid = 'DOS_V10_PUSH_OTHER'
                add(pid, pos, f, meta=rcv)
            if _state_changing(ctx, f, body) and not ctx.protected(f):
                for m in _V10_TOKEN_XFER.finditer(body):
                    rcv = _norm_rcv(m.group(2)); root = re.split(r'[\.\[]', rcv)[0]
                    if re.search(r'msg\.sender|_msgSender|tx\.origin|address\s*\(\s*this\s*\)|\bthis\b', rcv) or root in sder or root in f['params']:
                        continue
                    if re.match(r'^\d', rcv):
                        continue
                    add('DOS_V10_TOKEN_RCV', b0 + m.start(), f, meta=rcv)
        # ---------- N1 pull payment
        for m in re.finditer(r'(?:msg\.sender|_msgSender\(\))\s*\)?\s*\.\s*(?:transfer|send|call)\b[^;]*', body):
            if re.search(r'\[\s*(?:msg\.sender|_msgSender\(\))\s*\]', body) and \
                    re.search(r'\[\s*(?:msg\.sender|_msgSender\(\))\s*\][^;]*(?:=\s*0\b|-=)', body):
                add('DOS_N1', b0 + m.start(), f)
                break
        # ---------- G126 relayer
        if live and not ctx.protected(f) and not re.search(r'\bgasleft\s*\(|\bmsg\.gas\b', body):
            bparams = [p for p, t in f['params'].items() if re.match(r'bytes(?!\d)', t.replace(' ', ''))]
            for m in re.finditer(r'\.\s*call\s*(?:\.\s*value\s*\([^)]*\)\s*|\.\s*gas\s*\([^)]*\)\s*|\{[^}]*\}\s*)*\(', body):
                p = m.end() - 1
                e = match_close(body, p, '(', ')')
                args = body[p + 1:e] if e > 0 else ''
                if not any(re.search(_wb(bp), args) for bp in bparams):
                    continue
                s = max(body.rfind(';', 0, m.start()), body.rfind('{', 0, m.start()), body.rfind('}', 0, m.start())) + 1
                prefix = body[s:m.start()]
                checked = bool(re.search(r'\b(?:require|assert)\s*\(|\bif\s*\(\s*!', prefix))
                vm = re.search(r'\(\s*bool\s+(\w+)|\bbool\s+(\w+)\s*=', prefix)
                if vm:
                    v = vm.group(1) or vm.group(2)
                    if re.search(r'\b(?:require|assert)\s*\(\s*' + v + r'\b|if\s*\(\s*!\s*' + v + r'\b[^;]*(?:revert|throw)', body[m.end():]):
                        checked = True
                if checked:
                    continue
                if not _state_changing(ctx, f, body.replace(body[s:e + 1] if e > 0 else '', '')):
                    continue
                add('GAS_G126', b0 + m.start(), f, meta=','.join(bparams))
                break
        # ---------- G2 gas co dinh
        for m in re.finditer(r'\.\s*gas\s*\(\s*(\d+|[A-Z_][A-Z0-9_]*)\s*\)|\.\s*call\s*\{[^}]*\bgas\s*:\s*(\d+|[A-Z_][A-Z0-9_]*)', body):
            add('GAS_G2', b0 + m.start(), f, meta=m.group(1) or m.group(2))
        # ---------- GFB fallback can > 2300 gas
        is_fb = f['kind'] in ('fallback', 'receive') or (f['kind'] == 'function' and not f['name'])
        if is_fb and re.search(r'\bpayable\b', _tail(f)):
            inner = body[1:-1]
            if re.search(r'\S', inner) and _costly_body(ctx, f, inner) or _state_changing(ctx, f, re.sub(r'\bemit\b[^;]*;', '', inner)):
                add('GAS_GFB', f['start'], f)
    # khu trung (pid, dong)
    seen, out = set(), []
    for h in hits:
        k = (h['pid'], h['line0'])
        if k in seen:
            continue
        seen.add(k)
        out.append(h)
    return out


_CACHE = {}


def detect_function(func_source, file_source):
    """Cho analyzer: func_source la chuoi con cua file_source. rel = chi so dong trong func_source; crit1 = dong 1-based."""
    if not func_source or not file_source:
        return []
    if _CACHE.get('src') is not file_source:
        _CACHE.clear()
        try:
            res = detect_file(file_source)
        except Exception:
            res = []
        _CACHE.update(src=file_source, res=res)
    pos = file_source.find(func_source)
    if pos < 0:
        return []
    start0 = file_source.count('\n', 0, pos)
    end0 = start0 + func_source.count('\n')
    raw = file_source.split('\n')
    out = []
    for g in _CACHE['res']:
        if g['func_line0'] == start0 and start0 <= g['line0'] <= end0:
            d = dict(g)
            d['rel'] = g['line0'] - start0
            d['cls'] = CLS[g['pid']]
            d['tier'] = 'N' if g['pid'] in NEG_PIDS else TIER[g['pid']]
            d['code'] = raw[g['line0']].strip() if g['line0'] < len(raw) else ''
            d['crit1'] = [c + 1 for c in g['crit0']]
            out.append(d)
    return out
