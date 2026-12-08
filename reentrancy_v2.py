#!/usr/bin/env python3
"""
reentrancy_v2.py  (RULES_REEN_V2=1)  -- Reentrancy (SWC-107 / OWASP SC08:2026) theo AST
================================================================================
Thay cho REEN_010/013/014/015 + bo loc ten `only|lock` khi bat co RULES_REEN_V2=1.
Chay tren AST cua solc (ca 2 dang: legacy 'attributes/children' cua solc 0.4.x va
compact 'nodeType' cua solc >= 0.5), KHONG dung regex tren van ban.

Dinh nghia van hanh (xem CLASS_REENTRANCY.md):
  Mot LOI GOI RA NGOAI c (trao quyen dieu khien cho callee, > 2300 gas) la diem
  reentrancy khi, tren mot duong thuc thi ma c THANH CONG, SAU c co GHI bien trang
  thai W (truc tiep, qua con tro storage, trong ham noi bo duoc goi, hoac trong phan
  sau `_` cua modifier) va ham khong co khoa chong goi lai (xac dinh bang THAN
  modifier / mau check-then-set, khong bang ten).
  Phan loai:
    R1 (REEN_021, tier B) : W duoc DOC truoc c trong cung ham (dieu kien, so tien...)
                            -> giong Slither reentrancy-eth.
    R2 (REEN_022, tier B) : W khong doc truoc c, nhung duoc doc trong DIEU KIEN/SO TIEN
                            cua mot ham public/external khac (khong view, khong owner-only,
                            khong cung khoa) -> cross-function.
    R3 (REEN_023, tier B) : c la hook token (ERC721 _safeMint/safeTransferFrom,
                            ERC1155, ERC777 tokensReceived) + dieu kien R1 hoac R2.
    REEN_024 (tier C)     : ung vien (khong la nhan duong): callee tin cay (hang, this,
                            bien chi admin dat), ham owner-only (R1 khong the: callee
                            khong phai owner), hoac chi "ghi sau call" ma W khong duoc doc
                            o dau (benign).
    R4 read-only           : NGOAI TAM (can thong tin lien contract).
    R5 transfer/send       : KHONG la reentrancy (2300 gas, khong SSTORE duoc - EIP-2200
                            sentry). Khong sinh anchor duong (SAFE_REEN la mau am).
API: ReentrancyV2(ast_root, source_code).detect(func_node) -> list of dict
     {line (1-based, tuyet doi), pid, tier, subtype, crit_lines, target, why}
================================================================================
"""
import re

HOOK_NAMES = {'_safeMint', 'safeMint', '_safeTransfer', 'onERC721Received', 'onERC1155Received',
              'onERC1155BatchReceived', 'tokensReceived', '_checkOnERC721Received', '_doSafeTransferAcceptanceCheck',
              '_callTokensReceived'}
HOOK_TYPED = {'safeTransferFrom', 'safeBatchTransferFrom'}   # chi khi kieu la ERC721/ERC1155
LOCK_NAME_RE = re.compile(r'nonReentrant|noReentran|reentran|mutex|^lock|locked|lockTheSwap', re.I)
OWNER_NAME_RE = re.compile(r'^only(?!When|After|Before|During|While|If|Payload|Human|Valid|Active|Open|Running|InState|State|Stage)', re.I)
_SKIP_KEYS = {'typeDescriptions', 'documentation', 'nameLocation'}
# RULES_REEN_V2_BTIER: 'direct' (mac dinh) = tier B chi cho loi goi .call TRUC TIEP trong ham (R1/R2);
# 'all' = moi R1/R2/R3 (ban do lan 2). Xem CLASS_REENTRANCY.md muc 'mau mu'.
import os as _os
# (2026-11-13) mau mu MOI (37 muc, seed 4242): 'direct' P = 0,76 [0,60; 0,88] < nguong 0,75 o can duoi
# -> mac dinh 'none': Reentrancy V2 KHONG sinh tier B (moi anchor la ung vien C) trong vong nay.
B_TIER_MODE = _os.environ.get('RULES_REEN_V2_BTIER', 'none')
# (2026-12-07) RULES_V10=1 (pick_by_class/rules_v10/RULES_Reentrancy.md): (1) typed/hook calls to admin-set targets are NOT dropped
# (only constant/immutable/this are trusted, as in Wake), suffix _ADM; (2) pattern ids keep the subtype (REEN_V10_R1/R2/R3/BENIGN/CALLONLY)
# so each can be measured; (3) .call without a later state write is REEN_V10_CALLONLY (measured separately, not a label).
# Tiers are unchanged. Default off: with the flag off this module behaves exactly as before.
RULES_V10 = _os.environ.get('RULES_V10', '0') == '1'
# (2026-12-08) REEN_LOCK_ANCHOR=1: a lock modifier (nonReentrant, mutex, ...) no longer silences the WHOLE
# function. _detect_core used to `return []` on it, which emitted no anchor of any kind - measured on DAppSCAN
# that silence accounts for 16% of the dev-split Reentrancy misses and 12% of the hold-split ones
# (pick_by_class/rules_v11/RESULTS_tod_reentrancy_v11_2026-12-08.md section 1a). A lock on one function does
# not stop re-entry through a different unguarded function, so the finding is a CANDIDATE, not nothing: with
# the flag on, the function is analysed normally and every anchor it yields is forced to tier C, never a
# positive label. The mutex variable's own writes are still skipped, by the existing lockvars test in
# _classify. Default off: with the flag unset this module behaves exactly as before.
LOCK_ANCHOR = _os.environ.get('REEN_LOCK_ANCHOR', '0') == '1'
_V10_PID = {'R1': 'REEN_V10_R1', 'R2': 'REEN_V10_R2', 'R3': 'REEN_V10_R3', 'benign': 'REEN_V10_BENIGN'}
_V10_READONLY = re.compile(r'^(balanceOf|totalSupply|allowance|decimals|symbol|name|owner|getReserves|latestRoundData|latestAnswer|'
                           r'get[A-Z_]\w*|preview[A-Z]\w*|convertTo[A-Z]\w*|is[A-Z]\w*|has[A-Z]\w*|total[A-Z]\w*|max[A-Z]\w*|'
                           r'price\w*|quote\w*|calc\w*|estimate\w*|peek\w*|observe|slot0|token[01]?|asset|underlying|factory|WETH)$')
_V10_MUTATING = re.compile(r'(?i)transfer|send|mint|burn|deposit|withdraw|redeem|swap|exchange|execute|call|hook|claim|stake|borrow|'
                           r'repay|liquidat|flash|harvest|settle|notify|sync|skim|addLiquidity|removeLiquidity|join|exit|buy|sell|'
                           r'trade|bridge|lzReceive|onReceive|receive|fill|match|cancel|close|open|create|deploy|distribute|pay|'
                           r'release|refund|collect|rebalance|invest|divest|lock|unlock|bond|vote|delegate$|update|process|handle')


# ----------------------------------------------------------------------------- AST chung
def is_legacy(n):
    return isinstance(n, dict) and 'nodeType' not in n and ('attributes' in n or 'children' in n)


def typ(n):
    if not isinstance(n, dict):
        return None
    return n.get('nodeType') or (n.get('name') if is_legacy(n) else None)


def attr(n, k, default=None):
    if is_legacy(n):
        return (n.get('attributes') or {}).get(k, default)
    return n.get(k, default)


def src(n):
    try:
        a = (n.get('src') or '').split(':')
        return int(a[0]), int(a[1])
    except Exception:
        return -1, 0


def kids(n):
    if not isinstance(n, dict):
        return []
    if is_legacy(n):
        return [c for c in (n.get('children') or []) if isinstance(c, dict)]
    out = []
    for k, v in n.items():
        if k in _SKIP_KEYS:
            continue
        if isinstance(v, dict) and 'nodeType' in v:
            out.append(v)
        elif isinstance(v, list):
            out.extend(x for x in v if isinstance(x, dict) and 'nodeType' in x)
    out.sort(key=lambda x: src(x)[0])
    return out


def walk(n):
    st = [n]
    while st:
        x = st.pop()
        yield x
        st.extend(reversed(kids(x)))


def name_of(n):
    t = typ(n)
    if t == 'Identifier':
        return attr(n, 'value') if is_legacy(n) else n.get('name')
    if t == 'MemberAccess':
        return attr(n, 'member_name') if is_legacy(n) else n.get('memberName')
    return attr(n, 'name')


def type_str(n):
    if is_legacy(n):
        return (n.get('attributes') or {}).get('type') or ''
    return ((n.get('typeDescriptions') or {}).get('typeString')) or ''


def ref(n):
    return attr(n, 'referencedDeclaration')


def nid(n):
    return n.get('id') if isinstance(n, dict) else None


def callee_of(call):
    if not is_legacy(call):
        return call.get('expression')
    k = kids(call)
    return k[0] if k else None


def args_of(call):
    if not is_legacy(call):
        return [a for a in (call.get('arguments') or []) if isinstance(a, dict)]
    return kids(call)[1:]


def base_of(ma):
    if not is_legacy(ma):
        return ma.get('expression')
    k = kids(ma)
    return k[0] if k else None


def func_body(fn):
    if not is_legacy(fn):
        return fn.get('body')
    for c in kids(fn):
        if typ(c) == 'Block':
            return c
    return None


def func_modifiers(fn):
    if not is_legacy(fn):
        return [m for m in (fn.get('modifiers') or []) if isinstance(m, dict)]
    return [c for c in kids(fn) if typ(c) == 'ModifierInvocation']


def func_params(fn):
    if not is_legacy(fn):
        pl = fn.get('parameters') or {}
        return [p for p in (pl.get('parameters') or []) if isinstance(p, dict)]
    for c in kids(fn):
        if typ(c) == 'ParameterList':
            return [p for p in kids(c) if typ(p) == 'VariableDeclaration']
    return []


def is_constructor(fn, contract_name):
    if attr(fn, 'kind') == 'constructor' or attr(fn, 'isConstructor'):
        return True
    return bool(contract_name) and attr(fn, 'name') == contract_name


def is_view(fn):
    sm = attr(fn, 'stateMutability')
    return sm in ('view', 'pure') or bool(attr(fn, 'constant'))


def stmt_list(block):
    if block is None:
        return []
    if typ(block) in ('Block', 'UncheckedBlock'):
        if is_legacy(block):
            return kids(block)
        return [s for s in (block.get('statements') or []) if isinstance(s, dict)]
    return [block]


def if_parts(n):
    if not is_legacy(n):
        return n.get('condition'), n.get('trueBody'), n.get('falseBody')
    k = kids(n)
    return (k[0] if k else None), (k[1] if len(k) > 1 else None), (k[2] if len(k) > 2 else None)


# ----------------------------------------------------------------------------- phan tich
class _Call:
    __slots__ = ('node', 'kind', 'target', 'trusted', 'line', 'reads_before', 'via', 'gas_limited', 'okvar', 'tgt')

    def __init__(self, node, kind, target, trusted, line, tgt=None):
        self.node, self.kind, self.target, self.trusted, self.line = node, kind, target, trusted, line
        self.reads_before, self.via, self.gas_limited, self.okvar, self.tgt = set(), None, False, None, tgt


class ReentrancyV2:
    def __init__(self, ast_root, source_code):
        if RULES_V10:                              # parse-only AST: resolve names on a copy (ast_resolve_v10.py); detect() maps fn by id
            import ast_resolve_v10
            ast_root = ast_resolve_v10.resolve(ast_root)
        self.root = ast_root
        self.src_bytes = (source_code or '').encode('utf-8')
        self.byid, self.parent = {}, {}
        self.contracts = []
        for n in walk(ast_root):
            i = nid(n)
            if i is not None:
                self.byid[i] = n
            for c in kids(n):
                self.parent[id(c)] = n
            if typ(n) == 'ContractDefinition':
                self.contracts.append(n)
        self._summ = {}
        self._mod_info = {}
        self._var_setters = None

    # -- tien ich
    def line(self, n):
        s, _ = src(n)
        return self.src_bytes.count(b'\n', 0, s) + 1 if s >= 0 else 0

    def end_line(self, n):
        s, l = src(n)
        return self.src_bytes.count(b'\n', 0, s + l) + 1 if s >= 0 else 0

    def contract_of(self, n):
        p = self.parent.get(id(n))
        while p is not None and typ(p) != 'ContractDefinition':
            p = self.parent.get(id(p))
        return p

    def linearized(self, contract):
        ids = attr(contract, 'linearizedBaseContracts') or [nid(contract)]
        return [self.byid[i] for i in ids if i in self.byid]

    def members(self, contract):
        out = []
        for c in self.linearized(contract):
            out.extend(m for m in (kids(c) if is_legacy(c) else (c.get('nodes') or [])) if isinstance(m, dict))
        return out

    def decl(self, n):
        r = ref(n)
        return self.byid.get(r) if isinstance(r, int) else None

    def is_state_var(self, d):
        return d is not None and typ(d) == 'VariableDeclaration' and bool(attr(d, 'stateVariable'))

    def is_constant_var(self, d):
        return bool(attr(d, 'constant')) or attr(d, 'mutability') in ('constant', 'immutable')

    def is_storage_alias(self, d):
        if d is None or typ(d) != 'VariableDeclaration' or attr(d, 'stateVariable'):
            return False
        ts = type_str(d)
        loc = attr(d, 'storageLocation')
        if loc == 'storage' or (' storage ' in ts + ' ' and 'memory' not in ts):
            return True
        # solc 0.4.x: bien cuc bo kieu tham chieu (struct / mang) mac dinh la con tro STORAGE ('var acc = Acc[msg.sender]')
        if loc == 'default' and 'memory' not in ts and (ts.startswith('struct') or ts.endswith(']')):
            p = self.parent.get(id(d))
            return p is not None and typ(p) == 'VariableDeclarationStatement'
        return False

    def root_decl(self, e):
        """Bien goc cua bieu thuc lvalue (a[i].b -> a)."""
        while e is not None and typ(e) in ('IndexAccess', 'MemberAccess', 'IndexRangeAccess'):
            if typ(e) == 'MemberAccess':
                b = base_of(e)
                if typ(b) == 'Identifier' and name_of(b) in ('msg', 'tx', 'block', 'this'):
                    return None
                e = b
            else:
                k = kids(e) if is_legacy(e) else [e.get('baseExpression')]
                e = k[0] if k else None
        if e is not None and typ(e) == 'Identifier':
            return self.decl(e)
        return None

    def lval_key(self, e):
        d = self.root_decl(e)
        if d is None:
            return None
        if self.is_state_var(d):
            return nid(d)
        if self.is_storage_alias(d):
            return ('alias', nid(d))
        return None

    def state_reads(self, n, exclude_lhs=True):
        """Bien trang thai duoc doc trong cay n (id cua VariableDeclaration)."""
        out = set()
        lhs_ids = set()
        if exclude_lhs:
            for x in walk(n):
                if typ(x) == 'Assignment' and attr(x, 'operator') == '=':
                    k = kids(x) if is_legacy(x) else [x.get('leftHandSide')]
                    if k and typ(k[0]) == 'Identifier':
                        lhs_ids.add(id(k[0]))
        for x in walk(n):
            if typ(x) == 'Identifier' and id(x) not in lhs_ids:
                d = self.decl(x)
                if self.is_state_var(d) and not self.is_constant_var(d):
                    out.add(nid(d))
                elif self.is_storage_alias(d):
                    out.add(('alias', nid(d)))
        return out

    # -- modifier: khoa, phan quyen, phan truoc/sau '_'
    def modifier_info(self, mdef):
        key = nid(mdef)
        if key in self._mod_info:
            return self._mod_info[key]
        body = func_body(mdef)
        stmts = stmt_list(body)
        pre, post, seen = [], [], False
        for s in stmts:
            if any(typ(x) == 'PlaceholderStatement' for x in walk(s)):
                if typ(s) == 'PlaceholderStatement' or typ(s) == 'ExpressionStatement':
                    seen = True
                    continue
                seen = True        # '_' long trong if: coi phan con lai la sau
                pre.append(s)
                continue
            (post if seen else pre).append(s)
        info = {'pre': pre, 'post': post, 'lock': False, 'owner': False, 'lockvars': set(), 'resolved': body is not None}
        cond_reads, writes_pre = set(), set()
        for s in pre:
            for c in self._conditions(s):
                cond_reads |= self.state_reads(c)
                if self._is_owner_check(c):
                    info['owner'] = True
            for x in walk(s):
                if typ(x) == 'Assignment':
                    k = self.lval_key((kids(x) if is_legacy(x) else [x.get('leftHandSide')])[0])
                    if k is not None:
                        writes_pre.add(k)
        lockvars = cond_reads & writes_pre
        if lockvars:
            info['lock'], info['lockvars'] = True, lockvars
        # '_status = ENTERED; _; _status = NOT' khong co require (dang lockTheSwap): ghi truoc va sau '_'
        writes_post = set()
        for s in post:
            for x in walk(s):
                if typ(x) == 'Assignment':
                    k = self.lval_key((kids(x) if is_legacy(x) else [x.get('leftHandSide')])[0])
                    if k is not None:
                        writes_post.add(k)
        if not info['lock'] and writes_pre & writes_post and len(pre) <= 2:
            info['lock'], info['lockvars'] = True, writes_pre & writes_post
        self._mod_info[key] = info
        return info

    def _conditions(self, s):
        """Bieu thuc dieu kien trong cau lenh s: require/assert(arg0), if(cond) ... throw/revert."""
        out = []
        for x in walk(s):
            if typ(x) == 'FunctionCall':
                ce = callee_of(x)
                if typ(ce) == 'Identifier' and name_of(ce) in ('require', 'assert'):
                    a = args_of(x)
                    if a:
                        out.append(a[0])
            elif typ(x) == 'IfStatement':
                c, _, _ = if_parts(x)
                if c is not None:
                    out.append(c)
            elif typ(x) in ('WhileStatement', 'ForStatement'):
                pass
        return out

    def _is_sender(self, x):
        if typ(x) == 'Identifier' and ref(x) in getattr(self, '_sender_alias', ()):
            return True          # tham so modifier duoc truyen msg.sender: ownerExists(msg.sender)
        if typ(x) == 'MemberAccess' and name_of(x) in ('sender', 'origin') and name_of(base_of(x)) in ('msg', 'tx'):
            return True
        return typ(x) == 'FunctionCall' and name_of(callee_of(x)) in ('_msgSender', 'msgSender')

    def _is_owner_check(self, c, depth=0):
        """Dieu kien phan quyen: msg.sender ==/!= <bien trang thai>, role-mapping bool[msg.sender] chi admin ghi,
        hoac goi ham kiem tra (isOwner(), hasRole(..)) ma than ham co dieu kien do."""
        for x in walk(c):
            t = typ(x)
            if t == 'BinaryOperation' and attr(x, 'operator') in ('==', '!='):
                k = kids(x) if is_legacy(x) else [x.get('leftExpression'), x.get('rightExpression')]
                if len(k) == 2:
                    for a, b in ((k[0], k[1]), (k[1], k[0])):
                        if self._is_sender(a) and (self.lval_key(b) is not None or
                                                   (typ(b) == 'Identifier' and self.is_state_var(self.decl(b))) or
                                                   (typ(b) == 'FunctionCall' and not args_of(b))):
                            return True
            elif t == 'IndexAccess':
                k = kids(x) if is_legacy(x) else [x.get('baseExpression'), x.get('indexExpression')]
                if len(k) == 2 and self._is_sender(k[1]) and 'bool' in type_str(x):
                    d = self.root_decl(k[0]) if typ(k[0]) != 'Identifier' else self.decl(k[0])
                    if self.is_state_var(d) and 'user' not in self.var_setters().get(nid(d), set()):
                        return True
            elif t == 'FunctionCall' and depth < 2:
                g = self.internal_target(x)
                if g is not None and (is_view(g) or re.match(r'(is|has|only|check)', str(attr(g, 'name')), re.I)):
                    for s2 in stmt_list(func_body(g)):
                        for e in list(self._conditions(s2)) + ([kids(s2)[0]] if typ(s2) == 'Return' and kids(s2) else []):
                            if self._is_owner_check(e, depth + 1):
                                return True
        return False

    def _mentions_sender(self, e):
        for x in walk(e):
            if typ(x) == 'MemberAccess' and name_of(x) in ('sender', 'origin'):
                b = base_of(x)
                if typ(b) == 'Identifier' and name_of(b) in ('msg', 'tx'):
                    return True
            if typ(x) == 'FunctionCall' and typ(callee_of(x)) == 'Identifier' and name_of(callee_of(x)) in ('_msgSender', 'msgSender'):
                return True
        return False

    def function_guards(self, fn):
        """(owner_only, lock, lockvars, [modifier defs]) theo THAN modifier; ten chi khi khong co than."""
        ck = ('guards', nid(fn))
        if ck in self._summ:
            return self._summ[ck]
        self._summ[ck] = (False, False, set(), [])
        r = self._function_guards(fn)
        self._summ[ck] = r
        return r

    def _function_guards(self, fn):
        owner = lock = False
        lockvars, mdefs = set(), []
        for mi in func_modifiers(fn):
            k = kids(mi) if is_legacy(mi) else [mi.get('modifierName')]
            nm_node = k[0] if k else None
            mname = name_of(nm_node) or ''
            md = self.decl(nm_node) if nm_node is not None else None
            if md is not None and typ(md) == 'ModifierDefinition':
                info = self.modifier_info(md)
                mdefs.append((md, info))
                owner |= info['owner']
                margs = kids(mi)[1:] if is_legacy(mi) else [a for a in (mi.get('arguments') or []) if isinstance(a, dict)]
                mps = func_params(md)
                bound = {nid(mps[i]) for i, a in enumerate(margs) if i < len(mps) and self._is_sender(a)}
                if bound and not info['owner']:
                    self._sender_alias = bound
                    try:
                        owner |= any(self._is_owner_check(c) for st in info['pre'] for c in self._conditions(st))
                    finally:
                        self._sender_alias = set()
                if info['lock']:
                    lock = True
                    lockvars |= info['lockvars']
            else:
                if LOCK_NAME_RE.search(mname):
                    lock = True
                elif OWNER_NAME_RE.search(mname) and typ(md) != 'ContractDefinition':
                    owner = True
        # kiem tra msg.sender ngay dau than ham: require(msg.sender == owner)
        for s in stmt_list(func_body(fn))[:3]:
            for c in self._conditions(s):
                if self._is_owner_check(c):
                    owner = True
        return owner, lock, lockvars, mdefs

    # -- ai ghi duoc bien trang thai (de biet dich la "do admin dat" hay "nguoi dung dat")
    def var_setters(self):
        if self._var_setters is not None:
            return self._var_setters
        vs = {}
        self._var_setters = vs          # chan de quy (function_guards -> _is_owner_check -> var_setters)
        for c in self.contracts:
            for m in (kids(c) if is_legacy(c) else (c.get('nodes') or [])):
                if typ(m) != 'FunctionDefinition' or func_body(m) is None:
                    continue
                cname = attr(c, 'name')
                if is_constructor(m, cname):
                    continue
                owner, _, _, _ = self.function_guards(m)
                public = attr(m, 'visibility') in ('public', 'external', None, '')
                for x in walk(func_body(m)):
                    if typ(x) == 'Assignment':
                        k = self.lval_key((kids(x) if is_legacy(x) else [x.get('leftHandSide')])[0])
                        if isinstance(k, int):
                            vs.setdefault(k, set()).add('user' if (public and not owner) else 'admin')
        self._var_setters = vs
        return vs

    def _pushed_by_user(self, vid):
        key = ('push', vid)
        if key in self._summ:
            return self._summ[key]
        self._summ[key] = False
        res = False
        for c in self.contracts:
            for m in (kids(c) if is_legacy(c) else (c.get('nodes') or [])):
                if typ(m) != 'FunctionDefinition' or func_body(m) is None or is_constructor(m, attr(c, 'name')):
                    continue
                if attr(m, 'visibility') not in ('public', 'external', None, ''):
                    continue
                if self.function_guards(m)[0]:
                    continue
                for x in walk(func_body(m)):
                    if typ(x) == 'FunctionCall' and typ(callee_of(x)) == 'MemberAccess' and name_of(callee_of(x)) == 'push':
                        if self.root_decl(base_of(callee_of(x))) is not None and nid(self.root_decl(base_of(callee_of(x)))) == vid:
                            res = True
                    elif typ(x) == 'Assignment':
                        lhs = (kids(x) if is_legacy(x) else [x.get('leftHandSide')])[0]
                        if typ(lhs) == 'MemberAccess' and name_of(lhs) == 'length':
                            continue
                        dd = self.root_decl(lhs)
                        if dd is not None and nid(dd) == vid:
                            res = True
                        elif dd is not None and self.is_storage_alias(dd):
                            r = self._alias_root(('alias', nid(dd)))
                            res |= r == vid
        self._summ[key] = res
        return res

    # -- loi goi ra ngoai
    def classify_target(self, e, fn_params, owner_only):
        """'user' | 'param' | 'elem' | 'local' | 'state_user' (khong tin cay); 'const' | 'self' | 'admin' (tin cay)."""
        while e is not None and typ(e) == 'FunctionCall' and len(args_of(e)) == 1 and \
                (attr(e, 'kind') == 'typeConversion' or attr(e, 'type_conversion') or
                 typ(callee_of(e)) in ('ElementaryTypeNameExpression', 'ElementaryTypeName')):
            e = args_of(e)[0]
        t = typ(e)
        if t == 'TupleExpression':
            k = kids(e)
            e = k[0] if k else None
            t = typ(e)
        if t == 'MemberAccess' and name_of(e) in ('sender', 'origin') and name_of(base_of(e)) in ('msg', 'tx'):
            return 'user', False
        if t == 'FunctionCall' and name_of(callee_of(e)) in ('_msgSender', 'msgSender'):
            return 'user', False
        if t == 'Literal':
            return 'const', True
        if t == 'Identifier':
            nm = name_of(e)
            if nm in ('this', 'super'):
                return 'self', True
            d = self.decl(e)
            if d is None:
                return 'local', False
            if nid(d) in fn_params:
                return ('param', True) if owner_only else ('param', False)
            if self.is_state_var(d):
                if self.is_constant_var(d):
                    return 'const', True
                setters = self.var_setters().get(nid(d), set())
                if 'user' in setters:
                    return 'state_user', False
                return 'admin', True
            return 'local', False
        if t in ('IndexAccess', 'MemberAccess'):
            d = self.root_decl(e)
            if self.is_state_var(d):
                if self.is_constant_var(d):
                    return 'const', True
                if 'user' not in self.var_setters().get(nid(d), set()) and not self._pushed_by_user(nid(d)):
                    return 'admin_elem', True
            return 'elem', False
        return 'local', False

    def ext_call(self, call, fn_params, owner_only):
        """None hoac _Call cho node FunctionCall `call`."""
        e = callee_of(call)
        gas_limited = False
        has_value = False
        for _ in range(4):                       # bo .value(..) / .gas(..) / {value:, gas:}
            if typ(e) == 'FunctionCall' and typ(callee_of(e)) == 'MemberAccess' and name_of(callee_of(e)) in ('value', 'gas'):
                mname = name_of(callee_of(e))
                a = args_of(e)
                if mname == 'gas' and a and typ(a[0]) == 'Literal':
                    try:
                        gas_limited |= int(str(attr(a[0], 'value')), 0) <= 2300
                    except Exception:
                        pass
                has_value |= mname == 'value'
                e = base_of(callee_of(e))
                continue
            if typ(e) == 'FunctionCallOptions':
                # (T401, 2026-11-13) solc 0.6.x-0.7.x xuat AST dang LEGACY (attributes/children) nhung van co node
                # FunctionCallOptions: children[0] = bieu thuc, children[1:] = cac option; 'names' nam trong attributes.
                # Truoc day chi doc truong compact -> e = None -> `.call{value: x}("")` cua 0.6 khong bao gio toi '.call'.
                if is_legacy(e):
                    names = attr(e, 'names') or []
                    kk = kids(e)
                    opts, inner = kk[1:], (kk[0] if kk else None)
                else:
                    names = e.get('names') or []
                    opts, inner = [o for o in (e.get('options') or []) if isinstance(o, dict)], e.get('expression')
                for nm, o in zip(names, opts):
                    if nm == 'gas' and typ(o) == 'Literal':
                        try:
                            gas_limited |= int(str(attr(o, 'value')), 0) <= 2300
                        except Exception:
                            pass
                    has_value |= nm == 'value'
                e = inner
                continue
            break
        if typ(e) == 'Identifier':
            nm = name_of(e)
            if nm in HOOK_NAMES:
                a = args_of(call)
                tgt = a[0] if a else None
                if nm in ('_safeTransfer', '_checkOnERC721Received', '_doSafeTransferAcceptanceCheck') and len(a) > 1:
                    tgt = a[1] if nm == '_safeTransfer' else a[1]
                tc, trusted = self.classify_target(tgt, fn_params, owner_only) if tgt is not None else ('local', False)
                return _Call(call, 'hook', tc, trusted, self.line(call), tgt)
            return None
        if typ(e) != 'MemberAccess':
            return None
        member = name_of(e)
        base = base_of(e)
        bts = type_str(base)
        if member in ('delegatecall', 'callcode', 'staticcall'):
            return None
        if member in ('transfer', 'send') and bts.startswith('address'):
            c = _Call(call, 'eth2300', None, True, self.line(call))
            return c
        if member == 'call' and (bts.startswith('address') or bts == ''):
            tc, trusted = self.classify_target(base, fn_params, owner_only)
            c = _Call(call, 'call', tc, trusted, self.line(call), base)
            c.gas_limited = gas_limited
            return c
        if typ(base) == 'Identifier' and name_of(base) in ('this', 'super'):
            return None
        d = self.decl(e)
        is_hook = member in HOOK_NAMES or (member in HOOK_TYPED and re.search(r'721|1155', bts + ' ' + str(attr(self.contract_of(d) if d else {}, 'name', ''))))
        if d is not None and typ(d) == 'FunctionDefinition':
            dc = self.contract_of(d)
            if is_view(d) and not is_hook:
                return None
            if dc is not None and attr(dc, 'contractKind') == 'library':
                # using-for: token.safeTransfer(..) cua SafeERC20 -> goi ra 'token'; SafeMath -> bo
                if not bts.startswith('contract'):
                    return None
        elif d is not None and typ(d) == 'VariableDeclaration':
            return None                         # getter cua public state var tren contract khac: view
        if not bts.startswith('contract') and not is_hook:
            return None
        if RULES_V10 and not is_hook and member in ('approve', 'increaseAllowance', 'decreaseAllowance', 'permit'):
            return None                         # ERC20 allowance calls have no receiver hook
        if RULES_V10 and d is None and not is_hook and (_V10_READONLY.match(member or '') or
                                                        not (has_value or _V10_MUTATING.search(member or ''))):
            return None                         # interface not on disk: only state-changing verbs (or value) can hand control back
        tc, trusted = self.classify_target(base, fn_params, owner_only)
        tgt = base
        if is_hook and member in HOOK_TYPED:
            a = args_of(call)
            if len(a) >= 2:
                tgt = a[1]
                tc, trusted = self.classify_target(a[1], fn_params, owner_only)
        c = _Call(call, 'hook' if is_hook else 'typed', tc, trusted, self.line(call), tgt)
        return c

    # -- tom tat ham noi bo (de tinh ghi/goi trong callee)
    def internal_target(self, call):
        e = callee_of(call)
        if typ(e) == 'Identifier':
            d = self.decl(e)
        elif typ(e) == 'MemberAccess' and name_of(base_of(e)) in ('super',):
            d = self.decl(e)
        else:
            return None
        if d is not None and typ(d) == 'FunctionDefinition' and func_body(d) is not None:
            dc = self.contract_of(d)
            if dc is not None and attr(dc, 'contractKind') == 'library':
                return None
            return d
        return None

    def summary(self, fn, depth=0):
        """{'writes': {key: lines}, 'writes_after': {key: lines} (ghi SAU loi goi ngoai dau tien trong callee,
        theo thu tu nguon), 'reads': set, 'calls': [_Call]}"""
        k = nid(fn)
        if k in self._summ:
            return self._summ[k]
        empty = {'writes': {}, 'writes_after': {}, 'reads': set(), 'calls': []}
        self._summ[k] = empty                     # chan de quy
        res = {'writes': {}, 'writes_after': {}, 'reads': set(), 'calls': []}
        if depth > 4:
            return res
        owner, lock, lockvars, _ = self.function_guards(fn)
        params = {nid(p) for p in func_params(fn)}
        body = func_body(fn)
        if body is None:
            return res
        res['reads'] = self.state_reads(body)
        seen_call = False

        def add(key, line):
            if key is None:
                return
            key = self._alias_root(key) if not isinstance(key, int) else key
            if not isinstance(key, int) or key in lockvars:
                return
            res['writes'].setdefault(key, set()).add(line)
            if seen_call:
                res['writes_after'].setdefault(key, set()).add(line)
        for x in walk(body):                      # pre-order = thu tu nguon
            t = typ(x)
            if t == 'Assignment':
                add(self.lval_key((kids(x) if is_legacy(x) else [x.get('leftHandSide')])[0]), self.line(x))
            elif t == 'UnaryOperation' and attr(x, 'operator') in ('++', '--', 'delete'):
                k2 = kids(x) if is_legacy(x) else [x.get('subExpression')]
                add(self.lval_key(k2[0]) if k2 else None, self.line(x))
            elif t == 'FunctionCall':
                ce = callee_of(x)
                if typ(ce) == 'MemberAccess' and name_of(ce) in ('push', 'pop'):
                    add(self.lval_key(base_of(ce)), self.line(x))
                    continue
                c = self.ext_call(x, params, owner)
                if c is not None and c.kind in ('call', 'typed', 'hook') and not c.gas_limited and not lock:
                    res['calls'].append(c)
                    seen_call = True
                g = self.internal_target(x)
                if g is not None and nid(g) != nid(fn):
                    sg = self.summary(g, depth + 1)
                    for kk, ls in (sg['writes'] if seen_call else sg['writes_after']).items():
                        res['writes'].setdefault(kk, set()).update(ls)
                        res['writes_after'].setdefault(kk, set()).update(ls)
                    for kk, ls in sg['writes'].items():
                        res['writes'].setdefault(kk, set()).update(ls)
                    res['reads'] |= sg['reads']
                    if not lock and sg['calls']:
                        res['calls'].extend(sg['calls'])
                        seen_call = True
        res['reads'] = {self._alias_root(r) if not isinstance(r, int) else r for r in res['reads']}
        res['reads'] = {r for r in res['reads'] if isinstance(r, int)}
        if res['calls']:
            # thay 'ghi sau call theo thu tu nguon' bang phan tich THEO DUONG (bo nhanh that bai, return...)
            pa = self._path_after_writes(fn, lockvars)
            if pa is not None:
                res['writes_after'] = pa
        self._summ[k] = res
        return res

    _STATE_FIELDS = ('_fn', '_params', '_owner', '_lockvars', '_events', '_calls', '_reads_so_far', '_okvars', '_header_line')

    def _path_after_writes(self, fn, lockvars):
        saved = {f: getattr(self, f, None) for f in self._STATE_FIELDS}
        try:
            owner, lock, _, mdefs = self.function_guards(fn)
            self._fn, self._params, self._owner, self._lockvars = fn, {nid(p) for p in func_params(fn)}, owner, set(lockvars)
            self._events, self._calls, self._reads_so_far, self._okvars = [], [], set(), {}
            self._header_line = self.line(fn)
            pend = set()
            for md, info in mdefs:
                pend = self._block(info['pre'], pend, in_modifier=True) or set()
            pend = self._block(stmt_list(func_body(fn)), pend) or set()
            for md, info in mdefs:
                self._block(info['post'], pend, in_modifier=True)
            lit = self._literal_writes(fn)
            out = {}
            for c, key, wl, wls in self._events:
                root = self._alias_root(key)
                if not isinstance(root, int) or root in lockvars:
                    continue
                lw = lit.get(root)
                if lw and any(pos < src(c.node)[0] for pos, _ in lw) and wls <= {ln for _, ln in lw}:
                    continue
                out.setdefault(root, set()).update(wls)
            return out
        except RecursionError:
            return None
        finally:
            for f, v in saved.items():
                setattr(self, f, v)

    # -- duyet theo thu tu thuc thi
    def _v10_lock_order(self, fn):
        """RULES_V10 (RESEARCH_tools_2026-12-08 REEN-R1/R2), text on the function's own source:
        REEN_V10_MODORDER  a lock modifier (nonReentrant, …) is listed AFTER a modifier whose body (in this file) makes an external call;
                           that call runs before the lock is taken (popcorn takeFees miss).
        REEN_V10_LATELOCK  a hand-written lock: require(!V) / if(V) revert … then V = true only AFTER an external call."""
        a, n = src(fn)
        if a < 0:
            return []
        txt = self.src_bytes[a:a + n].decode('utf-8', 'replace')
        head, _, body = txt.partition('{')
        out = []
        mods = re.findall(r'\b([A-Za-z_]\w*)\s*(?:\([^)]*\))?', re.sub(r'\bfunction\s+\w+\s*\([^)]*\)', '', head))
        lock_i = next((i for i, m in enumerate(mods) if LOCK_NAME_RE.search(m)), None)
        if lock_i:
            full = self.src_bytes.decode('utf-8', 'replace')
            for m in mods[:lock_i]:
                d = re.search(r'\bmodifier\s+' + re.escape(m) + r'\b[^{]*\{', full)
                if not d:
                    continue
                depth, j = 1, d.end()
                while j < len(full) and depth:
                    depth += {'{': 1, '}': -1}.get(full[j], 0); j += 1
                mb = full[d.end():j]
                if re.search(r'\.\s*(?:call|transfer\w*|safeTransfer\w*|deposit|withdraw|redeem|mint|burn|swap\w*|execute\w*|claim\w*|harvest|'
                             r'_?mint|totalAssets|convertTo\w*)\s*[\({]', mb) or re.search(r'(?<![\w\.])_mint\s*\(', mb):
                    out.append({'line': self.line(fn), 'pid': 'REEN_V10_MODORDER', 'tier': 'C', 'subtype': 'mod_order', 'kind': 'modifier',
                                'target': m, 'via': 'modifier', 'why': 'lock after ' + m, 'crit_lines': []})
                    break
        if not LOCK_NAME_RE.search(head):
            for bm in re.finditer(r'\b([A-Za-z_]\w*)\s*=\s*[^;=]*?\.\s*balanceOf\s*\(', body):
                var = bm.group(1)
                after = body[bm.end():]
                cm = re.search(r'\.\s*(?:call|transfer\w*|safeTransfer\w*|deposit|withdraw|redeem|mint|swap\w*|execute\w*|flashLoan\w*)\s*[\({]', after)
                if cm and re.search(r'-\s*' + re.escape(var) + r'\b', after[cm.end():]):
                    ln = self.line(fn) + txt[:len(head) + 1 + bm.end() + cm.start()].count('\n')
                    out.append({'line': ln, 'pid': 'REEN_V10_BALDELTA', 'tier': 'C', 'subtype': 'balance_delta', 'kind': 'typed', 'target': var,
                                'via': None, 'why': 'balance read before external call, delta after', 'crit_lines': []})
                    break
        lk = re.search(r'(?:require\s*\(\s*!\s*([A-Za-z_]\w*)\s*[,)]|if\s*\(\s*([A-Za-z_]\w*)\s*\)\s*(?:revert|throw))', body)
        if lk:
            v = lk.group(1) or lk.group(2)
            st = re.search(r'(?<![\w\.])' + re.escape(v) + r'\s*=\s*true\b', body[lk.end():])
            if st:
                mid = body[lk.end():lk.end() + st.start()]
                if re.search(r'\.\s*(?:call|transfer\w*|safeTransfer\w*|send)\s*[\({(]|\.\s*[a-z]\w*\s*\{?\s*value\s*:', mid):
                    ln = self.line(fn) + txt[:len(head) + 1 + lk.end() + st.start()].count('\n')
                    out.append({'line': ln, 'pid': 'REEN_V10_LATELOCK', 'tier': 'C', 'subtype': 'late_lock', 'kind': 'lock', 'target': v,
                                'via': None, 'why': 'lock set after external call', 'crit_lines': []})
        return out

    def detect(self, fn):
        if RULES_V10 and nid(fn) in self.byid:
            fn = self.byid[nid(fn)]                # the resolved copy of the caller's node
        extra = self._v10_lock_order(fn) if RULES_V10 else []
        res = self._detect_core(fn)
        return sorted(res + [e for e in extra if e['line'] not in {r['line'] for r in res}], key=lambda a: a['line'])

    def _detect_core(self, fn):
        self._locked = False            # set per function, before any early return, so it can never be stale
        contract = self.contract_of(fn)
        cname = attr(contract, 'name') if contract is not None else None
        body = func_body(fn)
        if body is None or is_view(fn) or is_constructor(fn, cname):
            return []
        if contract is not None and attr(contract, 'contractKind') in ('interface', 'library'):
            return []
        owner, lock, lockvars, mdefs = self.function_guards(fn)
        if lock and not LOCK_ANCHOR:
            return []
        self._locked = bool(lock)       # REEN_LOCK_ANCHOR: analysed, but every anchor is forced to tier C
        params = {nid(p) for p in func_params(fn)}
        self._fn, self._params, self._owner, self._lockvars = fn, params, owner, set(lockvars)
        self._events = []          # (call, key, write_line)
        self._calls = []
        self._reads_so_far = set()
        self._okvars = {}
        self._header_line = self.line(fn)
        pend = set()
        # phan truoc '_' cua modifier
        for md, info in mdefs:
            pend = self._block(info['pre'], pend, in_modifier=True)
            if pend is None:
                pend = set()
        pend2 = self._block(stmt_list(body), pend)
        if pend2 is None:
            pend2 = set()
        for md, info in mdefs:
            pend2 = self._block(info['post'], pend2, in_modifier=True) or set()
        return self._classify(fn, contract)

    def _block(self, stmts, pend, in_modifier=False):
        """Tra ve tap loi goi dang 'cho' sau khoi; None neu khoi luon ket thuc (return/throw/revert)."""
        pend = set(pend)
        for s in stmts:
            r = self._stmt(s, pend, in_modifier)
            if r is None:
                return None
            pend = r
        return pend

    def _terminates(self, s):
        t = typ(s)
        if t in ('Return', 'Throw', 'RevertStatement'):
            return True
        if t == 'ExpressionStatement':
            k = kids(s)
            if k and typ(k[0]) == 'FunctionCall' and name_of(callee_of(k[0])) in ('revert',):
                return True
        return False

    def _stmt(self, s, pend, in_modifier):
        t = typ(s)
        if t in ('Block', 'UncheckedBlock'):
            return self._block(stmt_list(s), pend, in_modifier)
        if t == 'IfStatement':
            cond, tb, fb = if_parts(s)
            pend = self._expr(cond, pend, in_modifier, s)
            self._reads_so_far |= self.state_reads(cond) if cond is not None else set()
            fail_calls = self._failed_calls(cond, pend)
            succ_calls = self._success_cond_calls(cond, pend)
            pt = self._block(stmt_list(tb), pend - fail_calls, in_modifier) if tb is not None else set(pend)
            pf = self._block(stmt_list(fb), pend - succ_calls, in_modifier) if fb is not None else set(pend - succ_calls)
            if pt is None and pf is None:
                return None
            return (pt or set()) | (pf or set())
        if t in ('ForStatement', 'WhileStatement', 'DoWhileStatement'):
            pend = self._expr(s, pend, in_modifier, s, loop=True)
            return pend
        if self._terminates(s):
            self._expr(s, pend, in_modifier, s)
            return None
        return self._expr(s, pend, in_modifier, s)

    def _failed_calls(self, cond, pend):
        """Loi goi c ma nhanh TRUE cua if(cond) la nhanh THAT BAI: if(!c) / if(!ok) / if(c == false)."""
        out = set()
        if cond is None:
            return out
        neg = typ(cond) == 'UnaryOperation' and attr(cond, 'operator') == '!'
        eqf = typ(cond) == 'BinaryOperation' and attr(cond, 'operator') == '==' and any(
            typ(k) == 'Literal' and str(attr(k, 'value')) == 'false' for k in kids(cond))
        if not (neg or eqf):
            return out
        for c in pend:
            if any(x is c.node for x in walk(cond)):
                out.add(c)
            elif c.okvar is not None and any(typ(x) == 'Identifier' and ref(x) == c.okvar for x in walk(cond)):
                out.add(c)
        return out

    def _success_cond_calls(self, cond, pend):
        out = set()
        if cond is None or typ(cond) == 'UnaryOperation':
            return out
        for c in pend:
            if typ(cond) == 'FunctionCall' and cond is c.node:
                out.add(c)
            elif typ(cond) == 'Identifier' and c.okvar is not None and ref(cond) == c.okvar:
                out.add(c)
        return out

    def _expr(self, n, pend, in_modifier, stmt, loop=False):
        """Duyet bieu thuc/cau lenh theo thu tu nguon (gan dung thu tu danh gia)."""
        pend = set(pend)
        if n is None:
            return pend
        reads_here = set()
        nodes = list(walk(n))
        # thu tu: node con truoc node cha cho FunctionCall (doi so duoc danh gia truoc loi goi)
        calls_in_stmt = []
        for x in nodes:
            t = typ(x)
            if t == 'Identifier':
                d = self.decl(x)
                if self.is_state_var(d) and not self.is_constant_var(d):
                    reads_here.add(nid(d))
                elif self.is_storage_alias(d):
                    reads_here.add(('alias', nid(d)))
            if t == 'FunctionCall':
                c = self.ext_call(x, self._params, self._owner)
                if c is not None:
                    if c.kind == 'eth2300' or c.gas_limited:
                        continue
                    if in_modifier:
                        c.line = self._header_line
                        c.via = 'modifier'
                    calls_in_stmt.append(c)
                    continue
                g = self.internal_target(x)
                if g is not None and nid(g) != nid(self._fn):
                    sg = self.summary(g)
                    reads_here |= sg['reads']
                    if sg['calls']:
                        cands = []
                        for inner in sg['calls']:
                            tcls, ttr = inner.target, inner.trusted
                            if inner.target == 'param':
                                # dich la tham so cua callee: phan loai DOI SO tai diem goi (ngu canh ham goi)
                                tcls, ttr = self._arg_target(g, inner, x)
                            cands.append((ttr, tcls, inner))
                        cands.sort(key=lambda z: z[0])            # uu tien dich KHONG tin cay
                        ttr, tcls, inner = cands[0]
                        c = _Call(x, inner.kind, tcls, ttr, self.line(x))
                        c.via = 'callee:' + str(attr(g, 'name'))
                        c.gas_limited = False
                        calls_in_stmt.append(('pre', c, sg))
                    else:
                        calls_in_stmt.append(('w', None, sg, self.line(x)))
        # 1) doc trong cau lenh truoc loi goi (dieu kien / so tien nam cung cau lenh)
        before = self._reads_so_far | reads_here
        # 2) ghi trong cau lenh
        writes = self._stmt_writes(n)
        # su kien: loi goi trong cau lenh nay
        for item in calls_in_stmt:
            if isinstance(item, tuple) and item[0] == 'w':
                _, _, sg, ln = item
                for key, lines in sg['writes'].items():
                    for c in pend:
                        self._events.append((c, key, ln, set(lines)))
                continue
            if isinstance(item, tuple):
                _, c, sg = item
                c.reads_before = set(before)
                self._calls.append(c)
                for key, lines in sg['writes'].items():
                    for cc in pend:
                        self._events.append((cc, key, c.line, set(lines)))
                pend.add(c)
                # ghi trong callee SAU loi goi cua callee (theo thu tu trong callee)
                for key, lines in sg['writes_after'].items():
                    self._events.append((c, key, c.line, set(lines)))
                continue
            c = item
            c.reads_before = set(before)
            self._calls.append(c)
            pend.add(c)
            okv = self._okvar_of(stmt, c)
            if okv is not None:
                c.okvar = okv
        # ghi trong cung cau lenh: chi tinh la "sau" khi cau lenh khong phai la chinh loi goi
        # (vd 'balances[x] = 0' sau call o cau lenh khac); trong vong lap: ghi o bat ky dau
        for key, ln in writes:
            for c in pend:
                if c.node is not None and any(x is c.node for x in nodes) and not loop:
                    # ghi va call cung cau lenh: 'x = a.call()' -> ghi ket qua sau call
                    pass
                self._events.append((c, key, ln, {ln}))
        self._reads_so_far |= reads_here
        return pend

    def _arg_target(self, g, inner, call):
        e = inner.tgt
        while e is not None and typ(e) == 'FunctionCall' and len(args_of(e)) == 1:
            e = args_of(e)[0]
        d = self.decl(e) if typ(e) == 'Identifier' else None
        ps = [nid(p) for p in func_params(g)]
        if d is not None and nid(d) in ps:
            a = args_of(call)
            i = ps.index(nid(d))
            if i < len(a):
                return self.classify_target(a[i], self._params, self._owner)
        return 'param_of_callee', inner.trusted

    def _okvar_of(self, stmt, c):
        if typ(stmt) == 'VariableDeclarationStatement':
            a = attr(stmt, 'assignments')
            if isinstance(a, list) and a and isinstance(a[0], int):
                return a[0]
            if not is_legacy(stmt):
                ds = stmt.get('declarations') or []
                if ds and isinstance(ds[0], dict):
                    return nid(ds[0])
            for k in kids(stmt):
                if typ(k) == 'VariableDeclaration':
                    return nid(k)
        return None

    def _stmt_writes(self, n):
        out = []
        for x in walk(n):
            t = typ(x)
            key = None
            if t == 'Assignment':
                key = self.lval_key((kids(x) if is_legacy(x) else [x.get('leftHandSide')])[0])
            elif t == 'UnaryOperation' and attr(x, 'operator') in ('++', '--', 'delete'):
                k2 = kids(x) if is_legacy(x) else [x.get('subExpression')]
                key = self.lval_key(k2[0]) if k2 else None
            elif t == 'FunctionCall':
                ce = callee_of(x)
                if typ(ce) == 'MemberAccess' and name_of(ce) in ('push', 'pop'):
                    key = self.lval_key(base_of(ce))
            if key is not None:
                out.append((key, self.line(x)))
        return out

    # -- phan loai
    def _alias_root(self, key):
        """('alias', id) -> id bien trang thai ma con tro tro vao (neu tim duoc), else None."""
        if isinstance(key, int):
            return key
        d = self.byid.get(key[1])
        if d is None:
            return None
        init = None
        p = self.parent.get(id(d))
        if p is not None and typ(p) == 'VariableDeclarationStatement':
            k = kids(p)
            init = k[-1] if len(k) > 1 else (p.get('initialValue') if not is_legacy(p) else None)
        if init is not None:
            r = self.root_decl(init) if typ(init) in ('IndexAccess', 'MemberAccess') else self.decl(init) if typ(init) == 'Identifier' else None
            if self.is_state_var(r):
                return nid(r)
        return ('alias', key[1])

    def _literal_writes(self, fn):
        out = {}
        for x in walk(func_body(fn)):
            if typ(x) == 'Assignment' and attr(x, 'operator') == '=':
                k = kids(x) if is_legacy(x) else [x.get('leftHandSide'), x.get('rightHandSide')]
                if len(k) == 2 and typ(k[1]) == 'Literal':
                    key = self.lval_key(k[0])
                    if isinstance(key, int):
                        out.setdefault(key, []).append((src(x)[0], self.line(x)))
        return out

    def _flag_guards(self, fn):
        """Vi tri (offset) cac lenh gan HANG (true/1/literal) vao bien trang thai V ma V da duoc kiem
        trong dieu kien chan (require/if-throw) truoc do: mau khoa/co inline (check-then-set)."""
        body = func_body(fn)
        checked, out = set(), []
        for x in walk(body):
            if typ(x) == 'FunctionCall' and name_of(callee_of(x)) in ('require', 'assert') and args_of(x):
                checked |= self._cond_keys(args_of(x)[0])
            elif typ(x) == 'IfStatement':
                c, tb, _ = if_parts(x)
                if c is not None and tb is not None and any(self._terminates(t) or typ(t) == 'Throw' for t in walk(tb)):
                    checked |= self._cond_keys(c)
            elif typ(x) == 'Assignment' and attr(x, 'operator') == '=':
                k = kids(x) if is_legacy(x) else [x.get('leftHandSide'), x.get('rightHandSide')]
                if len(k) == 2 and typ(k[1]) == 'Literal':
                    t = self._expr_text(k[0])
                    if t and t in checked:
                        out.append(src(x)[0])
        return out

    def _expr_text(self, e):
        s, l = src(e)
        if s < 0:
            return None
        return re.sub(r'\s+', '', self.src_bytes[s:s + l].decode('utf-8', 'replace'))

    def _cond_keys(self, c):
        out = set()
        for x in walk(c):
            if typ(x) in ('Identifier', 'IndexAccess', 'MemberAccess'):
                if self.lval_key(x) is not None or (typ(x) == 'Identifier' and self.is_state_var(self.decl(x))):
                    t = self._expr_text(x)
                    if t:
                        out.add(t)
        return out

    def entry_reads(self, contract, exclude_fn):
        """{state var id: [(fn, line)]} doc trong DIEU KIEN/SO TIEN cua cac ham public/external khac
        (khong view, khong owner-only, khong khoa)."""
        key = ('entry', nid(contract), nid(exclude_fn))
        if key in self._summ:
            return self._summ[key]
        out = {}
        cname = attr(contract, 'name')
        for m in self.members(contract):
            if typ(m) != 'FunctionDefinition' or nid(m) == nid(exclude_fn) or func_body(m) is None:
                continue
            if attr(m, 'visibility') not in ('public', 'external', None, '') or is_view(m) or is_constructor(m, cname):
                continue
            owner, lock, _, _ = self.function_guards(m)
            if owner or lock:
                continue
            body = func_body(m)
            for x in walk(body):
                exprs = []
                if typ(x) == 'FunctionCall':
                    ce = callee_of(x)
                    if typ(ce) == 'Identifier' and name_of(ce) in ('require', 'assert'):
                        exprs = args_of(x)[:1]
                    else:
                        c = self.ext_call(x, set(), False)
                        if c is not None:              # so tien / doi so cua loi goi chuyen tien
                            exprs = args_of(x) + [callee_of(x)]
                elif typ(x) in ('IfStatement', 'WhileStatement'):
                    c0 = if_parts(x)[0] if typ(x) == 'IfStatement' else (kids(x)[0] if kids(x) else None)
                    exprs = [c0] if c0 is not None else []
                elif typ(x) == 'Return':
                    exprs = kids(x)
                for e in exprs:
                    for v in self.state_reads(e):
                        if isinstance(v, int):
                            out.setdefault(v, []).append((m, self.line(e)))
        self._summ[key] = out
        return out

    def _classify(self, fn, contract):
        results = {}
        lit = self._literal_writes(fn)
        lockvars = self._lockvars
        for c, key, wline, wlines in self._events:
            if c.kind not in ('call', 'typed', 'hook') or c.gas_limited:
                continue
            root = self._alias_root(key)
            if root in lockvars or key in lockvars:
                continue
            lw = lit.get(root)
            cs0 = src(c.node)[0]
            if lw and any(pos < cs0 for pos, _ in lw) and wlines <= {ln for _, ln in lw}:
                continue            # mutex inline: V = hang truoc call, V = hang sau call (dat / tra khoa)
            r = results.setdefault(id(c), {'call': c, 'writes': {}, 'lines': set()})
            r['writes'].setdefault(root, set()).update(wlines | {wline})
        flags = self._flag_guards(fn)
        out = []
        for r in results.values():
            c = r['call']
            cs = src(c.node)[0]
            if c.kind in ('typed', 'hook') and c.trusted and not (RULES_V10 and c.target != 'self'):
                continue                # v10: constant/immutable targets are kept (suffix _CONST, anchor only); only this-calls dropped                # goi ham co kieu toi contract co dinh cua du an (token, ...): khong phai
                                        # ung vien (TUNE: 1 dong gold / 503 anchor), chi tang so slice
            if any(pos < cs for pos in flags):
                continue                # co trang thai 'check-then-set' dat TRUOC call (Parity executed, mutex inline)
            reads_before = {self._alias_root(x) for x in c.reads_before}
            written = set(r['writes'])
            r1 = {w for w in written if w in reads_before}
            er = self.entry_reads(contract, fn) if contract is not None else {}
            r2 = {w for w in written - r1 if isinstance(w, int) and w in er}
            crit = set()
            for w, ls in r['writes'].items():
                crit |= ls
            # cau lenh doc V truoc call (trong ham): dong co Identifier tham chieu V truoc call
            cstart = src(c.node)[0]
            for x in walk(func_body(fn)):
                if typ(x) == 'Identifier' and src(x)[0] < cstart:
                    d = self.decl(x)
                    if d is not None:
                        rd = self._alias_root(('alias', nid(d))) if self.is_storage_alias(d) else nid(d)
                        if rd in r1 or rd in r2 or nid(d) in r1 or nid(d) in r2:
                            crit.add(self.line(x))
            for w in r2:
                crit |= {ln for _, ln in er[w][:2]}
            reason = []
            if c.trusted:
                reason.append('trusted:' + str(c.target))
            if self._owner and c.via != 'modifier':
                reason.append('owner_only')
            if c.kind == 'hook' and (r1 or r2):
                sub, pid = 'R3', 'REEN_023'
            elif r1:
                sub, pid = 'R1', 'REEN_021'
            elif r2:
                sub, pid = 'R2', 'REEN_022'
            else:
                sub, pid = 'benign', 'REEN_024'
                reason.append('no_read')
            tier = 'B'
            if pid == 'REEN_024' or c.trusted:
                tier = 'C'
            if self._owner and sub in ('R1', 'R3') and not r2:
                tier = 'C'              # owner-only: ke tan cong khong vao lai duoc chinh ham nay
            if c.kind == 'typed' and tier == 'B' and c.target in ('local', 'admin'):
                tier = 'C'
            if tier == 'B' and getattr(self, '_locked', False):
                tier = 'C'              # REEN_LOCK_ANCHOR: locked function -> candidate region, never a label
                reason.append('demoted:lock')
            if tier == 'B' and B_TIER_MODE == 'none':
                tier = 'C'
                reason.append('demoted:no_B_tier_this_round')
            if tier == 'B' and B_TIER_MODE == 'direct' and not (c.kind == 'call' and c.via is None):
                tier = 'C'              # typed / hook / qua callee / modifier: mau mu P thap -> chi la ung vien
                reason.append('demoted:' + c.kind + ('/via' if c.via else ''))
            opid = pid if tier == 'B' else 'REEN_024'
            if RULES_V10:
                opid = _V10_PID[sub] + ('_ADM' if c.target in ('admin', 'admin_elem') else '') + ('_CONST' if c.target == 'const' else '') + \
                       ('_OWN' if self._owner and c.via != 'modifier' else '') + \
                       '@%s.%s%s' % (c.kind, c.target, '.via' if c.via else '')   # target class + call kind, measured per bucket
            out.append({'line': c.line, 'pid': opid, 'tier': tier, 'subtype': sub,
                        'kind': c.kind, 'target': c.target, 'via': c.via, 'why': ','.join(reason),
                        'crit_lines': sorted(l for l in crit if l > 0)})
        # loi goi cap thap .call (> 2300 gas) KHONG co ghi trang thai sau no: van la UNG VIEN (tier C, khong nhan
        # duong) - giu do phu nhu REEN_013 cu de mo hinh thay ca mau giong-ma-khong-phai
        done = {id(r['call']) for r in results.values()}
        for c in self._calls:
            if c.kind == 'call' and not c.gas_limited and id(c) not in done and c.via is None:
                out.append({'line': c.line, 'pid': 'REEN_V10_CALLONLY' if RULES_V10 else 'REEN_024', 'tier': 'C', 'subtype': 'call_only', 'kind': c.kind,
                            'target': c.target, 'via': c.via, 'why': 'no_write_after', 'crit_lines': []})
        # moi dong 1 anchor: giu anchor tier cao nhat
        best = {}
        for a in out:
            b = best.get(a['line'])
            if b is None or (a['tier'] == 'B' and b['tier'] != 'B'):
                best[a['line']] = a
        return sorted(best.values(), key=lambda a: a['line'])
