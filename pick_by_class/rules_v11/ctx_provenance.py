r"""ctx_provenance.py - G67 (moved from ext_tools/provenance.py so label_emit and the measurements share one definition). Who chooses the code an external call runs? (context for Reentrancy)

A call can only be re-entered by an attacker if the attacker chooses the callee's code. G55 split
callees into "untrusted" (caller/param) and "configured" (a state variable) and the split did not
replicate. The flaw: a state variable is not one thing. It is ADMIN-chosen if every write to it is in
a constructor / initializer or a function behind an access check, and USER-chosen if any function
without an access check writes it, or it is an element of a mapping/array the caller indexes with
their own address. Fixed before measuring:

  USER   msg.sender, a parameter, a local derived from one, a state variable some unguarded function
         writes, an element of a storage collection indexed by msg.sender / a parameter whose element
         is written by an unguarded function; or a hook-capable transfer (ERC721/1155 safeTransferFrom,
         _safeMint, ERC777 send) whose recipient is USER
  ADMIN  a constant / immutable, a state variable written only in constructor / initializer / guarded
         functions, the result of a getter/registry call (getContract(...), fei())
  INERT  ETH .transfer / .send (2300 gas)
  NONE   no external call in the function text
A function's provenance is the most dangerous of its calls: USER > ADMIN > INERT > NONE.
"""
import re, sys
import os as _os
sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from acc_v11 import GUARD_MOD, split_decl

CALLER = re.compile(r'^\s*(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\)|tx\s*\.\s*origin)\s*$')
VIEWISH = {'balanceOf', 'allowance', 'totalSupply', 'decimals', 'symbol', 'name', 'getReserves', 'add', 'sub',
           'mul', 'div', 'mod', 'length', 'push', 'pop', 'toString', 'encode', 'encodePacked', 'decode',
           'owner', 'price', 'getPrice', 'latestAnswer', 'latestRoundData', 'isContract', 'current',
           'increment', 'decrement', 'contains', 'at', 'get', 'set', 'remove', 'tryAdd', 'trySub', 'max', 'min'}
HOOK = {'safeTransferFrom', 'safeTransfer', '_safeMint', 'safeMint', 'safeBatchTransferFrom', 'send', 'operatorSend'}
# receiver.method(  with receiver possibly a cast  I(x).m(  or a chain a.b[c].d.m(
CALLRE = re.compile(r'((?:(?:[A-Z]\w*|payable|address)\s*\(\s*[^()\n]{1,120}?\s*\))|(?:[A-Za-z_]\w*(?:\s*(?:\.\s*[A-Za-z_]\w*|\[[^\]\n]{0,80}\]))*))'
                    r'\s*\.\s*([A-Za-z_]\w*)\s*(\{[^}]*\}|\.\s*value\s*\([^)]*\)|\.\s*gas\s*\([^)]*\))*\s*\(')
LIB_RECV = re.compile(r'^(?:SafeMath|SafeERC20|Address|Math|Strings|ECDSA|MerkleProof|abi|super|this|type)\b')


def params(decl):
    m = re.search(r'\(([^)]*)\)', decl)
    out = set()
    for p in (m.group(1).split(',') if m else []):
        t = re.findall(r'[A-Za-z_]\w*', p)
        if len(t) >= 2: out.add(t[-1])
    return out


class FileCtx:
    """state variables, their writers, constants/immutables - text level, for one (cleaned) file."""
    def __init__(self, text):
        self.text = text
        self.const = set(re.findall(r'\b(?:constant|immutable)\s+([A-Za-z_]\w*)\s*(?:=|;)', text))
        self.funcs = []                                  # (decl, body, guarded)
        # G68: before 0.4.22 the constructor is the function NAMED LIKE ITS CONTRACT (function Ownable()).
        self.contracts = set(re.findall(r'\b(?:contract|library)\s+([A-Za-z_]\w*)', text))
        # G72: `modifier onlyowner {` (no parameter list, 0.4) is a modifier too
        for m in re.finditer(r'\b(function\s*\w*|constructor|modifier\s+\w+)\s*([({])', text):
            b = m.end() - 1 if m.group(2) == '{' else text.find('{', m.end())
            s = -1 if m.group(2) == '{' else text.find(';', m.end())
            if b == -1 or (s != -1 and s < b): continue
            d, e = 0, None
            for i in range(b, len(text)):
                if text[i] == '{': d += 1
                elif text[i] == '}':
                    d -= 1
                    if d == 0: e = i; break
            if e is None: continue
            decl, body = text[m.start():b], text[b:e + 1]
            fname = m.group(1).split()[-1] if m.group(1).startswith('function') else ''
            ctor = (m.group(1).startswith('constructor') or fname in self.contracts or
                    re.search(r'\binitiali[sz]e\w*\b|\binitializer\b', decl))
            # G72: the 0.4 form `if (msg.sender != owner) throw;` / `if (owner != msg.sender) revert();` is a check too
            guarded = bool(ctor or GUARD_MOD.search(decl) or m.group(1).startswith('modifier') or
                           re.search(r'\b(?:internal|private)\b', decl) or
                           re.search(r'require\s*\(\s*(?:msg\s*\.\s*sender|_msgSender\(\))\s*==|'
                                     r'require\s*\(\s*[\w.\[\]]+\s*==\s*(?:msg\s*\.\s*sender|_msgSender\(\))|'
                                     r'if\s*\(\s*(?:msg\s*\.\s*sender|_msgSender\(\))\s*!=|'
                                     r'if\s*\(\s*[\w.\[\]]+\s*!=\s*(?:msg\s*\.\s*sender|_msgSender\(\))|'
                                     r'\bonly\w*\s*\(|hasRole\s*\(|_checkOwner|_onlyOwner', body))
            self.funcs.append((decl, body, guarded))
        # G72: a modifier is an access check if its body compares the sender, whatever it is named
        # (`only(newOwner)`, `only_owner`, `onlyowner`); functions using one are guarded.
        sender_cmp = re.compile(r'(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\)|tx\s*\.\s*origin)\s*(?:==|!=)|'
                                r'(?:==|!=)\s*(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\)|tx\s*\.\s*origin)')
        self.guard_mods = {re.match(r'\s*modifier\s+(\w+)', d).group(1) for d, b, g in self.funcs
                           if d.lstrip().startswith('modifier') and sender_cmp.search(b)}
        if self.guard_mods:
            gm = re.compile(r'\b(?:' + '|'.join(map(re.escape, self.guard_mods)) + r')\b')
            self.funcs = [(d, b, g or bool(not d.lstrip().startswith('modifier') and gm.search(d.split(')', 1)[-1] if ')' in d else d)))
                          for d, b, g in self.funcs]
        self._w = {}

    def written_by_user(self, var):
        """True if some unguarded, non-internal function assigns var (var, var[..], var.x, var[..].x)."""
        if var in self._w: return self._w[var]
        pat = re.compile(r'(?<![\w.])' + re.escape(var) + r'\s*(?:\[[^\]\n]*\]\s*|\.\s*\w+\s*)*(?:=(?!=)|\.push\s*\()')
        self._w[var] = any(not g and pat.search(b) for _d, b, g in self.funcs)
        return self._w[var]


def recv_class(expr, ps, locals_, fctx, depth=0):
    e = re.sub(r'\s+', '', expr)
    m = re.match(r'^(?:payable|address|[A-Z]\w*)\((.*)\)$', e)       # strip one cast
    if m: e = m.group(1)
    if CALLER.match(e): return 'USER'
    base = re.split(r'[.\[(]', e)[0]
    if not base: return 'ADMIN'
    if base in ps: return 'USER'
    if '[' in e:
        idx = re.findall(r'\[([^\]]*)\]', e)
        if any(CALLER.match(i) or i in ps for i in idx) and fctx.written_by_user(base): return 'USER'
    if base in locals_ and depth < 2:
        return recv_class(locals_[base], ps, locals_, fctx, depth + 1)
    if e.endswith(')') and '(' in e: return 'ADMIN'                 # getter / registry result
    if base in fctx.const: return 'ADMIN'
    return 'USER' if fctx.written_by_user(base) else 'ADMIN'


def provenance(func_text, fctx):
    decl, rest = split_decl(func_text)
    ps = params(decl)
    locals_ = {m.group(1): m.group(2) for m in re.finditer(
        r'\b[A-Za-z_]\w*(?:\s+(?:payable|memory|storage))?\s+([a-z_]\w*)\s*=\s*([^;]+);', rest)}
    best = 'NONE'; rank = {'NONE': 0, 'INERT': 1, 'ADMIN': 2, 'USER': 3}
    for m in CALLRE.finditer(rest):
        recv, meth, opts = m.group(1), m.group(2), m.group(3) or ''
        # 0.4 syntax `x.call.value(v)(...)` / `x.call.gas(g).value(v)(` : the chain ends in .call
        cm = re.match(r'^(.*?)\s*\.\s*call(?:\s*\.\s*(?:gas|value)\s*\([^)]*\))*$', recv.strip())
        if meth in ('value', 'gas') and cm:
            recv, meth = cm.group(1), 'call'
        if meth in VIEWISH or LIB_RECV.match(recv.strip()): continue
        if meth in ('transfer', 'send'):
            arg = rest[m.end():rest.find(')', m.end()) + 1]
            if ',' not in arg:                       # one argument: ETH send with 2300 gas
                if rank['INERT'] > rank[best]: best = 'INERT'
                continue
        if meth in HOOK:
            args = rest[m.end():m.end() + 200].split(';')[0]
            parts = [a.strip() for a in args.split(',')]
            rcpt = parts[1] if meth in ('safeTransferFrom', 'safeBatchTransferFrom') and len(parts) > 1 else parts[0]
            if recv_class(rcpt, ps, locals_, _CTX[0], 0) == 'USER':
                return 'USER'
        k = recv_class(recv, ps, locals_, _CTX[0])
        if rank[k] > rank[best]: best = k
        if best == 'USER': return best
    return best


_CTX = [None]


LOWVAL = re.compile(r'\.\s*call\s*(?:\{[^}]*\bvalue\s*:|\.\s*value\s*\(|(?:\.\s*gas\s*\([^)]*\)\s*)\.\s*value\s*\()')


def _state_write_after(rest, pos, ps):
    """a write to STATE after pos: member/index assignment, or a bare assignment to a name that is neither a
    parameter nor a local declared in this function (`uint x = ...`, `(bool ok, ) = ...`)."""
    decl_locals = set(re.findall(r'\b(?:u?int\d*|bool|address(?:\s+payable)?|bytes\d*|string|[A-Z]\w*)'
                                 r'(?:\s+(?:memory|storage|calldata|payable))?\s+([A-Za-z_]\w*)\s*(?:=|;|,|\))', rest))
    after = rest[pos:]
    for m in re.finditer(r'(?<![\w.])([A-Za-z_]\w*)\s*((?:\[[^\]\n]{0,120}\]|\.\s*[A-Za-z_]\w*)*)\s*(=(?!=)|\+=|-=|\+\+|--)', after):
        name, sel = m.group(1), m.group(2)
        if name in ps or name in decl_locals or name in ('success', 'ok', 'sent'): continue
        if re.match(r'(?:u?int\d*|bool|address|bytes\d*|string|memory|storage|return)$', name): continue
        if sel or name not in decl_locals:
            return True
    return False


def lowval_user(func_text, fctx, need_write=False):
    """True if a value-carrying low-level call targets a USER-chosen address (the project's core definition);
    with need_write, only if state is written after that call."""
    decl, rest = split_decl(func_text)
    ps = params(decl)
    locals_ = {m.group(1): m.group(2) for m in re.finditer(
        r'\b[A-Za-z_]\w*(?:\s+(?:payable|memory|storage))?\s+([a-z_]\w*)\s*=\s*([^;]+);', rest)}
    for m in LOWVAL.finditer(rest):
        head = rest[:m.start()]
        r = re.search(r'((?:(?:[A-Z]\w*|payable|address)\s*\(\s*[^()\n]{1,120}?\s*\))|[A-Za-z_]\w*(?:\s*(?:\.\s*[A-Za-z_]\w*|\[[^\]\n]{0,80}\]))*)\s*$', head)
        if r and recv_class(r.group(1), ps, locals_, fctx) == 'USER':
            if not need_write or _state_write_after(rest, m.end(), ps):
                return True
    return False


def classify(func_text, fctx):
    _CTX[0] = fctx
    return provenance(func_text, fctx)


_SENDER = r'(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\))'
GUARD_BODY = re.compile(r'require\s*\(\s*' + _SENDER + r'\s*==|require\s*\(\s*[\w.\[\]()]+\s*==\s*' + _SENDER +
                        r'|if\s*\(\s*' + _SENDER + r'\s*!=|if\s*\(\s*[\w.]+\s*!=\s*' + _SENDER + r'|hasRole\s*\(|_checkOwner|'
                        r'\bonly\w*\s*\(\s*\)|isOwner\s*\(|require\s*\(\s*\w*(?:auth|admin|owner|operator)\w*\s*\[\s*' + _SENDER, re.I)


def _uses_guard_mod(decl, fctx):
    mods = getattr(fctx, 'guard_mods', set())
    tail = decl.split(')', 1)[-1] if ')' in decl else decl
    return bool(mods and re.search(r'\b(?:' + '|'.join(map(re.escape, mods)) + r')\b', tail))


def access_checked(func_text, fctx):
    """G69: the function carries an access check - an access modifier, a sender comparison or role check in the
    body, or it is a constructor / initializer / 0.4 named constructor."""
    decl, rest = split_decl(func_text)
    fn = re.search(r'\bfunction\s+(\w+)', decl)
    if fn and fn.group(1) in fctx.contracts:
        return True
    if re.match(r'\s*constructor\b', decl) or re.search(r'\binitiali[sz]e\w*\b|\binitializer\b', decl):
        return True
    return bool(GUARD_MOD.search(decl) or GUARD_BODY.search(rest) or _uses_guard_mod(decl, fctx))



def ecrecover_zero_exploitable(func_text):
    """G78: an unchecked ecrecover() == 0 is exploitable only when the recovered address is compared with a
    CALLER-SUPPLIED address and state keyed by that address is then changed - the transferProxy/approveProxy CVEs:
    `if (_from != ecrecover(h, v, r, s)) revert(); ... balances[_from] -= ...` lets _from = address(0) with a junk
    signature spend what address(0) holds. A view/constant function, or a comparison with stored data, loses nothing."""
    decl, rest = split_decl(func_text)
    if re.search(r'\b(view|pure|constant)\b', decl):
        return False
    ps = params(decl)
    for m in re.finditer(r'([A-Za-z_]\w*)(?:\s*\[[^\]]*\])?\s*(?:==|!=)\s*ecrecover\s*\(|ecrecover\s*\([^;]*?\)\s*(?:==|!=)\s*([A-Za-z_]\w*)', rest):
        v = m.group(1) or m.group(2)
        if v in ps and re.search(r'\b\w+\s*\[\s*' + re.escape(v) + r'\s*\](?:\s*\[[^\]]*\])*\s*(?:-=|\+=|=(?!=))', rest):
            return True
    return False
