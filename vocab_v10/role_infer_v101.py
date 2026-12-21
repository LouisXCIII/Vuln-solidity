"""role_infer v10.1 (separate file; role_infer.py stays v10.0 = sha f823196e, the version pinned by u1/PREREG_V10.md).
Deterministic identifier-role inference for Solidity source text (no compiler needed; works on parse-only inputs and on
truncated/partial files). Gives every identifier OCCURRENCE a role from declarations in the WHOLE file, with scope:
function parameters / locals shadow state variables inside their function.

ROLES (role id = index):
 0 NONE (keyword, operator, literal, punctuation)      1 STATE         2 STATE_CONST (constant/immutable)
 3 PARAM          4 LOCAL          5 RETURN_VAR (named return)       6 FUNC_PUBLIC (public/external)
 7 FUNC_INTERNAL (internal/private)                    8 MODIFIER      9 EVENT        10 ERROR
11 TYPE (contract/interface/library/struct/enum/user type)            12 MEMBER (x.name where x is not `this`/super)
13 UNKNOWN_IDENT (no declaration in the file and no convention applies: lowercase non-call names, e.g. inherited state)
v10.1: names not declared in the file get a role from syntax/naming convention (emit X -> EVENT, revert X -> ERROR,
ALL_CAPS -> STATE_CONST, CapWords -> TYPE, f( -> FUNC_*); for-loop / Yul let / try-returns / catch variables are LOCAL;
header scan only counts names at paren depth 0 as modifiers; CapWords calls in a constructor header are base TYPEs.

API: occurrences(text) -> list of (line_no, name, role_id) in source order, strings and comments skipped.
"""
import re

ROLES = ['NONE', 'STATE', 'STATE_CONST', 'PARAM', 'LOCAL', 'RETURN_VAR', 'FUNC_PUBLIC', 'FUNC_INTERNAL', 'MODIFIER', 'EVENT',
         'ERROR', 'TYPE', 'MEMBER', 'UNKNOWN_IDENT']
R = {n: i for i, n in enumerate(ROLES)}

LEX = re.compile(r'''//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|0x[0-9a-fA-F]+|\d[\d_]*(?:\.\d+)?(?:[eE]-?\d+)?|[A-Za-z_$][\w$]*|\n|\*\*=?|<<=?|>>=?|==|!=|<=|>=|&&|\|\||\+\+|--|\+=|-=|\*=|/=|%=|\|=|&=|\^=|=>|:=|[^\sA-Za-z_0-9]''', re.S)
CAPS = re.compile(r'^_*[A-Z][A-Z0-9_]*[A-Z0-9]$')   # ALL_CAPS (>= 2 chars) -> constant by convention
ELEM = re.compile(r'^(?:u?int\d*|bytes\d*|address|bool|string|byte|fixed\w*|ufixed\w*|var)$')
KW_STOP = {'function', 'modifier', 'event', 'error', 'struct', 'enum', 'using', 'constructor', 'fallback', 'receive', 'pragma',
           'import', 'contract', 'interface', 'library', 'abstract', 'return', 'returns', 'if', 'else', 'for', 'while', 'do',
           'emit', 'require', 'assert', 'revert', 'delete', 'new', 'try', 'catch', 'unchecked', 'assembly', 'break', 'continue',
           'throw', 'is', 'type'}
DECL_MODS = {'public', 'private', 'internal', 'external', 'constant', 'immutable', 'override', 'transient', 'memory', 'storage',
             'calldata', 'payable', 'indexed', 'virtual'}
CONTAINERS = {'contract', 'interface', 'library'}
RESERVED = set('''abi abstract addmod address anonymous as assembly assert balance basefee blobbasefee blobhash block blockhash bool break byte
bytes calldata call callcode catch chainid code codehash coinbase constant constructor continue contract creationCode data decode
default delegatecall delete difficulty do ecrecover else emit encode encodeCall encodePacked encodeWithSelector encodeWithSignature
enum error event external fallback false finney fixed for from function gas gasleft gaslimit gasprice gwei hex if immutable import
indexed interface interfaceId internal is keccak256 length let library mapping max memory min modifier msg mulmod new now number
origin override payable pop pragma prevrandao private public pure push receive require return returns revert ripemd160
runtimeCode selector selfdestruct send sender sha256 sha3 sig solidity staticcall storage string struct suicide super szabo this
throw timestamp transient transfer true try tx type ufixed uint unchecked unicode using value var view virtual wei ether seconds
minutes hours days weeks years while _ mload mstore mstore8 sload sstore tload tstore extcodesize returndatasize
returndatacopy calldataload calldatasize calldatacopy codesize codecopy create create2 extcodehash extcodecopy iszero gt lt eq and or
xor not shl shr sar byte keccak256 mcopy'''.split())


def lex(text):
    """yield (line_no, tok) skipping comments; strings become '<STR>'"""
    line = 1
    for m in LEX.finditer(text):
        t = m.group()
        if t == '\n': line += 1; continue
        if t.startswith('//'): continue
        if t.startswith('/*'): line += t.count('\n'); continue
        if t[0] in '"\'': yield line, '<STR>'; continue
        yield line, t


def _is_ident(t): return bool(re.match(r'^[A-Za-z_$][\w$]*$', t))


def _decl_name(stmt, user_types):
    """stmt: list of tokens of a declaration-like statement (no trailing ';'). Return (name, is_const) if it declares a variable."""
    if not stmt or stmt[0] in KW_STOP: return None
    head = stmt[0]
    if not (ELEM.match(head) or head == 'mapping' or head in user_types or (_is_ident(head) and head[0].isupper())): return None
    # cut initialiser
    cut = stmt.index('=') if '=' in stmt else len(stmt)
    body = stmt[:cut]
    # skip balanced brackets/parens (mapping(...), arrays [..])
    depth = 0; cands = []
    for t in body:
        if t in '([': depth += 1; continue
        if t in ')]': depth -= 1; continue
        if depth == 0 and _is_ident(t) and t not in DECL_MODS and not ELEM.match(t) and t != 'mapping':
            cands.append(t)
    if len(cands) < 1: return None
    name = cands[-1]
    if name == head: return None
    return name, ('constant' in body or 'immutable' in body)


def _params(tokens, user_types):
    """tokens inside a parameter list (without outer parens) -> names declared"""
    out, cur, depth = [], [], 0
    for t in tokens + [',']:
        if t in '([': depth += 1
        elif t in ')]': depth -= 1
        if t == ',' and depth == 0:
            ids = [x for x in cur if _is_ident(x) and x not in DECL_MODS and not ELEM.match(x) and x != 'mapping']
            if len(ids) >= 1 and len(cur) >= 2:
                # last identifier is a name only if it is not the type itself (unnamed params: `uint256`, `IERC20`)
                cand = ids[-1]
                typ_ok = ELEM.match(cur[0]) or cur[0] == 'mapping' or cur[0] in user_types or cur[0][0].isupper()
                if typ_ok and cand != cur[0]: out.append(cand)
            cur = []
        else:
            cur.append(t)
    return out


def occurrences(text):
    toks = list(lex(text))
    T = [t for _, t in toks]
    n = len(T)
    # ---- pass 1: file-level declarations
    user_types, funcs, mods, events, errors, state, consts = set(), {}, set(), set(), set(), set(), set()
    for i, t in enumerate(T):
        if t in CONTAINERS or t in ('struct', 'enum'):
            if i + 1 < n and _is_ident(T[i + 1]): user_types.add(T[i + 1])
            if t in CONTAINERS:
                j = i + 2
                if j < n and T[j] == 'is':
                    j += 1
                    while j < n and T[j] != '{':
                        if _is_ident(T[j]) and (j == 0 or T[j - 1] in ('is', ',')): user_types.add(T[j])
                        j += 1
    # walk with brace depth to find contract-level statements
    i, depth, ctx = 0, 0, []          # ctx: stack of (kind, depth_at_open)
    fn_scopes = []                    # (start_tok, end_tok, set(params), set(locals), set(returns))
    while i < n:
        t = T[i]
        if t in CONTAINERS and i + 1 < n and _is_ident(T[i + 1]):
            j = i
            while j < n and T[j] != '{' and T[j] != ';': j += 1
            if j < n and T[j] == '{': ctx.append(('contract', depth)); depth += 1; i = j + 1; continue
            i = j + 1; continue
        in_contract_body = bool(ctx) and ctx[-1][0] == 'contract' and depth == ctx[-1][1] + 1
        if in_contract_body and t in ('function', 'modifier', 'constructor', 'fallback', 'receive', 'event', 'error', 'struct', 'enum', 'using'):
            kind = t; name = T[i + 1] if i + 1 < n and _is_ident(T[i + 1]) and t in ('function', 'modifier', 'event', 'error') else None
            # header up to '{' or ';'
            j = i + 1
            while j < n and T[j] not in ('{', ';'): j += 1
            header = T[i:j]
            if kind in ('event', 'error') and '(' in header:                      # event/error parameter names -> PARAM
                p0 = header.index('('); fn_scopes.append((i, j, set(_params(header[p0 + 1:-1] if header[-1] == ')' else header[p0 + 1:], user_types)), set(), set()))
            if kind == 'event' and name: events.add(name)
            if kind == 'error' and name: errors.add(name)
            if kind == 'modifier' and name: mods.add(name)
            if kind == 'function' and name:
                vis = 'public'
                for v in ('external', 'public', 'internal', 'private'):
                    if v in header: vis = v; break
                if funcs.get(name) not in ('external', 'public'): funcs[name] = vis
            if kind in ('struct', 'enum') or j >= n or T[j] == ';':
                if kind in ('struct', 'enum') and j < n and T[j] == '{':
                    d = 0
                    while j < n:
                        if T[j] == '{': d += 1
                        elif T[j] == '}':
                            d -= 1
                            if d == 0: break
                        j += 1
                i = j + 1; continue
            # function/modifier/constructor body
            params, rets = set(), set()
            if kind in ('function', 'modifier', 'constructor', 'fallback', 'receive'):
                try:
                    p0 = header.index('('); d = 0
                    for k in range(p0, len(header)):
                        if header[k] == '(': d += 1
                        elif header[k] == ')':
                            d -= 1
                            if d == 0: break
                    params = set(_params(header[p0 + 1:k], user_types))
                    if 'returns' in header:
                        r0 = header.index('returns') + 1
                        d = 0
                        for k2 in range(r0, len(header)):
                            if header[k2] == '(': d += 1
                            elif header[k2] == ')':
                                d -= 1
                                if d == 0: break
                        rets = set(_params(header[r0 + 1:k2], user_types))
                except ValueError:
                    pass
            # body extent
            d, k = 0, j
            while k < n:
                if T[k] == '{': d += 1
                elif T[k] == '}':
                    d -= 1
                    if d == 0: break
                k += 1
            locs = set()
            # local declarations: statement starts after '{', ';', '}' or '('(tuple)
            s = j + 1; cur = []
            for q in range(j + 1, min(k, n)):
                x = T[q]
                if x in (';', '{', '}'):
                    if cur and cur[0] == 'for' and len(cur) > 1 and cur[1] == '(': cur = cur[2:]      # for (uint i = 0; ...)
                    if cur and cur[0] == 'let' and len(cur) > 1 and _is_ident(cur[1]): locs.add(cur[1])  # Yul let x := ...
                    if cur and cur[0] in ('try', 'catch') and '(' in cur:                                 # try ... returns (T v) / catch E(T v)
                        r0 = cur.index('returns') + 1 if (cur[0] == 'try' and 'returns' in cur) else (cur.index('(') if cur[0] == 'catch' else None)
                        if r0 is not None and r0 < len(cur) and cur[r0] == '(':
                            dd = 0
                            for k3 in range(r0, len(cur)):
                                if cur[k3] == '(': dd += 1
                                elif cur[k3] == ')':
                                    dd -= 1
                                    if dd == 0: break
                            for nm in _params(cur[r0 + 1:k3], user_types): locs.add(nm)
                    if cur:
                        dn = _decl_name(cur, user_types)
                        if dn: locs.add(dn[0])
                        # tuple declaration: (bool ok, bytes memory data) = ...
                        if cur[0] == '(' and '=' in cur:
                            inner = cur[1:cur.index('=') - 1] if cur[cur.index('=') - 1] == ')' else []
                            for nm in _params(inner, user_types): locs.add(nm)
                    cur = []
                else:
                    cur.append(x)
            fn_scopes.append((i, k, params, locs, rets))
            i = k + 1; continue
        if in_contract_body and t not in ('{', '}', ';'):
            j = i
            while j < n and T[j] not in (';', '{', '}'): j += 1
            if j < n and T[j] == ';':
                dn = _decl_name(T[i:j], user_types)
                if dn: (consts if dn[1] else state).add(dn[0])
            i = j + 1 if j < n and T[j] == ';' else j
            continue
        if t == '{': depth += 1
        elif t == '}':
            depth -= 1
            if ctx and depth == ctx[-1][1]: ctx.pop()
        i += 1
    # ---- pass 2: label occurrences
    scope_at = [None] * n
    for (a, b, p, l, r) in fn_scopes:
        for q in range(a, min(b + 1, n)): scope_at[q] = (p, l, r)
    # modifier invocations in function headers (inherited modifiers such as onlyOwner / nonReentrant / whenNotPaused)
    for (a, b, p, l, r) in fn_scopes:
        if T[a] not in ('function', 'constructor', 'fallback', 'receive'): continue
        j = a
        while j < n and T[j] != '(': j += 1
        d = 0
        while j < n:
            if T[j] == '(': d += 1
            elif T[j] == ')':
                d -= 1
                if d == 0: break
            j += 1
        k = j + 1; d = 0
        while k < n and T[k] not in ('{', ';') and not (d == 0 and T[k] == 'returns'):
            x = T[k]
            if x == '(': d += 1
            elif x == ')': d -= 1
            elif d == 0 and _is_ident(x) and x not in DECL_MODS and x not in RESERVED and x not in ('view', 'pure', 'virtual'):
                # only names at paren depth 0 are invocations (arguments such as onlyRole(ADMIN) are not modifiers);
                # CapWords calls in a constructor header are base-constructor calls -> TYPE
                if x in user_types or (T[a] == 'constructor' and x[0].isupper()): user_types.add(x)
                else: mods.add(x)
            k += 1
    out = []
    for q, (ln, t) in enumerate(toks):
        if not _is_ident(t): continue
        if t in RESERVED or ELEM.match(t):
            out.append((ln, t, R['NONE'])); continue
        prev = T[q - 1] if q else ''
        if prev == '.':
            obj = T[q - 2] if q >= 2 else ''
            if obj in ('this', 'super') and t in funcs:
                role = R['FUNC_PUBLIC'] if funcs[t] in ('public', 'external') else R['FUNC_INTERNAL']
            else:
                role = R['MEMBER']
            out.append((ln, t, role)); continue
        sc = scope_at[q]
        if sc and t in sc[0]: role = R['PARAM']
        elif sc and t in sc[2]: role = R['RETURN_VAR']
        elif sc and t in sc[1]: role = R['LOCAL']
        elif t in consts: role = R['STATE_CONST']
        elif t in state: role = R['STATE']
        elif t in funcs: role = R['FUNC_PUBLIC'] if funcs[t] in ('public', 'external') else R['FUNC_INTERNAL']
        elif t in mods: role = R['MODIFIER']
        elif t in events: role = R['EVENT']
        elif t in errors: role = R['ERROR']
        elif t in user_types: role = R['TYPE']
        else:
            # not declared in this file (inherited / imported): Solidity naming conventions + syntax context
            nxt = T[q + 1] if q + 1 < n else ''
            if prev in ('emit', 'event'): role = R['EVENT']                 # 'event'/'error': file-level declarations
            elif prev in ('revert', 'error'): role = R['ERROR']
            elif CAPS.match(t) and ('_' in t.strip('_') or not (nxt in ('(', '.') or _is_ident(nxt) or
                                    (nxt == '[' and q + 2 < n and T[q + 2] == ']'))): role = R['STATE_CONST']   # IERC20 x / IERC20(a) stay TYPE
            elif t.lstrip('_')[:1].isupper(): role = R['TYPE']
            elif nxt == '(': role = R['FUNC_INTERNAL'] if t.startswith('_') else R['FUNC_PUBLIC']
            else: role = R['UNKNOWN_IDENT']
        out.append((ln, t, role))
    return out


if __name__ == '__main__':
    demo = '''pragma solidity ^0.8.0;
contract Vault is Ownable {
    mapping(address => uint256) public balances;
    uint256 public constant FEE = 30;
    IERC20 immutable token;
    event Withdrawn(address indexed who, uint256 amount);
    error TooMuch(uint256 asked);
    modifier onlyKeeper() { require(msg.sender == keeper, "k"); _; }
    function withdraw(uint256 amount) external nonReentrant returns (bool ok) {
        uint256 bal = balances[msg.sender];
        if (amount > bal) revert TooMuch(amount);
        (bool s, ) = msg.sender.call{value: amount}("");
        balances[msg.sender] = bal - amount;
        token.transfer(msg.sender, _fee(amount));
        emit Withdrawn(msg.sender, amount);
    }
    function _fee(uint256 x) internal pure returns (uint256) { return x * FEE / 10000; }
}'''
    for o in occurrences(demo): print(o[0], o[1], ROLES[o[2]])
