"""tod_typed.py (2026-12-22) - rules v15: narrow TOD shapes decided on solc's typed AST.

Each public entry of each most-derived contract is walked in order. Modifiers, internal calls and library calls are followed, and every
value carries the set of sources it was computed from. Shapes (each has its own pid, so one can be dropped without touching the others):

  TOD_V15_SWAP_ZERO     a DEX swap whose minimum output is 0 (or 1), in a function that anybody can call
  TOD_V15_SWAP_QUOTE    the same, but the minimum is computed from the pool price read in the same transaction,
                         or the output of a direct pair.swap is computed from the reserves and compared with nothing
  TOD_V15_FEE_SWAP      the zero or same-transaction minimum sits in the fee swap of a token's own transfer
  TOD_V15_SWAP_ROLE     zero or same-transaction minimum, but only an owner / keeper can call
  TOD_V15_LIQ_ZERO      liquidity added or removed with every minimum 0, anybody can call, no alert above in the same function
  TOD_V15_HASH_PRIZE    a prize goes to whoever sends the preimage of a stored hash; the answer is not bound to its sender
  TOD_V15_SELLER_PRICE  the buyer's tokens are pulled at a stored price that the seller can still change; the buyer passes no limit

Silent when any number that the caller, an oracle or storage supplies is compared with what the swap returned, with a balance read after
it, or with the quote; when the caller passes a parameter named like a bound; when a fixed amount has to be paid out afterwards or a loan repaid;
when the contract is named as a part (adapter, module, library) of another one that may hold the limit.
Everything else is an abstention, not a "safe" verdict. Definition: human_gold_v1/build_kit.DEF['TOD'] + A11 + A23; louis has not yet
decided whether slippage counts as TOD (point T1).

Flag RULES_V15_TOD (default 0). Off: detect() returns []. Nothing here is wired into the analyzer.
  facts, status = analyze({'a.sol': source})        # [finding, ...] or (None, reason) = abstain
  facts = findings([ast], [source], (0, 8, 19))     # from compact ASTs
"""
import os
import re
import sys

PIDS = ('TOD_V15_SWAP_ZERO', 'TOD_V15_SWAP_QUOTE', 'TOD_V15_FEE_SWAP', 'TOD_V15_SWAP_ROLE', 'TOD_V15_LIQ_ZERO', 'TOD_V15_HASH_PRIZE',
        'TOD_V15_SELLER_PRICE')
CLASS = dict.fromkeys(PIDS, 'TOD')
MAX_DEPTH, MAX_NODES = 12, 40000

# position(s) of the minimum in well-known DEX functions, by name and argument count
_MIN_ARG = {
    ('swapExactTokensForTokens', 5): (1,), ('swapExactTokensForETH', 5): (1,), ('swapExactETHForTokens', 4): (0,),
    ('swapExactTokensForTokensSupportingFeeOnTransferTokens', 5): (1,), ('swapExactTokensForETHSupportingFeeOnTransferTokens', 5): (1,),
    ('swapExactETHForTokensSupportingFeeOnTransferTokens', 4): (0,), ('swapExactTokensForAVAX', 5): (1,), ('swapExactAVAXForTokens', 4): (0,),
    ('swapExactTokensForTokens', 4): (1,),                                  # Uniswap SwapRouter02
    ('exchange', 4): (3,), ('exchange', 5): (3,), ('exchange_underlying', 4): (3,),
    ('remove_liquidity_one_coin', 3): (2,), ('swapExactAmountIn', 5): (3,),
    ('ethToTokenSwapInput', 2): (0,), ('tokenToEthSwapInput', 3): (1,), ('ethToTokenTransferInput', 3): (0,),
    ('swapTokenToEther', 3): (2,), ('swapEtherToToken', 2): (1,), ('swapTokenToToken', 4): (3,),
}
_LIQ_ARG = {
    ('addLiquidity', 8): (4, 5), ('addLiquidityETH', 6): (2, 3), ('addLiquidityAVAX', 6): (2, 3), ('removeLiquidity', 7): (3, 4),
    ('removeLiquidityETH', 6): (2, 3), ('removeLiquidityETHSupportingFeeOnTransferTokens', 6): (2, 3), ('add_liquidity', 2): (1,),
    ('remove_liquidity', 2): (1,),
}
_SWAP_NAME = re.compile(r'^(?:swap|exchange|exact(?:Input|Output)|convert|trade|sell|buy)', re.I)
_LIQ_NAME = re.compile(r'liquidity', re.I)
_MIN_NAME = re.compile(r'^_*min(?:imum)?(?=[A-Z_]|$)|Min(?:imum)?$|OutMin|MinOut|min_?dy|minReturn|MinimumOut|amountOutMin', re.I)
_BOUND_PARAM = re.compile(r'(?:^|_)min|Min|[sS]lip|[lL]imit|[eE]xpected|(?:^|_)max|Max|[wW]orst|[tT]oleran|[qQ]uoted|[tT]hreshold'
                          r'|[tT]oAmount|[aA]mount(?:Of)?Out|[dD]e?stAmount|[oO]utAmount|[bB]uyAmount|[rR]eturnAmount|[rR]eceiveAmount')
_CALLBACK = re.compile(r'^(?:executeOperation|onFlashLoan|receiveFlashLoan|callFunction|clipperCall|\w*(?:V2|V3|Swap|Flash)Call(?:back)?|\w+Call)$')    # a loan has to be repaid
_PART = re.compile(r'Adapt[eo]r|Source|Connector|Module|Lib(?:rary)?(?:$|[A-Z_])')           # called by another contract that holds the limit
_PRICE_CHECK = re.compile(r'price|manipul|slippage|deviat|twap|oracle|threshold|treshold', re.I)
_QUOTE = {'getAmountsOut', 'getAmountsIn', 'getAmountOut', 'getAmountIn', 'getReserves', 'slot0', 'get_dy', 'get_dy_underlying',
          'calc_token_amount', 'calc_withdraw_one_coin', 'getExpectedReturn', 'getEthToTokenInputPrice', 'getTokenToEthInputPrice',
          'quoteExactInput', 'quoteExactInputSingle', 'getExpectedRate'}
_MATH = re.compile(r'^_?(?:try)?(?:add|sub|mul|div|mod|divCeil|mulDiv\w*|sqrt|min|max|average|to[UI]int\d*|safe(?:Add|Sub|Mul|Div|Mod))$', re.I)
_LIBFN = re.compile(r'^_?(?:getAmounts?(?:Out|In)|getReserves|sortTokens|pairFor|quote)$')
_HASH = ('keccak256', 'sha3', 'sha256', 'ripemd160')
_TRANSFER = {'transfer', 'transferFrom', 'safeTransfer', 'safeTransferFrom'}


class TooBig(Exception):
    pass


def tid(n):
    return ((n or {}).get('typeDescriptions') or {}).get('typeIdentifier') or ''


def tstr(n):
    return ((n or {}).get('typeDescriptions') or {}).get('typeString') or ''


def walk(n):
    if isinstance(n, dict):
        if 'nodeType' in n:
            yield n
        for k, v in n.items():
            if k != 'typeDescriptions' and isinstance(v, (dict, list)):
                yield from walk(v)
    elif isinstance(n, list):
        for x in n:
            yield from walk(x)


def params(f):
    return ((f.get('parameters') or {}).get('parameters')) or []


def returns(f):
    return ((f.get('returnParameters') or {}).get('parameters')) or []


def sig(f):
    return f.get('name') or f.get('kind') or '', tuple(re.sub(r' (?:memory|calldata|storage \w+)', '', tstr(p)) for p in params(f))


def untuple(e):
    while e and e.get('nodeType') == 'TupleExpression' and len(e.get('components') or []) == 1 and not e.get('isInlineArray'):
        e = e['components'][0]
    return e


def callee(call):
    """(called expression, value expression or None) of f(..), f{value: v}(..), f.value(v).gas(g)(..)."""
    e, value = untuple(call.get('expression') or {}), None
    while True:
        if e.get('nodeType') == 'FunctionCallOptions':
            value = dict(zip(e.get('names') or [], e.get('options') or [])).get('value', value)
            e = untuple(e['expression'])
        elif e.get('nodeType') == 'FunctionCall' and (e.get('expression') or {}).get('memberName') in ('value', 'gas') \
                and 't_function' in tid(e['expression'].get('expression')):
            if e['expression']['memberName'] == 'value':
                value = (e.get('arguments') or [None])[0]
            e = untuple(e['expression']['expression'])
        else:
            return e, value


class Val:
    """at = sources, f = the condition this value stands for, fields = values of struct members, num = literal number."""
    __slots__ = ('at', 'f', 'fields', 'num', 'loc')

    def __init__(self, at=(), f=None, fields=None, num=None, loc=None):
        self.at, self.f, self.fields, self.num, self.loc = frozenset(at), f, fields, num, loc
        if len(self.at) > 500: raise TooBig()


NONE = Val()


def flat(at):
    """Sources of a mapping key; a stored value inside it keeps only its own direct key sources, so that chains of lookups do not grow."""
    return frozenset(a if not isinstance(a, tuple) or a[0] != 'ST' else ('ST', a[1], frozenset(x for x in a[2] if not isinstance(x, tuple) or x[0] != 'ST'), a[3], a[4]) for a in at)


def join(*vs):
    vs = [v for v in vs if v is not None]
    return Val(frozenset().union(*[v.at for v in vs])) if vs else NONE


class Unit:
    def __init__(self, asts, sources):
        self.raw, self.node, self.owner = {}, {}, {}
        for a, s in zip(asts, sources):
            self.raw[a['src'].split(':')[2]] = s.encode('utf-8', 'replace')
        self.contracts = [n for a in asts for n in a.get('nodes', []) if n.get('nodeType') == 'ContractDefinition']
        for n in walk(asts):
            if 'id' in n:
                self.node[n['id']] = n
        for c in self.contracts:
            for m in c.get('nodes', []):
                self.owner[m.get('id')] = c
        based = {b for c in self.contracts for b in (c.get('linearizedBaseContracts') or [])[1:]}
        self.leaves = [c for c in self.contracts if c.get('contractKind', 'contract') == 'contract' and c['id'] not in based
                       and not c.get('abstract') and c.get('fullyImplemented', True)]
        self.assigned = set()                                               # state variables that some function writes
        for n in walk(asts):
            for lhs in ([n.get('leftHandSide')] if n['nodeType'] == 'Assignment' else [n.get('subExpression')] if n['nodeType'] == 'UnaryOperation' else []):
                for x in walk(lhs):
                    if x['nodeType'] == 'Identifier':
                        self.assigned.add(x.get('referencedDeclaration'))

    def text(self, n):
        a, k, i = n['src'].split(':')
        return self.raw[i][int(a):int(a) + int(k)].decode('utf-8', 'replace') if i in self.raw else ''

    def line(self, n):
        a, _, i = n['src'].split(':')
        return self.raw[i].count(b'\n', 0, int(a)) + 1


class Leaf:
    def __init__(self, unit, con):
        self.u, self.con = unit, con
        self.lin = [unit.node[i] for i in con.get('linearizedBaseContracts') or [con['id']] if i in unit.node]
        self.fns, self.mods = {}, {}
        for c in self.lin:
            for m in c.get('nodes', []):
                if m.get('nodeType') == 'FunctionDefinition' and m.get('body'):
                    self.fns.setdefault(sig(m), m)
                elif m.get('nodeType') == 'ModifierDefinition':
                    self.mods.setdefault(m['name'], m)
        self.entries = [f for f in self.fns.values() if f.get('visibility') in ('public', 'external') and not f.get('isConstructor')
                        and f.get('kind') != 'constructor' and f.get('stateMutability') not in ('view', 'pure') and not f.get('isDeclaredConst')
                        and f.get('name') != con['name']]

    def resolve(self, f, call, cur):
        own = self.u.owner.get(f['id'])
        if own is None or own.get('contractKind') == 'library' or f.get('visibility') == 'private':
            return f
        base = call.get('expression') if call.get('nodeType') == 'MemberAccess' else None
        if base is None:
            return self.fns.get(sig(f), f)
        ids = [c['id'] for c in self.lin]                                   # super.f() or Base.f()
        if base.get('name') == 'super' and (self.u.owner.get(cur['id']) or {}).get('id') in ids:
            for c in self.lin[ids.index(self.u.owner[cur['id']]['id']) + 1:]:
                for m in c.get('nodes', []):
                    if m.get('nodeType') == 'FunctionDefinition' and m.get('body') and sig(m) == sig(f):
                        return m
        return f


# ---- conditions: ('eq', a, b, both are addresses) ('ord', a, b) ('is', value) ('not', f) ('and', f, g) ('or', f, g); a, b are Val ------------------------

def facts_true(f, want=True):
    """Atoms that must hold when f is `want`: [(atom, truth)]; a disjunction stays one item."""
    if f is None:
        return []
    if f[0] == 'not':
        return facts_true(f[1], not want)
    if f[0] in ('and', 'or'):
        if (f[0] == 'and') == want:
            return facts_true(f[1], want) + facts_true(f[2], want)
        return [(('any', facts_true(f[1], want), facts_true(f[2], want)), True)]
    return [(f, want)]


def st(at):
    return [a for a in at if isinstance(a, tuple) and a[0] == 'ST']


def has_param(at):
    return any(isinstance(a, tuple) and a[0] == 'P' for a in at)


def _own_self(atom, want):
    return atom[0] == 'eq' and want and any('THIS' in x.at and st(y.at) and not has_param(y.at) for x, y in ((atom[1], atom[2]), (atom[2], atom[1])))


def role(atom, want):
    """Does this atom let only a chosen caller pass? 'ROLE', 'ITEM' (the owner of the item named by a parameter) or None."""
    k = atom[0]
    if k == 'any':
        a, b = ([role(*x) or ('ROLE' if _own_self(*x) else None) for x in s] for s in atom[1:])
        a, b = (next((r for r in s if r), None) for s in (a, b))
        return a and b and ('ITEM' if 'ITEM' in (a, b) else 'ROLE')
    if k == 'eq' and want:
        a, b = atom[1].at, atom[2].at
        for x, y in ((a, b), (b, a)):
            if x and x <= {'S', 'O'} and 'S' in x | {'S'}:
                if y <= {'S', 'O'}: return None                             # msg.sender == tx.origin
                if any(has_param(s[2]) for s in st(y)) or 'OWNEROF' in y: return 'ITEM'
                if has_param(y) and not st(y) and 'X' not in y: return None
                return 'ROLE'
        if 'SIG' in a | b: return 'ROLE'
    if k == 'eq' and not want:                                              # vaults[msg.sender] != address(0)
        own = [s for v in atom[1:3] for s in st(v.at) if 'S' in s[2]]
        zero = any(v.at <= {'Z'} for v in atom[1:3])
        return 'ROLE' if own and zero and (atom[3] or re.search(r'role|auth|admin|owner|operator|keeper|strateg|allow|white', ' '.join(s[3] for s in own), re.I)) else None
    if k == 'is' and want:
        a = atom[1].at
        if any({'S', 'O'} & s[2] for s in st(a)): return 'ROLE'
        if 'X' in a and {'S', 'O'} & a: return 'ROLE'
        if 'SIG' in a or 'CALLER' in a: return 'ROLE'
    return None


class Run:
    """One entry function, everything inlined; records swaps, comparisons, payments, writes."""

    def __init__(self, leaf, entry):
        self.leaf, self.u, self.entry = leaf, leaf.u, entry
        self.env, self.mem, self.pc = {}, {}, []                            # pc: [(facts, depth of a `return`, or None)]
        self.stack, self.rets, self.cont = [], [], []
        self.swaps, self.cmp, self.pays, self.writes, self.used = [], [], [], [], []
        self.nodes, self.t, self.quiet, self.loops = 0, 0, 0, 0
        self.calls, self.ctl = [], []                                       # ctl: does an enclosing `if` hold only for a chosen caller?
        for p in params(entry):
            self.env[p['id']] = Val({('P', p['id'])})
        self.function(entry, None)

    # -- facts on the path
    def known(self):
        return [x for fs, _ in self.pc for x in fs]

    def tick(self):
        self.t += 1
        return self.t

    # -- functions
    def function(self, f, args):
        if not f.get('body') or len(self.stack) >= MAX_DEPTH or any(s is f for s in self.stack):
            return Val({'U'})
        if f not in self.used:
            self.used.append(f)
        saved = {p['id']: self.env.get(p['id']) for p in params(f)}
        if args is not None:
            for p, a in zip(params(f), args):
                self.env[p['id']] = a
        rs = returns(f)
        for r in rs:
            self.env[r['id']] = Val({'Z'}, num=0) if not re.match('struct', tstr(r)) else Val({'Z'}, fields={})
        self.stack.append(f)
        self.rets.append([])
        math = bool(_MATH.match(f.get('name') or '') or _LIBFN.match(f.get('name') or ''))
        self.quiet += math
        mark = len(self.pc)
        self.modifiers(f, f.get('modifiers') or [])
        self.quiet -= math
        got = self.rets.pop()
        self.stack.pop()
        self.pc[mark:] = [x for x in self.pc[mark:] if x[1] is None]         # a `return` ends here
        if args is not None:
            for k, v in saved.items():
                if v is not None:
                    self.env[k] = v
        if len(rs) > 1:
            out = join(*[self.env[r['id']] for r in rs], *got)
            parts = [self.env[r['id']] for r in rs]
            tuples = [g.fields for g in got if g.fields and isinstance(g.fields.get(0), Val)]
            if tuples:
                parts = [tuples[0].get(i, NONE) if len(tuples) == 1 else join(*[t.get(i) for t in tuples]) for i in range(len(rs))]
            return Val(out.at, fields=dict(enumerate(parts)))
        if got:
            end = (f['body'].get('statements') or [{}])[-1].get('nodeType')
            if len(got) == 1 and (end == 'Return' or not rs):
                return got[0]
            return join(*got, *([] if end == 'Return' else [self.env[r['id']] for r in rs]))
        return self.env[rs[0]['id']] if rs else NONE

    def modifiers(self, f, mods):
        if not mods:
            self.block(f['body'])
            return
        d = self.u.node.get((mods[0].get('modifierName') or {}).get('referencedDeclaration'))
        if d is None or d.get('nodeType') != 'ModifierDefinition':
            self.modifiers(f, mods[1:])
            return
        d = self.leaf.mods.get(d['name'], d)
        if d not in self.used:
            self.used.append(d)
        for p, a in zip(params(d), mods[0].get('arguments') or []):
            self.env[p['id']] = self.ev(a)
        if not d.get('body'):
            self.modifiers(f, mods[1:])
            return
        self.cont.append((f, mods[1:]))
        self.block(d['body'])
        self.cont.pop()

    # -- statements; True = control does not go past it
    def block(self, b):
        if not b:
            return False
        for s in (b.get('statements') or []) if b['nodeType'] in ('Block', 'UncheckedBlock') else [b]:
            if self.stmt(s):
                return True
        return False

    def branch(self, st_, facts):
        mark = len(self.pc)
        self.pc.append((facts, None))
        before = dict(self.env)
        ends = self.block(st_)
        del self.pc[mark:]
        after, self.env = self.env, before
        return ends, after

    def merge(self, outs):
        """The environment after an `if`: what each branch that goes on left behind."""
        live = [e for ends, e in outs if not ends]
        if not live:
            return
        env = dict(live[0])
        for e in live[1:]:
            for k, v in e.items():
                o = env.get(k)
                if o is None: env[k] = v
                elif o is not v: env[k] = Val(o.at | v.at, None, o.fields if o.fields == v.fields else None, o.num if o.num == v.num else None, o.loc or v.loc)
        self.env = env

    def leaves_by_return(self, s):
        return any(n['nodeType'] in ('Return', 'Break', 'Continue') for n in walk(s))

    def stmt(self, s):
        t = s['nodeType']
        if t in ('Block', 'UncheckedBlock'):
            return self.block(s)
        if t == 'PlaceholderStatement':
            if self.cont:
                f, rest = self.cont[-1]
                saved, self.cont = self.cont, self.cont[:-1]
                self.modifiers(f, rest)
                self.cont = saved
            return False
        if t == 'ExpressionStatement':
            e = s['expression']
            self.ev(e)
            return e['nodeType'] == 'FunctionCall' and (e.get('expression') or {}).get('name') == 'revert'
        if t in ('Throw', 'RevertStatement'):
            return True
        if t == 'Return':
            if s.get('expression'):
                v = self.ev(s['expression'])
                if any(self.ctl) and 'true' in re.split(r'\W+', self.u.text(s['expression'])):                      # if (runners[i] == msg.sender) return true;
                    v = Val(v.at | {'CALLER'}, None, {k: Val(x.at | {'CALLER'}) for k, x in v.fields.items()} if v.fields else None)
                self.rets[-1].append(v)
            else:
                self.rets[-1].extend(self.env[r['id']] for r in returns(self.stack[-1])[:1])
            return True
        if t in ('Break', 'Continue'):
            return True
        if t == 'VariableDeclarationStatement':
            v = self.ev(s['initialValue']) if s.get('initialValue') else None
            ds = s.get('declarations') or []
            for i, d in enumerate(ds):
                if d:
                    x = Val({'Z'}, num=0, fields={} if 'struct' in tstr(d) else None) if v is None else self.part(v, i) if len(ds) > 1 else v
                    self.env[d['id']] = x if d.get('storageLocation') == 'storage' else Val(x.at, x.f, dict(x.fields) if x.fields is not None else None, x.num)
            return False
        if t == 'IfStatement':
            c = self.ev(s['condition'])
            yes, no = facts_true(c.f, True), facts_true(c.f, False)
            self.ctl.append(any(role(*x) == 'ROLE' for x in yes))
            a = self.branch(s['trueBody'], yes)
            b = self.branch(s['falseBody'], no) if s.get('falseBody') else (False, dict(self.env))
            self.ctl.pop()
            self.merge([a, b])
            for (ends, _), body, facts in ((a, s['trueBody'], no), (b, s.get('falseBody'), yes)):
                if ends:
                    self.pc.append((facts, len(self.stack) if self.leaves_by_return(body) else None))
            return a[0] and b[0]
        if t in ('ForStatement', 'WhileStatement', 'DoWhileStatement'):
            if s.get('initializationExpression'):
                self.stmt(s['initializationExpression'])
            c = self.ev(s['condition']) if s.get('condition') else NONE
            self.loops += 1
            out = self.branch({'nodeType': 'Block', 'statements': [s['body']] + ([s['loopExpression']] if s.get('loopExpression') else [])}, facts_true(c.f))
            self.loops -= 1
            self.merge([(False, self.env), (False, out[1])])
            return False
        if t == 'TryStatement':
            v = self.ev(s['externalCall'])
            outs = []
            for i, c in enumerate(s.get('clauses') or []):
                for j, p in enumerate(((c.get('parameters') or {}).get('parameters')) or []):
                    self.env[p['id']] = self.part(v, j) if i == 0 else Val({'U'})
                outs.append(self.branch(c['block'], []))
            self.merge(outs)
            return bool(outs) and all(e for e, _ in outs)
        if t == 'EmitStatement':
            for a in (s.get('eventCall') or {}).get('arguments') or []:
                self.ev(a)
            return False
        if t == 'InlineAssembly':
            text = self.u.text(s)
            for x in s.get('externalReferences') or []:
                for r in ([x] if 'declaration' in x else x.values()):
                    d = r.get('declaration') if isinstance(r, dict) else None
                    if d in self.env:
                        self.env[d] = Val(self.env[d].at | {'U'})
            if re.search(r'\brevert\s*\(|\breturn\s*\(', text) and re.search(r'\bif\b|switch', text):
                self.cmp.append(dict(t=self.tick(), a=frozenset({'U'}), b=frozenset({'U'}), asm=True))
            return False
        return False

    def part(self, v, i):
        if v.fields and i in v.fields:
            return v.fields[i]
        return Val(v.at, loc=None)

    # -- storage
    def state(self, d):
        return d is not None and d.get('nodeType') == 'VariableDeclaration' and d.get('stateVariable')

    def constant(self, d):
        """The value of a constant, or of a variable that only its declaration sets."""
        if d.get('value') and (d.get('constant') or d['id'] not in self.u.assigned) and not re.match(r'mapping|struct', tstr(d)):
            v = self.ev(d['value'])
            return v if v.at <= {'Z', 'C'} else None                        # deployer = msg.sender is a stored address
        return None

    def place(self, e):
        """(variable id, frozenset of key sources, name) of a storage lvalue, or None."""
        e = untuple(e)
        t = e.get('nodeType')
        if t == 'Identifier':
            d = self.u.node.get(e.get('referencedDeclaration'))
            if self.state(d):
                return (d['id'], frozenset(), d['name'], ())
            return self.env.get(e.get('referencedDeclaration'), NONE).loc
        if t == 'IndexAccess':
            b = self.place(e['baseExpression'])
            k = self.ev(e.get('indexExpression')) if e.get('indexExpression') else NONE
            return None if b is None else (b[0], b[1] | flat(k.at), b[2], b[3])
        if t == 'MemberAccess' and tstr(e['expression']).startswith('struct '):
            b = self.place(e['expression'])
            return None if b is None else (b[0], b[1], b[2] + '.' + e['memberName'], b[3] + (e['memberName'],))
        if t == 'FunctionCall':
            return self.ev(e).loc
        return None

    def read(self, loc, node):
        kept = self.mem.get((loc[0], loc[3]))
        at = {('ST', loc[0], loc[1], loc[2], loc[3])}
        return Val(at | (kept or frozenset()), loc=loc)

    def assign(self, lhs, v, op, node):
        lhs = untuple(lhs)
        if lhs is None:
            return
        if lhs['nodeType'] == 'TupleExpression':
            for i, c in enumerate(lhs.get('components') or []):
                if c:
                    self.assign(c, self.part(v, i), op, node)
            return
        if op not in ('=', None):
            v = join(self.ev(lhs), v)
        if lhs['nodeType'] == 'Identifier':
            d = self.u.node.get(lhs.get('referencedDeclaration'))
            if d is not None and not self.state(d):
                old = self.env.get(d['id'])
                if tid(d) == 't_bool' and any(self.ctl): v = Val(v.at | {'CALLER'})      # if (msg.sender == x) ok = true;
                self.env[d['id']] = join(old, v) if self.loops and old is not None and old.at else v
                return
        loc = self.place(lhs)
        if loc is not None:
            self.writes.append(dict(t=self.tick(), loc=loc, at=v.at, op=op, facts=self.known(), node=node))
            keep = {a for a in v.at if a == 'Q' or isinstance(a, tuple) and a[0] in ('R', 'BAL')}
            self.mem[loc[0], loc[3]] = self.mem.get((loc[0], loc[3]), frozenset()) | keep
            return
        if lhs['nodeType'] == 'MemberAccess':
            b = untuple(lhs['expression'])
            o = self.env.get(b.get('referencedDeclaration')) if b['nodeType'] == 'Identifier' else None
            if o is not None:
                self.env[b['referencedDeclaration']] = Val(o.at | v.at, None, dict(o.fields or {}, **{lhs['memberName']: v}))
            return
        b = lhs
        while b.get('nodeType') in ('IndexAccess', 'MemberAccess'):
            b = untuple(b.get('baseExpression') or b.get('expression'))
        if b.get('nodeType') == 'Identifier' and b.get('referencedDeclaration') in self.env:
            o = self.env[b['referencedDeclaration']]
            self.env[b['referencedDeclaration']] = Val(o.at | v.at)

    # -- expressions
    def ev(self, e):
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise TooBig()
        e = untuple(e)
        if not e:
            return NONE
        t = e['nodeType']
        if t == 'Literal':
            m = re.match(r'int_const (\d+)$', tstr(e))
            n = int(m[1]) if m else None
            return Val({'Z'} if n in (0, 1) or e.get('value') in ('0x0', '0x') else {'C'}, num=n)
        if t == 'Identifier':
            if e.get('name') == 'this' and tid(e).startswith('t_contract'): return Val({'THIS'})
            if e.get('name') == 'now' and tid(e) == 't_uint256' and e.get('referencedDeclaration', 0) not in self.u.node: return Val({'T'})
            d = self.u.node.get(e.get('referencedDeclaration'))
            if self.state(d):
                c = self.constant(d)
                if c is not None: return c
                v = self.read((d['id'], frozenset(), d['name'], ()), e)
                return Val(v.at, ('is', v) if tid(e) == 't_bool' else None, loc=v.loc)
            v = self.env.get(e.get('referencedDeclaration'), NONE)
            return v if v.f or tid(e) != 't_bool' else Val(v.at, ('is', v))
        if t == 'MemberAccess': return self.member(e)
        if t == 'IndexAccess':
            loc = self.place(e)
            if loc is not None:
                v = self.read(loc, e)
                return Val(v.at, ('is', v) if tid(e) == 't_bool' else None, loc=loc)
            b, k = self.ev(e['baseExpression']), self.ev(e.get('indexExpression')) if e.get('indexExpression') else NONE
            return Val(b.at)
        if t == 'IndexRangeAccess': return self.ev(e['baseExpression'])
        if t == 'TupleExpression':
            vs = [self.ev(c) if c else NONE for c in e.get('components') or []]
            return Val(join(*vs).at, fields=dict(enumerate(vs)))
        if t == 'UnaryOperation':
            op, x = e.get('operator'), e['subExpression']
            if op == '!':
                v = self.ev(x)
                return Val(v.at, ('not', v.f) if v.f else None)
            if op in ('++', '--', 'delete'):
                v = self.ev(x) if op != 'delete' else NONE
                self.assign(x, Val(v.at) if op != 'delete' else Val({'Z'}, num=0), '=', e)
                return v
            v = self.ev(x)
            return Val({'C'}) if op in ('-', '~') and v.at <= {'Z', 'C'} else Val(v.at)
        if t == 'BinaryOperation': return self.binary(e)
        if t == 'Assignment':
            v = self.ev(e['rightHandSide'])
            self.assign(e['leftHandSide'], v, e.get('operator'), e)
            return v
        if t == 'Conditional':
            self.ev(e['condition'])
            a, b = self.ev(e['trueExpression']), self.ev(e['falseExpression'])
            return Val(a.at | b.at, num=a.num if a.num == b.num else None)
        if t == 'FunctionCall': return self.call(e)
        if t == 'FunctionCallOptions': return self.ev(e['expression'])
        return NONE

    def binary(self, e):
        op = e['operator']
        a = self.ev(e['leftExpression'])
        if op in ('&&', '||'):
            mark = len(self.pc)
            self.pc.append((facts_true(a.f, op == '&&'), None))
            b = self.ev(e['rightExpression'])
            del self.pc[mark:]
            fa, fb = a.f or ('is', a), b.f or ('is', b)
            return Val(a.at | b.at, ('and' if op == '&&' else 'or', fa, fb))
        b = self.ev(e['rightExpression'])
        if op in ('<', '<=', '>', '>=', '==', '!='):
            if not self.quiet:
                self.cmp.append(dict(t=self.tick(), a=a.at, b=b.at, op=op, asm=False))
            if op in ('==', '!='):
                f = ('eq', a, b, all(re.match(r't_(?:address|contract)|t_rational_0', tid(e[s])) for s in ('leftExpression', 'rightExpression')))
                if {'true'} & {untuple(e[s]).get('value') for s in ('leftExpression', 'rightExpression')}: f = a.f or b.f or f
                elif {'false'} & {untuple(e[s]).get('value') for s in ('leftExpression', 'rightExpression')}: f = ('not', a.f or b.f) if a.f or b.f else f
                return Val(a.at | b.at, f if op == '==' else ('not', f))
            return Val(a.at | b.at, ('ord', a, b))
        if op == '*' and 0 in (a.num, b.num): return Val({'Z'}, num=0)
        at = a.at | b.at
        if at <= {'Z', 'C'}:                                                # constant arithmetic; its size matters only next to 0 and 1
            m = re.match(r'int_const (\d+)$', tstr(e))
            return Val({'Z'} if m and int(m[1]) <= 1 else {'C'}, num=int(m[1]) if m else None)
        return Val(at - {'Z', 'C'} or at)

    def member(self, e):
        b, m = e['expression'], e.get('memberName')
        bt = tid(b)
        if bt == 't_magic_message': return {'sender': Val({'S'}), 'value': Val({'V'}), 'data': Val({'U'})}.get(m, Val({'C'}))
        if bt == 't_magic_transaction': return Val({'O'} if m == 'origin' else {'C'})
        if bt == 't_magic_block': return Val({'T'})
        if bt.startswith('t_magic_meta'): return Val({'Z'}, num=0) if m == 'min' else Val({'C'})
        if bt.startswith('t_type') or bt.startswith('t_magic') or bt.startswith('t_super'):
            d = self.u.node.get(e.get('referencedDeclaration'))
            if self.state(d):
                return self.constant(d) or self.read((d['id'], frozenset(), d['name'], ()), e)
            return Val({'C'})
        if tstr(b).startswith('struct '):
            loc = self.place(e)
            if loc is not None:
                v = self.read(loc, e)
                return Val(v.at, ('is', v) if tid(e) == 't_bool' else None, loc=loc)
            v = self.ev(b)
            if v.fields and m in v.fields: return v.fields[m]
            v = Val({('ST', a[1], a[2], a[3] + '.' + m, a[4] + (m,)) if isinstance(a, tuple) and a[0] == 'ST' and len(a[4]) < 4 else a for a in v.at})
            return Val(v.at, ('is', v) if tid(e) == 't_bool' else None)
        v = self.ev(b)
        if m == 'balance' and re.match(r't_(address|contract)', bt): return Val({('BAL', len(self.swaps))} | (v.at & {'THIS'}))
        if m == 'length': return Val(v.at if not st(v.at) else {('ST',) + v.loc[:4] if v.loc else 'U'})
        return Val(v.at)

    # -- calls
    def call(self, e):
        args = e.get('arguments') or []
        if e.get('kind') == 'typeConversion':
            return self.ev(args[0]) if args else NONE
        c, value = callee(e)
        name = c.get('memberName') if c.get('nodeType') == 'MemberAccess' else c.get('name')
        ct = tid(c)
        d = self.u.node.get(c.get('referencedDeclaration'))
        if e.get('kind') == 'structConstructorCall':
            vs = [self.ev(a) for a in args]
            names = e.get('names') or [m.get('name') for m in (d or {}).get('members') or []]
            return Val(join(*vs).at, fields=dict(zip(names, vs)))
        if c.get('nodeType') == 'NewExpression':
            for a in args: self.ev(a)
            return Val({'Z'}, num=None) if 'contract' not in tstr(c) else Val({'NEW'})
        if c.get('nodeType') == 'Identifier' and d is None or re.match(r't_function_(?:keccak256|sha3|sha256|ripemd160|ecrecover)', ct):
            vs = [self.ev(a) for a in args]
            if name in ('require', 'assert'):
                self.pc.append((facts_true(vs[0].f or ('is', vs[0])), None))
                return NONE
            if name in _HASH: return Val({'H'} | join(*vs).at)
            if name == 'ecrecover': return Val({'SIG'})
            if name in ('addmod', 'mulmod'): return join(*vs)
            return Val({'T'} if name in ('blockhash', 'gasleft') else {'C'})
        base = c.get('expression') if c.get('nodeType') == 'MemberAccess' else None
        if re.match(r't_function_abi|t_function_(?:bytes|string)concat', ct) or tid(base) == 't_magic_abi':
            return join(*[self.ev(a) for a in args])
        low = re.match(r't_function_(barecall|baredelegatecall|barestaticcall|barecallcode|bare|send|transfer|arraypush|arraypop|bytearraypush)[_$]', ct)
        if low:
            k = low[1]
            vs = [self.ev(a) for a in args]
            if 'array' in k:
                loc = self.place(base)
                if loc: self.writes.append(dict(t=self.tick(), loc=loc, at=join(*vs).at, op='push', facts=self.known(), node=e))
                return Val({'U'})
            to = self.ev(base)
            amount = vs[0] if k in ('send', 'transfer') and vs else self.ev(value) if value else None
            if amount is not None:
                self.pays.append(dict(t=self.tick(), to=to.at, frm=frozenset({'THIS'}), amount=amount.at, eth=True, facts=self.known(), node=e, fn=self.stack[-1]))
            else:
                self.calls.append((self.tick(), name))
            return Val({'X'}, ('is', Val({'X'})))
        if d is not None and d.get('nodeType') in ('EventDefinition', 'ErrorDefinition'):
            for a in args: self.ev(a)
            return NONE
        external = ct.startswith('t_function_external') or ' external' in tstr(c) and not ct.startswith('t_function_internal')
        lib = d is not None and (self.u.owner.get(d['id']) or {}).get('contractKind') == 'library'
        if d is not None and d.get('nodeType') == 'FunctionDefinition' and (lib or not external):
            vs = [self.ev(a) for a in args]
            if e.get('names'):
                by = dict(zip(e['names'], vs))
                vs = [by.get(p.get('name'), NONE) for p in params(d)]
            if base is not None and len(params(d)) == len(args) + 1:
                vs.insert(0, self.ev(base))
            if lib and name in _TRANSFER | {'sendValue'} and len(vs) in (2, 3, 4):
                self.payment(name if name != 'sendValue' else 'eth', vs, e)
                return NONE
            f = self.leaf.resolve(d, c, self.stack[-1])
            if not f.get('body'): return Val({'U'})
            v = self.function(f, vs)
            return Val(v.at, v.f or (('is', v) if tid(e) == 't_bool' else None), v.fields, v.num, v.loc)
        if d is not None and self.state(d):                                 # getter of another contract
            for a in args: self.ev(a)
        return self.external(e, c, d, name, base, args, value)

    def payment(self, name, vs, e):
        if name == 'eth':
            to, frm, amount = vs[0].at, frozenset({'THIS'}), vs[1].at
        else:
            vs = vs[1:]
            frm = vs[0].at if 'From' in name else frozenset({'THIS'})
            to, amount = (vs[1].at, vs[2].at) if 'From' in name and len(vs) > 2 else (vs[0].at, vs[1].at if len(vs) > 1 else frozenset())
        self.pays.append(dict(t=self.tick(), to=to, frm=frm, amount=amount, eth=name == 'eth', facts=self.known(), node=e, fn=self.stack[-1]))

    def external(self, e, c, d, name, base, args, value):
        tv = self.ev(base) if base is not None else self.ev(c)
        vs = [self.ev(a) for a in args]
        if e.get('names') and d is not None:
            by = dict(zip(e['names'], vs))
            vs = [by.get(p.get('name'), NONE) for p in params(d)]
        vv = self.ev(value) if value else None
        view = re.search(r'\b(?:view|pure|constant)\b', tstr(c)) is not None
        if name in _TRANSFER and len(vs) in (2, 3):
            self.payment(name, [tv] + vs, e)
            return Val({'X'}, ('is', Val({'X'})))
        if name == 'balanceOf': return Val({('BAL', len(self.swaps))} | (join(*vs).at & {'THIS'}))
        if name in _QUOTE: return Val({'Q'})
        if name == 'ownerOf': return Val({'OWNEROF'})
        self.cur = tstr(c)
        kind, mins, limit = self.dex(name, d, vs)
        if not view:
            self.calls.append((self.tick(), name))
        if kind and not view and mins:
            k = len(self.swaps)
            self.swaps.append(dict(dust=any(v.num is not None and 1 < v.num < 10 ** 6 for v in vs[:1]) and tstr(args[0]).startswith('int_const'), t=self.tick(), kind=kind, name=name, mins=mins, limit=limit, target=tv.at, facts=self.known(), node=e, k=k,
                                   fn=self.stack[-1], chain=[f.get('name') or f.get('kind') or '' for f in self.stack]))
            return Val({('R', k)})
        at = {'X'} | (join(*vs).at & {'S', 'O'}) | ({'PRICED'} if view and _PRICE_CHECK.search(name or '') and tid(e) == 't_bool' else set())
        return Val(at, ('is', Val(at)) if tid(e) == 't_bool' else None)

    def dex(self, name, d, vs):
        """-> ('swap' | 'liq' | None, [values of the minimum], [values of a price limit])"""
        name = name or ''
        struct = next((v for v in vs if v.fields and any(isinstance(k, str) and _MIN_NAME.search(k) for k in v.fields)), None)
        kind = 'liq' if _LIQ_NAME.search(name) else 'swap' if _SWAP_NAME.search(name) else None
        if kind is None: return None, [], []
        if struct is not None:
            lim = [v for k, v in struct.fields.items() if isinstance(k, str) and 'Limit' in k]
            return kind, [v for k, v in struct.fields.items() if isinstance(k, str) and _MIN_NAME.search(k)], lim
        pos = (_LIQ_ARG if kind == 'liq' else _MIN_ARG).get((name, len(vs)))
        names = [p.get('name') or '' for p in params(d)] if d is not None and d.get('nodeType') == 'FunctionDefinition' else []
        if name == 'swap' and len(vs) == 4 and re.match(r'function \(uint256,uint256,address,bytes memory\)', self.cur): return 'pair', vs[:2], []
        named = [i for i, n in enumerate(names[:len(vs)]) if _MIN_NAME.search(n) and re.match(r'uint', tstr(params(d)[i]))]
        if named: pos = tuple(named)
        lim = [vs[i] for i, n in enumerate(names[:len(vs)]) if re.search(r'limit|maxPrice', n, re.I)]
        return kind, [vs[i] for i in pos or () if i < len(vs)], lim


# ---- decisions -------------------------------------------------------------------------------------------------------------------

def _zero(v):
    return v.at and v.at <= {'Z'}


def _bad_min(vs):
    """'ZERO', 'QUOTE' or None for the minimum(s) of one call."""
    if all(_zero(v) for v in vs): return 'ZERO'
    free = [v for v in vs if not _zero(v)]
    if all('Q' in v.at and all(a in ('Q', 'Z', 'C') or isinstance(a, tuple) and a[0] == 'ST' and not a[2] for a in v.at) for v in free): return 'QUOTE'
    return None


def _post(at, k):
    return any(isinstance(a, tuple) and (a[0] == 'R' and a[1] >= k or a[0] == 'BAL' and a[1] > k) for a in at)


def _bounded(r, s):
    """Is the outcome of swap s compared with anything but 0?"""
    for c in r.cmp:
        if c['asm']:
            if c['t'] > s['t']: return True
            continue
        for a, b in ((c['a'], c['b']), (c['b'], c['a'])):
            if (c['t'] > s['t'] and _post(a, s['k']) or 'Q' in a) and not b <= {'Z'}: return True
    if any(c is not s and c['t'] > s['t'] and c['kind'] != 'pair' and not _bad_min(c['mins']) for c in r.swaps): return True      # a later leg has a real minimum
    if any(a[0] == 'is' and 'PRICED' in a[1].at for a, _ in s['facts']): return True
    for p in r.pays:                                                        # a fixed sum has to be paid from what the swap gave
        if p['t'] > s['t'] and 'THIS' in p['frm'] and p['amount'] and not any(isinstance(a, tuple) and a[0] in ('R', 'BAL') for a in p['amount']) \
                and any(isinstance(a, tuple) and a[0] == 'P' or a in ('X', 'U') for a in p['amount']): return True
    return False


def _who(facts):
    rs = [role(*x) for x in facts]
    return 'ROLE' if 'ROLE' in rs else 'ITEM' if 'ITEM' in rs else 'ANY'


def _dead(r, facts):
    """A flag that has to be true is never set."""
    for a, want in facts:
        if a[0] == 'is' and want:
            for s in st(a[1].at):
                d = r.u.node[s[1]]
                if tid(d) == 't_bool' and not d.get('value') and s[1] not in r.u.assigned: return True
    return False


def _swaps(r):
    f, out = r.entry, []
    named = [p.get('name') or '' for p in params(f)]
    fields = [m.get('name') or '' for p in params(f) for m in (r.u.node.get(((p.get('typeName') or {}).get('referencedDeclaration'))) or {}).get('members') or []]
    if any(_BOUND_PARAM.search(n) for n in named + fields) or _CALLBACK.match(f.get('name') or '') or _PART.search(r.leaf.con['name']): return out
    for s in r.swaps:
        how = _bad_min(s['mins']) if s['kind'] != 'pair' else 'PAIR' if any('Q' in v.at for v in s['mins']) else None
        if not how or has_param(s['target']) and not st(s['target']) or 'NEW' in s['target']: continue
        if any(not v.at <= {'Z', 'C'} for v in s['limit']) or s['dust']: continue
        if _bounded(r, s) or _dead(r, s['facts']): continue
        who = _who(s['facts'])
        token = any(re.match(r'_*(?:basic|standard|token)?transfer(?:From)?$', n, re.I) for n in s['chain'][:-1] or s['chain'])
        if s['kind'] == 'liq':
            if how != 'ZERO' or who == 'ROLE' or any(n in ('createPair', 'createPool') for _, n in r.calls): continue
            pid = 'TOD_V15_LIQ_ZERO'
        else:
            pid = 'TOD_V15_SWAP_ROLE' if who == 'ROLE' else 'TOD_V15_FEE_SWAP' if token else 'TOD_V15_SWAP_ZERO' if how == 'ZERO' else 'TOD_V15_SWAP_QUOTE'
        out.append(dict(pid=pid, node=s['node'], fn=s['fn'], how=how, who=who, what=s['name'], chain=s['chain']))
    if any(x['pid'] != 'TOD_V15_LIQ_ZERO' for x in out): out = [x for x in out if x['pid'] != 'TOD_V15_LIQ_ZERO']
    return out


def _hash_prize(r):
    out = []
    for p in r.pays:
        if 'THIS' not in p['frm'] or p['amount'] <= {'V', 'Z'}: continue
        if _who(p['facts']) != 'ANY' or _dead(r, p['facts']): continue
        for a, want in p['facts']:
            if a[0] != 'eq' or not want: continue
            for h, s in ((a[1].at, a[2].at), (a[2].at, a[1].at)):
                if 'H' not in h or h & {'S', 'SIG', 'T', 'U', 'THIS'} or not has_param(h): continue
                if any(isinstance(x, tuple) and x[0] == 'P' and re.search(r'address|\[', tstr(r.u.node[x[1]])) for x in h): continue      # names its receiver, or a Merkle proof
                if 'H' in s or not (st(s) and not any({'S', 'O'} & x[2] for x in st(s)) or s == {'C'}): continue
                if st(s) and not all(_bytes32(r, x) for x in st(s)): continue
                if p['to'] == {'S'} or p['to'] and all(isinstance(x, tuple) and x[0] == 'P' for x in p['to']) and not p['to'] & h:
                    out.append(dict(pid='TOD_V15_HASH_PRIZE', node=p['node'], fn=p['fn'], how='HASH', who='ANY', what='prize', chain=[]))
    return out[:1]


def _bytes32(r, s):
    d = r.u.node[s[1]]
    if s[4]:
        for n in walk(d.get('typeName')):
            t = r.u.node.get(n.get('referencedDeclaration')) or {}
            for m in t.get('members') or []:
                if isinstance(m, dict) and m.get('name') == s[4][-1]: return 'bytes32' in tstr(m)
        return False
    return 'bytes32' in tstr(d)


def _sells(w):
    return not has_param(w['at']) and 'S' in w['at'] and has_param(w['loc'][1])                 # owner[item] = msg.sender


def _seller_price(runs):
    """buy: transferFrom(msg.sender, .., stored price of item p); another entry lets the item's owner overwrite that price."""
    set_by = {}
    for r in runs:
        for w in r.writes:
            if has_param(w['at']) and has_param(w['loc'][1]) and w['op'] == '=' and _who(w['facts']) == 'ITEM':
                set_by.setdefault((w['loc'][0], w['loc'][3]), r.entry)
    out = []
    for r in runs:
        named = [p.get('name') or '' for p in params(r.entry)]
        if not any(p['frm'] != {'S'} and not p['eth'] for p in r.pays) and not any(_sells(w) for w in r.writes): continue        # nothing is handed over
        if any(_BOUND_PARAM.search(n) or re.search(r'price|amount|cost', n, re.I) for n in named): continue
        for p in r.pays:
            if p['frm'] != {'S'} or p['eth'] or _who(p['facts']) != 'ANY' or _dead(r, p['facts']): continue
            src = [s for s in st(p['amount']) if has_param(s[2]) and 'S' not in s[2] and re.search(r'price|cost|ask', s[3], re.I)]
            src = [(s, e) for s in src for (v, path), e in set_by.items() if v == s[1] and path == s[4][:len(path)] and e is not r.entry]
            if not src or any(('ST', s[1]) == x[:2] and s[4] == x[4] for s, _ in src for c in r.cmp for u, v in ((c['a'], c['b']), (c['b'], c['a']))
                              for x in st(u) if has_param(v) or 'V' in v): continue
            out.append(dict(pid='TOD_V15_SELLER_PRICE', node=p['node'], fn=p['fn'], how='PRICE:' + src[0][0][3], who='ANY', what='price', chain=[],
                            other=src[0][1], run=r))
            break
    return out


_ORDER = {'ANY': 0, 'ITEM': 1, 'ROLE': 2}


def findings(asts, sources, version=None, errors=None, raw=False):
    u = Unit(asts, sources)
    best = {}
    for con in u.leaves:
        leaf, runs = Leaf(u, con), []
        for f in leaf.entries:
            try:
                runs.append(Run(leaf, f))
            except (TooBig, RecursionError, KeyError, TypeError, AttributeError, IndexError) as e:
                if errors is not None: errors.append('%s.%s: %s %s' % (con['name'], f.get('name'), type(e).__name__, e))
        for r in runs:
            for x in _swaps(r) + _hash_prize(r):
                x.update(run=r, con=con)
                k = (x['node']['src'], x['pid'] == 'TOD_V15_HASH_PRIZE')
                old = best.get(k)                                           # one alert per call: the entry that needs the least permission
                rank = lambda y: (_ORDER[y['who']], y['pid'] == 'TOD_V15_FEE_SWAP', y['run'].entry.get('name') != 'transfer')
                if old is None or rank(x) < rank(old): best[k] = x
        for x in _seller_price(runs):
            x.update(con=con)
            best.setdefault((x['node']['src'], x['pid']), x)
    out = []
    for x in best.values():
        y = dict(pid=x['pid'], cls='TOD', contract=x['con']['name'], entry=x['run'].entry.get('name') or x['run'].entry.get('kind') or 'fallback',
                 function=x['fn'].get('name') or x['fn'].get('kind') or 'fallback', line=u.line(x['node']), fn_src=x['fn']['src'],
                 entry_src=x['run'].entry['src'], sink=u.text(x['node'])[:300], how=x['how'], who=x['who'], what=x['what'])
        out.append(dict(y, _x=x, _u=u) if raw else y)
    return sorted(out, key=lambda y: (y['line'], y['pid']))


def enabled():
    return os.environ.get('RULES_V15_TOD', '0') == '1'


def analyze(sources, compiler=None, remappings=(), timeout=120):
    """{file name: source} -> ([finding], 'ok X.Y.Z') or (None, reason). Compiles with the front end of rules v13 (SOLC_DIR)."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'rules_v13'))
    import ur_typed as U
    why = 'no_solc_for_pragma'
    for v in U.candidate_versions(sources, compiler):
        asts, why = U._solc(v, sources, remappings, timeout)
        if asts:
            names = list(asts)
            return findings([asts[n] for n in names], [sources[n] for n in names], v), 'ok %d.%d.%d' % v
    return None, why


def detect(sources, **kw):
    if not enabled(): return []
    return analyze(sources, **kw)[0] or []
