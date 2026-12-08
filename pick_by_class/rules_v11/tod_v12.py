"""tod_v12.py - TOD (SWC-114) by DATA FLOW, after Securify2's definition. Needs the AST, not text.

Why. TOD is the weakest class: L1 0.315 on DAppSCAN and unmoved by anything this round. tod_v11.py measured four
text rules and kept none: the two whose lift survived the hold split added +0 cases on all three splits, and the
one that added recall (the ERC-20 approve race) fires on nearly every ERC-20, lift 2.2. The dev-split inspection
said why: the remaining misses are admin setters that change what pending transactions depend on, proposal-queue
position races and price-dependent exchange paths - properties of ORDER, not of syntax.

eth-sri/securify2 (Apache-2.0) defines exactly that, declaratively.
`souffle_analysis/patterns/abstract-tod-pattern.dl` + `tod-amount.dl`, reduced:

    applicable(call)  :- externalCall(call), callValue(call, amount), amount != 0
    violation(call)   :- applicable(call), dependency(call, dep), mustDependOnState(dep)
    maybeViolation(c) :- applicable(c), dependency(c, dep), mayDependOnState(dep)

    mustDependOnState(x) :- dataflow.isDerivedFrom(x, load),
                            storageAnalysis.mustDependOnPrecedingTransaction(load)
    mustDependOnState(x) :- dataflow.isDerivedFrom(x, balance)

and `analysis-storage.dl:44`:

    mustDependOnPrecedingTransaction(load) :- accessPrecedingStore(load, _),
                                              !mayNotDependOnPrecedingTransaction(load)

In words: a TOD violation is an external call whose value - or whose execution - is derived from a storage read
that a PRECEDING transaction may have written.

What this module implements, and where it approximates. Securify2 runs Souffle over a context-sensitive IR with a
real may/must program-flow relation. This runs on the solc AST with the pipeline's own
solidity_cfg_dfg_builder.build_dfg_for_function (SSA, function-scoped), so:

  * `isDerivedFrom` becomes NAME-LEVEL backward reachability over the SSA def-use edges with the version suffix
    stripped. That is a MAY-dependency, flow-insensitive: it over-approximates, which is the safe direction for an
    anchor but means precision has to be earned by the writers test below, not by the dataflow.
  * `mustDependOnPrecedingTransaction` becomes the inter-function writers table: a state variable read here counts
    if some OTHER externally reachable function writes it. Securify2 gets must/may from program flow; here
    tier B is "only other functions write it" (this function's read must come from an earlier transaction) and
    tier C is "this function writes it too". That is an approximation and is stated as one.
  * the writers table counts public/external functions only. An internal function reachable from a public one is
    missed; closing that needs the call graph (functionCallGraph.py) and is left for a later round.

Three variants are emitted so they can be measured apart, since tod_v11 showed that guessing which shape pays is
exactly what goes wrong:
  TOD_V12_CALLVALUE  Securify2-faithful: the ETH value of an external call derives from such a read
  TOD_V12_ARG        any argument of an external call derives from such a read
  TOD_V12_GUARD      a require/if condition that gates an external call derives from such a read (tod-transfer)
"""
import os
import re
import sys

_D = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _D not in sys.path:
    sys.path.insert(0, _D)

from solidity_cfg_dfg_builder import (get_type, get_attr, get_children, get_field, is_old_format,
                                      build_dfg_for_function, _lvalue_key, _rvalue_refs)

_SSA = re.compile(r'_(?:\d+|param)$')

# --- why this module carries its own external-call test -----------------------------------------------------
# solidity_cfg_dfg_builder._looks_external_call accepts a member call only when the member name is one of
# call/send/transfer/delegatecall/staticcall, or when the BASE of the member access is itself a FunctionCall
# (the `IFoo(x).m()` cast). Its own docstring says it does not resolve types. Measured consequence: the canonical
# modern TOD shape
#     IRouter router;  ...  router.swapExactTokensForTokens(amtIn, slippage, path, to, deadline);
# is not recognised as an external call AT ALL, because `router` is an Identifier, not a cast. That is why the
# first version of this module scored TOD_V12_ARG 1 TP / 102 FP and TOD_V12_CALLVALUE 0 firings: the dataflow was
# never the problem, it was never handed a call to analyse.
#
# The AST already carries what is needed - the base's typeDescriptions.typeString is "contract IRouter" - so the
# test below uses it. Kept LOCAL on purpose: _looks_external_call also feeds the dfg_num_external_call_taint
# scalar feature, so changing it in place would move an existing model feature and every baseline built on it.
# (That the feature shares this blind spot is worth knowing separately.)
EXT_BASE = re.compile(r'^\s*(?:contract\s|address\b)')
LOWLEVEL_MEMBER = ('call', 'send', 'transfer', 'delegatecall', 'staticcall', 'callcode')


def type_str(node):
    """-> the solc type string of an expression, from either AST format ('' when absent)."""
    if not isinstance(node, dict):
        return ''
    td = node.get('typeDescriptions')
    if isinstance(td, dict) and isinstance(td.get('typeString'), str):
        return td['typeString']
    at = node.get('attributes')
    if isinstance(at, dict) and isinstance(at.get('type'), str):
        return at['type']
    return ''


def _member_node(node):
    """-> the MemberAccess node of a member call, whose own typeString is the CALLEE's type."""
    expr = get_field(node, 'expression') if not is_old_format(node) else \
        (get_children(node)[0] if get_children(node) else None)
    return expr if (expr is not None and get_type(expr) == 'MemberAccess') else None


def _member_base(node):
    """-> (member_name, base_expression) for a FunctionCall on a MemberAccess, else (None, None)."""
    expr = get_field(node, 'expression') if not is_old_format(node) else \
        (get_children(node)[0] if get_children(node) else None)
    if expr is None or get_type(expr) != 'MemberAccess':
        return None, None
    member = get_attr(expr, 'member_name') or get_attr(expr, 'memberName') or ''
    base = get_field(expr, 'expression') if not is_old_format(expr) else \
        (get_children(expr)[0] if get_children(expr) else None)
    return member, base


def is_external_call(node):
    """A call that leaves this contract: the receiver's TYPE says so, not its spelling."""
    member, base = _member_base(node)
    if member is None:
        return False
    if member in LOWLEVEL_MEMBER:
        return True
    if base is None:
        return False
    if get_type(base) == 'Identifier' and (get_attr(base, 'name') in ('this', 'super')):
        return False
    # (2026-12-08) Wake's test, which is the right one: read the CALLEE's type, not the receiver's.
    # reentrancy.py:245 gates on function type + kind EXTERNAL/BARE_CALL + state_mutability not PURE/VIEW.
    # The MemberAccess node's own typeString IS the callee's type, e.g.
    #   balanceOf                -> 'function (address) view external returns (uint256)'   -> reject
    #   swapExactTokensForTokens -> 'function (...) external returns (...)'                -> accept
    # My previous version tested the RECEIVER ('contract IRouter'), which accepts token.balanceOf(x): a
    # read-only call that can neither re-enter nor be TOD-relevant. See RESEARCH_wake_detectors_2026-12-08.md.
    member_ts = type_str(_member_node(node))
    if member_ts.startswith('function'):
        if ' view ' in member_ts or ' pure ' in member_ts:
            return False
        if ' external' in member_ts:
            return True
    ts = type_str(base)
    if ts.startswith('type(') or ts.startswith('library '):
        return False                       # a library call is internal (or a type expression)
    if EXT_BASE.match(ts) and not member_ts.startswith('function'):
        return True                        # no type info for the callee: fall back to the receiver's type
    return get_type(base) == 'FunctionCall'    # IFoo(x).m(), kept for files with no type info
BALANCEY = re.compile(r'\bbalance$|\bbalanceOf$')


def base_name(key):
    """'balances[msg.sender]' -> 'balances';  'a.b.c' -> 'a';  'x_3' (SSA) -> 'x'."""
    if not key:
        return None
    k = _SSA.sub('', str(key))
    k = re.split(r'[\[\.\(]', k, 1)[0]
    return k.strip() or None


def walk(node, depth=0):
    """Every node once. Uses get_children() and NOTHING else: that helper already picks exactly one of
    'children' (old AST) or the field keys (compact AST). Scanning both, as a first draft of this function did,
    visits every node twice and blows up exponentially with AST depth - the bug solidity_cfg_dfg_builder.py's own
    docstring warns about (FIX 2026-08-14 in solidityAST.py)."""
    if depth > 60 or not isinstance(node, (dict, list)):
        return
    if isinstance(node, list):
        for x in node:
            yield from walk(x, depth + 1)
        return
    yield node
    for ch in get_children(node):
        yield from walk(ch, depth + 1)


def state_vars(contract):
    """-> {name} of the contract's own state variables."""
    out = set()
    for ch in get_children(contract):
        if get_type(ch) != 'VariableDeclaration':
            continue
        if not is_old_format(ch) and ch.get('stateVariable') is False:
            continue
        n = get_attr(ch, 'name')
        if n:
            out.add(n)
    return out


def _is_externally_reachable(fn):
    vis = get_attr(fn, 'visibility') or ''
    return vis in ('public', 'external') or get_attr(fn, 'kind') == 'fallback'


def _writes(fn):
    """-> {base name} written anywhere in this function."""
    out = set()
    for n in walk(fn):
        t = get_type(n)
        if t == 'Assignment':
            lhs = get_field(n, 'leftHandSide') or (get_children(n)[0] if get_children(n) else None)
            b = base_name(_lvalue_key(lhs) if lhs else None)
            if b:
                out.add(b)
        elif t == 'UnaryOperation' and (get_attr(n, 'operator') in ('++', '--', 'delete')):
            sub = get_field(n, 'subExpression') or (get_children(n)[0] if get_children(n) else None)
            b = base_name(_lvalue_key(sub) if sub else None)
            if b:
                out.add(b)
    return out


class TodV12:
    """One engine per file. Builds the contract-level writers table once, then scores functions."""

    def __init__(self, ast_data, source=''):
        self.ast = ast_data
        self.src = source or ''
        self._by_contract = {}          # id(contract) -> (state_vars, writers: name -> {fn names}, fn_of)
        self._fn_contract = None

    # ---- the inter-function primitive --------------------------------------------------------------------
    def _index(self):
        """One pass over the file: id(FunctionDefinition) -> its ContractDefinition. The first draft re-walked the
        whole AST for every function and again for every node inside it, which is O(n^2) per file."""
        if self._fn_contract is not None:
            return self._fn_contract
        m = {}
        for c in walk(self.ast):
            if get_type(c) != 'ContractDefinition':
                continue
            for f in walk(c):
                if get_type(f) == 'FunctionDefinition':
                    m[id(f)] = c
        self._fn_contract = m
        return m

    def _contract_of(self, fn):
        return self._index().get(id(fn))

    def _table(self, contract):
        key = id(contract)
        if key in self._by_contract:
            return self._by_contract[key]
        sv = state_vars(contract)
        writers = {}
        for n in walk(contract):
            if get_type(n) != 'FunctionDefinition' or not _is_externally_reachable(n):
                continue
            nm = get_attr(n, 'name') or '<fallback>'
            for b in _writes(n):
                if b in sv:
                    writers.setdefault(b, set()).add(nm)
        self._by_contract[key] = (sv, writers)
        return self._by_contract[key]

    # ---- name-level may-dependency over the SSA def-use edges ---------------------------------------------
    @staticmethod
    def _dep_graph(fn):
        dfg = build_dfg_for_function(fn)
        dep = {}
        for s, d, _lab in dfg.edges:
            bs, bd = base_name(s), base_name(d)
            if bs and bd:
                dep.setdefault(bd, set()).add(bs)
        return dep

    @staticmethod
    def _reach(dep, seeds, limit=400):
        seen, stack = set(seeds), list(seeds)
        while stack and len(seen) < limit:
            for p in dep.get(stack.pop(), ()):
                if p not in seen:
                    seen.add(p)
                    stack.append(p)
        return seen

    # ---- the rule ------------------------------------------------------------------------------------------
    def detect(self, fn):
        contract = self._contract_of(fn)
        if contract is None:
            return []
        sv, writers = self._table(contract)
        if not writers:
            return []
        me = get_attr(fn, 'name') or '<fallback>'
        dep = self._dep_graph(fn)

        def tod_source(names):
            """-> 'must' | 'may' | None for a set of names reached from a call operand."""
            verdict = None
            for nm in names:
                if BALANCEY.search(nm or ''):
                    verdict = verdict or 'may'
                w = writers.get(nm)
                if not w:
                    continue
                others = w - {me}
                if not others:
                    continue
                return 'must' if me not in w else 'may'
            return verdict

        out = []
        nodes = list(walk(fn))
        has_ext_call = any(get_type(m) == 'FunctionCall' and is_external_call(m) for m in nodes)
        for n in nodes:
            if get_type(n) != 'FunctionCall' or not is_external_call(n):
                continue
            line = self._line(n)
            args = (n.get('arguments') if not is_old_format(n) else get_children(n)[1:]) or []
            names = set()
            for a in args:
                names |= {base_name(x) for x in _rvalue_refs(a)}
            names.discard(None)
            v = tod_source(self._reach(dep, names))
            if v:
                out.append(dict(line=line, pid='TOD_V12_ARG', tier='B' if v == 'must' else 'C'))
            cv = self._call_value_names(n)
            if cv:
                v2 = tod_source(self._reach(dep, cv))
                if v2:
                    out.append(dict(line=line, pid='TOD_V12_CALLVALUE', tier='B' if v2 == 'must' else 'C'))

        for n in nodes:
            if not has_ext_call or get_type(n) not in ('IfStatement', 'FunctionCall'):
                continue
            cond = get_field(n, 'condition')
            if cond is None and get_type(n) == 'FunctionCall':
                callee = get_field(n, 'expression') or (get_children(n)[0] if get_children(n) else None)
                if (get_attr(callee, 'name') if callee else None) not in ('require', 'assert'):
                    continue
                a = (n.get('arguments') if not is_old_format(n) else get_children(n)[1:]) or []
                cond = a[0] if a else None
            if cond is None:
                continue
            names = {base_name(x) for x in _rvalue_refs(cond)} - {None}
            v = tod_source(self._reach(dep, names))
            if v:
                out.append(dict(line=self._line(n), pid='TOD_V12_GUARD', tier='B' if v == 'must' else 'C'))

        best = {}
        for a in out:
            k = (a['line'], a['pid'])
            if k not in best or (a['tier'] == 'B' and best[k]['tier'] != 'B'):
                best[k] = a
        return sorted(best.values(), key=lambda a: (a['line'], a['pid']))

    @staticmethod
    def _call_value_names(n):
        """-> names feeding the ETH value of this call, for the three spellings:
        `x.call{value: v}(..)` (FunctionCallOptions), `x.call.value(v)(..)` (legacy), `x.transfer(v)` / `x.send(v)`."""
        expr = get_field(n, 'expression') or (get_children(n)[0] if get_children(n) else None)
        if expr is None:
            return set()
        out = set()
        if get_type(expr) == 'FunctionCallOptions':
            names = (expr.get('names') if not is_old_format(expr) else None) or []
            opts = (expr.get('options') if not is_old_format(expr) else None) or []
            for nm, o in zip(names, opts):
                if nm == 'value':
                    out |= {base_name(x) for x in _rvalue_refs(o)}
        member = get_attr(expr, 'member_name') or get_attr(expr, 'memberName') or ''
        if member in ('transfer', 'send'):
            args = (n.get('arguments') if not is_old_format(n) else get_children(n)[1:]) or []
            if len(args) == 1:                      # one argument => native ETH send, so this IS the value
                out |= {base_name(x) for x in _rvalue_refs(args[0])}
        if member == 'value':                       # legacy x.call.value(v)(..)
            args = (n.get('arguments') if not is_old_format(n) else get_children(n)[1:]) or []
            for a in args:
                out |= {base_name(x) for x in _rvalue_refs(a)}
        out.discard(None)
        return out

    def _line(self, node):
        s = get_attr(node, 'src') or ''
        try:
            off = int(str(s).split(':')[0])
        except Exception:
            return 1
        return self.src.encode('utf-8', 'surrogateescape')[:off].count(b'\n') + 1


# --- measured outcome: NEGATIVE, twice, and the root cause is a DEFINITION MISMATCH -------------------------
# DAppSCAN, RULES_V11=1:
#   attempt 1, external call by name (_looks_external_call):  ARG 1 TP / 102 FP lift 2.3; GUARD 0/38; CALLVALUE never fired
#   attempt 2, external call by RECEIVER type:                ARG 3 TP / 137 FP lift 5.2; GUARD 2/73 lift 6.5; CALLVALUE never fired
#   TOD L1 after both: 0.315, i.e. +0 cases.
#
# Narrowing the external-call predicate was the wrong axis. Only 3 of 89 TOD positives are reached at all, so the
# binding constraint is recall, and the reason is measured, not guessed. Of the 87 TOD-annotated functions that
# place into a span:
#       have an ETH-transferring call           6   7%
#       have any external call                 49  56%
#       are an approval/allowance write        20  23%
#       have NO external call at all           38  44%
#
# Securify2's tod-amount / tod-transfer require `callValue(call, amount), amount != 0`. That applies to at most
# 7% of these labels, which is exactly why TOD_V12_CALLVALUE never fired. The definition is about the ordering of
# ETHER TRANSFERS; DAppSCAN's SWC-114 is about ordering dependence of any kind, and is at least four mechanisms:
#   (1) the ERC-20 approve race - no external call; tod_v11 measured it unusable as an anchor (lift 2.2, 1,407 FP)
#   (2) an admin setter changing what pending transactions depend on - no external call
#   (3) proposal-queue / position races - no external call
#   (4) price-dependent exchange paths - the one Securify2 covers
# One anchor family cannot serve four mechanisms. This is the third definition mismatch measured this session,
# after AccessControl centralization (23/53 annotations on guarded functions) and safeApprove returning void.
#
# So: nothing here enters the anchor set, and the recommendation is to split TOD by mechanism or drop it from the
# headline taxonomy (step 4 of the agreed plan), not to attempt a third implementation.
KEEP = frozenset()


def kept(anchors):
    return [a for a in anchors if a['pid'] in KEEP]
