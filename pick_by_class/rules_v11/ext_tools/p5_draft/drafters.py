#!/usr/bin/env python3
"""drafters.py - produce the {decls, setup, attack} fragments a DRAFTED harness needs (draft_run.py).

Two providers, one interface:
  * build_prompt(row, abi)  -> the exact instruction an LLM gets on the dataset machine. It spells out the
    contract, the fill slots, and the ONE rule that keeps the pipeline 0-FP: write SETUP and ATTACK only,
    NEVER an assertion - the framework's fixed differential oracle (attacker profit must rise) owns the
    verdict. The LLM explores; the EVM decides.
  * heuristic(row, abi)     -> a no-LLM best-effort fragment so the framework runs and is testable on cloud:
    fund the attacker, probe deposit/stake/join entry points, then call the target function as the attacker.
    It confirms the easy cases and, crucially, lets a WRONG draft be rejected by the oracle (soundness test).

An LLM draft is consumed as JSON {decls, setup, attack} via draft_run.py --draft; nothing here calls an LLM.
"""
import json

PROMPT = '''You write a Foundry proof-of-concept that demonstrates a vulnerability in ONE Solidity contract.

TARGET CONTRACT (name: {contract}, suspected class: {cls}, function of interest: {func}):
```solidity
{source}
```
ABI of state-mutating entry points (name(types), payable):
{entrypoints}

You are writing three fragments that drop into this harness (already provides: `tgt` = the deployed target,
`attacker` = an EOA 0xA11CE funded with 100 ETH, `vm` cheatcodes, and `_deployFrom`):

  DECLS  : optional helper/attacker contracts (compiled with solc >=0.8).
  SETUP  : runs in setUp() AFTER tgt is deployed - deploy any dependency the target needs, put the contract
           into the state the exploit requires (e.g. other users deposit so there is a pot; register; open a
           gate), and - if your exploit uses a helper attacker contract - do `attacker = address(new ...);`
           and `vm.deal(attacker, ...)`.
  ATTACK : the exploit itself - `vm.prank(attacker)` then the call sequence that should let the attacker gain.

HARD RULE: do NOT write any assertion, require, or `vm.expect*`. The harness appends a FIXED oracle that
checks the attacker's profit (ETH + the attacker's balance in the target token) strictly increased. If your
exploit is real, profit rises and it is CONFIRMED; if not, it is not_triggered. You cannot and must not try
to force a pass. Reach the state and run the real attack; the oracle judges.

Return strictly JSON: {{"decls": "<solidity or empty>", "setup": "<statements>", "attack": "<statements>"}}'''


def entrypoints(abi):
    out = []
    for it in abi or []:
        if it.get('type') == 'function' and it.get('stateMutability') not in ('view', 'pure', 'constant'):
            types = ','.join(i.get('type', '') for i in (it.get('inputs') or []))
            out.append('  %s(%s)%s' % (it['name'], types, '  payable' if it.get('stateMutability') == 'payable' else ''))
    return '\n'.join(out) or '  (none detected)'


def build_prompt(row, abi):
    src = row.get('code_full') or (open(row['file'], encoding='utf-8', errors='replace').read()
                                   if row.get('file') else row.get('code') or '')
    return PROMPT.format(contract=row.get('contract'), cls=row.get('cls'), func=row.get('func'),
                         source=src[:12000], entrypoints=entrypoints(abi))


def _lit(t):
    import re
    t = t.strip()
    if t in ('address', 'address payable'): return 'attacker'
    if t == 'bool': return 'true'
    if t in ('string', 'bytes'): return '""'
    if re.match(r'(?:u?int)\d*$', t): return 'uint256(1)'
    m = re.match(r'bytes(\d+)$', t)
    if m: return '%s(0)' % t
    return None


def heuristic(row, abi):
    """No-LLM fallback: fund attacker, probe deposit-style seeders, then call the target function as attacker."""
    func = row.get('func') or ''
    setup = ['vm.deal(attacker, 100 ether);']
    for sig in ('deposit()', 'stake()', 'join()', 'enter()', 'fund()'):
        setup.append('{ (bool _s,) = tgt.call{value: 5 ether}(abi.encodeWithSignature("%s")); _s; }' % sig)
        setup.append('{ vm.prank(attacker); (bool _a,) = tgt.call{value: 5 ether}(abi.encodeWithSignature("%s")); _a; }' % sig)
    # attack: call the function of interest as the attacker, arg-less and one-uint, with and without value
    atk = []
    for shape, args, val in ((func + '()', '', '0'), (func + '(uint256)', ', uint256(1)', '0'),
                             (func + '()', '', '1 ether'), (func + '(uint256)', ', uint256(1)', '1 ether')):
        atk.append('{ vm.prank(attacker); (bool _x,) = tgt.call{value: %s}(abi.encodeWithSignature("%s"%s)); _x; }'
                   % (val, shape, args))
    return dict(decls='', setup='\n        '.join(setup), attack='\n        '.join(atk))


def from_file(path):
    return json.load(open(path))
