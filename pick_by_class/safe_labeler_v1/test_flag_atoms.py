"""Known answers for flag_atoms.py: SOLC_DIR=DIR python3 -m pytest test_flag_atoms.py"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import flag_atoms as A
from flag_atoms import F

SRC = '''pragma solidity 0.8.28; contract T { address payable[] w; address payable x; bool last; event E(bool b);
function require_(uint v) external { (bool ok,) = x.call{value: v}(""); require(ok); }
function require_1(uint v) external { require(x.send(v), "no"); }
function branch_revert(uint v) external { (bool ok,) = x.call{value: v}(""); if (!ok) { revert("no"); } }
function branch_both(uint v) external { if (x.send(v)) { emit E(true); } }
function branch_empty(uint v) external { if (x.send(v)) {} }
function returned(uint v) external returns (bool ok) { (ok,) = x.call{value: v}(""); }
function returned_1(uint v) external returns (bool) { return x.send(v); }
function overwritten(uint v) external { (bool ok,) = x.call{value: v}(""); (ok,) = w[0].call{value: v}(""); require(ok); }
function overwritten_1(uint v) external { bool ok; ok = x.send(v); ok = w[0].send(v); require(ok); }
function cleared(uint v) external { (bool ok,) = x.call{value: v}(""); ok = true; }
function late(uint v) external { bool ok; for (uint i; i < 3; i++) { (ok,) = w[i].call{value: v}(""); } require(ok); }
function require_2(uint v) external { for (uint i; i < 3; i++) { (bool ok,) = w[i].call{value: v}(""); require(ok); } }
function sometimes(uint v) external { (bool ok,) = x.call{value: v}(""); if (v > 5) { require(ok); } }
function event_(uint v) external { bool ok = x.send(v); emit E(ok); }
function stored(uint v) external { last = x.send(v); }
function unread(uint v) external { (bool ok,) = x.call{value: v}(""); }
function dropped(uint v) external { x.send(v); }
function require_or(uint v) external { bool ok = x.send(v); require(ok || v == 1); }
}'''


def test_fates():
    req = {'language': 'Solidity', 'sources': {'a.sol': {'content': SRC}}, 'settings': {'outputSelection': {'*': {'': ['ast']}}}}
    exe = next(os.path.join(os.environ['SOLC_DIR'], x) for x in os.listdir(os.environ['SOLC_DIR']) if '0.8.28' in x)
    ast = json.loads(subprocess.run([exe, '--standard-json'], input=json.dumps(req), capture_output=True, text=True).stdout)['sources']['a.sol']['ast']
    con = next(n for n in ast['nodes'] if n['nodeType'] == 'ContractDefinition'); leaf = F.Leaf([con], ['T']); bad = []
    for f in con['nodes']:
        if f['nodeType'] != 'FunctionDefinition': continue
        call = next(n for n in F.walk(f['body']) if n['nodeType'] == 'FunctionCall' and ((n.get('expression') or {}).get('memberName') == 'send' or (n['expression'].get('expression') or {}).get('memberName') == 'call'))
        got = [a[7:] for a in A.atoms(leaf, f, call['src']) if a.startswith('C:flag:')]; want = f['name'].rstrip('_0123456789')
        if got != [want]: bad.append((f['name'], got))
    assert not bad, bad
