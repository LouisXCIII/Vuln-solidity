# Kiem tra: moi phan biet bao mat ma luat/dinh nghia can co con KHOI PHUC duoc sau tokenize -> encode -> decode.
# Doan code TU DUNG theo dac ta Solidity (khong lay tu du lieu). Dung: test_v9_features.py <vocab.json>
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tokwrap
vocab = sys.argv[1]
V = json.load(open(vocab))['TOKEN']; inv = {v: k for k, v in V.items()}
t = tokwrap.make(vocab=vocab); tk = tokwrap.tk
def dec(code):
    toks = t.tokenize(code, max_length=10**9)
    return [inv.get(V.get(x, 1), '<unk>') for x in toks]   # encode (khong promote) -> decode
def has_seq(seq, sub):
    return any(seq[i:i + len(sub)] == sub for i in range(len(seq) - len(sub) + 1))
def differ(a, b):
    return dec(a) != dec(b)
SOLC = tk.v9_solc_token('pragma solidity ^0.8.4;') if hasattr(tk, 'v9_solc_token') else None
F = [
 ('msg.sender giu nguyen', lambda: 'msg' in dec('x = msg.sender;') and 'sender' in dec('x = msg.sender;')),
 ('tx.origin giu nguyen', lambda: 'origin' in dec('require(tx.origin == a);')),
 ('call.value / delegatecall / send / transfer', lambda: all(w in dec('a.call.value(1)(); b.delegatecall(d); c.send(1); c.transfer(1);') for w in ['call', 'value', 'delegatecall', 'send', 'transfer'])),
 ('block.timestamp / now / block.number', lambda: all(w in dec('if (block.timestamp > now && block.number > 1) {}') for w in ['timestamp', 'now', 'number'])),
 ('selfdestruct', lambda: 'selfdestruct' in dec('selfdestruct(owner);')),
 ('unchecked', lambda: 'unchecked' in dec('unchecked { x += 1; }')),
 ('assembly', lambda: 'assembly' in dec('assembly { let x := 1 }')),
 ('== khac !=', lambda: differ('if (a == b) {}', 'if (a != b) {}')),
 ('+= khac -=', lambda: differ('a += b;', 'a -= b;')),
 ('mo ngoac khac dong ngoac', lambda: differ('x = ((1));', 'x = ))1((;')),
 ('{ khac }', lambda: differ('if (a) { b; }', 'if (a) } b; {')),
 ('. khac ;', lambda: differ('a.b;', 'a;b.')),
 ('2300 khac so khac', lambda: differ('a.call.gas(2300)();', 'a.call.gas(5000)();')),
 ('0 khac 1', lambda: differ('x = 0;', 'x = 1;')),
 ('1 ether khac 1 days', lambda: differ('x = 1 ether;', 'x = 1 days;')),
 ('1e18 khac 7', lambda: differ('x = 1e18;', 'x = 7;')),
 ('encodePacked giu nguyen', lambda: 'encodePacked' in dec('keccak256(abi.encodePacked(a));')),
 ('blockhash giu nguyen', lambda: 'blockhash' in dec('x = blockhash(block.number - 1);')),
 ('gasleft giu nguyen', lambda: 'gasleft' in dec('require(gasleft() > 1);')),
 ('bien quyen (theo than lenh) khac bien thuong o cau ghi', lambda: dec('require(msg.sender == boss); boss = x;')[-4:] != dec('require(cnt > 0); cnt = x;')[-4:]),
 ('nonReentrant khac modifier khac', lambda: differ('function f() public nonReentrant {}', 'function f() public foo {}')),
 ('balances khac bien thuong', lambda: differ('balances[msg.sender] -= v;', 'stuff[msg.sender] -= v;')),
 ('owner theo ten (khong co than lenh)', lambda: differ('owner = x;', 'stuff = x;')),
 ('whenNotPaused khac modifier khac', lambda: differ('function f() public whenNotPaused {}', 'function f() public foo {}')),
 ('onlyOwner/onlyowner/transferOwnerShip gop ve dang chuan', lambda: not differ('function f() public onlyOwner {}', 'function f() public onlyowner {}') and not differ('transferOwnership(a);', 'transferOwnerShip(a);')),
 ('marker VULN nguyen khoi', lambda: has_seq(dec('<VULN_START> a.call(); <VULN_END>'), ['VULN_START']) and '<CMP>' not in dec('<VULN_START> x <VULN_END>')),
 ('phien ban solc', lambda: SOLC is not None and SOLC in dec(SOLC + ' function f() {}')),
 ('SWC-105 (T003): check dung khac check sai bien', lambda: differ('require(msg.sender == owner); owner = newOwner;', 'require(msg.sender == newOwner); owner = newOwner;')),
 ('khong <unk>', lambda: '<unk>' not in dec('pragma solidity ^0.4.24; contract C { mapping(address=>uint) balances; function w() public { uint a = balances[msg.sender]; require(msg.sender.call.value(a)()); balances[msg.sender] = 0; } }')),
]
ok = 0
for name, f in F:
    try: r = bool(f())
    except Exception as e: r = False; name += f' (loi {e})'
    ok += r; print(('DAT ' if r else 'MAT ') + name)
print(f'{ok}/{len(F)} dac trung khoi phuc duoc')
