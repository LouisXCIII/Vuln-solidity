"""Runs the line on small contracts written for this test. python3 test_factory.py SOLC_DIR BINARY   (BINARY = factory_run)"""
import json, os, subprocess, sys, tempfile
H = os.path.dirname(os.path.abspath(__file__)); SOLC, EXE = map(os.path.abspath, sys.argv[1:3])
BAD = '''pragma solidity ^0.4.24;
contract Bad { mapping(address=>uint) bal; address owner; address[] list; uint price=1 ether; mapping(address=>uint) got; uint total; bool open;
  constructor() public { owner=msg.sender; }
  function give() public { bal[msg.sender]+=100; }
  function batch(address[] r,uint v) public { uint a=r.length*v; require(v>0&&bal[msg.sender]>=a); bal[msg.sender]-=a; for(uint i;i<r.length;i++) bal[r[i]]+=v; }
  function fund() public payable { total+=msg.value; }
  function eq() public { require(address(this).balance==total); got[msg.sender]=1; }
  function join() public { list.push(msg.sender); }
  function payAll() public { require(msg.sender==owner); for(uint i;i<list.length;i++) got[list[i]]+=1; }
  function claim(uint x) public { require(x==5&&address(this).balance>=1 ether&&open); open=false; total-=1 ether; msg.sender.transfer(1 ether); }
  function setOpen() public { require(msg.sender==owner); open=true; }
  function setPrice(uint p) public { require(msg.sender==owner&&p>0); price=p; }
  function buy() public payable { got[msg.sender]+=msg.value*1000/price; }
  function exec(address t,bytes d) public { t.call(d); }
  function dele(address t,bytes d) public { t.delegatecall(d); } }'''
KING = '''pragma solidity ^0.4.24;
contract King { address king; uint prize=1 ether;
  function bid() public payable { require(msg.value>prize); if(king!=0) king.transfer(prize); king=msg.sender; prize=msg.value; } }'''
QUIZ = '''pragma solidity ^0.4.24;
contract Quiz { bool open; bytes32 h=keccak256(abi.encodePacked(uint(5)));
  function fill() public payable { open=true; }
  function claim(uint x) public { require(keccak256(abi.encodePacked(x))==h&&open); open=false; msg.sender.transfer(address(this).balance); } }'''
GOOD = '''pragma solidity ^0.4.24;
contract Good { mapping(address=>uint) bal; address owner; mapping(address=>uint) due; uint cap=1000;
  constructor() public { owner=msg.sender; bal[owner]=1000; }
  function send(address t,uint v) public { require(bal[msg.sender]>=v); bal[msg.sender]-=v; bal[t]+=v; }
  function put() public payable { due[msg.sender]+=msg.value; }
  function take() public { uint v=due[msg.sender]; due[msg.sender]=0; msg.sender.transfer(v); }
  function exec(address t,bytes d) public { require(msg.sender==owner); t.call(d); }
  function add(uint a) public { uint c=cap+a; require(c>=cap); bal[msg.sender]+=0; } }'''
FIXED = BAD.replace('contract Bad', 'contract Fixed').replace('pragma solidity ^0.4.24', 'pragma solidity 0.8.17').replace('address[] r', 'address[] memory r').replace('bytes d', 'bytes memory d').replace('constructor() public', 'constructor()') \
    .replace('msg.sender.transfer', 'payable(msg.sender).transfer')
d = tempfile.mkdtemp(); os.makedirs(d + '/src'); L = []
for i, (n, s) in enumerate((('Bad', BAD), ('King', KING), ('Quiz', QUIZ), ('Good', GOOD), ('Fixed', FIXED))):
    a = '%040x' % (0x1111 * (i + 1) + (1 << 156)); open('%s/src/%s.sol' % (d, a), 'w').write(s); L.append('contracts/mainnet/%s/%s_%s.sol' % (a[:2], a, n))
open(d + '/b.txt', 'w').write('\n'.join(L))
sh = lambda *c: subprocess.run(c, check=True, env=dict(os.environ, SOLC_BINS=SOLC), stdout=subprocess.DEVNULL)
sh(sys.executable, H + '/compile_jobs.py', d + '/b.txt', d + '/src', d + '/j'); sh(EXE, d + '/j', d + '/e', '200000', '20', '4'); sh(sys.executable, H + '/candidates.py', d + '/e', d + '/j', d + '/c')
got = {}
for l in open(d + '/c'):
    r = json.loads(l)
    for x in r['evidence']:
        if not x.get('trusted'): got.setdefault(r['contract'], set()).add((x['kind'], r['function']))
b = got.get('Bad', set())
for w in (('WRAP', 'batch'), ('FORCED', 'eq'), ('GROW', 'payAll'), ('PARAM', 'buy'), ('ANYCALL', 'exec'), ('DELEG', 'dele')): assert w in b, (w, b)
assert ('REFUSE', 'bid') in got['King'] and ('COPY', 'claim') in got['Quiz'], got
assert not got.get('Good'), got['Good']
assert not any(k == 'WRAP' for k, _ in got.get('Fixed', ())), got['Fixed']                    # checked arithmetic of 0.8 reverts
print('ok', {k: sorted(v) for k, v in got.items()})
