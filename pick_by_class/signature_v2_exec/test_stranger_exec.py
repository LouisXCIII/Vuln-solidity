"""Functions with a known answer for stranger_exec.py. Needs pyrevm, eth-abi and SOLC_DIR; run: python3 -m pytest test_stranger_exec.py"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import stranger_exec as S

SRC = '''pragma solidity ^0.8.0;
contract T { address public owner; mapping(address=>bool) admin; mapping(address=>uint) public balanceOf; address fee; bool on; uint price;
 constructor(){owner=msg.sender; balanceOf[msg.sender]=1e24;}
 modifier only(){require(msg.sender==owner||admin[msg.sender]);_;}
 function transfer(address a,uint v) public returns(bool){balanceOf[msg.sender]-=v;balanceOf[a]+=v;return true;}
 function setOwner(address a) public only {owner=a;}
 function bad_setOwner(address a) public {owner=a;}
 function bad_addAdmin(address a) public {admin[a]=true;}
 function init(address a) public {require(!on);on=true;owner=a;}
 function setFee(address a) public {fee=a;}
 function setPrice(uint a) public {price=a;}
 function withdraw() public only {payable(msg.sender).transfer(address(this).balance);}
 function bad_withdraw() public {payable(msg.sender).transfer(address(this).balance);}
 function sweep() public {payable(owner).transfer(address(this).balance);}
 function kill() public only {selfdestruct(payable(msg.sender));}
 function bad_kill() public {selfdestruct(payable(msg.sender));}
 function bad_burn(address a,uint v) public {balanceOf[a]-=v;}
 function burn(uint v) public {balanceOf[msg.sender]-=v;}
 function bad_mint(uint v) public {balanceOf[msg.sender]+=v;}
 function faucet() public {balanceOf[msg.sender]+=5;}
 function mint(address a,uint v) public only {balanceOf[a]+=v;}
 function wrap(address t,uint v) public {I(t).transferFrom(msg.sender,address(this),v);balanceOf[msg.sender]+=v;}
}
interface I{function transferFrom(address,address,uint) external returns(bool);}'''

EFFECT = {'bad_setOwner': 'AUTH', 'bad_addAdmin': 'AUTH', 'bad_withdraw': 'ETHER', 'bad_kill': 'ETHER', 'bad_burn': 'LOSS', 'bad_mint': 'MINT'}
GUARDED = {'setOwner', 'withdraw', 'kill', 'mint'}
NO_EFFECT = {'setFee', 'setPrice', 'sweep', 'burn', 'faucet', 'wrap', 'init'}                 # OPEN or INIT: nothing gained, never read as "safe"


def test_known_functions(tmp_path):
    f = tmp_path / 'T.sol'
    f.write_text(SRC)
    S._init(os.path.join(HERE, '..', 'rules_v13'))
    r = {x['function']: x for x in S.check_file(str(f)) if 'function' in x}
    for n, e in EFFECT.items():
        assert r[n]['res'] == 'EFFECT' and e in r[n]['effects'], (n, r[n]['res'], r[n].get('effects'))
    for n in GUARDED:
        assert r[n]['res'] == 'GUARDED', (n, r[n]['res'])
    for n in NO_EFFECT:
        assert r[n]['res'] not in ('EFFECT', 'GUARDED'), (n, r[n]['res'])
