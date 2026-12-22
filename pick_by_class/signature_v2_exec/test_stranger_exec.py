import sys,os; sys.path.insert(0,'/tmp/s'); import stranger_exec as S
S._init('/tmp/pr20c/pick_by_class/rules_v13')
T='''pragma solidity ^0.8.0;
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
open('T.sol','w').write(T)
for r in S.check_file('T.sol'): print(r.get('function'),r['res'],r.get('effects'),r.get('how'))
