import json,os,re,sys,subprocess,concurrent.futures as cf
sys.path.insert(0,'/home/user/src/ra')
import prep
sys.path.insert(0,'/home/user/wt/v9o3ee/pick_by_class/rules_v13'); import ur_typed as U
def one(f):
    raw=open(f,errors='replace').read()
    if '35a254223960' in f: raw='\n'.join(open(os.path.join(os.path.dirname(f),x)).read() for x in sorted(os.listdir(os.path.dirname(f))))
    specs=re.findall(r'\bpragma\s+solidity\s+([^;]+);',prep.blank(raw)); H=U.installed()
    raw=re.sub(r'\[email.protected\]','x@y',raw)
    if 'SafeERC20Upgradeable as SafeERC20' in raw or '16748Cb7' in f: raw=re.sub(r'using SafeERC20 for','using SafeERC20Upgradeable for',raw)
    if re.search(r'\bis\s+(?:\w+,\s*)*Ownable\b',raw) and not re.search(r'contract Ownable\b',raw):  # OpenZeppelin base missing from the mirror file
        raw+='\ncontract Ownable { address private _owner; constructor() public { _owner = msg.sender; } modifier onlyOwner() { require(msg.sender == _owner); _; } function owner() public view returns (address) { return _owner; } function transferOwnership(address n) public onlyOwner { _owner = n; } }\n'
    fn='function %s(uint256 a, uint256 b) internal pure returns (uint256) { return a %s b; }'
    ST={'SafeMath':'library SafeMath {'+' '.join(fn%x for x in(('add','+'),('sub','-'),('mul','*'),('div','/')))+' function sub(uint256 a, uint256 b, string memory m) internal pure returns (uint256) { require(b <= a, m); return a - b; } }',
        'IERC20':'interface IERC20 { function totalSupply() external view returns (uint256); function balanceOf(address a) external view returns (uint256); function transfer(address t, uint256 v) external returns (bool); function allowance(address o, address s) external view returns (uint256); function approve(address s, uint256 v) external returns (bool); function transferFrom(address f, address t, uint256 v) external returns (bool); }',
        'IBEP20':'interface IBEP20 { event Transfer(address indexed from, address indexed to, uint256 value); event Approval(address indexed owner, address indexed spender, uint256 value); function balanceOf(address a) external view returns (uint256); function transfer(address t, uint256 v) external returns (bool); }',
        'SafeERC20':'library SafeERC20 { function safeTransfer(IERC20 k, address t, uint256 v) internal { require(k.transfer(t, v)); } function safeTransferFrom(IERC20 k, address f, address t, uint256 v) internal { require(k.transferFrom(f, t, v)); } function safeApprove(IERC20 k, address t, uint256 v) internal { require(k.approve(t, v)); } }'}
    if '8B7218CF' in f or '4622aFF8' in f:
        for k,b in ST.items():
            if k!='IBEP20' and not re.search(r'(?:library|interface|contract)\s+'+k+r'\b',prep.blank(raw)) and re.search(r'\b'+k+r'\b',raw): raw+='\n'+b+'\n'
    if '4622aFF8' in f:  # interfaces the mirror file imports but does not contain, written from how they are used
        z='interface ICurveZapSimple {'+' '.join('function %s external returns (uint256);'%x for x in('remove_liquidity_one_coin(uint256 a,int128 i,uint256 m,bool u)','remove_liquidity_one_coin(uint256 a,int128 i,uint256 m)','remove_liquidity_one_coin(address p,uint256 a,int128 i,uint256 m,address r)','add_liquidity(uint256[4] calldata a,uint256 m)','add_liquidity(uint256[3] calldata a,uint256 m)','add_liquidity(uint256[3] calldata a,uint256 m,bool u)','add_liquidity(address p,uint256[4] calldata a,uint256 m)'))
        z+=' '.join('function %s external view returns (uint256);'%x for x in('calc_withdraw_one_coin(uint256 a,int128 i)','calc_withdraw_one_coin(uint256 a,int128 i,bool u)','calc_withdraw_one_coin(address p,uint256 a,int128 i)'))+'}'
        raw+='\n'.join(['',z,'interface IYearn { function pricePerShare() external view returns (uint256); function token() external view returns (address); function withdraw() external returns (uint256); function withdraw(uint256 a) external returns (uint256); function deposit() external returns (uint256); }','interface IATokenV2 { function UNDERLYING_ASSET_ADDRESS() external view returns (address); }','interface ICToken { function exchangeRateStored() external view returns (uint256); function underlying() external view returns (address); function redeem(uint256 a) external returns (uint256); }','interface ILendingPoolV2 { function withdraw(address a,uint256 b,address c) external; }','interface IBasket { function mint(uint256 a) external; }','interface ICurvePool { function exchange(int128 i,int128 j,uint256 a,uint256 m) external; }'])
    if '8B7218CF' in f: raw+='\ninterface IBEP20 { event Transfer(address indexed from, address indexed to, uint256 value); event Approval(address indexed owner, address indexed spender, uint256 value); function name() external view returns (string memory); function symbol() external view returns (string memory); function decimals() external view returns (uint8); function getOwner() external view returns (address); function totalSupply() external view returns (uint256); function balanceOf(address a) external view returns (uint256); function transfer(address t, uint256 v) external returns (bool); function allowance(address o, address s) external view returns (uint256); function approve(address s, uint256 v) external returns (bool); function transferFrom(address f, address t, uint256 v) external returns (bool); }\n'
    if '4622aFF8' in f: raw+='\nlibrary ABDKMath64x64 {}\ninterface ERC20 { function decimals() external view returns (uint8); }\n'
    s=prep.prep(raw); q='prep/'+f.replace('victim/','').replace('/','__'); cand=[v for v in sorted(H,reverse=True) if all(U._satisfies(v,x) for x in specs)] or [v for v in sorted(H,reverse=True) if any(U._satisfies(v,x) for x in specs)]
    err=''
    for v in (cand[:3]+cand[-2:]):
        t='pragma solidity %d.%d.%d;\n'%v+s; open(q,'w').write(t)
        r=subprocess.run([H[v],'--standard-json'],input=json.dumps({'language':'Solidity','sources':{'a.sol':{'content':t.replace('SPDX-License-Identifier:','SPDX-License-Identifier.')}},'settings':{'outputSelection':{'*':{'':['ast']}}}}),capture_output=True,text=True).stdout
        E=[e for e in json.loads(r).get('errors',[]) if e['severity']=='error']
        if not E: return f,q,'%d.%d.%d'%v,''
        err=err or (E[0].get('formattedMessage') or E[0]['message'])[:330]
    return f,None,None,err
if __name__=='__main__':
    os.makedirs('prep',exist_ok=True)
    R=[r for r in json.load(open('ra/split.json')) if r['split']==sys.argv[1]]
    fs=sorted({r['file'] for r in R}|set(sys.argv[2:]))
    with cf.ProcessPoolExecutor(4) as ex: O=list(ex.map(one,fs))
    json.dump({f:dict(q=q,v=v,err=e) for f,q,v,e in O},open('ra/comp_%s.json'%sys.argv[1],'w'),indent=0)
    print(len(O),sum(bool(q) for _,q,_,_ in O))
    if sys.argv[1]=='dev':
        for f,q,v,e in O:
            if not q: print('--',f[-40:],e.replace('\n',' ')[:260])
