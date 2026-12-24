# twins.py : SAFE twins of development alerts. One edit adds a working bound; the frozen rule must be silent on the edited entry afterwards.
import json,sys,re,random,pages
from multiprocessing import Pool
T=pages.T
NAMES=['minOut','amountOutMin','minReceived','minAmountOut','minimumReturn']
FEED='''interface AggregatorV3Interface { function latestRoundData() external view returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound); }
'''
HELP='''
    AggregatorV3Interface public priceFeed;
    function _oracleMinimum(uint256 amountIn) internal view returns (uint256) {
        (, int256 answer, , uint256 updatedAt, ) = priceFeed.latestRoundData();
        require(answer > 0 && block.timestamp - updatedAt < 3600, "stale price");
        return amountIn * uint256(answer) / 1e18 * 97 / 100;
    }
'''
def sp(n): a,k=n['src'].split(':')[:2]; return int(a),int(a)+int(k)
def zero_args(call):
    """literal 0 / 1 arguments that are the minimum(s)"""
    out=[]
    for a in call['arguments']:
        a=T.untuple(a)
        if a['nodeType']=='Literal' and a.get('value') in('0','1'): out.append(a)
        elif a['nodeType']=='FunctionCall' and a.get('names'):
            for nm,b in zip(a['names'],a['arguments']):
                b=T.untuple(b)
                if 'inimum' in nm and b['nodeType']=='Literal' and b.get('value') in('0','1'): out.append(b)
    return out
def one(a):
    path,v,h,k=a
    try:
        u,n,why=pages.load(path,v)
        raw=[x for x in T.findings(u_asts(n,v),[n],tuple(map(int,v.split('.'))),[],raw=True)]
        me=[x for x in raw if x['entry_src']==h['entry_src'] and x['contract']==h['contract']]
        if len(me)!=1 or me[0]['pid']!=h['pid']: return None
        x=me[0]; U=x['_u']; f=x['_x']['run'].entry; fn=x['_x']['fn']; node=x['_x']['node']; b=n.encode('utf-8','replace'); ed=[]; kind=None
        ps=f['parameters']; ptxt=lambda s:(sp(ps)[1]-1,sp(ps)[1]-1,((', ' if ps['parameters'] else '')+s).encode())
        S=h['pid'][8:]; nm=NAMES[k%5]
        if S in('SWAP_ZERO','SWAP_ROLE','LIQ_ZERO') and f is fn:
            z=zero_args(node); 
            if S=='LIQ_ZERO' and len(z)!=2 or S!='LIQ_ZERO' and len(z)!=1: return None
            ns=[nm] if len(z)==1 else ['minA','minB'] if k%2 else ['amountTokenMin','amountETHMin']
            ed=[sp(q)+(s.encode(),) for q,s in zip(z,ns)]+[ptxt(', '.join('uint256 '+s for s in ns))]; kind='caller minimum '+','.join(ns)+' passed to the call'
        elif S in('FEE_SWAP','SWAP_ZERO','SWAP_ROLE') and f is not fn:
            z=zero_args(node); 
            if len(z)!=1 or fn['nodeType']!='FunctionDefinition' or tuple(map(int,v.split('.')))<(0,6,0): return None
            am=[p.get('name') for p in T.params(fn) if 'uint256'==T.tstr(p)]
            if len(am)!=1 or not am[0]: return None
            con=U.owner.get(fn['id']); con=con if isinstance(con,dict) else U.node[con]
            ed=[sp(z[0])+(('_oracleMinimum(%s)'%am[0]).encode(),),(sp(fn)[1],sp(fn)[1],HELP.encode())]
            m=re.search(rb'\n\s*(abstract contract|contract|library|interface)\s',b); ed.append((m.start()+1,m.start()+1,FEED.encode())); kind='minimum from an external price feed'
        elif S=='SWAP_QUOTE' and f is fn:
            for q in node['arguments']:
                q=T.untuple(q)
                if q['nodeType'] in('Identifier','BinaryOperation','IndexAccess','FunctionCall') and re.search(r'min|out|expected|\[1\]|slip|quote',U.text(q),re.I) and not re.search('path|address',U.text(q)): ed=[sp(q)+(nm.encode(),),ptxt('uint256 '+nm)]; kind='on-chain quote replaced by a caller minimum'; break
        elif S=='HASH_PRIZE':
            for q in T.walk(f):
                if q.get('nodeType')=='FunctionCall' and U.text(q['expression']) in('keccak256','sha3','sha256') and q['arguments']:
                    g=T.untuple(q['arguments'][0]); w=g if g['nodeType']=='FunctionCall' and g['arguments'] and 'abi.' in U.text(g['expression']) else q
                    if w is q and tuple(map(int,v.split('.')))>=(0,5,0): continue
                    at=sp(w['arguments'][0])[0]; ed.append((at,at,b'msg.sender, ')); kind='the hash also covers msg.sender'
        elif S=='SELLER_PRICE' and f is fn:
            at=None
            r=x['_x']['run']; st=node
            for s in f['body']['statements']:
                if sp(s)[0]<=sp(node)[0]<sp(s)[1]: at=sp(s)[0]
            amt=T.untuple(node['arguments'][-1]); 
            if at is None: return None
            ed=[(at,at,('require(%s <= maxPrice, "price changed");\n        '%U.text(amt)).encode()),ptxt('uint256 maxPrice')]; kind='buyer limit maxPrice'
        if not ed: return None
        for s,e,t in sorted(ed,key=lambda z:(z[0],z[1]),reverse=True): b=b[:s]+t+b[e:]
        n2=b.decode('utf-8'); u2,_,why=pages.load(path,v,n2)
        if u2 is None: return dict(err=why)
        con=next(c for c in u2.leaves if c['name']==h['contract']); leaf=T.Leaf(u2,con)
        c=[q for q in leaf.entries if q.get('name')==f.get('name') and (nm in U2(u2,q) or 'min' in U2(u2,q).lower() or f is not fn or S in('HASH_PRIZE','SELLER_PRICE'))]
        if len(c)!=1: return dict(err='entries')
        left=[y for y in T.findings(u_asts(n2,v),[n2],tuple(map(int,v.split('.'))),[]) if y['contract']==h['contract'] and y['entry']==h['entry']]
        if left: return dict(err='rule still alerts '+left[0]['pid'])
        r=pages.Rec(leaf,c[0]); other=None
        return dict(path=path,v=v,shape=S,contract=h['contract'],entry=h['entry'],kind=kind,page=pages.render(u2,leaf,c[0],r,v,x['_x'].get('other') and next(q for q in leaf.entries if q.get('name')==x['_x']['other'].get('name'))),nsw=len(r.swaps))
    except Exception as e: return dict(err=repr(e)[:100])
def U2(u,q): return u.text(q)
def u_asts(n,v): return [pages.scan.U._solc(tuple(map(int,v.split('.'))),{'a.sol':n},(),60)[0]['a.sol']]
if __name__=='__main__':
    import pick_lib as P
    from collections import Counter,defaultdict
    txt={}
    for l in open('dev.txt.jsonl'): j=json.loads(l); txt[j['path'],j['i']]=j['p']
    A=defaultdict(list)
    for l in open('dev5.jsonl'):
        j=json.loads(l)
        for i,h in enumerate(j['hits']): A[h['pid'][8:]].append((j['path'],j['v'],h,txt[j['path'],i]))
    jobs=[]; rnd=random.Random(20261226)
    for S,q in {'SWAP_ZERO':90,'SWAP_ROLE':60,'FEE_SWAP':60,'LIQ_ZERO':45,'SWAP_QUOTE':25,'HASH_PRIZE':26,'SELLER_PRICE':6}.items():
        L=sorted(A[S],key=lambda z:(z[0],z[2]['line'])); rnd.shuffle(L); g=[]
        for z in L:
            if len(g)>=q: break
            G=P.grams(z[3])
            if len(z[3])<4500 and all(len(G&o)<.5*len(G|o) for _,o in g): g.append((z,G))
        jobs+=[z[:3]+(k,) for k,(z,_) in enumerate(g)]
    with Pool(4) as p: R=p.map(one,jobs,2)
    out=[dict(r,job=[j[0],j[2]['pid'],j[2]['entry_src'],j[2]['contract']]) for j,r in zip(jobs,R) if r and 'page' in r]
    json.dump(out,open('twins.json','w')); json.dump([dict(path=j[0],v=j[1],h=j[2]) for j,r in zip(jobs,R) if not(r and 'page' in r)],open('notwin.json','w'))
    print(Counter(j[2]['pid'] for j in jobs),Counter(r['shape'] for r in out),Counter((r or {'err':'none'})['err'][:70] for r in R if not r or 'err' in r))
