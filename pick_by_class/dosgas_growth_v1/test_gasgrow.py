"""python3 test_gasgrow.py : made-up contracts with a known answer. Needs evmd (cargo build --release) and solc 0.4.26 and 0.8.x in SOLC_DIR."""
import gasgrow as G
P='pragma solidity %s;\n'
LIST='contract A { address[] public l; mapping(address=>uint) public d; uint public t; function join() public { %s l.push(msg.sender); d[msg.sender]=1; } function run() public { for(uint i=0;i<l.length;i++) t+=d[l[i]]; } }'
CASES=[
 ('grows, 0.8',dict(function='run',source=P%'^0.8.0'+LIST%''),'GROWS'),
 ('grows, 0.4',dict(function='run',source=P%'^0.4.18'+LIST%'',deploy_block=5_000_000),'GROWS'),
 ('cap of 100',dict(function='run',source=P%'^0.8.0'+LIST%'require(l.length<100);'),'STOPS'),
 ('only the owner adds',dict(function='run',source=P%'^0.8.0'+(LIST%'require(msg.sender==address(1));')),'NOGROW'),
 ('no loop',dict(function='set',source=P%'^0.8.0'+'contract A { address[] l; uint t; function join() public { l.push(msg.sender); } function set() public { t=7; } }'),'FLAT'),
 ('stops on low gas',dict(function='run',source=P%'^0.8.0'+'contract A { address[] l; mapping(uint=>uint) d; uint at; function join() public { l.push(msg.sender); } function run() public { uint i=at; for(;i<l.length && gasleft()>60000;i++) d[i]=1; at=i==l.length?0:i; } }'),'PAGED'),
 ('loop to an argument',dict(function='run',source=P%'^0.8.0'+'contract A { address[] l; mapping(uint=>uint) d; function join() public { l.push(msg.sender); } function run(uint n) public { require(n<=l.length); for(uint i;i<n;i++) d[i]=1; } }'),'GROWS_ARG'),
 ('bare function',dict(function='run',source='function run() public { for(uint i=0;i<l.length;i++) t+=1; }'),'NOSOURCE'),
 ('does not compile',dict(function='run',source=P%'^0.8.0'+'contract A { function run() public { missing(); } }'),'NOCOMPILE'),
 ('no such function',dict(function='other',source=P%'^0.8.0'+LIST%''),'NOFUNCTION'),
 ('no pragma line, given apart',dict(function='run',pragma='^0.4.18',source=(LIST%'').replace('uint i','uint256 i')),'GROWS'),
]
if __name__=='__main__':
    bad=0
    for name,j,want in CASES:
        r=G.one(dict(j,id=name,chain='eth'),4); ok=r['status']==want; bad+=not ok
        print('ok  ' if ok else 'FAIL',name,r['status'],r.get('solc') or '',[(k,p['cross']) for k,p in (r.get('passes') or {}).items()] if r['status']=='GROWS' else r.get('err') or '')
    import gzip,json,os,subprocess,sys,tempfile
    with tempfile.TemporaryDirectory() as d:                     # the local export: other names, null chain and address, .gz
        rows=[dict(cluster_id='c1',sha='s1',contract='A',fn='run',pragma='^0.4.18',chain=None,address=None,members=3,rule='r',source=CASES[1][1]['source']),
              dict(cluster_id='c2',sha='s2',contract=None,fn='run()',pragma=None,chain=None,address=None,members=1,rule='r',source=CASES[0][1]['source']),
              dict(cluster_id='c3',sha='s3',contract='A',fn='run',pragma='^0.4.18',chain=None,address=None,members=1,rule='r',source=CASES[6+1][1]['source'])]
        p=os.path.join(d,'in.jsonl.gz'); gzip.open(p,'wt').writelines(json.dumps(r)+'\n' for r in rows)
        subprocess.run([sys.executable,'gasgrow.py',p,os.path.join(d,'o'),'4','0','1'],check=True); o=[json.loads(l) for l in open(os.path.join(d,'o.0'))]
        ok=[(r['id'],r['status']) for r in o]==[('c1','GROWS'),('c2','GROWS'),('c3','NOSOURCE')] and o[0]['chain_known'] is False and o[0]['era_from'].startswith('pragma') and o[0]['address'] is None
        bad+=not ok; print('ok  ' if ok else 'FAIL','local export',[(r['id'],r['status'],r.get('era_limit'),r.get('era_from')) for r in o])
        subprocess.run([sys.executable,'sumup.py',p,os.path.join(d,'o')],check=True)
    raise SystemExit(bad)
