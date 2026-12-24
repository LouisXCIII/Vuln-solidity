import sys,json,gzip,glob;sys.setrecursionlimit(9000);sys.path.insert(0,'/home/user/Vuln-solidity/pick_by_class/rules_v17_reen')
import reen_attacks as Q
for f in sorted(glob.glob('mast/*.gz'))+['ast/'+json.loads(l)['id']+'.json.gz' for l in open('inc.jobs')]:
    d=json.load(gzip.open(f))
    if 'ast' in d: A,S=[d['ast']],[open('norm/'+f[4:-8]+'.sol',errors='replace').read()]
    elif 'asts' in d: A,S=d['asts'],d['sources']
    else: print('NOAST',f); continue
    er=[]
    for h in Q.findings(A,S,tuple(map(int,d['version'].split('.'))),er): print(f[4:40],h['pid'],h['contract'],h['function'],h['slot'],h['gain'],h['call_line'],h['write_line'])
    if er: print('   ERR',f[4:30],er[:3])
