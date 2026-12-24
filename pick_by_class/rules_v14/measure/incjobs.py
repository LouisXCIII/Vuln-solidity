import json,os,subprocess,sys
I=json.load(open('inc.json')); pick={'RariCapital':['Bank.sol'],'Visor':['RewardsHypervisor.sol'],'Revest':['Revest.sol'],'N00d':['SushiBar.sol','n00dToken.sol'],'DFX':['Curve.sol'],'LuckyTiger':['luckytiger.sol'],'Sturdy':['LendingPool.sol'],'Arcadia':['LendingPool.sol','Factory.sol'],'Earning':['EFVault.sol'],'unicly':['PointFarm.sol'],'NFTTrader':['BatchSwap.sol']}
out='';n=0
for ch,root,lim in(('eth','/home/user/tintinweb/smart-contract-sanctuary-ethereum/contracts/mainnet/',0xdf),('bsc','/home/user/tintinweb/smart-contract-sanctuary-bsc/contracts/mainnet/',0x1f)):
    L=[]
    for o in I:
        for k,fs in pick.items():
            if o['name'].startswith(k) or k in o['name']:
                for a,c,p in o['hit']:
                    if c==ch and int(p.split('/')[2],16)<=lim and any(p.endswith('_'+f) for f in fs): L.append(p.split('mainnet/')[1])
    L=sorted(set(L)); print(ch,L); open('ij.jsonl','w').write('\n'.join(json.dumps(dict(path=p)) for p in L))
    if L: subprocess.run([sys.executable,'bin/jobs.py','ij.jsonl','ij.jobs'],env=dict(os.environ,ROOT=root,TAG='inc_'+ch+'_'),check=True); out+=open('ij.jobs').read()
open('inc.jobs','w').write(out)
