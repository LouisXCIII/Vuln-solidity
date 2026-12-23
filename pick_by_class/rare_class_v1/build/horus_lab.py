import json,re,collections,sys
sys.path.insert(0,'/home/user/w'); from fn import funcs
norm=lambda c:re.sub(r'\s+',' ',re.sub(r'//[^\n]*|/\*.*?\*/','',c,flags=re.S)).strip()
H=json.load(open('horus_c.json')); g=collections.defaultdict(list)
for a,L in H:
    for n,c,l,code in L:
        if n in('increaseAllowance','decreaseAllowance','setPrices','MESH','TokenERC20','Token','FAMELINK','setconf','approve'): continue
        g[norm(code)].append((a,n,c,l,code))
G=sorted(g.items(),key=lambda x:-len(x[1]))
V={1:'mul_wrap_passes_check',7:'mul_wrap_passes_check',22:'mul_wrap_passes_check',54:'mul_wrap_passes_check',3:'inverted_check_underflow',16:'inverted_check_underflow',18:'inverted_check_underflow',6:'sub_without_check',8:'sub_without_check',9:'sub_without_check',75:'sub_without_check',76:'sub_without_check',83:'sub_without_check',34:'sub_without_check',13:'allowance_sub_without_check',64:'allowance_sub_without_check',71:'inverted_check_underflow',79:'allowance_sub_without_check',65:'allowance_sub_without_check',25:'add_wrap_passes_check',43:'add_wrap_passes_check',50:'add_wrap_passes_check',28:'sum_wrap_passes_check',57:'sum_wrap_passes_check',40:'sum_wrap_passes_check',45:'sum_wrap_passes_check',82:'mul_wrap_passes_check'}
R=[]
for i,m in V.items():
    for a,n,c,l,code in G[i][1]: R.append(dict(cls='IntegerOU',label=1,address=a,function=n,contract=c,line=l,mech=m,code=code,source='Horus (attack transactions 2016-2020)'))
# POWH family: sell() reached from transferTokens
from collections import Counter
for a,*_ in G[0][1]:
    fs=list(funcs(open(f'/home/user/src2/{a}.sol',errors='replace').read()))
    s=[f for f in fs if f['name']=='sell']; t=[f for f in fs if f['name']=='transferTokens']
    if a==G[0][1][0][0]: print(s[0]['code'],t[0]['code'])
    for f in s: R.append(dict(cls='IntegerOU',label=1,address=a,function='sell',contract=f['contract'],line=f['line'],mech='sender_sub_after_delegated_transfer',code=f['code'],source='Horus (attack transactions 2016-2020)'))
json.dump(R,open('horus_pos.json','w'))
print(len(R),'functions',len({r['address'] for r in R}),'contracts',len({norm(r['code']) for r in R}),'distinct code'); print(Counter(r['mech'] for r in R))
allc={a for a,L in H}; print('left',sorted(x[:8] for x in allc-{r['address'] for r in R}))
