import sys,json;sys.path.insert(0,'bin')
import ctx as C;R=C.R
O=json.load(open('r2.final.json'));P=json.load(open('r2.pick.json'))
for o,x in zip(O,P):
    if o['cls']!='Reentrancy': continue
    F,v=C.load(x['id']);con,fn=C.find(F,x);h=R._reentrancy(R.Run(F,con,fn))
    print('/'.join(sorted(q['gain'] for q in o['v'].values())).ljust(16),o['id'],(h[0]['gain'] or '-') if h else 'silent',x['slot'],x['function'])
