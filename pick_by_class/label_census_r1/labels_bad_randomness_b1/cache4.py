exec(open('/home/user/w/pchk.py').read())
import glob,pyarrow.parquet as pq
src=open(W+'r2b.py').read();exec(src[src.index("T,out=pickle.load"):src.index("READ=re.compile")].replace("need={","pick=pick[227:900];need={"))
o=[]
for i,(c,cn,ad) in enumerate(pick):
    g=get(ad,cn)
    if g: o.append((i,c,cn,ad)+g)
pickle.dump(o,open(W+'pool4.pkl','wb'));print(len(pick),len(o))
