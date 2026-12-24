import sys,json;sys.path.insert(0,'bin')
import scan
out=[];st={}
for l in open(sys.argv[1]):
    i,s,h,er=scan.one(l); st[s[:3]]=st.get(s[:3],0)+1; out+=h
json.dump(out,open(sys.argv[2],'w'));print(st,len(out))
