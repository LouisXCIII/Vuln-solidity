# scanp.sh JOBS OUT : robust parallel scan, 40 shards, 3 at a time
cd /home/user/work; d=$(mktemp -d); split -n l/40 -d $1 $d/s.
ls $d/s.* | xargs -P 3 -I{} sh -c 'timeout 400 python3 bin/scan1.py {} {}.out > {}.log 2>&1 || echo FAIL {}'
python3 - $d $2 <<'P'
import sys,glob,json,re
u={};n=0
for f in glob.glob(sys.argv[1]+'/*.out'):
    for x in json.load(open(f)): u.setdefault((x['pid'],x['fh']),x)
for f in glob.glob(sys.argv[1]+'/*.log'):
    t=open(f).read(); n+=sum(map(int,re.findall(r"'ok': (\d+)",t)))
    for l in t.split('\n'):
        if l.startswith('EXC'): print(l[:200])
from collections import Counter
json.dump(list(u.values()),open(sys.argv[2],'w')); print('files ok',n,Counter(k[0] for k in u))
P
