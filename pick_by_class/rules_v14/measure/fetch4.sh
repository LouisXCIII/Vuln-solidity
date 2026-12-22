# only the folders of round 4 are written to disk; files of held incidents are not
set -e
cd /home/user/tintinweb
for x in "ethereum f8 fb" "polygon 60 af" "bsc 20 2f"; do set -- $x; r=smart-contract-sanctuary-$1
 git -C $r ls-tree -r --name-only HEAD contracts/mainnet | awk -F/ -v a=$2 -v b=$3 '$3>=a && $3<=b && /\.sol$/' > /tmp/$1.all
 python3 - $1 <<'P'
import sys,re
held={l.strip() for l in open('/home/user/work/held.addr')};n=0
with open('/tmp/%s.lst'%sys.argv[1],'w') as o:
    for l in open('/tmp/%s.all'%sys.argv[1]):
        if l.split('/')[-1][:40].lower() in held: n+=1;continue
        o.write(l)
print(sys.argv[1],'left out as held:',n)
P
 mkdir -p /home/user/round4/$1; wc -l < /tmp/$1.lst
 git -C $r --work-tree=/home/user/round4/$1 checkout HEAD --pathspec-from-file=/tmp/$1.lst
done
