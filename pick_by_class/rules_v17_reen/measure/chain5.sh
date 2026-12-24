cd /home/user/work; while pgrep -f "run5.sh polygon" >/dev/null; do sleep 5; done
L="v17r5b.json v17r5p.json"
n(){ ROOT=x python3 bin/sample5.py $L | tee -a chain5.log | sed -n 's/^NFT_OUT.*new clusters \([0-9]*\).*/\1/p'; }
echo start > chain5.log; N=$(n)
for x in "arbitrum 465b14914e025d2892dd0b484ef8bf8b1efbefe3 a" "avalanche ede8e9c020fe9e883a6969a45540a74a13bca307 v" "fantom 0d6afffbe34c4443d482d9710bf39347ec4c0b00 f" "optimism 0fdedeb6844dabb8b311c70636e375edebaf2023 o"; do set -- $x
 [ "$N" -ge 46 ] && break
 echo "== $1" >> chain5.log; bash bin/run5.sh $1 $2 00 ef $3 >> chain5.log 2>&1; L="$L v17r5$3.json"; N=$(n)
done; echo ALLDONE >> chain5.log
