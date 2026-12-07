# Do chinh xac tren cot indices (khong tai tao text): ty le <unk>, nhom token, VAR/FUNC, do dai.
import csv, json, sys, collections, math
csv.field_size_limit(10**9)
d = sys.argv[1]
T = json.load(open(f'{d}/vocab_run.json'))['TOKEN']; inv = {v: k for k, v in T.items()}
rows = list(csv.DictReader(open(f'{d}/handlabel_slices.csv')))
cnt = collections.Counter(); lens = []; nslice = collections.Counter(); per_method = collections.Counter()
unk_slices = 0
for r in rows:
    ids = [int(x) for x in r['indices'].split(',') if x]
    toks = [inv.get(i, f'?{i}') for i in ids]
    cnt.update(toks); lens.append(len(ids)); per_method[r['slice_method']] += 1
    if 1 in ids: unk_slices += 1
N = sum(cnt.values())
def share(ks): return sum(cnt[k] for k in ks) / N
print(f'slices={len(rows)} tokens={N} mean_len={N/len(rows):.1f} median={sorted(lens)[len(lens)//2]} p90={sorted(lens)[int(.9*len(lens))]} >512={sum(l>512 for l in lens)/len(lens):.3f} >1024={sum(l>1024 for l in lens)/len(lens):.3f}')
print('methods', dict(per_method))
print(f"<unk> share={cnt['<unk>']/N:.5f} slices_with_unk={unk_slices}")
for g in ['<PAREN>','<PUNC>','<BLOCK>','<ARITH>','<ASSIGN>','<CMP>','<NUM>','<STR>','<HEX>','<ADDR>','VULN_START','VULN_END','<VAR_OVF>','<FUNC_OVF>','[',']']:
    print(f'  {g:12s} {cnt[g]/N:.4f}')
print(f"  PAREN+PUNC+BLOCK = {share(['<PAREN>','<PUNC>','<BLOCK>']):.4f}")
var = [k for k in cnt if k.startswith('VAR_')]; fn = [k for k in cnt if k.startswith('FUNC_')]
print(f'  VAR_n={share(var):.4f} FUNC_n={share(fn):.4f}')
ops = [k for k in cnt if T.get(k, 0) >= 4426]
print('  appended ops share', f'{share(ops):.4f}', sorted(((k, cnt[k]) for k in ops), key=lambda x: -x[1])[:12])
prom = [k for k in cnt if 426 <= T.get(k, -1) < 4426]
print('  run-promoted tokens', sorted(((k, T[k], cnt[k]) for k in prom), key=lambda x: x[1]))
H = -sum(c / N * math.log2(c / N) for c in cnt.values())
print(f'unigram entropy={H:.3f} bits, distinct types={len(cnt)}')
print('top30', cnt.most_common(30))
