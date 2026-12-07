import sys, os, time, gc, psutil, torch
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import train_cloud_v9 as T
from torch.utils.data import DataLoader
p = psutil.Process(); t = time.time(); peak = 0
tr = T.V9Data('external_benchmarks/dataset_v12B/train.jsonl.gz', 512); gc.collect()
va = T.V9Data('external_benchmarks/dataset_v12B/val.jsonl.gz', 512); te = T.V9Data('external_benchmarks/dataset_v12B/test.jsonl.gz', 512); gc.collect()
print('loaded train %d val %d test %d | main rss %.2f GB | %.0fs' % (len(tr), len(va), len(te), p.memory_info().rss / 2**30, time.time() - t), flush=True)
dl = DataLoader(tr, batch_size=64, shuffle=True, num_workers=4, collate_fn=T.make_collate(512), persistent_workers=True)
for k, b in enumerate(dl):
    if k % 500 == 0:
        ps = [p] + p.children(recursive=True); pss = sum(x.memory_full_info().pss for x in ps) / 2**30
        print('batch %d total PSS %.2f GB (procs %d)' % (k, pss, len(ps)), flush=True)
    if k >= 2000: break
