import sys, os, resource, time, psutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import train_cloud_v9 as T
p = psutil.Process(); base = p.memory_info().rss
for lim in (50000, 100000):
    t = time.time(); d = T.V9Data('external_benchmarks/dataset_v12B/train.jsonl.gz', 512, lim)
    print('limit %d rows %d rss %.2f GB (+%.2f over base) %.0fs' % (lim, len(d), p.memory_info().rss / 2**30, (p.memory_info().rss - base) / 2**30, time.time() - t), flush=True); del d
