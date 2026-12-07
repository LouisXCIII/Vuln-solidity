"""Download Solodit (Cyfrin) findings to a LOCAL file for research use (not for redistribution: Solodit's terms ask for
attribution and forbid republishing the raw data; only derived labels such as finding id / function / commit are shared).
Needs a free API key from solodit.cyfrin.io (account -> API), exported as SOLODIT_API_KEY.

Usage (from buildVocab/trainning/dataset):
    export SOLODIT_API_KEY=...            # never commit the key
    python3 -I pick_by_class/solodit_fetch.py                 # HIGH + MEDIUM, newest first, resumable
Output: external_benchmarks/raw_downloads/solodit/findings_hm.jsonl  (+ state.json for resume)
API (as used by the public crawler Oblivionis214/solodit-crawler): POST https://solodit.cyfrin.io/api/v1/solodit/findings,
header X-Cyfrin-API-Key, body {page, pageSize<=100, filters:{impact:[...], sortField:'Recency', sortDirection:'Desc'}};
response {findings:[...], metadata:{totalResults,totalPages}, rateLimit:{remaining,reset}}; limit 20 requests / 60 s."""
import os, sys, json, time, urllib.request, urllib.error

URL = 'https://solodit.cyfrin.io/api/v1/solodit/findings'
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(HERE), 'external_benchmarks', 'raw_downloads', 'solodit')

def post(body, key, tries=4):
    data = json.dumps(body).encode()
    for k in range(tries):
        req = urllib.request.Request(URL, data=data, method='POST',
                                     headers={'Content-Type': 'application/json', 'X-Cyfrin-API-Key': key})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            if e.code == 429:
                wait = int(e.headers.get('X-RateLimit-Reset', '60') or 60); wait = min(max(wait - int(time.time()), 5), 90) if wait > 10 ** 9 else min(wait, 90)
                print('429, waiting', wait, 's', flush=True); time.sleep(wait); continue
            if e.code in (401, 403): sys.exit('API key rejected (HTTP %d). Check SOLODIT_API_KEY.' % e.code)
            time.sleep(2 ** k * 3)
        except (urllib.error.URLError, TimeoutError):
            time.sleep(2 ** k * 3)
    raise RuntimeError('request failed after %d tries' % tries)

def main():
    key = os.environ.get('SOLODIT_API_KEY')
    if not key: sys.exit('export SOLODIT_API_KEY=<your key> first (free key at solodit.cyfrin.io)')
    os.makedirs(OUT, exist_ok=True)
    out = os.path.join(OUT, 'findings_hm.jsonl'); st_p = os.path.join(OUT, 'state.json')
    st = json.load(open(st_p)) if os.path.exists(st_p) else {'next_page': 1, 'ids': 0}
    seen = set()
    if os.path.exists(out):
        for l in open(out):
            try: seen.add(json.loads(l)['id'])
            except Exception: pass
    page = st['next_page']
    with open(out, 'a') as fo:
        while True:
            d = post({'page': page, 'pageSize': 100, 'filters': {'impact': ['HIGH', 'MEDIUM'], 'sortField': 'Recency', 'sortDirection': 'Desc'}}, key)
            fs = d.get('findings') or []; meta = d.get('metadata') or {}
            new = 0
            for f in fs:
                if f.get('id') in seen: continue
                seen.add(f.get('id')); fo.write(json.dumps(f, ensure_ascii=False) + '\n'); new += 1
            fo.flush(); print('page %d/%s: %d findings, %d new, total %d' % (page, meta.get('totalPages'), len(fs), new, len(seen)), flush=True)
            st = {'next_page': page + 1, 'ids': len(seen), 'totalResults': meta.get('totalResults')}; json.dump(st, open(st_p, 'w'))
            if not fs or (meta.get('totalPages') and page >= meta['totalPages']): break
            rl = d.get('rateLimit') or {}
            time.sleep(3 if (rl.get('remaining') is None or rl.get('remaining', 2) >= 2) else 60)
            page += 1
    print('done:', len(seen), 'findings ->', out)

if __name__ == '__main__':
    main()
