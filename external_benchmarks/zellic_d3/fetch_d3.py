"""fetch_d3.py (2026-12-16) - PREREG_track2 §1: list, select, fetch and verify the Zellic D3 pool (6,000 contracts, seed 20261220).

    python3 -I fetch_d3.py list       # pin revision sha, list organized_contracts/<xx>/<id> dirs + files (sizes) -> listing.json.gz
    python3 -I fetch_d3.py select     # check the listing reproduces D2 (seed 20261215), then select D3 -> zellic_d3_manifest.json
    python3 -I fetch_d3.py fetch      # download (resumable, concurrency 1) into files/, record sha256 -> d3_file_hashes.tsv
    python3 -I fetch_d3.py verify     # re-hash files/ against d3_file_hashes.tsv and the manifest content_sha256

Never substitutes a missing id. Sources are third-party (licence unverified): local only, never committed.
"""
import gzip, hashlib, json, os, random, sys, time, urllib.error, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__)); FILES = os.path.join(HERE, 'files')
D2 = os.path.join(HERE, '..', 'zellic_d2', 'zellic_d2_manifest.json')
REPO = 'Zellic/smart-contract-fiesta'; API = 'https://huggingface.co/api/datasets/' + REPO
SEED, N = 20261220, 6000
rng = random.Random(SEED)


def http(url):
    for a in range(6):
        try:
            r = urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'research-client'}), timeout=120)
            return r.read(), r.headers
        except urllib.error.HTTPError as e:
            if e.code not in (429, 500, 502, 503, 504): raise
            ra = e.headers.get('Retry-After') if e.headers else None
            w = min(600.0, float(ra)) if ra and ra.replace('.', '', 1).isdigit() else rng.uniform(0, min(600.0, 10.0 * 2 ** a))
        except Exception:
            w = rng.uniform(0, min(600.0, 10.0 * 2 ** a))
        if a < 5: time.sleep(w + rng.uniform(0, 2))
    raise RuntimeError('failed: ' + url)


def do_list():
    sha = json.loads(http(API)[0])['sha']; print('revision', sha, flush=True)
    url = '%s/tree/%s/organized_contracts?recursive=true&expand=false' % (API, sha); dirs = {}; n = 0
    while url:
        body, hd = http(url); n += 1
        for e in json.loads(body):
            p = e['path'].split('/')
            if e['type'] == 'file' and len(p) == 4: dirs.setdefault('/'.join(p[:3]), []).append([p[3], e['size']])
        url = None
        for part in (hd.get('Link') or '').split(','):
            if 'rel="next"' in part: url = part[part.find('<') + 1:part.find('>')]
        if n % 20 == 0: print('pages', n, 'dirs', len(dirs), flush=True)
        time.sleep(0.5)
    with gzip.open(os.path.join(HERE, 'listing.json.gz'), 'wt') as fo: json.dump(dict(revision=sha, dirs=dirs), fo)
    print('listed dirs', len(dirs), 'pages', n)


def do_select():
    L = json.load(gzip.open(os.path.join(HERE, 'listing.json.gz'), 'rt')); dirs = L['dirs']; keys = sorted(dirs)
    d2 = json.load(open(D2)); k2 = keys[:d2['listing_size']]; random.Random(d2['seed']).shuffle(k2)   # A1: D2 listing = sorted[:48087]
    ok = k2[:2000] == [x['key'] for x in d2['keys']]
    print('listing size', len(keys), '(D2 listed %d)' % d2['listing_size'], 'D2 reproduced:', ok)
    if not ok: sys.exit('STOP: the listing does not reproduce D2 (PREREG_track2 §1)')
    d2k = {x['key'] for x in d2['keys']}; pool = [k for k in keys if k not in d2k]; random.Random(SEED).shuffle(pool)
    sel = [dict(key=k, files=sorted(dirs[k])) for k in pool[:N]]
    m = dict(source='huggingface.co/datasets/%s' % REPO, revision_sha=L['revision'], listing_size=len(keys), seed=SEED, n=N,
             selection='keys=sorted(listing) minus D2 keys; random.Random(%d).shuffle(keys); keys[:%d]' % (SEED, N), excluded_d2=len(d2k), keys=sel)
    m['manifest_sha256'] = hashlib.sha256(json.dumps(sel, sort_keys=True).encode()).hexdigest()
    json.dump(m, open(os.path.join(HERE, 'zellic_d3_manifest.json'), 'w'), indent=0)
    print('selected', len(sel), 'files', sum(len(x['files']) for x in sel), 'bytes', sum(s for x in sel for _, s in x['files']))


def do_fetch():
    M = json.load(open(os.path.join(HERE, 'zellic_d3_manifest.json'))); base = 'https://huggingface.co/datasets/%s/resolve/%s/%%s/%%s' % (REPO, M['revision_sha'])
    for i, it in enumerate(M['keys']):
        cid = it['key'].split('/')[-1]; d = os.path.join(FILES, cid)
        if os.path.exists(os.path.join(d, '.done')): continue
        os.makedirs(d, exist_ok=True); ok = True
        for fn, sz in it['files']:
            try: b, _ = http(base % (it['key'], urllib.parse.quote(fn)))
            except Exception as e: b = None; print('FAILED', it['key'], fn, repr(e)[:80], flush=True)
            if b is None or len(b) != sz:
                ok = False; print('FAILED', it['key'], fn, 'size' if b is not None else '', flush=True); break
            open(os.path.join(d, fn), 'wb').write(b); time.sleep(1.0)
        if ok: open(os.path.join(d, '.done'), 'w').write('1')
        if (i + 1) % 200 == 0: print(i + 1, flush=True)
    do_verify(write=True)


def do_verify(write=False):
    M = json.load(open(os.path.join(HERE, 'zellic_d3_manifest.json'))); T = os.path.join(HERE, 'd3_file_hashes.tsv')
    rows, missing = [], set()
    for it in M['keys']:
        cid = it['key'].split('/')[-1]
        for fn, sz in it['files']:
            p = os.path.join(FILES, cid, fn)
            if not os.path.exists(p) or os.path.getsize(p) != sz: missing.add(cid); continue
            rows.append('%s/%s\t%d\t%s' % (cid, fn, sz, hashlib.sha256(open(p, 'rb').read()).hexdigest()))
    content = hashlib.sha256(('\n'.join(rows) + '\n').encode()).hexdigest()
    if write and not missing:
        open(T, 'w').write('\n'.join(rows) + '\n'); M['content_sha256'] = content
        json.dump(M, open(os.path.join(HERE, 'zellic_d3_manifest.json'), 'w'), indent=0)
    ref = M.get('content_sha256'); full = not missing and ref == content
    print(json.dumps(dict(ids=M['n'], ids_missing=len(missing), files=len(rows), content_sha256_match=full,
                          status='FULL %d' % M['n'] if full else 'PARTIAL', missing_ids=sorted(missing)[:50]), indent=1))
    return full


if __name__ == '__main__':
    {'list': do_list, 'select': do_select, 'fetch': do_fetch, 'verify': do_verify}[sys.argv[1]]()
