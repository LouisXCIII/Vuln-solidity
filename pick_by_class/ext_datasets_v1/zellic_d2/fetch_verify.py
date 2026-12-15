"""Re-fetch the D2 Zellic sample (2,000 IDs, seed 20261215) from Hugging Face and verify it byte-for-byte.

    python3 -I fetch_verify.py OUT_DIR            # download (resumable) + verify
    python3 -I fetch_verify.py OUT_DIR --verify   # verify only

Concurrency 1, honours Retry-After, else exponential backoff with jitter, at most 6 attempts per file.
Never substitutes another contract: a missing ID is reported as missing, and the sample is then partial.
"""
import email.utils, hashlib, json, os, random, sys, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
M = json.load(open(os.path.join(HERE, 'zellic_d2_manifest.json')))
H = [l.rstrip('\n').split('\t') for l in open(os.path.join(HERE, 'sample_2000_file_hashes.tsv')) if l.strip()]
BASE = 'https://huggingface.co/datasets/Zellic/smart-contract-fiesta/resolve/main/%s/%s'
rng = random.Random(20261215)


def wait_for(e, a):
    h = e.headers.get('Retry-After') if getattr(e, 'headers', None) else None
    if h:
        try:
            return min(600.0, float(h))
        except ValueError:
            try:
                return min(600.0, max(0.0, email.utils.parsedate_to_datetime(h).timestamp() - time.time()))
            except Exception:
                pass
    return rng.uniform(0, min(600.0, 10.0 * 2 ** a))


def get(url, size):
    for a in range(6):
        try:
            b = urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'research-client'}), timeout=120).read()
            if len(b) == size:
                return b
            w = rng.uniform(0, 10.0 * 2 ** a)
        except urllib.error.HTTPError as e:
            if e.code not in (429, 500, 502, 503, 504):
                return None
            w = wait_for(e, a)
        except Exception:
            w = rng.uniform(0, 10.0 * 2 ** a)
        if a < 5:
            time.sleep(w + rng.uniform(0, 2))
    return None


def download(out):
    for i, it in enumerate(M['keys']):
        cid = it['key'].split('/')[-1]; d = os.path.join(out, cid)
        if os.path.exists(os.path.join(d, '.done')):
            continue
        os.makedirs(d, exist_ok=True); ok = True
        for fn, sz in it['files']:
            b = get(BASE % (it['key'], fn), sz)
            if b is None:
                ok = False; print('FAILED', it['key'], fn, flush=True); break
            open(os.path.join(d, fn), 'wb').write(b); time.sleep(1.0)
        if ok:
            open(os.path.join(d, '.done'), 'w').write('1')
        if (i + 1) % 100 == 0:
            print(i + 1, flush=True)


def verify(out):
    h = hashlib.sha256(); missing = set(); bad = []
    for rel, sz, sha in H:
        p = os.path.join(out, rel)
        if not os.path.exists(p):
            missing.add(rel.split('/')[0]); continue
        b = open(p, 'rb').read()
        if len(b) != int(sz) or hashlib.sha256(b).hexdigest() != sha:
            bad.append(rel)
        h.update(('%s\t%s\t%s\n' % (rel, sz, sha)).encode())
    full = not missing and not bad and h.hexdigest() == M['content_sha256']
    print(json.dumps({'ids': M['n'], 'ids_missing': len(missing), 'files_bad': len(bad), 'files': len(H),
                      'content_sha256_match': full, 'status': 'FULL 2000' if full else 'PARTIAL - do not call it the 2,000 sample',
                      'missing_ids': sorted(missing)[:50], 'bad_files': bad[:50]}, indent=1))
    return full


if __name__ == '__main__':
    out = sys.argv[1]
    if '--verify' not in sys.argv:
        download(out)
    sys.exit(0 if verify(out) else 1)
