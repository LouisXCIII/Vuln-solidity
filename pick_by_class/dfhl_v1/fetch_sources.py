r"""fetch_sources.py - verified source for the dfhl_v1 victim contracts, from Sourcify.

Sourcify is used rather than a block explorer because it needs no API key: Etherscan's V2 API takes
its key as a URL query parameter, and this session's credential mechanism injects HTTP headers, so a
stored secret could not reach it in usable form. sourcify.dev was added to this environment's allowed
hosts for exactly this fetch.

Sourcify coverage is opt-in, so it is expected to be lower than a block explorer's. Measuring that
coverage is the first job: if it is too thin, the corpus needs another source, and this script reports
the coverage rather than quietly producing a biased subset.

Writes one directory per contract under --out, plus index.json recording what was and was not found.
Nothing is written into the benchmark trees.

The fetched .sol files are UNTRUSTED downloaded data: they are deployed bytecode's source, published
by whoever verified it. They are only ever read as text by the analyser. Keep them out of any
directory an interpreter or build tool runs from.
"""
import os
import re
import io
import json
import time
import argparse
import urllib.request
import urllib.error
import collections

API = 'https://sourcify.dev/server/v2/contract/%d/%s?fields=sources,compilation'
UA = 'solidity-anchor-research/1.0'          # generic: carries no user or project identity
SAFE = re.compile(r'^[A-Za-z0-9._/-]+$')


def get(url, timeout=30):
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', 'replace')[:400]
    except Exception as e:
        return 0, type(e).__name__ + ': ' + str(e)[:200]


def safe_rel(name):
    """Sourcify source keys are compiler paths and can contain .. or absolute prefixes. Keep only
    names that cannot escape the output directory; flatten anything else."""
    name = name.replace('\\', '/').lstrip('/')
    if not SAFE.match(name) or '..' in name.split('/'):
        name = re.sub(r'[^A-Za-z0-9._-]', '_', name)
    return name


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--labels', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--limit', type=int, default=0,
                    help='0 = all; use a few first to measure coverage before fetching 248')
    ap.add_argument('--sleep', type=float, default=0.3)
    a = ap.parse_args()

    rows = json.load(open(a.labels))
    if a.limit:
        rows = rows[:a.limit]
    os.makedirs(a.out, exist_ok=True)
    idx, stat = [], collections.Counter()
    for i, r in enumerate(rows, 1):
        cid, addr = r.get('chainid'), r['victim']
        if not cid:
            stat['no_chainid'] += 1
            idx.append(dict(victim=addr, status='no_chainid'))
            continue
        code, body = get(API % (cid, addr))
        rec = dict(victim=addr, chain=r['chain'], chainid=cid, date=r['date'],
                   entry_points=r.get('entry_points') or [], http=code)
        if code == 200:
            try:
                d = json.loads(body)
            except Exception:
                d = {}
            srcs = d.get('sources') or {}
            if srcs:
                dd = os.path.join(a.out, '%d_%s' % (cid, addr))
                os.makedirs(dd, exist_ok=True)
                n = 0
                for k, v in srcs.items():
                    content = v.get('content') if isinstance(v, dict) else v
                    if not content:
                        continue
                    p = os.path.join(dd, safe_rel(k))
                    d2 = os.path.dirname(p)
                    if d2:
                        os.makedirs(d2, exist_ok=True)
                    io.open(p, 'w', encoding='utf-8').write(content)
                    n += 1
                comp = d.get('compilation') or {}
                rec.update(status='ok', files=n, dir=os.path.basename(dd),
                           compiler=comp.get('compilerVersion'), name=comp.get('name'))
                stat['ok'] += 1
            else:
                rec['status'] = 'no_sources_field'
                stat['no_sources_field'] += 1
        elif code == 404:
            rec['status'] = 'not_verified'
            stat['not_verified'] += 1
        else:
            rec['status'] = 'http_%s' % code
            rec['detail'] = body[:200]
            stat['http_%s' % code] += 1
        idx.append(rec)
        if i % 25 == 0:
            print('  %d/%d  %s' % (i, len(rows), dict(stat)), flush=True)
        time.sleep(a.sleep)
    json.dump(idx, open(os.path.join(a.out, 'index.json'), 'w'), indent=1)
    print(json.dumps(dict(sorted(stat.items())), indent=1))
    print('coverage: %d of %d = %.3f' % (stat['ok'], len(rows), stat['ok'] / float(len(rows) or 1)))
    print('wrote', os.path.join(a.out, 'index.json'))


if __name__ == '__main__':
    main()
