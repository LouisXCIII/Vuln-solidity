"""Locate Solodit findings to the function level (runs after solodit_fetch.py; needs internet for raw.githubusercontent.com).
For every HIGH/MEDIUM finding whose class (project title rules, or Solodit tag for the weak classes) is one of CL10 or that is
'OtherLogic', follow its github_link / source_link of the form github.com/<owner>/<repo>/blob/<commit>/<path>#L<a>[-L<b>],
download that file at that commit (cached), and keep the function/modifier containing line a.
Usage (from buildVocab/trainning/dataset):  python3 -I pick_by_class/solodit_locate.py [--limit N]
Output: external_benchmarks/raw_downloads/solodit/located.jsonl  (read by build_pick_v1.py as source 'solodit')"""
import os, sys, re, json, time, hashlib, argparse, urllib.request, urllib.error
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import build_pick_v1 as BP

SD = os.path.join(BP.R, 'solodit')
TAGS = {'broken loop': 'DoSGas', 'gas limit': 'DoSGas', '1/64 rule': 'DoSGas',
        'check return value': 'UnusedReturn', 'safetransfer': 'UnusedReturn', 'weird erc20': 'UnusedReturn', 'safeapprove': 'UnusedReturn',
        'revert on 0 transfer': 'UnusedReturn', 'initializer': 'AccessControl', 'initialization': 'AccessControl',
        'initializer modifier': 'AccessControl', 'access control': 'AccessControl', 'external call': 'CallToUnknown',
        'delegate': 'CallToUnknown', 'arbitrary call': 'CallToUnknown', 'reentrancy': 'Reentrancy', 'front-running': 'TOD',
        'slippage': 'TOD', 'overflow/underflow': 'IntegerOU', 'denial-of-service': 'DoS', 'dos': 'DoS', 'grief attack': 'DoS'}
NOT_A_BUG = re.compile(r'centrali[sz]ation|trusted admin|admin can|owner can rug|single point of failure', re.I)
LINK = re.compile(r'https://github\.com/([^/\s]+)/([^/\s]+)/blob/([0-9a-fA-F]{7,40})/([^#\s)]+\.sol)#L(\d+)(?:-L(\d+))?')

def strings(x):
    if isinstance(x, str): yield x
    elif isinstance(x, dict):
        for v in x.values(): yield from strings(v)
    elif isinstance(x, list):
        for v in x: yield from strings(v)

def fetch(owner, repo, commit, path):
    cp = os.path.join(SD, 'files', hashlib.sha1(('%s/%s/%s/%s' % (owner, repo, commit, path)).encode()).hexdigest() + '.sol')
    if os.path.exists(cp): return open(cp, errors='replace').read()
    url = 'https://raw.githubusercontent.com/%s/%s/%s/%s' % (owner, repo, commit, path)
    try:
        with urllib.request.urlopen(url, timeout=30) as r: s = r.read().decode('utf-8', 'replace')
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError):
        return None
    os.makedirs(os.path.dirname(cp), exist_ok=True); open(cp, 'w').write(s); time.sleep(0.2); return s

def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--limit', type=int, default=0); a = ap.parse_args()
    src = os.path.join(SD, 'findings_hm.jsonl')
    if not os.path.exists(src): sys.exit('run solodit_fetch.py first')
    st = BP.collections.Counter(); n = 0
    with open(os.path.join(SD, 'located.jsonl'), 'w') as fo:
        for line in open(src):
            f = json.loads(line); n += 1
            if a.limit and n > a.limit: break
            title = f.get('title') or ''; content = f.get('content') or ''
            cls = BP.map_title(title, content[:400])
            tagset = {s.strip().lower() for s in strings(f.get('tags')) if isinstance(s, str) and len(s) < 40}
            tag_cls = sorted({TAGS[t] for t in tagset if t in TAGS})
            tier = 'T2-AUDIT' if cls else ('T3-TAG' if len(tag_cls) == 1 else None)
            cls = cls or (tag_cls[0] if len(tag_cls) == 1 else 'OtherLogic')
            if cls == 'AccessControl' and NOT_A_BUG.search(title): st['centralization_skipped'] += 1; continue
            links = LINK.findall(' '.join(x for x in (f.get('github_link'), f.get('source_link'), content) if x))
            if not links: st['no_line_link'] += 1; continue
            owner, repo, commit, path, la, lb = links[0]
            s = fetch(owner, repo, commit, path)
            if not s: st['download_failed'] += 1; continue
            la = int(la); fs = [x for x in BP.functions(s) if x['ls'] <= la <= x['le']]
            if not fs: st['line_outside_function'] += 1; continue
            fn = min(fs, key=lambda x: x['le'] - x['ls'])
            fo.write(json.dumps(dict(id=f.get('id'), slug=f.get('slug'), title=title, impact=f.get('impact'), firm=f.get('firm_name'),
                                     protocol=f.get('protocol_name'), contest_link=f.get('contest_link'), report_date=f.get('report_date'),
                                     tags=sorted(tagset), cls=cls, tier=tier or 'T2-AUDIT', tag_cls=tag_cls, repo='%s/%s' % (owner, repo),
                                     commit=commit, path=path, func=fn['name'], ls=fn['ls'], le=fn['le'], code=BP.func_text(s, fn),
                                     ge08=BP.pragma_ge08(s)), ensure_ascii=False) + '\n')
            st['located_' + cls] += 1
            if n % 500 == 0: print(n, dict(st), flush=True)
    print('done', n, dict(st))

if __name__ == '__main__':
    main()
