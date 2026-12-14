"""build.py - dfhl_mech_v2: DeFiHackLabs incidents before 2025, mechanism from the maintainers' own incident type.

v1 (dfhl_mech_v1) labelled 63 incidents by the assistant reading PoCs. v2 widens it with labels a human wrote: every
README index line dated 2016-2024 carries the incident type in its anchor (`#20241223-moonhacker---improper-input-
validation`). The type is mapped to CL10 with the project's own map (build_pick_v1.DHL_RX), unmatched -> OtherLogic.
Victim = the PoC's `Vulnerable Contract :` explorer address; its verified source comes from Sourcify (API v2).
Exploited entry functions = the victim's state-changing functions that the PoC calls by name.

NOT a model benchmark: the trainset uses these same incidents as T1-EXPLOIT positives (build_pick_v1 src_dhl).
It measures RULE reach on real exploits only. Only 2016-2024 lines/directories are read, filtered on the raw line.
"""
import json, os, re, sys, time, urllib.request, urllib.error
# verbatim copy of pick_by_class/build_pick_v1.py:65-71 (importing that module runs its build and needs files not here)
DHL_RX = [(c, re.compile(p, re.I)) for c, p in [
    ('Reentrancy', r're-?entran'), ('IntegerOU', r'overflow|underflow'),
    ('CallToUnknown', r'arbitrary (?:external )?call|arbitrary .{0,15}call|delegatecall|untrusted (?:call|input)|calldata'),
    ('AccessControl', r'access control|unprotected|unauthori|missing (?:auth|access|check|modifier|permission)|lack of (?:access|auth|permission)|'
                      r'initiali[sz]|anyone can|privilege|permission|onlyowner|ownership'),
    ('TOD', r'front-?run|sandwich|\bmev\b'), ('Timestamp', r'timestamp|randomness|random number|predictable'),
    ('UncheckedCall', r'unchecked (?:return|call)'), ('DoS', r'\bdos\b|denial')]]

DHL = '/home/user/SunWeb3Sec/DeFiHackLabs/'
SRC = '/home/user/dfhl_sources_sfy/'
OUT = os.path.dirname(os.path.abspath(__file__)) + '/'
CHAIN = {'etherscan.io': 1, 'bscscan.com': 56, 'www.bscscan.com': 56, 'arbiscan.io': 42161, 'polygonscan.com': 137,
         'basescan.org': 8453, 'optimistic.etherscan.io': 10, 'snowtrace.io': 43114, 'gnosisscan.io': 100,
         'ftmscan.com': 250, 'blastscan.io': 81457}
PRE = re.compile(r'^20(1[6-9]|2[0-4])-\d\d$')
STD = {'transfer', 'transferFrom', 'approve', 'balanceOf', 'allowance', 'totalSupply', 'decimals', 'symbol', 'name',
       'deposit', 'withdraw'}  # kept only when the victim defines nothing else the PoC calls (see entry())


def norm(s):
    return re.sub(r'[^a-z0-9]', '', s.lower())


def poc_files():
    out = {}
    for d in sorted(os.listdir(DHL + 'src/test')):
        if not PRE.match(d):
            continue                                             # 2025+ directories are never opened
        for f in os.listdir(DHL + 'src/test/' + d):
            if f.endswith('.sol'):
                out.setdefault((d.replace('-', ''), norm(re.sub(r'_exp.*$', '', f[:-4]))), []).append(d + '/' + f)
    return out


def fetch(chain, addr):
    dst = '%s%d_%s/' % (SRC, chain, addr.lower())
    if os.path.exists(dst + '.done'):
        return dst if os.path.exists(dst + '.ok') else None
    os.makedirs(dst, exist_ok=True)
    url = 'https://sourcify.dev/server/v2/contract/%d/%s?fields=sources' % (chain, addr)
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'research-client'}), timeout=60) as r:
            d = json.load(r)
        for path, v in (d.get('sources') or {}).items():
            p = dst + re.sub(r'^/+|\.\.', '', path)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, 'w', encoding='utf-8').write(v.get('content') or '')
        ok = bool(d.get('sources'))
    except urllib.error.HTTPError as e:
        ok = False
        if e.code in (403, 407, 429):
            open(dst + '.done', 'w').write(str(e.code)); return None
    except Exception:
        ok = False
    open(dst + '.done', 'w').write('1')
    if ok:
        open(dst + '.ok', 'w').write('1')
    time.sleep(0.4)
    return dst if ok else None


FN = re.compile(r'\bfunction\s+([A-Za-z_]\w*)\s*\(([^)]*)\)([^{;]*)([{;])')


def victim_functions(dst):
    """name -> [(relpath, start line, end line)] for state-changing public/external functions with a body."""
    out = {}
    for root, _d, fs in os.walk(dst):
        for f in fs:
            if not f.endswith('.sol'):
                continue
            p = os.path.join(root, f); rel = os.path.relpath(p, SRC)
            s = open(p, encoding='utf-8', errors='replace').read()
            b = re.sub(r'/\*.*?\*/', lambda m: re.sub(r'[^\n]', ' ', m.group()), s, flags=re.S)
            b = re.sub(r'//[^\n]*', lambda m: ' ' * len(m.group()), b)
            for m in FN.finditer(b):
                mods = m.group(3)
                if m.group(4) == ';' or re.search(r'\b(view|pure|constant|internal|private)\b', mods):
                    continue
                i, depth = m.end(), 1
                while i < len(b) and depth:
                    depth += {'{': 1, '}': -1}.get(b[i], 0); i += 1
                out.setdefault(m.group(1), []).append((rel, b.count('\n', 0, m.start()) + 1, b.count('\n', 0, i) + 1))
    return out


def entry(poc_text, vf):
    called = set(re.findall(r'\.\s*([A-Za-z_]\w*)\s*(?:\{[^}]*\})?\s*\(', poc_text))
    hit = sorted(n for n in called if n in vf)
    special = [n for n in hit if n not in STD]
    return special or hit


def main():
    titles = json.load(open(OUT + 'readme_titles_pre2025.json'))
    pocs = poc_files()
    rows, stats = [], {'titles': len(titles), 'poc': 0, 'victim_addr': 0, 'source': 0, 'entry': 0}
    for t in titles:
        key = (t['date'][:6], norm(t['name']))
        files = pocs.get(key) or next((v for (m, n), v in pocs.items() if m == key[0] and (n.startswith(key[1]) or key[1].startswith(n)) and n), None)
        if not files:
            continue
        stats['poc'] += 1
        poc = files[0]
        text = open(DHL + 'src/test/' + poc, encoding='utf-8', errors='replace').read()
        m = re.search(r'Vulnerable Contract\s*:\s*https?://([a-z.]+)/address/(0x[0-9a-fA-F]{40})', text)
        if not m or m.group(1) not in CHAIN:
            continue
        stats['victim_addr'] += 1
        dst = fetch(CHAIN[m.group(1)], m.group(2))
        if not dst:
            continue
        stats['source'] += 1
        vf = victim_functions(dst)
        ent = entry(text, vf)
        if not ent:
            continue
        stats['entry'] += 1
        cls = next((c for c, rx in DHL_RX if rx.search(t['type'])), 'OtherLogic')
        cls = 'UnusedReturn' if cls == 'UncheckedCall' else cls
        rows.append(dict(date=t['date'], name=t['name'], type=t['type'], cl10=cls, poc=poc, chain=CHAIN[m.group(1)],
                         victim=m.group(2).lower(), entry_functions=ent,
                         spans=[dict(path=p, span=[a, b], fn=n) for n in ent for p, a, b in vf[n]],
                         label_source='dfhl-readme-type', labeller='DeFiHackLabs maintainers (type); map build_pick_v1.DHL_RX'))
        if len(rows) % 20 == 0:
            print(len(rows), stats, flush=True)
    json.dump(rows, open(OUT + 'dfhl_mech_v2.json', 'w'), indent=1)
    print('done', stats, flush=True)


if __name__ == '__main__':
    main()
