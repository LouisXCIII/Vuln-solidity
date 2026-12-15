"""anchor_interproc_measure.py - G85. The interprocedural AccessControl family as ANCHORS, built the way production builds
it (acc_interproc_anchor.file_anchors: the analysed file plus what it imports), joined with the anchors the production
rules already put on each function (ext_lf_spec `fired`).

Per benchmark, at the function level (the unit the model is trained on):
  AC anchor recall      AccessControl-gold functions with an AccessControl anchor, before -> after
  newly anchored        functions that had no AccessControl anchor and now have one: gold / not gold
  cost                  newly anchored non-gold functions per 1,000 functions
and on the DeFi mechanism benchmark, AccessControl incidents whose exploited entry function holds an AccessControl
anchor, before -> after.
"""
import os, sys, json, gzip, collections, time
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11'); sys.path.insert(0, '/home/user/Vuln-solidity')
from acc_interproc_anchor import file_anchors
from label_unified_v9 import blank_comments_keep_bytes as B
IO = '/tmp/claude-0/s/831440846204/scratchpad/io'
SETS = {'smartbugs': ('v22_smartbugs', '/home/user/smartbugs/smartbugs-curated/'), 'cve': ('cve_tag', '/home/user/'),
        'salzano': ('v22_salzano', '/home/user/fsalzano/salzano/'), 'dappscan': ('v22_dappscan', '/home/user/inpluslab/dappscan/'),
        'dfhl': ('dfhl_tag', '/home/user/dfhl_sources_px/')}


from acc_interproc_anchor import vuln_type
CLS = {'WeakAccessMod': 'AccessControl', 'CallToUnknown': 'CallToUnknown', 'Reentrancy': 'Reentrancy', 'TransactionOrderDependence': 'TOD'}
CLASSES = ('AccessControl', 'CallToUnknown', 'Reentrancy', 'TOD')


def fired_cls(r, c):
    return any(f.split('/')[0] == c for f in r.get('fired') or [])


def df_cls(r, c):
    return [p for p in r['df'] if CLS[vuln_type(p)] == c]


def ac_fired(r):
    return fired_cls(r, 'AccessControl')


def run(name):
    tag, root = SETS[name]
    rows = [json.loads(l) for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt')]
    rows = [r for r in rows if not r.get('excluded')]
    anc, err, t = {}, 0, time.time()
    for p in sorted({r['path'] for r in rows}):
        try:
            txt = B(open(root + p, encoding='utf-8', errors='surrogateescape').read())
            anc[p] = file_anchors(root + p, txt)
        except Exception as e:
            err += 1; anc[p] = {}
    for r in rows:
        s, e = r['span']
        r['df'] = sorted({pid for fl, lst in anc.get(r['path'], {}).items() for pid, ln in lst if s <= ln <= e})
    print('%-9s %d files, %d errors, %.0fs' % (name, len(anc), err, time.time() - t), flush=True)
    return rows


def main():
    out = {}
    for name in sys.argv[1:] or SETS:
        rows = run(name)
        out[name] = [dict(path=r['path'], span=r['span'], fn=r['fn'], partition=r.get('partition'), gold=r.get('gold'),
                          ac=ac_fired(r), ctu=fired_cls(r, 'CallToUnknown'), df=r['df'])
                     for r in rows if r['df'] or set(CLASSES) & set(r.get('gold') or [])]
        if name == 'dfhl':
            continue
        n = len(rows)
        for c in CLASSES:
            g = [r for r in rows if c in (r.get('gold') or [])]
            before = sum(fired_cls(r, c) for r in g); after = sum(fired_cls(r, c) or bool(df_cls(r, c)) for r in g)
            fired = [r for r in rows if df_cls(r, c)]
            new = [r for r in fired if not fired_cls(r, c)]
            ntp = sum(c in (r.get('gold') or []) for r in new)
            print('   %-13s functions %d, gold %d | anchor recall %d -> %d | DF fires on %d (%d gold) | newly anchored %d: gold %d, '
                  'not gold %d (%.1f per 1k)' % (c, n, len(g), before, after, len(fired), sum(c in (r.get('gold') or []) for r in fired),
                                                 len(new), ntp, len(new) - ntp, 1000.0 * (len(new) - ntp) / max(1, n)))
            print('      newly anchored by pid:', dict(collections.Counter(p for r in new for p in df_cls(r, c))))
    json.dump(out, open(IO + '/g85_rows_%s.json' % '_'.join(sys.argv[1:] or ['all']), 'w'))
    if 'dfhl' in out or not sys.argv[1:]:
        bench = json.load(open('/home/user/Vuln-solidity/pick_by_class/dfhl_mech_v1/dfhl_mech_v1.json'))
        rows = collections.defaultdict(list)
        for l in gzip.open(IO + '/dfhl_tag/ext_lf_spec.jsonl.gz', 'rt'):
            r = json.loads(l); rows[r['partition']].append(r)
        df = {(r['path'], tuple(r['span'])): r['df'] for r in out.get('dfhl', [])}
        for c in CLASSES:
            b = a = n = 0
            for inc in bench:
                if inc['cl10'] != c:
                    continue
                rs = rows.get(inc['victim'], [])
                dfp = sorted({x for r in rs for x in df.get((r['path'], tuple(r['span'])), []) if CLS[vuln_type(x)] == c})
                hb = any(fired_cls(r, c) for r in rs); ha = hb or bool(dfp)
                n += 1; b += hb; a += ha
                print('   DeFi %-13s %-24s before %-5s after %-5s %s' % (c, inc['poc'][:24], hb, ha, dfp))
            print('DeFi %s incidents with a %s anchor at the exploited entry function (stale ext_lf_spec baseline): %d -> %d of %d' % (c, c, b, a, n))


if __name__ == '__main__':
    main()
