# ============================================================================
# SmartBugs-Wild SILVER loader — INSERT into build_pick_v1.py
# ============================================================================
# Mirrors src_cgt()'s conventions (add(), func_text, functions, mechanism, read,
# pragma_ge08, STATS, CL10, E). Tool-labelled (Slither) -> SILVER, weak positives,
# status='weak'; a tool firing is a CANDIDATE, tool SILENCE is NOT 'safe' (no negatives
# emitted here). label=1 only; family = address cluster.
#
# PREREQ on local (Codex confirms):
#   1. Slither labels: E + 'smartbugs_wild/results_wild.json'
#        (copy from smartbugs/smartbugs-results metadata/results_wild.json)
#      -> {address: {tools:{slither:{categories:{<dasp>:count}}}}}
#   2. Sources: the SmartBugs-Wild contracts, reachable by address under
#        E + 'smartbugs_wild/contracts/'  (clone smartbugs/smartbugs-wild)
#      Adjust WILD_SRC glob to the actual layout.
#   3. Register in the loader tuple (end of build_pick_v1) alongside src_cgt etc.:
#        for fn in (src_pairs, ..., src_cgt, src_ase25, src_smartbugs_wild):
#   4. Give tier 'T3-WILD' a LOW weight in label_cleaning_v12 (weak tool tier,
#      below GOLD/CONS). Do NOT let it override confident labels.
#
# DASP (SmartBugs/Slither category) -> CL10 (build_pick_v1 CL10 names):
WILD_DASP2CL = {
    'reentrancy': 'Reentrancy', 'access_control': 'AccessControl',
    'arithmetic': 'IntegerOU', 'denial_service': 'DoS',
    'unchecked_low_calls': 'UncheckedCall', 'front_running': 'TOD',
    'time_manipulation': 'Timestamp',
    # bad_randomness / short_addresses / Other / Ignore -> skip (not a CL10 head here)
}

def src_smartbugs_wild():
    import json, glob
    root = E + 'smartbugs_wild/'
    labf = root + 'results_wild.json'
    if not os.path.exists(labf):
        STATS['wild_missing'] += 1; return
    labels = json.load(open(labf))
    done = set()
    for addr, rec in labels.items():
        sl = (((rec.get('tools') or {}).get('slither') or {}).get('categories')) or {}
        classes = {WILD_DASP2CL[c] for c in sl if c in WILD_DASP2CL}
        if not classes:
            continue
        # locate source by address (adjust glob to the wild repo layout)
        hits_src = glob.glob(root + 'contracts/**/*%s*.sol' % addr, recursive=True) \
                   or glob.glob(root + '**/%s*.sol' % addr, recursive=True)
        if not hits_src:
            STATS['wild_no_source'] += 1; continue
        s = read(hits_src[0])
        if not s:
            STATS['wild_empty_source'] += 1; continue
        fs = functions(s)
        fam = 'wild:' + str(addr).lower()[:12]
        for cls in classes:
            # mechanism-bearing functions only (same gate as src_cgt), weak/tool label
            hits = [f for f in fs if f['kind'] == 'function'
                    and f['name'].lower() != 'constructor'
                    and mechanism(cls, func_text(s, f))]
            if not hits:
                STATS['wild_%s_no_mechanism_fn' % cls] += 1; continue
            key = (addr, cls)
            if key in done:
                continue
            done.add(key)
            STATS['wild_%s' % cls] += 1
            for f in hits[:6]:
                add('smartbugs_wild', 'T3-WILD', cls, 1, func_text(s, f), fam,
                    status='weak', file=str(addr) + '.sol', func=f['name'],
                    ls=f['ls'], le=f['le'], ge08=pragma_ge08(s),
                    ref='slither:%s' % addr, extra=dict(tool='slither', label_source='smartbugs_wild'),
                    ctx=(s, fs))
