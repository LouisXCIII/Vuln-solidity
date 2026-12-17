#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Mine candidates for the two structurally-starved buckets flagged in TIERING_allclass.md:
  (a) AccessControl POSITIVES  -> unprotected privileged op (selfdestruct / owner|admin
      assignment / transferOwnership / mint / upgradeTo) in a public|external fn with NO guard.
  (b) Timestamp NEGATIVES       -> uses block.timestamp/now but NOT in a value-gating condition
      and NOT as randomness -> candidate benign (verified-SAFE after local adjudication).

Output = CANDIDATES (quarantine), NOT confirmed labels. Family-dedup by abstract hash. Never
reads holdout (scone/blockbench). Run: python3 -I mine_ac_timestamp_v1.py
"""
import os, re, glob, json, hashlib, collections

ROOT = '/home/user'
TC = 'pick_by_class/tiered_corpus_v1/'
OUT_AC = TC + 'ENRICH_accesscontrol_pos_candidates.jsonl'
OUT_TS = TC + 'ENRICH_timestamp_neg_candidates.jsonl'
GOAL = 1500

POOLS = [('ext_raw/cgt/source', 'cgt', True), ('ext_raw/scrawld', 'scrawld', False),
         ('ext_raw/scbench', 'scbench', False), ('ext_raw/nssc', 'nssc', True),
         ('datasets_ext/fiesta_sample', 'zellic_fiesta', False),
         ('datasets_ext/fiesta_expanded', 'zellic_fiesta', False),
         ('dfhl_sources', 'dfhl', False), ('dfhl_sources_px', 'dfhl_px', False),
         ('dfhl_sources_sfy', 'dfhl_sfy', False)]

RE_FUNC = re.compile(r'\b(function\s+\w+|constructor|fallback|receive)\b\s*\(', re.I)
GUARD_MODS = re.compile(r'\b(onlyOwner|onlyAdmin|onlyGovernance|onlyGov|onlyRole|onlyController|'
                        r'onlyManager|onlyProxy|onlySelf|onlyEntryPoint|initializer|reinitializer|'
                        r'auth|restricted|requiresAuth|onlyAuthorized|onlyOperator|onlyMinter|'
                        r'whenNotPaused|nonReentrant|onlyDAO|onlyGuardian)\b', re.I)
GUARD_INLINE = re.compile(r'(require\s*\(\s*msg\.sender\s*==|require\s*\(\s*owner\s*==\s*msg\.sender|'
                          r'if\s*\(\s*msg\.sender\s*(==|!=)|_checkOwner|_checkRole|_onlyOwner|isOwner|'  # if(msg.sender==/!=) guard
                          r'revert\s+\w*(Unauthorized|NotOwner|Forbidden|Denied)|require\s*\([^)]*isOwner|'
                          r'require\s*\(\s*owner\s*==\s*(0|address\s*\(\s*0\s*\))|'      # one-time-init guard
                          r'require\s*\(\s*!?\s*\w*nitialized|if\s*\(\s*\w*nitialized|'  # initializer guard
                          r'require\s*\(\s*\w*[Oo]wner\s*==|require\s*\(\s*msg\.sender\s*==\s*\w*[Aa]dmin)', re.I)
# UNAMBIGUOUS privileged ops only (dropped `mint(` -> crowdsale mints are legitimate + dominate noise)
PRIV = re.compile(r'\b(selfdestruct|suicide)\s*\(|\btransferOwnership\b|\bowner\s*=(?!=)|'
                  r'\b_?owner\s*=(?!=)|\badmin\s*=(?!=)|\bgovernance\s*=(?!=)|\bupgradeTo\b|'
                  r'\bsetImplementation\b|\bsetOwner\b|\bsetAdmin\b|\baddAdmin\b|\bchangeOwner\b')
TS = re.compile(r'block\.timestamp|\bnow\b')
# conservative benign rule: timestamp must NOT appear with ANY conditional/branch/comparison/
# randomness in the function (catches indirect dataflow `t=now-start; if(t/week==0)`, boolean
# comparisons `x = now >= start`, and keccak/blockhash randomness that direct regexes miss)
TS_ANYCOND = re.compile(r'\b(require|if|while|assert|for)\b|\?|%|>=|<=|==|!=|[<>]\s|'
                        r'keccak|blockhash|block\.difficulty|block\.coinbase|block\.number|'
                        r'(block\.timestamp|\bnow\b)\s*[+\-]|[+\-]\s*(block\.timestamp|\bnow\b)|'  # time arithmetic (deadline/lock)
                        r'\b(deadline|expir|withdrawtime|unlock|locktime|term|maturity|release)\w*\b')
PUBLIC = re.compile(r'\b(public|external)\b')
INTERNAL = re.compile(r'\b(internal|private|view|pure|constant)\b')   # constant = old view keyword

def strip_comments(s):
    s = re.sub(r'/\*.*?\*/', '', s, flags=re.S); return re.sub(r'//[^\n]*', '', s)

def absh(src):
    s = re.sub(r'\s+', ' ', strip_comments(src)).strip().lower()
    return hashlib.sha256(s.encode()).hexdigest()

# any identifier between the param list and the body that is NOT a builtin keyword = a custom
# modifier = very likely a guard (onlyBy/onlyPlayers/afterDeadline/...) -> treat as guarded
_KW = {'public', 'external', 'internal', 'private', 'payable', 'view', 'pure', 'virtual',
       'override', 'returns', 'constant', 'memory', 'storage', 'calldata', 'nonpayable'}
def has_custom_modifier(header):
    header = re.sub(r'returns\s*\([^)]*\)', '', header, flags=re.I)
    i = header.find('(')
    if i < 0:
        return False
    d, j = 0, i
    while j < len(header):
        if header[j] == '(': d += 1
        elif header[j] == ')':
            d -= 1
            if d == 0: break
        j += 1
    toks = re.findall(r'[A-Za-z_]\w*', header[j + 1:])   # modifier region after param list
    return any(t not in _KW for t in toks)

def iter_funcs(src):
    for m in RE_FUNC.finditer(src):
        i = src.find('{', m.end())
        if i < 0: continue
        d, j = 0, i
        while j < len(src):
            c = src[j]
            if c == '{': d += 1
            elif c == '}':
                d -= 1
                if d == 0: break
            j += 1
        yield src[m.start():i], src[i:j + 1]

fam_ac, fam_ts = set(), set()
out_ac = open(OUT_AC, 'w'); out_ts = open(OUT_TS, 'w')
nac = nts = 0
src_ac = collections.Counter(); src_ts = collections.Counter()
for subdir, tag, redist in POOLS:
    base = os.path.join(ROOT, subdir)
    for p in glob.glob(base + '/**/*.sol', recursive=True):
        if len(fam_ac) >= GOAL and len(fam_ts) >= GOAL: break
        try: src = open(p, encoding='utf-8', errors='replace').read()
        except Exception: continue
        cnames = set(re.findall(r'\bcontract\s+(\w+)', src))  # old-style constructors = fn named as contract
        for header, body in iter_funcs(src):
            fname_m = re.search(r'function\s+(\w+)', header)
            fname = fname_m.group(1) if fname_m else ''
            cbody = strip_comments(body)   # detect on comment-free body (no commented-out mechanisms)
            is_ctor = header.strip().lower().startswith('constructor') or (fname and fname in cnames)
            guarded = (bool(GUARD_MODS.search(header)) or bool(GUARD_INLINE.search(cbody))
                       or has_custom_modifier(header))
            # (a) AccessControl positive candidate -- hash header+body so guarded/unguarded twins stay distinct
            if (len(fam_ac) < GOAL and not is_ctor and not guarded and PRIV.search(cbody)
                    and (PUBLIC.search(header) or not INTERNAL.search(header))
                    and not INTERNAL.search(header)):
                h = absh(header + ' ' + body)
                if h not in fam_ac:
                    fam_ac.add(h); src_ac[tag] += 1; nac += 1
                    out_ac.write(json.dumps({
                        'uid': f'acpos:{tag}:{h[:16]}', 'source': 'mined_ac_' + tag, 'tier': 'SILVER-MECH',
                        'cl10': 'AccessControl', 'label': 'VULN_CANDIDATE', 'confidence': 'unprotected_privileged_op',
                        'family': 'acp:' + h[:16], 'abstract_sha256': h, 'file': os.path.basename(p),
                        'label_basis': 'privileged effect (selfdestruct/owner-set/mint/upgrade) in public fn, no guard',
                        'redistribute_source': redist, 'split': 'quarantine',
                        'gates_before_use': ['adjudicate_truly_unguarded', 'family_dedup_vs_protected', 'mechanism_not_TP']},
                        ensure_ascii=False) + '\n')
            # (b) Timestamp negative candidate: timestamp present but NO conditional/branch/arith
            # anywhere in the fn (purely recorded in assignment/event/return) -> high-precision benign
            if (len(fam_ts) < GOAL and TS.search(cbody) and not TS_ANYCOND.search(cbody)):
                h = absh(header + ' ' + body)
                if h not in fam_ts:
                    fam_ts.add(h); src_ts[tag] += 1; nts += 1
                    out_ts.write(json.dumps({
                        'uid': f'tsneg:{tag}:{h[:16]}', 'source': 'mined_ts_' + tag, 'tier': 'SILVER-MECH',
                        'cl10': 'Timestamp', 'label': 'SAFE_CANDIDATE', 'confidence': 'timestamp_not_value_gating',
                        'family': 'tsn:' + h[:16], 'abstract_sha256': h, 'file': os.path.basename(p),
                        'label_basis': 'block.timestamp/now present but not in a value-gating require/if and not randomness',
                        'redistribute_source': redist, 'split': 'quarantine',
                        'gates_before_use': ['adjudicate_not_security_relevant', 'family_dedup_vs_protected', 'tool_silence_not_SAFE']},
                        ensure_ascii=False) + '\n')
out_ac.close(); out_ts.close()
print(f"AccessControl pos candidates: {nac} families | by source: {dict(src_ac)}")
print(f"Timestamp neg candidates:     {nts} families | by source: {dict(src_ts)}")
