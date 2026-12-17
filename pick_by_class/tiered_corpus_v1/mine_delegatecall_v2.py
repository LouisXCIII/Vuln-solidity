#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Extend CallToUnknown (SWC-112) candidate pool: scan EVERY non-holdout .sol for a
delegatecall/callcode mechanism (incl. yul assembly form the first pass missed),
extract the enclosing function body, abstract-hash dedup, and classify guard.

Output is CANDIDATES (tier SILVER-MECH, split=quarantine) for independent local
adjudication -- NOT confirmed TPs. Dedups vs the existing delegatecall manifest so
rows here are strictly NEW families. Never reads holdout (scone/blockbench) paths.
Run with: python3 -I mine_delegatecall_v2.py
"""
import os, re, glob, json, hashlib, collections

ROOT = '/home/user'
EXISTING = 'pick_by_class/tiered_corpus_v1/SILVER_delegatecall_mined_manifest.jsonl'
OUT = 'pick_by_class/tiered_corpus_v1/ENRICH_ctu_delegatecall_v2_manifest.jsonl'

# (dir, source-tag, redistributable?) -- NO holdout dirs (scone/blockbench) ever
POOLS = [
    ('ext_raw/cgt/source', 'cgt', True),
    ('ext_raw/scrawld', 'scrawld', False),
    ('ext_raw/scbench', 'scbench', False),
    ('ext_raw/nssc', 'nssc', True),
    ('datasets_ext/fiesta_sample', 'zellic_fiesta', False),
    ('datasets_ext/fiesta_expanded', 'zellic_fiesta', False),
    ('dfhl_sources', 'dfhl', False),
    ('dfhl_sources_px', 'dfhl_px', False),
    ('dfhl_sources_sfy', 'dfhl_sfy', False),
]

RE_DELEG = re.compile(r'(\.\s*(delegatecall|callcode)\s*(\{|\())|(\bdelegatecall\s*\()')
RE_FUNC = re.compile(r'\b(function\s+\w+|fallback|receive)\s*\(', re.I)
GUARD_MODS = re.compile(r'\b(onlyOwner|onlyAdmin|onlyGovernance|onlyGov|onlyRole|onlyController|'
                        r'onlyManager|onlyProxy|onlySelf|onlyEntryPoint|initializer|reinitializer|'
                        r'auth|restricted|requiresAuth|onlyAuthorized|onlyDelegateCall)\b', re.I)
GUARD_INLINE = re.compile(r'(require\s*\(\s*msg\.sender\s*==|'
                          r'if\s*\(\s*msg\.sender\s*!=|_checkOwner\s*\(|_checkRole\s*\(|'
                          r'_onlyOwner\s*\(|revert\s+\w*(Unauthorized|NotOwner|Forbidden))', re.I)
# standard upgradeable-proxy / diamond / library forwarding = SAFE-by-design, NOT SWC-112
PROXY_FILE = re.compile(r'ERC1967|EIP1967|LibDiamond|IDiamond|DiamondStorage|StorageSlot|'
                        r'UpgradeabilityProxy|TransparentUpgradeable|BeaconProxy|Delegator\b', re.I)
PROXY_FUNC = re.compile(r'\b(_delegate|_fallback|_implementation|_getImplementation|_beforeFallback)\b|'
                        r'functionDelegateCall|_getBeacon|implementation\s*\(\s*\)', re.I)

def absh(src):
    s = re.sub(r'/\*.*?\*/', '', src, flags=re.S)
    s = re.sub(r'//[^\n]*', '', s)
    s = re.sub(r'\s+', ' ', s).strip().lower()
    return hashlib.sha256(s.encode()).hexdigest()

def iter_funcs(src):
    """Yield (header, body) for each function/fallback/receive via brace matching."""
    for m in RE_FUNC.finditer(src):
        i = src.find('{', m.end())
        if i < 0:
            continue
        d, j = 0, i
        while j < len(src):
            c = src[j]
            if c == '{':
                d += 1
            elif c == '}':
                d -= 1
                if d == 0:
                    break
            j += 1
        header = src[m.start():i]
        yield header, src[i:j + 1]

def receiver_ident(body):
    m = re.search(r'(\w+)\s*\.\s*(delegatecall|callcode)', body)
    return m.group(1) if m else None

def classify(header, body, file_is_proxy):
    # 1. standard proxy/diamond/library forwarding -> SAFE-by-design, exclude from positives
    if file_is_proxy or PROXY_FUNC.search(header) or PROXY_FUNC.search(body):
        return 'proxy_forwarding(review=usually-SAFE)'
    guarded = bool(GUARD_MODS.search(header)) or bool(GUARD_INLINE.search(body))
    if guarded:
        return 'strong_guarded(review=maybe-SAFE)'
    recv = receiver_ident(body)
    params = header[header.find('(') + 1: header.rfind(')')] if '(' in header else ''
    param_names = set(re.findall(r'\b(\w+)\s*(?:,|$|\))', params))
    # 2. genuine SWC-112: target is a function param / user-controllable, no proxy, no guard
    if recv and recv in param_names:
        return 'strong_unguarded'
    if recv and recv.lower() in ('target', 'to', 'callee', 'addr', '_addr', 'module',
                                 'delegateto', '_target', 'dest', 'destination'):
        return 'strong_unguarded'
    # 3. yul delegatecall with no solidity receiver, outside a proxy -> needs review (not auto-pos)
    return 'delegatecall_present'

# dedup anchor: all abstract hashes already in the v1 manifest
seen = set()
if os.path.exists(EXISTING):
    for l in open(EXISTING):
        try:
            seen.add(json.loads(l)['abstract_sha256'])
        except Exception:
            pass
print(f"loaded {len(seen)} existing delegatecall family hashes", flush=True)

conf = collections.Counter()
by_src = collections.Counter()
n_files = n_hit = n_new = 0
out = open(OUT, 'w')
for subdir, tag, redist in POOLS:
    base = os.path.join(ROOT, subdir)
    for p in glob.glob(base + '/**/*.sol', recursive=True):
        try:
            src = open(p, encoding='utf-8', errors='replace').read()
        except Exception:
            continue
        if not RE_DELEG.search(src):
            continue
        n_files += 1
        file_is_proxy = bool(PROXY_FILE.search(src))
        for header, body in iter_funcs(src):
            if not RE_DELEG.search(body):
                continue
            n_hit += 1
            h = absh(body)
            if h in seen:
                continue
            seen.add(h)
            n_new += 1
            c = classify(header, body, file_is_proxy)
            conf[c] += 1
            by_src[tag] += 1
            row = {
                'uid': f'dc2:{tag}:{h[:16]}',
                'source': 'mined_delegatecall_' + tag,
                'tier': 'SILVER-MECH',
                'cl10': 'CallToUnknown',
                'label': 'VULN_CANDIDATE',
                'confidence': c,
                'family': 'dc:' + h[:16],
                'abstract_sha256': h,
                'file': os.path.basename(p),
                'label_basis': 'delegatecall_mechanism_present; ' + c,
                'redistribute_source': redist,
                'split': 'quarantine',
                'gates_before_use': ['adjudicate_guard(delegatecall-proxy may be SAFE)',
                                     'family_dedup_vs_protected', 'mechanism_not_TP'],
            }
            out.write(json.dumps(row, ensure_ascii=False) + '\n')
out.close()
print(f"files-with-deleg scanned: {n_files} | function-hits: {n_hit} | NEW families: {n_new}", flush=True)
print("by confidence:", dict(conf), flush=True)
print("by source:", dict(by_src), flush=True)
