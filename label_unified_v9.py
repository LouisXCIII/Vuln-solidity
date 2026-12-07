#!/usr/bin/env python3
"""label_unified_v9.py - v9 LABELLER (V9_BUILD_PLAN step 3; V9_REDTEAM_LABELS F1-F20, J1-J5, N1-N6; RT10 merge rules).

Two stages, both streaming, deterministic and `python -I` only (no solc, no GPU, no write outside --work):

  label     slice rows of one or more runs -> <work>/labelled/part_<tag>.jsonl.gz (+ report_<tag>.json)
            a run is either a sample run dir (--run-dir RUN --src-dir SRC: RUN/slices/*.csv, RUN/hints/*.json, RUN/hints/_slice_text)
            or the full-run out dir (--out-root OUT --shards SHARDS): only chunks whose DONE verifies (3 md5 lines, md5 match,
            V9_EDIT_MAP line) are read, MANIFEST `reuse` pointers are ignored (RT10). --final additionally requires ALL_DONE and
            `account_v9.py <chunks> <out> <json>` exit 0 before anything is labelled.
  finalize  global pass over all parts: J5 (labels OR-combined per token sequence at the highest tier) and F4 (a sequence that is
            positive or weak anywhere is never a negative) -> <work>/final/part_<tag>.jsonl.gz + <work>/LABEL_REPORT.json

Label policy (all numbers live in CONFIG below; V9_LABELLER.md documents every rule):
  10 classes (class_map_v9_proposal.CL10); ExternalBug dropped (D246); every raw label is mapped by class_map_v9_proposal only.
  primary column `pos`  : human (gold/judge/auditor eval-eligible; dataset_author_manual/textbook train-only; judge_qa 0.5),
                          definition rules (REEN/DOS/CTU/GAS/UNCHK/TS/SD/TXO + IntegerOU I5, D235), consensus (D247), AccessControl
                          candidates (D256, precision-weighted), synthetic (SolidiFI-style + D228 T14/T30 snippet templates).
  weak column `weak`    : bccc_folder, clone_detector, dataset_author_rule, tool, author_manual_audit_failed, tool_slither(_low),
                          I1-only (D235), TOD broad, URET + U2/U4 (D256), cgt block-number deps, definition fires in D237-edited files.
  `tod_slippage`        : contest MissingSlippageDeadline / canon Slippage (D266), never TOD positive nor TOD negative.
  dropped               : llm_extracted (F11), rows beyond EOF (label_rules_v9, F3), rows of LEAK_EXCLUDE MUST/SHOULD contents (F2),
                          tokenization_source=full rows in edited files (D254).
  joins J1-J4 per row; negatives N1-N6 + F1 per (row, class); every rule is per (row, class), never per line.
"""
import sys, os, re, json, gzip, csv, io, tarfile, hashlib, bisect, signal, subprocess, time, argparse, importlib.util, collections as C
assert sys.flags.isolated, 'run with python3 -I'
sys.dont_write_bytecode = True          # never write __pycache__ into the frozen trees we import from (RT12)
csv.field_size_limit(10 ** 9)

D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
E = D + '/external_benchmarks'
U = E + '/unified_corpus_v9'
V9 = E + '/_runs/v9_all'
RL = V9 + '/redteam_labels'
BA = E + '/_runs/bccc_audit'
TREE = E + '/_runs/fnanchor/tree_mv4'
VERSION = 'label_unified_v9/1'


def _load(name, path, md5=None):
    src = open(path, 'rb').read()
    if md5 and hashlib.md5(src).hexdigest()[:8] != md5:
        raise SystemExit('input changed: %s md5 %s != %s' % (path, hashlib.md5(src).hexdigest()[:8], md5))
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); sys.modules[name] = m; spec.loader.exec_module(m)
    return m


CM = _load('v9l_class_map', RL + '/class_map_v9_proposal.py')          # the single mapping source
LR = _load('v9l_label_rules', V9 + '/label_rules_v9.py')                # F3 keep_row / staged_n_lines
CL10 = list(CM.CL10)
CI = {c: i for i, c in enumerate(CL10)}
GROUPS = ['SC01', 'SC05', 'SC06', 'SC08', 'SC10']                       # model_fixes_v9.GROUPS_V9 / CLASS_TO_GROUP_V9
CLASS_TO_GROUP = {'AccessControl': 'SC01', 'TOD': 'SC01', 'Reentrancy': 'SC05', 'IntegerOU': 'SC08', 'DoS': 'SC10', 'DoSGas': 'SC10',
                  'UncheckedCall': 'SC06', 'UnusedReturn': 'SC06', 'CallToUnknown': 'SC06', 'Timestamp': None}

# ----------------------------------------------------------------------------------------------------------------------------- CONFIG
CONFIG = {
    # tier -> column, weight (class overrides in w_cls), eval_allowed, rank (lower = higher tier; "highest tier wins")
    'tiers': {
        'gold':                       dict(col='pos', w=1.0, eval=1, rank=1),
        'judge':                      dict(col='pos', w=1.0, eval=1, rank=1),
        'auditor':                    dict(col='pos', w=1.0, eval=1, rank=1),
        'dataset_author_manual':      dict(col='pos', w=1.0, eval=0, rank=2),
        'textbook':                   dict(col='pos', w=1.0, eval=0, rank=2),
        'judge_qa':                   dict(col='pos', w=0.5, eval=0, rank=3),
        'definition':                 dict(col='pos', w=0.7, eval=0, rank=4),     # per-rule weights in def_rules
        'consensus':                  dict(col='pos', w=0.3, eval=0, rank=5, w_cls={'Reentrancy': 0.6, 'UncheckedCall': 0.6}),
        'ac_candidate':               dict(col='pos', w=0.6, eval=0, rank=6),     # per-sub-signature weights in ac_weights
        'synthetic':                  dict(col='pos', w=0.3, eval=0, rank=7),
        'bccc_folder':                dict(col='weak', w=0.3, eval=0, rank=10),
        'clone_detector':             dict(col='weak', w=0.3, eval=0, rank=10),
        'dataset_author_rule':        dict(col='weak', w=0.3, eval=0, rank=10),
        'tool':                       dict(col='weak', w=0.3, eval=0, rank=10),
        'tool_slither':               dict(col='weak', w=0.3, eval=0, rank=11, w_cls={'UncheckedCall': 0.6}),
        'tool_slither_low':           dict(col='weak', w=0.15, eval=0, rank=12),
        'def_weak':                   dict(col='weak', w=0.2, eval=0, rank=13),     # per-rule weights in def_rules
        'raw_weak':                   dict(col='weak', w=0.2, eval=0, rank=13),     # RAW_OVERRIDE '*_weak' (cgt block-number deps, F16)
        'author_manual_audit_failed': dict(col='weak', w=0.1, eval=0, rank=14),
        'tod_slippage':               dict(col='slip', w=0.2, eval=0, rank=15),
    },
    'drop_tiers': ['llm_extracted'],
    # D277 (USER): eval-eligible human sources. Always: gold / judge / auditor. Plus dataset-author human labels of
    # Salzano 2025 (tier dataset_author_manual; sb_results = author_manual_audit_failed stays weak, incl. the v8_gold projections of Salzano)
    # and CGT only for its HUMAN-labelled sources (score_independent.HUMAN_SOURCES); CGT tool sources (Zeus, eThor, ContractFuzzer,
    # EthRacer, Doublade, NPChecker) and every other dataset_author_manual source stay train-only. The same rule gates N5 eval negatives.
    'eval_sources': {'tiers': ['gold', 'judge', 'auditor'],
                     'ds_tier': [['salzano2025', 'dataset_author_manual'], ['v8_gold:salzano2025', 'dataset_author_manual']],
                     'cgt_human_subs': ['CodeSmells', 'JiuZhou', 'SWCregistry', 'NotSoSmartC', 'EverEvolvingG']},
    # definition / rule signatures (bccc_audit m4_sig + strict_rules_d229) -> (class, tier, weight).  Primary strict set =
    # V9_FINAL_COUNTS 2b / FOLDER_SIG_STRICT; IntegerOU primary = I5 only (D235); TOD has no strict rule (D229); UR U2/U4 weak (D256).
    # Weights: audit precision (definition-based audit: call 99%, Reentrancy 98.7%, tx.origin 98.4%) -> 0.8; CTU/TS/I5 0.7; DOS/GAS 0.6.
    'def_rules': {
        'REEN': ('Reentrancy', 'definition', 0.8), 'UNCHK': ('UncheckedCall', 'definition', 0.8), 'SD': ('AccessControl', 'definition', 0.8),
        'TXO': ('AccessControl', 'definition', 0.8), 'CTU': ('CallToUnknown', 'definition', 0.7), 'TS': ('Timestamp', 'definition', 0.7),
        'I5': ('IntegerOU', 'definition', 0.7), 'DOS': ('DoS', 'definition', 0.6), 'GAS': ('DoSGas', 'definition', 0.6),
        'I1': ('IntegerOU', 'def_weak', 0.2), 'TOD': ('TOD', 'def_weak', 0.2), 'URET': ('UnusedReturn', 'def_weak', 0.2),
        'U2U4': ('UnusedReturn', 'def_weak', 0.25),
    },
    'def_on_d237_edit': 0.3,               # definition fire in a file with a D237 snippet statement edit -> weak (V9_FINAL_COUNTS 2b)
    'd237_fix_markers': ['selfdestruct_cast', 'checkaccount_blank'],
    'parse_only_integerou_w': 0.25,        # IntegerOU positives on parse_only AST (untyped) except eval-tier human
    # D275 / LIFT_GATE_R2 flag 'IntegerOU,NEG' on LIFT (lifted parse-only) ASTs: IntegerOU-only content -> no IntegerOU label at all;
    # mixed content -> IntegerOU untyped 0.25 and eval 0; and a LIFT content never gives negatives (any class)
    # AccessControl candidates (D228 table / D256): weight = spot-check precision per sub-signature
    'ac_weights': {'SD': 0.67, 'TXO': 0.83, 'ACC_CTOR': 0.6, 'ACC_INIT': 0.5, 'ACC_OWN': 0.6, 'ACC_MINT': 0.67, 'ACC_STATE': 0.5,
                   'ACC_DRAIN': 0.5, 'ACC_DRAIN_snippet_T06_T13': 1.0},
    # slither detectors (SLITHER_INGEST / D243 / D249); reentrancy-no-eth only when reentrancy-eth is absent
    'slither': {'reentrancy-eth': ('Reentrancy', 'tool_slither'), 'reentrancy-no-eth': ('Reentrancy', 'tool_slither_low'),
                'unchecked-lowlevel': ('UncheckedCall', 'tool_slither'), 'unchecked-send': ('UncheckedCall', 'tool_slither'),
                'unused-return': ('UnusedReturn', 'tool_slither'), 'unchecked-transfer': ('UnusedReturn', 'tool_slither'),
                'tx-origin': ('AccessControl', 'tool_slither'), 'suicidal': ('AccessControl', 'tool_slither'),
                'arbitrary-send': ('AccessControl', 'tool_slither'), 'controlled-delegatecall': ('AccessControl', 'tool_slither'),
                'unprotected-upgrade': ('AccessControl', 'tool_slither'), 'backdoor': ('AccessControl', 'tool_slither'),
                'msg-value-loop': ('DoSGas', 'tool_slither'), 'delegatecall-loop': ('DoSGas', 'tool_slither')},
    'd228_synth_templates': {'T14': ('GAS', 'UNCHK'), 'T30': ('GAS', 'UNCHK')},    # GasException / MishandledException snippets
    # negatives (N1-N6, F1). risk per class = V9_REDTEAM_LABELS §5 residual contamination
    'neg': {'known_w': 1.0, 'known_eval': 1, 'safe_anchor_w': 1.0, 'audited_uncited_w': 0.5, 'nonvuln_w_high': 0.5, 'nonvuln_w_low': 0.7,
            'high_risk': ['IntegerOU', 'Timestamp', 'DoS', 'DoSGas', 'UnusedReturn', 'TOD'],
            'human_tiers_for_known': ['gold', 'dataset_author_manual', 'textbook', 'judge', 'auditor']},
    'safe_anchor_map': {'MishandledException': ['UncheckedCall'], 'IntegerUO': ['IntegerOU'], 'Reentrancy': ['Reentrancy'],
                        'Timestamp': ['Timestamp'], 'DenialOfService': ['DoS', 'DoSGas'], 'WeakAccessMod': ['AccessControl']},
    'solc_token_ids': [4547, 4548, 4549, 4550, 4551, 4552, 4553],   # <SOLC_LT_0_4> .. <SOLC_UNK> (vocab_v9 8f47787d), D271
    'solc_mask_id': 4,                                              # <mask>; -1 keeps the raw ids (mask list still written)
    'def_timeout_s': 60,
}

TIERS = CONFIG['tiers']
TIER_LIST = sorted(TIERS, key=lambda t: (TIERS[t]['rank'], t))
TIER_IDX = {t: i + 1 for i, t in enumerate(TIER_LIST)}                 # 0 = none (finalize bit-packing)
SOLC_IDS = set(CONFIG['solc_token_ids'])
RAW_MISSING = object()


def eval_eligible(src, tier):
    """D277: src = 'ds' or 'ds:sub' (MANIFEST labels) / 'v8_gold:<origin>' ; tier = raw label tier."""
    es = CONFIG['eval_sources']
    if tier in es['tiers']: return True
    ds, _, sub = src.partition(':')
    if any((src == d or ds == d) and tier == t for d, t in es['ds_tier']): return True
    return ds == 'cgt' and tier == 'dataset_author_manual' and sub in es['cgt_human_subs']


def tier_w(tier, cls):
    t = TIERS[tier]
    return float(t.get('w_cls', {}).get(cls, t['w']))


def anchor_class(vt, line_text=''):
    c = CM.ANCHOR.get(vt)
    if c == 'Timestamp_if_time_source_else_None':                        # F17
        return 'Timestamp' if re.search(r'(?<![\w.])now(?![\w(])|\bblock\s*\.\s*timestamp\b', line_text or '') else None
    return c


def map_raw(ds, raw, ctype):
    """MANIFEST label -> (class or None, weak_override). class may be 'tod_slippage'."""
    o = CM.RAW_OVERRIDE.get((ds, raw), RAW_MISSING)
    if o is not RAW_MISSING:
        if o in CI: return o, False
        if o == 'Timestamp_weak': return 'Timestamp', True
        return None, False                                                # None / AMBIGUOUS_review
    return CM.CTYPE.get(ctype), False


def pragma_era(text):
    m = re.search(r'pragma\s+solidity\s*([^;]*);', text)
    if not m: return 'none'
    vs = [int(x) for x in re.findall(r'0\.(\d+)', m.group(1))]
    if not vs: return 'other'
    v = min(vs)
    return '<0.4' if v < 4 else '0.%d' % v if v <= 8 else '>0.8'


ERA_ORD = {'<0.4': 3, '0.4': 4, 'none': 4, 'other': 4, '0.5': 5, '0.6': 6, '0.7': 7, '0.8': 8, '>0.8': 9}   # none = default solc 0.4.24


def blank_comments_keep_bytes(code):
    """verbatim copy of tree_mv4 main_anchor_COMPLETE.blank_comments_keep_bytes (key of the saved slice-text records)."""
    out, i, n = [], 0, len(code)
    def blank(seg):
        return ''.join(ch if ch == '\n' else ' ' * len(ch.encode('utf-8')) for ch in seg)
    while i < n:
        c = code[i]
        if c == '/' and i + 1 < n and code[i + 1] == '/':
            j = code.find('\n', i); j = n if j < 0 else j
            out.append(blank(code[i:j])); i = j; continue
        if c == '/' and i + 1 < n and code[i + 1] == '*':
            j = code.find('*/', i + 2); j = n if j < 0 else j + 2
            out.append(blank(code[i:j])); i = j; continue
        if c in '"\'':
            j = i + 1
            while j < n and code[j] != c and code[j] != '\n':
                j += 2 if code[j] == '\\' else 1
            out.append(code[i:j + 1]); i = j + 1; continue
        out.append(c); i += 1
    return ''.join(out)


def md5f(p, n=None):
    h = hashlib.md5()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()[:n] if n else h.hexdigest()


def jgz_write(path, rows):
    tmp = path + '.tmp'
    with open(tmp, 'wb') as fb:
        with gzip.GzipFile(fileobj=fb, mode='wb', mtime=0, compresslevel=6) as g:
            for r in rows:
                g.write((json.dumps(r, sort_keys=True, separators=(',', ':')) + '\n').encode())
    os.replace(tmp, path)


def jgz_read(path):
    with gzip.open(path, 'rt') as f:
        for l in f:
            yield json.loads(l)


def rss_mb():
    try:
        for l in open('/proc/self/status'):
            if l.startswith('VmRSS'): return int(l.split()[1]) // 1024
    except OSError:
        pass
    return -1


# ------------------------------------------------------------------------------------------------------------- definition engine
class Defs:
    """per-content definition fires on the staged text: bccc_audit m4_sig.sigs (lab definition modules + audit signatures) on the
    m1_mine function units, strict_rules_d229 I5 / I1 / U2|U4 on learnability.load function units (exactly as D229/D235 measured).
    Result {sig: sorted 1-based lines}; I5/I1/U2U4 fire on the function header line. Cached per content sha (+ code md5)."""

    def __init__(self, cache_path, tmpdir):
        self.M1 = _load('v9l_m1_mine', BA + '/m1_mine.py')
        if D not in sys.path: sys.path.append(D)
        self.M4 = _load('v9l_m4_sig', BA + '/m4_sig.py')
        argv0 = sys.argv
        sys.argv = ['strict_rules_d229.py', 'none', tmpdir]
        try:
            self.SR = _load('v9l_strict', V9 + '/strict_rules_d229.py')     # MODE 'none': definitions only, no measuring branch runs
        finally:
            sys.argv = argv0
        self.AL = _load('v9l_anchor_labeling', TREE + '/anchor_labeling.py')
        self.key = hashlib.md5(b''.join(open(p, 'rb').read() for p in (BA + '/m4_sig.py', V9 + '/strict_rules_d229.py', BA + '/m1_mine.py',
                                                                          TREE + '/anchor_labeling.py'))).hexdigest()[:8]
        self.tmpdir = tmpdir; os.makedirs(tmpdir, exist_ok=True)
        self.cache_path = cache_path; self.cache = {}
        if os.path.exists(cache_path):
            for r in jgz_read(cache_path):
                if r.get('k') == self.key: self.cache[r['h']] = r['d']
        self.new = []

    def units(self, text):
        return self.M1.units(text)

    def compute(self, sha, text):
        if sha in self.cache: return self.cache[sha]
        def to(*a): raise TimeoutError()
        old = signal.signal(signal.SIGALRM, to); signal.alarm(CONFIG['def_timeout_s'])
        out = {}
        try:
            us = self.M1.units(text)
            r = self.M4.sigs(text, [(u['a'], u['b']) for u in us if u['k'] == 'F'], self.M4.pre08(text))
            out = {k: sorted(v) for k, v in r.items()}
            p = os.path.join(self.tmpdir, sha + '.sol')
            with open(p, 'w', encoding='utf-8', errors='surrogateescape') as f: f.write(text)
            try:
                SR = self.SR; L = SR.LB.load(p)
                if L:
                    t = L[0]; i5, i1, uu = [], [], []
                    for a, b in L[1]:
                        fn = t[a:b]
                        if not fn.lstrip().startswith('function'): continue
                        ln = t.count('\n', 0, a) + 1
                        try:
                            ei = SR.eval_fn('IntegerOU', fn, p); eu = SR.eval_fn('UnusedReturn', fn, p)
                        except Exception:
                            continue
                        if ei['I5']: i5.append(ln)
                        elif ei['I1']: i1.append(ln)
                        if eu['U2'] or eu['U4']: uu.append(ln)
                    if i5: out['I5'] = i5
                    if i1: out['I1'] = i1
                    if uu: out['U2U4'] = uu
            finally:
                SR.LB.cache.pop(p, None); SR._PRE.pop(p, None); SR._CTX.pop(p, None)
                os.remove(p)
        except TimeoutError:
            out = {'_timeout': [1]}
        except Exception as ex:
            out = {'_error': [repr(ex)[:120]]}
        finally:
            signal.alarm(0); signal.signal(signal.SIGALRM, old)
        self.cache[sha] = out; self.new.append({'h': sha, 'k': self.key, 'd': out})
        return out

    def safe_classes(self, fn_src, name, has_safemath):
        class R_:
            def __init__(self, vt, *a): self.vuln_type = vt
        res = set()
        try:
            for r in self.AL.detect_safe_anchors(fn_src, name, has_safemath, lambda vt, pid, code, desc: R_(vt)):
                base = r.vuln_type[len(self.AL.SAFE_PREFIX):]
                res.update(CONFIG['safe_anchor_map'].get(base, []))
        except Exception:
            pass
        return res

    def flush(self):
        if not self.new: return
        old = list(jgz_read(self.cache_path)) if os.path.exists(self.cache_path) else []
        seen = {r['h'] for r in self.new}
        rows = [r for r in old if r['h'] not in seen] + self.new
        rows.sort(key=lambda r: r['h']); jgz_write(self.cache_path, rows); self.new = []


# ------------------------------------------------------------------------------------------------------------- content metadata
def name_to_sha_map(extra=()):
    m = {}
    for p in [U + '/chunks_d264.json', U + '/chunks_d260.json'] + list(extra):
        if not os.path.exists(p): continue
        ch = json.load(open(p))
        for k, v in ch['chunks'].items():
            for s in v: m['u9_%s.sol' % s[:24]] = s
    return m


def load_meta(shas, log, compile_fix=(U + '/COMPILE_FIX.jsonl',)):
    """compact per-content label metadata for the given content sha256 set (streams every source once)."""
    M = {s: dict(labels=[], fnlabels=[], kind=None, neg_source='', fix_type='', lift=False, cf_classes=None, templates_cf=None, snippet_spans=None, src_kind='corpus',
                 family=None, audited=False, synth=None, slither=[], acc=[], leak=None, sources=[]) for s in shas}
    n = C.Counter()
    for r in jgz_read(U + '/MANIFEST.jsonl.gz'):
        m = M.get(r['content_sha256'])
        if m is None: continue
        n['manifest'] += 1; m['sources'] = sorted(set(r.get('sources') or []))
        for x in r.get('labels') or []:
            m['labels'].append((x['ds'], x['raw'], x['ctype'], int(x['pol']), x['tier'], x['unit'], x.get('fn'), x.get('ls'), x.get('le'), x.get('sub') or ''))
    for r in jgz_read(U + '/SELECTION_D208.jsonl.gz'):
        m = M.get(r['content_sha256'])
        if m is None: continue
        m['kind'] = r['kind']; m['neg_source'] = r.get('neg_source') or ''; n['selection'] += 1
    for cf in compile_fix:                                                # later files (overlays, e.g. D274) replace earlier rows
        for l in open(cf):
            r = json.loads(l); m = M.get(r['content_sha256'])
            if m is None: continue
            m['fix_type'] = r.get('fix_type') or ''; m['templates_cf'] = r.get('template_id'); m['snippet_spans'] = r.get('snippet_fn_spans')
            m['lift'] = bool(r.get('lift')) or r.get('ast_mode') == 'parse_only_lift'; m['cf_classes'] = list(r.get('classes') or [])
            n['compile_fix:' + os.path.basename(cf)] += 1
    for src, tierkey in (('contest_findings', 'contest'), ('dappscan_swc', 'dappscan'), ('v8_gold', 'v8_gold')):
        for r in jgz_read(U + '/sources/%s/manifest.jsonl.gz' % src):
            m = M.get(r['content_sha256'])
            if m is None: continue
            n[src] += 1
            if src in ('contest_findings', 'dappscan_swc'):
                m['audited'] = True; m['src_kind'] = tierkey
            origin = ((r.get('paths') or [''])[0].split('/') or [''])[0]
            for x in r['labels']:
                m['fnlabels'].append(dict(src=src if src != 'v8_gold' else 'v8_gold:' + origin, cls=x['cls'], raw=x['raw'], tier=x['tier'], ls=x.get('ls'), le=x.get('le'), fn=x.get('fn'),
                                          cited=(x.get('cited_ls'), x.get('cited_le')), family=x.get('family'), id=x.get('id')))
                if x.get('family') and not m['family']: m['family'] = '%s:%s' % (tierkey, x['family'])
            if src == 'dappscan_swc' and not m['family']:
                p = (r.get('paths') or [''])[0]; q = re.search(r'contracts/([^/]+)/', p)
                if q: m['family'] = 'dappscan:' + q.group(1)
    for r in jgz_read(U + '/sources/synthetic_inject/manifest.jsonl.gz'):
        m = M.get(r['content_sha256'])
        if m is None: continue
        n['synthetic'] += 1; m['src_kind'] = 'synthetic'
        m['synth'] = dict(template_id=r['template_id'], host=r['host_content_sha256'], heldout=int(r['heldout_template']),
                          train_allowed=int(r['train_allowed']))
        for c, e in r['labels'].items():
            for a, b in e['functions']:
                m['fnlabels'].append(dict(src='synthetic_inject', cls=c, raw='synthetic', tier='synthetic', ls=a, le=b, fn=None, cited=(None, None)))
    for r in jgz_read(U + '/sources/consensus_tier/manifest.jsonl.gz'):
        m = M.get(r['content_sha256'])
        if m is None: continue
        n['consensus'] += 1
        for c, e in r['labels'].items():
            for a, b in e.get('functions', []):
                m['fnlabels'].append(dict(src='consensus', cls=c, raw='consensus', tier='consensus', ls=a, le=b, fn=None, cited=(None, None)))
    for r in jgz_read(U + '/sources/slither_audited/manifest.jsonl.gz'):
        m = M.get(r['content_sha256'])
        if m is None: continue
        n['slither'] += 1; m['slither'] = sorted(set(r.get('detectors') or []))
        if not r.get('in_corpus') and m['src_kind'] == 'corpus': m['src_kind'] = 'slither_new'
    for l in open(BA + '/accesscontrol_candidates.jsonl'):
        r = json.loads(l); m = M.get(r['content_sha256'])
        if m is None: continue
        n['ac_candidates'] += 1
        m['acc'].append((r['signature'], r.get('location'), r.get('template_id'), list(r.get('lines') or []), r.get('path')))
    for l in open(RL + '/LEAK_EXCLUDE_sealed_classified.tsv'):
        p = l.rstrip('\n').split('\t')
        if p[0] in M and len(p) > 3 and p[3] in ('MUST', 'SHOULD'): M[p[0]]['leak'] = p[3]; n['leak_' + p[3]] += 1
    for p in (U + '/LEAK_EXCLUDED_D264.jsonl', U + '/SEALED_EXCLUDED.jsonl'):
        for l in open(p):
            r = json.loads(l)
            if r['content_sha256'] in M: M[r['content_sha256']]['leak'] = r.get('level') or 'SEALED'; n['leak_' + os.path.basename(p)] += 1
    log('meta loaded: %s (rss %d MB)' % (dict(n), rss_mb()))
    return M


def load_sealed():
    """sealed file norm_sha1 and labelled-function body hashes (redteam_labels sealed_extract.py outputs)."""
    files, fpos, fneg = set(), set(), set()
    for l in open(RL + '/sealed_files.jsonl'):
        files.add(json.loads(l)['norm_sha1'])
    for l in open(RL + '/sealed_fns.jsonl'):
        r = json.loads(l)
        if r['role'] == 'positive': fpos.add(r['h'])
        elif r.get('len', 0) >= 60: fneg.add(r['h'])
    return files, fpos, fneg


_CMT = re.compile(r'//[^\n]*|/\*.*?\*/', re.S)


def strip_comments(t):             # = redteam_labels rt_common.strip_comments (sealed_extract keys)
    return _CMT.sub(lambda m: '\n' * m.group(0).count('\n') if m.group(0).startswith('/*') else '', t)


# ------------------------------------------------------------------------------------------------------------- per-file labeller
class Rows:
    """slice rows of one file plus the per-(row, class) label state."""

    def __init__(self, rows):
        self.r = rows

    def anchors_of(self, c):
        return [x for x in self.r if x['anchor_class'] == c]


def add_pos(row, c, tier, src, join, w=None, eval_=None, rep=None):
    if c not in CI: return
    t = TIERS[tier]
    if w is None: w = tier_w(tier, c)
    ev = t['eval'] if eval_ is None else eval_
    col = t['col']
    if col == 'slip':
        row['tod_slippage'] = max(row.get('tod_slippage', 0.0), w); row['prov'].setdefault('tod_slippage', set()).add(tier + ':' + src); return
    row['prov'].setdefault(c, set()).add('%s:%s' % (tier, src))
    d = row[col]
    cur = d.get(c)
    cand = dict(tier=tier, w=round(float(w), 4), eval=int(ev), join=join, src=src)
    if cur is None or (t['rank'], -cand['w'], -cand['eval']) < (TIERS[cur['tier']]['rank'], -cur['w'], -cur['eval']):
        d[c] = cand
    elif t['rank'] == TIERS[cur['tier']]['rank'] and ev and not cur['eval']:
        cur['eval'] = 1
    if rep is not None: rep[(c, tier, col)] += 1


def label_file(fname, sha, meta, rows_csv, hints, recs, text, defs, sealed, rep, edit_files):
    """-> list of labelled row dicts for one content."""
    lines = text.split('\n')
    n_lines = LR.staged_n_lines(text)
    era = pragma_era(text)
    spans = sorted([(x[0], int(x[1]), int(x[2])) for x in (hints.get('injected') or [])], key=lambda s: (s[1], -s[2]))
    ast_mode = LR.effective_ast_mode(hints)
    beyond = set(hints.get('beyond_eof_anchor_lines') or [])

    def enclosing(line):
        best = None
        for nm, a, b in spans:
            if a <= line <= b and (best is None or b - a < best[2] - best[1]): best = (nm, a, b)
        return best

    # ---- slice-text records paired per (anchor_line, vuln_type) in order (= rt12_check pairing)
    q = C.defaultdict(list)
    for rec in recs or []: q[(rec['anchor_line'], rec['vuln_type'])].append(rec)
    # ---- template units (F13) and D228 synthetic snippet templates
    tmpl_units = []
    if defs is not None and TEMPLATES:
        for u in defs.units(text):
            t_ = TEMPLATES.get('%s:%s' % (u['k'], u['h']))
            if t_: tmpl_units.append((u['ls'], u['le'], t_))

    def template_of(line):
        best = None
        for a, b, t_ in tmpl_units:
            if a <= line <= b and (best is None or b - a < best[1] - best[0]): best = (a, b, t_)
        return best[2] if best else None

    out = []
    for k, r in enumerate(rows_csv):
        al = int(float(r['anchor_line'] or 0))
        if not LR.keep_row(al, n_lines) or al in beyond:
            rep['drop_beyond_eof'] += 1; continue
        if r.get('tokenization_source') == 'full' and fname in edit_files:
            rep['drop_full_tok_in_edited_file'] += 1; continue
        vt = r['anchor_vuln_type']
        idx = [int(x) for x in r['indices'].split(',') if x.strip()]
        lst = q.get((al, vt))
        rec = lst.pop(0) if lst else None
        if rec is None: rep['rows_without_slice_record'] += 1
        sl = [int(x) for x in r['slice_lines'].split(',') if x.strip().lstrip('-').isdigit()] if r['slice_lines'] else []
        midx = [CONFIG['solc_mask_id'] if (CONFIG['solc_mask_id'] >= 0 and i in SOLC_IDS) else i for i in idx]
        nsolc = sum(1 for i in idx if i in SOLC_IDS)
        ac = anchor_class(vt, lines[al - 1] if 0 < al <= len(lines) else '')
        enc = enclosing(al)
        row = dict(row_id='%s:%04d' % (sha[:24], k), content_sha256=sha, file_name=fname, anchor_line=al, anchor_vuln_type=vt,
                   anchor_class=ac, anchor_pattern_id=r.get('anchor_pattern_id', ''), anchor_tier=r.get('anchor_tier', ''),
                   slice_method=r.get('slice_method', ''), tokenization_source=r.get('tokenization_source', ''),
                   indices=midx, n_tokens=len(idx), solc_masked=nsolc,
                   seq=hashlib.sha1(','.join(map(str, midx)).encode()).hexdigest()[:16],
                   slice_lines=sl, token_lines=(rec or {}).get('token_lines'), edges=(rec or {}).get('edges'),
                   line_order=(rec or {}).get('line_order'), fn=list(enc) if enc else None, pragma_era=era, ast_mode=ast_mode,
                   solc_version=hints.get('solc_version'), template_id=template_of(al), pos={}, weak={}, neg={}, prov={}, tod_slippage=0.0)
        row['_sls'] = set(sl)
        out.append(row)
    if not out: return out
    R = out
    fe_rows = [x for x in R if x['anchor_vuln_type'] == 'FunctionEntry']

    def rows_in(a, b, cls=None, fe=False):
        res = []
        for x in R:
            if a <= x['anchor_line'] <= b and (x['anchor_class'] == cls or (fe and x['anchor_vuln_type'] == 'FunctionEntry')): res.append(x)
        return res

    def fe_row_of(a, b):
        cand = [x for x in fe_rows if a <= x['anchor_line'] <= b]
        if not cand: return None
        return min(cand, key=lambda x: (x['anchor_line'], x['row_id']))

    def not_template(x):
        return x['template_id'] is None

    lost = C.Counter()
    evid_content = set(); evid_fn = C.defaultdict(set); cited_fns = set(); posfn_any = set()
    known_neg = C.defaultdict(list)          # cls -> [(a, b)] spans ((1, n) = whole content)

    def fnkey(line):
        e = enclosing(line); return (e[1], e[2]) if e else None

    # ---------- J1 line labels / J3 file+contract labels / N5 known negatives (MANIFEST)
    for ds, raw, ctype, pol, tier, unit, fnm, ls, le, sub in meta['labels']:
        if tier in CONFIG['drop_tiers']: rep['drop_llm_label'] += 1; continue
        src_l = ds + (':' + sub if sub else '')
        ev_ok = int(eval_eligible(src_l, tier) and tier != 'injected_synthetic')
        cls, weak_ov = map_raw(ds, raw, ctype)
        if tier == 'injected_synthetic': tier_ = 'synthetic'
        else: tier_ = tier
        if weak_ov: tier_ = 'raw_weak' if tier_ not in TIERS or TIERS[tier_]['col'] == 'pos' else tier_
        if cls is None: continue
        if cls == 'tod_slippage':
            tier_ = 'tod_slippage'; cls = 'TOD'
        if tier_ not in TIERS: rep['unknown_tier:' + tier_] += 1; continue
        if pol != 1:
            if pol == 0 and cls in CI and tier in CONFIG['neg']['human_tiers_for_known'] and ctype == cls and not weak_ov:
                if unit in ('line', 'function') and ls:
                    e = enclosing(int(ls)); known_neg[cls].append(((e[1], e[2]) if e else (int(ls), int(le or ls))) + (ev_ok,))
                elif unit in ('file', 'contract'):
                    known_neg[cls].append((1, n_lines, ev_ok))
            continue
        evid_content.add(cls)
        if unit == 'line' and ls:
            a, b = int(ls), int(le or ls); lines_ = set(range(a, b + 1))
            k_ = fnkey(a)
            if k_: evid_fn[cls].add(k_)
            hit = [x for x in R if x['anchor_class'] == cls and (x['_sls'] & lines_) and (not_template(x) or tier_ == 'synthetic')]
            for x in hit: add_pos(x, cls, tier_, src_l, 'J1', eval_=ev_ok if TIERS[tier_]['col'] == 'pos' else None)
            if not hit:
                if TIERS[tier_]['col'] == 'pos':
                    e = enclosing(a); fr = fe_row_of(e[1], e[2]) if e else None
                    if fr is not None: add_pos(fr, cls, tier_, src_l, 'J1_fn_fallback', eval_=0)
                    else: lost[(cls, tier_, 'line')] += 1
                else:
                    lost[(cls, tier_, 'line_weak')] += 1
        elif unit == 'function' and (ls or fnm):
            if ls: a, b = int(ls), int(le or ls)
            else:
                sp = [s for s in spans if s[0] == fnm]
                if not sp: lost[(cls, tier_, 'function_noname')] += 1; continue
                a, b = sp[0][1], sp[0][2]
            evid_fn[cls].add((a, b))
            if TIERS[tier_]['col'] == 'pos': posfn_any.add((a, b))
            fr = fe_row_of(a, b); tgt = [x for x in rows_in(a, b, cls) if not_template(x)] + ([fr] if fr else [])
            for x in tgt: add_pos(x, cls, tier_, src_l, 'J2', eval_=ev_ok if TIERS[tier_]['col'] == 'pos' else None)
            if not tgt: lost[(cls, tier_, 'function')] += 1
        else:                                                              # file / contract / finding -> J3
            hit = [x for x in R if x['anchor_class'] == cls and not_template(x)]
            for x in hit: add_pos(x, cls, tier_, src_l, 'J3', eval_=ev_ok if TIERS[tier_]['col'] == 'pos' else None)
            if not hit: lost[(cls, tier_, 'file_no_anchor')] += 1
    # ---------- J2 function labels (contest / DAppSCAN / v8_gold / synthetic / consensus)
    for x in meta['fnlabels']:
        tier = x['tier']
        if tier in CONFIG['drop_tiers']: continue
        cls = x['cls']
        if x['src'] == 'contest_findings':
            cls = CM.CONTEST.get(x['raw'], cls)
            if cls == 'UncheckedCall_if_lowlevel_else_UnusedReturn':
                body = '\n'.join(lines[int(x['ls']) - 1:int(x['le'])]) if x['ls'] else ''
                cls = 'UncheckedCall' if re.search(r'\.\s*(?:call|send|delegatecall|callcode)\s*[\(\{\.]', body) else 'UnusedReturn'
            if cls == 'tod_slippage': tier = 'tod_slippage'; cls = 'TOD'
        if cls is None or (cls not in CI): continue
        if tier not in TIERS: rep['unknown_tier:' + tier] += 1; continue
        if not x['ls']:
            sp = [s for s in spans if s[0] == x.get('fn')]
            if not sp: lost[(cls, tier, 'function_noname')] += 1; continue
            a, b = sp[0][1], sp[0][2]
        else:
            a, b = int(x['ls']), int(x['le'])
        cited_fns.add((a, b)); evid_content.add(cls); evid_fn[cls].add((a, b))
        if TIERS[tier]['col'] == 'pos': posfn_any.add((a, b))
        src = x['src'] + (':' + x['id'] if x.get('id') else '')
        fr = fe_row_of(a, b)
        tgt = rows_in(a, b, cls)
        if tier != 'synthetic': tgt = [y for y in tgt if not_template(y)]
        cit = set()
        if x['cited'][0]:
            cl = set(range(int(x['cited'][0]), int(x['cited'][1] or x['cited'][0]) + 1))
            cit = {id(y) for y in tgt if y['_sls'] & cl}
        evf = int(eval_eligible(x['src'], tier)) if TIERS[tier]['col'] == 'pos' and tier != 'synthetic' else None
        for y in tgt: add_pos(y, cls, tier, src, 'J2_cited' if id(y) in cit else 'J2', eval_=evf)
        if fr is not None: add_pos(fr, cls, tier, src, 'J2_fnentry', eval_=evf)
        if not tgt and fr is None: lost[(cls, tier, 'function')] += 1
    # ---------- J3 tool_slither (file level)
    dets = set(meta['slither'])
    for d_ in sorted(dets):
        if d_ not in CONFIG['slither']: continue
        cls, tier = CONFIG['slither'][d_]
        if d_ == 'reentrancy-no-eth' and 'reentrancy-eth' in dets: continue
        evid_content.add(cls)
        hit = [x for x in R if x['anchor_class'] == cls and not_template(x)]
        for x in hit: add_pos(x, cls, tier, 'slither:' + d_, 'J3')
        if not hit: lost[(cls, tier, 'file_no_anchor')] += 1
    # ---------- AccessControl candidates (D256): raw BCCC line -> staged line by text (F12)
    if meta['acc']:
        raw_cache = {}
        for sig, loc, tid, lns, path in meta['acc']:
            key = sig
            if sig == 'ACC_DRAIN' and loc == 'snippet' and set([tid] if isinstance(tid, str) else (tid or [])) & {'T06', 'T13'}:
                key = 'ACC_DRAIN_snippet_T06_T13'
            w = CONFIG['ac_weights'].get(key, CONFIG['ac_weights'].get(sig, 0.5))
            if path not in raw_cache:
                try:
                    raw_cache[path] = open(D + '/SourceCodesCleaned1/' + path, 'rb').read().decode('utf-8', 'ignore').replace('\r\n', '\n').replace('\r', '\n').split('\n')
                except OSError:
                    raw_cache[path] = None
            rl = raw_cache[path]
            evid_content.add('AccessControl')
            for ln in lns:
                tgt_line = None
                if rl is not None and 0 < ln <= len(rl):
                    t0 = re.sub(r'\s+', '', rl[ln - 1])
                    if t0:
                        cands = [i + 1 for i, s in enumerate(lines) if re.sub(r'\s+', '', s) == t0]
                        if cands: tgt_line = min(cands, key=lambda i: (abs(i - ln), i))
                if tgt_line is None: rep['ac_candidate_line_unmapped'] += 1; continue
                e = enclosing(tgt_line)
                if e: evid_fn['AccessControl'].add((e[1], e[2])); posfn_any.add((e[1], e[2]))
                hit = [x for x in R if x['anchor_class'] == 'AccessControl' and tgt_line in x['_sls']]
                for x in hit: add_pos(x, 'AccessControl', 'ac_candidate', 'acc:' + key, 'J1', w=w)
                if not hit:
                    fr = fe_row_of(e[1], e[2]) if e else None
                    if fr is not None: add_pos(fr, 'AccessControl', 'ac_candidate', 'acc:' + key, 'J1_fn_fallback', w=w)
                    else: lost[('AccessControl', 'ac_candidate', 'line')] += 1
    # ---------- J4 definition / rule fires on the row's own function
    fires = defs.compute(sha, text) if defs is not None else {}
    if '_timeout' in fires or '_error' in fires: rep['def_' + ('timeout' if '_timeout' in fires else 'error')] += 1
    d237 = any(mk in (meta['fix_type'] or '') for mk in CONFIG['d237_fix_markers'])
    for sig, lns in sorted(fires.items()):
        if sig not in CONFIG['def_rules']: continue
        cls, tier, w = CONFIG['def_rules'][sig]
        if d237 and tier == 'definition': tier, w = 'def_weak', CONFIG['def_on_d237_edit']
        for L in lns:
            tid = template_of(L)
            tier_l, w_l = tier, w
            if tid is not None:
                if tid in CONFIG['d228_synth_templates'] and sig in CONFIG['d228_synth_templates'][tid] and tier == 'definition':
                    tier_l, w_l = 'synthetic', tier_w('synthetic', cls)
                else:
                    rep['def_fire_in_template_skipped'] += 1; continue
            evid_content.add(cls)
            e = enclosing(L)
            if e:
                evid_fn[cls].add((e[1], e[2]))
                if TIERS[tier_l]['col'] == 'pos': posfn_any.add((e[1], e[2]))
                tgt = rows_in(e[1], e[2], cls); fr = fe_row_of(e[1], e[2])
                for x in tgt: add_pos(x, cls, tier_l, sig, 'J4', w=w_l)
                if fr is not None: add_pos(fr, cls, tier_l, sig, 'J4_fnentry', w=w_l)
            else:
                for x in R:
                    if x['anchor_class'] == cls and L in x['_sls']: add_pos(x, cls, tier_l, sig, 'J4_line', w=w_l)
    # ---------- parse-only IntegerOU (untyped AST) weight cap
    if ast_mode == 'parse_only':
        for x in R:
            p = x['pos'].get('IntegerOU')
            if p and not TIERS[p['tier']]['eval']: p['w'] = min(p['w'], CONFIG['parse_only_integerou_w']); p['parse_only_capped'] = 1
    # ---------- D275 LIFT rule (flag IntegerOU,NEG)
    lift = meta.get('lift')
    if lift:
        io_only = set(meta.get('cf_classes') or []) == {'IntegerOU'}
        rep['lift_contents_' + ('integerou_only' if io_only else 'mixed')] += 1
        for x in R:
            if io_only:
                for col in ('pos', 'weak'):
                    if x[col].pop('IntegerOU', None) is not None: rep['lift_integerou_only_label_removed|' + col] += 1
                x['prov'].pop('IntegerOU', None)
            else:
                p = x['pos'].get('IntegerOU')
                if p:
                    p['w'] = min(p['w'], CONFIG['parse_only_integerou_w']); p['eval'] = 0; p['lift_untyped'] = 1
                    rep['lift_mixed_integerou_untyped'] += 1
    # ---------- negatives (N1-N6, F1, F13, N4) - row-local part; F4 (sequence positive anywhere) is applied in finalize
    kind = meta['kind']; audited = meta['audited']; syn = meta['synth'] is not None
    has_safemath = bool(defs is not None and defs.AL._SAFEMATH_FILE_RE.search(text))
    safe_by_fn = {}
    NEG = CONFIG['neg']
    flev = file_level_evid(meta) if audited else set()
    for x in R:
        if x['template_id'] is not None or syn or lift: continue   # F13 templates / synthetic / D275 LIFT (NEG flag): never negative
        fk = (x['fn'][1], x['fn'][2]) if x['fn'] else None
        in_pos_fn = fk is not None and fk in posfn_any
        for c in CL10:
            if x['anchor_class'] == c or c in x['pos'] or c in x['weak'] or (c == 'TOD' and x['tod_slippage'] > 0): continue
            if x['pos'] or in_pos_fn: continue       # N4: rows inside c'-positive units are not negatives for c
            reason = None; w = 0.0; ev = 0
            kn = [s for s in known_neg.get(c, []) if x['anchor_line'] >= s[0] and x['anchor_line'] <= s[1]]
            if kn and c not in evid_content:
                reason, w = 'N5_known', NEG['known_w']; ev = NEG['known_eval'] if any(s[2] for s in kn) else 0
            elif kind == 'neg' and c not in evid_content:
                reason = 'N2_nonvuln'; w = NEG['nonvuln_w_high'] if c in NEG['high_risk'] else NEG['nonvuln_w_low']
            elif audited and fk is not None and fk not in cited_fns and fk not in evid_fn[c] and c not in flev:
                reason, w = 'F1_audited_uncited', NEG['audited_uncited_w']
            if reason is None: continue
            if reason != 'N5_known' and fk is not None:
                if fk not in safe_by_fn:
                    src_ = '\n'.join(lines[fk[0] - 1:fk[1]])
                    safe_by_fn[fk] = defs.safe_classes(src_, x['fn'][0], has_safemath) if defs is not None else set()
                if c in safe_by_fn[fk]:
                    reason, w = reason + '+safe_anchor', max(w, NEG['safe_anchor_w'])
            x['neg'][c] = dict(w=round(w, 4), eval=int(ev), reason=reason)
    for k_, v in lost.items(): rep['lost:%s|%s|%s' % k_] += v
    # ---------- sealed / leak flags (content level) + per-content facts
    nsha = hashlib.sha1(re.sub(r'\s+', '', strip_comments(text)).encode()).hexdigest()
    fh = []
    for nm, a, b in spans:
        body = '\n'.join(lines[a - 1:b]); nb = re.sub(r'\s+', '', strip_comments(body))
        fh.append((hashlib.sha1(nb.encode()).hexdigest()[:16], len(nb)))
    sfiles, spos, sneg = sealed
    seal = dict(file=int(nsha in sfiles), fn_pos=sorted({h for h, n in fh if h in spos and n >= 60}), fn_neg=sorted({h for h, n in fh if h in sneg and n >= 60}))
    for x in R:
        x.pop('_sls', None)
        for col in ('pos', 'weak'):
            for c, v in x[col].items(): rep['%s|%s|%s' % (col, c, v['tier'])] += 1
        for c, v in x['neg'].items(): rep['neg|%s|%s' % (c, v['reason'])] += 1
        x['prov'] = {c: sorted(v) for c, v in x['prov'].items()}
        x['content'] = dict(kind=kind, src_kind=meta['src_kind'], family=meta['family'], audited=int(audited),
                            synth=meta['synth'], leak=meta['leak'], sealed=seal, fix_type=meta['fix_type'] or '')
    return R


def file_level_evid(meta):
    """classes with file/contract-level (weak or primary) evidence on an audited content: such a content gives no c negatives."""
    s = set()
    for ds, raw, ctype, pol, tier, unit, fnm, ls, le, sub in meta['labels']:
        if pol == 1 and unit not in ('line', 'function'):
            cls, _ = map_raw(ds, raw, ctype)
            if cls: s.add(cls)
    for d_ in meta['slither']:
        if d_ in CONFIG['slither']: s.add(CONFIG['slither'][d_][0])
    return s


TEMPLATES = {}


def load_templates():
    cat = json.load(open(BA + '/template_catalogue.json'))
    for tid, v in cat.items():
        for h in v['member_hashes']: TEMPLATES[h] = tid
    return cat


# ------------------------------------------------------------------------------------------------------------- input adapters
def read_csv_rows(fobj):
    rows = C.defaultdict(list); order = []
    keep = ('file_name', 'indices', 'anchor_vuln_type', 'anchor_line', 'anchor_pattern_id', 'anchor_tier', 'slice_lines', 'slice_method',
            'tokenization_source')
    for r in csv.DictReader(fobj):
        fn = r['file_name']
        if fn not in rows: order.append(fn)
        rows[fn].append({k: r.get(k, '') for k in keep})
    return rows, order


def verify_done(cdir):
    """RT10 (1): DONE must hold exactly 3 md5 lines + V9_EDIT_MAP line, and every listed output must match (resolved by basename, RT9)."""
    p = os.path.join(cdir, 'DONE')
    if not os.path.isfile(p): return False, 'no_DONE'
    txt = open(p).read().split('\n')
    sums = [l.split('  ', 1) for l in txt if re.match(r'^[0-9a-f]{32}  ', l)]
    if len(sums) != 3 or not any(l.startswith('V9_EDIT_MAP_md5=') for l in txt): return False, 'DONE_format'
    need = {'integrated_dataset_SLICED.csv.gz': 'run/slices/integrated_dataset_SLICED.csv.gz', 'hints.tar.gz': 'run/hints.tar.gz',
            'slice_text.tar.gz': 'run/slice_text.tar.gz'}
    if {os.path.basename(q.strip()) for _, q in sums} != set(need): return False, 'DONE_files'
    for h, q in sums:
        f = os.path.join(cdir, need[os.path.basename(q.strip())])
        if not os.path.isfile(f) or md5f(f) != h: return False, 'md5_mismatch:' + os.path.basename(f)
    em = [l.split('V9_EDIT_MAP_md5=', 1)[1].split()[0] for l in txt if l.startswith('V9_EDIT_MAP_md5=')][0]
    return True, em


def iter_sample_run(run_dir, src_dir):
    rows, order = read_csv_rows(open(run_dir + '/slices/integrated_dataset_SLICED.csv', newline=''))
    st = run_dir + '/hints/_slice_text'
    for fn in sorted(order):
        text = open(os.path.join(src_dir, fn), 'rb').read().decode('utf-8', 'surrogateescape')
        hp = os.path.join(run_dir, 'hints', fn + '.json')
        hints = json.load(open(hp)) if os.path.exists(hp) else {}
        h = hashlib.sha1(blank_comments_keep_bytes(text).encode('utf-8', 'surrogateescape')).hexdigest()
        rp = os.path.join(st, h + '.json')
        recs = json.load(open(rp))['slices'] if os.path.exists(rp) else None
        if recs:
            for x in recs: x.pop('text', None)
        yield fn, rows[fn], hints, recs, text


def iter_out_chunk(cdir, shard):
    """one verified DONE chunk: CSV.gz + hints.tar.gz + slice_text.tar.gz (out/, read only) + staged text from the shard (read only)."""
    with gzip.open(cdir + '/run/slices/integrated_dataset_SLICED.csv.gz', 'rt', newline='') as f:
        rows, order = read_csv_rows(f)
    want = set(order); hints = {}
    with tarfile.open(cdir + '/run/hints.tar.gz', 'r:gz') as tf:
        for m in tf:
            b = os.path.basename(m.name)
            if m.isfile() and b.endswith('.sol.json') and b[:-5] in want: hints[b[:-5]] = json.load(tf.extractfile(m))
    texts = {}
    with tarfile.open(shard, 'r:xz') as tf:
        for m in tf:
            b = os.path.basename(m.name)
            if m.isfile() and b in want: texts[b] = tf.extractfile(m).read().decode('utf-8', 'surrogateescape')
    keys = {hashlib.sha1(blank_comments_keep_bytes(t).encode('utf-8', 'surrogateescape')).hexdigest(): fn for fn, t in texts.items()}
    recs = {}
    with tarfile.open(cdir + '/run/slice_text.tar.gz', 'r:gz') as tf:
        for m in tf:
            b = os.path.basename(m.name)
            if m.isfile() and b.endswith('.json') and b[:-5] in keys:
                j = json.load(tf.extractfile(m))
                for x in j['slices']: x.pop('text', None)
                recs[keys[b[:-5]]] = j['slices']
    for fn in sorted(order):
        if fn not in texts: continue
        yield fn, rows[fn], hints.get(fn, {}), recs.get(fn), texts[fn]


# ------------------------------------------------------------------------------------------------------------- stage: label
def stage_label(a):
    t0 = time.time()
    W = a.work; os.makedirs(W + '/labelled', exist_ok=True)
    logf = open(W + '/label.log', 'a')
    def log(s):
        s = '%s %s' % (time.strftime('%H:%M:%S'), s); print(s, flush=True); logf.write(s + '\n'); logf.flush()
    units = []                                                             # (tag, iterator factory, file names)
    if a.run_dir:
        names = sorted(read_csv_rows(open(a.run_dir + '/slices/integrated_dataset_SLICED.csv', newline=''))[1])
        units.append((a.tag or os.path.basename(a.run_dir.rstrip('/')), lambda: iter_sample_run(a.run_dir, a.src_dir), names, None))
    if a.out_root:
        if a.final:
            if not os.path.exists(a.out_root + '/ALL_DONE'): raise SystemExit('RT10: ALL_DONE missing - run not finished')
            rj = W + '/account_v9.json'
            rc = subprocess.call(['nice', '-n', '19', sys.executable, '-I', V9 + '/redteam_runtime/scripts/account_v9.py', a.chunks, a.out_root, rj])
            log('account_v9 exit %d' % rc)
            if rc != 0: raise SystemExit('RT10: account_v9.py exit %d (must be 0) - not labelling' % rc)
        ch = json.load(open(a.chunks))
        ids = sorted(int(k) for k in ch['chunks']) if not a.chunk_ids else [int(x) for x in a.chunk_ids.split(',')]
        for k in ids:
            cdir = '%s/chunk_%03d' % (a.out_root, k)
            ok, why = verify_done(cdir)
            if ok and a.edit_map and why != md5f(a.edit_map):
                ok, why = False, 'edit map md5 %s != DONE V9_EDIT_MAP_md5 %s (pass the edit map the run used)' % (md5f(a.edit_map)[:8], why[:8])
            if not ok:
                log('chunk %d skipped: %s' % (k, why))
                if a.final: raise SystemExit('RT10: chunk %d not verified (%s)' % (k, why))
                continue
            names = ['u9_%s.sol' % s[:24] for s in ch['chunks'][str(k)]]
            units.append(('chunk_%03d' % k, (lambda cdir=cdir, k=k: iter_out_chunk(cdir, '%s/shard_%03d.tar.xz' % (a.shards, k))), names, k))
    if not units: raise SystemExit('nothing to label')
    n2s = name_to_sha_map([a.chunks] if a.chunks else [])
    allnames = [n for u in units for n in u[2]]
    miss = [n for n in allnames if n not in n2s]
    if miss: log('WARN %d file names without a content sha (skipped), e.g. %s' % (len(miss), miss[:3]))
    ovl = a.compile_fix_overlay if a.compile_fix_overlay is not None else [p for p in (U + '/COMPILE_FIX_D274_overlay.jsonl',) if os.path.exists(p)]
    if a.no_overlay: ovl = []
    meta = load_meta({n2s[n] for n in allnames if n in n2s}, log, [U + '/COMPILE_FIX.jsonl'] + list(ovl))
    load_templates()
    sealed = load_sealed()
    edit_files = set()
    if a.edit_map and os.path.exists(a.edit_map):
        edit_files = set(json.load(open(a.edit_map)))                      # read only
    defs = Defs(a.defs_cache or (W + '/defs_cache.jsonl.gz'), a.tmp or (W + '/_tmp'))
    log('start: %d units, rss %d MB' % (len(units), rss_mb()))
    for tag, it, names, k in units:
        outp = W + '/labelled/part_%s.jsonl.gz' % tag
        if os.path.exists(outp) and not a.force: log('%s exists, skip (use --force)' % tag); continue
        rep = C.Counter(); nrow = 0
        nf = 0
        wf = open(outp + '.tmp', 'wb'); gz = gzip.GzipFile(fileobj=wf, mode='wb', mtime=0, compresslevel=6)
        for fn, rows_csv, hints, recs, text in it():
            sha = n2s.get(fn)
            if sha is None: rep['file_no_sha'] += 1; continue
            m = meta[sha]
            if m['leak'] in ('MUST', 'SHOULD', 'SEALED'):
                rep['drop_leak_content_' + m['leak']] += 1; rep['drop_leak_rows'] += len(rows_csv); continue
            tf0 = time.time()
            res = label_file(fn, sha, m, rows_csv, hints, recs, text, defs, sealed, rep, edit_files)
            if time.time() - tf0 > 10: log('%s slow file %s: %d rows, %.0fs' % (tag, fn, len(res), time.time() - tf0))
            for x in res:
                x['chunk'] = k; gz.write((json.dumps(x, sort_keys=True, separators=(',', ':')) + '\n').encode())
            nrow += len(res); nf += 1; rep['files'] += 1; rep['rows'] += len(res)
            if nf % 500 == 0:
                log('%s files %d rows %d rss %d MB' % (tag, nf, nrow, rss_mb())); defs.flush()
        gz.close(); wf.close(); os.replace(outp + '.tmp', outp)
        defs.flush()
        rep['rss_mb_end'] = rss_mb()
        json.dump(dict(sorted(rep.items())), open(W + '/labelled/report_%s.json' % tag, 'w'), indent=1, sort_keys=True)
        log('%s done: files %d rows %d (%.0fs) rss %d MB' % (tag, rep['files'], rep['rows'], time.time() - t0, rss_mb()))


# ------------------------------------------------------------------------------------------------------------- stage: finalize
def _pack(d):
    v = 0
    for c, e in d.items():
        i = CI[c]; v |= ((TIER_IDX[e['tier']] << 7) | min(127, int(round(e['w'] * 100)))) << (12 * i)
    return v


def _better(a, b):
    """packed 12-bit (tier idx, w) - lower tier idx wins, then higher weight."""
    if a == 0: return b
    if b == 0: return a
    ta, tb = a >> 7, b >> 7
    if ta != tb: return a if ta < tb else b
    return a if (a & 127) >= (b & 127) else b


def _merge(x, y):
    if x == 0: return y
    if y == 0: return x
    v = 0
    for i in range(10):
        v |= _better((x >> (12 * i)) & 4095, (y >> (12 * i)) & 4095) << (12 * i)
    return v


def stage_finalize(a):
    W = a.work; os.makedirs(W + '/final', exist_ok=True)
    parts = sorted(p for p in os.listdir(W + '/labelled') if p.startswith('part_') and p.endswith('.jsonl.gz'))
    SP, SW, slip = {}, {}, set()                                           # seq -> packed best positive / weak per class
    nrows = 0
    for p in parts:
        for r in jgz_read(W + '/labelled/' + p):
            s = int(r['seq'], 16); nrows += 1
            if r['pos']: SP[s] = _merge(SP.get(s, 0), _pack(r['pos']))
            if r['weak']: SW[s] = _merge(SW.get(s, 0), _pack(r['weak']))
            if r.get('tod_slippage'): slip.add(s)
    rep = C.Counter(); rep['rows'] = nrows; rep['rss_mb_after_seq_maps'] = rss_mb()
    inv = {v: k for k, v in TIER_IDX.items()}
    for p in parts:
        fp = W + '/final/' + p; wf = open(fp + '.tmp', 'wb'); gz = gzip.GzipFile(fileobj=wf, mode='wb', mtime=0, compresslevel=6)
        for r in jgz_read(W + '/labelled/' + p):
            s = int(r['seq'], 16); bp = SP.get(s, 0); bw = SW.get(s, 0)
            for c in CL10:
                i = CI[c]; e = (bp >> (12 * i)) & 4095
                if e:
                    t = inv[e >> 7]; w = (e & 127) / 100.0; cur = r['pos'].get(c)
                    if cur is None or TIER_IDX[t] < TIER_IDX[cur['tier']]:
                        r['pos'][c] = dict(tier=t, w=w, eval=0, join='J5_dup', src='seq_dup' + ('' if cur is None else ':upgraded_from_' + cur['tier']))
                        rep['J5_pos_from_dup|%s|%s' % (c, t)] += 1
                e = (bw >> (12 * i)) & 4095
                if e and c not in r['weak'] and c not in r['pos']:
                    t = inv[e >> 7]; r['weak'][c] = dict(tier=t, w=(e & 127) / 100.0, eval=0, join='J5_dup', src='seq_dup')
                    rep['J5_weak_from_dup|%s|%s' % (c, t)] += 1
                if c in r['neg']:
                    if ((bp | bw) >> (12 * i)) & 4095 or (c == 'TOD' and s in slip) or c in r['pos'] or c in r['weak']:
                        rep['F4_neg_removed|%s|%s' % (c, r['neg'][c]['reason'])] += 1; del r['neg'][c]
            for col in ('pos', 'weak'):
                for c, v in r[col].items(): rep['final_%s|%s|%s' % (col, c, v['tier'])] += 1
            for c, v in r['neg'].items(): rep['final_neg|%s|%s' % (c, v['reason'])] += 1
            gz.write((json.dumps(r, sort_keys=True, separators=(',', ':')) + '\n').encode())
        gz.close(); wf.close(); os.replace(fp + '.tmp', fp)
    reps = {}
    for p in sorted(os.listdir(W + '/labelled')):
        if p.startswith('report_'): reps[p[7:-5]] = json.load(open(W + '/labelled/' + p))
    agg = C.Counter()
    for v in reps.values(): agg.update({k: x for k, x in v.items() if isinstance(x, int) and not k.startswith('rss')})
    json.dump({'version': VERSION, 'config': CONFIG, 'tier_order': TIER_LIST, 'label_stage': dict(sorted(agg.items())),
               'finalize': dict(sorted(rep.items())), 'distinct_seqs_pos': len(SP), 'distinct_seqs_weak': len(SW),
               'inputs_md5': inputs_md5(), 'script_md5': md5f(os.path.abspath(__file__))}, open(W + '/LABEL_REPORT.json', 'w'), indent=1, sort_keys=True)
    print('finalize done: rows %d, rss %d MB' % (nrows, rss_mb()))


def inputs_md5():
    ps = [RL + '/class_map_v9_proposal.py', V9 + '/label_rules_v9.py', BA + '/m4_sig.py', BA + '/m1_mine.py', V9 + '/strict_rules_d229.py',
          TREE + '/anchor_labeling.py', BA + '/template_catalogue.json', BA + '/accesscontrol_candidates.jsonl', U + '/MANIFEST.jsonl.gz',
          U + '/SELECTION_D208.jsonl.gz', U + '/COMPILE_FIX.jsonl', RL + '/LEAK_EXCLUDE_sealed_classified.tsv', RL + '/sealed_files.jsonl',
          RL + '/sealed_fns.jsonl', U + '/LEAK_EXCLUDED_D264.jsonl', U + '/SEALED_EXCLUDED.jsonl'] + \
         [p for p in (U + '/COMPILE_FIX_D274_overlay.jsonl',) if os.path.exists(p)] + \
         [U + '/sources/%s/manifest.jsonl.gz' % s for s in ('contest_findings', 'dappscan_swc', 'v8_gold', 'synthetic_inject', 'consensus_tier', 'slither_audited')]
    return {os.path.relpath(p, E): md5f(p, 8) for p in ps}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    l = sub.add_parser('label')
    l.add_argument('--work', required=True)
    l.add_argument('--run-dir'); l.add_argument('--src-dir'); l.add_argument('--tag')
    l.add_argument('--out-root'); l.add_argument('--shards', default=U + '/shards_d274'); l.add_argument('--chunks', default=U + '/chunks_d264.json')
    l.add_argument('--chunk-ids', help='comma list (default: all chunks with a verified DONE)')
    l.add_argument('--final', action='store_true', help='RT10: require ALL_DONE + account_v9.py exit 0 + every chunk verified')
    l.add_argument('--edit-map', default=U + '/EDIT_MAP_D274.json', help='read only: files with edits (D254 rule); its md5 must equal DONE V9_EDIT_MAP_md5')
    l.add_argument('--compile-fix-overlay', action='append', help='COMPILE_FIX overlay(s) after COMPILE_FIX.jsonl (default: COMPILE_FIX_D274_overlay.jsonl if present)')
    l.add_argument('--no-overlay', action='store_true', help='sample runs sliced before D274 (e.g. c4)')
    l.add_argument('--defs-cache', help='definition cache file (default <work>/defs_cache.jsonl.gz); give each parallel process its own')
    l.add_argument('--tmp'); l.add_argument('--force', action='store_true')
    f = sub.add_parser('finalize'); f.add_argument('--work', required=True)
    a = ap.parse_args()
    if a.cmd == 'label':
        if bool(a.run_dir) != bool(a.src_dir): ap.error('--run-dir needs --src-dir')
        stage_label(a)
    else:
        stage_finalize(a)


if __name__ == '__main__':
    main()
