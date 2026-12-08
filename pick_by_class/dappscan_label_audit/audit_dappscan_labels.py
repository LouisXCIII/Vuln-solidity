"""Automatic (non-human) consistency audit of DAppSCAN-source SWC labels. Reads repo/DAppSCAN-source/SWCsource/**/*.json and the labelled .sol files.
Checks per label: (1) file exists; (2) line range inside the file; (3) the named function is defined inside / overlaps the range; (4) a class-relevant
syntax cue occurs in the labelled lines (plausibility proxy, NOT correctness); (5) guard present that usually makes the finding moot (nonReentrant,
onlyOwner/onlyRole, require(success)). Output: SUMMARY.json + labels_flat.tsv. No label is changed."""
import os, re, json, glob, collections, hashlib
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset/external_benchmarks/dappscan/repo'; H = os.path.dirname(os.path.abspath(__file__))
CL = {'101': 'IntegerOU', '104': 'UnusedReturn/UncheckedCall', '107': 'Reentrancy', '114': 'TOD', '116': 'Timestamp', '120': 'Timestamp(random)', '128': 'DoSGas',
      '113': 'DoS', '105': 'AccessControl', '106': 'AccessControl', '115': 'AccessControl(tx.origin)', '112': 'CallToUnknown', '100': 'AccessControl(visibility)',
      '102': 'style:compiler', '103': 'style:pragma', '135': 'style:no-effect', '108': 'style:state-visibility', '111': 'style:deprecated', '119': 'style:shadowing',
      '123': 'style:requirement', '110': 'style:assert', '131': 'style:unused-var', '118': 'style:constructor-name', '129': 'style:typo', '136': 'style:unencrypted'}
CUE = {'101': r'[+\-*]=?|\+\+|--', '104': r'\.(call|send|delegatecall|transfer|transferFrom|approve)\s*[({]', '107': r'\.(call|send|transfer)\b|\.call\s*\{|\.call\.value|safeTransfer|transferFrom',
       '114': r'approve|price|rate|reward|transfer|msg\.value|amountOut|slippage', '116': r'block\.(timestamp|number)|\bnow\b', '120': r'block\.|blockhash|keccak256|random',
       '128': r'\bfor\b|\bwhile\b|\.length', '113': r'\.(transfer|send|call)\b|require\(|revert', '105': r'selfdestruct|owner|transfer|mint|withdraw', '106': r'selfdestruct|suicide',
       '115': r'tx\.origin', '112': r'delegatecall|\.call\b|\.call\s*\{'}
GUARD = {'107': r'nonReentrant|ReentrancyGuard|mutex|locked', '104': r'require\s*\(\s*(success|sent|ok)|if\s*\(\s*!\s*(success|sent)|SafeERC20|safeTransfer',
         '105': r'only[A-Z]\w*|require\s*\(\s*msg\.sender\s*==|_checkOwner|hasRole', '106': r'only[A-Z]\w*|require\s*\(\s*msg\.sender\s*==', '101': r'SafeMath|\.add\(|\.sub\(|\.mul\(|unchecked'}
FN = re.compile(r'\bfunction\s+([A-Za-z_$][\w$]*)|\b(constructor|fallback|receive)\s*\(|\bmodifier\s+([A-Za-z_$][\w$]*)')
rows = []; S = collections.Counter(); per = collections.defaultdict(collections.Counter)
jfiles = glob.glob(D + '/DAppSCAN-source/SWCsource/**/*.json', recursive=True)
for jp in jfiles:
    try: j = json.load(open(jp))
    except Exception: S['json_unreadable'] += 1; continue
    fp = os.path.join(D, j.get('filePath', '')); ok = os.path.exists(fp)
    lines = open(fp, encoding='utf-8', errors='ignore').read().split('\n') if ok else []
    pragma = next((re.search(r'pragma\s+solidity\s*([^;]+)', l).group(1).strip() for l in lines if 'pragma solidity' in l), '')
    for sw in j.get('SWCs', []):
        cat = sw.get('category', ''); m = re.match(r'SWC-(\d+)', cat); sid = m.group(1) if m else '?'; cls = CL.get(sid, 'other')
        S['labels'] += 1; per[sid]['n'] += 1
        mm = re.findall(r'\d+', str(sw.get('lineNumber', ''))); a, b = (int(mm[0]), int(mm[-1])) if mm else (None, None)
        if not ok: per[sid]['file_missing'] += 1; continue
        if a is None or a < 1 or b > len(lines) or b < a: per[sid]['bad_range'] += 1; rows.append((sid, cls, j['filePath'], sw.get('function'), a, b, 'bad_range', '', '', pragma)); continue
        txt = '\n'.join(lines[a - 1:b]); ctx = '\n'.join(lines[max(0, a - 40):b])
        fn = (sw.get('function') or '').strip(); fn_ok = ''
        if fn:
            heads = [x for x in FN.finditer(ctx)]; names = {g for h in heads for g in h.groups() if g}
            fn_ok = 'yes' if fn in names or fn in txt else 'no'; per[sid]['fn_match_' + fn_ok] += 1
        else: per[sid]['no_function'] += 1
        cue = 'yes' if sid in CUE and re.search(CUE[sid], txt) else ('n/a' if sid not in CUE else 'no')
        guard = 'yes' if sid in GUARD and re.search(GUARD[sid], ctx) else ('n/a' if sid not in GUARD else 'no')
        per[sid]['cue_' + cue] += 1; per[sid]['guard_' + guard] += 1; per[sid]['span_le3'] += (b - a) <= 2
        rows.append((sid, cls, j['filePath'], fn, a, b, 'ok', cue, guard, pragma))
with open(H + '/labels_flat.tsv', 'w') as fo:
    fo.write('swc\tcl10\tfile\tfunction\tl_start\tl_end\trange\tclass_cue\tguard_present\tpragma\n')
    for r in rows: fo.write('\t'.join('' if x is None else str(x) for x in r) + '\n')
lab_files = {r[2] for r in rows}; projs = {r[2].split('/')[2] for r in rows}
all_sol = glob.glob(D + '/DAppSCAN-source/contracts/**/*.sol', recursive=True)
out = dict(label_files=len(jfiles), labels=S['labels'], labelled_sol_files=len(lab_files), total_sol_files=len(all_sol), projects_with_labels=len(projs),
           projects_total=len(os.listdir(D + '/DAppSCAN-source/contracts')),
           per_swc={k: dict(cl10=CL.get(k, 'other'), **v) for k, v in sorted(per.items(), key=lambda x: -x[1]['n'])},
           pragma_buckets=dict(collections.Counter(('>=0.8' if re.search(r'0\.8', r[9]) else ('<0.8' if r[9] else 'none')) for r in rows)),
           tsv_sha256=hashlib.sha256(open(H + '/labels_flat.tsv', 'rb').read()).hexdigest()[:16])
json.dump(out, open(H + '/SUMMARY.json', 'w'), indent=1); print(json.dumps(out, indent=1))
