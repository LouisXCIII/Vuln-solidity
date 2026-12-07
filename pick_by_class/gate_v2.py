"""Evidence gates v2 = v1 + checks motivated by a pilot review of v1 survivors (2026-12-06; CallToUnknown 4/10 plausible,
DoSGas 2/12, AccessControl 3/10). Deterministic, no LLM; gates only reject or re-route, never create a positive.
  claim-function match  the finding names functions in backticks but not the selected one -> wrong function resolved
  CallToUnknown         claim must describe an arbitrary/untrusted call AND the body calls a target or data that comes
                        from the caller (parameter, msg.data) via call/delegatecall/functionCall
  DoSGas                privileged functions and loops bounded by a caller-supplied array or a literal are rejected
                        (self-inflicted or bounded); kept: loops over storage collections, while-loops
  AccessControl         a function that already has an access check is rejected unless the claim says the check is
                        wrong/bypassable (T1 tiers only); tx.origin claims need tx.origin inside a require/if
  DAppSCAN              its SWC ids for AccessControl/DoSGas/UncheckedCall/CallToUnknown must pass the same gates
Usage: python3 -I pick_by_class/gate_v2.py [pick_by_class/out/picks_v1.jsonl.gz]
Output: out/picks_v1_gated2.jsonl.gz (nothing deleted; status 'gate_fail' + gate_reason), out/gate_v2_stats.json"""
import os, sys, re, json, gzip, collections
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import build_pick_v1 as BP
import gate_v1 as G1

def claims():
    B = BP.B; out = {}
    p = B + 'audit_findings_all.json'
    if os.path.exists(p):
        for x in json.load(open(p)): out['%s:%s' % (x['contest'], x.get('finding_src'))] = x.get('title') or ''
    p = B + 'u1/pairs_v3/pair_contract_v3.jsonl.gz'
    if os.path.exists(p):
        for l in gzip.open(p, 'rt'):
            if '"split": "train"' not in l: continue
            r = json.loads(l)
            if r.get('split') == 'train': out[r['file_pair_id']] = r.get('issue_title') or ''
    p = B + 'u1/dhl_readme_titles.json'
    if os.path.exists(p): out.update(json.load(open(p)))
    return out

ARB = re.compile(r'arbitrary (?:external |low[- ]level )?(?:call|calldata|execution|code|contract call)|arbitrary (?:target|address)|untrusted (?:callee|call|target|contract)|'
                 r'(?:user|attacker|caller)[- ](?:supplied|controlled|provided) (?:call|calldata|data|target|address)|delegatecall to (?:untrusted|arbitrary|user)|'
                 r'unverified external call|arbitrary .{0,20}(?:call|execute)', re.I)
PRIV = re.compile(r'\bonly[A-Z]\w*|\bonly(?:owner|admin|governance|role|operator|keeper|manager|authorized)\b|\bauth\b|\brequiresAuth\b|\bwhenNotPaused\b(?!)', re.I)
ACCHECK = re.compile(r'require\s*\(\s*(?:msg\.sender|_msgSender\(\))\s*==|if\s*\(\s*(?:msg\.sender|_msgSender\(\))\s*!=|_checkOwner\s*\(|_checkRole\s*\(|hasRole\s*\(|isOwner\s*\(|_onlyOwner\s*\(|\bauthorized\[', re.I)
FORBYPASS = re.compile(r'incorrect|wrong|bypass|insufficient|improper|flawed|can be circumvented|spoof', re.I)

def fn_like_names(title):
    toks = []
    for g in re.findall(r'`([^`]+)`', title or ''):
        toks += re.findall(r'[A-Za-z_$][\w$]*', g)
    return {t for t in toks if t[0].islower() or t[0] == '_'} - {'msg', 'sender', 'block', 'timestamp', 'tx', 'origin', 'address', 'uint256',
                                                                   'bool', 'bytes', 'true', 'false', 'this', 'value', 'call', 'delegatecall',
                                                                   'transfer', 'transferFrom', 'approve', 'safeTransfer', 'safeTransferFrom'}

def loop_bounds(body):
    out = []
    for m in re.finditer(r'\bfor\s*\(([^;]*);([^;]*);', body):
        cond = m.group(2); out.append(('for', cond))
    for m in re.finditer(r'\bwhile\s*\(([^)]*)\)', body): out.append(('while', m.group(1)))
    if re.search(r'\bdo\s*\{', body): out.append(('do', ''))
    return out

def gate2(r, cl):
    keep, nc, why = G1.gate(r)
    if not keep: return keep, nc, why
    c = nc; head, body = G1.split(r['code']); ps = G1.params(head); title = cl.get(r['ref'], '') if r['source'] in ('pairs_v3', 'defihacklabs') or r['source'].startswith('audit') else ''
    names = fn_like_names(title)
    if names and r['func'] not in names and r['source'] != 'defihacklabs':
        return False, c, 'finding names %s, not %s' % (sorted(names)[:3], r['func'])
    if c == 'CallToUnknown':
        if r['source'] not in ('dappscan', 'cve', 'cgt') and not ARB.search(title): return False, c, 'claim is not an arbitrary/untrusted call'
        tainted = [n for n in ps] + ['msg.data']
        pat = r'(?:\b(?:%s)\b[^;]*?\.\s*(?:call|delegatecall|staticcall)\s*[({]|\.\s*(?:call|delegatecall|staticcall)\s*(?:\{[^}]*\})?\s*\([^;]*\b(?:%s)\b|functionCall\w*\s*\([^;]*\b(?:%s)\b)' % (
            '|'.join(map(re.escape, tainted)), '|'.join(map(re.escape, tainted)), '|'.join(map(re.escape, tainted)))
        if not re.search(pat, body): return False, c, 'no call whose target/data is caller-supplied'
        return True, c, ''
    if c == 'DoSGas':
        if PRIV.search(head) or ACCHECK.search(body[:400]): return False, c, 'privileged function'
        lb = loop_bounds(body)
        good = False
        for kind, cond in lb:
            if kind != 'for': good = True; continue
            ids = re.findall(r'[A-Za-z_$][\w$.]*', cond)
            bounds = [i for i in ids if not re.match(r'^(?:i|j|k|idx|index|_i|ii)$', i)]
            if not bounds: continue
            base = bounds[-1].split('.')[0]
            if base in ps: continue                                # caller-supplied array/count: self-inflicted
            good = True
        if not good: return False, c, 'loops bounded by caller input or constants only'
        return True, c, ''
    if c == 'AccessControl':
        if re.search(r'tx\.origin', title, re.I) or 'SWC-115' in (r.get('swc') or ''):
            return (True, c, '') if re.search(r'(?:require|if)\s*\([^;{]*tx\.origin', body) else (False, c, 'tx.origin not used for authorization')
        if PRIV.search(head) or ACCHECK.search(body):
            if r['tier'].startswith('T1') and FORBYPASS.search(title): return True, c, 'check present but claim says it is wrong'
            return False, c, 'function already has an access check'
        return True, c, ''
    return True, c, ''

def main():
    src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, 'out', 'picks_v1.jsonl.gz')
    out = os.path.join(os.path.dirname(src), 'picks_v1_gated2.jsonl.gz'); cl = claims()
    per = collections.defaultdict(collections.Counter); why = collections.defaultdict(collections.Counter); src_ok = collections.defaultdict(collections.Counter)
    with gzip.open(out, 'wt') as fo:
        for line in gzip.open(src, 'rt'):
            r = json.loads(line)
            if r['label'] == 1 and r['cls'] in BP.CL10:
                keep, nc, w = gate2(r, cl)
                if nc != r['cls']: r['cls_orig'] = r['cls']; r['cls'] = nc
                if not keep:
                    r['status_before_gate'] = r['status']; r['status'] = 'gate_fail'; r['gate_reason'] = w
                    why[r['cls']][re.sub(r"\[.*?\]|, not \w+", '', w)] += 1
                per[r['cls']][r['status']] += 1
                if r['status'] == 'safe': src_ok[r['cls']][r['source']] += 1
            fo.write(json.dumps(r, ensure_ascii=False) + '\n')
    res = dict(per_class={c: dict(v) for c, v in sorted(per.items())}, safe_by_source={c: dict(v) for c, v in sorted(src_ok.items())},
               fail_reasons={c: dict(v.most_common(6)) for c, v in sorted(why.items())})
    json.dump(res, open(os.path.join(os.path.dirname(src), 'gate_v2_stats.json'), 'w'), indent=1, ensure_ascii=False)
    for c in sorted(per): print('%-13s safe %4d  check %4d  gate_fail %4d   safe by source %s' % (c, per[c]['safe'], per[c]['check'], per[c]['gate_fail'], dict(src_ok[c])))

if __name__ == '__main__':
    main()
