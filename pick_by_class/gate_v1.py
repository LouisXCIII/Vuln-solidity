"""Evidence gates (deterministic, no LLM) applied to picks_v1: a positive is kept only if its OWN function body contains the
mechanism its class requires. Gates never create a positive; they only reject impossible or mis-classed ones.
DAppSCAN SWC-104 is re-routed: low-level call/send -> UncheckedCall; ignored ERC20 transfer/transferFrom/approve ->
UnusedReturn; otherwise rejected (the SWC id alone was shown to be loose: 84/87 bodies had no low-level call).
Usage: python3 -I pick_by_class/gate_v1.py [pick_by_class/out/picks_v1.jsonl.gz]
Output: out/picks_v1_gated.jsonl.gz (status 'gate_fail' + reason added; nothing deleted), out/gate_v1_stats.json"""
import os, sys, re, json, gzip, collections
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import build_pick_v1 as BP

def params(head):
    m = re.search(r'\(([^)]*)\)', head)
    out = {}
    for p in (m.group(1).split(',') if m else []):
        t = p.split()
        if len(t) >= 2: out[t[-1]] = t[0]
    return out

LOWCALL = re.compile(r'\.\s*(call|delegatecall|staticcall|send)\s*[({]')
ERC20_STMT = re.compile(r'(?:^|[;{}]\s*)(?!require|assert|return|if|bool)[\w\[\]().]*?\.\s*(transfer|transferFrom|approve)\s*\([^;]*\)\s*;', re.M)
SAFE_ERC20 = re.compile(r'\bsafe(?:Transfer|TransferFrom|Approve|IncreaseAllowance)\b|\bforceApprove\b')
LOOP = re.compile(r'\b(for|while|do)\b')
TIME = re.compile(r'\bblock\s*\.\s*(timestamp|number|difficulty|prevrandao)\b|\bnow\b|\bblockhash\s*\(')
ARITH = re.compile(r'[^=!<>]\s*[-+*]\s*[^=+-]|[-+*]=|\*\*')
DOWNCAST = re.compile(r'\b(?:u?int)(8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248)\s*\(')
EXTCALL = re.compile(r'\b\w+\s*(?:\([^()]*\))?\s*\.\s*\w+\s*(?:\{[^}]*\})?\s*\(')

def split(code):
    b = BP.blank(code); i = b.find('{')
    return (b[:i], b[i + 1:]) if i >= 0 else (b, '')

def unchecked_lowcall(body):
    for m in LOWCALL.finditer(body):
        kind = m.group(1)
        stmt_start = max(body.rfind(';', 0, m.start()), body.rfind('{', 0, m.start()), body.rfind('}', 0, m.start())) + 1
        stmt = body[stmt_start:body.find(';', m.end()) if body.find(';', m.end()) > 0 else len(body)]
        if re.match(r'\s*(require|assert|if|return)\b', stmt): continue
        a = re.match(r'\s*\(?\s*bool\s+(\w+)', stmt) or re.match(r'\s*\(?\s*(\w+)\s*,?[^=]*=', stmt)
        if a:
            v = a.group(1); rest = body[m.end():]
            if re.search(r'(require|assert|if)\s*\([^;]*\b%s\b' % re.escape(v), rest) or re.search(r'\breturn\b[^;]*\b%s\b' % re.escape(v), rest): continue
        return kind
    return None

def gate(r):
    """-> (keep, new_class, reason)"""
    c = r['cls']; head, body = split(r['code']); ps = params(head)
    if c == 'UncheckedCall':
        if unchecked_lowcall(body): return True, c, ''
        if r['source'] == 'dappscan' and ERC20_STMT.search(body) and not SAFE_ERC20.search(body): return True, 'UnusedReturn', 'swc104->UnusedReturn'
        return False, c, 'no unchecked low-level call/send in body'
    if c == 'UnusedReturn':
        if ERC20_STMT.search(body) or unchecked_lowcall(body): return True, c, ''
        if r['source'] in ('pairs_v3', 'audit_sherlock', 'audit_code4rena', 'forge', 'solodit') and EXTCALL.search(body): return True, c, 'ext call (finding-level claim)'
        return False, c, 'no ignored return value in body'
    if c == 'CallToUnknown':
        addr = [n for n, t in ps.items() if t in ('address', 'address[]', 'bytes', 'bytes[]') or 'Call' in t or 'Swap' in t or 'Params' in t or 'Data' in t]
        if re.search(r'\.\s*(call|delegatecall|staticcall)\s*[({]|functionCall\w*\s*\(|functionDelegateCall\s*\(', body): return True, c, ''
        if addr and re.search(r'\b(?:%s)\b[\w.\[\]]*\s*\)?\s*\.\s*\w+\s*[({]' % '|'.join(map(re.escape, addr)), body): return True, c, 'call on caller-supplied address/data'
        return False, c, 'no call whose target/data comes from the caller'
    if c == 'DoSGas':
        return (True, c, '') if LOOP.search(body) else (False, c, 'no loop in body')
    if c == 'Timestamp':
        return (True, c, '') if TIME.search(body) else (False, c, 'no block time/number/hash use')
    if c == 'IntegerOU':
        if r.get('ge08'):
            if re.search(r'\bunchecked\s*\{', body) or DOWNCAST.search(body) or re.search(r'\bassembly\b', body): return True, c, ''
            return False, c, '>=0.8 without unchecked/downcast/assembly (checked arithmetic reverts)'
        return (True, c, '') if (ARITH.search(body) or DOWNCAST.search(body)) else (False, c, 'no arithmetic')
    if c == 'Reentrancy':
        return (True, c, '') if (EXTCALL.search(body) or LOWCALL.search(body)) else (False, c, 'no external call in body')
    if c == 'AccessControl':
        if re.search(r'\b(view|pure)\b', head) : return False, c, 'view/pure'
        return True, c, ''
    return True, c, ''

def main():
    src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, 'out', 'picks_v1.jsonl.gz')
    out = os.path.join(os.path.dirname(src), 'picks_v1_gated.jsonl.gz')
    st = collections.defaultdict(collections.Counter); per = collections.defaultdict(collections.Counter)
    with gzip.open(out, 'wt') as fo:
        for line in gzip.open(src, 'rt'):
            r = json.loads(line)
            if r['label'] == 1 and r['cls'] in BP.CL10:
                keep, nc, why = gate(r)
                if nc != r['cls']: st['rerouted'][r['cls'] + '->' + nc] += 1; r['cls_orig'] = r['cls']; r['cls'] = nc
                if not keep:
                    r['status_before_gate'] = r['status']; r['status'] = 'gate_fail'; r['gate_reason'] = why
                    st['fail_' + r['cls']][r['source']] += 1
                per[r['cls']][r['status']] += 1
            fo.write(json.dumps(r, ensure_ascii=False) + '\n')
    res = dict(per_class={c: dict(v) for c, v in sorted(per.items())}, details={k: dict(v) for k, v in st.items()})
    json.dump(res, open(os.path.join(os.path.dirname(src), 'gate_v1_stats.json'), 'w'), indent=1, ensure_ascii=False)
    print(json.dumps(res, indent=1, ensure_ascii=False))

if __name__ == '__main__':
    main()
