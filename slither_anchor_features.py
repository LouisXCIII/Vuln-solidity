#!/usr/bin/env python3
"""
slither_anchor_features.py
================================================================================
(2026-11-12) Trich DAC TRUNG LIEN HAM bang Slither cho TUNG HAM cua moi file .sol, de
ghep vao slice (anchor nam trong ham nao -> lay dac trung ham do). Bo phan loai hien chi
thay ma cua ham chua anchor; cac lop reentrancy / phan quyen / DoS can thong tin ngoai
ham do (modifier, ham duoc goi, bien trang thai) - xem reports/Phuong an cai tien lop loi yeu.md.

Chay trong venv co Slither, voi `python -I` (file .sol la du lieu la, khong chay ma cua chung):
    <venv>/bin/python -I slither_anchor_features.py --list files.txt --solc-dir <solc_bin> \\
        --out features.jsonl --jobs 8
Moi dong JSONL: {"path", "ok", "solc", "functions": [{"start","end","name","contract","f": {...}}],
                 "det": {check: [dong, ...]}, "error"}

Dac trung moi ham (f):
  pub            public/external
  n_mod          so modifier
  sender_eq      dieu kien (require/if) SO SANH msg.sender ==/!= voi gia tri khac, trong ham, modifier
                 cua no, hoac ham noi bo no goi (bac cau) - kieu kiem tra quyen owner/admin
  sender_idx     dieu kien doc mapping theo khoa msg.sender (vd require(admins[msg.sender]), so du)
  origin_check   tx.origin trong dieu kien (cung pham vi)
  slither_prot   Slither is_protected()
  mutex          co modifier vua doc vua ghi cung 1 bien trang thai va co dieu kien (khoa chong goi lai)
  n_ext          so loi goi ra ngoai (cap thap + cap cao)
  eth_call       .call co gui ETH (call.value / call{value:})
  send_transfer  .send / .transfer
  write_after    ghi bien trang thai o node DEN DUOC sau loi goi ngoai dau tien (trong ham)
  write_after_cl ghi bien trang thai trong HAM NOI BO duoc goi sau loi goi ngoai
  loop           co vong lap
  loop_storage   dieu kien vong lap doc bien trang thai (vd arr.length)
  call_in_loop   loi goi ngoai nam trong vong lap
  grow_public    vong lap doc mang trang thai ma ham public KHONG kiem tra msg.sender co the push them
  selfdestruct, delegatecall
  writes_state   so bien trang thai ham ghi (ke ca qua ham noi bo)
Detector Slither (det): reentrancy-*, arbitrary-send-eth, suicidal, tx-origin, unchecked-*,
  unused-return, calls-loop, costly-loop, controlled-delegatecall, timestamp, weak-prng,
  incorrect-equality, missing-zero-check -> cac dong ma detector chi ra.
Chon solc theo pragma (giong slither_facts.py), thu them ban 0.4.x / 0.5.x neu loi.
================================================================================
"""
import argparse
import json
import os
import re
from concurrent.futures import ProcessPoolExecutor, as_completed

DETECTORS = ['reentrancy-eth', 'reentrancy-no-eth', 'reentrancy-benign', 'reentrancy-events', 'reentrancy-unlimited-gas',
             'arbitrary-send-eth', 'suicidal', 'tx-origin', 'unchecked-lowlevel', 'unchecked-send', 'unchecked-transfer',
             'unused-return', 'calls-loop', 'costly-loop', 'controlled-delegatecall', 'timestamp', 'weak-prng',
             'incorrect-equality', 'missing-zero-check']


def _versions(solc_dir):
    out = []
    for f in os.listdir(solc_dir):
        m = re.fullmatch(r'solc-v(\d+)\.(\d+)\.(\d+)', f)
        if m:
            out.append(tuple(int(x) for x in m.groups()))
    return sorted(out)


def _candidates(src, avail):
    m = re.search(r'pragma\s+solidity\s*([^;]*);', src)
    spec = m.group(1) if m else ''
    cands = []
    exact = re.fullmatch(r'\s*=?\s*(\d+)\.(\d+)\.(\d+)\s*', spec)
    if exact:
        cands.append(tuple(int(x) for x in exact.groups()))
    caret = re.search(r'\^\s*(\d+)\.(\d+)\.(\d+)', spec)
    if caret:
        lo = tuple(int(x) for x in caret.groups())
        cands += sorted([v for v in avail if v[:2] == lo[:2] and v >= lo], reverse=True)
    ge = re.search(r'>=?\s*(\d+)\.(\d+)(?:\.(\d+))?', spec)
    if ge and not caret and not exact:
        lo = (int(ge.group(1)), int(ge.group(2)), int(ge.group(3) or 0))
        old = re.search(r'\bthrow\b|\bconstant\s+returns\b|\bsuicide\s*\(|\bvar\s+\w+\s*=', src)
        pref = [v for v in avail if v >= lo and (v[:2] == (0, 4) if old else True)]
        cands += sorted(pref, reverse=True)[:4]
    for v in [(0, 4, 26), (0, 4, 24), (0, 4, 18), (0, 5, 17), (0, 4, 11)]:
        if v in avail and v not in cands:
            cands.append(v)
    return [v for v in cands if v in avail][:6]


def _fn(x):
    return getattr(x, 'function', x)      # Slither 0.11: InternalCall IR -> .function


def _lines(obj):
    try:
        return list(obj.source_mapping.lines)
    except Exception:
        return []


def function_features(f):
    from slither.core.cfg.node import NodeType
    from slither.slithir.operations import LowLevelCall, Send, Transfer
    from slither.core.declarations import Function

    def internal_callees(fn, seen):
        for c in getattr(fn, 'internal_calls', []) or []:
            g = _fn(c)
            if isinstance(g, Function) and g not in seen:
                seen.add(g)
                internal_callees(g, seen)
        return seen

    callees = internal_callees(f, set())
    scope = [f] + list(getattr(f, 'modifiers', []) or []) + list(callees)

    from slither.slithir.operations import Binary, BinaryType, Index

    def cond_vars(fn):
        """Ten bien Solidity doc trong dieu kien + 'EQ:msg.sender' / 'IDX:msg.sender' theo IR."""
        out = set()
        for n in fn.nodes:
            if n.is_conditional(include_loop=False) or n.contains_require_or_assert():
                out |= {v.name for v in n.solidity_variables_read}
                for ir in n.irs:
                    if isinstance(ir, Binary) and ir.type in (BinaryType.EQUAL, BinaryType.NOT_EQUAL) and \
                            'msg.sender' in (str(ir.variable_left), str(ir.variable_right)):
                        out.add('EQ:msg.sender')
                    if isinstance(ir, Index) and str(ir.variable_right) == 'msg.sender':
                        out.add('IDX:msg.sender')
        return out

    cv = set()
    for g in scope:
        try:
            cv |= cond_vars(g)
        except Exception:
            pass
    mutex = False
    for m in getattr(f, 'modifiers', []) or []:
        try:
            if set(m.state_variables_read) & set(m.state_variables_written) and any(
                    n.is_conditional(include_loop=False) or n.contains_require_or_assert() for n in m.nodes):
                mutex = True
        except Exception:
            pass

    ext_nodes, eth_call, send_transfer, n_ext = [], False, False, 0
    for n in f.nodes:
        k = len(n.low_level_calls) + len(n.high_level_calls)
        for ir in n.irs:
            if isinstance(ir, LowLevelCall) and getattr(ir, 'call_value', None) is not None:
                eth_call = True
            if isinstance(ir, (Send, Transfer)):
                send_transfer = True
                k += 1
        if k:
            ext_nodes.append(n)
            n_ext += k

    write_after = write_after_cl = False
    if ext_nodes:
        seen, stack = set(), list(ext_nodes[0].sons)
        while stack:
            n = stack.pop()
            if n in seen:
                continue
            seen.add(n)
            stack.extend(n.sons)
        for n in seen:
            if n.state_variables_written:
                write_after = True
            for c in n.internal_calls:
                g = _fn(c)
                if isinstance(g, Function) and g.all_state_variables_written():
                    write_after_cl = True

    loop = loop_storage = call_in_loop = False
    loop_vars = set()
    in_loop = 0
    for n in f.nodes:
        if n.type == NodeType.STARTLOOP:
            loop, in_loop = True, in_loop + 1
        elif n.type == NodeType.ENDLOOP:
            in_loop = max(in_loop - 1, 0)
        if n.type == NodeType.IFLOOP and n.state_variables_read:
            loop_storage = True
            loop_vars |= set(n.state_variables_read)
        if in_loop and (n.low_level_calls or n.high_level_calls or any(isinstance(ir, (Send, Transfer)) for ir in n.irs)):
            call_in_loop = True

    grow_public = False
    if loop_vars:
        for g in f.contract.functions:
            if str(g.visibility) in ('public', 'external') and not g.is_constructor:
                try:
                    written = set(g.all_state_variables_written())
                    if written & loop_vars and 'EQ:msg.sender' not in cond_vars(g):
                        grow_public = True
                except Exception:
                    pass

    src = ''
    try:
        src = f.source_mapping.content or ''
    except Exception:
        pass
    try:
        prot = bool(f.is_protected())
    except Exception:
        prot = False
    try:
        writes = len(f.all_state_variables_written())
    except Exception:
        writes = 0
    return {
        'pub': int(str(f.visibility) in ('public', 'external')), 'n_mod': len(getattr(f, 'modifiers', []) or []),
        'sender_eq': int('EQ:msg.sender' in cv), 'sender_idx': int('IDX:msg.sender' in cv), 'origin_check': int('tx.origin' in cv), 'slither_prot': int(prot),
        'mutex': int(mutex), 'n_ext': n_ext, 'eth_call': int(eth_call), 'send_transfer': int(send_transfer),
        'write_after': int(write_after), 'write_after_cl': int(write_after_cl), 'loop': int(loop),
        'loop_storage': int(loop_storage), 'call_in_loop': int(call_in_loop), 'grow_public': int(grow_public),
        'selfdestruct': int(bool(re.search(r'\b(?:selfdestruct|suicide)\s*\(', src))),
        'delegatecall': int('delegatecall' in src), 'writes_state': writes,
    }


def features_for(path, solc_dir):
    import logging
    logging.disable(logging.CRITICAL)
    from slither.slither import Slither
    from slither.detectors import all_detectors
    import inspect
    det_classes = [c for _, c in inspect.getmembers(all_detectors, inspect.isclass) if getattr(c, 'ARGUMENT', None) in DETECTORS]
    src = open(path, errors='replace').read()
    err = ''
    for v in _candidates(src, _versions(solc_dir)):
        ver = '.'.join(map(str, v))
        try:
            sl = Slither(path, solc=os.path.join(solc_dir, f'solc-v{ver}'))
        except Exception as e:
            err = str(e)[:200]
            continue
        funcs, seen = [], set()
        for c in sl.contracts:
            for f in list(c.functions_declared) + list(c.modifiers_declared):
                ln = _lines(f)
                if not ln or (min(ln), max(ln), f.name) in seen:
                    continue
                seen.add((min(ln), max(ln), f.name))
                try:
                    feats = function_features(f)
                except Exception as e:
                    feats = {'error': str(e)[:80]}
                funcs.append({'start': min(ln), 'end': max(ln), 'name': f.name, 'contract': c.name, 'f': feats})
        det = {}
        try:
            for c in det_classes:
                sl.register_detector(c)
            for results in sl.run_detectors():
                for r in results or []:
                    lines = set()
                    for el in r.get('elements', []):
                        if el.get('type') in ('node', 'function'):
                            lines |= set(el.get('source_mapping', {}).get('lines', []) if el.get('type') == 'node'
                                         else el.get('source_mapping', {}).get('lines', [])[:1])
                    det.setdefault(r['check'], set()).update(lines)
        except Exception as e:
            err = 'detector: ' + str(e)[:150]
        return {'path': path, 'ok': True, 'solc': ver, 'functions': funcs,
                'det': {k: sorted(v) for k, v in det.items()}, 'error': err}
    return {'path': path, 'ok': False, 'error': err or 'khong co solc phu hop'}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--list', required=True, help='file text, moi dong 1 duong dan .sol')
    ap.add_argument('--solc-dir', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--jobs', type=int, default=8)
    a = ap.parse_args()
    paths = [l.strip() for l in open(a.list) if l.strip()]
    done = set()
    if os.path.exists(a.out):        # chay tiep neu bi ngat
        done = {json.loads(l)['path'] for l in open(a.out) if l.strip()}
    todo = [p for p in paths if p not in done]
    print(f"{len(paths)} file, {len(done)} da co, chay {len(todo)}", flush=True)
    ok = 0
    with ProcessPoolExecutor(a.jobs) as ex, open(a.out, 'a') as fo:
        futs = {ex.submit(features_for, p, a.solc_dir): p for p in todo}
        for i, fu in enumerate(as_completed(futs), 1):
            try:
                r = fu.result(timeout=600)
            except Exception as e:
                r = {'path': futs[fu], 'ok': False, 'error': 'worker: ' + str(e)[:150]}
            ok += r['ok']
            fo.write(json.dumps(r) + '\n')
            fo.flush()
            if i % 100 == 0:
                print(f"  {i}/{len(todo)} xong, {ok} bien dich duoc", flush=True)
    print(f"Xong: {ok}/{len(todo)} bien dich duoc -> {a.out}")


if __name__ == '__main__':
    main()
