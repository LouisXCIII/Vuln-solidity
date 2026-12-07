#!/usr/bin/env python3
"""run_one_contract.py: chạy MỘT smart contract qua toàn bộ mạch hiện hành của project, không train, rồi in kết quả từng bước.

  sol → làm sạch → solc AST → anchor (rule analyzer) → PDG liên hàm → slicer → tokenizer v9 và v10

Script dùng đúng các hàm và cờ mà agent slices_v1 đang dùng (pick_by_class/slices_v1/build_trainset_slices.py):
  - anchor: vulnerability_analyzer.UltimateVulnerabilityAnalyzer(...).analyze_functions() với ANALYZER_FLAGS (rules v4/v2);
  - dòng và loại của anchor: AnchorBasedSlicingIntegration._extract_line_number_enhanced / _extract_vuln_type;
  - solc AST + PDG + slice: v11_repro.ast_of / v11_repro.slice_at (PIPELINE_FIX_V3, window_tokens=800);
    PDG lấy từ solidity_pdg_slicer.PDGBuilder; liên hàm lấy qua extract_pdg_slice_text_interprocedural;
  - FN_ENTRY: e3_qaq/qaq_slices.functions trên v11_repro.normalize(raw);
  - tokenizer v9: v11_repro.tok()/encode (vocab_v9, công thức v11);
  - tokenizer v10: vocab_v10/tokenizer_v10.V10Encoder (thêm kênh role và nameclass).
Chỉ import các module này. Không sửa file nào của project. Hai hàm trong solidity_pdg_slicer / anchor_slicing_integration được bọc
TRONG BỘ NHỚ (chỉ cho lần chạy này) để ghi lại PDG và phần liên hàm; kết quả slice không đổi.

Chạy (từ thư mục dataset, đúng interpreter và cờ mà agent slices_v1 dùng; label_unified_v9 bắt buộc -I):
    PYTHONHASHSEED=0 /home/lvnhuong/anaconda3/bin/python3 -I pick_by_class/demo/run_one_contract.py                 # contract mẫu DemoBank.sol
    PYTHONHASHSEED=0 /home/lvnhuong/anaconda3/bin/python3 -I pick_by_class/demo/run_one_contract.py --file X.sol
Kết quả: in ra màn hình (bản rút gọn), và ghi đủ vào pick_by_class/demo/out/<tên>_report.md cùng <tên>_report.json
"""
import os, sys, re, json, time, signal, argparse, traceback, collections

HERE = os.path.dirname(os.path.abspath(__file__))
D = os.path.dirname(os.path.dirname(HERE))                                   # .../buildVocab/trainning/dataset
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(D)))                  # .../projectAI
ANALYZER_FLAGS = dict(ANALYZER_RULES_V4='1', RULES_REEN_V2='1', RULES_REEN_V2_BTIER='none', RULES_TOD_V2='1', RULES_ACC_V2='1',
                      EMIT_SAFE_ANCHORS='0', REEN_P4_FIX='1', TOD_T401='1', TOD_G4_COLS='1', AST_OK_COL='1', RULES_DOS_V2='1',
                      SOLC_BIN_DIR=os.path.join(PROJ, 'tools', 'solc_env', 'solc_bin'), CUDA_VISIBLE_DEVICES='')
T_AN, T_AST, T_SL = 60, 30, 90


class TO(Exception): pass
def _alarm(*a): raise TO()


def hr(t): return '\n' + '=' * 100 + '\n' + t + '\n' + '=' * 100


def walk(n):
    if isinstance(n, dict):
        yield n
        for v in n.values(): yield from walk(v)
    elif isinstance(n, list):
        for v in n: yield from walk(v)


def ast_summary(ast, content):
    """contracts, functions/modifiers (with line), state variables: works for compact AST (nodeType) and legacy AST (solc < 0.5)."""
    offs = [0]
    for i, ch in enumerate(content.encode('utf-8', 'ignore')):
        if ch == 10: offs.append(i + 1)
    import bisect
    line = lambda n: bisect.bisect_right(offs, int(str(n.get('src', '0:0:0')).split(':')[0]))
    out = dict(contracts=[], functions=[], modifiers=[], state_vars=[], node_count=0)
    for n in walk(ast):
        legacy = 'nodeType' not in n and isinstance(n.get('name'), str) and 'id' in n and ('children' in n or 'attributes' in n)
        t = n.get('nodeType') if 'nodeType' in n else (n.get('name') if legacy else None)
        if not isinstance(t, str): continue
        out['node_count'] += 1
        at = n.get('attributes') or {}
        nm = n.get('name') if n.get('nodeType') else at.get('name')
        if t == 'ContractDefinition': out['contracts'].append((nm, line(n)))
        elif t == 'FunctionDefinition':
            kind = n.get('kind') or ('constructor' if (n.get('isConstructor') or at.get('isConstructor')) else 'function')
            vis = n.get('visibility') or at.get('visibility')
            out['functions'].append((nm or kind, line(n), kind, vis))
        elif t == 'ModifierDefinition': out['modifiers'].append((nm, line(n)))
        elif t == 'VariableDeclaration' and (n.get('stateVariable') or at.get('stateVariable')):
            tn = (n.get('typeDescriptions') or {}).get('typeString') or at.get('type')
            out['state_vars'].append((nm, tn, line(n)))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--file', default=os.path.join(HERE, 'DemoBank.sol'))
    ap.add_argument('--out', default=os.path.join(HERE, 'out'))
    a = ap.parse_args()
    src_path = os.path.abspath(a.file); name = os.path.splitext(os.path.basename(src_path))[0]
    os.makedirs(a.out, exist_ok=True); work = os.path.join(HERE, '_work'); os.makedirs(work, exist_ok=True)
    REP, J = [], dict(file=src_path, stages={})
    def say(s, console=True):
        REP.append(s)
        if console: print(s)

    # ------------------------------------------------------------------ environment (same as slices_v1)
    os.environ.update(ANALYZER_FLAGS)
    sys.path[:0] = [os.path.join(PROJ, 'tools', 'solc_env', 'shim'), D, os.path.join(D, 'vocab_v10'), os.path.join(D, 'e3_qaq')]
    os.chdir(work)
    try:
        import v11_repro as V                                       # must come before tokenizer / slicer modules
    except Exception as e:
        print('Không import được v11_repro: %r' % e)
        print('Chạy đúng như agent slices_v1: PYTHONHASHSEED=0 /home/lvnhuong/anaconda3/bin/python3 -I pick_by_class/demo/run_one_contract.py')
        sys.exit(1)
    import logging; logging.disable(logging.CRITICAL)
    import solidity_pdg_slicer as PS, anchor_slicing_integration as ASI
    from anchor_slicing_integration import AnchorBasedSlicingIntegration
    V._slicer = AnchorBasedSlicingIntegration(window_tokens=800, enable_structural_filter=True)
    signal.signal(signal.SIGALRM, _alarm)

    # in-memory wrappers that RECORD the PDG and the interprocedural step (slice output is unchanged)
    CAP = []
    _orig_v3 = PS.pdg_slice_v3
    def _rec_v3(pdg, anchor_line):
        lines, st = _orig_v3(pdg, anchor_line)
        kinds = collections.Counter(k for _, _, k in pdg.edges)
        def ln(i): return (pdg.node_range.get(i) or (pdg.node_line.get(i), None))[0]
        edges = sorted({(ln(s), ln(t), k) for s, t, k in pdg.edges if ln(s) and ln(t)})
        CAP.append(dict(kind='pdg', anchor_line=anchor_line, nodes=len(pdg.node_range), edges=dict(kinds), edge_list=edges, stats=st, lines=lines))
        return lines, st
    PS.pdg_slice_v3 = _rec_v3
    _orig_ip = ASI.extract_pdg_slice_text_interprocedural
    def _rec_ip(source_code, func_node, anchor_line, func_name, **kw):
        txt, st = _orig_ip(source_code, func_node, anchor_line, func_name, **kw)
        cg, rg = kw.get('call_graph') or {}, kw.get('reverse_graph') or {}
        def nb(g):
            try:
                for k, v in g.items():
                    if str(k).split('.')[-1].split('(')[0] == func_name: return sorted(str(x) for x in v)[:12]
            except Exception: pass
            return []
        added = re.findall(r'\[(CALLEE|CALLER)\(d=(\d+)\):\s*([^\]]+)\]', txt or '')
        CAP.append(dict(kind='interproc', func=func_name, callees=nb(cg), callers=nb(rg), added=added,
                        stats={k: v for k, v in (st or {}).items() if k in ('interprocedural_funcs_added', 'extra_lines', 'trim', 'reason')}))
        return txt, st
    ASI.extract_pdg_slice_text_interprocedural = _rec_ip

    # ------------------------------------------------------------------ 0) source
    raw = open(src_path, encoding='utf-8', errors='surrogateescape').read()
    say(hr('BƯỚC 0 - MÃ NGUỒN: %s (%d dòng)' % (src_path, raw.count('\n') + 1)))
    pr = re.findall(r'pragma\s+solidity\s+([^;]+);', raw)
    say('pragma: %s' % (pr or 'không có'))
    J['stages']['source'] = dict(lines=raw.count('\n') + 1, pragma=pr)

    # ------------------------------------------------------------------ 1) cleaning
    say(hr('BƯỚC 1 - LÀM SẠCH'))
    norm = V.normalize(raw)
    blanked = V.blank_comments_keep_bytes(raw)
    say('normalize(raw) (dùng cho FN_ENTRY): bỏ comment và dòng trống, %d → %d dòng.' % (raw.count('\n') + 1, norm.count('\n')))
    say('blank_comments_keep_bytes(raw) (dùng cho anchor/slicer): xoá comment nhưng GIỮ số dòng, nên dòng của slice khớp file gốc.')
    say('--- 12 dòng đầu sau normalize ---\n' + '\n'.join(norm.split('\n')[:12]))
    J['stages']['clean'] = dict(lines_after_normalize=norm.count('\n'), same_line_count_blanked=blanked.count('\n') == raw.count('\n'))

    # ------------------------------------------------------------------ 2) solc AST
    say(hr('BƯỚC 2 - BIÊN DỊCH solc, LẤY AST'))
    ast = None
    try:
        signal.alarm(T_AST)
        try:
            comp, ver = V.SA.compile_with_correct_solidity_version(raw)
            ast = V.ast_of(raw)
        finally: signal.alarm(0)
        say('solc chọn theo pragma: %s | có AST: %s' % (ver, ast is not None))
        if ast is not None:
            s = ast_summary(ast, raw)
            say('số nút AST: %d' % s['node_count'])
            say('contract: %s' % s['contracts'])
            say('biến state: %s' % [(n, t) for n, t, _ in s['state_vars']])
            say('modifier: %s' % s['modifiers'])
            say('hàm (tên, dòng, loại, visibility):')
            for f in s['functions']: say('   %s' % (f,))
            J['stages']['ast'] = dict(solc=str(ver), **{k: v for k, v in s.items()})
    except TO: say('solc: quá thời gian'); J['stages']['ast'] = 'timeout'
    except Exception as e: say('solc lỗi: %r' % e); J['stages']['ast'] = repr(e)[:200]

    # ------------------------------------------------------------------ 3) anchors
    say(hr('BƯỚC 3 - ANCHOR (UltimateVulnerabilityAnalyzer, cờ rules v4/v2 như slices_v1)'))
    anchors = []
    p = os.path.join(work, name + '_an.sol')
    with open(p, 'w', encoding='utf-8', errors='surrogateescape') as f: f.write(raw)
    try:
        from vulnerability_analyzer import UltimateVulnerabilityAnalyzer
        signal.alarm(T_AN)
        try: vr = UltimateVulnerabilityAnalyzer(p).analyze_functions() or {}
        finally: signal.alarm(0)
        S = V._slicer; S._orig_to_new_line = None; cl = blanked.split('\n'); seen = set(); nol = 0
        for fn, vs in vr.items():
            if not isinstance(vs, (list, tuple)): continue
            for v in vs:
                try: ln = int(S._extract_line_number_enhanced(v, fn, blanked, cl) or 0)
                except Exception: ln = 0
                t = S._extract_vuln_type(v)
                if not ln: nol += 1; continue
                if (fn, ln, t) not in seen: seen.add((fn, ln, t)); anchors.append((fn, ln, t))
        say('số hàm có kết quả: %d | số anchor: %d | anchor không xác định được dòng: %d' % (len(vr), len(anchors), nol))
        for fn, ln, t in anchors:
            say('   %-14s dòng %3d  %-22s | %s' % (fn, ln, t, raw.split('\n')[ln - 1].strip()[:90]))
        J['stages']['anchor'] = dict(n=len(anchors), no_line=nol, anchors=anchors)
    except TO: say('analyzer: quá thời gian'); J['stages']['anchor'] = 'timeout'
    except Exception as e:
        say('analyzer lỗi: %r' % e); say(traceback.format_exc(limit=3), console=False); J['stages']['anchor'] = repr(e)[:200]
    finally:
        try: os.remove(p)
        except Exception: pass

    # ------------------------------------------------------------------ 4-5) PDG + interprocedural + slice, per anchor
    say(hr('BƯỚC 4-5 - PDG LIÊN HÀM + SLICE cho từng anchor (v11_repro.slice_at)'))
    slices = []
    for fn, ln, t in anchors:
        CAP.clear()
        try:
            signal.alarm(T_SL)
            try: txt, lines, meth = V.slice_at(raw, fn, ln, t)
            finally: signal.alarm(0)
        except TO: txt, lines, meth = None, None, 'timeout'
        except Exception as e: txt, lines, meth = None, None, 'error:%r' % e
        pdg = next((c for c in CAP if c['kind'] == 'pdg'), None); ip = next((c for c in CAP if c['kind'] == 'interproc'), None)
        say('\n--- anchor %s() dòng %d [%s] → cách cắt: %s ---' % (fn, ln, t, meth))
        if pdg:
            st = pdg['stats']
            say('PDG của hàm: %d câu lệnh, cạnh %s | từ anchor: lùi %s, tiến %s, cùng khối %s → %s câu lệnh được giữ (chế độ %s)' % (
                pdg['nodes'], pdg['edges'], st.get('backward'), st.get('forward'), st.get('same_block'), st.get('total_stmts'), st.get('anchor_mode')))
            say('các cạnh PDG (dòng → dòng, loại): %s' % pdg['edge_list'][:40])
        else:
            say('PDG: không dùng (slicer lùi về cửa sổ token quanh anchor)')
        if ip:
            say('liên hàm: hàm gọi tới %s | hàm gọi nó %s | hàm được nối vào slice %s | %s' % (ip['callees'], ip['callers'], ip['added'], ip['stats']))
        if txt is None:
            say('KHÔNG có slice: %s' % meth); slices.append(dict(fn=fn, line=ln, type=t, method=meth)); continue
        say('dòng của file gốc nằm trong slice (chỉ phần lõi): %s' % lines)
        say('--- văn bản slice (có <VULN_START>/<VULN_END>) ---\n' + txt)
        slices.append(dict(fn=fn, line=ln, type=t, method=meth, lines=lines, text=txt, pdg=pdg, interproc=ip))
    J['stages']['slices'] = [{k: v for k, v in s.items() if k != 'pdg'} | ({'pdg': {k: v for k, v in s['pdg'].items() if k != 'edge_list'}} if s.get('pdg') else {}) for s in slices]

    # ------------------------------------------------------------------ 5b) FN_ENTRY units (one per function, v11 mode)
    say(hr('BƯỚC 5b - FN_ENTRY: mỗi hàm một slice (anchor ở dòng đầu hàm, trên normalize(raw))'))
    fe = []
    try:
        import qaq_slices as Q
        ast_n = V.ast_of(norm)
        if ast_n is None:
            rr = V.SA._fixv3_parse_only_ast(norm); aa = next(iter(rr[0].values()))['ast'] if rr else None
            ast_n = aa if aa and 'nodeType' in aa else None
        for fn, l0 in (Q.functions(norm, ast_n) if ast_n else []):
            try:
                signal.alarm(T_SL)
                try: txt, lines, meth = V.slice_at(norm, fn, l0, 'FunctionEntry')
                finally: signal.alarm(0)
            except Exception: txt, lines, meth = None, None, 'error'
            fe.append(dict(fn=fn, line_norm=l0, method=meth, n_lines=len(lines or []), lines=sorted(set(int(v) for v in (lines or []))), text=txt))
            say('   %-14s dòng(norm) %3d  %-8s  %3d dòng' % (fn, l0, meth, len(lines or [])))
            if txt: say('--- FN_ENTRY %s ---\n%s' % (fn, txt), console=False)
    except Exception as e: say('FN_ENTRY lỗi: %r' % e)
    J['stages']['fn_entry'] = [{k: v for k, v in x.items() if k != 'text'} for x in fe]

    # ------------------------------------------------------------------ 6) tokenizers
    say(hr('BƯỚC 6 - TOKENIZER: v9 (đang dùng cho arm S9) và v10 (arm S10: thêm kênh role + nameclass)'))
    T10 = None
    try:
        import tokenizer_v10 as T10
        enc10 = T10.V10Encoder(raw)
    except Exception as e:
        say('không nạp được tokenizer_v10: %r' % e); T10 = None
    J['stages']['tokens'] = []
    units = [dict(s, src='analyzer') for s in slices if s.get('text')]
    if not units:     # no analyzer anchor: show the FN_ENTRY units instead (their lines index normalize(raw))
        say('(không có slice từ anchor → token hoá các slice FN_ENTRY)')
        try: enc10 = T10.V10Encoder(norm) if T10 is not None else None
        except Exception as e: say('v10 lỗi: %r' % e); T10 = None
        for x in fe:
            if x.get('text'): units.append(dict(fn=x['fn'], line=x['line_norm'], type='FunctionEntry', text=x['text'], lines=x.get('lines'), src='fn_entry'))
    for s in units:
        say('\n--- slice %s() dòng %d [%s, %s] ---' % (s['fn'], s['line'], s['type'], s['src']))
        rec = dict(fn=s['fn'], line=s['line'], type=s['type'])
        try:
            toks9 = list(V.tok().tokenize(s['text'])); ids9 = V.encode(s['text'])
            say('v9: %d token, %d id (gồm <sos>/<eos>)' % (len(toks9), len(ids9)))
            say('v9 token: %s' % ' '.join(toks9[:120]) + (' …' if len(toks9) > 120 else ''))
            say('v9 id   : %s' % ids9[:60], console=False)
            rec.update(v9_n=len(toks9), v9_tokens=toks9, v9_ids=ids9)
        except Exception as e: say('v9 lỗi: %r' % e)
        if T10 is not None and s.get('lines'):
            try:
                ids10, roles, names, toks10 = enc10.encode_lines(sorted(set(s['lines'])))
                R, N = T10.ROLES, T10.NAMECLASSES
                trip = ['%s/%s%s' % (tk, R[r], ('/' + N[nc]) if nc else '') for tk, r, nc in zip(toks10, roles, names) if r]
                say('v10 (các dòng lõi của slice, không có marker và thân hàm nối thêm): %d token; định danh kèm ROLE/NAMECLASS:' % len(toks10))
                say('   ' + '  '.join(trip[:60]) + (' …' if len(trip) > 60 else ''))
                new = sorted({tk for tk in toks10 if tk.startswith(('<NUMV_', '<HEX_'))})
                if new: say('   token số/hex mới của v10: %s' % new)
                rec.update(v10_n=len(toks10), v10_tokens=toks10, v10_ids=ids10, v10_roles=[R[r] for r in roles], v10_nameclass=[N[c] for c in names])
            except Exception as e: say('v10 lỗi: %r' % e)
        J['stages']['tokens'].append(rec)

    # ------------------------------------------------------------------ write report
    rp = os.path.join(a.out, name + '_report.md'); jp = os.path.join(a.out, name + '_report.json')
    with open(rp, 'w', encoding='utf-8') as f:
        f.write('# Chạy một contract qua toàn bộ mạch (không train)\n\nFile: `%s`, lúc %s\n\n```\n%s\n```\n' % (src_path, time.strftime('%Y-%m-%d %H:%M'), '\n'.join(REP)))
    json.dump(J, open(jp, 'w'), ensure_ascii=False, indent=1, default=str)
    print(hr('XONG. Báo cáo đầy đủ: %s\nJSON: %s' % (rp, jp)))


if __name__ == '__main__':
    main()
