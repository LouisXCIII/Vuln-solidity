#!/usr/bin/env python3
"""
solidity_pdg_slicer.py
================================================================================
Trien khai TRUE PDG-based program slicing cho Solidity, dung dung Algorithm 2
(SyVC->SeVC) cua paper SySeVR (Li et al., TDSC 2021):
  - Data dependency (Definition 4): statement B phu thuoc du lieu vao A neu
    A gan 1 bien ma B doc, VA khong co statement nao khac gan lai bien do
    giua A va B (A la "last def" truoc B).
  - Control dependency (Definition 5, CHUAN - post-dominance thuc su, 2026-
    08-21): dung DUNG thuat toan Ferrante-Ottenstein-Warren (nhu paper trich
    dan [26]) qua cay post-dominator: dung CFG thuc (co node EXIT ao, canh
    nhanh re that, canh fall-through, canh quay lui cua loop) -> tinh
    post-dominator cho tung node (thuat toan iterative dataflow kieu
    Cooper-Harvey-Kennedy) -> dung cay post-dom + LCA de xac dinh dung
    canh CFG nao la "diem re" va node nao control-dependent vao no. Thay
    the ban don gian hoa truoc do (chi dung "nam trong than if/loop").
  - PDG = CFG-node (=statement) + data-dependency edges + control-
    dependency edges.
  - Backward slice (Definition 7): tat ca node MA statement anchor phu
    thuoc vao (di nguoc theo edge).
  - Forward slice: tat ca node PHU THUOC VAO statement anchor (di xuoi
    theo edge).
  - Program slice (SeVC) = backward union forward union {anchor}, giu
    THU TU dong xuat hien ban dau, KHONG nhat thiet lien tuc (dung Fig. 3
    minh hoa trong paper - SeVC la 1 TAP statement, khong phai 1 khoi lien
    tuc).

Khac voi solidity_cfg_dfg_builder.py (dung cho scalar feature V3, SSA-based
DFG o muc bien): module nay lam viec o muc STATEMENT (dung y dinh nghia
node cua PDG trong paper - "moi node dai dien 1 statement hoac dieu kien
dieu khien"), va MUC DICH la sinh SLICE TEXT (thay the token-window hien co
trong anchor_slicing_integration.py), khong phai feature vector.

Tai su dung cac ham AST-generic (get_type/get_children/get_attr/is_old_format/
_lvalue_key/_rvalue_refs/_if_branches/_loop_body/CONTROL_TYPES/TERMINAL_TYPES)
tu solidity_cfg_dfg_builder.py de tranh trung lap logic hop nhat AST cu/moi.
================================================================================
"""
import os as _os_fixv3
FIX_V3 = _os_fixv3.environ.get('PIPELINE_FIX_V3', '0') == '1'   # 2026-11-13, xem PIPELINE_FIX_V3 trong main_anchor_COMPLETE.py
import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

from solidity_cfg_dfg_builder import (
    get_type, get_attr, get_children, get_field, is_old_format,
    _if_branches, _loop_body, _lvalue_key, _rvalue_refs,
    CONTROL_TYPES, TERMINAL_TYPES, _function_parameters,
)

# (2026-11-13) PIPELINE_SLICE_TRIM=1 (can them PIPELINE_FIX_V3=1): phan interprocedural KHONG noi nguyen than ham
# callee/caller nua ma cat theo phu thuoc (giong SySeVR Alg.2 buoc 7-8):
#   - CALLER: chi cac statement GOI ham phia duoi + backward/forward/same-block cua chung + header;
#   - CALLEE: chi khi duoc goi tu chinh phan slice da giu (khong phai tu statement khong lien quan cua ham);
#     giu header + statement phu thuoc tham so (forward tu node tham so) + return/require/revert;
#   - ham ngan (<= _TRIM_FULL_STMTS statement) van giu nguyen.
# Mac dinh TAT = hanh vi cu (noi nguyen than ham).
SLICE_TRIM = FIX_V3 and _os_fixv3.environ.get('PIPELINE_SLICE_TRIM', '0') == '1'
_TRIM_FULL_STMTS = 6
# (2026-12-07) PIPELINE_FIX_V4=1 (can them PIPELINE_FIX_V3=1; mac dinh TAT = cong thuc v11 y nguyen), sua 3 loi tim tren
# pick_by_class/demo/DemoBank.sol (xem pick_by_class/demo/README_AGENTS.md):
#   (1) anchor tren header ham (FN_ENTRY): slice = MOI statement cua than ham o moi do sau (header = "ca ham"), giu thu tu
#       nguon -> buoc lien ham thay ca loi goi nam trong khoi long (for/if/while);
#   (2) _rvalue_refs nhanh MemberAccess de quy vao phan goc (cờ cùng tên trong solidity_cfg_dfg_builder.py);
#   (3) statement guard R (require(...)/assert(...)/'if (c) revert/throw' khong co else) trong 1 khoi la cha phu thuoc
#       DIEU KHIEN cua moi statement SAU no trong cung khoi (va cac statement long ben trong chung): chung chi chay khi R qua;
#   (+) dong ngoac: dong '}' dong than for/if/while/else (va dong '}' cua ham) co header nam trong slice duoc dua vao slice,
#       de van ban slice khep ngoac dung cho (truoc day '}' bi bu het o cuoi, sau phan ham lien quan duoc noi them).
FIX_V4 = FIX_V3 and _os_fixv3.environ.get('PIPELINE_FIX_V4', '0') == '1'
#   - ham THU VIEN (khai bao trong `library`, hoac ten SafeMath add/sub/mul/div/...) khong noi than: ten loi goi
#     da co trong slice chinh;
#   - ngan sach token cho TOAN BO phan noi them: PIPELINE_INTERPROC_BUDGET (mac dinh 160 token, 0 = khong gioi han;
#     do tren 150 file: 0 -> 14.1% slice >384, 96 -> 4.4% nhung bo 38% ham lien quan, 160 -> 6.7% va giu 81%).
_INTERPROC_BUDGET = int(_os_fixv3.environ.get('PIPELINE_INTERPROC_BUDGET', '160') or 0)
# ngan sach theo LOP (2026-11-13): Reentrancy can MOI ghi trang thai sau loi goi ngoai, ke ca trong callee (tieu chi
# cua chuyen gia Reentrancy) - do tren sweak: 6/56 slice Reentrancy mat ham lien quan vi ngan sach chung -> mac dinh
# khong gioi han cho Reentrancy. Doi bang PIPELINE_INTERPROC_BUDGET_CLASS="Reentrancy:0,WeakAccessMod:320".
_INTERPROC_BUDGET_CLASS = {}
for _kv in (_os_fixv3.environ.get('PIPELINE_INTERPROC_BUDGET_CLASS', 'Reentrancy:0') or '').split(','):
    if ':' in _kv:
        _k, _v = _kv.split(':', 1)
        try:
            _INTERPROC_BUDGET_CLASS[_k.strip()] = int(_v)
        except ValueError:
            pass
# (2026-11-14, C112 §7) REEN_P4_FIX=1: vong sua P-4 duy nhat cho Reentrancy (xem _runs/reen/deliverables/
# P4_FIX_NOTE.md). Chi tac dong khi vuln_type == 'Reentrancy':
#   k1 ngan sach lien ham 160 token (gia tri chot truoc, = mac dinh chung cua cac lop khac);
#   k2 callee: bo 'emit', khong noi than ham view/pure, khong noi callee khong con ghi trang thai / loi goi ngoai;
#   k3 khong noi lap cung mot than (so theo van ban da cat).
REEN_P4_FIX = SLICE_TRIM and _os_fixv3.environ.get('REEN_P4_FIX', '0') == '1'
_REEN_P4_BUDGET = 160
_SAFEMATH_NAMES = {'add', 'sub', 'mul', 'div', 'mod', 'pow', 'sqrt', 'safeAdd', 'safeSub', 'safeMul', 'safeDiv',
                   'safeMod', 'max', 'min', 'max256', 'min256', 'max64', 'min64', 'tryAdd', 'trySub', 'tryMul',
                   'tryDiv', 'tryMod'}
_TOK_EST_RE = re.compile(r'"(?:[^"\\\n]|\\.)*"|\b\w+\b|==|!=|<=|>=|&&|\|\||\+\+|--|[+\-*/%]=|=>|[^\s\w]')
_CONTAINER_RE = re.compile(r'\b(contract|library|interface)\s+[A-Za-z_]\w*')


def _est_tokens(text: str) -> int:
    return len(_TOK_EST_RE.findall(re.sub(r'//[^\n]*', '', text)))


def _is_library_function(source_code: str, node: Dict[str, Any], name: str) -> bool:
    if name in _SAFEMATH_NAMES:
        return True
    try:
        st = int(node.get("src").split(":")[0])
    except Exception:
        return False
    head = source_code.encode("utf-8")[:st].decode("utf-8", "replace")
    kinds = _CONTAINER_RE.findall(head)
    return bool(kinds) and kinds[-1] == 'library'


def _loop_header_parts(node: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Tra ve cac bieu thuc con trong PHAN HEADER cua vong lap (init +
    condition + increment cho for; condition cho while/do-while) - KHONG
    gom than lap (body). AST moi: lay truc tiep 3 field rieng (chi field
    nao ton tai). AST cu: KHONG the phan biet chinh xac init/cond/incr
    theo vi tri (co the thieu bat ky phan nao), nhung KHONG QUAN TRONG vi
    _record_data_deps() dispatch theo TYPE cua node (VariableDeclarationStatement/
    Assignment/UnaryOperation/...) chu khong theo vai tro - nen chi can lay
    TAT CA children TRU child cuoi (body, xem _loop_body) va xu ly tung
    cai, bat ke no la init/cond hay incr."""
    if not is_old_format(node):
        parts = []
        for field_name in ("initializationExpression", "condition", "loopExpression"):
            part = get_field(node, field_name)
            if part is not None:
                parts.append(part)
        return parts
    ch = get_children(node)
    return ch[:-1] if len(ch) > 1 else []


def _src_start_line(node: Dict[str, Any], line_offsets: List[int]) -> Optional[int]:
    """Doi 'src' (dang 'start:length:fileIndex') sang so dong (1-indexed)
    bang binary search tren bang offset dau dong. Tra ve None neu node
    khong co 'src' hop le."""
    src = node.get("src")
    if not isinstance(src, str):
        return None
    try:
        start = int(src.split(":", 1)[0])
    except (ValueError, IndexError):
        return None
    import bisect
    idx = bisect.bisect_right(line_offsets, start) - 1
    return max(1, idx + 1)


def _src_end_line(node: Dict[str, Any], line_offsets: List[int]) -> Optional[int]:
    """(FIX_V3) Dong (1-indexed) chua byte CUOI cua node (src = start:length:file)."""
    src = node.get("src") if isinstance(node, dict) else None
    if not isinstance(src, str):
        return None
    try:
        parts = src.split(":")
        start, length = int(parts[0]), int(parts[1])
    except (ValueError, IndexError):
        return None
    import bisect
    end = start + max(0, length - 1)
    return max(1, bisect.bisect_right(line_offsets, end))


class PDGBuilder:
    """Xay PDG cho 1 ham (function-scoped, giong pham vi anchor-slicing
    hien tai) - 1 lan duyet duy nhat, statement-level."""

    def __init__(self, func_node: Dict[str, Any], source_code: str):
        self.func_node = func_node
        self.source_lines = source_code.split("\n")
        # Bang offset ky tu dau moi dong, dung de doi src-offset -> line so
        offsets = [0]
        for line in self.source_lines[:-1]:
            # (FIX_V3) solc 'src' tinh theo BYTE UTF-8 -> file co ky tu nhieu byte (5-10%) lech dong
            offsets.append(offsets[-1] + (len(line.encode('utf-8')) if FIX_V3 else len(line)) + 1)  # +1 cho '\n'
        self.line_offsets = offsets

        self.node_line: Dict[int, int] = {}       # node_id -> line so (1-indexed); node AO khong co trong day
        # (FIX_V3, 2026-11-13) node_id -> (dong dau, dong cuoi) cua CA statement (statement nhieu dong:
        # truoc day slice chi lay dong dau -> cau lenh bi cat cut, anchor o dong 2+ khong nam trong slice).
        # Node dieu khien (if/for/while): chi phan HEADER (toi het dieu kien), khong gom than.
        self.node_range: Dict[int, Tuple[int, int]] = {}
        self.node_ast: Dict[int, Dict[str, Any]] = {}
        self.node_block: Dict[int, int] = {}      # node_id -> block scope id (2026-08-21, hybrid)
        self.cfg_succ: Dict[int, Set[int]] = defaultdict(set)  # CFG THAT (canh dieu khien that, dung de tinh post-dom)
        self.edges: List[Tuple[int, int, str]] = []  # PDG edges (data + control) - dung boi pdg_slice()
        self._counter = 0
        self._block_counter = 0
        self._current_block = -1
        self._last_def: Dict[str, int] = {}        # ten bien -> node_id gan gan nhat
        # Ngan xep vong lap dang duyet: (loop_id, exit_id) - dung de dinh
        # tuyen DUNG cho break (-> exit_id, diem sau vong lap) va continue
        # (-> loop_id, quay lai kiem tra dieu kien/increment). BUG FIX
        # (phat hien qua review sau, 2026-08-23): truoc day Break/Continue
        # nam trong TERMINAL_TYPES dung CHUNG logic voi Return/Throw - noi
        # THANG toi EXIT cua HAM, sai ve CFG that (lam sai quan he post-
        # dominance cho cac statement sau break/continue trong cung vong
        # lap) - anh huong ~7% file trong corpus co dung break/continue.
        self._loop_stack: List[Tuple[int, int]] = []
        # Seed tham so ham nhu 1 "dinh nghia ao" o dong dau ham (node_id=-1)
        # de statement dau tien dung tham so van co du lieu de tra data-dep.
        # DONG THOI dung lam ENTRY cua CFG that.
        self._param_node_id = -1
        self.EXIT = -2  # node AO dai dien diem ket thuc ham (moi duong return/throw/fall-off-end deu noi toi day)
        self.node_line[self._param_node_id] = self._src_start_line(func_node) or 1
        self.node_ast[self._param_node_id] = func_node
        for pname in _function_parameters(func_node):
            self._last_def[pname] = self._param_node_id

    def _src_start_line(self, node):
        return _src_start_line(node, self.line_offsets)

    def _new_stmt_node(self, ast_node: Dict[str, Any]) -> int:
        nid = self._counter
        self._counter += 1
        self.node_line[nid] = self._src_start_line(ast_node) or (max(self.node_line.values()) if self.node_line else 1)
        self.node_ast[nid] = ast_node
        self.node_block[nid] = self._current_block
        if FIX_V3:
            s0 = self.node_line[nid]
            e0 = s0
            if get_type(ast_node) not in CONTROL_TYPES:
                e0 = _src_end_line(ast_node, self.line_offsets) or s0
            self.node_range[nid] = (s0, max(s0, e0))
        return nid

    def _set_header_range(self, nid: int, parts: List[Optional[Dict[str, Any]]]):
        """(FIX_V3) node dieu khien: dong dau -> dong cuoi cua dieu kien/init/increment."""
        if not FIX_V3 or nid not in self.node_range:
            return
        s0, e0 = self.node_range[nid]
        for p in parts:
            if isinstance(p, dict):
                e1 = _src_end_line(p, self.line_offsets)
                if e1 and e1 >= s0:
                    e0 = max(e0, e1)
        self.node_range[nid] = (s0, e0)

    def _new_pseudo_node(self) -> int:
        """Node AO (khong ung voi dong nguon nao trong file - vd diem hop
        sau if/else, diem thoat sau loop) - CAN cho cau truc CFG dung de
        tinh post-dominance chinh xac, nhung KHONG duoc dua vao ket qua
        slice cuoi cung (khong co trong node_line -> tu dong bi loc boi
        cac cho dung `if i in pdg.node_line`)."""
        nid = self._counter
        self._counter += 1
        return nid

    def _add_cfg_edge(self, src: Optional[int], dst: Optional[int]):
        if src is not None and dst is not None:
            self.cfg_succ[src].add(dst)

    def _record_data_deps(self, node_id: int, ast_node: Dict[str, Any]):
        """Duyet sub-tree cua 1 statement de: (a) ghi nhan data-dependency
        edge tu statement dinh nghia truoc do toi statement nay (cho moi
        bien duoc DOC ma co last-def), (b) cap nhat last-def cho bien
        duoc GHI (Assignment/VariableDeclarationStatement) VE node nay
        (o MUC STATEMENT, khong phai SSA-version nhu solidity_cfg_dfg_
        builder.py - dung dinh nghia data dependency O MUC NODE/STATEMENT
        cua paper, Definition 4)."""
        t = get_type(ast_node)
        # BUG FIX (phat hien qua review): mot Assignment luon nam BEN TRONG
        # 1 ExpressionStatement bao ngoai (vd 'balances[x] -= 1;' la
        # ExpressionStatement { expression: Assignment {...} }) - truoc day
        # ham nay dispatch truc tiep theo type cua ast_node (=
        # "ExpressionStatement"), KHONG BAO GIO khop nhanh "Assignment" ben
        # duoi -> self._last_def[lv_key] KHONG BAO GIO duoc cap nhat cho
        # BAT KY phep gan nao trong toan bo module -> moi data-dependency
        # edge qua Assignment (ke ca ban thuong, khong chi compound +=/-=)
        # deu bi mat, chi con sot lai nho nhanh fallback chung (doc long
        # le qua _rvalue_refs, khong phan biet lhs/rhs) tinh co bat duoc 1
        # phan canh doc. Sua: unwrap ExpressionStatement truoc khi dispatch,
        # giong cach build_dfg_for_function() trong solidity_cfg_dfg_
        # builder.py de quy vao MOI node bat ke bi boc ngoai the nao.
        if t == "ExpressionStatement":
            inner = ast_node.get("expression") if not is_old_format(ast_node) else \
                (get_children(ast_node)[0] if get_children(ast_node) else None)
            if inner is not None:
                self._record_data_deps(node_id, inner)
                return
        if t == "VariableDeclarationStatement":
            if not is_old_format(ast_node):
                decls = ast_node.get("declarations") or []
                init_val = ast_node.get("initialValue")
            else:
                ch = get_children(ast_node)
                if ch and get_type(ch[-1]) != "VariableDeclaration":
                    decls, init_val = ch[:-1], ch[-1]
                else:
                    decls, init_val = ch, None
            if init_val is not None:
                for r in _rvalue_refs(init_val):
                    if r in self._last_def:
                        self.edges.append((self._last_def[r], node_id, "data"))
            for d in (decls or []):
                name = get_attr(d, "name") if isinstance(d, dict) else None
                if name:
                    self._last_def[name] = node_id
            return
        if t == "Assignment":
            lhs = ast_node.get("leftHandSide") if not is_old_format(ast_node) else \
                (get_children(ast_node)[0] if get_children(ast_node) else None)
            rhs = ast_node.get("rightHandSide") if not is_old_format(ast_node) else \
                (get_children(ast_node)[1] if len(get_children(ast_node)) > 1 else None)
            operator = get_attr(ast_node, "operator", "=")
            for r in (_rvalue_refs(rhs) if rhs else []):
                if r in self._last_def:
                    self.edges.append((self._last_def[r], node_id, "data"))
            if lhs is not None:
                lv_key = _lvalue_key(lhs)
                for r in _rvalue_refs(lhs):  # index/member con lai trong lvalue (vd '_from')
                    if r != lv_key and r in self._last_def:
                        self.edges.append((self._last_def[r], node_id, "data"))
                if lv_key:
                    # BUG FIX (phat hien qua review): phep gan ket hop
                    # (+=, -=, ...) DOC gia tri CU cua chinh lv_key truoc khi
                    # ghi de - vd 'balances[msg.sender] -= amount;' (pattern
                    # sua Reentrancy pho bien nhat) can data-dependency edge
                    # ve dong dinh nghia balances[msg.sender] truoc do, neu
                    # khong slice PDG co the bo sot dong quan trong nhat.
                    # solidity_cfg_dfg_builder.py da co fix nay (compound-
                    # read) nhung ham nay (dung cho slicing) truoc do CHUA
                    # replicate - day la sua cho dung.
                    old_def = self._last_def.get(lv_key)
                    if operator != "=" and old_def is not None:
                        self.edges.append((old_def, node_id, "data"))
                    self._last_def[lv_key] = node_id
            return
        if t == "UnaryOperation":
            # BUG FIX (phat hien qua review sau, 2026-08-23): 'i++'/'i--'
            # (pho bien nhat trong loop increment) VUA DOC VUA GHI lai
            # chinh no - giong het compound-assignment (+=/-=) o tren, nen
            # ap dung DUNG logic tuong tu: ghi data-dep edge ve dinh nghia
            # CU cua lv_key, roi cap nhat _last_def[lv_key] = node_id nay.
            # Cac UnaryOperation khac (!x, -x, delete x...) roi xuong
            # nhanh fallback chung ben duoi (chi doc, khong dinh nghia).
            operator = get_attr(ast_node, "operator", "")
            if operator in ("++", "--"):
                sub = ast_node.get("subExpression") if not is_old_format(ast_node) else \
                    (get_children(ast_node)[0] if get_children(ast_node) else None)
                if sub is not None:
                    lv_key = _lvalue_key(sub)
                    for r in _rvalue_refs(sub):
                        if r != lv_key and r in self._last_def:
                            self.edges.append((self._last_def[r], node_id, "data"))
                    if lv_key:
                        old_def = self._last_def.get(lv_key)
                        if old_def is not None:
                            self.edges.append((old_def, node_id, "data"))
                        self._last_def[lv_key] = node_id
                    return
        # Cac loai statement khac (ExpressionStatement/Return/EmitStatement/
        # If-condition/loop-condition...): CHI DOC, khong dinh nghia bien moi.
        for r in _rvalue_refs(ast_node):
            if r in self._last_def:
                self.edges.append((self._last_def[r], node_id, "data"))

    def _visit_block(self, block_node: Optional[Dict[str, Any]], entry: Optional[int]) -> Optional[int]:
        """Duyet 1 Block, noi CFG tuan tu bat dau tu `entry`. Tra ve node id
        CUOI CUNG de fall-through tiep tuc, hoac None neu block ket thuc
        bang terminal statement (return/throw/revert/break/continue - het
        luong tiep theo TRONG block nay). 2026-08-21 (hybrid): moi loi goi
        la 1 SCOPE moi - cac statement TRUC TIEP deu duoc gan CUNG 1
        node_block id, dung de "keo them" statement lang gieng cung block
        voi anchor sau nay (vet lo hong PDG thuan ve thu tu/CEI)."""
        if not block_node:
            return entry
        saved_block = self._current_block
        self._current_block = self._block_counter
        self._block_counter += 1
        current = entry
        guards: List[int] = []   # (FIX_V4) node cua cac statement guard da gap trong khoi nay
        for stmt in get_children(block_node):
            c0 = self._counter
            current = self._visit_stmt(stmt, current)
            if FIX_V4:
                new_ids = [n for n in range(c0, self._counter) if n in self.node_line]
                for g in guards:
                    for n in new_ids:
                        self.edges.append((g, n, "control"))
                if new_ids and _v4_is_guard(stmt):
                    guards.append(new_ids[0])
            if current is None:
                break  # statement sau day khong the toi duoc (dead code sau return/throw) - bo qua
        self._current_block = saved_block
        return current

    def _visit_stmt(self, stmt: Dict[str, Any], entry: Optional[int]) -> Optional[int]:
        t = get_type(stmt)
        if t == "Block":
            return self._visit_block(stmt, entry)
        if t in CONTROL_TYPES:
            return self._visit_control(stmt, entry)
        # Statement "la": tao 1 node CFG that, noi tu `entry` (fall-through),
        # ghi data-dep. Neu la terminal (return/throw/...) thi noi thang
        # toi EXIT va KHONG con fall-through (tra None).
        nid = self._new_stmt_node(stmt)
        self._add_cfg_edge(entry, nid)
        self._record_data_deps(nid, stmt)
        if t == "Break" and self._loop_stack:
            self._add_cfg_edge(nid, self._loop_stack[-1][1])  # -> exit_id cua loop gan nhat (diem SAU loop)
            return None
        if t == "Continue" and self._loop_stack:
            self._add_cfg_edge(nid, self._loop_stack[-1][0])  # -> loop_id cua loop gan nhat (quay lai dieu kien/increment)
            return None
        if t in TERMINAL_TYPES:
            # Return/Throw/RevertStatement, hoac Break/Continue NGOAI moi
            # loop (Solidity khong hop le, chi phong thu) -> noi thang EXIT.
            self._add_cfg_edge(nid, self.EXIT)
            return None
        return nid

    def _visit_control(self, node: Dict[str, Any], entry: Optional[int]) -> Optional[int]:
        t = get_type(node)
        if t == "IfStatement":
            cond, true_body, false_body = _if_branches(node)
            cond_id = self._new_stmt_node(node)  # dai dien cho DIEU KIEN if (diem RE NHANH that trong CFG)
            self._add_cfg_edge(entry, cond_id)
            if cond is not None:
                self._record_data_deps(cond_id, cond)
                self._set_header_range(cond_id, [cond])
            true_exit = self._visit_block_or_stmt(true_body, cond_id) if true_body else cond_id
            false_exit = self._visit_block_or_stmt(false_body, cond_id) if false_body else cond_id
            if true_exit is None and false_exit is None:
                return None  # ca 2 nhanh deu terminal -> khong fall-through sau if nay
            join_id = self._new_pseudo_node()  # diem HOP 2 nhanh - can cho post-dominance dung
            self._add_cfg_edge(true_exit, join_id)
            self._add_cfg_edge(false_exit, join_id)
            return join_id
        elif t in ("ForStatement", "WhileStatement", "DoWhileStatement"):
            loop_id = self._new_stmt_node(node)  # dai dien cho DIEU KIEN loop (diem RE NHANH: vao than vs thoat)
            self._add_cfg_edge(entry, loop_id)
            # BUG FIX (phat hien qua review sau, 2026-08-23): truoc day
            # KHONG BAO GIO goi _record_data_deps cho loop header - bien
            # dieu kien (vd 'n' trong 'i<n') khong co data-dep edge, va
            # bien khai bao trong init (vd 'uint i=0') KHONG BAO GIO duoc
            # ghi vao _last_def -> moi lan doc 'i' trong than lap khong co
            # data-dep edge nao ca. Sua: ghi nhan data-dep cho tung phan
            # header (init/condition/increment, xem _loop_header_parts).
            for part in _loop_header_parts(node):
                self._record_data_deps(loop_id, part)
            if t != "DoWhileStatement":
                self._set_header_range(loop_id, _loop_header_parts(node))
            # exit_id phai tao TRUOC khi duyet than lap de push vao
            # _loop_stack cho break (xem BUG FIX Break/Continue o
            # _visit_stmt/__init__).
            exit_id = self._new_pseudo_node()  # diem THOAT vong lap (duong "0 lan lap")
            self._loop_stack.append((loop_id, exit_id))
            body = _loop_body(node)
            body_exit = self._visit_block_or_stmt(body, loop_id) if body else loop_id
            self._loop_stack.pop()
            self._add_cfg_edge(body_exit, loop_id)  # canh QUAY LUI (khep vong lap) - body_exit khong None vi loop body hiem khi terminal ngay
            self._add_cfg_edge(loop_id, exit_id)
            return exit_id
        return entry

    def _visit_block_or_stmt(self, node: Dict[str, Any], entry: Optional[int]) -> Optional[int]:
        if get_type(node) == "Block":
            return self._visit_block(node, entry)
        return self._visit_stmt(node, entry)

    def build(self):
        body = self.func_node.get("body") if not is_old_format(self.func_node) else \
            next((c for c in get_children(self.func_node) if get_type(c) == "Block"), None)
        if body:
            final = self._visit_block(body, self._param_node_id)
            self._add_cfg_edge(final, self.EXIT)  # fall-off-end-of-function -> EXIT (neu con fall-through)
        else:
            self._add_cfg_edge(self._param_node_id, self.EXIT)
        try:
            self._compute_post_dominance_and_control_deps()
        except Exception:
            pass  # loi thuat toan post-dom (hiem, CFG di thuong) -> chi mat control-dep,
            # van con data-dep + same-block hybrid, KHONG lam sap ca ham nay
        return self

    # -------------------------------------------------------------------
    # POST-DOMINANCE (Ferrante-Ottenstein-Warren, qua iterative dataflow
    # kieu Cooper-Harvey-Kennedy) + control-dependence (Cytron et al.)
    # -------------------------------------------------------------------

    def _compute_post_dominance_and_control_deps(self):
        all_nodes: Set[int] = set(self.cfg_succ.keys())
        for succs in self.cfg_succ.values():
            all_nodes |= succs
        all_nodes.add(self.EXIT)
        if len(all_nodes) <= 1:
            return

        # --- Buoc 1: postdom[n] = tap cac node MA MOI DUONG tu n toi EXIT
        # deu di qua. Iterative fixed-point: postdom[n] = {n} u giao(postdom
        # cua cac successor cua n). Hoi tu vi tap chi co the THU HEP dan.
        postdom: Dict[int, Set[int]] = {n: set(all_nodes) for n in all_nodes}
        postdom[self.EXIT] = {self.EXIT}
        changed = True
        guard = 0
        while changed and guard <= len(all_nodes) + 5:
            changed = False
            guard += 1
            for n in all_nodes:
                if n == self.EXIT:
                    continue
                succs = self.cfg_succ.get(n)
                if not succs:
                    new_pd = {n}  # dead-end khong toi EXIT (hiem/phong thu) - tu hau-thong-tri chinh no
                else:
                    inter: Optional[Set[int]] = None
                    for s in succs:
                        inter = set(postdom[s]) if inter is None else (inter & postdom[s])
                    new_pd = {n} | (inter or set())
                if new_pd != postdom[n]:
                    postdom[n] = new_pd
                    changed = True

        # --- Buoc 2: immediate post-dominator = phan tu "gan nhat" trong
        # postdom[n]-{n}. postdom set hop le xep thanh 1 CHUOI theo quan he
        # bao ham (d1 gan hon d2 <=> postdom[d1] chua postdom[d2], vi d1
        # con phai "di qua" nhieu node hon de toi EXIT) - nen phan tu GAN
        # NHAT la phan tu co |postdom| LON NHAT (KHONG PHAI nho nhat - BUG
        # da phat hien qua test thuc te: dung min() khien ipdom(0)=EXIT
        # thay vi ipdom(0)=1 trong 1 chuoi tuan tu don gian 0->1->2->...,
        # lam MOI canh fall-through bi nham la control-dependency).
        ipdom: Dict[int, Optional[int]] = {}
        for n in all_nodes:
            cands = postdom[n] - {n}
            ipdom[n] = max(cands, key=lambda d: len(postdom[d])) if cands else None

        # --- Buoc 3: do sau trong cay post-dom (EXIT = goc, depth 0)
        depth: Dict[int, int] = {self.EXIT: 0}

        def get_depth(n, _guard=0):
            if n in depth:
                return depth[n]
            if _guard > len(all_nodes) + 5 or ipdom.get(n) is None:
                depth[n] = 0
                return 0
            d = get_depth(ipdom[n], _guard + 1) + 1
            depth[n] = d
            return d

        for n in all_nodes:
            get_depth(n)

        def lca(a, b):
            ga = a
            gb = b
            _guard = 0
            while depth.get(ga, 0) > depth.get(gb, 0) and _guard <= len(all_nodes) + 5:
                ga = ipdom.get(ga)
                _guard += 1
                if ga is None:
                    return self.EXIT
            _guard = 0
            while depth.get(gb, 0) > depth.get(ga, 0) and _guard <= len(all_nodes) + 5:
                gb = ipdom.get(gb)
                _guard += 1
                if gb is None:
                    return self.EXIT
            _guard = 0
            while ga != gb and _guard <= len(all_nodes) + 5:
                ga, gb = ipdom.get(ga), ipdom.get(gb)
                _guard += 1
                if ga is None or gb is None:
                    return self.EXIT
            return ga if ga is not None else self.EXIT

        def is_ancestor(anc, n):
            """anc co post-dominate n khong (anc la to tien cua n, ke ca
            chinh no, trong cay post-dom)."""
            cur = n
            _guard = 0
            while cur is not None and _guard <= len(all_nodes) + 5:
                if cur == anc:
                    return True
                cur = ipdom.get(cur)
                _guard += 1
            return False

        # --- Buoc 4: thuat toan chuan (Cytron et al. 1991, dua tren
        # Ferrante-Ottenstein-Warren): voi moi canh CFG (A->B) ma B KHONG
        # post-dominate A (tuc la co "duong khac" tu A khong qua B - day
        # chinh la DIEM RE NHANH that), di tu B nguoc len cay post-dom toi
        # (KHONG BAO GOM) LCA(A,B) - moi node tren duong do control-
        # dependent vao A.
        for a, succs in self.cfg_succ.items():
            for b in succs:
                if is_ancestor(b, a):
                    continue
                l = lca(a, b)
                w = b
                _guard = 0
                while w is not None and w != l and _guard <= len(all_nodes) + 5:
                    if w != self.EXIT:
                        self.edges.append((a, w, "control"))
                    w = ipdom.get(w)
                    _guard += 1


def _v4_call_name(node: Any) -> Optional[str]:
    """(FIX_V4) ten ham cua 1 FunctionCall goi truc tiep bang Identifier (require/assert/revert), nguoc lai None."""
    if get_type(node) != "FunctionCall":
        return None
    callee = node.get("expression") if not is_old_format(node) else \
        (get_children(node)[0] if get_children(node) else None)
    if get_type(callee) != "Identifier":
        return None
    return get_attr(callee, "value") or get_attr(callee, "name")


def _v4_expr_of(stmt: Any) -> Any:
    if get_type(stmt) != "ExpressionStatement":
        return None
    return stmt.get("expression") if not is_old_format(stmt) else \
        (get_children(stmt)[0] if get_children(stmt) else None)


def _v4_is_revert(stmt: Any) -> bool:
    t = get_type(stmt)
    if t in ("RevertStatement", "Throw"):
        return True
    return _v4_call_name(_v4_expr_of(stmt)) == "revert"


def _v4_is_guard(stmt: Any) -> bool:
    """(FIX_V4) require(...)/assert(...) hoac 'if (c) revert(...)/throw;' (khong else, than chi gom revert/throw)."""
    t = get_type(stmt)
    if t == "ExpressionStatement":
        return _v4_call_name(_v4_expr_of(stmt)) in ("require", "assert")
    if t == "IfStatement":
        _c, tb, fb = _if_branches(stmt)
        if tb is None or fb is not None:
            return False
        body = get_children(tb) if get_type(tb) == "Block" else [tb]
        return bool(body) and all(_v4_is_revert(b) for b in body)
    return False


_V4_CLOSE_RE = re.compile(r'^\s*\}[^{]*$')                 # dong bat dau bang '}' va khong mo ngoac moi
_V4_ELSE_OPEN_RE = re.compile(r'^\s*\}?\s*else\s*\{?\s*$|^\s*\{\s*$')


def _v4_brace_lines(pdg: "PDGBuilder", ids: Set[int]) -> Set[int]:
    """(FIX_V4) cac dong ngoac cau truc can them de van ban slice khep ngoac dung cho: voi moi statement dieu khien
    trong `ids` - dong '}' dong than vong lap / nhanh if, dong '} else {' / 'else {' va '}' cua nhanh else la Block;
    cong dong '}' ket thuc ham. Chi them dong chi gom ngoac/else (khong keo theo code khac)."""
    src = pdg.source_lines
    out: Set[int] = set()

    def line(ln):
        return src[ln - 1] if ln and 1 <= ln <= len(src) else None

    def s_line(n):
        return _src_start_line(n, pdg.line_offsets) if isinstance(n, dict) else None

    def e_line(n):
        return _src_end_line(n, pdg.line_offsets) if isinstance(n, dict) else None

    def add_close(blk):
        if get_type(blk) != "Block":
            return
        e = e_line(blk)
        if line(e) is not None and _V4_CLOSE_RE.match(line(e)):
            out.add(e)

    for n in ids:
        ast = pdg.node_ast.get(n)
        t = get_type(ast) if n in pdg.node_range else None
        if t in ("ForStatement", "WhileStatement", "DoWhileStatement"):
            add_close(_loop_body(ast))
        elif t == "IfStatement":
            _c, tb, fb = _if_branches(ast)
            if get_type(fb) == "Block":
                te, fs = (e_line(tb) if get_type(tb) == "Block" else None), s_line(fb)
                rng = list(range(te, fs + 1)) if te and fs and fs >= te else []
                if rng and all(line(x) is not None and (_V4_CLOSE_RE.match(line(x)) or _V4_ELSE_OPEN_RE.match(line(x))
                                                        or not line(x).strip()) for x in rng) \
                        and sum(line(x).count('{') - line(x).count('}') for x in rng) == 0:
                    out.update(rng)             # '} else {' (hoac '}' / 'else {' tach dong)
                    add_close(fb)
            else:
                add_close(tb)                   # khong else / else-if (dong '} else if (..) {' mo ngoac -> khong them)
    fn = pdg.func_node
    body = fn.get("body") if not is_old_format(fn) else \
        next((c for c in get_children(fn) if get_type(c) == "Block"), None)
    add_close(body)
    return out


def find_anchor_node(pdg: PDGBuilder, anchor_line: int) -> Optional[int]:
    """Tim node_id (statement) GAN NHAT voi anchor_line (dong <= anchor_line
    lon nhat, gan giong "statement chua dong nay") - khong tinh node param
    ao (-1)."""
    best_id, best_line = None, -1
    for nid, line in pdg.node_line.items():
        if nid == pdg._param_node_id:
            continue
        if line <= anchor_line and line > best_line:
            best_id, best_line = nid, line
    if best_id is not None:
        return best_id
    # fallback: node dau tien (gan nhat >= anchor_line)
    candidates = [(nid, line) for nid, line in pdg.node_line.items() if nid != pdg._param_node_id]
    if not candidates:
        return None
    return min(candidates, key=lambda x: abs(x[1] - anchor_line))[0]


def function_header_range(pdg: "PDGBuilder") -> Optional[Tuple[int, int]]:
    """(FIX_V3) (dong khai bao ham, dong mo than ham '{') - None neu ham khong co than."""
    fn = pdg.func_node
    body = fn.get("body") if not is_old_format(fn) else \
        next((c for c in get_children(fn) if get_type(c) == "Block"), None)
    if not isinstance(body, dict):
        return None
    s0 = pdg._src_start_line(fn)
    b0 = pdg._src_start_line(body)
    if not s0 or not b0 or b0 < s0:
        return None
    return (s0, b0)


def find_anchor_node_v3(pdg: "PDGBuilder", anchor_line: int) -> Tuple[Optional[int], str]:
    """(FIX_V3) node chua anchor_line THAT SU (khoang dong cua statement chua dong do, chon khoang
    hep nhat). Tra (node_id, 'stmt'); anchor tren header ham -> (param node, 'header'); anchor nam
    ngoai ham -> (None, 'outside'). Truoc day find_anchor_node lay 'statement gan nhat <= anchor'
    -> anchor tren header / ngoai ham (ham trung ten) bi gan vao 1 statement khong lien quan."""
    best, best_key = None, None
    for nid, (s0, e0) in pdg.node_range.items():
        if s0 <= anchor_line <= e0:
            key = (e0 - s0, nid)
            if best_key is None or key < best_key:
                best, best_key = nid, key
    if best is not None:
        return best, 'stmt'
    hdr = function_header_range(pdg)
    if hdr and hdr[0] <= anchor_line <= hdr[1]:
        return pdg._param_node_id, 'header'
    return None, 'outside'


def _reachable(edges_by_dir: Dict[int, List[int]], start: int, max_nodes: int = 500) -> Set[int]:
    """BFS tren danh sach ke (da dung huong san), gioi han so node de
    tranh blow-up voi ham cuc lon (hiem, phong thu)."""
    seen = {start}
    frontier = [start]
    while frontier and len(seen) < max_nodes:
        nxt = []
        for n in frontier:
            for m in edges_by_dir.get(n, []):
                if m not in seen:
                    seen.add(m)
                    nxt.append(m)
        frontier = nxt
    return seen


def pdg_slice(pdg: PDGBuilder, anchor_line: int) -> Tuple[List[int], Dict[str, int]]:
    """Tra ve (danh sach line number theo THU TU GOC thuoc slice, thong ke).
    Backward: di NGUOC edge (to->from search) tu anchor - lay node ma anchor
    PHU THUOC VAO. Forward: di XUOI edge (from->to) tu anchor - lay node
    PHU THUOC VAO anchor."""
    anchor_id = find_anchor_node(pdg, anchor_line)
    if anchor_id is None:
        return [], {"backward": 0, "forward": 0}

    forward_adj: Dict[int, List[int]] = {}
    backward_adj: Dict[int, List[int]] = {}
    for src, dst, _kind in pdg.edges:
        forward_adj.setdefault(src, []).append(dst)
        backward_adj.setdefault(dst, []).append(src)

    backward_set = _reachable(backward_adj, anchor_id)
    forward_set = _reachable(forward_adj, anchor_id)
    # HYBRID (2026-08-21): them cac statement CUNG BLOCK truc tiep voi
    # anchor (vd sibling trong cung than if/function) - vet lo hong cua
    # PDG thuan da phat hien qua test thuc te: external call dung TRUOC
    # dong state-write trong CUNG 1 block nhung khong data/control-
    # dependent voi nhau (Reentrancy CEI-violation kinh dien) se bi PDG
    # thuan BO SOT hoan toan. Chi lay CUNG BLOCK TRUC TIEP (khong de quy
    # sang block cha/con) de tranh keo qua nhieu noi dung khong lien quan.
    same_block_id = pdg.node_block.get(anchor_id)
    same_block_set = {nid for nid, bid in pdg.node_block.items() if bid == same_block_id} \
        if same_block_id is not None else set()
    all_ids = (backward_set | forward_set | same_block_set) - {pdg._param_node_id}
    lines = sorted({pdg.node_line[i] for i in all_ids if i in pdg.node_line})
    return lines, {
        "backward": len(backward_set), "forward": len(forward_set),
        "same_block": len(same_block_set), "total_stmts": len(all_ids),
    }


def pdg_slice_v3(pdg: "PDGBuilder", anchor_line: int) -> Tuple[List[int], Dict[str, Any]]:
    """(FIX_V3) nhu pdg_slice nhung: anchor = statement CHUA anchor_line (find_anchor_node_v3), moi
    statement dua vao slice bang TAT CA cac dong cua no, anchor tren header ham -> slice tu param
    node (forward) + cac statement cap ngoai cung cua than ham + chinh header."""
    anchor_id, mode = find_anchor_node_v3(pdg, anchor_line)
    if anchor_id is None:
        return [], {"reason": "anchor_outside_function"}
    forward_adj: Dict[int, List[int]] = {}
    backward_adj: Dict[int, List[int]] = {}
    for src, dst, _kind in pdg.edges:
        forward_adj.setdefault(src, []).append(dst)
        backward_adj.setdefault(dst, []).append(src)
    backward_set = _reachable(backward_adj, anchor_id)
    forward_set = _reachable(forward_adj, anchor_id)
    if mode == 'header':
        # block cap ngoai cung cua than ham = block cua statement dau tien
        first = min((nid for nid in pdg.node_range), key=lambda n: pdg.node_range[n][0], default=None)
        same_block_id = pdg.node_block.get(first) if first is not None else None
    else:
        same_block_id = pdg.node_block.get(anchor_id)
    same_block_set = {nid for nid, bid in pdg.node_block.items() if bid == same_block_id} \
        if same_block_id is not None else set()
    all_ids = (backward_set | forward_set | same_block_set) - {pdg._param_node_id}
    if FIX_V4 and mode == 'header':
        all_ids = set(pdg.node_range) - {pdg._param_node_id}   # (FIX_V4) header = ca ham: moi statement o moi do sau
    line_set: Set[int] = set()
    for i in all_ids:
        if i in pdg.node_range:
            s0, e0 = pdg.node_range[i]
            line_set.update(range(s0, e0 + 1))
        elif i in pdg.node_line:
            line_set.add(pdg.node_line[i])
    if mode == 'header':
        hdr = function_header_range(pdg)
        anchor_range = hdr
        line_set.update(range(hdr[0], hdr[1] + 1))
    else:
        anchor_range = pdg.node_range[anchor_id]
    if FIX_V4:
        line_set |= _v4_brace_lines(pdg, all_ids)
    return sorted(line_set), {
        "backward": len(backward_set), "forward": len(forward_set),
        "same_block": len(same_block_set), "total_stmts": len(all_ids),
        "anchor_range": anchor_range, "anchor_mode": mode,
    }


def extract_pdg_slice_text(source_code: str, func_node: Dict[str, Any], anchor_line: int) -> Tuple[Optional[str], Dict[str, Any]]:
    """Ham tien loi chinh: xay PDG cho func_node, cat slice quanh anchor_line,
    tra ve (slice_text, stats). slice_text co dinh dang 1 dong = 1 statement
    trong slice (giu nguyen thu tu goc), None neu that bai (func_node
    khong hop le, khong co statement nao...) - caller PHAI fallback ve
    token-window neu None."""
    if FIX_V3:
        return _extract_pdg_slice_text_v3(source_code, func_node, anchor_line)
    try:
        pdg = PDGBuilder(func_node, source_code).build()
        if not pdg.node_line or len(pdg.node_line) <= 1:
            return None, {"reason": "empty_function"}
        lines, stats = pdg_slice(pdg, anchor_line)
        if not lines:
            return None, {"reason": "empty_slice"}
        src_lines = source_code.split("\n")
        text_lines = [src_lines[ln - 1] for ln in lines if 1 <= ln <= len(src_lines)]

        # FIX (2026-08-27): PDG-based slicing never inserted <VULN_START>/
        # <VULN_END> — only the anchor-window fallback (_slice_by_anchor_
        # improved, anchor_slicing_integration.py) did. Since PDG is now
        # the primary slicing path (2026-08-21), measured on the finished
        # v3 corpus this left 62-98% of samples per vulnerability class
        # with NO marker at all. Mark the anchor's own line here too, same
        # convention as the anchor-window path, so the model always gets
        # an explicit positional signal for the suspicious line regardless
        # of which slicing method produced the sample.
        anchor_id = find_anchor_node(pdg, anchor_line)
        marked_line = pdg.node_line.get(anchor_id) if anchor_id is not None else None
        if marked_line is not None and marked_line in lines:
            idx = lines.index(marked_line)
            text_lines[idx] = f"<VULN_START> {text_lines[idx]} <VULN_END>"

        slice_text = "\n".join(text_lines)
        stats["num_lines"] = len(lines)
        stats["lines"] = list(lines)   # (2026-11-11) so dong (cua source_code) nam trong slice
        return slice_text, stats
    except Exception as e:
        return None, {"reason": f"exception:{type(e).__name__}:{e}"}


def _extract_pdg_slice_text_v3(source_code: str, func_node: Dict[str, Any], anchor_line: int) -> Tuple[Optional[str], Dict[str, Any]]:
    """(FIX_V3) ban cua extract_pdg_slice_text: statement nhieu dong lay du cac dong; <VULN_START>
    dat truoc dong dau va <VULN_END> sau dong cuoi cua statement CHUA anchor_line; anchor tren header
    ham -> slice co header va marker boc header; anchor ngoai ham -> None ('anchor_outside_function',
    caller roi ve cua so token quanh dung dong anchor)."""
    try:
        pdg = PDGBuilder(func_node, source_code).build()
        if not pdg.node_range:
            return None, {"reason": "empty_function"}
        lines, stats = pdg_slice_v3(pdg, anchor_line)
        if not lines:
            return None, stats if stats.get("reason") else {"reason": "empty_slice"}
        src_lines = source_code.split("\n")
        lines = [ln for ln in lines if 1 <= ln <= len(src_lines)]
        text_lines = [src_lines[ln - 1] for ln in lines]
        a0, a1 = stats["anchor_range"]
        if a0 in lines and a1 in lines:
            i0, i1 = lines.index(a0), lines.index(a1)
            text_lines[i0] = f"<VULN_START> {text_lines[i0]}"
            text_lines[i1] = f"{text_lines[i1]} <VULN_END>"
        stats["num_lines"] = len(lines)
        stats["lines"] = list(lines)
        return "\n".join(text_lines), stats
    except Exception as e:
        return None, {"reason": f"exception:{type(e).__name__}:{e}"}


# -------------------------------------------------------------------------
# INTERPROCEDURAL (2026-08-21, nang cap len DA TANG) - mo rong bang
# FunctionCallGraph co san (functionCallGraph.py), xap xi Algorithm 2
# buoc 7-8 cua SySeVR ("noi interprocedural forward/backward slice tu cac
# ham duoc goi/goi no"). BFS qua nhieu tang (mac dinh max_depth=2, vd
# A->B->C van bat duoc, khong chi A<->B nhu ban 1-hop truoc), CO gioi han
# tong so ham + tong do dai + chong vong lap (ham de quy/goi vong tron) de
# tranh phinh to khong kiem soat. Day la XAP XI THUC TE, khong phai
# interprocedural PDG day du nhu paper (noi CHINH XAC tai diem goi ham),
# nhung du de model thay ngu canh ham lien quan qua nhieu lop goi.
# -------------------------------------------------------------------------

def _extract_function_body_text(source_code: str, func_node: Dict[str, Any]) -> Optional[str]:
    """Cat nguyen van ban cua 1 ham tu 'src' offset (start:length:fileIndex)
    - don gian, tin cay, dung truc tiep tu AST (khong can duyet lai)."""
    src = func_node.get("src")
    if not isinstance(src, str):
        return None
    try:
        parts = src.split(":")
        start, length = int(parts[0]), int(parts[1])
    except (ValueError, IndexError):
        return None
    if FIX_V3:   # offset theo BYTE UTF-8
        b = source_code.encode('utf-8')
        if start < 0 or length <= 0 or start + length > len(b):
            return None
        return b[start:start + length].decode('utf-8', 'replace')
    if start < 0 or length <= 0 or start + length > len(source_code):
        return None
    return source_code[start:start + length]


def _node_line_span(source_code: str, node: Dict[str, Any]) -> List[int]:
    """(FIX_V3) cac dong (1-indexed) ma 'src' (offset BYTE) cua node phu."""
    try:
        st, ln = (int(x) for x in node.get("src").split(":")[:2])
    except Exception:
        return []
    b = source_code.encode("utf-8")
    s0 = b.count(b"\n", 0, st) + 1
    return list(range(s0, s0 + b.count(b"\n", st, st + max(0, ln)) + 1))


def _mentions(ast_node: Any, name: str, _d: int = 0) -> bool:
    """(SLICE_TRIM) node con chua Identifier/MemberAccess ten `name` (AST cu va moi)."""
    if _d > 60 or not isinstance(ast_node, dict):
        return False
    t = get_type(ast_node)
    if t == "Identifier" and get_attr(ast_node, "name" if not is_old_format(ast_node) else "value") == name:
        return True
    if t == "MemberAccess" and (get_attr(ast_node, "memberName") == name or get_attr(ast_node, "member_name") == name):
        return True
    return any(_mentions(c, name, _d + 1) for c in get_children(ast_node))


_EXT_CALL_TEXT_RE = re.compile(r'\.\s*(?:call|send|transfer|delegatecall|staticcall|callcode)\b|\.value\s*\(|'
                               r'\bselfdestruct\b|\bsuicide\b|\bassembly\b')


def _lvalue_base_name(node: Any, _d: int = 0) -> Optional[str]:
    """(SLICE_TRIM) ten bien GOC cua 1 lvalue: a[i].b -> 'a' (AST cu va moi)."""
    if _d > 30 or not isinstance(node, dict):
        return None
    t = get_type(node)
    if t == "Identifier":
        return get_attr(node, "name" if not is_old_format(node) else "value")
    if t in ("IndexAccess", "MemberAccess", "IndexRangeAccess"):
        base = (get_field(node, "baseExpression", "expression") if not is_old_format(node)
                else (get_children(node)[0] if get_children(node) else None))
        return _lvalue_base_name(base, _d + 1)
    if t == "TupleExpression":
        for c in get_children(node):
            n = _lvalue_base_name(c, _d + 1)
            if n:
                return n
    return None


def _local_names(func_node: Dict[str, Any]) -> Set[str]:
    """(SLICE_TRIM) ten tham so, bien tra ve va bien cuc bo khai bao trong ham."""
    out: Set[str] = set()
    stack = [(func_node, 0)]
    while stack:
        n, d = stack.pop()
        if d > 80 or not isinstance(n, dict):
            continue
        if get_type(n) == "VariableDeclaration":
            nm = get_attr(n, "name")
            if nm:
                out.add(nm)
        for c in get_children(n):
            stack.append((c, d + 1))
    return out


def _writes_state(ast_node: Any, locals_: Set[str], _d: int = 0) -> bool:
    """(SLICE_TRIM) statement co gan / ++ / -- / delete / push / pop len bien KHONG phai cuc bo."""
    if _d > 60 or not isinstance(ast_node, dict):
        return False
    t = get_type(ast_node)
    target = None
    if t == "Assignment":
        target = get_field(ast_node, "leftHandSide") if not is_old_format(ast_node) else \
            (get_children(ast_node)[0] if get_children(ast_node) else None)
    elif t == "UnaryOperation" and str(get_attr(ast_node, "operator")) in ("++", "--", "delete"):
        target = get_field(ast_node, "subExpression") if not is_old_format(ast_node) else \
            (get_children(ast_node)[0] if get_children(ast_node) else None)
    elif t == "MemberAccess" and (get_attr(ast_node, "memberName") in ("push", "pop") or
                                  get_attr(ast_node, "member_name") in ("push", "pop")):
        target = ast_node
    if target is not None:
        nm = _lvalue_base_name(target)
        if nm and nm not in locals_:
            return True
    return any(_writes_state(c, locals_, _d + 1) for c in get_children(ast_node))


def _trimmed_function_text(source_code: str, node: Dict[str, Any], mode: str,
                           target: Optional[str], reen_p4: bool = False) -> Tuple[Optional[str], List[int], Dict[str, int]]:
    """(SLICE_TRIM) van ban + dong cua phan LIEN QUAN cua ham phu. mode='caller': quanh cac statement goi
    `target`; mode='callee': phu thuoc tham so + return/require/revert. Loi/ham ngan -> nguyen ham."""
    full_lines = _node_line_span(source_code, node)
    src_lines = source_code.split("\n")
    def _full():
        txt = _extract_function_body_text(source_code, node)
        st = {"stmts": -1, "kept": -1}
        if reen_p4:
            st["essential"] = int(bool(_writes_state(node, _local_names(node)) or _EXT_CALL_TEXT_RE.search(txt or '')))
        return txt, full_lines, st
    try:
        pdg = PDGBuilder(node, source_code).build()
    except Exception:
        return _full()
    stmts = [n for n in pdg.node_range]
    if len(stmts) <= _TRIM_FULL_STMTS:
        return _full()
    fwd: Dict[int, List[int]] = {}
    bwd: Dict[int, List[int]] = {}
    for a, b, _k in pdg.edges:
        fwd.setdefault(a, []).append(b)
        bwd.setdefault(b, []).append(a)
    keep: Set[int] = set()
    if mode == "caller":
        seeds = [n for n in stmts if target and _mentions(pdg.node_ast[n], target)]
        if not seeds:
            return _full()
        for sd in seeds:
            keep |= _reachable(bwd, sd) | _reachable(fwd, sd)
            bid = pdg.node_block.get(sd)
            keep |= {n for n, b in pdg.node_block.items() if b == bid}
    else:
        keep |= _reachable(fwd, pdg._param_node_id)
        locals_ = _local_names(node)
        essential = False
        for n in stmts:
            t = get_type(pdg.node_ast[n])
            a0, a1 = pdg.node_range[n]
            txt = "\n".join(src_lines[a0 - 1:a1]) if a0 <= len(src_lines) else ''
            first = txt.lstrip()
            if t in ("Return", "RevertStatement", "Throw") or re.match(r'(require|assert|revert)\b', first):
                keep.add(n)
            # (review 2026-11-13) LUON giu ghi bien trang thai (vd 'bal[msg.sender] = 0;' sau .call.value()
            # o ham phu khong tham so), loi goi ngoai / chuyen tien / selfdestruct / assembly: day la
            # phu thuoc quyet dinh Reentrancy/CEI, khong duoc cat du khong phu thuoc tham so.
            if t not in CONTROL_TYPES and (_writes_state(pdg.node_ast[n], locals_) or _EXT_CALL_TEXT_RE.search(txt)):
                keep.add(n)
                essential = True
        if reen_p4:   # k2: cau emit khong mang thong tin quyet dinh Reentrancy
            keep = {n for n in keep if not (n in pdg.node_range and re.match(
                r'\s*emit\b', "\n".join(src_lines[pdg.node_range[n][0] - 1:pdg.node_range[n][1]])))}
        # statement dieu khien (if/for/while) bao quanh statement da giu -> giu (phu thuoc dieu khien)
        keep |= {a for a, b, k in pdg.edges if k == "control" and b in keep and a in pdg.node_range}
    keep.discard(pdg._param_node_id)
    lines: Set[int] = set()
    for n in keep:
        if n in pdg.node_range:
            a, b = pdg.node_range[n]
            lines.update(range(a, b + 1))
    if FIX_V4:   # (FIX_V4) dong ngoac cua for/if/else da giu (dong '}' cua ham van them ben duoi nhu cu)
        _fl = set(full_lines[-1:]) if full_lines else set()
        lines |= {l for l in _v4_brace_lines(pdg, keep) if l not in _fl}
    hdr = function_header_range(pdg)
    if hdr:
        lines.update(range(hdr[0], hdr[1] + 1))
    lines_l = sorted(l for l in lines if 1 <= l <= len(src_lines))
    if not lines_l:
        return _full()
    txt = "\n".join(src_lines[l - 1] for l in lines_l)
    if full_lines and full_lines[-1] not in lines:   # dong '}' ket thuc ham
        txt += "\n}"
    st = {"stmts": len(stmts), "kept": len(keep & set(stmts))}
    if reen_p4:
        st["essential"] = int(mode == "caller" or bool(locals().get("essential")))
    return txt, lines_l, st


def extract_pdg_slice_text_interprocedural(
    source_code: str,
    func_node: Dict[str, Any],
    anchor_line: int,
    func_name: str,
    call_graph: Optional[Dict[str, Any]] = None,
    reverse_graph: Optional[Dict[str, Any]] = None,
    func_name_to_node: Optional[Dict[str, Dict[str, Any]]] = None,
    max_extra_funcs: int = 4,
    max_total_chars: int = 6000,
    max_depth: int = 2,
    vuln_type: Optional[str] = None,
) -> Tuple[Optional[str], Dict[str, Any]]:
    """extract_pdg_slice_text() + noi them TOAN VAN cac ham lien quan qua
    call-graph, BFS toi da max_depth tang (vd A goi B goi C: voi
    max_depth=2, ca B lan C deu duoc noi, khong chi B nhu ban 1-hop cu),
    theo CA 2 chieu (callee: ham duoc goi, danh dau '// [CALLEE(d=k): ten]'
    voi k=do sau; caller: ham goi no, danh dau '// [CALLER(d=k): ten]').
    An toan: gioi han TONG so ham (max_extra_funcs, tinh chung ca callee+
    caller moi do sau, khong phai moi tang), TONG do dai (max_total_chars),
    va chong vong lap/de quy (visited-set, ham A->B->A hoac ham de quy
    truc tiep A->A khong bi duyet lai/tru anchor). Neu khong truyen
    call_graph/func_name_to_node: hanh vi giong het extract_pdg_slice_text()
    thuong (chi intraprocedural)."""
    base_text, stats = extract_pdg_slice_text(source_code, func_node, anchor_line)
    if base_text is None:
        return None, stats
    if not call_graph or not func_name_to_node:
        return base_text, stats

    extra_parts: List[str] = []
    extra_lines: Set[int] = set()
    total_len = len(base_text)
    visited = {func_name}

    kept_text = {func_name: base_text}   # (SLICE_TRIM) van ban DA GIU cua moi ham -> loc callee
    trim_stats = {"stmts": 0, "kept": 0, "skipped_unrelated_callee": 0, "skipped_library": 0,
                  "skipped_budget": 0, "appended": 0}
    appended_tokens = 0
    budget = _INTERPROC_BUDGET_CLASS.get(vuln_type, _INTERPROC_BUDGET) if vuln_type else _INTERPROC_BUDGET
    reen_p4 = REEN_P4_FIX and vuln_type == 'Reentrancy'
    if reen_p4:
        budget = _REEN_P4_BUDGET                      # k1
        trim_stats.update({"skipped_view": 0, "skipped_nonessential": 0, "skipped_dup": 0})
    appended_bodies: Set[str] = set()                 # k3

    def _bfs_collect(start_names, adjacency, tag):
        nonlocal total_len, appended_tokens
        # (FIX_V3) thu tu xac dinh: call graph tra ve set -> thu tu ham phu (va ham nao lot vao gioi han
        # 4 ham / ngan sach) thay doi giua 2 lan chay cung du lieu (do duoc 12/127 slice khac nhau tren 20 file).
        frontier = [(n, 1, func_name) for n in (sorted(start_names) if FIX_V3 else start_names)]
        while frontier and len(extra_parts) < max_extra_funcs and total_len < max_total_chars:
            other_name, depth, parent = frontier.pop(0)
            if other_name in visited:
                continue
            if SLICE_TRIM and tag == "CALLEE" and not re.search(
                    r'\b' + re.escape(other_name) + r'\s*\(', kept_text.get(parent, '')):
                trim_stats["skipped_unrelated_callee"] += 1   # chi duoc goi tu statement da bi cat bo
                continue
            visited.add(other_name)
            other_node = func_name_to_node.get(other_name)
            if SLICE_TRIM and other_node is not None and tag == "CALLEE" and \
                    _is_library_function(source_code, other_node, other_name):
                trim_stats["skipped_library"] += 1
                continue
            if other_node is not None:
                if reen_p4 and tag == "CALLEE" and (str(get_attr(other_node, "stateMutability")) in ("view", "pure")
                                                    or get_attr(other_node, "constant") is True):
                    trim_stats["skipped_view"] += 1          # k2: callee view/pure khong ghi trang thai
                    other_node = None
            if other_node is not None:
                if SLICE_TRIM:
                    body_text, _tl, _ts = _trimmed_function_text(
                        source_code, other_node, "caller" if tag == "CALLER" else "callee",
                        parent if tag == "CALLER" else None, reen_p4=reen_p4)
                else:
                    body_text = _extract_function_body_text(source_code, other_node)
                if reen_p4 and body_text and tag == "CALLEE" and not _ts.get("essential", 1):
                    trim_stats["skipped_nonessential"] += 1  # k2: khong con ghi trang thai / loi goi ngoai
                    body_text = None
                if reen_p4 and body_text:
                    _key = re.sub(r'\s+', ' ', body_text).strip()
                    if _key in appended_bodies:
                        trim_stats["skipped_dup"] += 1       # k3
                        body_text = None
                    else:
                        appended_bodies.add(_key)
                if body_text and body_text.strip() and SLICE_TRIM and budget > 0:
                    _nt = _est_tokens(body_text)
                    if appended_tokens + _nt > budget:
                        trim_stats["skipped_budget"] += 1
                        body_text = None
                    else:
                        appended_tokens += _nt
                if body_text and body_text.strip():
                    chunk = f"// [{tag}(d={depth}): {other_name}]\n{body_text}"
                    if total_len + len(chunk) <= max_total_chars:
                        extra_parts.append(chunk)
                        total_len += len(chunk)
                        if SLICE_TRIM:
                            trim_stats["appended"] += 1
                            extra_lines.update(_tl)
                            kept_text[other_name] = body_text
                            if _ts["stmts"] > 0:
                                trim_stats["stmts"] += _ts["stmts"]; trim_stats["kept"] += _ts["kept"]
                        elif FIX_V3:   # (FIX_V3) dong file goc cua than ham duoc noi them -> slice_lines
                            extra_lines.update(_node_line_span(source_code, other_node))
                    else:
                        continue
            if depth < max_depth:
                _nx = adjacency.get(other_name, []) or []
                for nxt in (sorted(_nx) if FIX_V3 else _nx):
                    if nxt not in visited:
                        frontier.append((nxt, depth + 1, other_name))

    _bfs_collect(call_graph.get(func_name, []) or [], call_graph, "CALLEE")
    _bfs_collect((reverse_graph or {}).get(func_name, []) or [], reverse_graph or {}, "CALLER")

    if extra_parts:
        stats["interprocedural_funcs_added"] = len(extra_parts)
        if FIX_V3:
            stats["extra_lines"] = sorted(extra_lines)
    if SLICE_TRIM:
        stats["trim"] = dict(trim_stats)
    if extra_parts:
        return base_text + "\n" + "\n".join(extra_parts), stats
    return base_text, stats
