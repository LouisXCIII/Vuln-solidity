#!/usr/bin/env python3
"""
solidity_cfg_dfg_builder.py
================================================================================
Port sang Solidity cua y tuong CFGBuilder.py / DFGBuilder_v2.py (khoa AI_SEC,
dung libclang cho C++) - nhung dung solc AST (qua solidityAST.py da co san
trong project, KHONG dung libclang vi khong parse duoc Solidity).

QUAN TRONG - 2 dinh dang AST cua solc, PHAI xu ly ca 2:
  - solc < 0.5.x (AST cu):  node co "name" (= node type), "children" (list),
    "attributes" (dict) cho cac field nhu operator/value/member_name.
  - solc >= 0.5.x (compact-AST): node co "nodeType" truc tiep, cac field
    (vd "condition", "trueBody", "leftHandSide") la KEY RIENG tren node,
    khong gom chung vao "children".
  Ham get_type()/get_children() ben duoi hop nhat ca 2 dang (dua theo logic
  da co trong solidityAST.py::_extract_all_nodes - xem comment FIX
  2026-08-14 o do ve bug traverse 2 lan neu khong loai "children" khoi vong
  lap chung -> blow-up mu voi do sau AST). Ham nay AP DUNG DUNG BAI HOC DO:
  neu la AST cu (co "children"), CHI di theo "children"; neu la AST moi,
  di theo cac key con (dict/list) TRU "src"/"id"/"attributes"/"children".
  Khong bao gio lam CA HAI cho cung 1 node.

MUC DICH: sinh CFG (control-flow) + DFG (data-flow, SSA-based) THEO TUNG
HAM (function-scoped, giong cach xu ly hien tai cua pipeline la per-function),
roi rut ra cac scalar feature MOI (giau thong tin hon dem tho hien tai):

  CFG:
    cfg_num_nodes, cfg_num_edges, cfg_num_branches (if/loop),
    cfg_cyclomatic_complexity (E - N + 2, CHUAN McCabe - khac voi
    graph_cyclomatic_complexity hien tai dang la uoc luong tho qua dem
    tu khoa), cfg_max_depth (do sau long nhau if/loop)

  DFG:
    dfg_num_vars (so bien phan biet co SSA), dfg_num_def_use_edges,
    dfg_avg_def_use_chain_length, dfg_num_external_call_taint (so canh
    data-flow di TOI 1 external call - proxy tho cho "du lieu chua kiem
    tra chay toi call nguy hiem", huu ich cho Reentrancy/TOD)

CACH DUNG (single-file test):
    python3 solidity_cfg_dfg_builder.py --file Dataset/Reentrancy/xxx.sol

Chua tich hop vao main_anchor_COMPLETE.py - day la BUOC PROTOTYPE de kiem
tra tinh dung/toc do truoc khi quyet dinh tich hop (se can chay lai FULL
corpus 75,798 file + lai dedup/near-dup/split neu tich hop that).
================================================================================
"""
import argparse
import logging
import os as _os_fixv4
import time
from typing import Any, Dict, List, Optional, Tuple

# (2026-12-07) PIPELINE_FIX_V4=1: _rvalue_refs nhanh MemberAccess de quy vao phan GOC (vd 'investors[winner].transfer'
# -> them 'investors[winner]', 'winner'), truoc day bien trong phan goc bi bo -> mat canh data. Mac dinh TAT = cong thuc v11.
FIX_V4 = _os_fixv4.environ.get('PIPELINE_FIX_V4', '0') == '1'

# -------------------------------------------------------------------------
# GENERIC AST ACCESSORS - hop nhat AST cu/moi, tranh bug traverse-2-lan
# -------------------------------------------------------------------------

def get_type(node: Any) -> str:
    """Tra ve node type, hoat dong voi ca AST cu (key 'name') va moi (key
    'nodeType')."""
    if not isinstance(node, dict):
        return ""
    return node.get("nodeType") or node.get("name") or ""


def get_attr(node: Dict[str, Any], key: str, default=None):
    """Doc 1 thuoc tinh cua node - AST moi: node[key] truc tiep. AST cu:
    node['attributes'][key]. BUG FIX: uu tien 'attributes' TRUOC neu co -
    vi AST cu dung key top-level 'name' de luu NODE TYPE (vd
    'FunctionDefinition'), khong phai ten thuc su - ten thuc su nam trong
    attributes['name']. Neu kiem tra top-level truoc se tra nham node
    type thay vi ten that (da phat hien qua test thuc te: get_attr(fn,
    'name') tra ve 'FunctionDefinition' thay vi ten ham)."""
    attrs = node.get("attributes")
    if isinstance(attrs, dict) and key in attrs:
        return attrs[key]
    if key in node:
        return node[key]
    return default


def get_children(node: Any) -> List[Dict[str, Any]]:
    """Tra ve list cac node con TRUC TIEP - DUNG Y HET 1 CACH cho moi node
    (khong bao gio lay ca 'children' LAN cac key khac cung luc - xem bai
    hoc FIX 2026-08-14 trong solidityAST.py)."""
    if not isinstance(node, dict):
        return []
    # AST cu: co key "children" -> CHI dung key nay
    if "children" in node and isinstance(node["children"], list):
        return [c for c in node["children"] if isinstance(c, dict)]
    # AST moi: gom cac dict/list con tu MOI key khac (tru id/src/attributes)
    out: List[Dict[str, Any]] = []
    for key, value in node.items():
        if key in ("id", "src", "attributes", "nodeType", "name"):
            continue
        if isinstance(value, dict):
            out.append(value)
        elif isinstance(value, list):
            out.extend(v for v in value if isinstance(v, dict))
    return out


def get_field(node: Dict[str, Any], *names: str) -> Optional[Dict[str, Any]]:
    """Lay 1 field con CU THE theo ten (vd 'condition', 'trueBody') - chi
    hoat dong tren AST moi (nodeType-style, field la key rieng). Voi AST
    cu, field nay se nam trong 'children' theo THU TU CO DINH tuy loai
    statement - ham gian nay CHI dung cho AST moi; caller can fallback
    sang positional-in-children cho AST cu (xem _if_branches, _loop_body)."""
    for n in names:
        v = node.get(n)
        if isinstance(v, dict):
            return v
    return None


def is_old_format(node: Dict[str, Any]) -> bool:
    return "children" in node and isinstance(node.get("children"), list)


# -------------------------------------------------------------------------
# STATEMENT-LEVEL DISPATCH (thong nhat ten node type moi vs cu - giong het
# nhau giua 2 dinh dang solc tu truoc gio, khong doi)
# -------------------------------------------------------------------------

CONTROL_TYPES = {"IfStatement", "ForStatement", "WhileStatement", "DoWhileStatement"}
TERMINAL_TYPES = {"Return", "Throw", "RevertStatement", "Break", "Continue"}


class CFG:
    def __init__(self):
        self.nodes: List[Tuple[str, str]] = []
        self.edges: List[Tuple[str, str]] = []
        self._counter = 0

    def new_node(self, label: str) -> str:
        nid = f"N{self._counter}"
        self._counter += 1
        self.nodes.append((nid, label))
        return nid

    def add_edge(self, src: str, dst: str):
        if src and dst:
            self.edges.append((src, dst))


def _if_branches(node: Dict[str, Any]) -> Tuple[Optional[Dict], Optional[Dict], Optional[Dict]]:
    """Tra ve (condition, trueBody, falseBody) - ca AST cu va moi.
    AST moi: field truc tiep. AST cu: children theo thu tu
    [condition, trueBody, (falseBody)]."""
    if not is_old_format(node):
        return (get_field(node, "condition"), get_field(node, "trueBody"),
                get_field(node, "falseBody"))
    ch = get_children(node)
    cond = ch[0] if len(ch) > 0 else None
    true_body = ch[1] if len(ch) > 1 else None
    false_body = ch[2] if len(ch) > 2 else None
    return cond, true_body, false_body


def _loop_body(node: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not is_old_format(node):
        return get_field(node, "body")
    ch = get_children(node)
    return ch[-1] if ch else None  # body luon la child cuoi (sau init/cond/loopExpr)


def build_cfg_for_function(func_node: Dict[str, Any]) -> CFG:
    """Dung CFG cho 1 FunctionDefinition node - duyet than ham (body),
    theo tung Statement, tao nhanh cho if/loop, ket noi tuan tu."""
    cfg = CFG()

    def visit_block(node: Dict[str, Any], entry: Optional[str]) -> Optional[str]:
        """Duyet 1 Block (list statement tuan tu), tra ve node CFG cuoi
        cung (de noi tiep), hoac None neu block ket thuc bang terminal
        (return/throw/break/continue - khong con luong tiep theo)."""
        current = entry
        for stmt in get_children(node):
            t = get_type(stmt)
            if t == "Block":
                current = visit_block(stmt, current)
                if current is None:
                    return None
            elif t in CONTROL_TYPES:
                current = visit_control(stmt, current)
                if current is None:
                    return None
            elif t in TERMINAL_TYPES:
                label = t.upper()
                nid = cfg.new_node(label)
                cfg.add_edge(current, nid)
                return None  # terminal - khong co luong tiep theo trong block nay
            elif t == "ExpressionStatement":
                # Kiem tra co phai external call khong (danh dau rieng cho DFG dung sau)
                label = "EXPR"
                if _contains_call(stmt):
                    label = "CALL"
                nid = cfg.new_node(label)
                cfg.add_edge(current, nid)
                current = nid
            elif t in ("VariableDeclarationStatement",):
                nid = cfg.new_node("VAR_DECL")
                cfg.add_edge(current, nid)
                current = nid
            # cac statement type khac (Emit, InlineAssembly, ...) bo qua o
            # muc CFG tho (khong tao nhanh, khong anh huong control-flow)
        return current

    def visit_control(node: Dict[str, Any], entry: Optional[str]) -> Optional[str]:
        t = get_type(node)
        if t == "IfStatement":
            cond, true_body, false_body = _if_branches(node)
            cond_id = cfg.new_node("IF")
            cfg.add_edge(entry, cond_id)
            true_end = visit_block(true_body, cond_id) if true_body else cond_id
            false_end = visit_block(false_body, cond_id) if false_body else cond_id
            join = cfg.new_node("ENDIF")
            if true_end:
                cfg.add_edge(true_end, join)
            if false_end and false_body:
                cfg.add_edge(false_end, join)
            elif not false_body:
                cfg.add_edge(cond_id, join)  # fall-through khi khong co else
            return join if (true_end or false_end) else None
        elif t in ("ForStatement", "WhileStatement", "DoWhileStatement"):
            loop_id = cfg.new_node("LOOP")
            cfg.add_edge(entry, loop_id)
            body = _loop_body(node)
            body_end = visit_block(body, loop_id) if body else loop_id
            if body_end:
                cfg.add_edge(body_end, loop_id)  # back-edge (vong lap)
            exit_id = cfg.new_node("LOOP_EXIT")
            cfg.add_edge(loop_id, exit_id)
            return exit_id
        return entry

    entry = cfg.new_node(f"FUNC {get_attr(func_node, 'name', '')}")
    body = get_field(func_node, "body") if not is_old_format(func_node) else \
        next((c for c in get_children(func_node) if get_type(c) == "Block"), None)
    if body:
        visit_block(body, entry)
    return cfg


def _contains_call(node: Any, depth: int = 0) -> bool:
    """True neu subtree co FunctionCall toi dia chi ben ngoai (external
    call proxy tho: '.call', '.send', '.transfer', hoac FunctionCall bat
    ky - dung o day de gan nhan CFG node 'CALL', khong phan biet sau)."""
    if depth > 12 or not isinstance(node, dict):
        return False
    if get_type(node) == "FunctionCall":
        return True
    return any(_contains_call(c, depth + 1) for c in get_children(node))


def cfg_metrics(cfg: CFG) -> Dict[str, float]:
    n = len(cfg.nodes)
    e = len(cfg.edges)
    n_branches = sum(1 for _, label in cfg.nodes if label in ("IF", "LOOP"))
    # McCabe cyclomatic complexity chuan: E - N + 2 (cho 1 connected component)
    complexity = max(1, e - n + 2) if n else 1
    return {
        "cfg_num_nodes": n,
        "cfg_num_edges": e,
        "cfg_num_branches": n_branches,
        "cfg_cyclomatic_complexity": complexity,
    }


# -------------------------------------------------------------------------
# DFG (SSA-based, port tu DFGBuilder_v2.py sang Solidity)
# -------------------------------------------------------------------------

class DFG:
    def __init__(self):
        self.nodes = set()
        self.edges = set()  # (src, dst, label)

    def add_node(self, n):
        self.nodes.add(n)

    def add_edge(self, src, dst, label=""):
        if src and dst:
            self.edges.add((src, dst, label))


def _lvalue_key(node: Any) -> Optional[str]:
    """Tra ve 1 KHOA duy nhat cho 1 lvalue (ve trai phep gan). Identifier ->
    ten bien don gian. IndexAccess/MemberAccess (mapping/array/struct,
    RAT PHO BIEN trong Solidity - vd balances[msg.sender]) -> coi CA
    BIEU THUC la 1 "SLOT" rieng ('base[idx]'/'base.member'), KHONG tach
    thanh nhieu bien bi ghi nhu truoc (BUG da phat hien qua test thuc te:
    _transfer co 5 bien nhung 0 def-use edge, vi 'balanceOf[_from] =' bi
    hieu nham la ghi CA 'balanceOf' LAN '_from')."""
    if not isinstance(node, dict):
        return None
    t = get_type(node)
    if t == "Identifier":
        return get_attr(node, "value") or get_attr(node, "name")
    if t == "IndexAccess":
        ch = get_children(node)
        base = ch[0] if len(ch) > 0 else None
        idx = ch[1] if len(ch) > 1 else None
        base_key = _lvalue_key(base) if base else "?"
        idx_ids = _extract_identifiers(idx) if idx else []
        return f"{base_key}[{idx_ids[0] if idx_ids else '?'}]"
    if t == "MemberAccess":
        base = get_children(node)[0] if get_children(node) else None
        member = get_attr(node, "member_name") or get_attr(node, "memberName") or "?"
        base_key = _lvalue_key(base) if base else "?"
        return f"{base_key}.{member}"
    ids = _extract_identifiers(node)
    return ids[0] if ids else None


def _rvalue_refs(node: Any, depth: int = 0) -> List[str]:
    """Tra ve list 'reference key' duoc DOC trong 1 bieu thuc - dung
    CHUNG quy uoc dat ten voi _lvalue_key (vd 'balanceOf[_from]') de
    def-use edge KHOP DUNG giua noi GHI (LHS) va noi DOC (RHS) cung 1
    'slot' (BUG da phat hien: RHS truoc day dung _extract_identifiers()
    tra ve ten don le nhu 'balanceOf'/'_from' rieng le, khong bao gio
    khop voi khoa composite 'balanceOf[_from]' ma LHS dang ky trong
    last_def -> moi def-use edge qua mapping deu bi mat, dfg_num_vars>0
    nhung dfg_num_def_use_edges=0 gan nhu moi ham co mapping).
    Voi IndexAccess/MemberAccess: emit CA composite key CHINH NO (coi
    nhu 1 lan doc slot do) LAN cac ref con trong phan index (vd '_from'
    cung la 1 bien duoc doc doc lap)."""
    if depth > 20 or not isinstance(node, dict):
        return []
    t = get_type(node)
    if t == "Identifier":
        name = get_attr(node, "value") or get_attr(node, "name")
        return [name] if name else []
    if t == "IndexAccess":
        ch = get_children(node)
        idx = ch[1] if len(ch) > 1 else None
        key = _lvalue_key(node)
        out = [key] if key else []
        if idx is not None:
            out += _rvalue_refs(idx, depth + 1)
        return out
    if t == "MemberAccess":
        key = _lvalue_key(node)
        if FIX_V4:   # (FIX_V4) + cac bien doc trong phan goc
            base = node.get("expression") if not is_old_format(node) else \
                (get_children(node)[0] if get_children(node) else None)
            return ([key] if key else []) + (_rvalue_refs(base, depth + 1) if base is not None else [])
        return [key] if key else []
    out: List[str] = []
    for c in get_children(node):
        out.extend(_rvalue_refs(c, depth + 1))
    return out


def _lvalue_reads(node: Any) -> List[str]:
    """Cac bien duoc DOC ben trong 1 lvalue phuc tap - vd index cua
    IndexAccess ('_from' trong balanceOf[_from]) - KHONG gom base
    container (base la phan dang duoc GHI, xu ly rieng qua _lvalue_key)."""
    if not isinstance(node, dict):
        return []
    t = get_type(node)
    if t == "IndexAccess":
        ch = get_children(node)
        idx = ch[1] if len(ch) > 1 else None
        return _rvalue_refs(idx) if idx else []
    return []


def _extract_identifiers(node: Any, depth: int = 0) -> List[str]:
    """Thu thap ten bien (Identifier) trong 1 subtree."""
    if depth > 20 or not isinstance(node, dict):
        return []
    out = []
    if get_type(node) == "Identifier":
        name = get_attr(node, "value") or get_attr(node, "name")
        if name:
            out.append(name)
    for c in get_children(node):
        out.extend(_extract_identifiers(c, depth + 1))
    return out


def _function_parameters(func_node: Dict[str, Any]) -> List[str]:
    """Lay ten cac tham so cua ham tu ParameterList dau tien (ca AST cu/moi)."""
    if not is_old_format(func_node):
        params = get_field(func_node, "parameters")
        decls = (params.get("parameters") if isinstance(params, dict) else None) or []
    else:
        param_list = next((c for c in get_children(func_node) if get_type(c) == "ParameterList"), None)
        decls = get_children(param_list) if param_list else []
    return [get_attr(d, "name") for d in decls if isinstance(d, dict) and get_attr(d, "name")]


def build_dfg_for_function(func_node: Dict[str, Any]) -> DFG:
    dfg = DFG()
    var_version: Dict[str, int] = {}
    last_def: Dict[str, str] = {}

    def new_version(var: str) -> str:
        var_version[var] = var_version.get(var, 0) + 1
        return f"{var}_{var_version[var]}"

    # BUG FIX: seed last_def voi THAM SO HAM - tham so chi duoc DOC (khong
    # bao gio duoc GAN lai trong VariableDeclarationStatement/Assignment)
    # nen truoc day KHONG BAO GIO xuat hien trong last_def -> moi def-use
    # edge tu tham so (RAT PHO BIEN, vd 'balanceOf[_from] -= _value') bi
    # mat toan bo. Tao 1 SSA "nguon" (_param) cho moi tham so truoc khi
    # duyet than ham.
    for pname in _function_parameters(func_node):
        src = f"{pname}_param"
        dfg.add_node(src)
        last_def[pname] = src

    def visit(node: Any, depth: int = 0):
        if depth > 40 or not isinstance(node, dict):
            return
        t = get_type(node)

        if t == "VariableDeclarationStatement":
            if not is_old_format(node):
                decls = node.get("declarations") or []
                init_val = get_field(node, "initialValue")
            else:
                # AST cu: "children" = [VariableDeclaration..., <initExpr>]
                # - initExpr (neu co) luon la child CUOI CUNG va co type
                # KHAC "VariableDeclaration". Neu child cuoi cung cung la
                # VariableDeclaration thi khong co initializer.
                ch = get_children(node)
                if ch and get_type(ch[-1]) != "VariableDeclaration":
                    decls, init_val = ch[:-1], ch[-1]
                else:
                    decls, init_val = ch, None
            rhs_vars = _rvalue_refs(init_val) if init_val else []
            for d in (decls or []):
                if not isinstance(d, dict):
                    continue
                name = get_attr(d, "name")
                if not name:
                    continue
                ssa = new_version(name)
                dfg.add_node(ssa)
                for r in rhs_vars:
                    if r in last_def:
                        dfg.add_edge(last_def[r], ssa, "init")
                last_def[name] = ssa

        elif t == "Assignment":
            lhs = get_field(node, "leftHandSide") if not is_old_format(node) else \
                (get_children(node)[0] if get_children(node) else None)
            rhs = get_field(node, "rightHandSide") if not is_old_format(node) else \
                (get_children(node)[1] if len(get_children(node)) > 1 else None)
            operator = get_attr(node, "operator", "=")
            rhs_vars = _rvalue_refs(rhs) if rhs else []
            if lhs is not None:
                lv_key = _lvalue_key(lhs)
                lv_index_reads = _lvalue_reads(lhs)  # vd '_from' trong balanceOf[_from]
                if lv_key:
                    old_ssa = last_def.get(lv_key)  # doc TRUOC khi ghi de (can cho compound op)
                    new_ssa = new_version(lv_key)
                    dfg.add_node(new_ssa)
                    for rv in rhs_vars:
                        if rv in last_def:
                            dfg.add_edge(last_def[rv], new_ssa, "data")
                    for iv in lv_index_reads:
                        if iv in last_def:
                            dfg.add_edge(last_def[iv], new_ssa, "index")
                    if operator != "=" and old_ssa:
                        # compound assignment (+=, -=, ...) - doc chinh gia
                        # tri cu cua slot nay truoc khi ghi de
                        dfg.add_edge(old_ssa, new_ssa, "compound-read")
                    last_def[lv_key] = new_ssa

        elif t == "FunctionCall":
            is_ext = _looks_external_call(node)
            call_id = f"CALL_{id(node)}"
            if is_ext:
                dfg.add_node(call_id)
                for a in _rvalue_refs(node):
                    if a in last_def:
                        dfg.add_edge(last_def[a], call_id, "arg->external_call")

        elif t in ("Return",):
            for v in _rvalue_refs(node):
                if v in last_def:
                    dfg.add_edge(last_def[v], "RETURN", "return")

        for c in get_children(node):
            visit(c, depth + 1)

    visit(func_node)
    return dfg


def _looks_external_call(node: Dict[str, Any]) -> bool:
    """Proxy cho 'external call' - 2 truong hop:
    (a) FunctionCall ma expression co member_name/memberName la
        call/send/transfer/delegatecall/staticcall (dau hieu low-level
        call kinh dien cho Reentrancy/TOD).
    (b) FIX (2026-08-21): pattern INTERFACE-CAST rat pho bien trong code
        hien dai, TRUOC DAY BI BO SOT HOAN TOAN boi (a) - vd
        'IERC20(token).transfer(to, amount)': day la 1 MemberAccess ma
        BASE cua no (truoc dau '.') la 1 FunctionCall khac (chinh la
        'IERC20(token)', ep kieu ve interface) - bat ke ten ham
        ('transfer'/'balanceOf'/...) khong nam trong danh sach co dinh o
        (a), day van la 1 loi goi hop dong khac (external), vi 'token' la
        dia chi bat ky, khong phai 'address(this)'. Van la heuristic
        (khong resolve type qua typeDescriptions), nhung phu rong hon dang
        ke so voi chi 5 ten ham co dinh."""
    expr = get_field(node, "expression") if not is_old_format(node) else \
        (get_children(node)[0] if get_children(node) else None)
    if not expr:
        return False
    if get_type(expr) != "MemberAccess":
        return False
    member = get_attr(expr, "member_name") or get_attr(expr, "memberName") or ""
    if member in ("call", "send", "transfer", "delegatecall", "staticcall"):
        return True
    base = get_field(expr, "expression") if not is_old_format(expr) else \
        (get_children(expr)[0] if get_children(expr) else None)
    return base is not None and get_type(base) == "FunctionCall"


def dfg_metrics(dfg: DFG) -> Dict[str, float]:
    n_vars = len(dfg.nodes)
    n_edges = len(dfg.edges)
    n_taint = sum(1 for _, _, label in dfg.edges if label == "arg->external_call")
    return {
        "dfg_num_vars": n_vars,
        "dfg_num_def_use_edges": n_edges,
        "dfg_num_external_call_taint": n_taint,
    }


# -------------------------------------------------------------------------
# TICH HOP VAO PIPELINE CHINH (main_anchor_COMPLETE.py qua
# anchor_slicing_integration.py) - xem docstring dau file, phan
# "Chua tich hop" da duoc cap nhat: gio DA tich hop, dung cac ham duoi day.
# -------------------------------------------------------------------------

def index_functions_by_name(ast_root: Any, depth: int = 0) -> Dict[str, Dict[str, Any]]:
    """Duyet TOAN BO ast_data (raw JSON goc, vd analyzer.ast_data) va tra
    ve {ten_ham: FunctionDefinition_node}. Dung LOGIC HOP NHAT AST cu/moi
    y het solidityAST.py::_extract_all_nodes (ca 2 dieu kien nodeType/
    attributes.type de nhan dien FunctionDefinition o ca 2 dinh dang) -
    nhung dung get_type()/get_children() rieng cua module nay (khong phu
    thuoc SolidityAST) de co the goi doc lap tu anchor_slicing_integration.py
    (vong lap Python thuan, KHONG de quy exponential - da tranh bug o
    get_children() nhu comment dau file).
    Neu 2 ham trung ten (vd overload, hoac nhieu contract): GIU HAM DAU
    TIEN gap (du toan trong pipeline hien tai cung dang dung ten ham lam
    khoa duy nhat cho vuln_results, nen do phan giai nay la NHAT QUAN voi
    phan con lai cua pipeline, khong phai diem yeu moi)."""
    out: Dict[str, Dict[str, Any]] = {}

    def visit(node: Any, d: int):
        if d > 60 or not isinstance(node, dict):
            return
        if get_type(node) == "FunctionDefinition":
            name = get_attr(node, "name")
            if name and name not in out:
                out[name] = node
        for c in get_children(node):
            visit(c, d + 1)

    try:
        visit(ast_root, depth)
    except Exception:
        pass
    return out


def compute_function_cfg_dfg_features(func_node: Optional[Dict[str, Any]]) -> Dict[str, float]:
    """1 ham TIEN LOI: gop cfg_metrics()+dfg_metrics() thanh 1 dict phang,
    CHI GIU 5 feature it trung lap nhat (bo cfg_num_nodes/cfg_num_edges vi
    tuong quan cao voi cfg_num_branches/cfg_cyclomatic_complexity - dung
    tinh than "density/non-redundant feature" da co san trong
    pre_data7_enhanced.py). Neu func_node=None hoac loi bat ky (AST khong
    khop, ham rong...): tra ve dict mac dinh (0) - KHONG BAO GIO raise, vi
    day la feature PHU, khong duoc phep lam sap pipeline chinh."""
    defaults = {
        "cfg_num_branches": 0,
        "cfg_cyclomatic_complexity": 1,
        "dfg_num_vars": 0,
        "dfg_num_def_use_edges": 0,
        "dfg_num_external_call_taint": 0,
    }
    if func_node is None:
        return defaults
    try:
        cfg = build_cfg_for_function(func_node)
        dfg = build_dfg_for_function(func_node)
        cm = cfg_metrics(cfg)
        dm = dfg_metrics(dfg)
        return {
            "cfg_num_branches": cm["cfg_num_branches"],
            "cfg_cyclomatic_complexity": cm["cfg_cyclomatic_complexity"],
            "dfg_num_vars": dm["dfg_num_vars"],
            "dfg_num_def_use_edges": dm["dfg_num_def_use_edges"],
            "dfg_num_external_call_taint": dm["dfg_num_external_call_taint"],
        }
    except Exception:
        return defaults


# -------------------------------------------------------------------------
# CLI TEST
# -------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    args = ap.parse_args()

    logging.disable(logging.CRITICAL)
    from solidityAST import SolidityAST, SolidityConfig

    t0 = time.time()
    cfg_obj = SolidityConfig(solidity_file=args.file, verbose=False)
    ast = SolidityAST(cfg_obj)
    funcs = ast.get_functions()
    print(f"Parsed AST in {time.time()-t0:.2f}s, {len(funcs)} functions")

    for fn in funcs:
        name = get_attr(fn, "name", "?")
        t1 = time.time()
        cfg = build_cfg_for_function(fn)
        dfg = build_dfg_for_function(fn)
        elapsed = time.time() - t1
        cm = cfg_metrics(cfg)
        dm = dfg_metrics(dfg)
        print(f"  fn={name:30s} {elapsed*1000:6.1f}ms  {cm}  {dm}")


if __name__ == "__main__":
    main()
