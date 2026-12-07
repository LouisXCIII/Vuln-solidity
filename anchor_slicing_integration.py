import re
import time
import logging
import os as _os_fixv3
# (2026-11-13) PIPELINE_FIX_V3=1 (xem main_anchor_COMPLETE.py) - cac sua loi slicer o file nay chi bat khi co
# nay = 1; mac dinh TAT = hanh vi cu:
#   (a) dinh vi anchor: tin dong chinh xac cua analyzer (_func_start_line + _rel_line) vi slicer cat tren
#       van ban goc; dong do chi con chu thich/trong -> bo anchor (analyzer khop trong chu thich); khong
#       tim lai tren TOAN file; snippet bo chu thich truoc khi so (_extract_line_number_enhanced).
#   (b) chon FunctionDefinition/ModifierDefinition theo VI TRI (khoang dong chua anchor) thay vi theo ten
#       (ten trung: interface/overload/contract khac -> PDG cat sai ham, 'empty_function', 'anonymous').
#   (c) _add_function_signature so header sau khi bo het khoang trang ('){' vs ') {' -> chen 2 lan).
#   (d) slice_lines = MOI dong file goc co trong van ban slice: them dong signature, dinh nghia modifier, header
#       contract + bien trang thai duoc chen, than ham callee/caller (truoc day chi co dong PDG cua ham anchor
#       -> dong loi o header/modifier/ham lien quan da nam trong slice ma khong duoc tinh); slice cua so token
#       ghi dung cac dong cua so (truoc day ghi ca ham).
#   (e) _filter_structural_noise khong xoa doan nam GIUA <VULN_START>..<VULN_END> (anchor 'emit X(.., now);').
FIX_V3 = _os_fixv3.environ.get('PIPELINE_FIX_V3', '0') == '1'
_TOD_G4_COLS = _os_fixv3.environ.get('TOD_G4_COLS', '0') == '1'   # (2026-11-14, C112 §8) 3 cot TOD
# (2026-11-13, rules agent) ANALYZER_RULES_V4=1: bo loc boilerplate KHONG ap ten onlyAdministrator / ownable cho anchor
# tx.origin (ACC_012/013) - than modifier onlyAdministrator chinh la noi chua tx.origin. Xem analyzer_rules_v4.py
_RULES_V4 = _os_fixv3.environ.get('ANALYZER_RULES_V4', '0') == '1'
# (2026-11-13) RULES_ACC_V2=1: anchor WeakAccessMod V2 (ham KHONG guard) khong bi loc boilerplate theo ten
# (transferOwnership/mint/pause KHONG co onlyOwner chinh la lo hong A1, khong con la thu vien chuan)
_ACC_V2 = _os_fixv3.environ.get('RULES_ACC_V2', '0') == '1' and _RULES_V4
_ACC_V2_PIDS = frozenset({'ACC_INITLIB', 'ACC_SD', 'ACC_SDG', 'ACC_SEND', 'ACC_OWN', 'ACC_DLG', 'ACC_DRAIN', 'ACC_MINT', 'ACC_UPG', 'ACC_MODNOP', 'ACC_MODINV', 'ACC_SET'})
from typing import List, Dict, Optional, Tuple, Any
from dataclasses import dataclass, field
from collections import defaultdict

# CFG/DFG feature (2026-08-21) - xem solidity_cfg_dfg_builder.py. Import
# optional/graceful: neu module loi (chua co, thieu dependency...) pipeline
# chinh VAN CHAY BINH THUONG, chi khong co 5 feature CFG/DFG moi (fallback
# ve dict mac dinh trong compute_function_cfg_dfg_features).
try:
    from solidity_cfg_dfg_builder import index_functions_by_name, compute_function_cfg_dfg_features
    from solidity_cfg_dfg_builder import get_type as _ast_get_type, get_children as _ast_get_children, \
        get_attr as _ast_get_attr
    _CFG_DFG_AVAILABLE = True
except Exception:
    _CFG_DFG_AVAILABLE = False

    def compute_function_cfg_dfg_features(func_node):
        return {
            "cfg_num_branches": 0, "cfg_cyclomatic_complexity": 1,
            "dfg_num_vars": 0, "dfg_num_def_use_edges": 0,
            "dfg_num_external_call_taint": 0,
        }

# PDG-based slicing (2026-08-21, thay SySeVR Algorithm 2 - xem
# solidity_pdg_slicer.py) - optional/graceful, giong _CFG_DFG_AVAILABLE.
try:
    from solidity_pdg_slicer import extract_pdg_slice_text_interprocedural
    _PDG_SLICER_AVAILABLE = True
except Exception:
    _PDG_SLICER_AVAILABLE = False

# Interprocedural 1-hop (2026-08-21) - tai su dung FunctionCallGraph co
# san (functionCallGraph.py) de lay call_graph/reverse_graph, xap xi
# Algorithm 2 buoc 7-8 cua SySeVR (noi slice tu ham duoc goi/goi no).
try:
    from functionCallGraph import FunctionCallGraph
    _CALL_GRAPH_AVAILABLE = True
except Exception:
    _CALL_GRAPH_AVAILABLE = False
logger = logging.getLogger(__name__)


def _strip_comments_text(text: str) -> str:
    """(FIX_V3) bo chu thich // va /* */ (biet chuoi) khoi 1 doan code ngan (snippet/evidence)."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '/' and i + 1 < n and text[i + 1] == '/':
            j = text.find('\n', i)
            if j < 0:
                break
            i = j
            continue
        if c == '/' and i + 1 < n and text[i + 1] == '*':
            j = text.find('*/', i + 2)
            i = n if j < 0 else j + 2
            continue
        if c in '"\'':
            j = i + 1
            while j < n and text[j] != c and text[j] != '\n':
                j += 2 if text[j] == '\\' else 1
            out.append(text[i:j + 1])
            i = j + 1
            continue
        out.append(c)
        i += 1
    return ''.join(out)


def _build_func_spans(ast_data: Any, code: str) -> List[Tuple[int, int, Dict[str, Any]]]:
    """(FIX_V3) moi FunctionDefinition/ModifierDefinition trong AST -> (dong dau, dong cuoi, node).
    'src' tinh theo BYTE UTF-8 tren file goc; `code` (van ban goc da lam trong chu thich, giu byte)
    co cung offset."""
    import bisect
    offsets = [0]
    for line in code.split('\n')[:-1]:
        offsets.append(offsets[-1] + len(line.encode('utf-8')) + 1)
    spans: List[Tuple[int, int, Dict[str, Any]]] = []
    stack = [(ast_data, 0)]
    while stack:
        node, d = stack.pop()
        if d > 80 or not isinstance(node, dict):
            continue
        if _ast_get_type(node) in ('FunctionDefinition', 'ModifierDefinition'):
            src = node.get('src')
            try:
                st, ln = int(src.split(':')[0]), int(src.split(':')[1])
                spans.append((bisect.bisect_right(offsets, st), bisect.bisect_right(offsets, st + max(0, ln - 1)), node))
            except Exception:
                pass
        for ch in _ast_get_children(node):
            stack.append((ch, d + 1))
    return spans


# =============================================================================
# MODIFIER CONTEXT APPENDING
# -----------------------------------------------------------------------------
# Do duoc (xem test_slice_context_coverage.py, 2026-08-13): ~18.9% slice dung
# 1 modifier bao ve "la" (vd onlyOwner, onlyStronghands, managerOnly) trong
# signature ham nhung dinh nghia THAT cua modifier do (co kiem tra dung
# msg.sender khong, co bien _locked khong...) lai nam O CHO KHAC trong file,
# ngoai pham vi slice bam-theo-ham -> model chi thay TEN, khong thay NOI
# DUNG kiem tra that su. Cac ham duoi day tim va noi them dinh nghia đó vao
# cuoi slice khi co the.
# =============================================================================
_STANDARD_SIG_KEYWORDS = {
    'public', 'private', 'internal', 'external', 'view', 'pure', 'payable',
    'constant', 'override', 'virtual', 'returns', 'memory', 'storage',
    'calldata', 'immutable',
}
_MODIFIER_SCAN_EXCLUDE = {'VULN_START', 'VULN_END'}
_FUNC_SIG_RE = re.compile(r'function\s+\w+\s*\([^)]*\)\s*([^{;]*)\{', re.DOTALL)
_IDENT_RE = re.compile(r'\b[a-zA-Z_]\w*\b')
_MODIFIER_DEF_RE = re.compile(r'\bmodifier\s+(\w+)')
# =============================================================================
# SEMANTIC CONTEXT (2026-11-10)
# -----------------------------------------------------------------------------
# PDG slice (duong chinh tu 2026-08-21) chi gom cac STATEMENT trong than ham:
# kiem chung tren AST that (solc 0.5.16) - slice WeakAccessMod cua
# "function kill() public onlyOwner { selfdestruct(msg.sender); }" chi con
# dung 1 dong "selfdestruct(msg.sender);" - mat visibility + modifier bao ve
# (khong phan biet duoc ham co/khong duoc bao ve), slice IntegerUO
# "counter += 1;" khong thay "uint8 counter" (kieu quyet dinh co tran so hay
# khong), va _append_missing_modifier_defs() khong bao gio chay vi no chi
# quet signature ham trong slice. Theo huong "program slice with complete
# semantic structure" (Blass, Comput. Electr. Eng. 2023) va "anchor-aware
# semantic slicing ... preserving contextual dependencies" (ContractScanner,
# IEEE TNSE 2026): boc slice bang header contract + khai bao bien trang thai
# duoc tham chieu + signature ham chua anchor.
# =============================================================================
_CONTRACT_DECL_RE = re.compile(r'^\s*(?:abstract\s+)?(contract|library|interface)\s+\w+')
_FUNC_START_KEYWORDS = ('function', 'constructor', 'modifier', 'fallback', 'receive')
_NON_STATE_DECL_PREFIXES = (
    'function', 'constructor', 'modifier', 'event', 'using', 'import', 'pragma',
    'emit', 'return', 'require', 'assert', 'revert', 'struct', 'enum', 'error',
    'fallback', 'receive', '}', '{', '//', '/*', '*',
)
_STATE_VAR_NAME_RE = re.compile(r'\b([A-Za-z_]\w*)\s*;\s*$')
_MAX_STATE_VAR_LINES = 20
# '=' gan gia tri (khong phai '=>' cua mapping, '==', '<=', '>=', '!=')
_ASSIGN_SPLIT_RE = re.compile(r'(?<![=!<>])=(?![=>])')
@dataclass
class AnchorSliceMetrics:
    """Metrics for anchor-based slicing"""
    num_contracts: int
    num_anchors: int
    num_slices: int
    expansion_ratio: float
    avg_tokens_per_slice: float
    min_tokens: int
    max_tokens: int
    total_time: float
    original_total_lines: int
    sliced_total_tokens: int
    # Additional statistics
    function_bounded_count: int = 0
    anchor_marked_count: int = 0
    filtered_short_count: int = 0
    filtered_long_count: int = 0
    filtered_boilerplate_count: int = 0
    filtered_wrong_category_count: int = 0
    modifier_defs_appended_count: int = 0
    # 2026-08-21: 1 dict feature CFG/DFG (5 truong) / slice, CUNG THU TU
    # voi list slices duoc tra ve tu slice_vulnerable_code() - xem
    # solidity_cfg_dfg_builder.py. Field moi, co default -> KHONG pha vo
    # cac caller cu dang unpack "slices, metrics = slice_vulnerable_code(...)".
    slice_cfg_dfg_features: List[Dict[str, float]] = field(default_factory=list)
    slice_vuln_types: List[str] = field(default_factory=list)
    # (2026-11-10) dong anchor cua tung slice, CUNG THU TU voi slices, tinh theo
    # `code` truyen vao slice_vulnerable_code() (code DA tien xu ly cua pipeline).
    slice_anchor_lines: List[int] = field(default_factory=list)
    # (2026-11-11) luat sinh ra anchor va hang do tin cua no (anchor_labeling.py), cung thu tu voi slices
    slice_pattern_ids: List[str] = field(default_factory=list)
    slice_label_tiers: List[str] = field(default_factory=list)
    slice_methods: List[str] = field(default_factory=list)   # (2026-11-13) 'pdg' | 'window' cho tung slice
    # (2026-11-14, C112 §8, co TOD_G4_COLS=1) 3 cot TOD cho tung slice; rong voi lop khac / khi khong co
    slice_tod_subtypes: List[str] = field(default_factory=list)
    slice_tod_action_lines: List[str] = field(default_factory=list)
    slice_tod_writer_lines: List[str] = field(default_factory=list)
    # (2026-11-11) cac dong (cua `code` truyen vao) nam trong tung slice: dong PDG chon, hoac ca ham
    # chua anchor khi dung cua so token. Khong gom than cac ham duoc keo them (interprocedural).
    slice_line_lists: List[List[int]] = field(default_factory=list)
    # (FIX_V3) chi dong LOI: statement PDG (ca khoang dong) / cua so token - khong gom ngu canh, callee/caller,
    # modifier, bien trang thai, _crit_lines. Dung cho so sanh tap dong (vd gop slice ANCHOR_GENERIC).
    slice_core_lines: List[List[int]] = field(default_factory=list)
class AnchorBasedSlicingIntegration:
    def __init__(
        self,
        window_tokens: int = 800,
        enable_structural_filter: bool = True,
        enable_taint_analysis: bool = False,
        enable_adaptive_window: bool = True,
        enable_function_boundary: bool = True,
        enable_anchor_marking: bool = True,
        enable_extreme_filtering: bool = False,
        enable_boilerplate_filter: bool = True,
        boilerplate_max_lines: int = 8,
        enable_modifier_context: bool = True,
        enable_semantic_context: bool = True,
        enable_slice_dedup: bool = True
    ):
        #Adaptive window sizes per vulnerability type
        # FIX (phat hien qua review: 9/11 loai trong VulnCategory that su
        # dung trong pipeline - xem vulnerability_analyzer.py - roi vao
        # "default" vi key o day dung snake_case ("integer_overflow") con
        # vuln_type that tra ve la PascalCase-lien ("IntegerUO"), khong bao
        # gio khop truc tiep hay fuzzy). Them key khop DUNG voi 11 gia tri
        # that cua VulnCategory (xem label_mapping trong main_anchor_
        # COMPLETE.py) - giu nguyen cac key snake_case cu de tuong thich
        # nguoc voi caller khac neu co.
        self.vuln_window_map = {
            # Complex vulnerabilities - need more context
            "reentrancy": 1200,
            "access_control": 1000,
            "authorization": 1000,
            "delegatecall": 800,
            "weakaccessmod": 1000,          # = VulnCategory.WeakAccessMod that
            "externalbug": 800,              # = VulnCategory.ExternalBug that
            # Simple/local vulnerabilities - need less context
            "unchecked_call": 400,
            "unchecked_return": 400,
            "integer_overflow": 300,
            "integer_underflow": 300,
            "arithmetic": 300,
            "division_by_zero": 300,
            "calltounknown": 400,            # = VulnCategory.CallToUnknown that
            "unusedreturn": 400,             # = VulnCategory.UnusedReturn that
            "integeruo": 300,                # = VulnCategory.IntegerUO that
            "mishandledexception": 400,      # = VulnCategory.MishandledException that
            # Moderate vulnerabilities
            "timestamp": 400,
            "timestamp_dependence": 400,
            "tx_origin": 400,
            "selfdestruct": 600,
            "uninitialized": 500,
            "denialofservice": 600,          # = VulnCategory.DenialOfService that
            "transactionorderdependence": 600,  # = VulnCategory.TransactionOrderDependence that
            "gasexception": 500,             # = VulnCategory.GasException that
            # Default for unknown types
            "default": 600
        }
        self.window_tokens = window_tokens  # Fallback
        self.enable_filter = enable_structural_filter
        self.enable_adaptive = enable_adaptive_window
        self.enable_function_boundary = enable_function_boundary
        self.enable_anchor_marking = enable_anchor_marking
        self.enable_extreme_filtering = enable_extreme_filtering
        self.enable_boilerplate_filter = enable_boilerplate_filter
        self.boilerplate_max_lines = boilerplate_max_lines
        self.enable_modifier_context = enable_modifier_context
        self.enable_semantic_context = enable_semantic_context
        self.enable_slice_dedup = enable_slice_dedup
        # Will be calculated adaptively from code
        self.avg_tokens_per_line = 20  # Default fallback
        # =====================================================================
        # BOILERPLATE DETECTION
        # ---------------------------------------------------------------------
        # Cac ham thu vien chuan (SafeMath, Ownable, ERC20...) lap lai gan nhu
        # nguyen van trong hang nghin contract. Khi anchor line roi vao 1 ham
        # nho nhu vay, function-boundary constraint khong con cach nao "bam
        # sat" hon vi ca function DA la toan bo slice. Ket qua: cung 1 slice
        # boilerplate xuat hien voi nhieu label khac nhau tuy contract no
        # duoc trich ra (da do duoc: SafeMath.mul() xuat hien 16,170 lan voi
        # ca 12 nhan khac nhau). Filter nay chan slice o nguon, truoc khi no
        # bi tao ra, thay vi de no lam nhieu du lieu train.
        # =====================================================================
        self.boilerplate_patterns = [re.compile(p, re.IGNORECASE) for p in [
            r'\bfunction\s+(mul|div|add|sub|mod|pow)\s*\(',            # SafeMath ops
            r'\bfunction\s+(transferOwnership|renounceOwnership)\s*\(',
            r'\b_transferOwnership\s*\(',
            r'\bfunction\s+(transfer|transferFrom|approve|approveAndCall)\s*\(',
            r'\bfunction\s+(balanceOf|allowance|totalSupply)\s*\(',
            r'\bfunction\s+transferAnyERC20Token\s*\(',
            r'\bmodifier\s+onlyOwner\s*\(',
            # ---- Tier 1 bo sung (quet 87,020 group trung lap, 2026-08-13) ----
            # Chi gom cac ten da xac nhan la thu vien/utility chuan dung
            # chung, KHONG gom cac ham nghiep vu nhu withdraw/kill/refund
            # vi do thuong chinh la noi vulnerability that su xay ra.
            r'\bfunction\s+(safeMul|safeDiv|safeAdd|safeSub|sqrt)\s*\(',   # SafeMath (ten khac)
            r'\bfunction\s+(burn|burnFrom|mint)\s*\(',                    # ERC20 Burnable/Mintable
            r'\bfunction\s+(pause|unpause)\s*\(',                         # OpenZeppelin Pausable
            r'\bfunction\s+(increaseApproval|decreaseApproval)\s*\(',     # ERC20 approval extension
            r'\bfunction\s+(safeTransfer|safeTransferFrom|safeApprove|'
            r'checkAndCallSafeTransfer)\s*\(',                            # SafeERC20 wrapper
            r'\bfunction\s+(isContract|ownerOf)\s*\(',                    # utility chuan
            r'\b(function|modifier)\s+onlyAdministrator\s*\(',
            r'\b(function|modifier)\s+ownable\s*\(',                      # Ownable constructor/modifier
        ]]
        self._safemath_function_re = re.compile(
            r'\bfunction\s+(?:safe)?(?:mul|div|add|sub|mod|pow|sqrt)\s*\(', re.IGNORECASE)
        # Statistics tracking
        self.stats = {
            'function_bounded': 0,
            'anchor_marked': 0,
            'filtered_short': 0,
            'filtered_long': 0,
            'filtered_boilerplate': 0,
            'filtered_wrong_category': 0,
            'modifier_defs_appended': 0,
            'semantic_context_added': 0,
            'signature_added': 0,
            'state_var_decls_added': 0,
            'dedup_in_file': 0,
            'token_counts': [],
            'window_sizes_used': defaultdict(int)
        }
        logger.info(
            f" AnchorBasedSlicingIntegration initialized with improvements:"
        )
        logger.info(f"   Adaptive windows: {enable_adaptive_window}")
        logger.info(f"   Function boundaries: {enable_function_boundary}")
        logger.info(f"   Anchor marking: {enable_anchor_marking}")
        logger.info(f"   Extreme filtering: {enable_extreme_filtering}")
        logger.info(
            f"   Boilerplate filter: {enable_boilerplate_filter} "
            f"(max {boilerplate_max_lines} lines)"
        )
    def slice_vulnerable_code(
        self,
        code: str,
        vuln_results: Dict[str, List[Any]],
        ast_data: Optional[Any] = None,
        expected_category: Optional[str] = None,
        orig_to_new_line: Optional[Dict[int, int]] = None
    ) -> Tuple[List[str], AnchorSliceMetrics]:
        """
        Main entry point with all improvements

        expected_category: nhan cap-file (vd 'IntegerUO', 'Reentrancy') tu
            thu muc goc cua dataset (BCCC-SCsVul-2024 chi annotate dung o
            cap file, khong dam bao dung o cap dong/ham - xem README).
            Neu duoc truyen vao: CHI giu lai anchor co vuln_type do chinh
            vulnerability_analyzer phat hien KHOP voi nhan nay. Muc dich:
            1 file co the chua nhieu loai pattern khac nhau (vd vua co
            .call.value() vua co unprotected arithmetic); truoc day moi
            slice sinh ra tu file deu bi gan CUNG 1 nhan thu muc bat ke
            anchor cua no thuoc loai gi -> day la nguyen nhan chinh gay
            89% du lieu "label-ambiguous" da do duoc (xem
            check_data_leakage.py / trace_label_ambiguity.py). Neu None
            (gia tri mac dinh): giu nguyen hanh vi cu, khong loc gi them.
        """
        start_time = time.time()
        if not vuln_results:
            logger.warning("No vulnerabilities provided")
            return [], self._empty_metrics()
        num_anchors = sum(len(vulns) for vulns in vuln_results.values())
        if num_anchors == 0:
            logger.warning("No anchors found in vulnerabilities")
            return [], self._empty_metrics()
        logger.info(f" Processing {num_anchors} anchors from {len(vuln_results)} functions")
        # (2026-11-10) analyzer doc file GOC, con `code` o day da bi pipeline xoa chu
        # thich/dong trong -> so dong lech. orig_to_new_line doi dong file goc sang
        # dong cua `code` de dung duoc _func_start_line (xem _extract_line_number_enhanced).
        self._orig_to_new_line = orig_to_new_line
        # (2026-11-10) so phan cua TUNG anchor trong lan goi nay: (ham, dong, loai,
        # ket qua) voi ket qua = kept | no_line | off_category | boilerplate | short |
        # long | tiny | dedup. Chi de chan doan (trace_slice_funnel), khong anh huong ket qua.
        self.last_anchor_trace: List[Tuple[str, int, str, str]] = []
        trace = self.last_anchor_trace
        # Build line lookup cache
        code_lines = code.split('\n')
        # (FIX_V3, T002) avg_tokens_per_line la trang thai CUA INSTANCE, worker dung lai 1 instance cho nhieu file va
        # _calculate_adaptive_tokens_per_line chi cap nhat khi lech > 3 so voi gia tri HIEN TAI -> kich thuoc cua so
        # (slice window) cua 1 file phu thuoc file chay truoc no. Dat lai gia tri mac dinh cho moi file.
        if FIX_V3:
            if not hasattr(self, '_avg_tokens_per_line0'):
                self._avg_tokens_per_line0 = 20
            self.avg_tokens_per_line = self._avg_tokens_per_line0
            self._last_window_range = None
        # Calculate adaptive avg_tokens_per_line from actual code
        self._calculate_adaptive_tokens_per_line(code, code_lines)
        # 2026-08-21: index 1 LAN toan bo FunctionDefinition node theo ten,
        # dung de tinh 5 feature CFG/DFG cho tung slice (xem
        # solidity_cfg_dfg_builder.py). An toan: loi bat ky -> dict rong,
        # compute_function_cfg_dfg_features() se tu tra ve gia tri mac dinh.
        func_ast_index: Dict[str, Any] = {}
        if _CFG_DFG_AVAILABLE and ast_data is not None:
            try:
                func_ast_index = index_functions_by_name(ast_data)
            except Exception:
                func_ast_index = {}
        # 2026-08-21: dung LAI FunctionCallGraph (functionCallGraph.py, da
        # co san trong project) 1 LAN cho ca file - lay call_graph/
        # reverse_graph de mo rong PDG slicing sang 1-hop interprocedural
        # (ham duoc goi + ham goi no). An toan: loi bat ky -> None, PDG
        # slicing tu dong lui ve intraprocedural (xem extract_pdg_slice_
        # text_interprocedural trong solidity_pdg_slicer.py).
        call_graph_obj = None
        if _CALL_GRAPH_AVAILABLE and func_ast_index:
            try:
                call_graph_obj = FunctionCallGraph(list(func_ast_index.values()))
            except Exception as e:
                logger.debug(f"Khong dung duoc FunctionCallGraph cho interprocedural PDG: {e}")
                call_graph_obj = None
        file_ctx = self._index_contract_context(code_lines) if self.enable_semantic_context else None
        self._file_ctx = file_ctx if FIX_V3 else None
        func_spans: List[Tuple[int, int, Dict[str, Any]]] = []
        if FIX_V3 and _CFG_DFG_AVAILABLE and ast_data is not None:
            try:
                func_spans = _build_func_spans(ast_data, code)
            except Exception:
                func_spans = []
        seen_slice_texts = set()
        # Generate slices with improvements
        slices = []
        token_counts = []
        slice_cfg_dfg_features: List[Dict[str, float]] = []
        slice_vuln_types: List[str] = []
        slice_anchor_lines: List[int] = []
        slice_pattern_ids: List[str] = []
        slice_label_tiers: List[str] = []
        slice_methods: List[str] = []
        slice_tod_subtypes: List[str] = []
        slice_tod_action_lines: List[str] = []
        slice_tod_writer_lines: List[str] = []
        slice_line_lists: List[List[int]] = []
        slice_core_lines: List[List[int]] = []
        skipped = 0
        for func_name, vulns in vuln_results.items():
            for vuln in vulns:
                # Extract line number (existing enhanced method)
                anchor_line = self._extract_line_number_enhanced(
                    vuln, func_name, code, code_lines
                )
                # Extract vulnerability type
                vuln_type = self._extract_vuln_type(vuln)
                if anchor_line == 0:
                    trace.append((func_name, 0, vuln_type, 'no_line'))
                    skipped += 1
                    logger.debug(f"Skipping vuln without line: {func_name}:{vuln_type}")
                    continue
                # Filter out anchors whose OWN detected type doesn't match
                # this file's authoritative folder label (see docstring on
                # expected_category above). Must run before the boilerplate
                # filter: a slice on the wrong category is useless training
                # signal regardless of its size/name.
                if expected_category and not self._category_matches(vuln_type, expected_category):
                    self.stats['filtered_wrong_category'] += 1
                    trace.append((func_name, anchor_line, vuln_type, 'off_category'))
                    logger.debug(
                        f" Filtered off-category anchor: {func_name}:{anchor_line} "
                        f"detected={vuln_type!r} expected={expected_category!r}"
                    )
                    continue
                # Filter out anchors landing inside common boilerplate functions
                # (SafeMath, Ownable, standard ERC20...) before slicing them —
                # see boilerplate_patterns for rationale.
                # FIX (2026-08-18, data review uu tien 2): boilerplate_patterns
                # co dong `function (transfer|transferFrom|approve|
                # approveAndCall)\(` - nhung TOD_002 (ERC20 approve race
                # condition, mot trong nhung TOD pattern kinh dien nhat)
                # CHINH LA nham vao ham approve(). Filter nay dung cho cac
                # category khac (chan SafeMath.mul() lap 16.170 lan vo
                # nghia) nhung voi TransactionOrderDependence lai xoa sach
                # tin hieu chinh. Kiem chung doc lap (trace_tod_funnel.py,
                # 150 file that): 59,3% roi vao "vuln_found_but_no_slice",
                # truy vet truc tiep xac nhan anchor_line tim dung nhung bi
                # loai boi dung filter nay. Sua: bo qua boilerplate filter
                # rieng cho TOD.
                # (FIX_V3, 2026-11-13, yeu cau chuyen gia Reentrancy) Reentrancy cung duoc mien: mint/_safeMint/transfer
                # goi hook ERC721/ERC777 (onERC721Received...) truoc khi ghi trang thai la diem vao reentrancy that.
                if self.enable_boilerplate_filter and vuln_type != "TransactionOrderDependence" and \
                        not (FIX_V3 and vuln_type == "Reentrancy") and \
                        not (FIX_V3 and vuln_type == "Safe_MishandledException"
                             and _os_fixv3.environ.get('EMIT_SAFE_ANCHORS', '0') == '1'):
                    # (D39) Safe_MishandledException (approveAndCall: require(spender.call(..))) = am tinh kho cho
                    # MishandledException; truoc day 20/31 bi loc boilerplate. Safe_WeakAccessMod van loc (template).
                    bp_start, bp_end = self._get_function_bounds(anchor_line, code_lines)
                    is_boilerplate = self._is_boilerplate_function(code_lines, bp_start, bp_end)
                    if is_boilerplate and _RULES_V4 and vuln_type == "WeakAccessMod" and str(getattr(vuln, 'pattern_id', '')) in ("ACC_012", "ACC_013"):
                        header = ' '.join(l.strip() for l in code_lines[bp_start:bp_start + 3])
                        if re.search(r'\b(?:function|modifier)\s+(?:onlyAdministrator|ownable)\s*\(', header, re.IGNORECASE):
                            is_boilerplate = False
                    if is_boilerplate and _ACC_V2 and vuln_type == "WeakAccessMod" and str(getattr(vuln, 'pattern_id', '')) in _ACC_V2_PIDS:
                        is_boilerplate = False
                    # (RULES_ACC_V2) tx.origin xac thuc ngay trong 'modifier onlyOwner' (ten boilerplate) KHONG phai thu vien chuan
                    if is_boilerplate and _ACC_V2 and vuln_type == "WeakAccessMod" and str(getattr(vuln, 'pattern_id', '')) in ("ACC_013", "ACC_003") \
                            and str(getattr(vuln, 'label_tier', '')) in ("A", "B"):
                        is_boilerplate = False
                    # FIX (2026-11-10, do tren Salzano + SmartBugs nhan tay): anchor
                    # IntegerUO trong transfer/transferFrom/burn/mint... la nhom anchor
                    # DUNG NHAT cua lop nay (382/550 = 69% nam trong ham co loi arithmetic
                    # that, so voi 29% cua anchor duoc giu) - day chinh la 'balances[x] -=
                    # v' khong kiem tra. Loc chung lam mat 26% dong arithmetic. Chi con
                    # loc IntegerUO trong cac ham SafeMath (12% dung).
                    if is_boilerplate and vuln_type in ("IntegerUO", "Safe_IntegerUO"):
                        header = ' '.join(l.strip() for l in code_lines[bp_start:bp_start + 3])
                        is_boilerplate = bool(self._safemath_function_re.search(header))
                    if is_boilerplate:
                        self.stats['filtered_boilerplate'] += 1
                        trace.append((func_name, anchor_line, vuln_type, 'boilerplate'))
                        logger.debug(
                            f" Filtered boilerplate function: {func_name}:{anchor_line} "
                            f"(lines {bp_start + 1}-{bp_end})"
                        )
                        continue
                # Get adaptive window size
                if self.enable_adaptive:
                    window_tokens = self._get_adaptive_window(vuln_type)
                else:
                    window_tokens = self.window_tokens
                self.stats['window_sizes_used'][window_tokens] += 1
                # Extract slice with all enhancements
                # 2026-08-21: uu tien PDG-based slicing THAT (data + control
                # dependency, hybrid voi same-block sibling - xem
                # solidity_pdg_slicer.py, dung Algorithm 2 cua SySeVR thay
                # vi cua so token co dinh). Fallback ve token-window CU neu
                # PDG that bai/tra ve rong/qua nho/qua lon (an toan, khong
                # bao gio lam mat mau du PDG co loi).
                slice_code = None
                pdg_used = False
                pdg_lines = []
                func_node = func_ast_index.get(func_name)
                pdg_func_name = func_name
                if FIX_V3 and func_spans:
                    # (FIX_V3 b) ham/modifier HEP NHAT chua anchor_line; khong co -> giu cach tra theo ten
                    _cands = [sp for sp in func_spans if sp[0] <= anchor_line <= sp[1]]
                    if _cands:
                        func_node = min(_cands, key=lambda sp: sp[1] - sp[0])[2]
                        pdg_func_name = _ast_get_attr(func_node, 'name') or func_name
                        if func_node is not func_ast_index.get(func_name):
                            self.stats['func_node_by_location'] = self.stats.get('func_node_by_location', 0) + 1
                if _PDG_SLICER_AVAILABLE and func_node is not None:
                    try:
                        pdg_text, _pdg_stats = extract_pdg_slice_text_interprocedural(
                            code, func_node, anchor_line, pdg_func_name,
                            call_graph=getattr(call_graph_obj, "call_graph", None),
                            reverse_graph=getattr(call_graph_obj, "reverse_graph", None),
                            func_name_to_node=func_ast_index,
                            **({'vuln_type': vuln_type} if FIX_V3 else {}),
                        )
                        # (FIX_V3) ham 1 cau lenh (vd kill(){selfdestruct(owner);}) van la slice PDG hop le: header,
                        # ngu canh contract duoc noi sau; bo loc do dai cuoi (<80 token) van ap dung.
                        if pdg_text and len(pdg_text.strip()) >= (1 if FIX_V3 else 50):
                            slice_code = pdg_text
                            pdg_used = True
                            pdg_lines = list((_pdg_stats or {}).get('lines') or [])
                            self.stats['pdg_slice_used'] = self.stats.get('pdg_slice_used', 0) + 1
                        elif FIX_V3:
                            _r = 'short' if pdg_text else str((_pdg_stats or {}).get('reason', 'none')).split(':')[0]
                            self.stats['pdg_fail_' + _r] = self.stats.get('pdg_fail_' + _r, 0) + 1
                    except Exception as e:
                        logger.debug(f"PDG slicing failed for {func_name}:{anchor_line}: {e}")
                if slice_code is None:
                    slice_code = self._slice_by_anchor_improved(
                        code=code,
                        code_lines=code_lines,
                        anchor_line=anchor_line,
                        window_tokens=window_tokens,
                        vuln_type=vuln_type
                    )
                    self.stats['token_window_slice_used'] = self.stats.get('token_window_slice_used', 0) + 1
                # LAYER 2: Structural filtering (existing)
                if self.enable_filter:
                    slice_code = self._filter_structural_noise(slice_code)
                self._extra_lines = set()   # (FIX_V3 d) dong file goc duoc chen them vao slice
                # Noi them dinh nghia modifier tham chieu nhung chua co
                # trong slice (xem docstring _STANDARD_SIG_KEYWORDS o dau
                # file - do duoc ~18.9% slice thieu ngu canh nay)
                if self.enable_semantic_context:
                    slice_code = self._add_function_signature(slice_code, anchor_line, code_lines)
                if self.enable_modifier_context:
                    self._cur_anchor_line = anchor_line
                    slice_code = self._append_missing_modifier_defs(slice_code, code_lines)
                if FIX_V3:
                    # (2026-11-13) giao dien cho chuyen gia lop: analyzer co the gan cho anchor danh sach dong
                    # "tieu chi" (dong tuyet doi, 1-based) bat buoc co trong slice: `_crit_lines` (chung) hoac
                    # `_reen_crit_lines` (Reentrancy). Dong chua co trong slice duoc noi them (thu tu file goc,
                    # toi da 40 dong) sau dau '// [CRIT]' (bi tokenizer bo) va ghi vao slice_lines.
                    _crit = set(getattr(vuln, '_crit_lines', None) or ()) | set(getattr(vuln, '_reen_crit_lines', None) or ())
                    _have = set(pdg_lines) | set(getattr(self, '_extra_lines', ())) | \
                        set((_pdg_stats or {}).get('extra_lines') or () if pdg_used else ())
                    _add = sorted(l for l in _crit if isinstance(l, int) and 0 < l <= len(code_lines)
                                  and l not in _have and code_lines[l - 1].strip())[:40]
                    if _add:
                        slice_code = slice_code + '\n// [CRIT]\n' + '\n'.join(code_lines[l - 1] for l in _add)
                        self._extra_lines.update(_add)
                        self.stats['crit_lines_added'] = self.stats.get('crit_lines_added', 0) + len(_add)
                if self.enable_semantic_context:
                    slice_code = self._wrap_contract_context(slice_code, anchor_line, file_ctx)
                # Filter extreme slices
                token_count = self._estimate_tokens(slice_code)
                if self.enable_extreme_filtering:
                    if token_count < 80:
                        self.stats['filtered_short'] += 1
                        trace.append((func_name, anchor_line, vuln_type, 'short'))
                        logger.debug(
                            f" Filtered short slice: {token_count} tokens "
                            f"({func_name}:{anchor_line})"
                        )
                        continue
                    if token_count > 1500:
                        self.stats['filtered_long'] += 1
                        trace.append((func_name, anchor_line, vuln_type, 'long'))
                        logger.debug(
                            f" Filtered long slice: {token_count} tokens "
                            f"({func_name}:{anchor_line})"
                        )
                        continue
                # Check minimum size (even without filtering)
                if len(slice_code.strip()) < 50:
                    logger.debug(f"Slice too small after filtering: {func_name}:{anchor_line}")
                    trace.append((func_name, anchor_line, vuln_type, 'tiny'))
                    continue
                # Nhieu anchor trong cung 1 ham thuong cho ra CUNG 1 slice (PDG
                # cua ca ham + cung dong danh dau) - giu 1 ban, tranh nhan ban
                # mau ngay tu nguon (dedup sau nay chi bat duoc sau tokenize).
                # FIX (2026-11-10): khoa khu trung gom ca LOAI anchor. Truoc day 2 anchor
                # KHAC loai tren cung 1 dong (vd EXC_007 + REEN_013 tren x.call.value())
                # cho cung 1 slice -> loai thu hai bi bo, slice chi mang 1 loai (mat 8,9%
                # dong lo hong Salzano, 22% SmartBugs). Gio giu 1 ban cho MOI loai; cac
                # ban trung noi dung duoc dedup_and_group_split gop thanh nhan multi-hot.
                if self.enable_slice_dedup:
                    dedup_key = (vuln_type, slice_code)
                    if dedup_key in seen_slice_texts:
                        self.stats['dedup_in_file'] += 1
                        trace.append((func_name, anchor_line, vuln_type, 'dedup'))
                        continue
                    seen_slice_texts.add(dedup_key)
                slices.append(slice_code)
                token_counts.append(token_count)
                slice_vuln_types.append(vuln_type)
                slice_anchor_lines.append(anchor_line)
                slice_pattern_ids.append(str(getattr(vuln, 'pattern_id', '') or ''))
                slice_label_tiers.append(str(getattr(vuln, 'label_tier', '') or ''))
                slice_methods.append('pdg' if pdg_used else 'window')
                if _TOD_G4_COLS:
                    _is_tod = vuln_type == 'TransactionOrderDependence'
                    _pid = str(getattr(vuln, 'pattern_id', '') or '')
                    _m = re.match(r'TOD_(T\d+D?)$', _pid)
                    slice_tod_subtypes.append(_m.group(1) if (_is_tod and _m) else '')
                    slice_tod_action_lines.append(','.join(str(x) for x in sorted(set(getattr(vuln, '_tod_action_lines', None) or ()))) if _is_tod else '')
                    slice_tod_writer_lines.append(','.join(str(x) for x in sorted(set(getattr(vuln, '_tod_writer_lines', None) or ()))) if _is_tod else '')
                if not pdg_lines and FIX_V3 and not pdg_used and getattr(self, '_last_window_range', None):
                    pdg_lines = list(range(self._last_window_range[0], self._last_window_range[1] + 1))
                if not pdg_lines:
                    fb_start, fb_end = self._get_function_bounds(anchor_line, code_lines)
                    pdg_lines = list(range(fb_start + 1, fb_end + 1))
                slice_core_lines.append(sorted(set(pdg_lines)))
                if FIX_V3:
                    pdg_lines = sorted(set(pdg_lines) | set(getattr(self, '_extra_lines', ()))
                                       | set((_pdg_stats or {}).get('extra_lines') or () if pdg_used else ()))
                slice_line_lists.append(pdg_lines)
                trace.append((func_name, anchor_line, vuln_type, 'kept'))
                slice_cfg_dfg_features.append(
                    compute_function_cfg_dfg_features(func_node if FIX_V3 else func_ast_index.get(func_name))
                )
                self.stats['token_counts'].append(token_count)
                logger.debug(
                    f" Generated slice {len(slices)}: {func_name}:{anchor_line} "
                    f"({token_count} tokens, {vuln_type}, window={window_tokens})"
                )
        total_time = time.time() - start_time
        if skipped > 0:
            logger.warning(
                f" Skipped {skipped}/{num_anchors} vulnerabilities without line numbers"
            )
        # Build metrics with new statistics
        metrics = AnchorSliceMetrics(
            num_contracts=1,
            num_anchors=num_anchors,
            num_slices=len(slices),
            expansion_ratio=len(slices) / num_anchors if num_anchors > 0 else 0,
            avg_tokens_per_slice=sum(token_counts) / len(token_counts) if token_counts else 0,
            min_tokens=min(token_counts) if token_counts else 0,
            max_tokens=max(token_counts) if token_counts else 0,
            total_time=total_time,
            original_total_lines=len(code_lines),
            sliced_total_tokens=sum(token_counts),
            function_bounded_count=self.stats['function_bounded'],
            anchor_marked_count=self.stats['anchor_marked'],
            filtered_short_count=self.stats['filtered_short'],
            filtered_long_count=self.stats['filtered_long'],
            filtered_boilerplate_count=self.stats['filtered_boilerplate'],
            filtered_wrong_category_count=self.stats['filtered_wrong_category'],
            modifier_defs_appended_count=self.stats['modifier_defs_appended'],
            slice_cfg_dfg_features=slice_cfg_dfg_features,
            slice_vuln_types=slice_vuln_types,
            slice_anchor_lines=slice_anchor_lines,
            slice_pattern_ids=slice_pattern_ids,
            slice_label_tiers=slice_label_tiers,
            slice_methods=slice_methods,
            slice_tod_subtypes=slice_tod_subtypes,
            slice_tod_action_lines=slice_tod_action_lines,
            slice_tod_writer_lines=slice_tod_writer_lines,
            slice_line_lists=slice_line_lists,
            slice_core_lines=slice_core_lines
        )
        logger.info(
            f" Anchor slicing complete: {len(slices)} slices, "
            f"avg {metrics.avg_tokens_per_slice:.0f} tokens/slice, "
            f"{total_time:.3f}s"
        )
        logger.info(
            f"    Stats: {metrics.function_bounded_count} bounded, "
            f"{metrics.anchor_marked_count} marked, "
            f"{metrics.filtered_short_count} filtered (short), "
            f"{metrics.filtered_long_count} filtered (long), "
            f"{metrics.filtered_boilerplate_count} filtered (boilerplate), "
            f"{metrics.filtered_wrong_category_count} filtered (wrong category), "
            f"{metrics.modifier_defs_appended_count} modifier def(s) appended"
        )
        return slices, metrics
    def _calculate_adaptive_tokens_per_line(
        self, 
        code: str, 
        code_lines: List[str]
    ) -> None:
        if not code_lines:
            return
        # Sample up to 100 lines for efficiency
        sample_size = min(100, len(code_lines))
        sample_lines = code_lines[::max(1, len(code_lines) // sample_size)]
        # Count tokens in non-empty, non-comment lines
        token_counts = []
        for line in sample_lines:
            stripped = line.strip()
            # Skip empty lines and comments
            if not stripped or stripped.startswith("//") or stripped.startswith("/*"):
                continue
            # Estimate tokens
            tokens = self._estimate_tokens(line)
            if tokens > 0:
                token_counts.append(tokens)
        if token_counts:
            # Calculate mean
            avg = sum(token_counts) / len(token_counts)
            # Clamp to reasonable range
            avg_clamped = max(5, min(40, avg))
            # Update if significantly different from default
            if abs(avg_clamped - self.avg_tokens_per_line) > 3:
                logger.info(
                    f" Adaptive tokens/line: {self.avg_tokens_per_line} → {avg_clamped:.1f} "
                    f"(sampled {len(token_counts)} lines)"
                )
                self.avg_tokens_per_line = int(avg_clamped)
            else:
                logger.debug(f"Keeping default tokens/line: {self.avg_tokens_per_line}")
    def _get_adaptive_window(self, vuln_type: str) -> int:
        # Normalize vuln type
        vuln_type_lower = vuln_type.lower()
        # Direct match
        if vuln_type_lower in self.vuln_window_map:
            return self.vuln_window_map[vuln_type_lower]
        # Fuzzy match (contains)
        for key, window in self.vuln_window_map.items():
            if key in vuln_type_lower or vuln_type_lower in key:
                logger.debug(f"Fuzzy matched '{vuln_type}' to '{key}' → {window} tokens")
                return window
        # Default
        logger.debug(f"Using default window for unknown type: {vuln_type}")
        return self.vuln_window_map["default"]
    def _slice_by_anchor_improved(
        self,
        code: str,
        code_lines: List[str],
        anchor_line: int,
        window_tokens: int,
        vuln_type: str
    ) -> str:
        if anchor_line > len(code_lines):
            anchor_line = len(code_lines)
        if anchor_line < 1:
            anchor_line = 1
        # Calculate initial window
        lines_for_window = window_tokens // 2 // self.avg_tokens_per_line
        start_line = max(0, anchor_line - 1 - lines_for_window)
        end_line = min(len(code_lines), anchor_line + lines_for_window)
        # Apply function boundaries
        if self.enable_function_boundary:
            func_start, func_end = self._get_function_bounds(anchor_line, code_lines)
            original_start = start_line
            original_end = end_line
            # Constrain to function
            start_line = max(start_line, func_start)
            end_line = min(end_line, func_end)
            if start_line != original_start or end_line != original_end:
                self.stats['function_bounded'] += 1
                logger.debug(
                    f" Function boundary applied: "
                    f"[{original_start+1}-{original_end}] → [{start_line+1}-{end_line}] "
                    f"(function: [{func_start+1}-{func_end}])"
                )
        # Extract slice
        sliced_lines = code_lines[start_line:end_line]
        self._last_window_range = (start_line + 1, end_line)
        # Mark anchor line
        if self.enable_anchor_marking:
            anchor_idx = anchor_line - start_line - 1
            if 0 <= anchor_idx < len(sliced_lines):
                # Use special tokens for better model attention
                original_line = sliced_lines[anchor_idx]
                sliced_lines[anchor_idx] = (
                    "<VULN_START> " + original_line + " <VULN_END>"
                )
                self.stats['anchor_marked'] += 1
                logger.debug(
                    f" Anchor marked at line {anchor_line} "
                    f"(index {anchor_idx} in slice)"
                )
        sliced_code = '\n'.join(sliced_lines)
        logger.debug(
            f" Slice window: line {anchor_line}, "
            f"range [{start_line+1}-{end_line}] = {len(sliced_lines)} lines"
        )
        return sliced_code
    def _get_function_bounds(
        self,
        anchor_line: int,
        code_lines: List[str]
    ) -> Tuple[int, int]:
        # Solidity function keywords
        keywords = [
            "function",
            "constructor",
            "modifier",
            "fallback",
            "receive"
        ]
        # Find function start
        start = anchor_line - 1  # Convert to 0-indexed
        while start >= 0:
            line_lower = code_lines[start].lower().strip()
            # Skip comment lines to avoid false positives
            if line_lower.startswith("//") or line_lower.startswith("/*"):
                start -= 1
                continue
            # Check for function keyword at start of line (not in middle)
            # This avoids matching "// function foo commented"
            if any(line_lower.startswith(kw + " ") or line_lower.startswith(kw + "(") 
                   for kw in keywords):
                logger.debug(f"Found function start at line {start+1}")
                break
            # Stop at contract/interface boundary
            if line_lower.startswith("contract ") or line_lower.startswith("interface "):
                logger.debug(f"Hit contract boundary at line {start+1}")
                break
            start -= 1
        # FIX: neu vong lap tren chay het toi start=-1 (khong tim thay
        # function/contract keyword nao phia tren anchor - file di dang),
        # `range(start, len(code_lines))` ben duoi se thanh range(-1, N) ->
        # Python thuc su lap tu i=-1 TRUOC (code_lines[-1] = DONG CUOI file,
        # do numpy... la, Python list negative indexing), lam sai lech dem
        # ngoac tu dong cuoi thay vi dong 0. Clamp ve 0 truoc khi dung tiep.
        start = max(start, 0)
        # Find function end using brace matching
        end = anchor_line - 1
        brace_count = 0
        started = False
        for i in range(start, len(code_lines)):
            line = code_lines[i]
            # Count braces
            brace_count += line.count("{")
            brace_count -= line.count("}")
            if "{" in line:
                started = True
            # Function ends when braces match
            if started and brace_count == 0:
                end = i
                logger.debug(f"Found function end at line {end+1}")
                break
        # Fallback if no proper function found
        # FIX (2026-08-13): `end <= start` sai voi ham 1 dong (vd
        # "constructor() TokenERC20() public {}" — { va } cung dong voi
        # signature). Khi do end == start la KET QUA HOP LE, khong phai loi.
        # Chi fallback khi end < start (that su khong tim duoc bien) hoac
        # brace khong bao gio khep (not started).
        if not started or end < start:
            logger.warning(
                f"Could not find proper function boundaries for line {anchor_line}, "
                f"using default window"
            )
            # Use reasonable default window
            start = max(0, anchor_line - 1 - 30)
            end = min(len(code_lines) - 1, anchor_line - 1 + 30)
        return start, end + 1
    def _category_matches(self, vuln_type: str, expected_category: str) -> bool:
        """
        So khop chuan hoa (khong phan biet hoa/thuong, bo khoang trang dau
        cuoi) giua loai vuln do anchor phat hien va nhan thu muc cua file.
        _extract_vuln_type() luon tra ve 1 trong 11 chuoi taxonomy sach
        (trung voi VulnCategory enum / label_mapping trong
        main_anchor_COMPLETE.py), nen so khop truc tiep la du - khong can
        bang anh xa fuzzy.
        """
        a = (vuln_type or "").strip().lower()
        b = (expected_category or "").strip().lower()
        return bool(a) and bool(b) and a == b
    def _is_boilerplate_function(
        self,
        code_lines: List[str],
        func_start: int,
        func_end: int
    ) -> bool:
        """
        True neu function bao quanh anchor la ham thu vien pho bien
        (SafeMath/Ownable/ERC20 chuan...) VA du ngan de function-boundary
        constraint khong con cach nao thu hep slice hon nua — nghia la
        toan bo slice se chi la doan boilerplate nay, khong mang tin hieu
        phan biet lop.

        Chi khop theo TEN ham + do dai ngan (<=boilerplate_max_lines) de
        tranh loai nham 1 ham trung ten nhung dai/co logic rieng.
        """
        if func_end <= func_start:
            return False
        if func_end - func_start > self.boilerplate_max_lines:
            return False
        # Signature co the trai qua vai dong (tham so dai) — noi 2-3 dong dau
        header = ' '.join(l.strip() for l in code_lines[func_start:func_start + 3])
        return any(p.search(header) for p in self.boilerplate_patterns)
    def _index_contract_context(self, code_lines: List[str]) -> List[Dict[str, Any]]:
        """
        Quet 1 lan ca file: moi contract/library/interface -> dong khai bao,
        pham vi dong, va bang {ten bien trang thai -> dong khai bao} (chi
        cac dong khai bao 1-dong o do sau ngoac 1, ngay trong than contract).
        Dem ngoac theo dong (giong _get_function_bounds) - ngoac trong
        chuoi/comment co the lam lech, chap nhan duoc cho muc dich ngu canh.
        """
        contracts: List[Dict[str, Any]] = []
        depth = 0
        current = None
        for i, line in enumerate(code_lines):
            if FIX_V3 and depth == 0 and 'pragma' in line:
                # (FIX_V3) 'pragma solidity ^0.4.24; contract X {' tren CUNG 1 dong -> truoc day mat header contract
                line = re.sub(r'^\s*pragma\b[^;]*;', '', line)
            stripped = line.strip()
            if depth == 0 and _CONTRACT_DECL_RE.match(line):
                current = {'start': i, 'end': len(code_lines), 'header': stripped.split('{')[0].rstrip(),
                           'state_vars': {}}
                contracts.append(current)
            elif (current is not None and depth == 1 and stripped.endswith(';')
                  and not stripped.startswith(_NON_STATE_DECL_PREFIXES)
                  and '(' not in re.sub(r'mapping\s*\(.*\)', '', _ASSIGN_SPLIT_RE.split(stripped, 1)[0])):
                m = _STATE_VAR_NAME_RE.search(_ASSIGN_SPLIT_RE.split(stripped, 1)[0].rstrip().rstrip(';') + ';')
                if m:
                    current['state_vars'].setdefault(m.group(1), stripped)
                    current.setdefault('state_var_lines', {}).setdefault(stripped, i + 1)
            depth += line.count('{') - line.count('}')
            if depth < 0:
                depth = 0
            if current is not None and depth == 0 and '}' in line and i > current['start']:
                current['end'] = i + 1
                current = None
        return contracts

    def _function_signature(self, anchor_line: int, code_lines: List[str]) -> Optional[str]:
        """Signature (tu dong 'function ...' toi dong chua '{', toi da 8 dong)
        cua ham chua anchor_line, None neu anchor khong nam trong ham."""
        start, _end = self._get_function_bounds(anchor_line, code_lines)
        if start >= len(code_lines) or not code_lines[start].strip().lower().startswith(_FUNC_START_KEYWORDS):
            return None
        sig_lines = []
        for line in code_lines[start:min(start + 8, len(code_lines))]:
            sig_lines.append(line)
            if '{' in line:
                break
        sig = '\n'.join(sig_lines)
        head = sig.split('{')[0].rstrip()
        self._last_sig_range = (start + 1, start + len(sig_lines))
        return head + ' {' if head else None

    def _add_function_signature(self, slice_code: str, anchor_line: int, code_lines: List[str]) -> str:
        """Them signature ham (visibility, modifier, payable, tham so) neu slice
        chua co, va dong ngoac con thieu. Chay TRUOC _append_missing_modifier_
        defs() de buoc do thay duoc modifier trong signature."""
        sig = self._function_signature(anchor_line, code_lines)
        body = slice_code
        if sig and FIX_V3:
            # (FIX_V3 c) so sau khi bo khoang trang: header '...(bool){' trong slice va sig '...(bool) {'
            # truoc day khong khop -> header bi chen lan 2 + them '}'
            _norm_sig = re.sub(r'\s+', '', sig.rstrip().rstrip('{'))
            if _norm_sig and _norm_sig not in re.sub(r'\s+', '', body):
                body = sig + '\n' + body
                self.stats['signature_added'] += 1
                if hasattr(self, '_extra_lines'):
                    self._extra_lines.update(range(self._last_sig_range[0], self._last_sig_range[1] + 1))
        elif sig:
            first_sig_line = sig.split('\n')[0].strip()
            if first_sig_line not in body:
                body = sig + '\n' + body
                self.stats['signature_added'] += 1
        missing = body.count('{') - body.count('}')
        if missing > 0:
            body = body + '\n' + '\n'.join(['}'] * missing)
        return body

    def _wrap_contract_context(self, slice_code: str, anchor_line: int,
                               file_ctx: Optional[List[Dict[str, Any]]]) -> str:
        """Boc slice bang 'contract X is Y {' + khai bao cac bien trang thai
        ma slice tham chieu (kieu uint8/mapping/address... quyet dinh ngu
        nghia lo hong), dong ngoac contract o cuoi."""
        if not file_ctx:
            return slice_code
        ctx = None
        for c in file_ctx:
            if c['start'] < anchor_line <= c['end']:
                ctx = c
        if ctx is None:
            return slice_code
        used = set(_IDENT_RE.findall(slice_code))
        decls = [d for name, d in ctx['state_vars'].items() if name in used and d not in slice_code]
        decls = decls[:_MAX_STATE_VAR_LINES]
        if FIX_V3 and hasattr(self, '_extra_lines'):
            self._extra_lines.add(ctx['start'] + 1)
            self._extra_lines.update(ctx.get('state_var_lines', {}).get(d, 0) for d in decls)
            self._extra_lines.discard(0)
        self.stats['state_var_decls_added'] += len(decls)
        self.stats['semantic_context_added'] += 1
        parts = [ctx['header'] + ' {'] + decls + [slice_code, '}']
        return '\n'.join(parts)

    def _find_custom_modifier_usages(self, slice_code: str) -> set:
        """
        Tim ten "modifier la" (khong phai keyword chuan public/view/payable...)
        dung trong signature cua BAT KY ham nao trong slice. Chi xet phan
        signature TRUOC tu khoa 'returns' (phan sau la kieu/ten bien tra ve,
        khong phai modifier). Bo qua identifier viet Hoa chu cai dau (quy
        uoc Solidity: Type/Contract/Library PascalCase, modifier camelCase)
        va marker <VULN_START>/<VULN_END>.
        """
        usages = set()
        for m in _FUNC_SIG_RE.finditer(slice_code):
            area = m.group(1)
            pre_returns = re.split(r'\breturns\b', area, maxsplit=1)[0]
            for ident in _IDENT_RE.findall(pre_returns):
                if ident in _STANDARD_SIG_KEYWORDS or ident in _MODIFIER_SCAN_EXCLUDE:
                    continue
                if ident[0].isupper():
                    continue
                usages.add(ident)
        return usages

    def _find_modifier_definition(self, modifier_name: str, code_lines: List[str]) -> Optional[str]:
        """Tim dinh nghia `modifier <ten>` trong TOAN BO file (code_lines),
        tra ve doan text nhieu dong hoac None neu khong tim thay."""
        pattern = re.compile(rf'\bmodifier\s+{re.escape(modifier_name)}\b')
        order = list(range(len(code_lines)))
        if FIX_V3 and getattr(self, '_file_ctx', None):
            # (review 2026-11-13) nhieu contract cung ten modifier -> uu tien contract CHUA anchor, roi cac
            # contract no ke thua (BFS theo 'is A, B', ben phai = gan hon); truoc day lay ban DAU TIEN trong file.
            hits = [i for i, line in enumerate(code_lines) if pattern.search(line)]
            if len(hits) > 1:
                ctxs = self._file_ctx
                name_of = lambda c: (re.findall(r'\b(?:contract|library|interface)\s+(\w+)', c['header']) or [''])[0]
                bases_of = lambda c: [b.strip().split('(')[0].strip() for b in
                                      (c['header'].split(' is ', 1)[1].split(',') if ' is ' in c['header'] else [])]
                by_name = {name_of(c): c for c in ctxs}
                al = getattr(self, '_cur_anchor_line', 0)
                cur = next((c for c in ctxs if c['start'] < al <= c['end']), None)
                chain, seen = [], set()
                frontier = [cur] if cur else []
                while frontier:
                    c = frontier.pop(0)
                    if c is None or id(c) in seen:
                        continue
                    seen.add(id(c)); chain.append(c)
                    frontier.extend(by_name.get(b) for b in reversed(bases_of(c)))
                ranked = []
                for c in chain:
                    ranked += [i for i in hits if c['start'] <= i < c['end'] and i not in ranked]
                order = ranked + [i for i in order if i not in ranked]
        for i in order:
            line = code_lines[i]
            if pattern.search(line):
                start, end = self._get_function_bounds(i + 1, code_lines)
                if FIX_V3 and hasattr(self, '_extra_lines'):
                    self._extra_lines.update(range(start + 1, end + 1))
                return '\n'.join(code_lines[start:end])
        return None

    def _append_missing_modifier_defs(self, slice_code: str, code_lines: List[str]) -> str:
        """
        Neu slice dung modifier "la" ma dinh nghia THAT cua no khong nam
        trong chinh slice, tim va noi them dinh nghia do vao cuoi slice -
        de model thay duoc noi dung kiem tra that su (vd co dung kiem tra
        msg.sender == owner khong), khong chi thay ten modifier.
        """
        usages = self._find_custom_modifier_usages(slice_code)
        if not usages:
            return slice_code
        existing_def_names = set(_MODIFIER_DEF_RE.findall(slice_code))
        missing = usages - existing_def_names
        if not missing:
            return slice_code
        appended = []
        for name in sorted(missing):
            definition = self._find_modifier_definition(name, code_lines)
            if definition:
                appended.append(definition)
        if not appended:
            return slice_code
        self.stats['modifier_defs_appended'] += len(appended)
        return slice_code + '\n// --- referenced modifier definition(s) ---\n' + '\n'.join(appended)

    # EXISTING METHODS (unchanged)
    def _extract_line_number_enhanced(
        self, 
        vuln, 
        func_name: str, 
        code: str, 
        code_lines: List[str]
    ) -> int:
        # Strategy 1: Direct dict access
        if isinstance(vuln, dict):
            line = vuln.get('line', 0)
            if line > 0:
                return line
        # Strategy 2: Direct attribute access
        if hasattr(vuln, 'line') and vuln.line:
            return vuln.line
        # Strategy 3: start_line attribute
        if hasattr(vuln, 'start_line') and vuln.start_line:
            return vuln.start_line
        # Strategy 4: Nested location
        if hasattr(vuln, 'location'):
            location = vuln.location
            if hasattr(location, 'line') and location.line:
                return location.line
            if hasattr(location, 'start_line') and location.start_line:
                return location.start_line
        # Strategy 5: AST evidence
        if hasattr(vuln, 'ast_evidence') and vuln.ast_evidence:
            ast_ev = vuln.ast_evidence
            if hasattr(ast_ev, 'line') and ast_ev.line:
                return ast_ev.line
            if isinstance(ast_ev, dict):
                line = ast_ev.get('line', 0)
                if line > 0:
                    return line
        # FIX (2026-08-13): Xac dinh truoc pham vi dong cua CHINH func_name
        # (neu xac dinh duoc ten) de Strategy 6/7 tim trong pham vi nay
        # TRUOC KHI fallback tim toan file. Truoc day tim thang toan file
        # ngay tu dau -> khi 2 ham "hang xom" co code gan giong het nhau
        # (vd burn()/burnFrom() cung dung "totalSupply -= _value;"), line
        # bi gan nham sang ham xuat hien TRUOC trong file, bat ke vuln nay
        # thuc su thuoc ham nao.
        # FIX (2026-11-10): analyzer ghi dong bat dau cua DUNG ham sinh ra ket qua
        # (_func_start_line) -> ham trung ten (nap chong / contract khac cung file)
        # khong con bi gan nham sang ban xuat hien dau tien. Chi tin goi y nay khi
        # dong do thuc su la dong khai bao ham; khong thi dung cach tim theo ten.
        hint = getattr(vuln, '_func_start_line', 0) or 0
        rel_line = getattr(vuln, '_rel_line', None)
        exact = hint + rel_line if (hint and rel_line is not None) else 0
        line_map = getattr(self, '_orig_to_new_line', None)
        if line_map is not None:
            # `code` da bi xoa chu thich/dong trong -> doi tu dong file goc
            hint, exact = line_map.get(hint, 0), line_map.get(exact, 0)
        if FIX_V3 and line_map is None and exact:
            # (FIX_V3 a) slicer cat tren VAN BAN GOC (chi lam trong chu thich, giu so dong) -> dong cua
            # analyzer dung luon. Truoc day kiem 'snippet CON chu thich in dong DA bo chu thich' -> sai,
            # roi doi sang dong khai bao ham / dong giong het o ham khac.
            if 0 < exact <= len(code_lines) and code_lines[exact - 1].strip():
                return exact
            # dong chi co chu thich/trong: analyzer khop regex trong chu thich -> khong phai anchor that
            self.stats['anchor_on_comment_dropped'] = self.stats.get('anchor_on_comment_dropped', 0) + 1
            return 0
        func_range = self._get_function_line_range_at(hint, code_lines) if hint else None
        if func_range is None:
            func_range = self._get_function_line_range(func_name, code_lines) if func_name else None
        elif exact:
            # dong chinh xac = dong dau ham + vi tri trong ham; kiem lai bang noi dung
            text = (getattr(vuln, 'code_snippet', None) or (vuln.evidence[0] if getattr(vuln, 'evidence', None) else '') or '')
            text = next((ln.strip() for ln in str(text).split('\n') if ln.strip()), '')
            if text and func_range[0] <= exact <= min(func_range[1], len(code_lines)) and text in code_lines[exact - 1]:
                return exact
        # Strategy 6: Code snippet search
        if hasattr(vuln, 'code_snippet') and vuln.code_snippet:
            snippet = (_strip_comments_text(vuln.code_snippet) if FIX_V3 else vuln.code_snippet).strip()
            if snippet:
                # FIX (2026-08-18, data review uu tien 2): nhieu rule regex
                # (vd TOD_001/004/005 dang "function ...(...) {" voi tham so
                # dai trai nhieu dong, hoac REEN_006 dung [\s\S]{0,1000}?)
                # sinh ra match/snippet TRAI NHIEU DONG (chua '\n'). Ca
                # _find_code_in_lines lan _find_pattern_in_lines chi so
                # khop TUNG DONG DON LE (`pattern in code_lines[i-1]`), nen
                # 1 pattern nhieu dong KHONG BAO GIO khop bat ky dong nao -
                # anchor_line=0 -> bi bo qua hoan toan du fallback tim toan
                # file van chay (van tim theo tung dong). Kiem chung doc
                # lap (trace_tod_funnel.py, 150 file TOD that): 59,3% roi
                # vao "vuln_found_but_no_slice" dung vi ly do nay. Sua:
                # chi lay DONG DAU TIEN khong rong cua snippet/evidence -
                # dong nay luon la diem bat dau hop ly cua vi pham.
                snippet = next((ln.strip() for ln in snippet.split('\n') if ln.strip()), snippet)
                line = self._find_code_in_lines(snippet, code_lines, search_range=func_range,
                                                whole_file=not (FIX_V3 and func_range))
                if line > 0:
                    logger.debug(f"Found line via code_snippet: {line}")
                    return line
        # Strategy 7: Evidence pattern search
        if hasattr(vuln, 'evidence') and vuln.evidence:
            evidence_list = vuln.evidence if isinstance(vuln.evidence, list) else [vuln.evidence]
            for evidence in evidence_list:
                if isinstance(evidence, str):
                    pattern = (_strip_comments_text(evidence) if FIX_V3 else evidence).strip().lstrip('.')
                    if pattern:
                        # Xem FIX o Strategy 6 o tren - cung ly do.
                        pattern = next((ln.strip() for ln in pattern.split('\n') if ln.strip()), pattern)
                        line = self._find_pattern_in_lines(pattern, code_lines, search_range=func_range,
                                                           whole_file=not (FIX_V3 and func_range))
                        if line > 0:
                            logger.debug(f"Found line via evidence pattern: {line}")
                            return line
        # Strategy 8: Function name lookup
        if func_name:
            line = self._find_function_line(func_name, code_lines)
            if line > 0:
                logger.debug(f"Using function start line: {line}")
                return line
        logger.warning(
            f"Could not extract line for {func_name}: "
            f"tried all strategies, vuln type: {type(vuln).__name__}"
        )
        return 0
    def _find_code_in_lines(
        self, snippet: str, code_lines: List[str],
        search_range: Optional[Tuple[int, int]] = None, whole_file: bool = True
    ) -> int:
        """
        Find exact code snippet in lines.

        FIX: neu co search_range (pham vi dong 1-indexed, inclusive cua
        dung ham dang xet), uu tien tim TRONG pham vi do truoc — tranh gan
        nham line sang 1 ham khac co code trung nhau xuat hien som hon
        trong file. Chi fallback tim toan file neu khong thay trong range
        (giu tuong thich nguoc cho cac truong hop khong xac dinh duoc ham).
        """
        snippet = snippet.strip()
        if search_range:
            s, e = search_range
            for i in range(max(1, s), min(len(code_lines), e) + 1):
                if snippet in code_lines[i - 1]:
                    return i
        if not whole_file:   # (FIX_V3) da biet ham -> khong nhay sang dong giong het o ham khac
            return 0
        for i, line in enumerate(code_lines, 1):
            if snippet in line:
                return i
        return 0
    def _find_pattern_in_lines(
        self, pattern: str, code_lines: List[str],
        search_range: Optional[Tuple[int, int]] = None, whole_file: bool = True
    ) -> int:
        """Find pattern in lines (supports partial match). Xem FIX o
        _find_code_in_lines — cung logic uu tien search_range."""
        pattern = pattern.strip().lstrip('.').rstrip(';')
        if not pattern:
            return 0
        pattern_no_space = pattern.replace(' ', '')
        if search_range:
            s, e = search_range
            rng = range(max(1, s), min(len(code_lines), e) + 1)
            for i in rng:
                if pattern in code_lines[i - 1]:
                    return i
            for i in rng:
                if pattern_no_space in code_lines[i - 1].replace(' ', ''):
                    return i
        if not whole_file:   # (FIX_V3) xem _find_code_in_lines
            return 0
        # Try exact match first
        for i, line in enumerate(code_lines, 1):
            if pattern in line:
                return i
        # Try fuzzy match (remove spaces)
        for i, line in enumerate(code_lines, 1):
            line_no_space = line.replace(' ', '')
            if pattern_no_space in line_no_space:
                return i
        return 0
    def _find_function_line(self, func_name: str, code_lines: List[str]) -> int:
        """Find function definition line"""
        pattern = rf'\bfunction\s+{re.escape(func_name)}\s*\('
        for i, line in enumerate(code_lines, 1):
            if re.search(pattern, line):
                return i
        return 0
    def _get_function_line_range_at(
        self, start_line: int, code_lines: List[str]
    ) -> Optional[Tuple[int, int]]:
        """Pham vi dong (1-indexed, inclusive) cua ham KHAI BAO TAI start_line.
        Tra None neu dong do khong phai dong khai bao ham / khong co than ham."""
        if not 0 < start_line <= len(code_lines):
            return None
        if not re.search(r'\b(?:function|constructor|modifier)\b', code_lines[start_line - 1]):
            return None
        brace_count, started = 0, False
        for i in range(start_line - 1, len(code_lines)):
            line = code_lines[i]
            if not started and ';' in line and '{' not in line:
                return None  # khai bao khong co than ham
            brace_count += line.count("{") - line.count("}")
            if "{" in line:
                started = True
            if started and brace_count <= 0:
                return (start_line, i + 1)
        return None
    def _get_function_line_range(
        self, func_name: str, code_lines: List[str]
    ) -> Optional[Tuple[int, int]]:
        """
        Tim pham vi dong (1-indexed, inclusive) cua ham theo TEN — dung de
        gioi han Strategy 6/7 trong _extract_line_number_enhanced.

        Tra None neu khong xac dinh duoc ten (vd '<constructor>' hay cac
        ten dac biet khac khong khop pattern 'function X(') — caller se
        fallback tim toan file nhu hanh vi cu.
        """
        if not func_name or func_name.startswith('<'):
            return None
        start_line = self._find_function_line(func_name, code_lines)
        if start_line == 0:
            return None
        idx = start_line - 1
        brace_count = 0
        started = False
        end_idx = idx
        for i in range(idx, len(code_lines)):
            line = code_lines[i]
            brace_count += line.count("{")
            brace_count -= line.count("}")
            if "{" in line:
                started = True
            if started and brace_count == 0:
                end_idx = i
                break
        if not started:
            return None
        return (start_line, end_idx + 1)
    def _extract_vuln_type(self, vuln) -> str:
        """Extract vulnerability type"""
        # Try dict
        if isinstance(vuln, dict):
            return vuln.get('type', 'unknown')
        # Try vuln_type
        if hasattr(vuln, 'vuln_type'):
            vtype = vuln.vuln_type
            if hasattr(vtype, 'value'):
                return vtype.value
            return str(vtype)
        # Try type
        if hasattr(vuln, 'type'):
            vtype = vuln.type
            if hasattr(vtype, 'value'):
                return vtype.value
            return str(vtype)
        # Try category
        if hasattr(vuln, 'category'):
            return vuln.category
        return 'unknown'
    def _filter_structural_noise(self, code: str) -> str:
        """
        Remove constructor, getter, logging.

        FIX (phat hien qua test: anchor nam trong constructor -> slice bi
        xoa TOAN BO, roi bi loai am tham o buoc kiem tra do dai toi thieu):
        cac regex xoa constructor/getter hoat dong tren toan bo slice_code,
        KHONG biet slice do co phai chinh la noi chua anchor (<VULN_START>/
        <VULN_END>) hay khong. Neu anchor nam trong constructor (hoan toan
        hop le - constructor cung co the co WeakAccessMod/IntegerUO...),
        con constructor lai khong co block long nhau -> regex khop TRON VEN
        ca constructor, xoa mat luon noi dung can giu. Dung callback de KHONG
        BAO GIO xoa doan nao chua marker anchor.
        """
        def _safe_sub(pattern, replacement, text, flags=0):
            def repl(m):
                # FIX: marker <VULN_START> co the nam TRUOC diem regex bat
                # dau khop (vd tren cung dong voi "constructor(") nen chi
                # phan khop co the chi chua VULN_END ma khong chua VULN_START
                # - phai kiem tra CA HAI, thieu 1 trong 2 van la dau hieu
                # anchor nam trong doan sap bi xoa.
                span = m.group(0)
                if FIX_V3 and any(m.start() < e and s0 < m.end() for s0, e in marker_spans):
                    # (FIX_V3) doan khop nam GIUA 2 marker (vd anchor Timestamp chinh la 'emit X(.., now);')
                    # -> truoc day bi xoa, slice con 'VULN_START VULN_END' rong
                    return span
                return span if ('VULN_START' in span or 'VULN_END' in span) else replacement
            marker_spans = [(mm.start(), mm.end()) for mm in re.finditer(r'<VULN_START>.*?<VULN_END>', text, re.DOTALL)] \
                if FIX_V3 else []
            return re.sub(pattern, repl, text, flags=flags)

        filtered = code
        # Remove constructor
        filtered = _safe_sub(
            r'constructor\s*\([^)]*\)\s*(?:public|internal|private)?\s*\{[^\}]*\}',
            '',
            filtered,
            flags=re.DOTALL
        )
        # Remove getters
        filtered = _safe_sub(
            r'function\s+get\w+\s*\([^)]*\)\s*(?:public|external)\s+(?:view|pure)\s+returns\s*\([^)]*\)\s*\{[^\}]*\}',
            '',
            filtered
        )
        # Remove events
        filtered = _safe_sub(r'emit\s+\w+\s*\([^)]*\)\s*;', '', filtered)
        # Remove logging comments
        filtered = re.sub(r'//.*[Ll]og.*$', '', filtered, flags=re.MULTILINE)
        # Clean up whitespace
        filtered = re.sub(r'\n\s*\n\s*\n', '\n\n', filtered)
        return filtered.strip()
    def _estimate_tokens(self, code: str) -> int:
        """Estimate token count"""
        tokens = re.findall(r'\w+|[^\w\s]', code)
        return len(tokens)
    def _empty_metrics(self) -> AnchorSliceMetrics:
        """Return empty metrics"""
        return AnchorSliceMetrics(
            num_contracts=0,
            num_anchors=0,
            num_slices=0,
            expansion_ratio=0,
            avg_tokens_per_slice=0,
            min_tokens=0,
            max_tokens=0,
            total_time=0,
            original_total_lines=0,
            sliced_total_tokens=0,
            function_bounded_count=0,
            anchor_marked_count=0,
            filtered_short_count=0,
            filtered_long_count=0,
            filtered_boilerplate_count=0,
            filtered_wrong_category_count=0,
            modifier_defs_appended_count=0
        )
    def get_statistics(self) -> Dict:
        import numpy as np
        token_counts = self.stats['token_counts']
        stats = {
            'total_slices': len(token_counts),
            'function_bounded': self.stats['function_bounded'],
            'anchor_marked': self.stats['anchor_marked'],
            'filtered_short': self.stats['filtered_short'],
            'filtered_long': self.stats['filtered_long'],
            'filtered_boilerplate': self.stats['filtered_boilerplate'],
            'filtered_wrong_category': self.stats['filtered_wrong_category'],
            'modifier_defs_appended': self.stats['modifier_defs_appended'],
            'window_sizes_used': dict(self.stats['window_sizes_used'])
        }
        if token_counts:
            stats['token_stats'] = {
                'mean': float(np.mean(token_counts)),
                'median': float(np.median(token_counts)),
                'min': int(min(token_counts)),
                'max': int(max(token_counts)),
                'std': float(np.std(token_counts))
            }
        else:
            stats['token_stats'] = {
                'mean': 0, 'median': 0, 'min': 0, 'max': 0, 'std': 0
            }
        return stats
# CONVENIENCE FUNCTION
def slice_with_anchor_method(
    source_code: str,
    vuln_results: Dict[str, List[Any]],
    window_tokens: int = 800,
    enable_improvements: bool = True,
    expected_category: Optional[str] = None
) -> Tuple[List[str], AnchorSliceMetrics]:
    slicer = AnchorBasedSlicingIntegration(
        window_tokens=window_tokens,
        enable_structural_filter=True,
        enable_adaptive_window=enable_improvements,
        enable_function_boundary=enable_improvements,
        enable_anchor_marking=enable_improvements,
        enable_extreme_filtering=False  # Keep this optional
    )
    return slicer.slice_vulnerable_code(source_code, vuln_results, expected_category=expected_category)