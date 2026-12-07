from multiprocessing import get_context
from concurrent.futures import ProcessPoolExecutor
import os
import json
import pickle
import hashlib
import shutil
import sys
import tempfile
from itertools import islice
from sklearn import pipeline
import torch
import pandas as pd
import numpy as np
from pathlib import Path
from typing import Dict, List, Tuple, Optional, Any, TYPE_CHECKING, Union
from collections import Counter, defaultdict
import re
import time
import traceback
import gc
import contextlib
import argparse
import queue
from tqdm import tqdm

# CFG/DFG feature (2026-08-21) - xem solidity_cfg_dfg_builder.py. Import
# optional/graceful: pipeline chinh KHONG duoc phep sap neu module nay loi.
try:
    from solidity_cfg_dfg_builder import compute_function_cfg_dfg_features
except Exception:
    def compute_function_cfg_dfg_features(func_node):
        return {
            "cfg_num_branches": 0, "cfg_cyclomatic_complexity": 1,
            "dfg_num_vars": 0, "dfg_num_def_use_edges": 0,
            "dfg_num_external_call_taint": 0,
        }
# CONFIG.PY INTEGRATION 
try:
    from config import (
        get_config,
        setup_config_interactive,
        ConfigLoader,
        PathDetector
    )
    CONFIG_PY_AVAILABLE = True
    print(" config.py loaded successfully")
except ImportError as e:
    CONFIG_PY_AVAILABLE = False
    print(f" config.py not available: {e}")
    print("   Will use PipelineConfig with CLI arguments")
# ============================================================================
try:
    from functionCallGraph import FunctionCallGraph
    GRAPH_FEATURES_AVAILABLE = True
except ImportError:
    FunctionCallGraph = None
    GRAPH_FEATURES_AVAILABLE = False
    from functionCallGraph import FunctionCallGraph
    GRAPH_FEATURES_AVAILABLE = True
    print("FunctionCallGraph imported successfully")
except ImportError as e:
    FunctionCallGraph = None
    GRAPH_FEATURES_AVAILABLE = False
    print(f"FunctionCallGraph import failed: {e}")
from sklearn.preprocessing import StandardScaler, MinMaxScaler, LabelEncoder
from sklearn.model_selection import train_test_split, StratifiedKFold
from sklearn.utils.class_weight import compute_class_weight
from torch.nn.utils.rnn import pad_sequence
from torch.utils.data import Dataset, DataLoader
from config import (
    get_config,
    setup_config_interactive,
    AppConfig,
    ConfigLoader,
    PathDetector
)
from tokenizer import (
    SolidityTokenizer, 
    Config, 
    DataProcessor,
    SolidityPreprocessor,
    setup_logger
)
from vulnerability_analyzer import (
    UltimateVulnerabilityAnalyzer,
    FunctionExtractor,
    VulnerabilityResult,
    SemanticAnalyzer,
    EnhancedCallGraphAnalyzer,
    VulnerabilityDictionary,
    SafeMathDetector,
    ErrorHandler,
    ErrorSeverity,
    AnalysisError,
    CompiledPatternCache,
    OptimalProgramSlicer,
    OptimalSDGBuilder,
    SlicingCriterion,
    SliceResult,
    OptimalSliceFormatter
)
from secondAnalyzer import (
    extract_contract_info,
    calculate_loc,
    detect_solidity_features,
    detect_duplicates,
    extract_events,
    extract_functional_features,
    extract_ast_features,
    extract_abi_features,
    count_opcodes,
    extract_length_and_entropy,
    count_bytecode,
    flatten_analysis_result
)
# ANCHOR-BASED SLICING
from anchor_slicing_integration import (
    AnchorBasedSlicingIntegration,
    AnchorSliceMetrics,
    slice_with_anchor_method
)
# Optional: Import comparator để có thể compare methods
from slicing_performance_comparison import SlicingComparator
import logging
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)
logger = setup_logger()
#  REMOVE TIMEOUT DECORATOR - USE DIRECT CALLS INSTEAD
class TimeoutError(Exception):
    """Exception raised when function execution times out"""
    pass
def _timeout_target_wrapper(func, args, kwargs, result_queue):
    """Worker wrapper with cleanup."""
    try:
        if kwargs is None:
            kwargs = {}
        result = func(*args, **kwargs)
        result_queue.put(('success', result))
    except Exception as e:
        tb = traceback.format_exc()
        try:
            # Send serializable error tuple (type, message, traceback)
            result_queue.put(('error', (type(e).__name__, str(e), tb)))
        except Exception:
            # Fallback: send basic string info
            try:
                result_queue.put(('error', ('Exception', str(e), tb)))
            except Exception:
                pass
    finally:
        try:
            cleanup_resources()
        except Exception:
            pass
# TOP-LEVEL WORKER FUNCTIONS (PICKLABLE)
def _analyze_file_worker(solidity_path: str) -> Tuple[Dict, Optional[Dict]]:
    """Worker function for vulnerability analysis (picklable)."""
    try:
        #  Log start with filename
        file_name = os.path.basename(solidity_path)
        logger.info(f"   Starting analysis: {file_name}")
        from vulnerability_analyzer import UltimateVulnerabilityAnalyzer
        logger.info(f"   Creating analyzer...")
        analyzer = UltimateVulnerabilityAnalyzer(solidity_path)
        logger.info(f"   Running vulnerability analysis...")
        vuln_results = analyzer.analyze_functions()
        #   Validate vuln_results
        if vuln_results is None:
            logger.warning("Analysis returned None")
            vuln_results = {}
        elif not isinstance(vuln_results, dict):
            logger.warning(f"Analysis returned non-dict: {type(vuln_results).__name__}")
            vuln_results = {}
        logger.info(f"   Analysis complete, found {len(vuln_results)} functions")
        ast_data = None
        try:
            if hasattr(analyzer, 'ast_data'):
                ast_data = analyzer.ast_data
            elif hasattr(analyzer, 'get_ast'):
                ast_data = analyzer.get_ast()
            else:
                try:
                    #  Correct AST retrieval API
                    from solidityAST import SolidityConfig, SolidityAST
                    config = SolidityConfig(solidity_path)
                    ast_obj = SolidityAST(config)
                    ast_data = ast_obj.ast_data
                except Exception as e:
                    logger.debug(f"Fallback AST generation failed: {e}")
                    pass
        except Exception:
            pass
        #   Validate AST data
        if ast_data is not None and not isinstance(ast_data, dict):
            logger.debug(f"Invalid AST type: {type(ast_data).__name__}")
            ast_data = None
        if AST_OK_COL:
            # (2026-11-14, REVIEW_PIPELINE §13) ast_ok = co AST va AST KHONG phai ban parse-only (secondAnalyzer
            # _fixv3_parse_only_ast danh dau 'parse_only': True) -> chi so W tinh tren file bien dich duoc
            parse_only = False
            try:
                cs = getattr(getattr(analyzer, 'ast', None), 'compiled_source', None)
                if isinstance(cs, dict):
                    parse_only = any(isinstance(v, dict) and v.get('parse_only') for v in cs.values())
            except Exception:
                parse_only = False
            return vuln_results, ast_data, bool(ast_data is not None and not parse_only)
        return vuln_results, ast_data
    except Exception as e:
        logger.error(f"Analysis worker failed: {e}")
        return {}, None
# RESOURCE MANAGEMENT
@contextlib.contextmanager
def gpu_memory_manager():
    """Context manager for automatic GPU memory cleanup."""
    try:
        yield
    finally:
        if torch.cuda.is_available():
            torch.cuda.empty_cache()
            torch.cuda.synchronize()
        gc.collect()
        logger.debug(" GPU memory cleaned up")
def cleanup_resources():
    """Comprehensive resource cleanup."""
    collected = gc.collect()
    if torch.cuda.is_available():
        torch.cuda.empty_cache()
    #  xóa locked files 
    temp_dir = tempfile.gettempdir()
    for item in os.listdir(temp_dir):
        if item.startswith('solidity_'):
            try:
                item_path = os.path.join(temp_dir, item)
                #  Retry logic
                for attempt in range(3):
                    try:
                        if os.path.isfile(item_path):
                            os.remove(item_path)
                        elif os.path.isdir(item_path):
                            shutil.rmtree(item_path)
                        break
                    except PermissionError:
                        if attempt < 2:
                            time.sleep(0.5)  # Wait & retry
                        continue
            except Exception as e:
                logger.debug(f"Could not clean {item}: {e}")
# Mot file Solidity co ma thi phai khai bao it nhat 1 contract/library/interface.
# Khong dat \b ben trai: 11 file BCCC la JSON nhieu file cua Etherscan, ma nam
# trong chuoi da escape ("...\ncontract X") - van co ma nen khong loai o day.
_SOLIDITY_UNIT_RE = re.compile(rb'(?:contract|library|interface)\b')
def has_solidity_code(file_path) -> bool:
    """
    False neu file .sol KHONG chua ma Solidity nao (khong khai bao contract/
    library/interface). (2026-11-10) BCCC-SCsVul-2024 co 959 file chi chua
    1 con so (vd "886"), TAT CA nam trong WeakAccessMod (959/1.918 file cua
    lop), va 1 file Vyper (nam o 2 thu muc). Chung khong sinh slice nao nhung
    van duoc dem la mau cua lop -> loai ngay tu buoc liet ke file.
    Contract rong hop le (vd `contract Empty{}`) van duoc giu.
    """
    try:
        with open(file_path, 'rb') as f:
            return bool(_SOLIDITY_UNIT_RE.search(f.read()))
    except OSError:
        return True  # khong doc duoc -> de buoc xu ly file bao loi nhu cu
_IMPORT_STMT_RE = re.compile(r'^[ \t]*import\b[^;]*;[ \t]*\r?\n?', re.MULTILINE)
_IMPORT_PATH_RE = re.compile(r'^[ \t]*import\b[^;"\']*["\']([^"\']+)["\']', re.MULTILINE)
_EXPERIMENTAL_050_RE = re.compile(r'^[ \t]*pragma\s+experimental\s+"v0\.5\.0"\s*;[ \t]*\r?\n?', re.MULTILINE)
_SPDX_LINE_RE = re.compile(r'^[ \t]*//[ \t]*SPDX-License-Identifier:.*\r?\n?', re.MULTILINE)
def unwrap_multifile_json(text: str) -> Optional[str]:
    """
    (2026-11-10) 166 file BCCC-SCsVul-2024 khong phai ma Solidity thuan ma la
    JSON NHIEU FILE cua Etherscan: {"A.sol": {"content": "..."}, ...} (2 file
    la standard-json boc 2 lan ngoac: {{"sources": {...}}}). solc khong bien
    dich duoc -> truoc day cac file nay hong o buoc phan tich va mat trang.
    Tra ve 1 file Solidity PHANG: noi dung cac file con noi lai theo thu tu
    phu thuoc (file bi import dung truoc), bo cac lenh import (da gop chung)
    va chi giu dong SPDX dau tien (solc >= 0.6.8 bao loi neu co nhieu dong).
    Tra ve None neu `text` khong phai dang nay (file Solidity binh thuong).
    Gioi han: `import ... as X` / `import {A as B}` (doi ten) khong duoc xu ly.
    """
    stripped = text.lstrip('\ufeff \t\r\n')
    if not stripped.startswith('{'):
        return None
    stripped = stripped.rstrip()
    data = None
    for candidate in (stripped, stripped[1:-1]):  # [1:-1]: dang boc 2 lan ngoac
        try:
            data = json.loads(candidate, strict=False)
            break
        except ValueError:
            continue
    if not isinstance(data, dict):
        return None
    if isinstance(data.get('sources'), dict):
        data = data['sources']
    sources = {name: entry['content'] for name, entry in data.items()
               if isinstance(entry, dict) and isinstance(entry.get('content'), str)}
    if not sources or len(sources) != len(data):
        return None
    by_base = {}
    for name in sources:
        by_base.setdefault(os.path.basename(name), name)
    ordered, state = [], {}
    def visit(name):
        if state.get(name):
            return  # da xong, hoac dang xu ly (import vong) -> bo qua
        state[name] = 1
        for imported in _IMPORT_PATH_RE.findall(sources[name]):
            dep = imported if imported in sources else by_base.get(os.path.basename(imported))
            if dep:
                visit(dep)
        state[name] = 2
        ordered.append(name)
    for name in sources:
        visit(name)
    # `pragma experimental "v0.5.0"` chi co hieu luc trong file con chua no; gop
    # lai thi no ap len moi file -> file con viet theo luat 0.4 (vd dung lai bien
    # vong for ngoai khoi) bao "Undeclared identifier". Bo khi khong phai file
    # con nao cung co.
    drop_experimental = not all(_EXPERIMENTAL_050_RE.search(src) for src in sources.values())
    parts, seen_spdx, seen_bodies = [], False, set()
    for name in ordered:
        body = _IMPORT_STMT_RE.sub('', sources[name])
        if drop_experimental:
            body = _EXPERIMENTAL_050_RE.sub('', body)
        # cung 1 file xuat hien 2 lan duoi 2 duong dan -> "Identifier already declared"
        key = re.sub(r'\s+', '', body)
        if key in seen_bodies:
            continue
        seen_bodies.add(key)
        if seen_spdx:
            body = _SPDX_LINE_RE.sub('', body)
        elif _SPDX_LINE_RE.search(body):
            seen_spdx = True
        parts.append(f"// ---- {name} ----\n{body.rstrip()}\n")
    return "\n".join(parts)
def read_file_with_encoding(file_path: str) -> str:
    """Read a file with multiple encoding attempts."""
    if not isinstance(file_path, str):
        raise TypeError(f"file_path must be a string, got {type(file_path).__name__}")
    if not file_path or not file_path.strip():
        raise ValueError("file_path cannot be empty or None")
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")
    if not os.path.isfile(file_path):
        raise ValueError(f"Path is not a file: {file_path}")
    encodings = ['utf-8', 'latin-1', 'cp1252', 'iso-8859-1']
    for encoding in encodings:
        try:
            with open(file_path, 'r', encoding=encoding) as file:
                content = file.read()
                logger.debug(f"Successfully read file with {encoding} encoding")
                return content
        except (UnicodeDecodeError, UnicodeError):
            continue
        except Exception as e:
            logger.error(f"Unexpected error reading file with {encoding}: {e}")
            continue
    raise IOError(f"Failed to read file {file_path} with any supported encoding")
#   NULL SAFETY HELPERS
def safe_get(dict_obj, key, default=None):
    """Safely get value from dictionary with null safety."""
    if dict_obj is None:
        return default
    if not isinstance(dict_obj, dict):
        logger.warning(f"Expected dict but got {type(dict_obj).__name__}")
        return default
    return dict_obj.get(key, default)
def safe_dict_get_nested(dict_obj, keys, default=None):
    """Safely get nested value from dictionary."""
    if dict_obj is None:
        return default
    current = dict_obj
    for key in keys:
        if not isinstance(current, dict):
            return default
        current = current.get(key)
        if current is None:
            return default
    return current
def safe_list_get(list_obj, index, default=None):
    """Safely get item from list with bounds checking."""
    if list_obj is None or not isinstance(list_obj, list):
        return default
    try:
        return list_obj[index] if 0 <= index < len(list_obj) else default
    except (IndexError, TypeError):
        return default
def validate_dict(obj, obj_name="object"):
    """Validate object is dict, return empty dict if not."""
    if obj is None:
        logger.debug(f"{obj_name} is None, returning empty dict")
        return {}
    if not isinstance(obj, dict):
        logger.warning(f"{obj_name} is not a dict (got {type(obj).__name__})")
        return {}
    return obj
def validate_list(obj, obj_name="object"):
    """Validate object is list, return empty list if not."""
    if obj is None:
        logger.debug(f"{obj_name} is None, returning empty list")
        return []
    if not isinstance(obj, list):
        logger.warning(f"{obj_name} is not a list (got {type(obj).__name__})")
        return []
    return obj
def safe_iterate_dict(dict_obj):
    """Safe iteration over dict items."""
    if dict_obj is None or not isinstance(dict_obj, dict):
        return {}
    return dict_obj
def safe_iterate_list(list_obj):
    """Safe iteration over list items."""
    if list_obj is None or not isinstance(list_obj, list):
        return []
    return list_obj
# PRE-COMPILED REGEX PATTERNS
_PRAGMA_PATTERNS = {
    'caret': re.compile(r'pragma\s+solidity\s*\^', re.IGNORECASE),
    'tilde': re.compile(r'pragma\s+solidity\s*~', re.IGNORECASE),
    'gt': re.compile(r'pragma\s+solidity\s*>', re.IGNORECASE),
    'gte': re.compile(r'pragma\s+solidity\s*>=', re.IGNORECASE),
    'lte': re.compile(r'pragma\s+solidity\s*<=', re.IGNORECASE),
    'lt': re.compile(r'pragma\s+solidity\s*<(?!=)', re.IGNORECASE),
    'eq': re.compile(r'pragma\s+solidity\s*==', re.IGNORECASE),
}
# CEI-PATTERN FEATURES (2026-08-18)
# Muc dich: Reentrancy/CallToUnknown/UnusedReturn co F1 thap nhat (0.54-0.60)
# trong khi cung xoay quanh CUNG mot cu phap be mat (.call/.send/.transfer) -
# xem thao luan phien lam viec 2026-08-18. Khong co feature nao hien co ma
# hoa 3 thuoc tinh ngu nghia phan biet 3 loai nay: (1) co state-write SAU
# external call trong cung ham khong (dau hieu vi pham Checks-Effects-
# Interactions - dac trung cua Reentrancy), (2) co reentrancy-guard khong,
# (3) co kiem tra return value cua low-level call khong (dac trung cua
# UnusedReturn). Day la heuristic dua tren RAW SOURCE TEXT (truoc khi
# canonical hoa/tokenize) - LUU Y: cac feature nay PHAI duoc tinh tu `code`
# (van ban goc/slice truoc tokenize), KHONG tinh duoc tu `tokens` da
# canonical hoa, vi tokenizer gop cac toan tu `=`/`==`/`+=`... thanh chung
# 1 token <ASSIGN>/<CMP> va gop `(`/`)`/`{`/`}` thanh <PAREN>/<BLOCK>, mat
# het thong tin can thiet de phat hien cac pattern nay tu chuoi token.
_EXTERNAL_CALL_PATTERN = re.compile(
    r'\.(?:call|delegatecall|staticcall)\s*(?:\.value\s*\([^)]*\))?\s*(?:\{[^}]*\})?\s*\(|'
    r'\.(?:send|transfer)\s*\(',
    re.IGNORECASE
)
_STATE_WRITE_PATTERN = re.compile(
    r'^[A-Za-z_]\w*(?:\[[^\]]*\])?(?:\.\w+)?\s*'
    r'(?:\+=|-=|\*=|/=|%=|\|=|&=|\^=|<<=|>>=|=(?!=))'
)
_LOCAL_DECL_KEYWORDS = (
    'uint', 'int', 'address', 'bool', 'string', 'bytes', 'mapping', 'struct',
    'require', 'assert', 'return', 'emit', 'if', 'for', 'while', 'function',
)
_REENTRANCY_GUARD_PATTERN = re.compile(
    r'nonReentrant|ReentrancyGuard|reentrancyLock|_notEntered|\b_?locked\b'
    r'|_status\s*(?:==|!=)',
    re.IGNORECASE
)
_RETURN_CHECK_PATTERN = re.compile(
    r'require\s*\([^)]*\b(?:success|sent|ok)\b|'
    r'require\s*\([^;{}]*\.\s*(?:call|send)\s*[^;{}]*\)',
    re.IGNORECASE
)
# (2026-11-13) PIPELINE_FIX_V3=1: cat slice tren van ban goc (xem slice_vulnerable_code call) + offset theo byte
# (solidity_pdg_slicer / vulnerability_analyzer) + bo '}' mo coi (solidityAST). Mac dinh TAT = hanh vi cu.
PIPELINE_FIX_V3 = os.environ.get('PIPELINE_FIX_V3', '0') == '1'
# (2026-11-14, Ban 2, REVIEW_PIPELINE §13) AST_OK_COL=1: them cot cap-file 'ast_ok' (= ast_data is not None and not
# parse_only) vao CUOI moi hang slice. Mac dinh TAT: CSV giu nguyen tung byte.
AST_OK_COL = os.environ.get('AST_OK_COL', '0') == '1'
def blank_comments_keep_bytes(code: str) -> str:
    """Thay noi dung chu thich bang dau cach, GIU NGUYEN so dong va so BYTE UTF-8 (ky tu nhieu byte -> nhieu dau
    cach) -> offset 'src' cua AST (tinh tren file goc) van dung tren van ban nay. Chuoi giu nguyen."""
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
def build_line_map(original_code: str, processed_code: str) -> Tuple[Dict[int, int], Dict[int, int]]:
    """
    (2026-11-10) Bang doi so dong (1-indexed) giua file GOC va code sau tien xu ly
    (SolidityPreprocessor xoa chu thich, dong trong, event/pragma...). Analyzer
    doc file goc, anchor slicer chay tren code da tien xu ly nen so dong lech.
    Tra (goc -> moi, moi -> goc); dong khong ghep duoc thi khong co trong bang.
    Ghep tuan tu: moi dong moi la (mot phan cua) 1 dong goc o phia sau dong da ghep.
    """
    def key(s: str) -> str:
        return re.sub(r'\s+', '', s)
    orig_keys = [key(x) for x in original_code.split('\n')]
    orig_to_new: Dict[int, int] = {}
    new_to_orig: Dict[int, int] = {}
    j = 0
    for i, line in enumerate(processed_code.split('\n')):
        k = key(line)
        if not k:
            continue
        for t in range(j, min(len(orig_keys), j + 400)):
            ok = orig_keys[t]
            if not ok or ok.startswith(('//', '*', '/*')):
                continue
            if ok == k or ok.startswith(k) or (len(k) >= 8 and k in ok):
                orig_to_new[t + 1] = i + 1
                new_to_orig[i + 1] = t + 1
                j = t + 1
                break
    return orig_to_new, new_to_orig
def fix_common_syntax_errors(code: str) -> str:
    """Fix common Solidity syntax errors."""
    if code is None:
        raise ValueError("code cannot be None")
    if not isinstance(code, str):
        raise TypeError(f"code must be a string, got {type(code).__name__}")
    if not code.strip():
        logger.warning("Empty code provided to fix_common_syntax_errors")
        return code
    code = _PRAGMA_PATTERNS['caret'].sub('pragma solidity ^', code)
    code = _PRAGMA_PATTERNS['tilde'].sub('pragma solidity ~', code)
    code = _PRAGMA_PATTERNS['gt'].sub('pragma solidity >', code)
    code = _PRAGMA_PATTERNS['gte'].sub('pragma solidity >=', code)
    code = _PRAGMA_PATTERNS['lte'].sub('pragma solidity <=', code)
    code = _PRAGMA_PATTERNS['lt'].sub('pragma solidity <', code)
    code = _PRAGMA_PATTERNS['eq'].sub('pragma solidity ==', code)
    code = re.sub(r'function\s+(\w+)\s*\(', r'function \1(', code)
    code = re.sub(r'\buint\s+\(', 'uint(', code)
    code = re.sub(r'\bint\s+\(', 'int(', code)
    code = re.sub(r'\baddress\s+\(', 'address(', code)
    code = re.sub(r'\)public', ') public', code)
    code = re.sub(r'\)private', ') private', code)
    code = re.sub(r'\)internal', ') internal', code)
    code = re.sub(r'\)external', ') external', code)
    code = re.sub(r'\)payable', ') payable', code)
    code = re.sub(r'\)view', ') view', code)
    code = re.sub(r'\)pure', ') pure', code)
    code = re.sub(r'\)constant', ') constant', code)
    code = re.sub(r'\)returns\s*\(', ') returns(', code, flags=re.IGNORECASE)
    return code
def _vuln_type_of_single(v) -> str:
    """Trich vuln_type tu 1 object/dict vuln don le - dung chung logic voi
    AnchorBasedSlicingIntegration._extract_vuln_type()."""
    if isinstance(v, dict):
        return v.get('type', 'unknown')
    if hasattr(v, 'vuln_type'):
        vt = v.vuln_type
        return vt.value if hasattr(vt, 'value') else str(vt)
    if hasattr(v, 'type'):
        vt = v.type
        return vt.value if hasattr(vt, 'value') else str(vt)
    if hasattr(v, 'category'):
        return v.category
    return 'unknown'
def extract_vulnerable_functions_simple(
    code: str, vuln_results: dict, expected_category: Optional[str] = None,
    anchor_slicer=None
) -> Optional[str]:
    """
    Extract vulnerable functions (NO TIMEOUT DECORATOR).

    FIX (2026-08-14): day la nhanh FALLBACK khi anchor_slicer tra ve rong
    (rat hay xay ra sau patch loc category o slice_vulnerable_code - file
    khong co anchor nao KHOP dung loai thu muc) - truoc day nhanh nay lay
    MOI ham co BAT KY loai vuln nao, noi het lai, roi van gan nhan theo
    thu muc file (_determine_label) => tai lap CHINH XAC loi label-
    ambiguity ma patch category-filter dung de sua, chi khac la khong bieu
    hien thanh "trung sequence" (vi noi nhieu ham thanh 1 khoi lon, it trung
    lap giua cac file) nen khong bi phat hien qua check_data_leakage.py.
    Do that tren checkpoint full-corpus: nhanh nay chiem 51,4% so row.

    Neu truyen expected_category: CHI lay ham co it nhat 1 vuln KHOP dung
    loai đó - dong bo voi logic trong AnchorBasedSlicingIntegration.

    FIX (2026-09-08, root-cause marker-loss review): nhanh fallback nay
    truoc day KHONG chen <VULN_START>/<VULN_END> - do 51,4% row di qua
    day, corpus mat marker toi ~83% (do bang thuc nghiem, xem
    check_data_leakage.py / bao cao rong Case4). Neu truyen anchor_slicer
    (instance AnchorBasedSlicingIntegration dang dung o noi goi ham nay),
    tan dung LAI dung logic _extract_line_number_enhanced() da co san (cung
    logic dung cho nhanh anchor-based "that") de tim dong anchor THAT cua
    vuln khop category, roi chen marker quanh dung dong do trong than ham
    da trich - KHONG phai heuristic doan dong nghi van, ma dung toa do that
    da co san trong vuln_results. Neu anchor_slicer=None (giu tuong thich
    nguoc) hoac khong tim duoc dong hop le, giu nguyen hanh vi cu (khong
    marker) thay vi doan bay - tranh tao marker sai vi tri con te hon
    khong co marker.
    """
    if code is None:
        raise ValueError("code cannot be None")
    if not isinstance(code, str):
        raise TypeError(f"code must be a string, got {type(code).__name__}")
    if not isinstance(vuln_results, dict):
        raise TypeError(f"vuln_results must be a dict, got {type(vuln_results).__name__}")
    #   Additional validation
    vuln_results = validate_dict(vuln_results, "vuln_results")
    if not code.strip():
        logger.warning("Empty code provided")
        return None
    if not vuln_results:
        logger.debug("No vulnerability results provided")
        return None
    if expected_category:
        exp = expected_category.strip().lower()
        vulnerable_funcs = [
            func_name for func_name, vulns in vuln_results.items()
            if any(_vuln_type_of_single(v).strip().lower() == exp for v in vulns)
        ]
    else:
        vulnerable_funcs = [
            func_name for func_name, vulns in vuln_results.items()
            if vulns
        ]
    if not vulnerable_funcs:
        return None
    # FIX (2026-09-08): can code_lines/exp de tim dong anchor THAT khi co
    # anchor_slicer (xem docstring). exp da tinh o nhanh expected_category
    # phia tren nhung co the chua ton tai neu expected_category=None.
    code_lines = code.split('\n') if anchor_slicer is not None else None
    exp_lower = expected_category.strip().lower() if expected_category else None
    extracted = []
    for func_name in vulnerable_funcs:
        try:
            pattern = rf'function\s+{re.escape(func_name)}\s*\('
            match = re.search(pattern, code)
            if not match:
                continue
            start = match.start()
            brace_count = 0
            in_function = False
            end = None
            for i in range(start, len(code)):
                if code[i] == '{':
                    in_function = True
                    brace_count += 1
                elif code[i] == '}':
                    brace_count -= 1
                    if in_function and brace_count == 0:
                        end = i + 1
                        break
            if not end:
                continue
            func_text = code[start:end]
            # FIX (2026-09-08): chen <VULN_START>/<VULN_END> quanh dong
            # anchor THAT (khong doan) neu co anchor_slicer va tim duoc
            # dong hop le trong pham vi ham vua trich. Loi bat ky -> giu
            # nguyen func_text khong marker (hanh vi cu), khong lam gian
            # doan ca ham dang xu ly.
            if anchor_slicer is not None:
                try:
                    vulns_here = vuln_results.get(func_name, [])
                    anchor_line_abs = 0
                    for v in vulns_here:
                        if exp_lower and _vuln_type_of_single(v).strip().lower() != exp_lower:
                            continue
                        al = anchor_slicer._extract_line_number_enhanced(
                            v, func_name, code, code_lines
                        )
                        if al and al > 0:
                            anchor_line_abs = al
                            break
                    if anchor_line_abs > 0:
                        func_start_line = code[:start].count('\n') + 1
                        rel_idx = anchor_line_abs - func_start_line
                        func_lines = func_text.split('\n')
                        if 0 <= rel_idx < len(func_lines):
                            func_lines[rel_idx] = (
                                "<VULN_START> " + func_lines[rel_idx] + " <VULN_END>"
                            )
                            func_text = '\n'.join(func_lines)
                except Exception as e_marker:
                    logger.debug(
                        f"Khong chen duoc marker cho fallback slice "
                        f"{func_name}: {e_marker}"
                    )
            extracted.append(func_text)
        except Exception as e:
            logger.warning(f"Failed to extract function {func_name}: {e}")
            continue
    return '\n\n'.join(extracted) if extracted else None
def rename_output_features(output: Dict[str, Any]) -> Dict[str, Any]:
    """Rename output features."""
    rename_map = {
        'Contract Information_0': 'length_of_contract_name',
        'Contract Information_1': 'length_of_base_contract',
        'Lines of Code_0': 'number_of_total_lines',
        'Lines of Code_1': 'number_of_code_lines',
        'Lines of Code_2': 'number_of_comment_lines',
        'Lines of Code_3': 'number_of_blank_lines',
        'Solidity Features_0': 'solidity_version_count',
        'Solidity Features_1': 'solidity_delegatecall',
        'Solidity Features_2': 'solidity_callcode',
        'Solidity Features_3': 'solidity_call',
        'Solidity Features_4': 'solidity_send',
        'Solidity Features_5': 'solidity_transfer',
        'Solidity Features_6': 'solidity_selfdestruct',
        'Solidity Features_7': 'solidity_create',
        'Functional Features_0': 'functional_number_of_functions',
        'Functional Features_1': 'functional_avg_function_length',
        'Functional Features_2': 'functional_number_of_public',
        'Functional Features_3': 'functional_number_of_if',
        'Functional Features_4': 'functional_number_of_while',
        'Functional Features_5': 'functional_number_of_for',
        'Functional Features_6': 'functional_cyclomatic_complexity',
        'Duplicate Lines Count': 'duplicate_lines_count',
        'Event Count': 'event_count',
    }
    renamed_output = {}
    for key, value in output.items():
        new_key = rename_map.get(key, key)
        renamed_output[new_key] = value
    return renamed_output
class PipelineConfig:
    """Centralized configuration."""
    def __init__(self, 
                 vocab_file: str = None,
                 base_dir: str = None,
                 output_dir: str = "ml_integrated_output_SLICED"):
        self.VOCAB_FILE = Path(vocab_file) if vocab_file else Path("vocab_v7_final.json")
        self.BASE_DIR = Path(base_dir) if base_dir else Path("data/contracts")
        self.OUTPUT_DIR = Path(output_dir)
        # FIX: 24000 la thua rat nhieu so voi nhu cau that. Da do truc tiep
        # (xem test_slice_length.py): anchor-slice thuc te chi ~93-330
        # token; ca full-file fallback (file khong co vuln, dung nguyen
        # file) tren mau 60 file NonVulnerable cung chi p99=2734, max=2782
        # token. 4096 du dư cho ca 2 truong hop, giam ~83% kich thuoc tensor
        # so voi 24000 (it RAM/dia hon nhieu tren 72K+ file).
        self.MAX_LENGTH = 4096
        self.BATCH_SIZE = 4
        self.TEST_SIZE = 0.2
        self.VAL_SIZE = 0.5
        self.ENABLE_SEMANTIC_ANALYSIS = True
        self.ENABLE_CODE_PREPROCESSING = True
        self.ENABLE_SLICING = True
        self.SAVE_SLICED_CONTRACTS = False
        self.SLICING_METHOD = 'extractor'
        # OPTIMAL SLICING CONFIGURATION
        # ANCHOR-BASED SLICING CONFIGURATION
        self.ENABLE_ANCHOR_SLICING = True       # Use anchor-based slicing (recommended)
        self.ANCHOR_WINDOW_TOKENS = 800         # Token window size (400 before + 400 after)
        self.ANCHOR_ENABLE_FILTER = True        # Remove constructor/getter/logging
        self.ENABLE_SIMPLE_SLICING = True       # Fallback to simple slicing
        self.SAVE_MULTI_SLICES = True           # Save each slice separately
        # OPTIMAL SLICING CONFIGURATION
        # ANCHOR-BASED SLICING CONFIGURATION
        self.ENABLE_ANCHOR_SLICING = True       # Use anchor-based slicing (recommended)
        self.ANCHOR_WINDOW_TOKENS = 800         # Token window size (400 before + 400 after)
        self.ANCHOR_ENABLE_FILTER = True        # Remove constructor/getter/logging
        self.ENABLE_SIMPLE_SLICING = True       # Fallback to simple slicing
        self.SAVE_MULTI_SLICES = True           # Save each slice separately
        ENABLE_OPTIMAL_SLICING = True  # Enable optimal SDG-based slicing
        ENABLE_SIMPLE_SLICING = True   # Fallback to simple slicing if optimal fails
        SLICING_ENABLE_TAINT = True    # Enable taint analysis in optimal slicing
        SLICING_COMPARE_METHODS = False  # Compare both methods (slower, for evaluation)
        #  Keep timeout settings
        self.TIMEOUT_PER_FILE = 1800      # 30 minutes per file
        self.TIMEOUT_ANALYSIS = 1800       # 30 minutes for analysis
        self.TIMEOUT_SLICING = 300        # 5 minutes for slicing
        self.TIMEOUT_EXTRACTION = 180     # 3 minutes for extraction
        self.MAX_OPEN_FILES = 50
        self.BATCH_PROCESS_SIZE = 10
        # 2026-09-09: xu ly SONG SONG cap file (opt-in, TAT theo mac dinh de
        # khong doi hanh vi cac lan chay/script khac). Khi bat, vocab BAT
        # BUOC phai "read-only" trong luc chay (xem tokenizer.vocab_readonly)
        # - token moi gap se ve <unk> thay vi duoc promote, vi promote la
        # thao tac CO TRANG THAI (ghi truc tiep vao token_to_id/waiting_to_id
        # dung chung); 2 worker doc lap promote 2 token KHAC NHAU vao CUNG 1
        # ID se lam hong du lieu (1 ID mang 2 nghia khac nhau tuy dong). Xem
        # process_dataset() va _init_parallel_worker()/_process_file_worker().
        self.ENABLE_PARALLEL_PROCESSING = False
        self.PARALLEL_WORKERS = max(1, (os.cpu_count() or 4) - 2)
    def validate(self) -> bool:
        """Validate configuration."""
        errors = []
        if not self.VOCAB_FILE.exists():
            errors.append(f" Vocabulary file not found: {self.VOCAB_FILE}")
        if not self.BASE_DIR.exists():
            errors.append(f" Base directory not found: {self.BASE_DIR}")
        if self.MAX_LENGTH <= 0:
            errors.append(f" MAX_LENGTH must be positive, got {self.MAX_LENGTH}")
        if self.BATCH_SIZE <= 0:
            errors.append(f" BATCH_SIZE must be positive, got {self.BATCH_SIZE}")
        if not (0 < self.TEST_SIZE < 1):
            errors.append(f" TEST_SIZE must be between 0 and 1, got {self.TEST_SIZE}")
        if not (0 < self.VAL_SIZE < 1):
            errors.append(f" VAL_SIZE must be between 0 and 1, got {self.VAL_SIZE}")
        if errors:
            for error in errors:
                logger.error(error)
            return False
        return True
    def create_output_dir(self):
        """Create output directory."""
        self.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        logger.info(f"✓ Output directory: {self.OUTPUT_DIR.absolute()}")
    def print_config(self):
        """Print configuration summary."""
        print(f"Vocabulary file: {self.VOCAB_FILE}")
        print(f"Base directory: {self.BASE_DIR}")
        print(f"Output directory: {self.OUTPUT_DIR}")
        print(f"\nProcessing Settings:")
        print(f"  - Max sequence length: {self.MAX_LENGTH}")
        print(f"  - Batch size: {self.BATCH_SIZE}")
        print(f"  - Semantic analysis: {' ENABLED' if self.ENABLE_SEMANTIC_ANALYSIS else ' DISABLED'}")
        print(f"  - Code preprocessing: {' ENABLED' if self.ENABLE_CODE_PREPROCESSING else ' DISABLED'}")
        print(f"  - Program slicing: {' ENABLED' if self.ENABLE_SLICING else ' DISABLED'}")
        if self.ENABLE_SLICING:
            print(f"  - Slicing method: {self.SLICING_METHOD}")
            print(f"  - Save sliced contracts: {'YES' if self.SAVE_SLICED_CONTRACTS else 'NO'}")
        print(f"\n Timeout Settings:")
        print(f"  - Per file: {self.TIMEOUT_PER_FILE}s ({self.TIMEOUT_PER_FILE//60} minutes)")
        print(f"  - Analysis: {self.TIMEOUT_ANALYSIS}s ({self.TIMEOUT_ANALYSIS//60} minutes)")
        print(f"  - Slicing: {self.TIMEOUT_SLICING}s ({self.TIMEOUT_SLICING//60} minutes)")
        print(f"  - Extraction: {self.TIMEOUT_EXTRACTION}s")
        print(f"\nFile Handling:")
        print(f"  - Max open files: {self.MAX_OPEN_FILES}")
        print(f"  - Batch process size: {self.BATCH_PROCESS_SIZE}")
        print("="*80 + "\n")
def extract_sliced_code_from_results(slicing_results: Dict, original_code: str) -> str:
    """Extract sliced code from results."""
    if not slicing_results:
        return original_code
    sliced_code_parts = []
    try:
        for func_name, slice_data in slicing_results.items():
            if 'slices' not in slice_data:
                continue
            for slice_info in slice_data['slices']:
                if 'formatted_code' in slice_info:
                    sliced_code_parts.append(slice_info['formatted_code'])
                elif 'slice' in slice_info and hasattr(slice_info['slice'], 'code'):
                    sliced_code_parts.append(slice_info['slice'].code)
        if sliced_code_parts:
            combined_sliced_code = '\n\n'.join(sliced_code_parts)
            logger.info(f"   Extracted sliced code: {len(sliced_code_parts)} slices")
            return combined_sliced_code
        else:
            logger.warning(f"No sliced code found in results, using original")
            return original_code
    except Exception as e:
        logger.warning(f"Failed to extract sliced code: {e}, using original")
        return original_code
def extract_sliced_code_from_extractor(extractor: FunctionExtractor) -> Optional[str]:
    """Extract sliced code from FunctionExtractor."""
    try:
        minimal_contract = extractor._build_contract_structure(include_safe_functions=False)
        if minimal_contract:
            logger.info(f"   Generated minimal contract: {len(minimal_contract)} chars")
            return minimal_contract
        else:
            logger.warning(f"Minimal contract generation returned empty result")
            return None
    except Exception as e:
        logger.warning(f"Failed to generate minimal contract: {e}")
        return None
class VulnerabilityDataset(Dataset):
    """PyTorch Dataset for Vulnerability Detection."""
    def __init__(self, df: pd.DataFrame, max_length: int = 16738, 
                 scaler: Optional[StandardScaler] = None,
                 fit_scaler: bool = False):
        self.df = df.reset_index(drop=True)
        self.max_length = max_length
        self.sequences = []
        self.lengths = []
        for idx_str in df['indices']:
            indices = list(map(int, idx_str.split(',')))[:max_length]
            self.sequences.append(torch.tensor(indices, dtype=torch.long))
            self.lengths.append(len(indices))
        self.structural_cols = [col for col in df.columns if col.startswith('struct_')]
        self.semantic_cols = [col for col in df.columns if col.startswith('semantic_') 
                              and col != 'semantic_most_common_vuln']
        self.graph_cols = [col for col in df.columns if col.startswith('graph_')]
        all_feature_cols = self.structural_cols + self.semantic_cols + self.graph_cols
        if len(all_feature_cols) == 0:
            logger.warning("No feature columns found! Creating dummy features.")
            df['dummy_feature'] = 0.0
            all_feature_cols = ['dummy_feature']
            self.structural_cols = ['dummy_feature']
            self.semantic_cols = []
            self.graph_cols = []
        if fit_scaler:
            self.scaler = StandardScaler()
            scaled_features = self.scaler.fit_transform(df[all_feature_cols].values)
        else:
            if scaler is None:
                raise ValueError("Must provide scaler for validation/test sets")
            self.scaler = scaler
            scaled_features = self.scaler.transform(df[all_feature_cols].values)
        self.features = torch.tensor(scaled_features, dtype=torch.float32)
        n_struct = len(self.structural_cols)
        n_semantic = len(self.semantic_cols)
        n_graph = len(self.graph_cols)
        self.structural_features = self.features[:, :n_struct]
        self.semantic_features = self.features[:, n_struct:n_struct+n_semantic] if n_semantic > 0 else torch.zeros((len(df), 0))
        self.graph_features = self.features[:, n_struct+n_semantic:] if n_graph > 0 else torch.zeros((len(df), 0))
        #  Encode string labels to integers
        if df['label'].dtype == 'object' or df['label'].dtype.name == 'string':
            # Labels are strings, need to encode
            self.label_encoder = LabelEncoder()
            label_encoded = self.label_encoder.fit_transform(df['label'])
            self.labels = torch.tensor(label_encoded, dtype=torch.long)
            self.label_names = df['label'].values  # Keep original names for reference
        else:
            # Labels are already numeric
            self.labels = torch.tensor(df['label'].values, dtype=torch.long)
            self.label_encoder = None
            self.label_names = None
        #  self.file_names = df['file_name'].values
    def __len__(self):
        return len(self.df)
    def __getitem__(self, idx):
        return {
            'sequence': self.sequences[idx],
            'length': self.lengths[idx],
            'features': self.features[idx],
            'structural': self.structural_features[idx],
            'semantic': self.semantic_features[idx],
            'graph': self.graph_features[idx],
            'label': self.labels[idx],
            # 'file_name': self.file_names[idx],
            'label_name': self.label_names[idx] if self.label_names is not None else None
        }
def collate_fn(batch):
    """Custom collate function."""
    sequences = [item['sequence'] for item in batch]
    lengths = torch.tensor([item['length'] for item in batch])
    padded_sequences = pad_sequence(sequences, batch_first=True, padding_value=0)
    max_len = padded_sequences.size(1)
    attention_masks = torch.zeros(len(sequences), max_len, dtype=torch.long)
    for i, length in enumerate(lengths):
        attention_masks[i, :length] = 1
    return {
        'sequences': padded_sequences,
        'attention_masks': attention_masks,
        'lengths': lengths,
        'features': torch.stack([item['features'] for item in batch]),
        'structural': torch.stack([item['structural'] for item in batch]),
        'semantic': torch.stack([item['semantic'] for item in batch]),
        'graph': torch.stack([item['graph'] for item in batch]),
        'labels': torch.stack([item['label'] for item in batch]),
        'file_names': [item['file_name'] for item in batch],
        'vuln_counts': torch.tensor([item['vuln_count'] for item in batch])
    }
# MAIN TOKENIZER CLASS - NO NESTED FUNCTIONS
class IntegratedVulnerabilityTokenizer:
    """Complete vulnerability tokenizer with NO nested functions."""
    def __init__(self, config: PipelineConfig):
        self.config = config
        #  Add timeout tracking to prevent infinite loops
        self.timed_out_files = set()        # Track files that timed out
        self.file_attempt_count = {}        # Track retry attempts per file
        self.MAX_ATTEMPTS = 1               # Only try once per file (no retries)
        #  TOKENIZER INITIALIZATION WITH VOCABUPDATER
        # Check VocabUpdater availability
        try:
            from VocabUpdater_v2 import VocabUpdater
            VOCABUPDATER_AVAILABLE = True
            logger.info(" VocabUpdater available for dynamic vocab expansion")
        except ImportError:
            VOCABUPDATER_AVAILABLE = False
            logger.warning("  VocabUpdater not available - using static vocab")
        #  tokenizer configuration
        tokenizer_config = Config(
            vocab_file=str(config.VOCAB_FILE),
            min_freq=20,
            max_vocab_size=100189,
            max_length=config.MAX_LENGTH,
            num_processes=4,
            output_dir=str(config.OUTPUT_DIR),
            use_multiprocessing=False,
            output_csv="output.csv",
            processed_files_json="processed_files.json",
            enable_preprocessing=True,
            enable_strict_validation=True,
            enable_token_coverage_analysis=False,
            # VocabUpdater integration
            use_vocab_updater=VOCABUPDATER_AVAILABLE,
            vocab_auto_save=True,
            vocab_save_interval=500,
            vocab_backup_on_update=True
        )
        self.tokenizer = SolidityTokenizer(tokenizer_config)
        logger.info(" Tokenizer initialized successfully")
        logger.info(f"    Vocab file: {tokenizer_config.vocab_file}")
        logger.info(f"    Vocab capacity: {tokenizer_config.max_vocab_size:,} tokens")
        logger.info(f"    Max sequence length: {tokenizer_config.max_length:,} tokens")
        logger.info(f"    VocabUpdater: {' ENABLED' if VOCABUPDATER_AVAILABLE else ' DISABLED'}")
        logger.info(f"    Auto-save: {' ENABLED' if tokenizer_config.vocab_auto_save else ' DISABLED'}")
        if tokenizer_config.vocab_auto_save:
            logger.info(f"      └─ Save interval: every {tokenizer_config.vocab_save_interval} promotions")
        # Store VocabUpdater flag for later use
        self.use_vocab_updater = VOCABUPDATER_AVAILABLE
        self.code_preprocessor = SolidityPreprocessor() if config.ENABLE_CODE_PREPROCESSING else None
        self.enable_semantic = config.ENABLE_SEMANTIC_ANALYSIS
        self.enable_code_preprocessing = config.ENABLE_CODE_PREPROCESSING
        self.enable_slicing = config.ENABLE_SLICING
        self.save_sliced_contracts = config.SAVE_SLICED_CONTRACTS
        self.slicing_method = config.SLICING_METHOD
        self.max_open_files = config.MAX_OPEN_FILES
        self.error_handler = ErrorHandler(logger)
        self.pattern_cache = CompiledPatternCache()
        # INITIALIZE OPTIMAL SLICING INTEGRATION
        # ANCHOR-BASED SLICING INITIALIZATION
        if getattr(config, 'ENABLE_ANCHOR_SLICING', True):
            try:
                self.anchor_slicer = AnchorBasedSlicingIntegration(
                    window_tokens=getattr(config, 'ANCHOR_WINDOW_TOKENS', 800),
                    enable_structural_filter=getattr(config, 'ANCHOR_ENABLE_FILTER', True)
                )
                logger.info(" Anchor-based slicing initialized (800 token window)")
            except Exception as e:
                logger.warning(f" Failed to initialize anchor slicing: {e}")
                self.anchor_slicer = None
        else:
            self.anchor_slicer = None
            logger.info("  Anchor slicing disabled in config")
        # Comparison mode (optional)
        if hasattr(config, 'SLICING_COMPARE_METHODS') and config.SLICING_COMPARE_METHODS:
            try:
                self.slicing_comparator = SlicingComparator()
                logger.info(" Slicing comparator initialized")
            except ImportError:
                self.slicing_comparator = None
                logger.warning("  Slicing comparator not available")
        else:
            self.slicing_comparator = None
        self.label_mapping = {
            'NonVulnerable': 'NonVulnerable',
            'Reentrancy': 'Reentrancy',
            'IntegerUO': 'IntegerUO',
            'DenialOfService': 'DenialOfService',
            'CallToUnknown': 'CallToUnknown',
            'WeakAccessMod': 'WeakAccessMod',
            'UnusedReturn': 'UnusedReturn',
            'TransactionOrderDependence': 'TransactionOrderDependence',
            'Timestamp': 'Timestamp',
            'MishandledException': 'MishandledException',
            'GasException': 'GasException',
            'ExternalBug': 'ExternalBug'
        }
        self.processing_stats = {
            'successful_analysis': 0,
            'successful_tokenization': 0,
            'failed_files': 0,
            'timeout_files': 0,
            'compile_failed': 0,
            'label_distribution': Counter(),
            'code_preprocessing': {
                'files_preprocessed': 0,
                'total_chars_removed': 0,
                'avg_reduction_percent': []
            },
            'slicing_stats': {
                'files_with_slicing': 0,
                'total_anchors': 0,                    # Total vulnerability anchors
                'total_slices_generated': 0,           # Total slices (N per contract)
                'anchor_slicing_success': 0,           # Anchor-based success count
                'simple_fallback_used': 0,             # Fallback to simple count
                'slicing_errors': 0,                   # Error count
                'total_anchor_time': 0.0,              # Total anchor slicing time
                'total_simple_time': 0.0,              # Total simple slicing time
                'avg_tokens_per_slice': 0.0,           # Average tokens per slice
                'dataset_expansion_ratio': 0.0,        # Slices per contract ratio
            }
        }
        self.failed_files_by_reason = {
            'timeout': [],
            'compile_error': [],
            'analysis_error': [],
            'tokenization_error': [],
            'other': []
        }
        #  Cache management tracking
        self.cache_clear_count = 0
        self.files_since_clear = 0
        self.cache_clear_interval = 100  # Clear cache every 100 files
    def process_single_file(
        self, solidity_path: str, tokenize_now: bool = True
    ) -> Optional[Union[Dict, List[Dict]]]:
        """
        Process single file WITHOUT nested @timeout decorator.
        Uses _safe_call_with_timeout() directly instead.
        Args:
            tokenize_now: xem _process_single_file_internal(). False chi dung
                cho worker song song (tra ve bundle chua tokenize).
        Returns:
            Single Dict for regular processing
            List[Dict] for multi-slice mode (anchor slicing)
            None on failure
        """
        try:
            solidity_path = self._plain_solidity_path(solidity_path)
            # Just call internal method directly
            result = self._process_single_file_internal(solidity_path, tokenize_now=tokenize_now)
            if result is None:
                self.processing_stats['failed_files'] += 1
            return result
        except Exception as e:
            logger.error(f"Unexpected error in process_single_file: {e}")
            self.processing_stats['failed_files'] += 1
            self.failed_files_by_reason['other'].append(solidity_path)
            return None
    def _create_results_from_slices(
        self,
        slices_list: List[str],
        base_info: Dict,
        vuln_results: Dict,
        primary_label: str
    ) -> List[Dict]:
        """
        Create multiple result objects from list of slices
        Args:
            slices_list: List of code slices
            base_info: Base information (file_path, etc)
            vuln_results: Vulnerability results
            primary_label: Label for samples
        Returns:
            List of result dicts (one per slice)
        """
        results = []
        logger.info(f"   Processing {len(slices_list)} slices into separate samples...")
        for i, slice_code in enumerate(slices_list):
            try:
                # Tokenize this slice
                tokens = self.tokenizer.tokenize(slice_code)
                if not tokens:
                    logger.warning(f"   Slice {i+1} tokenization failed, skipping")
                    continue
                # Encode tokens
                indices = self.tokenizer.encode_tokens(tokens)
                # Extract features for this slice
                structural_features = self._extract_structural_features(slice_code, tokens)
                # 2026-08-21: gop them 5 feature CFG/DFG (dung cho DUNG ham
                # chua anchor cua slice nay - xem solidity_cfg_dfg_builder.py)
                # vao CUNG dict structural_features, cung thu tu voi
                # slices_list ('i' la index dang lap). Neu thieu (source cu
                # khong sinh, hoac loi) -> dung default (0/1) tu
                # compute_function_cfg_dfg_features(None) de tranh KeyError
                # o cac buoc doc dataframe sau nay.
                cfg_dfg_list = base_info.get('slice_cfg_dfg_features') or []
                if i < len(cfg_dfg_list) and cfg_dfg_list[i]:
                    structural_features.update(cfg_dfg_list[i])
                else:
                    structural_features.update(compute_function_cfg_dfg_features(None))
                # 2026-09-08: gan nhan theo PATTERN phat hien tai chinh anchor
                # cua slice nay la TUY CHON (opt-in), TAT theo mac dinh de giu
                # dung phuong phap luan GOC (danh nhan theo ten thu muc,
                # primary_label) ma luan van/paper 952.126-mau + 13 dac trung
                # da dung va da duoc hoi dong cham 97 diem. Chi bat khi
                # config.ENABLE_PATTERN_BASED_LABELING=True (thu nghiem rieng,
                # khong thay the ket qua chinh).
                use_pattern_labeling = getattr(self.config, 'ENABLE_PATTERN_BASED_LABELING', False)
                if use_pattern_labeling:
                    vuln_types_list = base_info.get('slice_vuln_types') or []
                    slice_label = (
                        vuln_types_list[i] if i < len(vuln_types_list) and vuln_types_list[i]
                        else primary_label
                    )
                else:
                    slice_label = primary_label
                # 2026-11-10: luu loai lo hong do chinh anchor cua slice nay
                # phat hien (vulnerability_analyzer) - pre_data7_enhanced.py
                # --label_policy dung cot nay de loc/gan nhan ma KHONG phai
                # chay lai buoc slice (~69 gio tren 111k file).
                anchor_types_list = base_info.get('slice_vuln_types') or []
                anchor_vuln_type = anchor_types_list[i] if i < len(anchor_types_list) else ''
                anchor_lines_list = base_info.get('slice_anchor_lines') or []
                anchor_line = anchor_lines_list[i] if i < len(anchor_lines_list) else 0
                # (2026-11-11) luat sinh anchor + hang do tin (A/B/C, N = mau am) - anchor_labeling.py
                pattern_ids_list = base_info.get('slice_pattern_ids') or []
                label_tiers_list = base_info.get('slice_label_tiers') or []
                anchor_pattern_id = pattern_ids_list[i] if i < len(pattern_ids_list) else ''
                slice_lines_list = base_info.get('slice_line_strs') or []
                slice_lines = slice_lines_list[i] if i < len(slice_lines_list) else ''
                anchor_tier = label_tiers_list[i] if i < len(label_tiers_list) else ''
                methods_list = base_info.get('slice_methods') or []
                slice_method = methods_list[i] if i < len(methods_list) else ''
                # Create result for this slice
                result = {
                    'file_path': base_info['file_path'],
                    'file_name': base_info['file_name'],
                    'slice_index': i,  # Track which slice this is
                    'total_slices': len(slices_list),  #Total slices from this file
                    'tokens': tokens,
                    'indices': indices,
                    'sequence_length': len(indices),
                    'label': slice_label,
                    'anchor_vuln_type': anchor_vuln_type or '',
                    'anchor_line': anchor_line,
                    'anchor_pattern_id': anchor_pattern_id,
                    'anchor_tier': anchor_tier,
                    'slice_lines': slice_lines,
                    'slice_method': slice_method,
                    'tokenization_source': 'anchor_slice',
                    'original_code_length': base_info.get('original_code_length', 0),
                    'sliced_code_length': len(slice_code),
                    'structural_features': structural_features,
                    'semantic_features': base_info.get('semantic_features', self._get_default_semantic_features()),
                    'graph_features': base_info.get('graph_features', self._get_default_graph_features()),
                }
                if AST_OK_COL:
                    _ao = base_info.get('ast_ok')
                    result['ast_ok'] = '' if _ao is None else int(bool(_ao))
                if os.environ.get('TOD_G4_COLS', '0') == '1':
                    # (2026-11-14, C112 §8) chi THEM cot; rong khi khong co (khong suy ra tu slice)
                    _tc = base_info.get('slice_tod_cols') or []
                    _sub, _act, _wr = _tc[i] if i < len(_tc) else ('', '', '')
                    result['tod_subtype'] = _sub
                    result['tod_action_lines'] = _act
                    result['tod_writer_lines'] = _wr
                results.append(result)
                logger.debug(f"    Slice {i+1}/{len(slices_list)}: {len(tokens)} tokens")
            except Exception as e:
                logger.warning(f"   Error processing slice {i+1}: {e}")
                continue
        logger.info(f"   Created {len(results)}/{len(slices_list)} result samples")
        return results
    def _finalize_from_bundle(self, bundle: Dict) -> Optional[Union[Dict, List[Dict]]]:
        """
        2026-09-09: hoan tat tokenize+encode (dung vocab THAT, tang truong
        binh thuong) tu 1 bundle da duoc worker song song chuan bi san
        (khong cham vocab - xem _process_single_file_internal(tokenize_now=
        False)). CHI duoc goi trong TIEN TRINH CHINH (khong phai worker) -
        day la ly do vocab van dung nhat quan khi bat ENABLE_PARALLEL_
        PROCESSING: chi 1 nguon ghi duy nhat (self.tokenizer o tien trinh
        chinh), giong het duong dan tuan tu ve mat ket qua.
        """
        if bundle['mode'] == 'multi_slice':
            results = self._create_results_from_slices(
                bundle['slices_for_processing'],
                bundle['base_info'],
                bundle['vuln_results'],
                bundle['primary_label'],
            )
            if results:
                self.processing_stats['successful_tokenization'] += len(results)
                return results
            # Multi-slice tra ve 0 ket qua -> fallback dung full code goc,
            # giong het logic o duong dan tuan tu (_process_single_file_
            # internal, nhanh 'Multi-slice failed, falling back to full code').
            logger.warning("   Multi-slice failed (bundle), falling back to full code")
            code_to_tokenize = bundle['fallback_code']
            tokenization_source = 'full'
            solidity_path = bundle['solidity_path']
            semantic_features = bundle['base_info'].get('semantic_features', self._get_default_semantic_features())
            graph_features = bundle['base_info'].get('graph_features', self._get_default_graph_features())
            original_length = bundle['original_length']
            sliced_code = None
            primary_label = bundle['primary_label']
        else:  # 'single'
            code_to_tokenize = bundle['code_to_tokenize']
            tokenization_source = bundle['tokenization_source']
            solidity_path = bundle['solidity_path']
            semantic_features = bundle['semantic_features']
            graph_features = bundle['graph_features']
            original_length = bundle['original_length']
            sliced_code = bundle['sliced_code']
            primary_label = self._determine_label(solidity_path)
        try:
            tokens = self.tokenizer.tokenize(code_to_tokenize)
            if not tokens:
                logger.error(f" Tokenization failed")
                self.processing_stats['failed_files'] += 1
                self.failed_files_by_reason['tokenization_error'].append(solidity_path)
                return None
            self.processing_stats['successful_tokenization'] += 1
        except Exception as e:
            logger.error(f" Tokenization error: {e}")
            self.processing_stats['failed_files'] += 1
            self.failed_files_by_reason['tokenization_error'].append(solidity_path)
            return None
        indices = self.tokenizer.encode_tokens(tokens)
        structural_features = self._extract_structural_features(code_to_tokenize, tokens)
        structural_features.update(compute_function_cfg_dfg_features(None))
        result = {
            'file_path': solidity_path,
            'file_name': os.path.basename(solidity_path),
            'tokens': tokens,
            'indices': indices,
            'sequence_length': len(indices),
            'label': primary_label,
            'tokenization_source': tokenization_source,
            'original_code_length': original_length,
            'sliced_code_length': len(sliced_code) if sliced_code else 0,
            'structural_features': structural_features,
            'semantic_features': semantic_features,
            'graph_features': graph_features,
        }
        logger.info(f"  Completed (bundle) - Label: {primary_label}, Source: {tokenization_source}")
        return result
    def _plain_solidity_path(self, solidity_path: str) -> str:
        """
        Neu file la JSON nhieu file cua Etherscan (xem unwrap_multifile_json())
        thi ghi ban Solidity PHANG ra <OUTPUT_DIR>/_unwrapped_sources/<thu muc
        lop>/<ten file> va tra ve duong dan do; nguoc lai tra ve nguyen duong
        dan cu. MOI buoc sau (compile, analyzer, slicer - moi noi tu mo file
        theo duong dan) dung ban phang nen so dong/anchor nhat quan. Giu ten
        thu muc lop va ten file: nhan theo thu muc (_determine_label) va ID
        (ten file, khop cot ID cua CSV) khong doi. File goc khong bi sua.
        """
        try:
            with open(solidity_path, 'rb') as f:
                if not f.read(64).lstrip(b'\xef\xbb\xbf \t\r\n').startswith(b'{'):
                    return solidity_path
            flat = unwrap_multifile_json(read_file_with_encoding(solidity_path))
            if flat is None:
                return solidity_path
            src = Path(solidity_path)
            dst = Path(self.config.OUTPUT_DIR) / "_unwrapped_sources" / src.parent.name / src.name
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(flat, encoding='utf-8')
            logger.info(f"Unwrapped multi-file JSON: {src.name} -> {dst}")
            return str(dst)
        except Exception as e:
            logger.warning(f"Unwrap failed for {os.path.basename(solidity_path)}: {e}")
            return solidity_path
    def _process_single_file_internal(
        self, solidity_path: str, tokenize_now: bool = True
    ) -> Optional[Union[Dict, List[Dict]]]:
        """
        Internal file processing.
        Args:
            tokenize_now: True (mac dinh, duong dan tuan tu KHONG doi) - tokenize
                va tra ve Dict/List[Dict] hoan chinh nhu truoc gio. False (chi
                dung boi worker song song - xem process_dataset()/
                ENABLE_PARALLEL_PROCESSING): DUNG LAI truoc buoc tokenize, tra
                ve 1 "bundle" (Dict) chua du du lieu de tien trinh CHINH hoan
                tat tokenize+encode sau (qua _finalize_from_bundle()) - dam
                bao vocab CHI co 1 nguon ghi duy nhat (tien trinh chinh), khong
                bi nhieu worker doc lap promote trung ID cho token khac nhau.
        Returns:
            Single Dict for regular processing
            List[Dict] for multi-slice mode (anchor slicing)
            Dict voi key 'mode' == 'multi_slice'/'single' neu tokenize_now=False
            None on failure
        """
        # Skip files that already timed out
        if solidity_path in self.timed_out_files:
            logger.warning(f"SKIPPING: File already timed out: {os.path.basename(solidity_path)}")
            return None
        # Track attempt count
        self.file_attempt_count[solidity_path] = self.file_attempt_count.get(solidity_path, 0) + 1
        if self.file_attempt_count[solidity_path] > self.MAX_ATTEMPTS:
            logger.warning(f"SKIPPING: Max attempts ({self.MAX_ATTEMPTS}) reached: {os.path.basename(solidity_path)}")
            return None
        try:
            logger.info(f"\n{'='*80}")
            logger.info(f"Processing: {os.path.basename(solidity_path)}")
            logger.info(f"{'='*80}")
            # Step 1: Read source code
            code = read_file_with_encoding(solidity_path)
            raw_code = code  # file goc - analyzer tinh so dong tren ban nay
            if not code.strip():
                logger.error(f"Empty file")
                self.processing_stats['failed_files'] += 1
                self.failed_files_by_reason['other'].append(solidity_path)
                return None
            # Step 2: Fix syntax errors
            code = fix_common_syntax_errors(code)
            # Step 3: Preprocess code
            original_code = code
            original_length = len(code)
            if self.enable_code_preprocessing and self.code_preprocessor:
                try:
                    code = self.code_preprocessor.preprocess(code)
                    logger.debug(f"  ✓ Preprocessed: {len(code)} chars")
                except Exception as e:
                    logger.warning(f" Code preprocessing failed: {e}")
                    code = original_code
            # Step 4: Vulnerability analysis with timeout
            vuln_results = {}
            sliced_code = None
            ast_data = None
            #  this must be inside the try block
            if self.enable_semantic:
                try:
                    analysis_result = self._safe_call_with_timeout(
                        _analyze_file_worker,
                        args=(solidity_path,),
                        timeout=self.config.TIMEOUT_ANALYSIS
                    )
                    if analysis_result is None:
                        logger.warning(f" Analysis timed out after {self.config.TIMEOUT_ANALYSIS}s")
                        self.timed_out_files.add(solidity_path)
                        logger.warning(" File added to skip list (will not retry)")
                        self.processing_stats['timeout_files'] += 1
                        self.failed_files_by_reason['timeout'].append(solidity_path)
                        return None
                    _ast_ok = None
                    if len(analysis_result) == 3:          # AST_OK_COL=1
                        vuln_results, ast_data, _ast_ok = analysis_result
                    else:
                        vuln_results, ast_data = analysis_result
                    has_vulnerabilities = vuln_results and any(vulns for vulns in vuln_results.values())
                    # Nhan cap-file (tu thu muc goc, vd 'IntegerUO') - BCCC-SCsVul-2024
                    # chi annotate dung o cap file. Truyen xuong anchor slicer de no
                    # CHI giu lai slice co vuln_type do chinh no phat hien KHOP voi
                    # nhan nay, tranh 1 file chua nhieu loai pattern khac nhau lam
                    # moi slice deu bi gan chung 1 nhan sai (nguyen nhan chinh gay
                    # 89% du lieu label-ambiguous da do duoc - xem check_data_leakage.py).
                    folder_label = self._determine_label(solidity_path)
                    # OPTIMAL SLICING INTEGRATION
                    if has_vulnerabilities and self.enable_slicing:
                        slicing_start_time = time.time()
                        slicing_metrics = None
                        # Use anchor-based slicing if available and enabled
                        if (hasattr(self, 'anchor_slicer') and
                            self.anchor_slicer and
                            getattr(self.config, 'ENABLE_ANCHOR_SLICING', True)):
                            try:
                                # Anchor-based returns list of slices
                                # FIX (2026-09-08): expected_category truoc day HARDCODE
                                # luon truyen folder_label - khong co cach tat qua config.
                                # Them co ENABLE_CATEGORY_FILTER (mac dinh True, giu nguyen
                                # hanh vi hien tai) de co the tai tao dung hanh vi pipeline
                                # 952.126 goc (khong loc category) khi can, vd khi muon giu
                                # nguyen so luong mau ~952k nhung dung bo trich 21 dac trung
                                # moi. Xem Muc Han che (item:marker-loss) trong
                                # vulngateway_paper_case4.tex.
                                _use_category_filter = getattr(
                                    self.config, 'ENABLE_CATEGORY_FILTER', True
                                )
                                line_map_orig_to_new, line_map_new_to_orig = build_line_map(raw_code, code)
                                _slice_input = code
                                if PIPELINE_FIX_V3:
                                    # (2026-11-13) AST (offset file goc) + anchor (dong file goc) phai di cung
                                    # VAN BAN GOC. Truoc day PDG lay offset AST ap len code DA TIEN XU LY (xoa chu
                                    # thich/dong trong/event) -> chon sai cau lenh, VULN_START lech (Reentrancy chi
                                    # 34% dung). Chi lam trong chu thich (giu so BYTE + so dong); tokenizer tu tien
                                    # xu ly van ban slice sau.
                                    _slice_input = blank_comments_keep_bytes(raw_code)
                                    _n = _slice_input.count('\n') + 1
                                    line_map_orig_to_new = None
                                    line_map_new_to_orig = {k: k for k in range(1, _n + 1)}
                                slices_list, slicing_metrics = self.anchor_slicer.slice_vulnerable_code(
                                    code=_slice_input,
                                    vuln_results=vuln_results,
                                    ast_data=ast_data,
                                    expected_category=(folder_label if _use_category_filter else None),
                                    orig_to_new_line=line_map_orig_to_new
                                )
                                # Handle list of slices - DON'T join!
                                if slices_list and len(slices_list) > 0:
                                    # Store slices list for multi-sample generation
                                    # DON'T join - we want multiple samples!
                                    sliced_code = None  # Will process slices separately
                                    slices_for_processing = slices_list
                                    logger.info(
                                        f"   Anchor slicing: {slicing_metrics.num_slices} slices, "
                                        f"avg {slicing_metrics.avg_tokens_per_slice:.0f} tokens/slice, "
                                        f"{slicing_metrics.total_time:.3f}s"
                                    )
                                    self.processing_stats['slicing_stats']['anchor_slicing_success'] += 1
                                    self.processing_stats['slicing_stats']['total_anchor_time'] += slicing_metrics.total_time
                                    self.processing_stats['slicing_stats']['total_anchors'] += slicing_metrics.num_anchors
                                    self.processing_stats['slicing_stats']['total_slices_generated'] += slicing_metrics.num_slices
                                    # Update running average for avg_tokens_per_slice
                                    total_slices = self.processing_stats['slicing_stats']['total_slices_generated']
                                    if total_slices > 0:
                                        current_avg = self.processing_stats['slicing_stats']['avg_tokens_per_slice']
                                        new_avg = (current_avg * (total_slices - slicing_metrics.num_slices) + 
                                                  slicing_metrics.avg_tokens_per_slice * slicing_metrics.num_slices) / total_slices
                                        self.processing_stats['slicing_stats']['avg_tokens_per_slice'] = new_avg
                                    if vuln_results and self.enable_semantic:
                                        try:
                                            semantic_features = self._extract_semantic_features_from_vulns(vuln_results)
                                            logger.debug(f"   Extracted semantic features for multi-slice")
                                        except Exception as e:
                                            logger.debug(f"   Semantic feature extraction failed: {e}")
                                            semantic_features = self._get_default_semantic_features()
                                    else:
                                        semantic_features = self._get_default_semantic_features()
                                    # Extract graph features
                                    if GRAPH_FEATURES_AVAILABLE and ast_data:
                                        try:
                                            graph_features = self._extract_graph_features_from_ast(ast_data, vuln_results)
                                            logger.debug(f"   Extracted graph features for multi-slice")
                                        except Exception as e:
                                            logger.debug(f"   Graph feature extraction failed: {e}")
                                            graph_features = self._get_default_graph_features()
                                    else:
                                        graph_features = self._get_default_graph_features()
                                elif getattr(self.config, 'ENABLE_SIMPLE_SLICING', True):
                                    # Fallback to simple method
                                    logger.warning(" Anchor slicing returned empty, trying simple fallback")
                                    sliced_code = extract_vulnerable_functions_simple(code, vuln_results, expected_category=folder_label, anchor_slicer=self.anchor_slicer)
                                    if sliced_code:
                                        simple_time = time.time() - slicing_start_time
                                        logger.info(f"   Simple slicing (fallback): {len(sliced_code)} chars ({simple_time:.3f}s)")
                                        self.processing_stats['slicing_stats']['simple_fallback_used'] += 1
                                        self.processing_stats['slicing_stats']['total_simple_time'] += simple_time
                                else:
                                    sliced_code = None                                
                            except Exception as e:
                                logger.error(f" Anchor slicing error: {e}")
                                logger.debug(traceback.format_exc())
                                self.processing_stats['slicing_stats']['slicing_errors'] += 1
                                # Fallback to simple method
                                if getattr(self.config, 'ENABLE_SIMPLE_SLICING', True):
                                    logger.info(" Falling back to simple slicing...")
                                    try:
                                        sliced_code = extract_vulnerable_functions_simple(code, vuln_results, expected_category=folder_label, anchor_slicer=self.anchor_slicer)
                                        if sliced_code:
                                            simple_time = time.time() - slicing_start_time
                                            logger.info(f"   Simple slicing (fallback): {len(sliced_code)} chars ({simple_time:.3f}s)")
                                            self.processing_stats['slicing_stats']['simple_fallback_used'] += 1
                                    except Exception as e2:
                                        logger.error(f" Simple slicing also failed: {e2}")
                        # Use simple slicing only (fallback or when optimal disabled)
                        else:
                            try:
                                sliced_code = extract_vulnerable_functions_simple(code, vuln_results, expected_category=folder_label, anchor_slicer=getattr(self, 'anchor_slicer', None))
                                if sliced_code:
                                    simple_time = time.time() - slicing_start_time
                                    logger.info(f"   Simple slicing: {len(sliced_code)} chars ({simple_time:.3f}s)")
                                    self.processing_stats['slicing_stats']['total_simple_time'] += simple_time
                            except Exception as e:
                                logger.error(f" Simple slicing error: {e}")
                        # Final check and stats update
                        if sliced_code:
                            self.processing_stats['slicing_stats']['files_with_slicing'] += 1
                        else:
                            logger.warning(" All slicing methods failed, will use full code")
                    self.processing_stats['successful_analysis'] += 1
                except Exception as e:
                    logger.warning(f" Semantic analysis failed: {e}")
                    logger.debug(traceback.format_exc())
                    self.failed_files_by_reason['analysis_error'].append(solidity_path)
            # Step 5: Multi-slice handling OR regular tokenization
            # Check if we have multiple slices to process
            if 'slices_for_processing' in locals() and slices_for_processing:
                # MULTI-SLICE MODE: Process each slice separately
                logger.info(f"   Multi-slice mode: {len(slices_for_processing)} slices")
                # Prepare base info
                base_info = {
                    'file_path': solidity_path,
                    'file_name': os.path.basename(solidity_path),
                    'original_code_length': original_length,
                    'semantic_features': semantic_features if 'semantic_features' in locals() else self._get_default_semantic_features(),
                    'graph_features': graph_features if 'graph_features' in locals() else self._get_default_graph_features(),
                    # 2026-08-21: 1 dict CFG/DFG (5 feature) / slice, CUNG THU
                    # TU voi slices_for_processing - xem
                    # anchor_slicing_integration.py::AnchorSliceMetrics.
                    # 'slicing_metrics' co the None (khong dung anchor_slicer)
                    # -> list rong, _create_results_from_slices() se tu dung
                    # default cho tung slice khi thieu.
                    'slice_cfg_dfg_features': getattr(slicing_metrics, 'slice_cfg_dfg_features', []) if 'slicing_metrics' in locals() and slicing_metrics else [],
                    # 2026-09-08: danh nhan PATTERN-BASED - moi slice mang
                    # nhan la vuln_type THAT phat hien tai chinh anchor cua
                    # no (khong con ep dong loat theo ten thu muc). CUNG
                    # THU TU voi slices_for_processing, xem
                    # anchor_slicing_integration.py::AnchorSliceMetrics.
                    'slice_vuln_types': getattr(slicing_metrics, 'slice_vuln_types', []) if 'slicing_metrics' in locals() and slicing_metrics else [],
                    # (2026-11-10) dong anchor cua tung slice, doi ve so dong FILE GOC (0 = khong ro)
                    # (2026-11-11) dong FILE GOC nam trong tung slice, dang '12,13,17' (bo dong khong doi duoc)
                    'slice_line_strs': [','.join(str(o) for o in sorted({line_map_new_to_orig.get(l, 0) for l in ls} - {0}))
                                        for ls in getattr(slicing_metrics, 'slice_line_lists', [])] if 'slicing_metrics' in locals() and slicing_metrics and 'line_map_new_to_orig' in locals() else [],
                    'slice_pattern_ids': getattr(slicing_metrics, 'slice_pattern_ids', []) if 'slicing_metrics' in locals() and slicing_metrics else [],
                    'slice_label_tiers': getattr(slicing_metrics, 'slice_label_tiers', []) if 'slicing_metrics' in locals() and slicing_metrics else [],
                    'slice_methods': getattr(slicing_metrics, 'slice_methods', []) if 'slicing_metrics' in locals() and slicing_metrics else [],
                    # (2026-11-14, C112 §8, TOD_G4_COLS=1) 3 cot TOD; dong da la so dong FILE GOC (analyzer) -> khong doi
                    'slice_tod_cols': (list(zip(getattr(slicing_metrics, 'slice_tod_subtypes', []),
                                                getattr(slicing_metrics, 'slice_tod_action_lines', []),
                                                getattr(slicing_metrics, 'slice_tod_writer_lines', [])))
                                       if 'slicing_metrics' in locals() and slicing_metrics else []),
                    'slice_anchor_lines': [line_map_new_to_orig.get(l, 0) for l in getattr(slicing_metrics, 'slice_anchor_lines', [])] if 'slicing_metrics' in locals() and slicing_metrics and 'line_map_new_to_orig' in locals() else [],
                }
                if AST_OK_COL:
                    base_info['ast_ok'] = locals().get('_ast_ok')
                if not tokenize_now:
                    # 2026-09-09: DUNG LAI truoc tokenize (worker song song) -
                    # tra ve bundle, tra full 'code' goc lam fallback (giong
                    # nhanh xu ly ben duoi khi _create_results_from_slices()
                    # tra ve 0 ket qua) vi _finalize_from_bundle() se can no.
                    return {
                        'mode': 'multi_slice',
                        'slices_for_processing': slices_for_processing,
                        'base_info': base_info,
                        'vuln_results': vuln_results,
                        'primary_label': self._determine_label(solidity_path),
                        'fallback_code': code,
                        'solidity_path': solidity_path,
                        'original_length': original_length,
                    }
                # Create multiple results (one per slice)
                results = self._create_results_from_slices(
                    slices_for_processing,
                    base_info,
                    vuln_results,
                    self._determine_label(solidity_path)
                )
                if results:
                    self.processing_stats['successful_tokenization'] += len(results)
                    logger.info(f"   Multi-slice complete: {len(results)} samples created")
                    return results 
                else:
                    logger.warning("   Multi-slice failed, falling back to full code")
                    code_to_tokenize = code
                    tokenization_source = 'full'
            else:
                # SINGLE-SLICE MODE: Regular processing
                code_to_tokenize = sliced_code if sliced_code else code
                tokenization_source = 'sliced' if sliced_code else 'full'
            if not tokenize_now:
                # 2026-09-09: DUNG LAI truoc tokenize (worker song song) - tinh
                # san semantic/graph features (khong dung tokenizer/vocab nen
                # an toan tinh trong worker), tra ve bundle de tien trinh CHINH
                # hoan tat tokenize+encode sau (_finalize_from_bundle()).
                if 'semantic_features' not in locals():
                    _sem = {}
                    _graph = {}
                    if vuln_results and self.enable_semantic:
                        try:
                            _sem = self._extract_semantic_features_from_vulns(vuln_results)
                        except Exception as e:
                            logger.debug(f"Semantic feature extraction failed: {e}")
                            _sem = self._get_default_semantic_features()
                    else:
                        _sem = self._get_default_semantic_features()
                    if GRAPH_FEATURES_AVAILABLE and ast_data:
                        try:
                            _graph = self._extract_graph_features_from_ast(ast_data, vuln_results)
                        except Exception as e:
                            logger.error(f" Graph feature extraction failed: {e}")
                            _graph = self._get_default_graph_features()
                    else:
                        _graph = self._get_default_graph_features()
                else:
                    _sem, _graph = semantic_features, graph_features
                return {
                    'mode': 'single',
                    'code_to_tokenize': code_to_tokenize,
                    'tokenization_source': tokenization_source,
                    'solidity_path': solidity_path,
                    'original_length': original_length,
                    'sliced_code': sliced_code,
                    'semantic_features': _sem,
                    'graph_features': _graph,
                }
            try:
                tokens = self.tokenizer.tokenize(code_to_tokenize)
                if not tokens:
                    logger.error(f" Tokenization failed")
                    self.processing_stats['failed_files'] += 1
                    self.failed_files_by_reason['tokenization_error'].append(solidity_path)
                    return None
                self.processing_stats['successful_tokenization'] += 1
                logger.info(f"   Tokenized: {len(tokens)} tokens from {tokenization_source} code")
            except Exception as e:
                logger.error(f" Tokenization error: {e}")
                self.processing_stats['failed_files'] += 1
                self.failed_files_by_reason['tokenization_error'].append(solidity_path)
                return None
            # Step 6-10: Feature extraction
            # indices = self.tokenizer.encode(tokens)
            indices = self.tokenizer.encode_tokens(tokens)
            structural_features = self._extract_structural_features(code_to_tokenize, tokens)
            # 2026-08-21: source 'full'/'sliced' khong co 1 ham anchor ro
            # rang de tinh CFG/DFG dung nghia (co the la ca file hoac slice
            # don khong theo anchor) - dung default cho nhat quan schema
            # voi cac sample 'anchor_slice' (tranh thieu cot khi gop CSV).
            structural_features.update(compute_function_cfg_dfg_features(None))
            #  Cache management - clear every N files
            self.files_since_clear += 1
            if self.files_since_clear >= self.cache_clear_interval:
                logger.debug("Clearing tokenizer cache...")
                if hasattr(self.tokenizer, 'clear_cache'):
                    self.tokenizer.clear_cache()
                    self.cache_clear_count += 1
                    self.files_since_clear = 0
                    logger.info(f" Cache cleared (#{self.cache_clear_count})")
            # Only extract features if not already done (for non-multi-slice mode)
            if 'semantic_features' not in locals():
                semantic_features = {}
                graph_features = {}
                if vuln_results and self.enable_semantic:
                    try:
                        semantic_features = self._extract_semantic_features_from_vulns(vuln_results)
                    except Exception as e:
                        logger.debug(f"Semantic feature extraction failed: {e}")
                        semantic_features = self._get_default_semantic_features()
                else:
                    semantic_features = self._get_default_semantic_features()
                if GRAPH_FEATURES_AVAILABLE and ast_data:
                    try:
                        logger.info(f" Attempting graph feature extraction...")
                        graph_features = self._extract_graph_features_from_ast(ast_data, vuln_results)
                        logger.info(f" Graph features extracted successfully: {graph_features}")
                    except Exception as e:
                        logger.error(f" Graph feature extraction failed: {e}")
                        logger.error(f"Traceback: {traceback.format_exc()}")
                        graph_features = self._get_default_graph_features()
                else:
                    logger.warning(f"  Skipping graph features: GRAPH_AVAILABLE={GRAPH_FEATURES_AVAILABLE}, ast_data={'present' if ast_data else 'None'}")
                    graph_features = self._get_default_graph_features()
            primary_label = self._determine_label(solidity_path)
            result = {
                'file_path': solidity_path,
                'file_name': os.path.basename(solidity_path),
                'tokens': tokens,
                'indices': indices,
                'sequence_length': len(indices),
                'label': primary_label,
                'tokenization_source': tokenization_source,
                'original_code_length': original_length,
                'sliced_code_length': len(sliced_code) if sliced_code else 0,
                'structural_features': structural_features,
                'semantic_features': semantic_features,
                'graph_features': graph_features,
            }
            logger.info(f"  Completed - Label: {primary_label}, Source: {tokenization_source}")
            return result
        except Exception as e:
            logger.error(f" Integration failed: {e}")
            logger.debug(traceback.format_exc())
            self.processing_stats['failed_files'] += 1
            self.failed_files_by_reason['other'].append(solidity_path)
            return None
        finally:
            del ast_data
            del vuln_results
            gc.collect()
    def _is_compilation_error(self, solidity_path: str, code: str) -> bool:
        """Check if file has compilation error."""
        try:
            from vulnerability_analyzer import UltimateVulnerabilityAnalyzer
            logger.info(f"   Creating analyzer...")
            analyzer = UltimateVulnerabilityAnalyzer(solidity_path)
            try:
                _ = analyzer.analyze_functions()
                return False
            except Exception as e:
                error_str = str(e).lower()
                if 'compil' in error_str or 'solc' in error_str or 'syntax' in error_str:
                    return True
                return False
        except Exception:
            # If we cannot import/create the analyzer assume compilation error (conservative)
            return True
    #  _safe_call_with_timeout() 
    def _safe_call_with_timeout(self, func, args=(), kwargs=None, timeout=300):
        """
        Safe wrapper using multiprocessing Queue.

        FIX (2026-08-14, lan 1): vong lap cu dung `result_queue.get(timeout=0.5)`
        lam co che cho chinh - da quan sat duoc TRONG THUC TE (full corpus
        run) rang cuoc goi nay co the "treo" LAU HON NHIEU so voi 0.5s khai
        bao (1 lan quan sat: khong co heartbeat log nao trong ~64 phut lien
        tuc), khien chinh kiem tra `elapsed > timeout` cung khong chay duoc
        trong luc do -> 1 file vuot qua timeout 1800s that su ton toi 4679s
        (gap 2879s = ~48 phut ngoai du kien) truoc khi bi cat. Doi sang
        `process.join(timeout=...)` lam co che cho chinh.

        FIX (2026-08-14, lan 2 - phat hien qua py-spy dump tren process
        thuc te dang chay): doi `process.join()` lam co che cho CHINH ma
        KHONG doc `result_queue` song song lai tao ra 1 deadlock kinh dien
        cua multiprocessing.Queue - xem https://docs.python.org/3/library/multiprocessing.html#pipes-and-queues
        muc "joining processes that use queues". Child ghi ket qua bang
        `result_queue.put(('success', (vuln_results, ast_data)))` roi thoat;
        neu du lieu pickle vuot buffer pipe OS (~64KB, de xay ra voi ast_data
        cua contract nhieu ham), feeder thread noi bo cua child se bi ket
        vinh vien trong `_send_bytes` cho toi khi co ai doc dau kia cua
        pipe - nhung o day khong ai doc ca, vi vong lap cha chi goi
        `process.join()` (khong `result_queue.get()`), nen `process.is_alive()`
        khong bao gio thanh False -> file "binh thuong" (khong he cham/loi)
        van bi treo dung 1800s roi bi terminate/kill. Da xac nhan truc tiep:
        `py-spy dump` tren 1 worker dang "Still processing" cho thay
        no dang o `_run_finalizers -> Queue._finalize_join -> thread join`
        (dang thoat, khong phai dang tinh toan) va CPU chi ~2%.
        Sua: dung `result_queue.get(timeout=wait_slice)` lam co che cho
        CHINH (vua cho vua doc pipe lien tuc, tranh deadlock tren), van
        giu deadline TUYET DOI (khong cong don elapsed) o DAU moi vong lap
        de gioi han do tre toi da neu ban than get() cung bi tre bat thuong
        (phong truong hop giong nghi van o FIX lan 1).
        """
        ctx = get_context('spawn')  # Spawn process - tránh fork issues
        result_queue = ctx.Queue()
        process = ctx.Process(
            target=_timeout_target_wrapper,
            args=(func, args, kwargs, result_queue)
        )
        process.daemon = True
        process.start()
        start_time = time.time()
        deadline = start_time + timeout
        last_log_time = start_time
        try:
            while True:
                # Deadline check TRUOC (wall-clock tuyet doi, khong cong don)
                # - dam bao du vong lap truoc co bi tre bao lau, lan kiem tra
                # nay van phat hien dung ngay khi quay lai.
                now = time.time()
                if now >= deadline:
                    logger.warning(f" Function timed out after {timeout}s")
                    try:
                        process.terminate()
                        process.join(timeout=5)
                    except Exception:
                        pass
                    if process.is_alive():
                        try:
                            process.kill()
                            process.join(timeout=2)
                        except Exception:
                            pass
                    return None
                # Cho toi da 5s (hoac phan con lai neu it hon) bang
                # result_queue.get() - vua cho vua RUT DU LIEU khoi pipe
                # ngay khi co, tranh deadlock feeder-thread mo ta o docstring.
                wait_slice = min(5.0, deadline - now)
                try:
                    status, result = result_queue.get(timeout=wait_slice)
                except queue.Empty:
                    # Chua co ket qua. Neu child da chet ma khong put duoc
                    # gi (vd crash truoc khi kip put) thi dung luon, khong
                    # cho het deadline.
                    if not process.is_alive():
                        logger.warning("Worker finished but no result available")
                        return None
                    # Periodic progress log
                    if time.time() - last_log_time >= 30:
                        logger.info(f"   Still processing... ({time.time()-start_time:.0f}s elapsed, timeout at {timeout}s)")
                        last_log_time = time.time()
                    continue
                # Da co ket qua - pipe da duoc rut, child se thoat rat
                # nhanh ngay sau do (khong con deadlock); cho gon it giay.
                process.join(timeout=5)
                if status == 'error':
                    # result is a tuple (etype, msg, tb)
                    try:
                        etype, msg, tb = result
                    except Exception:
                        etype, msg, tb = ('Exception', str(result), '')
                    logger.error(f"Worker error: {etype}: {msg}\n{tb}")
                    # Raise to be handled by caller (distinguish from timeout)
                    raise RuntimeError(f"Worker error: {etype}: {msg}")
                return result
        finally:
            # Ensure resources cleaned up
            try:
                result_queue.close()
                result_queue.join_thread()
            except Exception:
                pass
            try:
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=1)
            except Exception:
                pass
    def _determine_label(self, solidity_path: str) -> int:
        """Determine label from file path."""
        path_parts = Path(solidity_path).parts
        for vuln_category in self.label_mapping.keys():
            if vuln_category in path_parts:
                return self.label_mapping[vuln_category]
        return self.label_mapping['NonVulnerable']
    def _extract_structural_features(self, code: str, tokens: List[str]) -> Dict[str, Any]:
        """Extract structural code features."""
        return {
            'code_length': len(code),
            'num_lines': code.count('\n') + 1,
            'num_tokens': len(tokens),
            'avg_token_length': np.mean([len(t) for t in tokens]) if tokens else 0,
            'num_functions': code.count('function '),
            'num_modifiers': code.count('modifier '),
            'num_events': code.count('event '),
            'has_constructor': int('constructor(' in code),
            'has_fallback': int('fallback(' in code or 'receive(' in code),
            # CEI-PATTERN FEATURES (2026-08-18) - xem docstring _EXTERNAL_CALL_PATTERN
            'has_state_write_after_call': self._has_state_write_after_external_call(code),
            'has_reentrancy_guard': self._has_reentrancy_guard(code),
            'checks_call_return_value': self._checks_call_return_value(code),
        }
    def _has_state_write_after_external_call(self, code: str) -> int:
        """
        1 neu co it nhat 1 dong gan gia tri (state write) SAU dong external
        call dau tien trong cung doan code (function-scoped nho window da
        gioi han o anchor_slicing_integration.py). Heuristic dua tren regex
        dong-le, khong parse AST day du - co the co false positive (vd bo
        sot khai bao bien local khong bat dau bang tu khoa kieu du lieu
        chuan) nhung du tin hieu tuong quan cho muc dich lam feature dau
        vao classifier (khong phai detector chinh xac tuyet doi).
        """
        lines = code.split('\n')
        call_line_idx = None
        for i, line in enumerate(lines):
            if _EXTERNAL_CALL_PATTERN.search(line):
                call_line_idx = i
                break  # anchor vao external call DAU TIEN trong doan
        if call_line_idx is None:
            return 0
        for line in lines[call_line_idx + 1:]:
            stripped = line.strip()
            if not stripped or stripped.startswith('//') or stripped.startswith('*'):
                continue
            if any(stripped.startswith(kw) for kw in _LOCAL_DECL_KEYWORDS):
                continue
            if _STATE_WRITE_PATTERN.match(stripped):
                return 1
        return 0
    def _has_reentrancy_guard(self, code: str) -> int:
        """1 neu phat hien modifier/mutex-pattern bao ve reentrancy pho bien
        (nonReentrant, ReentrancyGuard, co bien khoa _locked/_status...)."""
        return int(bool(_REENTRANCY_GUARD_PATTERN.search(code)))
    def _checks_call_return_value(self, code: str) -> int:
        """1 neu gia tri bool tra ve tu low-level call (.call/.send) duoc
        kiem tra bang require(...) ngay tai dong do hoac trong 2 dong sau."""
        lines = code.split('\n')
        for i, line in enumerate(lines):
            if _EXTERNAL_CALL_PATTERN.search(line):
                window = '\n'.join(lines[i:i + 3])
                if _RETURN_CHECK_PATTERN.search(window):
                    return 1
        return 0
    def _extract_semantic_features_from_vulns(self, vuln_results: Dict) -> Dict[str, Any]:
        """Extract semantic features from vulnerability results."""
        if not vuln_results:
            return self._get_default_semantic_features()
        total_functions = len(vuln_results)
        vulnerable_functions = sum(1 for vulns in vuln_results.values() if vulns)
        vuln_type_counts = Counter()
        severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
        for vulns in vuln_results.values():
            if vulns:
                for vuln in vulns:
                    # Count vulnerability types
                    vuln_type = getattr(vuln, 'vuln_type', 'Unknown')
                    vuln_type_counts[vuln_type] += 1
                    # Count vulnerability by severity
                    severity_obj = getattr(vuln, 'severity', 'medium')
                    # Convert Severity enum to string if needed
                    if hasattr(severity_obj, 'name'):
                        severity = severity_obj.name.lower()
                    elif hasattr(severity_obj, 'value'):
                        severity = str(severity_obj.value).lower()
                    else:
                        severity = str(severity_obj).lower()
                    if severity in severity_counts:
                        severity_counts[severity] += 1
        #  RETURN Ở ĐÂY - SAU KHI XỬ LÝ HẾT TẤT CẢ FUNCTIONS
        return {
            'graph_total_functions': total_functions,
            'vulnerable_functions': vulnerable_functions,
            'vulnerability_density': vulnerable_functions / total_functions if total_functions > 0 else 0,
            'unique_vulnerability_types': len(vuln_type_counts),
            'critical_count': severity_counts['critical'],
            'high_count': severity_counts['high'],
            'medium_count': severity_counts['medium'],
            'low_count': severity_counts['low'],
            'most_common_vuln': vuln_type_counts.most_common(1)[0][0] if vuln_type_counts else None
        }
    def _get_default_semantic_features(self) -> Dict[str, Any]:
        """Return default semantic features."""
        return {
            'graph_total_functions': 0,
            'vulnerable_functions': 0,
            'vulnerability_density': 0.0,
            'unique_vulnerability_types': 0,
            'critical_count': 0,
            'high_count': 0,
            'medium_count': 0,
            'low_count': 0,
            'most_common_vuln': None
        }
    def _get_default_graph_features(self) -> Dict[str, Any]:
        """Return default graph features."""
        return {
            'graph_total_functions': 0,
            'graph_total_edges': 0,
            'graph_avg_calls_per_function': 0.0,
            'graph_max_calls_from_function': 0,
            'graph_functions_at_risk': 0,
            'graph_max_propagation_depth': 0,
            'graph_avg_risk_score': 0.0,
            'graph_max_risk_score': 0.0,
            'graph_cyclomatic_complexity': 0,
            'graph_has_cycles': 0
        }
    def _extract_graph_features_from_ast(self, ast_data: Dict, vuln_results: Optional[Dict] = None) -> Dict[str, Any]:
        """Extract graph-based features from AST."""
        # COMPREHENSIVE LOGGING START 
        logger.info("="*80)
        logger.info(" GRAPH FEATURE EXTRACTION CALLED")
        logger.info(f"GRAPH_FEATURES_AVAILABLE: {GRAPH_FEATURES_AVAILABLE}")
        logger.info(f"ast_data type: {type(ast_data)}")
        logger.info(f"ast_data is None: {ast_data is None}")
        logger.info(f"ast_data is empty: {not ast_data if ast_data else True}")
        if ast_data and isinstance(ast_data, dict):
            logger.info(f"ast_data keys: {list(ast_data.keys())[:10]}")
        logger.info("="*80)
        # COMPREHENSIVE LOGGING END
        if not GRAPH_FEATURES_AVAILABLE or not ast_data:
            logger.warning("  Returning default graph features (GRAPH_FEATURES_AVAILABLE or ast_data check failed)")
            return self._get_default_graph_features()
        try:
            ast_functions = []
            def extract_functions_recursive(node):
                """
                Extract FunctionDefinition nodes - supports both old and new AST formats
                """
                if isinstance(node, dict):
                    #  FORMAT (0.5+): Uses 'nodeType' == 'FunctionDefinition'
                    node_type = node.get('nodeType', '')
                    #  FORMAT (0.4.x): Uses 'name' == 'FunctionDefinition'  
                    node_name = node.get('name', '')
                    # Check BOTH formats
                    if node_type == 'FunctionDefinition' or node_name == 'FunctionDefinition':
                        ast_functions.append(node)
                    # Recurse into children
                    # Iterate through all dict keys
                    for key, value in node.items():
                        if key not in ['loc', 'src', 'documentation']:
                            if isinstance(value, list):
                                for item in value:
                                    extract_functions_recursive(item)
                            elif isinstance(value, dict):
                                extract_functions_recursive(value)
                elif isinstance(node, list):
                    for item in node:
                        extract_functions_recursive(item)
            extract_functions_recursive(ast_data)
            #  Function extraction results
            if ast_functions:
                # Extract actual function names (handle both old and new format)
                function_names = []
                for func in ast_functions[:5]:
                    if isinstance(func, dict):
                        #  FORMAT: name in attributes
                        if 'attributes' in func and 'name' in func['attributes']:
                            name = func['attributes']['name']
                        # NEW FORMAT: name at top level (but need to check it's not 'FunctionDefinition')
                        elif 'name' in func:
                            name = func['name']
                            if name == 'FunctionDefinition':
                                # This is old format, get from attributes
                                name = func.get('attributes', {}).get('name', 'unnamed')
                        else:
                            name = 'unnamed'
                        function_names.append(name)
                logger.info(f"   First 5 function names: {function_names}")
            else:
                logger.warning("  NO FUNCTIONS EXTRACTED from AST!")
            if not ast_functions:
                logger.debug("No functions found in AST")
                return self._get_default_graph_features()
            call_graph = FunctionCallGraph(ast_functions, ast_data)
            # LOG: Graph building results
            logger.info(f" Call graph built successfully")
            logger.info(f"   func_name_to_node: {len(call_graph.func_name_to_node)} functions")
            logger.info(f"   Function names: {list(call_graph.func_name_to_node.keys())[:5]}")
            total_functions = len(call_graph.func_name_to_node)
            total_edges = sum(len(calls) for calls in call_graph.call_graph.values())
            avg_calls = total_edges / total_functions if total_functions > 0 else 0.0
            max_calls = max((len(calls) for calls in call_graph.call_graph.values()), default=0)
            vulnerable_funcs = set()
            if vuln_results:
                for func_name, vulns in vuln_results.items():
                    if vulns:
                        vulnerable_funcs.add(func_name)
            functions_at_risk = 0
            max_depth = 0
            total_risk_score = 0.0
            max_risk = 0.0
            if vulnerable_funcs:
                for vuln_func in vulnerable_funcs:
                    if vuln_func in call_graph.func_name_to_node:
                        forward_slice = call_graph.forward_slice(vuln_func)
                        functions_at_risk += len(forward_slice)
                        depth = self._calculate_max_depth(call_graph, vuln_func)
                        max_depth = max(max_depth, depth)
                        risk_score = len(forward_slice) * 1.0
                        total_risk_score += risk_score
                        max_risk = max(max_risk, risk_score)
            avg_risk = total_risk_score / len(vulnerable_funcs) if vulnerable_funcs else 0.0
            has_cycles = int(self._has_cycles(call_graph))
            cyclomatic = self._calculate_cyclomatic_complexity(call_graph)
            return {
                'graph_total_functions': total_functions,
                'graph_total_edges': total_edges,
                'graph_avg_calls_per_function': round(avg_calls, 2),
                'graph_max_calls_from_function': max_calls,
                'graph_functions_at_risk': functions_at_risk,
                'graph_max_propagation_depth': max_depth,
                'graph_avg_risk_score': round(avg_risk, 2),
                'graph_max_risk_score': round(max_risk, 2),
                'graph_cyclomatic_complexity': cyclomatic,
                'graph_has_cycles': has_cycles
            }
        except Exception as e:
            logger.debug(f"Graph feature extraction failed: {e}")
            return self._get_default_graph_features()
    def _calculate_max_depth(self, call_graph: Any, start_func: str) -> int:
        """Calculate maximum depth from a function."""
        try:
            visited = set()
            max_depth = 0
            def dfs(func: str, depth: int):
                nonlocal max_depth
                if func in visited:
                    return
                visited.add(func)
                max_depth = max(max_depth, depth)
                if func in call_graph.call_graph:
                    for callee in call_graph.call_graph[func]:
                        dfs(callee, depth + 1)
                visited.remove(func)
            dfs(start_func, 0)
            return max_depth
        except Exception as e:
            logger.debug(f"Depth calculation failed: {e}")
            return 0
    def _has_cycles(self, call_graph: Any) -> bool:
        """Detect cycles in call graph."""
        try:
            visited = set()
            rec_stack = set()
            def has_cycle_util(func: str) -> bool:
                visited.add(func)
                rec_stack.add(func)
                if func in call_graph.call_graph:
                    for neighbor in call_graph.call_graph[func]:
                        if neighbor not in visited:
                            if has_cycle_util(neighbor):
                                return True
                        elif neighbor in rec_stack:
                            return True
                rec_stack.remove(func)
                return False
            for func in call_graph.func_name_to_node.keys():
                if func not in visited:
                    if has_cycle_util(func):
                        return True
            return False
        except Exception as e:
            logger.debug(f"Cycle detection failed: {e}")
            return False
    def _calculate_cyclomatic_complexity(self, call_graph: Any) -> int:
        """Calculate cyclomatic complexity."""
        try:
            nodes = len(call_graph.func_name_to_node)
            edges = sum(len(calls) for calls in call_graph.call_graph.values())
            visited = set()
            components = 0
            def dfs(func: str):
                visited.add(func)
                if func in call_graph.call_graph:
                    for neighbor in call_graph.call_graph[func]:
                        if neighbor not in visited and neighbor in call_graph.func_name_to_node:
                            dfs(neighbor)
                if func in call_graph.reverse_graph:
                    for neighbor in call_graph.reverse_graph[func]:
                        if neighbor not in visited and neighbor in call_graph.func_name_to_node:
                            dfs(neighbor)
            for func in call_graph.func_name_to_node.keys():
                if func not in visited:
                    components += 1
                    dfs(func)
            complexity = edges - nodes + 2 * components
            return max(complexity, 0)
        except Exception as e:
            logger.debug(f"Cyclomatic complexity calculation failed: {e}")
            return 0
    def process_dataset(self) -> Tuple[pd.DataFrame, Optional[Tuple]]:
        """Process all files with complete tracking."""
        # FIX: rglob("*.sol") quet DE QUY, se lay luon ca file trong
        # _quarantine_rebalance/ va _quarantine_nonvuln_conflicts/ (rac da
        # chu dong loai bo - xem rebalance_dataset.py/remove_nonvuln_label_
        # conflicts.py) neu chung nam duoi BASE_DIR. Loai bat ky thu muc con
        # nao bat dau bang "_" tren duong dan, giong quy uoc da dung o cac
        # script khac trong repo nay.
        all_files = sorted(
            (p for p in self.config.BASE_DIR.rglob("*.sol")
             if not any(part.startswith("_") for part in
                        p.relative_to(self.config.BASE_DIR).parts[:-1])),
            key=str,
        )  # sorted() BAT BUOC de thu tu on dinh giua cac lan chay - resume
           # dua vao "da xong toi file thu N" nen thu tu phai giong het lan truoc.
        # (2026-11-10) Loai file khong co ma Solidity - xem has_solidity_code().
        # Luu y: danh sach file doi -> files_signature doi -> checkpoint cua
        # lan chay TRUOC khi co bo loc nay se khong resume duoc (chay lai tu dau).
        no_code = [p for p in all_files if not has_solidity_code(p)]
        if no_code:
            skipped = set(no_code)
            all_files = [p for p in all_files if p not in skipped]
            per_class = Counter(p.parent.name for p in no_code)
            logger.warning(
                f"Bo qua {len(no_code):,} file .sol khong co ma Solidity: "
                + ", ".join(f"{c} {n:,}" for c, n in sorted(per_class.items())))
            with contextlib.suppress(OSError):
                self.config.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
                (self.config.OUTPUT_DIR / "skipped_no_code_files.txt").write_text(
                    "\n".join(str(p) for p in no_code) + "\n", encoding="utf-8")
        if getattr(self.config, 'MERGE_DUPLICATE_IDS', False):
            all_files = self._merge_duplicate_ids(all_files)
        if not all_files:
            logger.error("No Solidity files found!")
            return pd.DataFrame(), None
        files_signature = hashlib.md5(
            "\n".join(str(p) for p in all_files).encode("utf-8")
        ).hexdigest()  # dau van tay danh sach file - phat hien neu --base-dir
                        # doi khac giua 2 lan chay, tranh resume nham sai vi tri.
        batch_size = self.config.BATCH_PROCESS_SIZE
        results = []
        total_rows_flushed = 0  # dem tong so dong DA ghi ra CSV (results
                                  # bi xoa dinh ky nen khong con phan anh
                                  # tong so qua len(results) nua)
        resume_from_index = 0
        # 2026-09-09: FIX RAM khong gioi han - truoc day 'results' tich luy
        # TOAN BO du lieu (toi ~1,5 trieu dong du kien) trong RAM suot ca
        # lan chay, chi ghi CSV 1 LAN o cuoi. Voi corpus lon (111.897 file),
        # rieng list nay co the phinh toi ~19-25GB, cong voi viec checkpoint
        # pickle CUNG luu nguyen 'results' (1,3GB pickle o ~590K dong) khien
        # tien trinh chinh nang ~7GB+ NGAY KHI VUA RESUME (truoc khi xu ly
        # file nao) - qua fork(), moi worker con COW-thua ke luon khoi do,
        # gop voi 8-12 worker lam RAM+swap toan he thong can kiet, crash
        # tien trinh chinh (da xay ra 2 lan). Sua: ghi 'results' ra CSV
        # (append) dinh ky NGAY TAI DIEM CHECKPOINT roi XOA khoi RAM, thay
        # vi giu den cuoi - RAM chi con ti le voi ~200 dong/lan (checkpoint_
        # every_n_batches * batch_size), khong ti le voi tong so dong.
        output_csv = self.config.OUTPUT_DIR / "integrated_dataset_SLICED.csv"
        # CHECKPOINT + RESUME THAT (bo sung, chay full corpus - xu ly TUAN
        # TU, khong co multiprocessing o cap file, co the mat NHIEU GIO/
        # NGAY). Luu dinh ky VA doc lai khi khoi dong neu co san, bo qua
        # phan da xong, tiep tuc dung cho tu vi tri do - khong phai chay
        # lai tu dau neu bi dung/crash giua chung.
        checkpoint_every_n_batches = 20  # ~200 file/lan voi BATCH_PROCESS_SIZE=10
        checkpoint_path = self.config.OUTPUT_DIR / "checkpoint_results.pkl"
        if checkpoint_path.exists():
            try:
                with open(checkpoint_path, "rb") as f:
                    ckpt = pickle.load(f)
                if ckpt.get("files_signature") != files_signature:
                    logger.warning(
                        " Checkpoint tim thay nhung files_signature KHONG KHOP "
                        "(--base-dir hoac danh sach file da doi khac lan truoc) "
                        "-> BO QUA checkpoint, chay lai tu dau de tranh resume sai vi tri."
                    )
                else:
                    results = ckpt["results"]
                    resume_from_index = ckpt["last_file_index"]
                    self.processing_stats.update(ckpt.get("processing_stats", {}))
                    self.failed_files_by_reason = ckpt.get(
                        "failed_files_by_reason", self.failed_files_by_reason)
                    self.timed_out_files = ckpt.get("timed_out_files", self.timed_out_files)
                    self.file_attempt_count = ckpt.get(
                        "file_attempt_count", self.file_attempt_count)
                    logger.info(
                        f" RESUME: tim thay checkpoint khop voi danh sach file hien tai. "
                        f"Da co {len(results):,} row tu {resume_from_index:,}/{len(all_files):,} "
                        f"file da xu ly truoc do -> tiep tuc tu file {resume_from_index + 1:,}."
                    )
                    # 2026-09-09: MIGRATE 1 LAN checkpoint pickle CU (dinh
                    # dang cu con luu nguyen 'results' trong pickle, tu cac
                    # lan chay truoc khi co fix flush-ra-dia) - ghi ngay ra
                    # CSV roi giai phong khoi RAM, tranh cong dung + fork()
                    # COW-thua ke lai toan bo khoi nay cho moi worker con.
                    if results:
                        logger.info(
                            f" MIGRATE: ghi {len(results):,} row tu checkpoint cu ra "
                            f"{output_csv} roi giai phong RAM (dinh dang checkpoint moi "
                            f"khong con luu 'results' nua)..."
                        )
                        self._flush_results_to_csv(results, output_csv)
                        total_rows_flushed += len(results)
                        results = []
                        gc.collect()
            except Exception as e:
                logger.warning(f" Doc checkpoint that bai ({e}) - chay lai tu dau.")
                results = []
                resume_from_index = 0
        # 2026-09-09: xu ly SONG SONG (opt-in, xem PipelineConfig.
        # ENABLE_PARALLEL_PROCESSING). ProcessPoolExecutor tao 1 LAN duy
        # nhat truoc toan bo vong lap (khong phai moi batch) de tranh chi
        # phi respawn worker lap lai; dung nullcontext() khi TAT de giu
        # nguyen y het duong dan tuan tu cu (executor=None).
        _parallel = getattr(self.config, 'ENABLE_PARALLEL_PROCESSING', False)
        _executor_cm = (
            ProcessPoolExecutor(
                max_workers=getattr(self.config, 'PARALLEL_WORKERS', 4),
                initializer=_init_parallel_worker,
                initargs=(self.config,),
            ) if _parallel else contextlib.nullcontext()
        )
        if _parallel:
            logger.info(
                f" Xu ly SONG SONG: {getattr(self.config, 'PARALLEL_WORKERS', 4)} worker "
                f"- worker CHI compile/phan tich/cat slice, KHONG dung vocab. "
                f"Tokenize+encode (vocab THAT, tang truong binh thuong, khong dong bang) "
                f"chi chay trong tien trinh chinh qua _finalize_from_bundle()."
            )
        with _executor_cm as executor, tqdm(
            total=len(all_files), initial=resume_from_index, desc="Overall Progress",
            unit="file",
            bar_format='{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}, {rate_fmt}]') as pbar:
            for i in range(resume_from_index, len(all_files), batch_size):
                batch_files = all_files[i:i+batch_size]
                batch_num = i//batch_size + 1
                total_batches = (len(all_files) + batch_size - 1)//batch_size
                logger.info(f"\n{'─'*60}")
                logger.info(f" Processing Batch {batch_num}/{total_batches} ({len(batch_files)} files)")
                logger.info(f"{'─'*60}")
                if _parallel:
                    # executor.map() GIU THU TU dau vao - quan trong vi
                    # resume/checkpoint dua vao "da xong toi file thu N"
                    # trong danh sach all_files DA SAP XEP (xem files_signature
                    # o tren) - phai giong het duong dan tuan tu ve mat thu tu.
                    # 2026-09-09: worker chi tra ve BUNDLE (chua tokenize) -
                    # goi _finalize_from_bundle() TAI DAY (tien trinh CHINH)
                    # de tokenize+encode bang vocab THAT, tang truong binh
                    # thuong - xem giai thich day du o _finalize_from_bundle()/
                    # _process_file_worker(). Sua theo yeu cau: "khong duoc
                    # dong bang vocab no se anh huong toi token".
                    for file_path, bundle, reason in executor.map(
                        _process_file_worker, [str(p) for p in batch_files]
                    ):
                        if bundle is not None:
                            result = self._finalize_from_bundle(bundle)
                            if result:
                                if isinstance(result, list):
                                    results.extend(result)
                                else:
                                    results.append(result)
                            # else: _finalize_from_bundle() da tu cap nhat
                            # processing_stats/failed_files_by_reason
                            # ('tokenization_error') roi, khong lam gi them.
                        else:
                            self.processing_stats['failed_files'] += 1
                            if reason == 'timeout':
                                self.processing_stats['timeout_files'] += 1
                                self.timed_out_files.add(file_path)
                            elif reason == 'compile_error':
                                self.processing_stats['compile_failed'] += 1
                            bucket = reason if reason in self.failed_files_by_reason else 'other'
                            self.failed_files_by_reason[bucket].append(file_path)
                        pbar.update(1)
                        pbar.set_postfix({
                            'Success': len(results),
                            'Failed': self.processing_stats['failed_files'],
                            'Timeout': self.processing_stats['timeout_files'],
                            'Compile': self.processing_stats['compile_failed'],
                            'Batch': f"{batch_num}/{total_batches}"
                        })
                else:
                    for file_path in batch_files:
                        result = self.process_single_file(str(file_path))
                        # Handle both single result and list of results (multi-slice mode)
                        if result:
                            if isinstance(result, list):
                                # Multi-slice mode: extend results with all slices
                                results.extend(result)
                            else:
                                # Single result mode: append normally
                                results.append(result)
                        pbar.update(1)
                        pbar.set_postfix({
                            'Success': len(results),
                            'Failed': self.processing_stats['failed_files'],
                            'Timeout': self.processing_stats['timeout_files'],
                            'Compile': self.processing_stats['compile_failed'],
                            'Batch': f"{batch_num}/{total_batches}"
                        })
                gc.collect()
                cleanup_resources()
                logger.info(f" Batch {batch_num} completed: {total_rows_flushed + len(results):,} successful (cumulative)")
                if batch_num % checkpoint_every_n_batches == 0 or batch_num == total_batches:
                    try:
                        # 2026-09-09: FLUSH 'results' ra CSV (append) roi
                        # XOA khoi RAM TRUOC KHI pickle checkpoint - day la
                        # diem mau chot cua fix RAM khong gioi han (xem
                        # giai thich day du o dau ham). Checkpoint pickle
                        # tu day tro di CHI con nho (khong con mang theo
                        # toan bo lich su 'results'), rieng CSV tren dia
                        # moi la nguon luu tru lau dai cho cac dong da xong.
                        flushed_this_round = len(results)
                        self._flush_results_to_csv(results, output_csv)
                        total_rows_flushed += flushed_this_round
                        results = []
                        tmp_path = checkpoint_path.with_suffix(".pkl.tmp")
                        with open(tmp_path, "wb") as f:
                            pickle.dump({
                                "results": results,  # luon rong tu day - xem tren
                                "last_file_index": i + len(batch_files),
                                "processing_stats": self.processing_stats,
                                "failed_files_by_reason": self.failed_files_by_reason,
                                "timed_out_files": self.timed_out_files,
                                "file_attempt_count": self.file_attempt_count,
                                "files_signature": files_signature,
                            }, f, protocol=pickle.HIGHEST_PROTOCOL)
                        tmp_path.replace(checkpoint_path)  # atomic, tranh file hong neu crash giua chung
                        logger.info(f" Checkpoint saved: {flushed_this_round:,} row moi ghi ra CSV "
                                    f"(tong {total_rows_flushed:,}, sau file "
                                    f"{i + len(batch_files):,}/{len(all_files):,}) -> {checkpoint_path}")
                        gc.collect()
                    except Exception as e:
                        logger.warning(f" Checkpoint save failed (khong dung xu ly): {e}")
        self._save_failure_reports()
        self._print_final_statistics(len(all_files), total_rows_flushed)
        if total_rows_flushed == 0:
            logger.error(" No files were successfully processed!")
            return pd.DataFrame(), None
        # 2026-09-09: 'results' da duoc flush+xoa dinh ky trong luc chay -
        # doc lai TOAN BO tu CSV (da ghi day du tren dia) thay vi dung
        # bien 'results' trong RAM (gio chi con phan con lai cuoi cung,
        # khong phai toan bo). Day la lan DUY NHAT toan bo du lieu duoc
        # nap lai vao RAM 1 luc - xay ra sau khi worker pool da dong
        # (executor het scope), nen co nhieu RAM hon so voi giua luc chay.
        df = pd.read_csv(output_csv)
        logger.info(f" Doc lai dataset day du tu: {output_csv} ({len(df):,} dong)")
        preprocessor = DataPreprocessor(max_length=self.config.MAX_LENGTH)
        df_preprocessed = preprocessor.preprocess(df)
        preprocessed_path = self.config.OUTPUT_DIR / "integrated_dataset_SLICED_preprocessed.csv"
        df_preprocessed.to_csv(preprocessed_path, index=False)
        logger.info(f" Saved preprocessed dataset: {preprocessed_path}")
        dataloaders = preprocessor.create_dataloaders(
            df_preprocessed,
            batch_size=self.config.BATCH_SIZE,
            test_size=self.config.TEST_SIZE,
            val_size=self.config.VAL_SIZE
        )
        self._print_statistics(df_preprocessed)
        # FINALIZE TOKENIZER - Save vocab updates
        if hasattr(self, 'tokenizer') and hasattr(self.tokenizer, 'finalize'):
            logger.info(" Finalizing tokenizer to save vocab updates...")
            try:
                self.tokenizer.finalize()
                logger.info(" Tokenizer finalized successfully")
                # Print vocab stats if available
                if hasattr(self.tokenizer, 'get_vocab_info'):
                    vocab_info = self.tokenizer.get_vocab_info()
                    logger.info(" Final Vocabulary Stats:")
                    for key, value in vocab_info.items():
                        logger.info(f"   - {key}: {value}")
            except Exception as e:
                logger.warning(f"  Tokenizer finalization error: {e}")
        return df_preprocessed, dataloaders
    def _save_failure_reports(self):
        """Save categorized failure reports."""
        if self.failed_files_by_reason['compile_error']:
            compile_failed_path = self.config.OUTPUT_DIR / 'compile_failed.txt'
            with open(compile_failed_path, 'w') as f:
                f.write(f"# Files that failed to compile ({len(self.failed_files_by_reason['compile_error'])} files)\n")
                f.write(f"# These files have syntax errors or incompatible Solidity versions\n\n")
                for file_path in self.failed_files_by_reason['compile_error']:
                    f.write(file_path + '\n')
            logger.info(f" Saved {len(self.failed_files_by_reason['compile_error'])} compile failures to: {compile_failed_path}")
        if self.failed_files_by_reason['timeout']:
            timeout_path = self.config.OUTPUT_DIR / 'timeout_files.txt'
            with open(timeout_path, 'w') as f:
                f.write(f"# Files that timed out ({len(self.failed_files_by_reason['timeout'])} files)\n")
                f.write(f"# These files took too long to process (>{self.config.TIMEOUT_PER_FILE}s)\n\n")
                for file_path in self.failed_files_by_reason['timeout']:
                    f.write(file_path + '\n')
            logger.info(f" Saved {len(self.failed_files_by_reason['timeout'])} timeout files to: {timeout_path}")
        if self.failed_files_by_reason['analysis_error']:
            analysis_error_path = self.config.OUTPUT_DIR / 'analysis_errors.txt'
            with open(analysis_error_path, 'w') as f:
                f.write(f"# Files that failed during analysis ({len(self.failed_files_by_reason['analysis_error'])} files)\n\n")
                for file_path in self.failed_files_by_reason['analysis_error']:
                    f.write(file_path + '\n')
            logger.info(f" Saved {len(self.failed_files_by_reason['analysis_error'])} analysis errors to: {analysis_error_path}")
        if self.failed_files_by_reason['tokenization_error']:
            token_error_path = self.config.OUTPUT_DIR / 'tokenization_errors.txt'
            with open(token_error_path, 'w') as f:
                f.write(f"# Files that failed during tokenization ({len(self.failed_files_by_reason['tokenization_error'])} files)\n\n")
                for file_path in self.failed_files_by_reason['tokenization_error']:
                    f.write(file_path + '\n')
            logger.info(f" Saved {len(self.failed_files_by_reason['tokenization_error'])} tokenization errors to: {token_error_path}")
        if self.failed_files_by_reason['other']:
            other_error_path = self.config.OUTPUT_DIR / 'other_errors.txt'
            with open(other_error_path, 'w') as f:
                f.write(f"# Files with other errors ({len(self.failed_files_by_reason['other'])} files)\n\n")
                for file_path in self.failed_files_by_reason['other']:
                    f.write(file_path + '\n')
            logger.info(f" Saved {len(self.failed_files_by_reason['other'])} other errors to: {other_error_path}")
        all_failed = []
        for reason, files in self.failed_files_by_reason.items():
            all_failed.extend(files)
        if all_failed:
            all_failed_path = self.config.OUTPUT_DIR / 'all_failed_files.txt'
            with open(all_failed_path, 'w') as f:
                f.write(f"# All failed files ({len(all_failed)} files)\n\n")
                for file_path in all_failed:
                    f.write(file_path + '\n')
            logger.info(f" Saved {len(all_failed)} total failed files to: {all_failed_path}")
    def _print_final_statistics(self, total_files: int, successful_files: int):
        """Print comprehensive final statistics."""
        print(f"\n{'='*80}")
        print(" FINAL PROCESSING STATISTICS")
        print(f"{'='*80}")
        print(f"Total files processed: {total_files}")
        print(f" Successful: {successful_files}")
        print(f" Failed: {self.processing_stats['failed_files']}")
        print(f"  Timeout: {self.processing_stats['timeout_files']}")
        print(f" Compile Failed: {self.processing_stats['compile_failed']}")
        print(f" Analysis Errors: {len(self.failed_files_by_reason['analysis_error'])}")
        print(f" Tokenization Errors: {len(self.failed_files_by_reason['tokenization_error'])}")
        print(f" Other Errors: {len(self.failed_files_by_reason['other'])}")
        if total_files > 0:
            print(f"\n Success rate: {successful_files/total_files*100:.1f}%")
        print(f"\n Output files:")
        print(f"   - integrated_dataset_SLICED.csv")
        print(f"   - integrated_dataset_SLICED_preprocessed.csv")
        if self.failed_files_by_reason['compile_error']:
            print(f"   - compile_failed.txt ({len(self.failed_files_by_reason['compile_error'])} files)")
        if self.failed_files_by_reason['timeout']:
            print(f"   - timeout_files.txt ({len(self.failed_files_by_reason['timeout'])} files)")
        if self.failed_files_by_reason['analysis_error']:
            print(f"   - analysis_errors.txt ({len(self.failed_files_by_reason['analysis_error'])} files)")
        if self.failed_files_by_reason['tokenization_error']:
            print(f"   - tokenization_errors.txt ({len(self.failed_files_by_reason['tokenization_error'])} files)")
        if self.failed_files_by_reason['other']:
            print(f"   - other_errors.txt ({len(self.failed_files_by_reason['other'])} files)")
        print(f"   - all_failed_files.txt (combined)")
        print(f"{'='*80}\n")
    def _merge_duplicate_ids(self, all_files: List[Path]) -> List[Path]:
        """
        (2026-11-10) Gop cac ban sao cua cung 1 contract. BCCC-SCsVul-2024 dat
        1 contract (ID = ten file) vao MOI thu muc lop ma no mang nhan: 28.166/
        68.433 ID nam o 2-9 thu muc voi noi dung giong het. Xu ly tung ban sao
        rieng vua ton ~39% thoi gian slice, vua sinh cung 1 chuoi token voi
        nhieu nhan khac nhau. O day moi ID chi giu 1 file (ban dau tien theo
        thu tu sap xep); TOAN BO nhan cua ID duoc ghi vao cot 'labels_all'
        (xem _create_dataframe) de pre_data7_enhanced.py bung lai thanh 1 dong/
        nhan. Ban sao trung ten nhung KHAC noi dung thi khong gop.

        Nhan lay tu config.LABELS_CSV (BCCC-SCsVul-2024.csv, 1 dong = 1 cap
        ID-lop) neu co - can khi BASE_DIR chi la 1 MAU cua dataset, luc do thu
        muc khong con du moi ban sao; khong co CSV thi lay theo thu muc.
        Luu y: danh sach file doi -> checkpoint cua lan chay truoc khong resume duoc.
        """
        csv_labels = {}
        labels_csv = getattr(self.config, 'LABELS_CSV', None)
        if labels_csv:
            ldf = pd.read_csv(labels_csv, low_memory=False)
            class_cols = [c for c in ldf.columns if c.startswith('Class')]
            names = [c.split(':', 1)[1] for c in class_cols]
            unknown = [n for n in names if n not in self.label_mapping]
            if unknown:
                raise ValueError(f"{labels_csv}: lop khong co trong label_mapping: {unknown}")
            per_id = ldf.groupby('ID')[class_cols].max()
            for file_id, row in zip(per_id.index, per_id.values):
                csv_labels[str(file_id)] = [n for n, v in zip(names, row) if v]
        by_name = defaultdict(list)
        for p in all_files:
            by_name[p.name].append(p)
        self.labels_by_file = {}
        kept, n_dropped, n_differ, n_from_csv = [], 0, 0, 0
        for name, copies in by_name.items():
            by_content = defaultdict(list)
            if len(copies) > 1:
                for p in copies:
                    by_content[hashlib.md5(p.read_bytes()).hexdigest()].append(p)
            else:
                by_content[''] = copies
            n_differ += len(by_content) > 1
            for same in by_content.values():
                labels = sorted({self._determine_label(str(p)) for p in same})
                if len(by_content) == 1 and csv_labels.get(Path(name).stem):
                    labels = sorted(csv_labels[Path(name).stem])
                    n_from_csv += 1
                # khoa theo (ten file, nhan cua ban duoc giu): file JSON duoc
                # boc ra duong dan khac nhung van giu ten file + thu muc lop
                self.labels_by_file[(name, self._determine_label(str(same[0])))] = labels
                kept.append(same[0])
                n_dropped += len(same) - 1
        n_multi = sum(len(v) > 1 for v in self.labels_by_file.values())
        logger.warning(
            f"Gop theo ID: {len(all_files):,} file -> {len(kept):,} contract "
            f"(bo {n_dropped:,} ban sao giong het; {n_multi:,} contract co >1 nhan; "
            f"{n_differ:,} ten file trung nhung khac noi dung - khong gop; "
            f"nhan tu CSV: {n_from_csv:,})")
        return sorted(kept, key=str)
    def _create_dataframe(self, results: List[Dict]) -> pd.DataFrame:
        """Create DataFrame from results."""
        data = []
        labels_by_file = getattr(self, 'labels_by_file', None)
        for result in results:
            row = {
                # FIX (2026-08-18): 2 cot nay TUNG bi comment out, khien CSV
                # xuat ra khong co cach nao biet 1 row thuoc file goc nao ->
                # KHONG THE lam group-safe split theo file (dieu kien tien
                # quyet de tranh leakage, xem dedup_and_group_split.py /
                # pre_data7_enhanced.py --stratify_by_file) - phai group
                # theo file_name. Mo lai ca 2, vi checkpoint pickle da luon
                # co san 2 truong nay (khong ton them chi phi tinh toan).
                'file_name': result.get('file_name', ''),
                'indices': ','.join(map(str, result['indices'])),
                'sequence_length': result['sequence_length'],
                'label': result['label'],
                'anchor_vuln_type': result.get('anchor_vuln_type', ''),
                'anchor_line': result.get('anchor_line', 0),
                'anchor_pattern_id': result.get('anchor_pattern_id', ''),
                'anchor_tier': result.get('anchor_tier', ''),
                'slice_lines': result.get('slice_lines', ''),
                'slice_method': result.get('slice_method', ''),
                'tokenization_source': result.get('tokenization_source', 'full'),
                'original_code_length': result.get('original_code_length', 0),
                'sliced_code_length': result.get('sliced_code_length', 0),
            }
            if labels_by_file is not None:
                # (2026-11-10) moi nhan cua contract, cach nhau '|' - xem _merge_duplicate_ids()
                row['labels_all'] = '|'.join(labels_by_file.get(
                    (result.get('file_name', ''), result['label']), [result['label']]))
            for key, value in result.get('structural_features', {}).items():
                row[f'struct_{key}'] = value
            # Bỏ cột semantic_most_common_vuln
            for key, value in result.get('semantic_features', {}).items():
                if key != 'most_common_vuln':    # Chỉ giữ lại các feature khác
                    row[f'semantic_{key}'] = value
                # else:
                #     row['semantic_most_common_vuln'] = value 
            for key, value in result.get('graph_features', {}).items():
                if key.startswith('graph_'):
                    row[key] = value
                else:
                    row[f'graph_{key}'] = value
            if os.environ.get('TOD_G4_COLS', '0') == '1':
                # (2026-11-14, C112 §8) 3 cot TOD them vao CUOI hang (khong doi thu tu cac cot khac)
                for _k in ('tod_subtype', 'tod_action_lines', 'tod_writer_lines'):
                    row[_k] = result.get(_k, '')
            if AST_OK_COL:
                row['ast_ok'] = result.get('ast_ok', '')   # (REVIEW_PIPELINE §13) cot cuoi; rong = khong ro
            data.append(row)
        return pd.DataFrame(data)
    def _flush_results_to_csv(self, results: List[Dict], output_csv: Path) -> None:
        """
        2026-09-09: ghi 1 lo 'results' ra CSV (append) - dung de giai
        phong RAM dinh ky trong process_dataset() thay vi giu toan bo
        toi cuoi. Tu tao header o lan ghi dau tien (file chua ton tai),
        cac lan sau append khong header - cung 1 bo cot vi _create_
        dataframe() luon dien du gia tri mac dinh cho moi truong con
        thieu (xem structural/semantic/graph features).
        """
        if not results:
            return
        # 2026-09-09: FIX - build 1 DataFrame duy nhat tu TOAN BO 'results'
        # (vd 598.778 dong khi migrate checkpoint cu) tao ra 1 dinh RAM lon
        # trong tien trinh CHINH; CPython KHONG tra lai bo nho do cho OS
        # sau khi DataFrame bi xoa (giu lai trong arena de tai su dung noi
        # bo tien trinh) -> RSS tien trinh chinh o MUC CAO do van con VINH
        # VIEN trong suot doi tien trinh. Khi ProcessPoolExecutor fork()
        # worker SAU do, moi worker con COW-thua ke luon RSS o muc cao nay
        # (~8.5GB/worker da do duoc thuc te), du 'results' da duoc gan ve
        # [] truoc do. Sua: chia nho thanh cac chunk (<=5000 dong) de build+
        # ghi+giai phong TUNG PHAN, giu dinh RAM luc migrate thap hon nhieu.
        CHUNK_SIZE = 5000
        for start in range(0, len(results), CHUNK_SIZE):
            chunk = results[start:start + CHUNK_SIZE]
            chunk_df = self._create_dataframe(chunk)
            write_header = not output_csv.exists()
            chunk_df.to_csv(output_csv, mode='a', header=write_header, index=False)
            del chunk_df, chunk
    def _print_statistics(self, df: pd.DataFrame):
        """Print statistics."""
        print("\n" + "="*80)
        print("LABEL DISTRIBUTION")
        print("="*80)
        label_dist = df['label'].value_counts().sort_index()
        for label, count in label_dist.items():
            label_name = next((k for k, v in self.label_mapping.items() if v == label), f"Unknown({label})")
            percentage = count / len(df) * 100
            print(f"{label_name:30s} (Label {label}): {count:5d} ({percentage:5.1f}%)")
        print("="*80 + "\n")
    def print_final_statistics(self):
        """ Print comprehensive processing and cache statistics."""
        print("\n" + "="*80)
        print(" PROCESSING STATISTICS")
        print("="*80)
        # Processing stats
        total_files = self.processing_stats.get('processed_files', 0)
        successful = self.processing_stats.get('successful_tokenization', 0)
        failed = self.processing_stats.get('failed_files', 0)
        print(f"\n Files Processed:")
        print(f"  Total processed: {total_files:,}")
        print(f"  Successful: {successful:,}")
        print(f"  Failed: {failed:,}")
        if total_files > 0:
            success_rate = (successful / total_files) * 100
            print(f"  Success rate: {success_rate:.1f}%")
        # Failure breakdown
        if self.failed_files_by_reason:
            print(f"\n Failure Breakdown:")
            for reason, files in self.failed_files_by_reason.items():
                if files:
                    print(f"  - {reason}: {len(files)}")
        # Tokenization source breakdown
        slicing_stats = self.processing_stats.get('slicing_stats', {})
        files_from_sliced = slicing_stats.get('files_tokenized_from_sliced', 0)
        files_from_full = slicing_stats.get('files_tokenized_from_full', 0)
        if files_from_sliced > 0 or files_from_full > 0:
            print(f"\n Tokenization Sources:")
            print(f"  From sliced code: {files_from_sliced:,}")
            print(f"  From full code: {files_from_full:,}")
        # Cache statistics
        if hasattr(self.tokenizer, 'get_cache_stats'):
            print(f"\n TOKENIZER CACHE PERFORMANCE")
            print("-" * 80)
            try:
                cache_stats = self.tokenizer.get_cache_stats()
                print(f"  Total tokenization calls: {cache_stats['total_calls']:,}")
                print(f"  Cache hits: {cache_stats['cache_hits']:,} "
                      f"({cache_stats['hit_rate']:.1%})")
                print(f"  Cache misses: {cache_stats['cache_misses']:,}")
                print(f"  Final cache size: {cache_stats['cache_size']} entries")
                print(f"  Memory used: ~{cache_stats['memory_estimate_mb']:.1f} MB")
                print(f"  Cache clears: {self.cache_clear_count}")
                # Performance assessment
                hit_rate = cache_stats['hit_rate']
                if hit_rate > 0.20:
                    print("  Assessment:  Good cache efficiency")
                elif hit_rate > 0.10:
                    print("  Assessment:   Moderate cache efficiency")
                else:
                    print("  Assessment:  Low cache efficiency")
            except Exception as e:
                logger.debug(f"Could not retrieve cache stats: {e}")
        # Memory info
        print(f"\n Memory Management:")
        print(f"  Cache cleared: {self.cache_clear_count} times")
        print(f"  Clear interval: {self.cache_clear_interval} files")
        print("="*80 + "\n")
# 2026-09-09: worker cho xu ly SONG SONG cap file (ProcessPoolExecutor),
# xem PipelineConfig.ENABLE_PARALLEL_PROCESSING trong process_dataset()
# ben duoi. Phai la HAM O CAP MODULE (khong phai method) de pickle duoc
# khi ProcessPoolExecutor gui sang tien trinh con.
_worker_analyzer = None  # 1 instance rieng MOI tien trinh worker, khoi tao
                          # 1 LAN qua initializer (khong phai moi file) de
                          # tranh chi phi load vocab/model lap lai.
_worker_files_since_clear = 0  # 2026-09-09: dem so file worker nay da xu ly
                                 # tu lan gc.collect() gan nhat - xem
                                 # _process_file_worker().
def _init_parallel_worker(config: "PipelineConfig"):
    """Initializer chay 1 lan khi moi worker process khoi dong."""
    global _worker_analyzer
    _worker_analyzer = IntegratedVulnerabilityTokenizer(config)
    # 2026-09-09: KHONG con dong bang vocab (read-only) nua - worker gio
    # CHI compile/phan tich/cat slice (tokenize_now=False), KHONG bao gio
    # goi tokenizer.tokenize()/encode_tokens() nen khong cham vocab. Vocab
    # THAT (tang truong binh thuong, giong het duong dan tuan tu) chi duoc
    # dung trong TIEN TRINH CHINH qua _finalize_from_bundle() - xem
    # process_dataset(). Sua theo yeu cau: "khong duoc dong bang vocab no
    # se anh huong toi token".
def _process_file_worker(file_path: str) -> Tuple[str, Optional[Dict], Optional[str]]:
    """
    Chay trong tien trinh worker: chi compile/phan tich/cat slice (KHONG
    tokenize/dung vocab), tra ve (file_path, bundle, failure_reason).
    bundle la Dict trung gian (mode='multi_slice'|'single') de tien trinh
    CHINH hoan tat tokenize+encode qua _finalize_from_bundle() - dam bao
    vocab chi co 1 nguon ghi duy nhat, tang truong dung nhu duong dan tuan
    tu (khong bi mat token do dong bang vocab trong worker).
    failure_reason chi khac None khi bundle la None - xac dinh bang cach so
    sanh do dai cac bucket failed_files_by_reason cua RIENG worker nay
    TRUOC/SAU khi goi (moi worker co instance _worker_analyzer rieng, ton
    tai suot doi worker, ton dong qua nhieu file - can diff truoc/sau moi
    lan goi, khong the doc truc tiep vi no tich luy).
    """
    global _worker_analyzer, _worker_files_since_clear
    before_lens = {k: len(v) for k, v in _worker_analyzer.failed_files_by_reason.items()}
    bundle = _worker_analyzer.process_single_file(file_path, tokenize_now=False)
    reason = None
    if bundle is None:
        for k, v in _worker_analyzer.failed_files_by_reason.items():
            if len(v) > before_lens.get(k, 0):
                reason = k
                break
        if reason is None:
            reason = 'other'
    # 2026-09-09: FIX rò rỉ bộ nhớ - ban đầu 12 worker chạy vài phút đã
    # phình lên ~7.3GB RAM MỖI worker (RAM+swap toàn hệ thống cạn kiệt,
    # tiến trình chính bị crash/orphan hết 12 worker). Nguyên nhân: gc.
    # collect()/cleanup_resources() ban đầu chỉ được gọi định kỳ trong
    # TIẾN TRÌNH CHÍNH (sau mỗi batch, ở process_dataset()) - đúng khi
    # còn xử lý tuần tự (1 tiến trình duy nhất), nhưng khi tách sang
    # worker song song thì việc dọn dẹp đó không còn chạy ở NƠI THỰC SỰ
    # tích lũy rác (compile/AST/vulnerability-analysis lặp lại hàng nghìn
    # lần trong CHÍNH worker) - reference cycle (cây AST cha-con) không
    # được cyclic GC dọn nếu không gọi gc.collect() rõ ràng. Sửa: gọi lại
    # định kỳ NGAY TRONG WORKER, không phụ thuộc tiến trình chính.
    _worker_files_since_clear += 1
    if _worker_files_since_clear >= 20:
        gc.collect()
        cleanup_resources()
        _worker_files_since_clear = 0
    return file_path, bundle, reason
class DataPreprocessor:
    """Comprehensive data preprocessing."""
    def __init__(self, max_length: int = 16738):
        self.max_length = max_length
        self.scaler = None
        self.class_weights = None
        self.label_encoder = None
    def preprocess(self, df: pd.DataFrame, 
                   handle_imbalance: bool = True,
                   fill_missing: bool = True) -> pd.DataFrame:
        """Apply all preprocessing steps."""
        df = df.copy()
        logger.info(" Starting data preprocessing...")
        if fill_missing:
            df = self._fill_missing_semantic_features(df)
        if handle_imbalance:
            self.class_weights = self._compute_class_weights(df)
        df = self._normalize_features(df)
        logger.info(" Preprocessing completed")
        return df
    def _fill_missing_semantic_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Fill missing semantic features with 0."""
        semantic_cols = [col for col in df.columns if col.startswith('semantic_')]
        for col in semantic_cols:
            if col in df.columns:
                df[col].fillna(0, inplace=True)
        return df
    def _compute_class_weights(self, df: pd.DataFrame) -> Dict[int, float]:
        """Compute class weights for imbalanced data."""
        labels = df['label'].values
        unique_labels = np.unique(labels)
        weights = compute_class_weight('balanced', classes=unique_labels, y=labels)
        return dict(zip(unique_labels, weights))
    def _normalize_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Normalize structural and graph features."""
        feature_cols = [col for col in df.columns 
                       if col.startswith('struct_') or col.startswith('graph_')]
        if feature_cols and len(feature_cols) > 0:
            self.scaler = StandardScaler()
            df[feature_cols] = self.scaler.fit_transform(df[feature_cols])
            logger.info(f"  ✓ Normalized {len(feature_cols)} features")
        else:
            logger.warning("   No features found to normalize")
            self.scaler = StandardScaler()
            dummy_data = np.array([[0.0]]).reshape(-1, 1)
            self.scaler.fit(dummy_data)
        return df
    def create_dataloaders(self, df: pd.DataFrame, 
                          batch_size: int = 4,
                          test_size: float = 0.2,
                          val_size: float = 0.5,
                          random_state: int = 42) -> Tuple[DataLoader, DataLoader, DataLoader]:
        """Create train/val/test dataloaders with stratification."""
        train_df, test_df = train_test_split(
            df, test_size=test_size, random_state=random_state,
            stratify=df['label']
        )
        train_df, val_df = train_test_split(
            train_df, test_size=val_size, random_state=random_state,
            stratify=train_df['label']
        )
        train_dataset = VulnerabilityDataset(train_df, self.max_length, fit_scaler=True)
        val_dataset = VulnerabilityDataset(val_df, self.max_length, scaler=train_dataset.scaler)
        test_dataset = VulnerabilityDataset(test_df, self.max_length, scaler=train_dataset.scaler)
        train_loader = DataLoader(train_dataset, batch_size=batch_size, 
                                 shuffle=True, collate_fn=collate_fn)
        val_loader = DataLoader(val_dataset, batch_size=batch_size, 
                               shuffle=False, collate_fn=collate_fn)
        test_loader = DataLoader(test_dataset, batch_size=batch_size, 
                                shuffle=False, collate_fn=collate_fn)
        return train_loader, val_loader, test_loader
class PathDetector:
    """Smart path detection with environment variable support."""
    @staticmethod
    def find_vocab_file() -> Optional[str]:
        """Find vocab.json."""
        env_path = os.getenv('VOCAB_FILE_PATH')
        if env_path:
            if os.path.exists(env_path) and os.path.isfile(env_path):
                logger.info(f"✓ Using vocab from environment variable: {env_path}")
                return env_path
            else:
                logger.warning(f"⚠ VOCAB_FILE_PATH env var points to invalid file: {env_path}")
        search_locations = [
            Path.cwd() / 'vocab.json',
            Path.cwd() / 'data' / 'vocab.json',
            Path.cwd().parent / 'vocab.json',
            Path.home() / 'Desktop' / 'Dadaprocess' / 'vocab.json',
        ]
        for location in search_locations:
            if location.exists() and location.is_file():
                logger.info(f"✓ Auto-detected vocab.json: {location}")
                return str(location)
        logger.debug("No vocab.json found via auto-detection")
        return None
    @staticmethod
    def find_contracts_dir() -> Optional[str]:
        """Find contracts directory."""
        env_path = os.getenv('CONTRACTS_BASE_DIR')
        if env_path:
            path = Path(env_path)
            if path.exists() and path.is_dir():
                sol_files = list(path.rglob('*.sol'))
                if sol_files:
                    logger.info(f"✓ Using contracts from environment variable: {path} ({len(sol_files)} .sol files)")
                    return str(path)
                else:
                    logger.warning(f" CONTRACTS_BASE_DIR env var directory has no .sol files: {path}")
            else:
                logger.warning(f" CONTRACTS_BASE_DIR env var is not a valid directory: {path}")
        search_locations = [
            Path.cwd() / 'data' / 'contracts',
            Path.cwd() / 'contracts',
            Path.cwd().parent / 'contracts',
            Path.home() / 'Desktop' / 'Dadaprocess' / 'SourceCodes_cleaned2' / 'Timestamp' / 'Timestamp',
            Path.home() / 'Desktop' / 'Dadaprocess' / 'SourceCodes_cleaned2',
            Path.home() / 'Desktop' / 'Dadaprocess' / 'contracts',
        ]
        for location in search_locations:
            if location.exists() and location.is_dir():
                sol_files = list(location.rglob('*.sol'))
                if sol_files:
                    logger.info(f"✓ Auto-detected contracts directory: {location} ({len(sol_files)} .sol files)")
                    return str(location)
        logger.debug("No contracts directory found via auto-detection")
        return None
# MAIN FUNCTION
def main(vocab_file: str = None, base_dir: str = None, output_dir: str = None, 
         source_file: str = None, verbose: bool = False, use_config_py: bool = True):
    """Main execution function."""
    # Setup logging verbosity
    if verbose:
        logger.setLevel(logging.DEBUG)
        for handler in logger.handlers:
            handler.setLevel(logging.DEBUG)
    try:
        from datetime import datetime
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        if source_file:
            logger.info(f"Running in single-file analysis mode: {source_file}")
            return analyze_single_file(source_file), None
        config = PipelineConfig(
            vocab_file=vocab_file or "vocab.json",
            base_dir=base_dir or "data/contracts",
            output_dir=output_dir or f"ml_output_{timestamp}"
        )
        if not config.validate():
            logger.error(" Configuration validation failed!")
            logger.error(f"Looking for vocab at: {config.VOCAB_FILE}")
            logger.error(f"Looking for contracts at: {config.BASE_DIR}")
            return None, None
        config.create_output_dir()
        config.print_config()
        print("\n" + "="*80)
        print(" INTEGRATED VULNERABILITY TOKENIZER")
        print("Features:")
        print("   Multiprocessing timeout (no nested functions!)")
        print("   Comprehensive resource cleanup")
        print("   Pre-compiled regex patterns")
        print("   Tracks compilation failures separately")
        print("   Tracks timeout files separately")
        print("   Saves categorized error reports")
        print("   Production-ready - NO MORE CRASHES")
        print("="*80 + "\n")
        analyzer = IntegratedVulnerabilityTokenizer(config)
        df_processed, dataloaders = analyzer.process_dataset()
        if df_processed.empty:
            logger.error(" No data was processed successfully!")
            return None, None
        print("\n" + "="*80)
        print(" PROCESSING COMPLETED SUCCESSFULLY")
        print("="*80)
        print(f"Output directory: {config.OUTPUT_DIR.absolute()}")
        print(f"Total samples: {len(df_processed)}")
        if dataloaders:
            train_loader, val_loader, test_loader = dataloaders
            print(f"\nDataloader Information:")
            print(f"  - Training batches: {len(train_loader)}")
            print(f"  - Validation batches: {len(val_loader)}")
            print(f"  - Test batches: {len(test_loader)}")
        print("\n Generated Files:")
        print(f"  1. integrated_dataset_SLICED.csv (raw data)")
        print(f"  2. integrated_dataset_SLICED_preprocessed.csv (preprocessed)")
        print(f"  3. compile_failed.txt (compilation errors)")
        print(f"  4. timeout_files.txt (timeout files)")
        print(f"  5. analysis_errors.txt (analysis failures)")
        print(f"  6. tokenization_errors.txt (tokenization failures)")
        print(f"  7. all_failed_files.txt (all failures combined)")
        print(f"  8. Ready for model training! ")
        print("="*80 + "\n")
        #  Print final statistics
        if hasattr(pipeline, 'print_final_statistics'):
            pipeline.print_final_statistics()
        return df_processed, dataloaders
    except KeyboardInterrupt:
        logger.warning("\n Warning: Processing interrupted by user (Ctrl+C)")
        logger.info("Partial results may have been saved")
        return None, None
    except FileNotFoundError as e:
        logger.error(f" File or directory not found: {e}")
        return None, None
    except PermissionError as e:
        logger.error(f" Permission denied: {e}")
        return None, None
    except json.JSONDecodeError as e:
        logger.error(f" Invalid JSON in vocab file: {e}")
        return None, None
    except OSError as e:
        logger.error(f" System error: {e}")
        return None, None
    except Exception as e:
        logger.error(f" Unexpected error: {e}")
        logger.debug(traceback.format_exc())
        return None, None
    finally:
        logger.debug("Performing final resource cleanup...")
        #  Final cache cleanup
        if 'pipeline' in locals() and hasattr(pipeline, 'tokenizer'):
            if hasattr(pipeline.tokenizer, 'clear_cache'):
                pipeline.tokenizer.clear_cache()
                logger.info(" Final cache cleanup completed")
        cleanup_resources()
def analyze_single_file(file_path: str):
    """Analyze a single Solidity contract file."""
    try:
        # Kiểm tra import trước
        try:
            from secondAnalyzer import (
                extract_contract_info,
                calculate_loc,
                detect_solidity_features,
                detect_duplicates,
                extract_events,
                extract_functional_features,
                extract_ast_features,
                extract_abi_features,
                count_opcodes,
                extract_length_and_entropy,
                count_bytecode,
                flatten_analysis_result
            )
        except ImportError as e:
            logger.error(f" secondAnalyzer module not found: {e}")
            logger.error("Install or check if secondAnalyzer.py exists in current directory")
            return None
        solidity_code = read_file_with_encoding(file_path)
        logger.info(f"Successfully loaded file: {file_path}")
        logger.info(f"File size: {len(solidity_code)} characters")
        analysis_result = {
            "Contract Information": extract_contract_info(solidity_code),
            "Lines of Code": calculate_loc(solidity_code),
            "Solidity Features": detect_solidity_features(solidity_code),
            "Duplicate Lines Count": detect_duplicates(solidity_code),
            "Event Count": extract_events(solidity_code),
            "Functional Features": extract_functional_features(solidity_code),
            "AST Features": extract_ast_features(solidity_code),
            "ABI Features": extract_abi_features(solidity_code),
            "Opcode Count Features": count_opcodes(solidity_code),
            "Bytecode Length and Entropy": extract_length_and_entropy(solidity_code),
            "Bytecode Character Count": count_bytecode(solidity_code)
        };
        flattened_result = flatten_analysis_result(analysis_result)
        renamed_result = rename_output_features(flattened_result)
        print("\n" + "="*80)
        print("ANALYSIS RESULTS")
        print("="*80)
        for feature, value in renamed_result.items():
            print(f'{feature}: {value}')
        print("="*80 + "\n")
        return renamed_result
    except IOError as e:
        logger.error(f"Failed to read file: {e}")
        return None
    except Exception as e:
        logger.error(f"Analysis failed: {e}")
        logger.debug(traceback.format_exc())
        return None
if __name__ == "__main__":
    import multiprocessing
    try:
        multiprocessing.set_start_method('spawn', force=True)
    except RuntimeError:
        pass
    multiprocessing.freeze_support()
    parser = argparse.ArgumentParser(
        description=' Solidity Vulnerability Detection',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='Example usage:\n'
               ' python main.py --vocab vocab.json --base-dir data/contracts --output-dir results\n'
               ' python main.py --source-file contracts/MyContract.sol --verbose\n')
    parser.add_argument('--source-file', type=str, help='Path to a single Solidity source code file')
    parser.add_argument('--vocab', type=str, default='vocab.json', help='Path to vocabulary JSON file')
    parser.add_argument('--base-dir', type=str, default='data/contracts', help='Base directory containing contracts')
    parser.add_argument('--output-dir', type=str, help='Output directory for results')
    parser.add_argument('--verbose', '-v', action='store_true', help='Enable verbose logging')
    parser.add_argument('--config', type=str, help='Path to config.json file')
    parser.add_argument('--no-config-py', action='store_true', help='Disable config.py integration')
    parser.add_argument('--interactive', '-i', action='store_true', help='Interactive configuration setup')
    args = parser.parse_args()
    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)
        logger.setLevel(logging.DEBUG)
        print(" Verbose logging enabled\n")
    from datetime import datetime
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    using_defaults = (
        args.source_file is None and 
        args.vocab == 'vocab.json' and 
        args.base_dir == 'data/contracts'
    )
    if using_defaults:
        print("\n  No arguments provided, attempting auto-detection...")
        print("   To override:")
        print("     • Use CLI: --vocab FILE --base-dir DIR")
        print("     • Or set: export VOCAB_FILE=path/to/vocab.json")
        print("     • Or set: export CONTRACTS_DIR=path/to/contracts\n")
        auto_vocab = PathDetector.find_vocab_file()
        auto_contracts = PathDetector.find_contracts_dir()
        final_vocab = auto_vocab or os.getenv("VOCAB_FILE", "./vocab.json")
        final_contracts = auto_contracts or os.getenv("CONTRACTS_DIR", "./SourceCodes")
        if not auto_vocab:
            print(f"    Vocab not auto-detected, using: {final_vocab}")
        if not auto_contracts:
            print(f"    Contracts not auto-detected, using: {final_contracts}")
        print()
    # Handle interactive setup
    if hasattr(args, 'interactive') and args.interactive:
        if CONFIG_PY_AVAILABLE:
            logger.info(" Starting interactive configuration...")
            try:
                setup_config_interactive()
                logger.info(" Interactive configuration completed")
            except Exception as e:
                logger.error(f" Interactive setup failed: {e}")
        else:
            logger.error(" Interactive mode requires config.py")
            sys.exit(1)
    # Set config file environment variable if provided
    if hasattr(args, 'config') and args.config:
        os.environ['SOLIDITY_VULN_CONFIG_FILE'] = args.config
    # Determine if config.py should be used
    use_config_py = not (hasattr(args, 'no_config_py') and args.no_config_py)
    # Run main pipeline
    if using_defaults:
        df_processed, dataloaders = main(
            vocab_file=final_vocab,
            base_dir=final_contracts,
            output_dir=f"ml_output_{timestamp}",
            source_file=None,
            use_config_py=use_config_py,
            verbose=True
        )
    else:
        df_processed, dataloaders = main(
            vocab_file=args.vocab if args.vocab != 'vocab.json' else None,
            base_dir=args.base_dir if args.base_dir != 'data/contracts' else None,
            output_dir=args.output_dir or f"ml_output_{timestamp}",
            source_file=args.source_file,
            use_config_py=use_config_py,
            verbose=True
        )
    logger.info(" Pipeline execution completed")