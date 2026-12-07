from collections import defaultdict, deque
import os as _os_fixv3
import os
import subprocess
import json
import re
import logging
import argparse
from pathlib import Path
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass
from enum import Enum
from packaging import version
import solcx
from solcx.exceptions import SolcError, SolcInstallationError
from secondAnalyzer import *
# PHUONG AN A (2026-08-18, data review): tang ty le compile thanh cong.
# Do thuc nghiem tren 720 file (measure_compile_fail.py): 4,6% compile that
# bai tong the (rieng GasException 21,7%). Doi chieu pragma version cho
# thay CUNG 1 version vua fail vua thanh cong o cho khac (vd ^0.4.24: 137
# OK, 2 fail) -> KHONG PHAI thieu ho tro version, ma la loi cuc bo tung
# file - dataset nay la cac file .sol DON LE trich tu 1 tap lon hon, nen
# hau het cau lenh `import "X.sol";` tro toi file KHONG TON TAI o day ->
# solc bao loi "File not found" / "Source not found" -> compile that bai
# toan bo file du phan con lai hop le.
# Sua: "vo hieu hoa" (neutralize) cac cau lenh import truoc khi dua cho
# solc, thay tung ky tu (tru '\n') bang khoang trang - GIU NGUYEN do dai
# va SO DONG chinh xac tung byte, de cac AST `src` offset (dang "start:
# length:file") van dung khi doi chieu nguoc lai voi self.source_code GOC
# (chua vo hieu hoa) o UltimateVulnerabilityAnalyzer/noi khac - tranh loi
# lech offset neu xoa hang thay vi de trong.
_IMPORT_STATEMENT_PATTERN = re.compile(r'import\b[\s\S]*?;')
_FIXV3_IMPORT_RE = re.compile(r'(?<![\w$.])import\b[^;]*;')   # FIX_V3: chay tren ban da che chu thich/chuoi
_LEGACY_PLACEHOLDER_RE = re.compile(r'(?<![\w.;])([ \t]?)_([ \t]?)(?=\s*\})')
def fix_legacy_modifier_placeholder(source_code: str) -> str:
    """
    (2026-11-10) Solidity < 0.4.0 cho phep viet `_` KHONG co `;` trong modifier
    (vd `modifier onlyowner { if (msg.sender == owner) _ }`); moi ban solc co
    san (>= 0.4.11) deu bao "Expected ';' but got '}'" -> ca file khong co AST,
    khong sinh anchor nao (do tren Salzano: 142/2180 file, chua 278 dong lo hong,
    phan lon la bo Zeus). Them `;` bang cach THAY 1 khoang trang canh `_` nen do
    dai va so dong giu nguyen (src offset cua AST van khop file goc). Truong hop
    khong co khoang trang nao de thay (`{_}`) thi de nguyen.
    """
    def _fix(m: "re.Match") -> str:
        before, after = m.group(1), m.group(2)
        if after:
            return before + '_;'
        if before:
            return '_;'
        return m.group(0)
    return _LEGACY_PLACEHOLDER_RE.sub(_fix, source_code)
def neutralize_stray_braces(source_code: str) -> str:
    """(2026-11-13, FIX_V3) '}' o cap ngoai cung (do sau ngoac < 0) -> dau cach, giu nguyen do dai/so dong.
    Doan code TIEM cua BCCC (Inject/EthKeeper/...) thuong thieu/thua ngoac -> solc 'Expected pragma, import directive
    or contract' va tu choi CA FILE. Do tren 400 file BCCC: bien dich duoc 74,8% -> 93,0% (cung voi bo pragma mau
    thuan). Bo qua ngoac trong chu thich/chuoi. File khong co ngoac thua tra ve nguyen ven."""
    out = list(source_code)
    depth, i, n, changed = 0, 0, len(source_code), False
    while i < n:
        c = source_code[i]
        if c == '/' and i + 1 < n and source_code[i + 1] == '/':
            j = source_code.find('\n', i); i = n if j < 0 else j; continue
        if c == '/' and i + 1 < n and source_code[i + 1] == '*':
            j = source_code.find('*/', i + 2); i = n if j < 0 else j + 2; continue
        if c in '"\'':
            j = i + 1
            while j < n and source_code[j] != c and source_code[j] != '\n':
                j += 2 if source_code[j] == '\\' else 1
            i = j + 1; continue
        if c == '{':
            depth += 1
        elif c == '}':
            if depth == 0:
                out[i] = ' '; changed = True
            else:
                depth -= 1
        i += 1
    return ''.join(out) if changed else source_code
def neutralize_unresolvable_imports(source_code: str) -> str:
    """Thay noi dung moi cau `import ...;` bang khoang trang cung do dai
    (giu nguyen '\\n') de solc bo qua ma khong lam lech offset/so dong."""
    def _blank(match: "re.Match") -> str:
        return ''.join(ch if ch == '\n' else ' ' for ch in match.group(0))
    if _os_fixv3.environ.get('PIPELINE_FIX_V3', '0') == '1':
        # (2026-11-13, FIX_V3) chi tim `import` NGOAI chu thich/chuoi. Regex cu khop ca chu `import`
        # trong chu thich, vd `pragma solidity ^0.4.0;//please import oraclizeAPI_pre0.4.sol when
        # solidity < 0.4.0` (thu vien Oraclize, ~40 file CGT/Salzano) -> blank tu do toi dau `;` ke
        # tiep = XOA dau dong `contract OraclizeI {` -> solc "Expected pragma, import directive or
        # contract" (hoac mat `payable` -> "Member value not found"). Import that thi blank y nhu cu.
        from secondAnalyzer import _fixv3_mask_comments_strings
        out = list(source_code)
        for m in _FIXV3_IMPORT_RE.finditer(_fixv3_mask_comments_strings(source_code)):
            for k in range(m.start(), m.end()):
                if out[k] != '\n':
                    out[k] = ' '
        return ''.join(out)
    return _IMPORT_STATEMENT_PATTERN.sub(_blank, source_code)
# PHUONG AN A - PHAN 2 (2026-08-18): thuc nghiem tren 720 file (mau trai deu
# 12 lop, script repair_compile_fails.py) cho thay 2 loi compile pho bien
# nhat sau khi loai import ("Only one fallback function is allowed" va
# "Undeclared identifier") deu co dau hieu la 1 HAM BI CHEN THEM vao cuoi
# contract (doi phong cach thut le tai diem noi, thieu/trung khai bao).
# Thu nghiem: 61 file fail (dung dung version-resolution that) -> 16 file
# (26,2%) compile duoc sau khi "lam trong" (blank, GIU NGUYEN do dai/dong -
# cung ky thuat voi neutralize_unresolvable_imports) chinh ham gay loi -
# tap trung o GasException (10/15 = 67%, dung gia thuyet "chen snippet gas-
# exhaustion vao cuoi file"). KHONG doan/them khai bao thieu - chi bo di
# phan gay loi, chap nhan mat 1 ham thay vi mat ca file.
_SOLC_FUNC_KEYWORDS = ("function", "constructor", "modifier", "fallback", "receive")
def _find_enclosing_function_span(lines: List[str], line_no_1idx: int) -> Optional[Tuple[int, int]]:
    """Brace-matching giong _get_function_bounds() trong
    anchor_slicing_integration.py - tim [start,end) (0-idx) cua ham/modifier
    bao quanh dong line_no_1idx. None neu khong xac dinh duoc bien ham ro rang."""
    idx = max(0, min(line_no_1idx - 1, len(lines) - 1))
    start = idx
    while start >= 0:
        s = lines[start].strip().lower()
        if s.startswith("//") or s.startswith("/*"):
            start -= 1
            continue
        if any(s.startswith(k + " ") or s.startswith(k + "(") for k in _SOLC_FUNC_KEYWORDS):
            break
        if s.startswith("contract ") or s.startswith("interface ") or s.startswith("library "):
            return None
        start -= 1
    if start < 0:
        return None
    end = idx
    depth = 0
    started = False
    for i in range(start, len(lines)):
        depth += lines[i].count("{")
        depth -= lines[i].count("}")
        if "{" in lines[i]:
            started = True
        if started and depth == 0:
            end = i
            break
    if not started:
        return None
    return start, end + 1
def _blank_line_span(lines: List[str], span: Tuple[int, int]) -> List[str]:
    """Thay noi dung cac dong trong [start,end) bang khoang trang, giu
    nguyen do dai tung dong va ky tu xuong dong o cuoi (neu co)."""
    start, end = span
    for i in range(start, end):
        has_nl = lines[i].endswith("\n")
        body = lines[i][:-1] if has_nl else lines[i]
        lines[i] = " " * len(body) + ("\n" if has_nl else "")
    return lines
def try_repair_offending_function(source_code: str, version: str, max_rounds: int = 3) -> Optional[str]:
    """Neu solc that bai voi 1 trong 2 loi da xac dinh, blank ham gay loi
    va thu lai (toi da max_rounds lan). Tra ve source da sua NEU cuoi cung
    compile duoc, nguoc lai tra ve None (khong thay doi gi, an toan)."""
    code = source_code
    for _ in range(max_rounds):
        try:
            solcx.set_solc_version(version)
        except Exception:
            pass
        try:
            solcx.compile_source(code, output_values=["abi"])
            return code if code != source_code else None
        except Exception as e:
            err = str(e)
        lines = code.splitlines(keepends=True)
        fixed = False
        if "Only one fallback function is allowed" in err:
            nums = [int(x) for x in re.findall(r"<stdin>:(\d+):\d+:", err)]
            if len(nums) >= 2:
                span = _find_enclosing_function_span(lines, max(nums[:2]))
                if span:
                    lines = _blank_line_span(lines, span)
                    fixed = True
        elif "Undeclared identifier" in err:
            m = re.search(r"<stdin>:(\d+):\d+: Error: Undeclared identifier", err)
            if m:
                span = _find_enclosing_function_span(lines, int(m.group(1)))
                if span:
                    lines = _blank_line_span(lines, span)
                    fixed = True
        elif "Expected pragma, import directive" in err:
            # (2026-11-10) khoi contract bi chen o cuoi file BCCC hay du 1 dau
            # '}' nam rieng 1 dong o ngoai moi contract -> blank dong do.
            m = re.search(r"<stdin>:(\d+):\d+:[^\n]*Expected pragma, import directive", err)
            if m and 0 < int(m.group(1)) <= len(lines) and lines[int(m.group(1)) - 1].strip() == '}':
                lines = _blank_line_span(lines, (int(m.group(1)) - 1, int(m.group(1))))
                fixed = True
        if not fixed:
            return None
        code = "".join(lines)
    try:
        solcx.set_solc_version(version)
        solcx.compile_source(code, output_values=["abi"])
        return code
    except Exception:
        return None
class SolidityASTError(Exception):
    """Base exception for SolidityAST operations"""
    pass
class VersionError(SolidityASTError):
    """Error related to version management"""
    pass
class ParseError(SolidityASTError):
    """Error related to AST parsing"""
    pass
class ErrorSeverity(Enum):
    """Error severity levels"""
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"
@dataclass
class SolidityConfig:
    """Configuration for Solidity AST processing"""
    solidity_file: str
    output_format: str = "hierarchy"  # hierarchy, json, debug
    auto_install_version: bool = True
    force_version: Optional[str] = None
    verbose: bool = False
    graceful_degradation: bool = True  # Enable graceful degradation on errors
class SimpleVersionManager:
    """Simplified version manager using proven approach"""
    def __init__(self, source_code: str, logger: logging.Logger, graceful_degradation: bool = True):
        self.source_code = source_code
        self.logger = logger
        self.default_version = '0.4.24'
        self.graceful_degradation = graceful_degradation 
    def detect_and_setup_version(self, force_version: Optional[str] = None) -> str:
        """Detect and setup appropriate Solidity version"""
        try:
            self.logger.info("Starting version detection and setup...")
            if force_version:
                self.logger.info(f"Using forced version: {force_version}")
                try:
                    installed_versions = [str(v) for v in solcx.get_installed_solc_versions()]
                    if force_version not in installed_versions:
                        self.logger.info(f"Installing forced version {force_version}")
                        solcx.install_solc(force_version)
                    solcx.set_solc_version(force_version)
                    result = solcx.compile_source(
                        self.source_code,
                        output_values=["abi", "bin", "ast", "metadata"]
                    )
                    if result:
                        self.logger.info(f"Successfully compiled with forced version {force_version}")
                        return force_version
                except Exception as e:
                    self.logger.error(f"Forced version {force_version} failed: {e}")
                    # If graceful degradation is enabled, continue to try other methods
                    if not self.graceful_degradation:
                        raise
            # Use the robust compilation function
            try:
                # FIX (2026-08-18, data review): compile_with_correct_solidity_
                # version() LUON tra ve tuple (compiled_or_None, version_str) -
                # `result is not None` do do LUON dung (tuple khong bao gio la
                # None) ke ca khi ban than compile That Bai (compiled=None ben
                # trong) -> nhanh "thanh cong" nay truoc day CHAY SAI khi compile
                # that su that bai, va dong `version_used = self.default_version`
                # bo qua version THAT da duoc _resolve_pragma_version() tinh ra
                # (comment cu tu ghi "if secondAnalyzer returns it" nhung chua
                # lam). Sua: unpack dung tuple, kiem tra compiled (khong phai
                # result) de biet that/gia, tra ve dung version_str that.
                result = compile_with_correct_solidity_version(self.source_code)
                compiled, version_str = result if result is not None else (None, self.default_version)
                if compiled is not None:
                    self.logger.info(f"Successfully compiled with detected version {version_str}")
                    return version_str
                else:
                    self.logger.warning(f"Compilation function reported failure (tried version {version_str})")
                    result = None
            except Exception as e:
                self.logger.error(f"Compilation function error: {e}")
                result = None
            if result is None:
                # Try with default version as last resort
                self.logger.warning("First compilation attempt failed, trying with default version")
                try:
                    installed_versions = [str(v) for v in solcx.get_installed_solc_versions()]
                    if self.default_version not in installed_versions:
                        self.logger.info(f"Installing default version {self.default_version}")
                        solcx.install_solc(self.default_version)
                    solcx.set_solc_version(self.default_version)
                    result = solcx.compile_source(
                        self.source_code,
                        output_values=["abi", "bin", "ast", "metadata"]
                    )
                    if result:
                        self.logger.info(f"Successfully compiled with default version {self.default_version}")
                        return self.default_version
                except Exception as e:
                    self.logger.error(f"Default version compilation also failed: {e}")
                # Try with any available version
                try:
                    installed_versions = solcx.get_installed_solc_versions()
                    self.logger.error(f"Available installed versions: {[str(v) for v in installed_versions]}")
                    if installed_versions:
                        fallback_version = str(installed_versions[0])
                        self.logger.info(f"Trying fallback with available version: {fallback_version}")
                        solcx.set_solc_version(fallback_version)
                        result = solcx.compile_source(
                            self.source_code,
                            output_values=["abi", "bin", "ast", "metadata"]
                        )
                        if result:
                            self.logger.info(f"Successfully compiled with fallback version {fallback_version}")
                            return fallback_version
                        else:
                            self.logger.error("Compilation returned None even with fallback")
                    else:
                        self.logger.error("No Solidity versions installed")
                except Exception as fallback_error:
                    self.logger.error(f"Fallback attempt failed: {fallback_error}")
                #  If graceful degradation is enabled, return default version without raising
                if self.graceful_degradation:
                    self.logger.warning(f"All compilation attempts failed. Using default version {self.default_version} for graceful degradation")
                    return self.default_version
                else:
                    raise VersionError(f"Could not setup any Solidity version. Please check if the Solidity source code is valid.")
            self.logger.info(f"Successfully set Solidity version")
            return self.default_version
        except Exception as e:
            self.logger.error(f"Version setup failed: {e}")
            # If graceful degradation is enabled, return default version
            if self.graceful_degradation:
                self.logger.warning(f"Returning default version {self.default_version} due to graceful degradation")
                return self.default_version
            else:
                raise VersionError(f"Could not setup any Solidity version: {e}")
class SourceExtractor:
    """Handles source code extraction and formatting with better error handling"""
    def __init__(self, source_code: str, logger: logging.Logger):
        self.source_code = source_code
        self.logger = logger
    def extract_node_content(self, node: Dict[str, Any]) -> str:
        """Extract the complete source content of a node using source mapping"""
        # Handle both old and new AST formats
        src = node.get("src", "")
        if not src and "attributes" in node:
            src = node["attributes"].get("src", "")
        if not src:
            return "No source mapping available"
        try:
            parts = src.split(":")
            if len(parts) >= 2:
                start, length = int(parts[0]), int(parts[1])
                # Add bounds checking
                if start >= 0 and length >= 0 and start + length <= len(self.source_code):
                    content = self.source_code[start:start + length].strip()
                    return content if content else "Empty content"
                else:
                    self.logger.warning(f"Invalid source mapping - out of bounds: start={start}, length={length}, source_len={len(self.source_code)}")
                    return "Invalid source mapping - out of bounds"
            else:
                return "Invalid source mapping format"
        except (ValueError, IndexError) as e:
            self.logger.warning(f"Source extraction failed: {e}")
            return f"Source extraction failed: {e}"
    def clean_and_format_code(self, node: Dict[str, Any], node_type: Optional[str] = None) -> str:
        """Clean and format the extracted code to maintain Solidity formatting"""
        try:
            code = self.extract_node_content(node)
            if not code or any(phrase in code.lower() for phrase in ["source mapping", "extraction failed", "empty content"]):
                return code
            lines = code.split('\n')
            formatted_lines = self._remove_common_indentation(lines)
            # Apply specific formatting based on node type
            if node_type == "ContractDefinition":
                return self._format_contract_body(formatted_lines)
            elif node_type == "InterfaceDefinition":
                return self._format_interface(formatted_lines, node)
            else:
                return self._format_function_or_modifier(formatted_lines)
        except Exception as e:
            self.logger.error(f"Error formatting code for node type {node_type}: {e}")
            return "Error formatting code"
    def _remove_common_indentation(self, lines: List[str]) -> List[str]:
        """Remove common leading whitespace from all lines"""
        try:
            # Find minimum indentation
            min_indent = float('inf')
            for line in lines:
                if line.strip():
                    indent = len(line) - len(line.lstrip())
                    min_indent = min(min_indent, indent)
            if min_indent == float('inf'):
                min_indent = 0
            # Remove common leading whitespace
            formatted_lines = []
            for line in lines:
                if line.strip():
                    formatted_line = line[min_indent:] if len(line) >= min_indent else line
                    formatted_lines.append(formatted_line.rstrip())
                else:
                    formatted_lines.append("")
            # Remove trailing empty lines
            while formatted_lines and formatted_lines[-1] == "":
                formatted_lines.pop()
            return formatted_lines
        except Exception as e:
            self.logger.error(f"Error removing indentation: {e}")
            return lines
    def _format_contract_body(self, lines: List[str]) -> str:
        """Format contract body by excluding declaration and braces"""
        try:
            body_lines = []
            brace_count = 0
            in_body = False
            for line in lines:
                if not in_body and '{' in line:
                    brace_count += line.count('{')
                    in_body = True
                    continue
                if in_body:
                    brace_count += line.count('{') - line.count('}')
                    if brace_count > 0:
                        body_lines.append(line)
                    elif brace_count == 0 and '}' in line:
                        break
            return '\n'.join(body_lines) if body_lines else ""
        except Exception as e:
            self.logger.error(f"Error formatting contract body: {e}")
            return '\n'.join(lines)
    def _format_interface(self, lines: List[str], node: Dict[str, Any]) -> str:
        """Format interface with [:name] syntax"""
        try:
            name = self._get_node_name(node)
            if lines:
                first_line = lines[0]
                first_line = re.sub(r'^interface\s+\w+', f'interface [:{name}]', first_line)
                lines[0] = first_line
            return '\n'.join(lines)
        except Exception as e:
            self.logger.error(f"Error formatting interface: {e}")
            return '\n'.join(lines)
    def _format_function_or_modifier(self, lines: List[str]) -> str:
        """Format function or modifier content"""
        return '\n'.join(lines)
    def extract_function_body(self, content: str) -> List[str]:
        """Extract only the body content inside braces"""
        try:
            body_lines = []
            brace_count = 0
            in_body = False
            for line in content.split('\n'):
                if not in_body and '{' in line:
                    brace_count += line.count('{')
                    in_body = True
                    continue
                if in_body:
                    brace_count += line.count('{') - line.count('}')
                    if brace_count > 0:
                        body_lines.append(line)
                    elif brace_count == 0 and '}' in line:
                        break
            return body_lines
        except Exception as e:
            self.logger.error(f"Error extracting function body: {e}")
            return []
    def _get_node_name(self, node: Dict[str, Any]) -> str:
        """Extract node name from different AST formats"""
        try:
            if "attributes" in node:
                attrs = node["attributes"]
                if attrs.get("kind") == "constructor":
                    return "<constructor>"
                return attrs.get("name", "<unknown>")
            if node.get("kind") == "constructor":
                return "<constructor>"
            return node.get("name", "<unknown>")
        except Exception:
            return "<unknown>"
class ASTNodeProcessor:
    """Processes AST nodes and extracts metadata with better error handling"""
    @staticmethod
    def get_node_name(node: Dict[str, Any]) -> str:
        """Extract node name from different AST formats"""
        try:
            if "attributes" in node:
                attrs = node["attributes"]
                if attrs.get("kind") == "constructor":
                    return "<constructor>"
                return attrs.get("name", "<unknown>")
            # Handle new AST format
            if node.get("kind") == "constructor":
                return "<constructor>"
            return node.get("name", "<unknown>")
        except Exception:
            return "<unknown>"
    @staticmethod
    def get_parameters(node: Dict[str, Any]) -> str:
        """Extract function or constructor parameters from node"""
        try:
            params = []
            if "children" in node:
                for child in node["children"]:
                    if child.get("name") == "ParameterList":
                        for param_child in child.get("children", []):
                            if param_child.get("name") == "VariableDeclaration":
                                param_attrs = param_child.get("attributes", {})
                                param_name = param_attrs.get("name", "")
                                param_type = param_attrs.get("type", "unknown")
                                params.append(f"{param_type} {param_name}" if param_name else param_type)
            # Handle new AST format
            elif "parameters" in node and node["parameters"] and "parameters" in node["parameters"]:
                for param in node["parameters"]["parameters"]:
                    param_type = param.get("typeName", {}).get("name", "unknown")
                    param_name = param.get("name", "")
                    params.append(f"{param_type} {param_name}" if param_name else param_type)
            return ", ".join(params)
        except Exception:
            return ""
    @staticmethod
    def get_visibility(node: Dict[str, Any]) -> str:
        """Extract visibility of function or constructor"""
        try:
            if "attributes" in node:
                visibility = node["attributes"].get("visibility", "")
            else:
                # Handle new AST format
                visibility = node.get("visibility", "")
            return visibility.lower() if visibility else ""
        except Exception:
            return ""
    @staticmethod
    def get_modifiers(node: Dict[str, Any]) -> str:
        """Extract modifiers applied to a function or constructor"""
        try:
            modifiers = []
            if "attributes" in node:
                attrs = node["attributes"]
                if attrs.get("payable", False):
                    modifiers.append("payable")
                # Look for modifiers in children
                if "children" in node:
                    for child in node["children"]:
                        if child.get("name") == "ModifierInvocation":
                            mod_name = child.get("attributes", {}).get("name", "")
                            if mod_name:
                                modifiers.append(mod_name)
            else:
                if "modifiers" in node and node["modifiers"]:
                    for mod in node["modifiers"]:
                        if "modifierName" in mod and "name" in mod["modifierName"]:
                            modifiers.append(mod["modifierName"]["name"])
                if node.get("payable", False):
                    modifiers.append("payable")
            return " ".join(modifiers)
        except Exception:
            return ""
    @staticmethod
    def get_return_parameters(node: Dict[str, Any]) -> str:
        """Extract return parameters for functions"""
        try:
            return_params = []
            if "children" in node:
                for child in node["children"]:
                    if child.get("name") == "ParameterList" and child != node["children"][0]:  # Not the first parameter list
                        for param_child in child.get("children", []):
                            if param_child.get("name") == "VariableDeclaration":
                                param_attrs = param_child.get("attributes", {})
                                param_name = param_attrs.get("name", "")
                                param_type = param_attrs.get("type", "unknown")
                                if param_name:
                                    return_params.append(f"{param_type} {param_name}")
                                else:
                                    return_params.append(param_type)
            elif "returnParameters" in node and node["returnParameters"] and "parameters" in node["returnParameters"]:
                for param in node["returnParameters"]["parameters"]:
                    param_type = param.get("typeName", {}).get("name", "unknown")
                    param_name = param.get("name", "")
                    if param_name:
                        return_params.append(f"{param_type} {param_name}")
                    else:
                        return_params.append(param_type)
            return " returns (" + ", ".join(return_params) + ")" if return_params else ""
        except Exception:
            return ""
    @staticmethod
    def get_inheritance(node: Dict[str, Any]) -> str:
        """Extract inheritance for contracts"""
        try:
            inheritance = []

            if "children" in node:
                for child in node["children"]:
                    if child.get("name") == "InheritanceSpecifier":
                        base_name = child.get("attributes", {}).get("name", "")
                        if base_name:
                            inheritance.append(base_name)
            # Handle new AST format
            elif node.get("nodeType") == "ContractDefinition" and "baseContracts" in node:
                for base in node["baseContracts"]:
                    if "baseName" in base and "name" in base["baseName"]:
                        inheritance.append(base["baseName"]["name"])
            return ", ".join(inheritance) if inheritance else ""
        except Exception:
            return ""
    @staticmethod
    def is_node_within_contract(node: Dict[str, Any], contract: Dict[str, Any]) -> bool:
        """Check if a node is within a specific contract"""
        try:
            node_src = node.get("src", "")
            if not node_src and "attributes" in node:
                node_src = node["attributes"].get("src", "")
            contract_src = contract.get("src", "")
            if not contract_src and "attributes" in contract:
                contract_src = contract["attributes"].get("src", "")
            if not node_src or not contract_src:
                return False
            node_start = int(node_src.split(":")[0])
            contract_start = int(contract_src.split(":")[0])
            contract_length = int(contract_src.split(":")[1])
            contract_end = contract_start + contract_length
            return contract_start <= node_start <= contract_end
        except (ValueError, IndexError, Exception):
            return False
class SolidityAST:
    """
    Generates and parses multi-level AST from a Solidity file.
    Provides access to contracts, functions, modifiers, events, and interfaces.
    """
    def __init__(self, config: SolidityConfig):
        self.config = config
        self.solidity_file = Path(config.solidity_file)
        # Setup logging
        log_level = logging.DEBUG if config.verbose else logging.INFO
        logging.basicConfig(
            level=log_level,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        self.logger = logging.getLogger(__name__)
        # Initialize components
        self.ast_data = None
        self.contracts = []
        self.functions = []
        self.modifiers = []
        self.events = []
        self.interfaces = []
        self.compiled_source = None
        self.compilation_failed = False
        # Load source code
        self.source_code = self._load_source_code()
        # Initialize helper classes with graceful degradation flag
        self.version_manager = SimpleVersionManager(
            self.source_code, 
            self.logger, 
            graceful_degradation=config.graceful_degradation
        )
        self.source_extractor = SourceExtractor(self.source_code, self.logger)
        # Process the file
        self._process_file()
        self.ast_json = self.ast_data
    def _load_source_code(self) -> str:
        """Load and validate source code from file"""
        if not self.solidity_file.exists():
            raise SolidityASTError(f"Solidity file not found: {self.solidity_file}")
        try:
            with open(self.solidity_file, 'r', encoding='utf-8') as f:
                source_code = f.read()
            self.logger.info(f"Loaded source code from {self.solidity_file}")
            # PHUONG AN A: file .sol trong dataset nay la file DON LE (khong
            # co project/node_modules kem theo), nen hau het `import "X.sol"`
            # chac chan KHONG resolve duoc voi solc -> lam compile that bai
            # toan bo du phan con lai hop le. Vo hieu hoa (blank, giu nguyen
            # do dai/so dong - xem neutralize_unresolvable_imports() dau
            # file) truoc khi dua cho solc.
            source_code = neutralize_unresolvable_imports(source_code)
            # (2026-11-10) tuong tu cho dong pragma mau thuan voi pragma dau
            # file (khoi contract bi chen o cuoi file BCCC) - xem secondAnalyzer.
            source_code = neutralize_conflicting_pragmas(source_code)
            # (2026-11-10) `_` khong co `;` trong modifier (cu phap < 0.4.0)
            source_code = fix_legacy_modifier_placeholder(source_code)
            if _os_fixv3.environ.get('PIPELINE_FIX_V3', '0') == '1':
                source_code = neutralize_stray_braces(source_code)   # (2026-11-13) xem neutralize_stray_braces()
            return source_code
        except IOError as e:
            raise SolidityASTError(f"Error reading file {self.solidity_file}: {e}")
    def _process_file(self):
        """Process the Solidity file through the complete pipeline with graceful degradation"""
        try:
            # Setup appropriate version and compile
            version_used = self.version_manager.detect_and_setup_version(self.config.force_version)
            self.version_used = version_used  # de _generate_ast_with_robust_compilation() dung lai cho repair fallback
            self.logger.info(f"Using Solidity version: {version_used}")
            # Generate AST using robust compilation
            self._generate_ast_with_robust_compilation()
            # Extract nodes (only if AST was generated successfully)
            if self.ast_data is not None:
                self._extract_all_nodes()
                self.logger.info("Successfully processed Solidity file")
            else:
                self.logger.warning("AST data is None, skipping node extraction")
        except Exception as e:
            self.logger.error(f"Failed to process file: {e}")
            # NEW: If graceful degradation is enabled, don't raise exception
            if self.config.graceful_degradation:
                self.logger.warning("Continuing with graceful degradation - some features may not be available")
                self.compilation_failed = True
                # Initialize empty structures
                self.ast_data = None
                self.contracts = []
                self.functions = []
                self.modifiers = []
                self.events = []
                self.interfaces = []
                self.compiled_source = None
            else:
                raise SolidityASTError(f"Failed to process file: {e}")
    def _generate_ast_with_robust_compilation(self):
        """Generate AST using the robust compilation function with graceful degradation"""
        try:
            self.logger.debug("Compiling source code with robust compilation...")
            # Use the proven compilation approach
            try:
                compiled_source = compile_with_correct_solidity_version(self.source_code)
                # FIX: compile_with_correct_solidity_version() LUON tra ve
                # tuple (compiled_dict|None, version_str) theo signature cua
                # no (secondAnalyzer.py). Truoc day code chi check
                # `compiled_source is None`, nhung compiled_source la tuple
                # nen khong bao gio None -> fallback "direct compilation"
                # ben duoi khong bao gio duoc kich hoat khi compile that su
                # that bai. Phai unwrap tuple truoc roi moi check None.
                if isinstance(compiled_source, tuple):
                    compiled_source = compiled_source[0]
                if compiled_source is None:
                    self.logger.error("Robust compilation returned None")
                    compiled_source = None
            except Exception as e:
                self.logger.error(f"Compilation error in AST generation: {e}")
                compiled_source = None
            if compiled_source is None:
                # Try alternative approach - direct compilation
                self.logger.info("Attempting direct compilation as fallback...")
                try:
                    # Simple direct compilation attempt
                    compiled_source = solcx.compile_source(
                        self.source_code,
                        output_values=["abi", "bin", "ast", "metadata"]
                    )
                    if compiled_source:
                        self.logger.info("Direct compilation succeeded")
                    else:
                        self.logger.error("Direct compilation returned None")
                        compiled_source = None
                except Exception as direct_error:
                    self.logger.error(f"Direct compilation failed: {direct_error}")
                    compiled_source = None
            # PHUONG AN A - PHAN 2: truoc khi bo cuoc hoan toan, thu blank
            # ham gay loi (xem try_repair_offending_function() dau file) -
            # do thuc nghiem: phuc hoi ~26% cac truong hop fail con lai o
            # day, tap trung GasException. An toan: chi doi self.source_code
            # NEU thanh cong, nguoc lai khong lam gi (compiled_source van
            # None nhu cu, roi xuong graceful degradation binh thuong).
            if compiled_source is None:
                repair_version = getattr(self, "version_used", None) or "0.4.24"
                repaired = try_repair_offending_function(self.source_code, repair_version)
                if repaired is not None:
                    self.logger.warning("Repaired source by blanking offending function - retrying compile")
                    self.source_code = repaired  # giu do dai/dong nguyen ven - xem docstring blank helper
                    try:
                        compiled_source = solcx.compile_source(
                            self.source_code,
                            output_values=["abi", "bin", "ast", "metadata"]
                        )
                        if compiled_source:
                            self.logger.info("Compilation succeeded after repair")
                            self.compilation_repaired = True
                        else:
                            compiled_source = None
                    except Exception as repair_compile_error:
                        self.logger.error(f"Compile after repair still failed: {repair_compile_error}")
                        compiled_source = None
            # NEW: Handle case where compilation failed but graceful degradation is enabled
            if compiled_source is None:
                if self.config.graceful_degradation:
                    self.logger.warning("All compilation methods failed. Continuing with empty AST due to graceful degradation")
                    self.compilation_failed = True
                    self.compiled_source = None
                    self.ast_data = None
                    return  # Return without raising exception
                else:
                    raise ParseError(f"All compilation methods failed")
            self.compiled_source = compiled_source
            # Get the first contract
            if not compiled_source:
                if self.config.graceful_degradation:
                    self.logger.warning("No contracts found in compiled source. Continuing with empty AST")
                    self.compilation_failed = True
                    self.ast_data = None
                    return
                else:
                    raise ParseError("No contracts found in compiled source")
            # Handle both tuple and dict return types from compile_source
            if isinstance(compiled_source, tuple):
                # solcx returns (compiled_sol, interface) tuple in some versions
                self.logger.info("Detected tuple return from compile_source")
                if len(compiled_source) >= 1:
                    actual_compiled = compiled_source[0]
                else:
                    raise ParseError("Tuple from compile_source is empty")
            else:
                actual_compiled = compiled_source
            if not isinstance(actual_compiled, dict):
                raise ParseError(f"Unexpected compiled_source type: {type(actual_compiled)}")
            contract_names = list(actual_compiled.keys())
            self.logger.info(f"Found contracts: {contract_names}")
            contract_name = contract_names[0]
            contract_data = actual_compiled[contract_name]
            self.logger.debug(f"Contract data keys: {list(contract_data.keys())}")
            # Extract AST with validation
            if 'ast' in contract_data and contract_data['ast']:
                self.ast_data = contract_data['ast']
                self.logger.info("Successfully generated AST using robust compilation")
                self.logger.debug(f"AST root keys: {list(self.ast_data.keys()) if isinstance(self.ast_data, dict) else 'AST is not a dict'}")
            else:
                self.logger.error(f"Available keys in contract_data: {list(contract_data.keys())}")
                if 'ast' in contract_data:
                    self.logger.error(f"AST key exists but value is: {type(contract_data['ast'])}")
                # NEW: Handle missing AST with graceful degradation
                if self.config.graceful_degradation:
                    self.logger.warning("No AST data found. Continuing with empty AST due to graceful degradation")
                    self.compilation_failed = True
                    self.ast_data = None
                else:
                    raise ParseError("No AST data found in compiled source")
        except Exception as e:
            self.logger.error(f"Failed to generate AST: {e}")
            self.logger.error(f"Source code preview: {self.source_code[:500]}...")
            import traceback
            self.logger.error(f"Full traceback: {traceback.format_exc()}")
            # NEW: Handle AST generation failure with graceful degradation
            if self.config.graceful_degradation:
                self.logger.warning("AST generation failed. Continuing with empty AST due to graceful degradation")
                self.compilation_failed = True
                self.ast_data = None
                self.compiled_source = None
            else:
                raise ParseError(f"AST generation failed: {e}")
    def _extract_all_nodes(self):
        """Traverse the AST to find all node types with better error handling for both old and new formats"""
        def traverse(node, parent_type=None):
            try:
                if isinstance(node, dict):
                    # Handle both old and new AST formats
                    node_type = node.get("nodeType", "")
                    if not node_type:
                        node_type = node.get("name", "")
                    # Check attributes
                    attributes = node.get("attributes", {})
                    # Contract detection 
                    if node_type == "ContractDefinition" or (node_type == "ContractStatement" and attributes.get("type") == "ContractDefinition"):
                        contract_kind = attributes.get("contractKind", node.get("contractKind", "contract"))
                        if contract_kind == "interface":
                            self.interfaces.append(node)
                        else:
                            self.contracts.append(node)
                    # Function detection
                    elif node_type == "FunctionDefinition" or (node_type == "Function" and attributes.get("type") == "FunctionDefinition"):
                        if attributes.get("name") or node.get("name") or attributes.get("kind") == "constructor" or node.get("kind") == "constructor":
                            self.functions.append(node)
                    # Modifier detection
                    elif node_type == "ModifierDefinition" or (node_type == "Modifier" and attributes.get("type") == "ModifierDefinition"):
                        self.modifiers.append(node)
                    # Event detection
                    elif node_type == "EventDefinition" or (node_type == "Event" and attributes.get("type") == "EventDefinition"):
                        self.events.append(node)
                    # Recursively traverse child nodes
                    # format uses various keys, old format uses "children"
                    # FIX (2026-08-14): "children" KHONG duoc loai tru o vong
                    # lap chung ben duoi, nen node co key "children" (AST cu,
                    # solc 0.4.x) bi duyet 2 LAN: 1 lan qua vong lap chung
                    # (value = list children, roi de quy vao nhanh isinstance
                    # list ben duoi), 1 lan nua qua khoi rieng
                    # "Handle old format children" phia sau. Vi tinh chat
                    # de quy, moi tang long nhau nhan doi so lan goi traverse()
                    # -> blow-up theo ham mu voi do sau AST (da do doc lap:
                    # depth=10 -> ~4,2 trieu lan goi thay vi ~4.094, gap
                    # >1000 lan). Day la nguyen nhan chinh khien 1 so file
                    # (dac biet solc 0.4.x dung AST format cu) ngop CPU
                    # nhieu phut du code khong he dai/phuc tap ve so dong.
                    # Sua: loai tru them "children" khoi vong lap chung, de
                    # no CHI duoc xu ly 1 lan duy nhat o khoi rieng ben duoi
                    # (dung y dinh cua comment goc).
                    for key, value in node.items():
                        if key not in ["src", "id", "attributes", "children"]:
                            traverse(value, node_type)
                    # Handle old format children specifically
                    if "children" in node:
                        for child in node["children"]:
                            traverse(child, node_type)
                elif isinstance(node, list):
                    for item in node:
                        traverse(item, parent_type)
            except Exception as e:
                self.logger.warning(f"Error traversing node: {e}")
        try:
            if self.ast_data is not None:
                self.logger.debug("Starting AST traversal...")
                traverse(self.ast_data)
            self.logger.info(f"Extracted: {len(self.contracts)} contracts, "
                            f"{len(self.functions)} functions, "
                            f"{len(self.modifiers)} modifiers, "
                            f"{len(self.events)} events, "
                            f"{len(self.interfaces)} interfaces")
        except Exception as e:
            self.logger.error(f"Error during node extraction: {e}")
            #  Don't raise if graceful degradation is enabled
            if not self.config.graceful_degradation:
                raise
    def print_hierarchy(self):
        """Print the AST hierarchy in a user-friendly format"""
        try:
            # Check if compilation failed
            if self.compilation_failed:
                print("=" * 80)
                print("WARNING: Compilation failed - AST hierarchy not available")
                print("=" * 80)
                print("\nSome analysis features may still be available using regex-based extraction.")
                print("Check the logs for more details about the compilation failure.")
                return
            print("=" * 80)
            print("SOLIDITY AST HIERARCHY")
            print("=" * 80)
            # Print interfaces
            if self.interfaces:
                print("\nINTERFACES:")
                print("-" * 80)
                for interface in self.interfaces:
                    self._print_interface(interface)
            # Print contracts
            if self.contracts:
                print("\nCONTRACTS:")
                print("-" * 80)
                for contract in self.contracts:
                    self._print_contract(contract)
            if not self.contracts and not self.interfaces:
                print("\nNo contracts or interfaces found in the AST")
        except Exception as e:
            self.logger.error(f"Error in print_hierarchy: {e}")
            if not self.config.graceful_degradation:
                raise
    def _print_interface(self, interface: Dict[str, Any]):
        """Print a single interface"""
        try:
            name = ASTNodeProcessor.get_node_name(interface)
            if name == "<unknown>":
                return
            content = self.source_extractor.clean_and_format_code(interface, "InterfaceDefinition")
            print(f"\ninterface [:{name}] {{")
            # Print functions within this interface
            for function in self.functions:
                if ASTNodeProcessor.is_node_within_contract(function, interface):
                    self._print_function(function, indent_level=1)
            print("}")
            print()
        except Exception as e:
            self.logger.error(f"Error in _print_interface: {e}")
    def _print_contract(self, contract: Dict[str, Any]):
        """Print a single contract"""
        try:
            name = ASTNodeProcessor.get_node_name(contract)
            if name == "<unknown>":
                return
            inheritance = ASTNodeProcessor.get_inheritance(contract)
            inheritance_str = f" is {inheritance}" if inheritance else ""
            print(f"\ncontract [:{name}]{inheritance_str} {{")
            # Print modifiers
            for modifier in self.modifiers:
                if ASTNodeProcessor.is_node_within_contract(modifier, contract):
                    self._print_modifier(modifier, indent_level=1)
            # Print functions
            for function in self.functions:
                if ASTNodeProcessor.is_node_within_contract(function, contract):
                    # Only print implemented functions
                    try:
                        if "attributes" in function:
                            implemented = function["attributes"].get("implemented", True)
                        else:
                            implemented = function.get("implemented", True)
                        if implemented:
                            self._print_function(function, indent_level=1)
                    except Exception as e:
                        self.logger.error(f"Error printing function: {e}")
            print("}")
            print()
        except Exception as e:
            self.logger.error(f"Error in _print_contract: {e}")
    def _print_modifier(self, modifier: Dict[str, Any], indent_level: int = 0):
        """Print a single modifier"""
        try:
            name = ASTNodeProcessor.get_node_name(modifier)
            if name == "<unknown>":
                return
            content = self.source_extractor.clean_and_format_code(modifier)
            body_lines = self.source_extractor.extract_function_body(content)
            indent = "    " * indent_level
            mod_header = f"{indent}modifier [:{name}] {{"
            print(mod_header)
            if body_lines:
                body_content = self._indent_content('\n'.join(body_lines), indent_level + 1)
                print(body_content)
            print(f"{indent}}}")
        except Exception as e:
            self.logger.error(f"Error in _print_modifier: {e}")
    def _print_function(self, function: Dict[str, Any], indent_level: int = 0):
        """Print a single function"""
        try:
            name = ASTNodeProcessor.get_node_name(function)
            if name == "<unknown>":
                return
            params = ASTNodeProcessor.get_parameters(function)
            visibility = ASTNodeProcessor.get_visibility(function)
            modifiers = ASTNodeProcessor.get_modifiers(function)
            return_params = ASTNodeProcessor.get_return_parameters(function)
            content = self.source_extractor.clean_and_format_code(function)
            body_lines = self.source_extractor.extract_function_body(content)
            indent = "    " * indent_level
            if name == "<constructor>":
                inheritance = ASTNodeProcessor.get_inheritance(function)
                func_header = f"{indent}constructor({params})"
                if inheritance:
                    func_header += f" {inheritance}"
                if visibility:
                    func_header += f" {visibility}"
                if modifiers:
                    func_header += f" {modifiers}"
            else:
                func_header = f"{indent}function [:{name}]({params})"
                if modifiers:
                    func_header += f" {modifiers}"
                if visibility:
                    func_header += f" {visibility}"
                func_header += return_params
            func_header += " {"
            print(func_header)
            if body_lines:
                body_content = self._indent_content('\n'.join(body_lines), indent_level + 1)
                print(body_content)
            print(f"{indent}}}")
        except Exception as e:
            self.logger.error(f"Error in _print_function: {e}")
    def _is_valid_content(self, content: str) -> bool:
        """Check if content is valid and should be printed"""
        try:
            return (content and 
                    content != "No source mapping available" and 
                    content != "Empty content" and
                    "extraction failed" not in content.lower())
        except Exception:
            return False
    def _indent_content(self, content: str, indent_level: int) -> str:
        """Add indentation to content"""
        try:
            indent = "    " * indent_level
            lines = content.split('\n')
            return '\n'.join(f"{indent}{line}" if line.strip() else line for line in lines)
        except Exception as e:
            self.logger.error(f"Error indenting content: {e}")
            return content
    # Getter methods for compatibility with vulnerability analyzer
    def get_functions(self):
        """Return list of all functions"""
        return self.functions if self.functions else []
    def get_contracts(self):
        """Return list of all contracts"""
        return self.contracts if self.contracts else []
    def get_modifiers(self):
        """Return list of all modifiers"""
        return self.modifiers if self.modifiers else []
    def get_events(self):
        """Return list of all events"""
        return self.events if self.events else []
    def get_interfaces(self):
        """Return list of all interfaces"""
        return self.interfaces if self.interfaces else []
    def debug_ast_structure(self):
        """Print detailed AST structure for debugging"""
        print("=== AST DEBUG INFO ===")
        try:
            # NEW: Check if compilation failed
            if self.compilation_failed:
                print("Compilation failed - no AST data available")
                print(f"Source code length: {len(self.source_code)} characters")
                print("=" * 80)
                return
            if self.ast_data:
                print(f"Root AST keys: {list(self.ast_data.keys())}")
                print(f"Root AST name: {self.ast_data.get('name', 'No name')}")
                print(f"Root AST type: {self.ast_data.get('nodeType', self.ast_data.get('name', 'Unknown'))}")
                # Check if it's old format
                if "children" in self.ast_data:
                    print(f"Old AST format detected - children count: {len(self.ast_data['children'])}")
                    if self.ast_data["children"]:
                        first_child = self.ast_data["children"][0]
                        print(f"First child keys: {list(first_child.keys())}")
                        print(f"First child name: {first_child.get('name', 'No name')}")
                        if "attributes" in first_child:
                            print(f"First child attributes: {list(first_child['attributes'].keys())}")
                if self.contracts:
                    print(f"\nFirst contract keys: {list(self.contracts[0].keys())}")
                    print(f"First contract src: {self.contracts[0].get('src', 'No src')}")
                    if "attributes" in self.contracts[0]:
                        print(f"First contract attributes: {list(self.contracts[0]['attributes'].keys())}")
                if self.functions:
                    print(f"\nFirst function keys: {list(self.functions[0].keys())}")
                    print(f"First function src: {self.functions[0].get('src', 'No src')}")
                    if "attributes" in self.functions[0]:
                        print(f"First function attributes: {list(self.functions[0]['attributes'].keys())}")
                if self.interfaces:
                    print(f"\nFirst interface keys: {list(self.interfaces[0].keys())}")
                    print(f"First interface src: {self.interfaces[0].get('src', 'No src')}")
                print(f"\nNode counts:")
                print(f"  Contracts: {len(self.contracts)}")
                print(f"  Functions: {len(self.functions)}")
                print(f"  Modifiers: {len(self.modifiers)}")
                print(f"  Events: {len(self.events)}")
                print(f"  Interfaces: {len(self.interfaces)}")
            else:
                print("No AST data available")
            if self.compiled_source:
                print(f"\nCompiled source keys: {list(self.compiled_source.keys())}")
                first_contract = list(self.compiled_source.keys())[0]
                print(f"First contract data keys: {list(self.compiled_source[first_contract].keys())}")
            else:
                print("\nNo compiled source available")
        except Exception as e:
            print(f"Error in debug: {e}")
        print("=== END DEBUG ===\n")
if __name__ == "__main__":
    solidity_file_path = "/home/deployer/Desktop/projectAI/buildVocab/copy/CallToUnknown - Copy/f7d64987d5f470972c6b1d5a1bf877fca023e11eca8149cc813e5728e4d822b9.sol"
    try:
        # Create a SolidityConfig object with graceful degradation enabled
        config = SolidityConfig(
            solidity_file=solidity_file_path,
            verbose=True,  # Enable debug logging for troubleshooting
            graceful_degradation=True  # Enable graceful degradation
        )
        ast = SolidityAST(config)
        ast.debug_ast_structure()
        ast.print_hierarchy()
        # Even if compilation failed, we can still use regex-based analysis from secondAnalyzer
        if ast.compilation_failed:
            print("\n" + "=" * 80)
            print("Attempting regex-based analysis from secondAnalyzer...")
            print("=" * 80)
            # Load source code
            with open(solidity_file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
            # Extract contract info
            contract_len, base_len = extract_contract_info(source_code)
            print(f"\nContract name length: {contract_len}")
            print(f"Base contract length: {base_len}")
            # Calculate LOC
            total, code, comment, blank = calculate_loc(source_code)
            print(f"\nLines of code:")
            print(f"  Total: {total}")
            print(f"  Code: {code}")
            print(f"  Comments: {comment}")
            print(f"  Blank: {blank}")
            # Detect features
            delegatecall, callcode, call, send, transfer, selfdestruct, create, create2 = detect_solidity_features(source_code)
            print(f"\nSolidity features:")
            print(f"  delegatecall: {delegatecall}")
            print(f"  callcode: {callcode}")
            print(f"  call: {call}")
            print(f"  send: {send}")
            print(f"  transfer: {transfer}")
            print(f"  selfdestruct: {selfdestruct}")
            # Extract functional features
            num_func, num_pub, num_if, num_loops, num_ext = extract_functional_features(source_code)
            print(f"\nFunctional features:")
            print(f"  Functions: {num_func}")
            print(f"  Public functions: {num_pub}")
            print(f"  If statements: {num_if}")
            print(f"  Loops: {num_loops}")
            print(f"  External calls: {num_ext}")
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        print("\nMake sure you have:")
        print("1. solcx library installed: pip install py-solc-x")
        print("2. packaging library installed: pip install packaging")
        print("3. A valid Solidity file path")