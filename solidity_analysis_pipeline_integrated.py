#!/usr/bin/env python3
"""
Solidity Analysis Pipeline — INTEGRATED VERSION
=================================================
This pipeline calls your REAL codebase modules directly:

  solidityAST.py          → SolidityAST (solcx compiler-based AST)
  functionCallGraph.py    → FunctionCallGraph (enhanced call graph)
  vulnerability_analyzer.py → UltimateVulnerabilityAnalyzer + OptimalSDGBuilder
  tokenizer.py            → SolidityTokenizer (normalize_token)

Also maps to C++ equivalents for thesis:
  C++ BuildAST.py          →  solidityAST.py::SolidityAST
  C++ CallGraphBuilder.py  →  functionCallGraph.py::FunctionCallGraph
  C++ CFGBuilder.py        →  vulnerability_analyzer.py (_build_control_dependencies)
  C++ DFGBuilder.py        →  vulnerability_analyzer.py (_build_data_dependencies)
  C++ PDGBuilder.py        →  vulnerability_analyzer.py (SystemDependenceGraph)
  C++ semantictokens.py    →  tokenizer.py (SolidityTokenizer.normalize_token)

Output: .txt, .json, .png files for thesis report
"""

import re
import json
import os
import sys
import logging
import traceback
from collections import defaultdict, Counter
from pathlib import Path
from typing import Dict, List, Set, Optional, Any

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)


# ================================================================
# IMPORT REAL MODULES (with graceful fallback)
# ================================================================

REAL_AST_AVAILABLE = False
REAL_CALLGRAPH_AVAILABLE = False
REAL_VULN_AVAILABLE = False
REAL_TOKENIZER_AVAILABLE = False

try:
    from solidityAST import SolidityConfig, SolidityAST
    REAL_AST_AVAILABLE = True
    logger.info("✓ solidityAST imported")
except ImportError as e:
    logger.warning(f"✗ solidityAST not available: {e}")

try:
    from functionCallGraph import FunctionCallGraph
    REAL_CALLGRAPH_AVAILABLE = True
    logger.info("✓ FunctionCallGraph imported")
except ImportError as e:
    logger.warning(f"✗ FunctionCallGraph not available: {e}")

try:
    from vulnerability_analyzer import (
        UltimateVulnerabilityAnalyzer,
        OptimalSDGBuilder,
        OptimalProgramSlicer,
        SystemDependenceGraph,
        DependencyType,
        Node, Edge,
        SemanticAnalyzer,
        EnhancedCallGraphAnalyzer,
        VulnerabilityDictionary,
    )
    REAL_VULN_AVAILABLE = True
    logger.info("✓ vulnerability_analyzer imported")

    # ================================================================
    # PATCH: Fix DFG weakness in OptimalSDGBuilder._extract_defs/uses
    # ================================================================
    # The original _extract_defs uses regex (\w+)\s*= which fails on
    # mapping/array assignments like:  _balances[account] = ...
    #                                  _allowed[from][msg.sender] = ...
    #                                  role.bearer[account] = true;
    # This causes 0 data-flow edges for all state-variable mutations
    # through mappings, losing critical DFG connectivity.
    # ================================================================

    _original_extract_defs = OptimalSDGBuilder._extract_defs
    _original_extract_uses = OptimalSDGBuilder._extract_uses

    def _patched_extract_defs(self, statement: str) -> set:
        """Enhanced _extract_defs: handles mapping/array/struct assignments."""
        defs = _original_extract_defs(self, statement)

        # Pattern 1: mapping/array assignment — varname[...] = expr
        #   _balances[account] = ...  → defs={'_balances'}
        #   _allowed[from][msg.sender] = ... → defs={'_allowed'}
        #   role.bearer[account] = ... → defs={'bearer'} (also 'role' via struct)
        for m in re.finditer(r'(\w+(?:\.\w+)*)\s*\[', statement):
            base = m.group(1)
            # Check this is actually an assignment (the [...] is followed by = but not ==)
            rest = statement[m.end():]
            bracket_depth = 1
            i = 0
            while i < len(rest) and bracket_depth > 0:
                if rest[i] == '[':
                    bracket_depth += 1
                elif rest[i] == ']':
                    bracket_depth -= 1
                i += 1
            if i < len(rest):
                after_brackets = rest[i:].lstrip()
                # Handle chained indexing: _allowed[x][y] = ...
                while after_brackets.startswith('['):
                    bd = 1
                    j = 1
                    while j < len(after_brackets) and bd > 0:
                        if after_brackets[j] == '[':
                            bd += 1
                        elif after_brackets[j] == ']':
                            bd -= 1
                        j += 1
                    after_brackets = after_brackets[j:].lstrip()

                if after_brackets.startswith('=') and not after_brackets.startswith('=='):
                    # This is an assignment to a mapping/array
                    parts = base.split('.')
                    for part in parts:
                        if part and part not in ('msg', 'block', 'tx'):
                            defs.add(part)

        # Pattern 2: simple struct field — obj.field = expr (no brackets)
        for m in re.finditer(r'(\w+)\.(\w+)\s*=(?!=)', statement):
            obj, field = m.group(1), m.group(2)
            if obj not in ('msg', 'block', 'tx'):
                defs.add(field)
                defs.add(obj)

        # Filter out Solidity keywords that shouldn't be defs
        keywords = {'require', 'assert', 'revert', 'emit', 'return', 'if',
                     'else', 'for', 'while', 'do', 'break', 'continue',
                     'function', 'event', 'modifier', 'contract', 'library',
                     'mapping', 'address', 'uint256', 'uint', 'int', 'bool',
                     'string', 'bytes', 'true', 'false', 'msg', 'block', 'tx',
                     'public', 'private', 'internal', 'external', 'view',
                     'pure', 'payable', 'indexed', 'memory', 'storage',
                     'calldata', 'returns', 'pragma', 'solidity'}
        defs -= keywords

        return defs

    def _patched_extract_uses(self, statement: str) -> set:
        """Enhanced _extract_uses: ensures mapping base vars are captured."""
        uses = _original_extract_uses(self, statement)

        # Ensure mapping base variables appear in uses when read
        # e.g., _balances[account] on RHS → uses should include _balances, account
        for m in re.finditer(r'(\w+)\s*\[([^\]]*)\]', statement):
            base = m.group(1)
            index_expr = m.group(2)
            if base not in ('msg', 'block', 'tx'):
                uses.add(base)
            # Also extract identifiers from index expression
            for ident in re.findall(r'\b([a-zA-Z_]\w*)\b', index_expr):
                if ident not in ('msg', 'block', 'tx', 'sender', 'value',
                                  'uint256', 'address', 'true', 'false'):
                    uses.add(ident)

        # Ensure struct field access is captured: obj.field → uses both
        for m in re.finditer(r'(\w+)\.(\w+)', statement):
            obj, field = m.group(1), m.group(2)
            if obj not in ('msg', 'block', 'tx') and field != 'sender':
                uses.add(obj)
                uses.add(field)

        return uses

    # Apply the monkey-patch
    OptimalSDGBuilder._extract_defs = _patched_extract_defs
    OptimalSDGBuilder._extract_uses = _patched_extract_uses
    logger.info("✓ Patched OptimalSDGBuilder._extract_defs/uses for mapping support")

except ImportError as e:
    logger.warning(f"✗ vulnerability_analyzer not available: {e}")

try:
    from tokenizer import SolidityTokenizer, Config as TokenizerConfig
    REAL_TOKENIZER_AVAILABLE = True
    logger.info("✓ SolidityTokenizer imported")
except ImportError as e:
    logger.warning(f"✗ tokenizer not available: {e}")


# ================================================================
# PHASE 1: AST BUILDING (solidityAST.py → SolidityAST)
# C++ equiv: BuildAST.py → clang.cindex.parse() → get_children()
# ================================================================

def phase1_ast(solidity_path: str, source_code: str, output_dir: str) -> Optional[Any]:
    """
    Build AST using REAL SolidityAST (solcx compiler).
    Returns: SolidityAST object or None on failure.
    """
    print("\n[Phase 1] AST Building → solidityAST.py::SolidityAST")
    print("  C++ equiv: BuildAST.py → clang.cindex.parse() → get_children()")

    ast_obj = None
    ast_data = None

    if REAL_AST_AVAILABLE:
        try:
            config = SolidityConfig(solidity_file=solidity_path)
            ast_obj = SolidityAST(config)
            ast_data = ast_obj.ast_data if hasattr(ast_obj, 'ast_data') else None

            # Write AST hierarchy to file
            ast_output = os.path.join(output_dir, 'solidity_ast_clean.txt')
            with open(ast_output, 'w', encoding='utf-8') as f:
                # Capture print_hierarchy output
                import io
                old_stdout = sys.stdout
                sys.stdout = buffer = io.StringIO()
                try:
                    ast_obj.print_hierarchy()
                except Exception:
                    pass
                sys.stdout = old_stdout
                hierarchy_text = buffer.getvalue()
                if hierarchy_text.strip():
                    f.write(hierarchy_text)
                else:
                    f.write(_ast_data_to_tree(ast_data))

            # Count elements
            contracts = getattr(ast_obj, 'contracts', [])
            functions = getattr(ast_obj, 'functions', [])
            modifiers = getattr(ast_obj, 'modifiers', [])
            events = getattr(ast_obj, 'events', [])

            print(f"  ✓ AST built with solcx compiler")
            print(f"    Contracts: {len(contracts)}, Functions: {len(functions)}")
            print(f"    Modifiers: {len(modifiers)}, Events: {len(events)}")

            return ast_obj

        except Exception as e:
            logger.error(f"  SolidityAST failed: {e}")
            logger.debug(traceback.format_exc())
    else:
        print("  ✗ solidityAST not available — skipping Phase 1")

    return None


def _ast_data_to_tree(ast_data: Optional[Dict], depth: int = 0) -> str:
    """Convert raw AST dict to tree text (fallback)."""
    if not ast_data or not isinstance(ast_data, dict):
        return ""
    lines = []
    node_type = ast_data.get('nodeType', ast_data.get('name', 'Unknown'))
    node_name = ast_data.get('name', '')
    if node_name and node_name != node_type:
        lines.append("  " * depth + f"{node_type} - {node_name}")
    else:
        lines.append("  " * depth + node_type)

    for key in ['nodes', 'children', 'body', 'statements']:
        if key in ast_data and isinstance(ast_data[key], list):
            for child in ast_data[key]:
                if isinstance(child, dict):
                    lines.append(_ast_data_to_tree(child, depth + 1))

    return '\n'.join(lines)


# ================================================================
# PHASE 2: CALL GRAPH (functionCallGraph.py → FunctionCallGraph)
# C++ equiv: CallGraphBuilder.py → FUNCTION_DECL + CALL_EXPR
# ================================================================

def phase2_call_graph(ast_obj: Any, ast_data: Optional[Dict],
                       output_dir: str) -> Optional[Any]:
    """
    Build call graph using REAL FunctionCallGraph.
    Returns: FunctionCallGraph object or None.
    """
    print("\n[Phase 2] Call Graph → functionCallGraph.py::FunctionCallGraph")
    print("  C++ equiv: CallGraphBuilder.py → FUNCTION_DECL + CALL_EXPR")

    if not REAL_CALLGRAPH_AVAILABLE:
        print("  ✗ FunctionCallGraph not available — skipping Phase 2")
        return None

    try:
        # Extract function nodes from AST
        ast_functions = []
        if ast_data:
            _extract_functions_recursive(ast_data, ast_functions)
        elif ast_obj and hasattr(ast_obj, 'functions'):
            ast_functions = ast_obj.functions

        if not ast_functions:
            print("  ✗ No function nodes found in AST")
            return None

        # Build call graph using REAL module
        call_graph = FunctionCallGraph(ast_functions, ast_data)

        # Save to JSON
        cg_data = {
            'functions': list(call_graph.func_name_to_node.keys()),
            'call_edges': [
                (caller, list(callees))
                for caller, callees in call_graph.call_graph.items()
            ],
            'reverse_edges': [
                (callee, list(callers))
                for callee, callers in call_graph.reverse_graph.items()
            ],
            'external_calls': {
                k: list(v) for k, v in call_graph.external_calls.items()
            },
            'modifier_deps': {
                k: list(v) for k, v in call_graph.modifier_dependencies.items()
            },
            'state_deps': {
                k: list(v) for k, v in call_graph.state_dependencies.items()
            },
        }

        cg_path = os.path.join(output_dir, 'solidity_call_graph.json')
        with open(cg_path, 'w') as f:
            json.dump(cg_data, f, indent=2, default=str)

        total_funcs = len(call_graph.func_name_to_node)
        total_edges = sum(len(c) for c in call_graph.call_graph.values())
        print(f"  ✓ Call graph: {total_funcs} functions, {total_edges} edges")
        print(f"    Functions: {list(call_graph.func_name_to_node.keys())[:10]}")

        return call_graph

    except Exception as e:
        logger.error(f"  FunctionCallGraph failed: {e}")
        logger.debug(traceback.format_exc())
        return None


def _extract_functions_recursive(node: Any, result: list):
    """Extract FunctionDefinition nodes from AST (both old and new format)."""
    if isinstance(node, dict):
        node_type = node.get('nodeType', '')
        node_name = node.get('name', '')
        if node_type == 'FunctionDefinition' or node_name == 'FunctionDefinition':
            result.append(node)
        for key, value in node.items():
            if key not in ('loc', 'src', 'documentation'):
                if isinstance(value, list):
                    for item in value:
                        _extract_functions_recursive(item, result)
                elif isinstance(value, dict):
                    _extract_functions_recursive(value, result)
    elif isinstance(node, list):
        for item in node:
            _extract_functions_recursive(item, result)


# ================================================================
# PHASE 3: VULNERABILITY ANALYSIS
# (vulnerability_analyzer.py → UltimateVulnerabilityAnalyzer)
# ================================================================

def phase3_vulnerability_analysis(solidity_path: str, source_code: str,
                                    output_dir: str) -> tuple:
    """
    Run vulnerability analysis using REAL UltimateVulnerabilityAnalyzer.
    Returns: (vuln_results: Dict, ast_data: Dict, analyzer: object)
    """
    print("\n[Phase 3] Vulnerability Analysis → vulnerability_analyzer.py")
    print("  UltimateVulnerabilityAnalyzer + VulnerabilityDictionary")

    if not REAL_VULN_AVAILABLE:
        print("  ✗ vulnerability_analyzer not available — skipping Phase 3")
        return {}, None, None

    try:
        analyzer = UltimateVulnerabilityAnalyzer(solidity_path)
        vuln_results = analyzer.analyze_functions()

        if vuln_results is None:
            vuln_results = {}

        # Get AST data
        ast_data = analyzer.ast_data

        # Save vulnerability results
        vuln_path = os.path.join(output_dir, 'solidity_vulnerabilities.json')
        vuln_serializable = {}
        for func_name, vulns in vuln_results.items():
            if isinstance(vulns, list):
                vuln_serializable[func_name] = [
                    str(v) if not isinstance(v, (dict, str)) else v
                    for v in vulns
                ]
            else:
                vuln_serializable[func_name] = str(vulns)

        with open(vuln_path, 'w') as f:
            json.dump(vuln_serializable, f, indent=2, default=str)

        total_vulns = sum(
            len(v) for v in vuln_results.values() if isinstance(v, list)
        )
        vuln_funcs = sum(
            1 for v in vuln_results.values()
            if isinstance(v, list) and len(v) > 0
        )
        print(f"  ✓ Analysis complete: {vuln_funcs} vulnerable functions, {total_vulns} vulnerabilities")

        return vuln_results, ast_data, analyzer

    except Exception as e:
        logger.error(f"  Vulnerability analysis failed: {e}")
        logger.debug(traceback.format_exc())
        return {}, None, None


# ================================================================
# PHASE 4-5: SDG (CFG + DFG + TAINT)
# (vulnerability_analyzer.py → OptimalSDGBuilder)
# C++ equiv: CFGBuilder.py + DFGBuilder.py + PDGBuilder.py
# ================================================================

def phase4_sdg(ast_data: Optional[Dict], source_code: str,
               output_dir: str) -> Optional[Any]:
    """
    Build SDG using REAL OptimalSDGBuilder.
    Returns: SystemDependenceGraph object or None.
    """
    print("\n[Phase 4-5] SDG → vulnerability_analyzer.py::OptimalSDGBuilder")
    print("  C++ equiv: CFGBuilder + DFGBuilder + PDGBuilder (3 files → 1 SDG)")

    if not REAL_VULN_AVAILABLE:
        print("  ✗ OptimalSDGBuilder not available — skipping Phase 4-5")
        return None

    try:
        builder = OptimalSDGBuilder(ast_data or {}, source_code)
        sdg = builder.build()

        # Collect stats
        edge_types = Counter(e.dependency_type.value for e in sdg.edges)
        vuln_nodes = [n for n in sdg.nodes.values() if n.is_vulnerable]

        # Save SDG to JSON
        sdg_data = {
            'nodes': {
                nid: {
                    'statement': n.statement,
                    'line': n.line_number,
                    'type': n.node_type,
                    'defs': list(n.variables_defined),
                    'uses': list(n.variables_used),
                    'is_vulnerable': n.is_vulnerable,
                }
                for nid, n in sdg.nodes.items()
            },
            'edges': [
                {
                    'source': e.source.id,
                    'target': e.target.id,
                    'type': e.dependency_type.value,
                    'metadata': e.metadata
                }
                for e in sdg.edges
            ],
            'summary': dict(edge_types),
        }

        sdg_path = os.path.join(output_dir, 'solidity_sdg.json')
        with open(sdg_path, 'w') as f:
            json.dump(sdg_data, f, indent=2, default=str)

        print(f"  ✓ SDG: {len(sdg.nodes)} nodes, {len(sdg.edges)} edges")
        print(f"    Edge types: {dict(edge_types)}")
        if vuln_nodes:
            print(f"    ⚠ Vulnerable nodes: {len(vuln_nodes)}")

        return sdg

    except Exception as e:
        logger.error(f"  SDG building failed: {e}")
        logger.debug(traceback.format_exc())
        return None


# ================================================================
# PHASE 6: SEMANTIC TOKENS (tokenizer.py → SolidityTokenizer)
# C++ equiv: semantictokens.py → extract_semantic()
# ================================================================

def phase6_semantic_tokens(source_code: str, output_dir: str,
                            vocab_path: Optional[str] = None) -> Optional[List]:
    """
    Extract semantic tokens using REAL SolidityTokenizer.
    Returns: list of tokens or None.
    """
    print("\n[Phase 6] Semantic Tokens → tokenizer.py::SolidityTokenizer")
    print("  C++ equiv: semantictokens.py → extract_semantic()")

    if not REAL_TOKENIZER_AVAILABLE:
        print("  ✗ SolidityTokenizer not available — skipping Phase 6")
        return None

    try:
        # Create tokenizer config
        tok_config = TokenizerConfig(args=type('Args', (), {
            'vocab_file': vocab_path or 'vocab.json',
            'max_length': 16738,
        })())

        tokenizer = SolidityTokenizer(tok_config)
        tokens = tokenizer.tokenize(source_code)
        indices = tokenizer.encode(source_code)

        # Build token analysis
        token_dist = Counter(tokens)
        normalized_tokens = [tokenizer.normalize_token(t) for t in tokens]
        norm_dist = Counter(normalized_tokens)

        # Save semantic analysis
        sem_data = {
            'total_tokens': len(tokens),
            'unique_tokens': len(set(tokens)),
            'token_distribution': dict(token_dist.most_common(50)),
            'normalized_distribution': dict(norm_dist.most_common(50)),
            'sample_tokens': tokens[:100],
            'sample_indices': indices[:100],
            'grouped_token_counts': {
                k: v for k, v in norm_dist.items()
                if k.startswith('<') and k.endswith('>')
            },
        }

        sem_path = os.path.join(output_dir, 'solidity_semantic.json')
        with open(sem_path, 'w') as f:
            json.dump(sem_data, f, indent=2, ensure_ascii=False)

        print(f"  ✓ Tokens: {len(tokens)} total, {len(set(tokens))} unique")
        print(f"    Grouped tokens: {sem_data['grouped_token_counts']}")

        return tokens

    except Exception as e:
        logger.error(f"  Tokenizer failed: {e}")
        logger.debug(traceback.format_exc())
        return None


# ================================================================
# PHASE 7: GRAPH FEATURES (for ML pipeline compatibility)
# Matches main_anchor_COMPLETE.py::_extract_graph_features_from_ast
# ================================================================

def phase7_graph_features(call_graph: Any, vuln_results: Dict,
                           output_dir: str) -> Dict:
    """
    Extract graph features using REAL FunctionCallGraph.
    Compatible with feature_configs.py definitions.
    """
    print("\n[Phase 7] Graph Features → main_anchor_COMPLETE.py compatibility")

    if not call_graph:
        print("  ✗ No call graph available — returning defaults")
        return _default_graph_features()

    try:
        total_functions = len(call_graph.func_name_to_node)
        total_edges = sum(len(c) for c in call_graph.call_graph.values())
        avg_calls = total_edges / total_functions if total_functions > 0 else 0.0
        max_calls = max((len(c) for c in call_graph.call_graph.values()), default=0)

        # Vulnerability propagation
        vulnerable_funcs = set()
        if vuln_results:
            for fname, vulns in vuln_results.items():
                if isinstance(vulns, list) and len(vulns) > 0:
                    vulnerable_funcs.add(fname)

        functions_at_risk = 0
        max_depth = 0
        total_risk = 0.0
        max_risk = 0.0

        if vulnerable_funcs:
            for vf in vulnerable_funcs:
                if vf in call_graph.func_name_to_node:
                    fwd = call_graph.forward_slice({vf})
                    functions_at_risk += len(fwd)
                    risk = len(fwd) * 1.0
                    total_risk += risk
                    max_risk = max(max_risk, risk)

        avg_risk = total_risk / len(vulnerable_funcs) if vulnerable_funcs else 0.0

        # Cycle detection
        has_cycles = _detect_cycles(call_graph)
        cyclomatic = _calculate_cyclomatic(call_graph)

        features = {
            'graph_total_functions': total_functions,
            'graph_total_edges': total_edges,
            'graph_avg_calls_per_function': round(avg_calls, 2),
            'graph_max_calls_from_function': max_calls,
            'graph_functions_at_risk': functions_at_risk,
            'graph_max_propagation_depth': max_depth,
            'graph_avg_risk_score': round(avg_risk, 2),
            'graph_max_risk_score': round(max_risk, 2),
            'graph_cyclomatic_complexity': cyclomatic,
            'graph_has_cycles': int(has_cycles),
        }

        features_path = os.path.join(output_dir, 'solidity_graph_features.json')
        with open(features_path, 'w') as f:
            json.dump(features, f, indent=2)

        print(f"  ✓ Graph features: {total_functions} funcs, {total_edges} edges, "
              f"cyclomatic={cyclomatic}, cycles={has_cycles}")

        return features

    except Exception as e:
        logger.error(f"  Graph features failed: {e}")
        return _default_graph_features()


def _detect_cycles(call_graph) -> bool:
    visited = set()
    rec_stack = set()

    def dfs(func):
        visited.add(func)
        rec_stack.add(func)
        for callee in call_graph.call_graph.get(func, set()):
            if callee not in visited:
                if dfs(callee):
                    return True
            elif callee in rec_stack:
                return True
        rec_stack.discard(func)
        return False

    for func in call_graph.func_name_to_node:
        if func not in visited:
            if dfs(func):
                return True
    return False


def _calculate_cyclomatic(call_graph) -> int:
    """M = E - N + 2P where P = connected components."""
    nodes = len(call_graph.func_name_to_node)
    edges = sum(len(c) for c in call_graph.call_graph.values())
    if nodes == 0:
        return 0
    # Count connected components via BFS
    all_funcs = set(call_graph.func_name_to_node.keys())
    visited = set()
    components = 0
    for func in all_funcs:
        if func not in visited:
            components += 1
            queue = [func]
            while queue:
                current = queue.pop(0)
                if current in visited:
                    continue
                visited.add(current)
                for callee in call_graph.call_graph.get(current, set()):
                    if callee in all_funcs:
                        queue.append(callee)
                for caller in call_graph.reverse_graph.get(current, set()):
                    if caller in all_funcs:
                        queue.append(caller)
    return max(edges - nodes + 2 * components, 1)


def _default_graph_features() -> Dict:
    return {
        'graph_total_functions': 0, 'graph_total_edges': 0,
        'graph_avg_calls_per_function': 0.0, 'graph_max_calls_from_function': 0,
        'graph_functions_at_risk': 0, 'graph_max_propagation_depth': 0,
        'graph_avg_risk_score': 0.0, 'graph_max_risk_score': 0.0,
        'graph_cyclomatic_complexity': 0, 'graph_has_cycles': 0,
    }


# ================================================================
# VISUALIZATION
# ================================================================

def generate_visualizations(call_graph, sdg, vuln_results, output_dir):
    """Generate Graphviz PNGs: Call Graph, CFG, DFG, SDG."""
    try:
        import graphviz
    except ImportError:
        print("  ✗ graphviz not installed — skipping visualizations")
        return

    # --- Call Graph PNG ---
    if call_graph:
        try:
            dot = graphviz.Digraph('CallGraph', format='png')
            dot.attr(rankdir='LR', bgcolor='white', dpi='150', fontname='Arial')
            dot.attr('node', shape='ellipse', style='filled', fontname='Arial', fontsize='11')

            for fname in call_graph.func_name_to_node:
                ext_calls = call_graph.external_calls.get(fname, set())
                fillcolor = '#FFB3B3' if ext_calls else 'lightyellow'
                if fname == 'constructor':
                    fillcolor = 'lightblue'
                dot.node(fname, fname, fillcolor=fillcolor)

            for caller, callees in call_graph.call_graph.items():
                for callee in callees:
                    if callee not in call_graph.func_name_to_node:
                        dot.node(callee, callee, shape='box', fillcolor='#E8E8E8')
                    dot.edge(caller, callee)

            dot.render(os.path.join(output_dir, 'solidity_call_graph'), cleanup=True)
            logger.info("✓ Call Graph PNG")
        except Exception as e:
            logger.warning(f"Call graph viz failed: {e}")

    # --- CFG PNG (control edges from SDG) ---
    if sdg:
        try:
            dot_cfg = graphviz.Digraph('CFG', format='png')
            dot_cfg.attr(bgcolor='white', dpi='150', rankdir='TB', fontname='Arial')
            dot_cfg.attr('node', shape='box', style='filled,rounded', fontname='Arial', fontsize='9')

            # Only include nodes involved in control edges
            ctrl_nodes = set()
            ctrl_edges = [e for e in sdg.edges
                         if (e.dependency_type.value if hasattr(e.dependency_type, 'value')
                             else str(e.dependency_type)) == 'control']
            for e in ctrl_edges:
                ctrl_nodes.add(e.source.id)
                ctrl_nodes.add(e.target.id)

            color_map = {
                'require': '#FFE4B5', 'assert': '#FFE4B5', 'if ': '#FFE4B5',
            }
            for nid in ctrl_nodes:
                if nid not in sdg.nodes:
                    continue
                node = sdg.nodes[nid]
                fillcolor = 'lightyellow'
                if node.is_vulnerable:
                    fillcolor = '#FF6B6B'
                elif any(kw in node.statement for kw in color_map):
                    fillcolor = '#FFE4B5'
                label = f"{nid} L{node.line_number}\n{node.statement[:35]}"
                dot_cfg.node(nid, label, fillcolor=fillcolor)

            for e in ctrl_edges:
                dot_cfg.edge(e.source.id, e.target.id, color='blue', penwidth='0.8')

            dot_cfg.render(os.path.join(output_dir, 'solidity_cfg'), cleanup=True)
            logger.info(f"✓ CFG PNG ({len(ctrl_edges)} control edges)")
        except Exception as e:
            logger.warning(f"CFG viz failed: {e}")

    # --- DFG PNG (data + taint edges from SDG) ---
    if sdg:
        try:
            dot_dfg = graphviz.Digraph('DFG', format='png')
            dot_dfg.attr(bgcolor='white', dpi='150', rankdir='TB', fontname='Arial',
                         splines='polyline')
            dot_dfg.attr('node', shape='box', style='filled,rounded', fontname='Arial', fontsize='9')

            # Collect data + taint edges and their nodes
            dfg_nodes = set()
            data_edges = []
            taint_edges = []
            for e in sdg.edges:
                etype = e.dependency_type.value if hasattr(e.dependency_type, 'value') else str(e.dependency_type)
                if etype == 'data':
                    dfg_nodes.add(e.source.id)
                    dfg_nodes.add(e.target.id)
                    data_edges.append(e)
                elif etype == 'taint':
                    dfg_nodes.add(e.source.id)
                    dfg_nodes.add(e.target.id)
                    taint_edges.append(e)

            for nid in dfg_nodes:
                if nid not in sdg.nodes:
                    continue
                node = sdg.nodes[nid]
                fillcolor = '#FF6B6B' if node.is_vulnerable else 'lightyellow'
                label = f"{nid} | L{node.line_number}\n{node.statement[:40]}"
                dot_dfg.node(nid, label, fillcolor=fillcolor)

            for e in data_edges:
                var = e.metadata.get('variable', '')
                dot_dfg.edge(e.source.id, e.target.id,
                             label=f"data({var})", color='red', fontcolor='red', fontsize='8')

            for e in taint_edges:
                var = e.metadata.get('tainted_var', '')
                dot_dfg.edge(e.source.id, e.target.id,
                             label=f"taint({var})", color='purple', fontcolor='purple',
                             fontsize='8', style='dashed')

            if not dfg_nodes:
                dot_dfg.node('empty', 'No data/taint dependencies detected',
                             fillcolor='white', shape='plaintext')

            dot_dfg.render(os.path.join(output_dir, 'solidity_dfg'), cleanup=True)
            logger.info(f"✓ DFG PNG ({len(data_edges)} data + {len(taint_edges)} taint edges)")
        except Exception as e:
            logger.warning(f"DFG viz failed: {e}")

    # --- SDG PNG (all edge types) ---
    if sdg:
        try:
            dot_sdg = graphviz.Digraph('SDG', format='png')
            dot_sdg.attr(bgcolor='white', dpi='150', rankdir='TB', fontname='Arial')
            dot_sdg.attr('node', shape='box', style='filled,rounded', fontname='Arial', fontsize='9')

            for nid, node in sdg.nodes.items():
                fillcolor = '#FF6B6B' if node.is_vulnerable else 'lightyellow'
                label = f"{nid} L{node.line_number}\n{node.statement[:40]}"
                dot_sdg.node(nid, label, fillcolor=fillcolor)

            edge_colors = {'data': 'red', 'control': 'blue', 'taint': 'purple',
                           'call': 'green', 'storage': 'orange', 'semantic': 'gray'}
            for edge in sdg.edges:
                color = edge_colors.get(edge.dependency_type.value, 'black')
                dot_sdg.edge(edge.source.id, edge.target.id, color=color)

            dot_sdg.render(os.path.join(output_dir, 'solidity_sdg'), cleanup=True)
            logger.info("✓ SDG PNG")
        except Exception as e:
            logger.warning(f"SDG viz failed: {e}")


# ================================================================
# MAIN
# ================================================================

def main():
    import argparse
    parser = argparse.ArgumentParser(description='Solidity Analysis Pipeline (Integrated)')
    parser.add_argument('--sol', '-s', type=str, required=True,
                        help='Path to .sol file')
    parser.add_argument('--output', '-o', type=str, default='pipeline_output',
                        help='Output directory')
    parser.add_argument('--vocab', '-v', type=str, default=None,
                        help='Path to vocab.json for tokenizer')
    args = parser.parse_args()

    output_dir = args.output
    os.makedirs(output_dir, exist_ok=True)

    sol_path = args.sol
    if not os.path.exists(sol_path):
        print(f"ERROR: File not found: {sol_path}")
        return

    with open(sol_path, 'r', encoding='utf-8', errors='ignore') as f:
        source_code = f.read()

    sol_name = os.path.basename(sol_path)

    print("=" * 70)
    print(f"SOLIDITY ANALYSIS PIPELINE (INTEGRATED) — {sol_name}")
    print("=" * 70)
    print(f"\nModule availability:")
    print(f"  solidityAST:           {'✓' if REAL_AST_AVAILABLE else '✗'}")
    print(f"  FunctionCallGraph:     {'✓' if REAL_CALLGRAPH_AVAILABLE else '✗'}")
    print(f"  vulnerability_analyzer:{'✓' if REAL_VULN_AVAILABLE else '✗'}")
    print(f"  SolidityTokenizer:     {'✓' if REAL_TOKENIZER_AVAILABLE else '✗'}")

    # --- Phase 1: AST ---
    ast_obj = phase1_ast(sol_path, source_code, output_dir)
    ast_data = ast_obj.ast_data if ast_obj and hasattr(ast_obj, 'ast_data') else None

    # --- Phase 2: Call Graph ---
    call_graph = phase2_call_graph(ast_obj, ast_data, output_dir)

    # --- Phase 3: Vulnerability Analysis ---
    vuln_results, vuln_ast_data, analyzer = phase3_vulnerability_analysis(
        sol_path, source_code, output_dir
    )
    # Use vuln analyzer's AST if Phase 1 failed
    if ast_data is None and vuln_ast_data is not None:
        ast_data = vuln_ast_data
        print("  (Using AST from vulnerability analyzer)")

    # Rebuild call graph with vuln analyzer's AST if Phase 2 failed
    if call_graph is None and ast_data is not None and REAL_CALLGRAPH_AVAILABLE:
        print("  Retrying call graph with vulnerability analyzer's AST...")
        call_graph = phase2_call_graph(None, ast_data, output_dir)

    # --- Phase 4-5: SDG ---
    sdg = phase4_sdg(ast_data, source_code, output_dir)

    # --- Phase 6: Semantic Tokens ---
    tokens = phase6_semantic_tokens(source_code, output_dir, args.vocab)

    # --- Phase 7: Graph Features ---
    features = phase7_graph_features(call_graph, vuln_results, output_dir)

    # --- Visualizations ---
    print("\n[Visualizations] Generating Graphviz PNGs...")
    generate_visualizations(call_graph, sdg, vuln_results, output_dir)

    # --- Summary ---
    print(f"\n{'=' * 70}")
    print("OUTPUT FILES")
    print("=" * 70)
    outputs = [
        "solidity_ast_clean.txt",
        "solidity_call_graph.json",
        "solidity_call_graph.png",
        "solidity_vulnerabilities.json",
        "solidity_sdg.json",
        "solidity_cfg.png",
        "solidity_dfg.png",
        "solidity_sdg.png",
        "solidity_semantic.json",
        "solidity_graph_features.json",
    ]
    for fname in outputs:
        path = os.path.join(output_dir, fname)
        if os.path.exists(path):
            size = os.path.getsize(path)
            print(f"  ✓ {fname:40s} ({size/1024:.1f} KB)")
        else:
            print(f"  ✗ {fname:40s} (not generated)")

    # Module usage summary
    print(f"\n{'=' * 70}")
    print("MODULE USAGE")
    print("=" * 70)
    modules_used = []
    if REAL_AST_AVAILABLE and ast_obj:
        modules_used.append("solidityAST.py (solcx compiler)")
    if REAL_CALLGRAPH_AVAILABLE and call_graph:
        modules_used.append("functionCallGraph.py (enhanced)")
    if REAL_VULN_AVAILABLE and vuln_results:
        modules_used.append("vulnerability_analyzer.py (UltimateVulnerabilityAnalyzer)")
    if REAL_VULN_AVAILABLE and sdg:
        modules_used.append("vulnerability_analyzer.py (OptimalSDGBuilder)")
    if REAL_TOKENIZER_AVAILABLE and tokens:
        modules_used.append("tokenizer.py (SolidityTokenizer)")

    for m in modules_used:
        print(f"  ✓ {m}")

    if not modules_used:
        print("  ✗ No real modules were used — check your imports")


if __name__ == "__main__":
    main()