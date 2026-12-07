import logging
import time
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass
from pathlib import Path
# Import từ vulnerability_analyzer
from vulnerability_analyzer import (
    OptimalSDGBuilder,
    OptimalProgramSlicer,
    SlicingCriterion,
    SliceResult,
    OptimalSliceFormatter,
    SystemDependenceGraph,
    Node
)
logger = logging.getLogger(__name__)
@dataclass
class SlicingPerformanceMetrics:
    """Metrics cho performance của slicing"""
    build_sdg_time: float
    slice_time: float
    total_time: float
    original_lines: int
    sliced_lines: int
    reduction_ratio: float
    num_vulnerabilities: int
    num_slices: int
class OptimalSlicingIntegration:
    """
    Wrapper class để tích hợp Optimal Slicing vào pipeline hiện tại
    IMPROVED VERSION with:
    - Better debugging
    - Flexible line matching
    - More error messages
    """
    def __init__(self, enable_taint_analysis: bool = True):
        """
        Args:
            enable_taint_analysis: Có enable taint flow analysis không
        """
        self.enable_taint_analysis = enable_taint_analysis
        self.cache: Dict[str, Tuple[str, SlicingPerformanceMetrics]] = {}
    def slice_vulnerable_code(
        self,
        code: str,
        vuln_results: Dict[str, List[Dict]],
        ast_data: Optional[Dict] = None
    ) -> Tuple[Optional[str], Optional[SlicingPerformanceMetrics]]:
        """
        Slice code dựa trên vulnerability results sử dụng optimal slicing
        Args:
            code: Source code
            vuln_results: Dictionary {function_name: [vulnerabilities]}
            ast_data: AST data (optional, nếu không có sẽ dùng source code)
        Returns:
            Tuple of (sliced_code, metrics) hoặc (None, None) nếu thất bại
        """
        start_time = time.time()
        try:
            # Validate inputs
            if not code or not code.strip():
                logger.warning("Empty code provided")
                return None, None
            if not vuln_results:
                logger.debug("No vulnerability results provided")
                return None, None
            # Step 1: Build System Dependence Graph
            logger.info(" Building System Dependence Graph...")
            build_start = time.time()
            sdg = self._build_sdg(code, ast_data)
            if not sdg or not sdg.nodes:
                logger.warning("Failed to build SDG or empty graph")
                return None, None
            build_time = time.time() - build_start
            logger.info(f"   SDG built: {len(sdg.nodes)} nodes, {len(sdg.edges)} edges ({build_time:.2f}s)")
            # DEBUG: Show available line numbers in SDG
            available_lines = sorted([node.line_number for node in sdg.nodes.values()])
            logger.debug(f"  SDG line numbers: {available_lines}")
            # Step 2: Create slicing criteria from vulnerabilities
            criteria = self._create_slicing_criteria(vuln_results, code, sdg)
            if not criteria:
                logger.warning("No valid slicing criteria created")
                return None, None
            logger.info(f" Created {len(criteria)} slicing criteria")
            for c in criteria:
                logger.debug(f"  Criterion: line {c.line_number}, var '{c.variable}', type '{c.vuln_type}'")
            # Step 3: Perform backward slicing for each criterion
            slice_start = time.time()
            slicer = OptimalProgramSlicer(sdg)
            all_slice_results = []
            for criterion in criteria:
                logger.debug(f"  Slicing for line {criterion.line_number}...")
                slice_result = slicer.backward_slice(
                    criterion=criterion,
                    include_control=True,
                    include_taint=self.enable_taint_analysis
                )
                if slice_result and slice_result.nodes:
                    all_slice_results.append(slice_result)
                    logger.debug(
                        f"   Sliced {criterion.vuln_type} at line {criterion.line_number}: "
                        f"{len(slice_result.nodes)} nodes"
                    )
                else:
                    logger.warning(f"  ✗ No nodes found for line {criterion.line_number}")
            slice_time = time.time() - slice_start
            # SEMANTIC FALLBACK: If SDG is poor or slices too small
            if len(sdg.edges) < 3 or not all_slice_results or \
               (all_slice_results and max(len(r.nodes) for r in all_slice_results) < 3):
                logger.warning(" SDG is poor or slices too small, applying semantic fallback")
                logger.info("  Adding semantic context around vulnerabilities...")
                # Apply semantic expansion
                all_slice_results = self._apply_semantic_fallback(
                    code, criteria, sdg, all_slice_results
                )
                logger.info(f"   Semantic fallback complete: {len(all_slice_results)} enhanced slices")
            if not all_slice_results:
                logger.warning("No valid slices generated even after semantic fallback")
                return None, None
            # Step 4: Merge slices and format
            logger.info(" Merging and formatting slices...")
            sliced_code = self._merge_and_format_slices(all_slice_results, code)
            # Step 5: Calculate metrics
            total_time = time.time() - start_time
            metrics = self._calculate_metrics(
                original_code=code,
                sliced_code=sliced_code,
                slice_results=all_slice_results,
                build_time=build_time,
                slice_time=slice_time,
                total_time=total_time
            )
            logger.info(
                f" Optimal slicing complete: "
                f"{metrics.reduction_ratio:.1%} reduction, {total_time:.2f}s total"
            )
            return sliced_code, metrics
        except Exception as e:
            logger.error(f"Optimal slicing failed: {e}", exc_info=True)
            return None, None
    def _build_sdg(self, code: str, ast_data: Optional[Dict]) -> SystemDependenceGraph:
        """
        Build System Dependence Graph với FULL dependencies
        Uses EnhancedSDGBuilder if available, fallback to original
        """
        try:
            # Try enhanced builder first
            try:
                # Dynamically import enhanced builder if available to avoid static import errors
                import importlib
                EnhancedSDGBuilder = None
                try:
                    mod = importlib.import_module('enhanced_sdg_builder')
                    EnhancedSDGBuilder = getattr(mod, 'EnhancedSDGBuilder', None)
                except ModuleNotFoundError:
                    EnhancedSDGBuilder = None
                if EnhancedSDGBuilder:
                    logger.debug("  Using EnhancedSDGBuilder (full dependencies)")
                    ast_node = ast_data if ast_data else {}
                    builder = EnhancedSDGBuilder(ast_node, code)
                    sdg = builder.build()
                    # Check if SDG has enough edges
                    if len(sdg.edges) < 3:
                        logger.warning(f"   SDG has only {len(sdg.edges)} edges, may need semantic fallback")
                    return sdg
                else:
                    # Enhanced builder not available, fall through to fallback
                    raise ImportError("enhanced_sdg_builder not available")
            except ImportError:
                logger.debug("  EnhancedSDGBuilder not available, using OptimalSDGBuilder")
                # Fallback to original builder
                ast_node = ast_data if ast_data else {}
                builder = OptimalSDGBuilder(ast_node, code)
                sdg = builder.build()
                return sdg
        except Exception as e:
            logger.error(f"SDG building failed: {e}")
            raise
    def _create_slicing_criteria(
        self,
        vuln_results: Dict[str, List[Dict]],
        code: str,
        sdg: SystemDependenceGraph
    ) -> List[SlicingCriterion]:
        """
        Tạo slicing criteria từ vulnerability results
        WITH FLEXIBLE LINE MATCHING
        Args:
            vuln_results: {function_name: [{'type': ..., 'line': ..., 'details': ...}]}
            code: Source code
            sdg: System Dependence Graph để verify line numbers
        Returns:
            List of SlicingCriterion
        """
        criteria = []
        lines = code.split('\n')
        # Get available line numbers from SDG
        available_lines = {node.line_number: node for node in sdg.nodes.values()}
        for func_name, vulnerabilities in vuln_results.items():
            if not vulnerabilities:
                continue
            for vuln in vulnerabilities:
                try:
                    # Extract vulnerability info
                    vuln_type = vuln.get('type', 'unknown')
                    line_num = vuln.get('line', 0)
                    details = vuln.get('details', {})
                    logger.debug(f"  Processing vuln: {vuln_type} at line {line_num}")
                    # FLEXIBLE LINE MATCHING: Find closest available line
                    matched_line = self._find_closest_line(line_num, available_lines)
                    if matched_line is None:
                        logger.warning(f"  ✗ No matching SDG node for line {line_num}")
                        logger.debug(f"    Available lines: {sorted(available_lines.keys())}")
                        continue
                    if matched_line != line_num:
                        logger.debug(f"  Matched line {line_num} → {matched_line} (closest available)")
                    # Tìm variable liên quan
                    variable = self._extract_variable_from_vuln(vuln, lines, matched_line)
                    if matched_line > 0 and matched_line <= len(lines):
                        statement = lines[matched_line - 1].strip()
                        criterion = SlicingCriterion(
                            variable=variable,
                            line_number=matched_line,
                            statement=statement,
                            vuln_type=vuln_type,
                            context={
                                'function': func_name,
                                'details': details,
                                'original_line': line_num 
                            }
                        )
                        criteria.append(criterion)
                        logger.debug(f"   Created criterion for line {matched_line}")
                except Exception as e:
                    logger.debug(f"Failed to create criterion for {func_name}: {e}")
                    continue
        return criteria
    def _find_closest_line(
        self,
        target_line: int,
        available_lines: Dict[int, Node],
        max_distance: int = 3
    ) -> Optional[int]:
        """
        Find closest available line number in SDG
        Args:
            target_line: Target line number
            available_lines: Dictionary of available line numbers
            max_distance: Maximum distance to search
        Returns:
            Closest line number or None
        """
        # Exact match
        if target_line in available_lines:
            return target_line
        # Search nearby lines
        for distance in range(1, max_distance + 1):
            # Try below first (more common for vulnerabilities)
            if (target_line + distance) in available_lines:
                return target_line + distance
            # Try above
            if (target_line - distance) in available_lines:
                return target_line - distance
        # If no close match, return None
        return None
    def _extract_variable_from_vuln(
        self,
        vuln: Dict,
        lines: List[str],
        line_num: int
    ) -> str:
        """Extract variable name từ vulnerability"""
        # Try to get from details
        details = vuln.get('details', {})
        if isinstance(details, dict):
            if 'variable' in details:
                return details['variable']
            if 'var' in details:
                return details['var']
        # Try to extract from line
        if 0 < line_num <= len(lines):
            line = lines[line_num - 1]
            # Common patterns
            import re
            # Assignment: var = ...
            match = re.search(r'(\w+)\s*=', line)
            if match:
                return match.group(1)
            # Function call: func(var)
            match = re.search(r'\((\w+)\)', line)
            if match:
                return match.group(1)
            # Array access: arr[var]
            match = re.search(r'\[(\w+)\]', line)
            if match:
                return match.group(1)
        # Default
        return 'unknown'
    def _merge_and_format_slices(
        self,
        slice_results: List[SliceResult],
        original_code: str
    ) -> str:
        """
        Merge multiple slices và format thành code
        """
        # Collect all unique nodes
        all_nodes = set()
        for slice_result in slice_results:
            all_nodes.update(slice_result.nodes)
        # Sort by line number
        sorted_nodes = sorted(all_nodes, key=lambda n: n.line_number)
        # Format
        output_lines = []
        output_lines.append("// " + "="*70)
        output_lines.append("// OPTIMAL PROGRAM SLICE")
        output_lines.append(f"// {len(slice_results)} vulnerabilities analyzed")
        output_lines.append(f"// {len(sorted_nodes)} statements retained")
        output_lines.append("// " + "="*70)
        output_lines.append("")
        prev_line = 0
        for node in sorted_nodes:
            # Add gap indicator
            if node.line_number > prev_line + 1 and prev_line > 0:
                output_lines.append("    // ... [code omitted] ...")
                output_lines.append("")
            # Add statement with line number
            output_lines.append(f"    {node.statement}  // Line {node.line_number}")
            prev_line = node.line_number
        return '\n'.join(output_lines)
    def _calculate_metrics(
        self,
        original_code: str,
        sliced_code: str,
        slice_results: List[SliceResult],
        build_time: float,
        slice_time: float,
        total_time: float
    ) -> SlicingPerformanceMetrics:
        """Calculate performance metrics"""
        original_lines = len([l for l in original_code.split('\n') if l.strip()])
        sliced_lines = len([l for l in sliced_code.split('\n') if l.strip() and not l.strip().startswith('//')])
        reduction_ratio = 1 - (sliced_lines / original_lines) if original_lines > 0 else 0
        return SlicingPerformanceMetrics(
            build_sdg_time=build_time,
            slice_time=slice_time,
            total_time=total_time,
            original_lines=original_lines,
            sliced_lines=sliced_lines,
            reduction_ratio=reduction_ratio,
            num_vulnerabilities=len(slice_results),
            num_slices=len(slice_results)
        )
    def _apply_semantic_fallback(
        self,
        code: str,
        criteria: List[SlicingCriterion],
        sdg: SystemDependenceGraph,
        existing_slices: List[SliceResult]
    ) -> List[SliceResult]:
        """
        Apply semantic fallback when SDG is poor
        Adds semantic context around vulnerabilities:
        - require/if statements before anchor
        - Variable assignments used by anchor
        - State updates after anchor
        Args:
            code: Source code
            criteria: Slicing criteria
            sdg: System Dependence Graph
            existing_slices: Existing slice results (may be empty/small)
        Returns:
            Enhanced slice results
        """
        lines = code.split('\n')
        enhanced_slices = []
        for criterion in criteria:
            anchor_line = criterion.line_number
            # Collect semantic context
            context_lines = set()
            context_lines.add(anchor_line)  # Always include anchor
            # 1. Find require/if statements before anchor (within 10 lines)
            for line_num in range(max(1, anchor_line - 10), anchor_line):
                if line_num <= len(lines):
                    line = lines[line_num - 1].strip()
                    if line.startswith('require') or line.startswith('if'):
                        context_lines.add(line_num)
                        logger.debug(f"    Semantic: Added control at line {line_num}")
            # 2. Find variable assignments used by anchor
            if anchor_line <= len(lines):
                anchor_stmt = lines[anchor_line - 1]
                # Extract variables used in anchor
                import re
                used_vars = re.findall(r'\b(\w+)\b', anchor_stmt)
                for var in used_vars:
                    # Find where this variable is defined (within 15 lines before)
                    for line_num in range(max(1, anchor_line - 15), anchor_line):
                        if line_num <= len(lines):
                            line = lines[line_num - 1]
                            if f'{var} =' in line or f'{var}+=' in line or f'{var}-=' in line:
                                context_lines.add(line_num)
                                logger.debug(f"    Semantic: Added def of '{var}' at line {line_num}")
                                break
            # 3. Find state updates after anchor (within 5 lines)
            for line_num in range(anchor_line + 1, min(anchor_line + 6, len(lines) + 1)):
                if line_num <= len(lines):
                    line = lines[line_num - 1].strip()
                    # Look for state updates (assignments to known variables)
                    if '=' in line and not '==' in line and not line.startswith('//'):
                        context_lines.add(line_num)
                        logger.debug(f"    Semantic: Added state update at line {line_num}")
            # Convert context lines to nodes
            context_nodes = set()
            for line_num in context_lines:
                # Try to find node in SDG
                for node in sdg.nodes.values():
                    if node.line_number == line_num:
                        context_nodes.add(node)
                        break
                else:
                    # Node not in SDG, create temporary node
                    if line_num <= len(lines):
                        from vulnerability_analyzer import Node
                        temp_node = Node(
                            id=f"semantic_{line_num}",
                            line_number=line_num,
                            statement=lines[line_num - 1].strip(),
                            node_type='semantic',
                            variables_defined=set(),
                            variables_used=set()
                        )
                        context_nodes.add(temp_node)
            # Create enhanced slice result
            if context_nodes:
                from vulnerability_analyzer import SliceResult
                # Calculate basic metrics
                metrics = {
                    'total_nodes': len(sdg.nodes),
                    'slice_size': len(context_nodes),
                    'reduction_ratio': 1 - (len(context_nodes) / len(sdg.nodes)) if len(sdg.nodes) > 0 else 0,
                    'criterion_line': anchor_line,
                    'semantic_fallback': True
                }
                explanation = f"Semantic slice for {criterion.vuln_type} at line {anchor_line}\n"
                explanation += f"Added semantic context: {len(context_nodes)} statements\n"
                enhanced_slice = SliceResult(
                    criterion=criterion,
                    nodes=context_nodes,
                    edges=[],  # No edges in semantic fallback
                    metrics=metrics,
                    explanation=explanation
                )
                enhanced_slices.append(enhanced_slice)
                logger.debug(f"  ✓ Semantic slice: {len(context_nodes)} nodes for line {anchor_line}")
        return enhanced_slices if enhanced_slices else existing_slices
# CONVENIENCE FUNCTION
def slice_with_optimal_method(
    code: str,
    vuln_results: Dict[str, List[Dict]],
    ast_data: Optional[Dict] = None,
    enable_taint: bool = True
) -> Tuple[Optional[str], Optional[SlicingPerformanceMetrics]]:
    """
    Convenience function để slice code
    """
    integration = OptimalSlicingIntegration(enable_taint_analysis=enable_taint)
    return integration.slice_vulnerable_code(code, vuln_results, ast_data)