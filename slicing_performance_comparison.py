import time
import re
import logging
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, asdict
from pathlib import Path
import json

from optimal_slicing_integration import (
    OptimalSlicingIntegration,
    SlicingPerformanceMetrics
)
logger = logging.getLogger(__name__)
@dataclass
class ComparisonMetrics:
    """Metrics cho comparison"""
    # Method info
    method_name: str
    # Performance
    execution_time: float
    # Code metrics
    original_lines: int
    sliced_lines: int
    reduction_ratio: float
    # Quality metrics
    precision_score: float 
    completeness_score: float  
    # Additional info
    success: bool
    error_message: Optional[str] = None
class SlicingComparator:

    def __init__(self):
        self.optimal_integration = OptimalSlicingIntegration()
    def compare_methods(
        self,
        code: str,
        vuln_results: Dict[str, List[Dict]],
        ast_data: Optional[Dict] = None,
        ground_truth_lines: Optional[List[int]] = None
    ) -> Dict[str, ComparisonMetrics]:
        """
        Args:
            code: Source code
            vuln_results: Vulnerability results
            ast_data: AST data
            ground_truth_lines: List of line numbers that SHOULD be in slice (for quality evaluation)
        Returns:
            Dictionary với metrics cho mỗi method
        """
        results = {}
        # Test Simple Method
        logger.info(" Testing Simple Slicing Method...")
        simple_metrics = self._test_simple_method(code, vuln_results, ground_truth_lines)
        results['simple'] = simple_metrics
        # Test Optimal Method
        logger.info(" Testing Optimal Slicing Method...")
        optimal_metrics = self._test_optimal_method(code, vuln_results, ast_data, ground_truth_lines)
        results['optimal'] = optimal_metrics
        # Print comparison
        self._print_comparison(results)
        return results
    def _test_simple_method(
        self,
        code: str,
        vuln_results: Dict[str, List[Dict]],
        ground_truth_lines: Optional[List[int]] = None
    ) -> ComparisonMetrics:
        """Test simple regex-based method"""
        try:
            start_time = time.time()
            # Run simple extraction
            sliced_code = self._extract_vulnerable_functions_simple(code, vuln_results)
            execution_time = time.time() - start_time
            if not sliced_code:
                return ComparisonMetrics(
                    method_name="Simple (Regex)",
                    execution_time=execution_time,
                    original_lines=len(code.split('\n')),
                    sliced_lines=0,
                    reduction_ratio=1.0,
                    precision_score=0.0,
                    completeness_score=0.0,
                    success=False,
                    error_message="No functions extracted"
                )
            # Calculate metrics
            original_lines = len([l for l in code.split('\n') if l.strip()])
            sliced_lines = len([l for l in sliced_code.split('\n') if l.strip()])
            reduction_ratio = 1 - (sliced_lines / original_lines) if original_lines > 0 else 0
            # Quality metrics (nếu có ground truth)
            precision, completeness = self._calculate_quality_metrics(
                sliced_code, code, ground_truth_lines
            )
            return ComparisonMetrics(
                method_name="Simple (Regex)",
                execution_time=execution_time,
                original_lines=original_lines,
                sliced_lines=sliced_lines,
                reduction_ratio=reduction_ratio,
                precision_score=precision,
                completeness_score=completeness,
                success=True
            )
        except Exception as e:
            logger.error(f"Simple method failed: {e}")
            return ComparisonMetrics(
                method_name="Simple (Regex)",
                execution_time=0.0,
                original_lines=len(code.split('\n')),
                sliced_lines=0,
                reduction_ratio=0.0,
                precision_score=0.0,
                completeness_score=0.0,
                success=False,
                error_message=str(e)
            )
    def _test_optimal_method(
        self,
        code: str,
        vuln_results: Dict[str, List[Dict]],
        ast_data: Optional[Dict],
        ground_truth_lines: Optional[List[int]] = None
    ) -> ComparisonMetrics:
        """Test optimal SDG-based method"""
        try:
            start_time = time.time()
            # Run optimal slicing
            sliced_code, metrics = self.optimal_integration.slice_vulnerable_code(
                code, vuln_results, ast_data
            )
            execution_time = time.time() - start_time
            if not sliced_code or not metrics:
                return ComparisonMetrics(
                    method_name="Optimal (SDG)",
                    execution_time=execution_time,
                    original_lines=len(code.split('\n')),
                    sliced_lines=0,
                    reduction_ratio=0.0,
                    precision_score=0.0,
                    completeness_score=0.0,
                    success=False,
                    error_message="Slicing failed"
                )
            # Quality metrics
            precision, completeness = self._calculate_quality_metrics(
                sliced_code, code, ground_truth_lines
            )
            return ComparisonMetrics(
                method_name="Optimal (SDG)",
                execution_time=metrics.total_time,
                original_lines=metrics.original_lines,
                sliced_lines=metrics.sliced_lines,
                reduction_ratio=metrics.reduction_ratio,
                precision_score=precision,
                completeness_score=completeness,
                success=True
            )
        except Exception as e:
            logger.error(f"Optimal method failed: {e}")
            return ComparisonMetrics(
                method_name="Optimal (SDG)",
                execution_time=0.0,
                original_lines=len(code.split('\n')),
                sliced_lines=0,
                reduction_ratio=0.0,
                precision_score=0.0,
                completeness_score=0.0,
                success=False,
                error_message=str(e)
            )
    def _extract_vulnerable_functions_simple(
        self,
        code: str,
        vuln_results: Dict[str, List[Dict]]
    ) -> Optional[str]:
        """
        Simple regex-based extraction (từ main.py)
        """
        if not code.strip() or not vuln_results:
            return None
        vulnerable_funcs = [
            func_name for func_name, vulns in vuln_results.items()
            if vulns
        ]
        if not vulnerable_funcs:
            return None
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
                if end:
                    extracted.append(code[start:end])
            except Exception as e:
                logger.warning(f"Failed to extract function {func_name}: {e}")
                continue
        return '\n\n'.join(extracted) if extracted else None
    def _calculate_quality_metrics(
        self,
        sliced_code: str,
        original_code: str,
        ground_truth_lines: Optional[List[int]] = None
    ) -> Tuple[float, float]:
        """
        Calculate precision and completeness
        Returns:
            (precision, completeness)
        """
        if not ground_truth_lines:
            # Không có ground truth, return placeholder
            return 0.0, 0.0
        # Extract line numbers from sliced code
        sliced_line_numbers = set()
        for line in sliced_code.split('\n'):
            # Look for "// Line XXX" annotations
            match = re.search(r'//\s*Line\s+(\d+)', line)
            if match:
                sliced_line_numbers.add(int(match.group(1)))
        ground_truth_set = set(ground_truth_lines)
        # Precision: bao nhiêu lines trong slice là relevant
        if len(sliced_line_numbers) > 0:
            true_positives = len(sliced_line_numbers.intersection(ground_truth_set))
            precision = true_positives / len(sliced_line_numbers)
        else:
            precision = 0.0
        # Completeness: bao nhiêu relevant lines được bao gồm
        if len(ground_truth_set) > 0:
            true_positives = len(sliced_line_numbers.intersection(ground_truth_set))
            completeness = true_positives / len(ground_truth_set)
        else:
            completeness = 1.0  # No ground truth = 100% complete
        return precision, completeness
    def _print_comparison(self, results: Dict[str, ComparisonMetrics]):
        """Print formatted comparison"""
        print("\n" + "="*80)
        print("SLICING PERFORMANCE COMPARISON")
        print("="*80)
        for method_name, metrics in results.items():
            print(f"\n{metrics.method_name}:")
            print(f"  Status: {' SUCCESS' if metrics.success else ' FAILED'}")
            if metrics.success:
                print(f"  Execution Time: {metrics.execution_time:.3f}s")
                print(f"  Original Lines: {metrics.original_lines}")
                print(f"  Sliced Lines: {metrics.sliced_lines}")
                print(f"  Reduction: {metrics.reduction_ratio:.1%}")
                if metrics.precision_score > 0 or metrics.completeness_score > 0:
                    print(f"  Precision: {metrics.precision_score:.1%}")
                    print(f"  Completeness: {metrics.completeness_score:.1%}")
            else:
                print(f"  Error: {metrics.error_message}")
        # Winner analysis
        print("\n" + "-"*80)
        print("ANALYSIS:")
        if results['simple'].success and results['optimal'].success:
            # Speed (handle division by zero)
            simple_time = max(results['simple'].execution_time, 0.0001)  # Minimum 0.1ms
            optimal_time = max(results['optimal'].execution_time, 0.0001)
            if simple_time < optimal_time:
                speedup = optimal_time / simple_time
                print(f"   Simple is {speedup:.1f}x FASTER")
            else:
                speedup = simple_time / optimal_time
                print(f"   Optimal is {speedup:.1f}x FASTER")
            # Reduction
            if results['optimal'].reduction_ratio > results['simple'].reduction_ratio:
                diff = results['optimal'].reduction_ratio - results['simple'].reduction_ratio
                print(f"  Optimal reduces {diff:.1%} MORE code")
            else:
                diff = results['simple'].reduction_ratio - results['optimal'].reduction_ratio
                print(f"  Simple reduces {diff:.1%} MORE code")
            # Quality
            if results['optimal'].precision_score > results['simple'].precision_score:
                print(f"  Optimal has BETTER precision "
                      f"({results['optimal'].precision_score:.1%} vs {results['simple'].precision_score:.1%})")
            elif results['simple'].precision_score > 0:
                print(f"   Simple has BETTER precision "
                      f"({results['simple'].precision_score:.1%} vs {results['optimal'].precision_score:.1%})")
        print("="*80 + "\n")
def batch_comparison(
    test_files: List[Tuple[str, Dict, Optional[Dict]]],
    output_file: Optional[str] = None
) -> List[Dict[str, ComparisonMetrics]]:
    """
    Chạy comparison trên nhiều files
    Args:
        test_files: List of (code, vuln_results, ast_data)
        output_file: File để save results (JSON)
    Returns:
        List of comparison results
    """
    comparator = SlicingComparator()
    all_results = []
    print(f"\n🔬 Running batch comparison on {len(test_files)} files...\n")
    for idx, (code, vuln_results, ast_data) in enumerate(test_files, 1):
        print(f"Processing file {idx}/{len(test_files)}...")
        try:
            results = comparator.compare_methods(code, vuln_results, ast_data)
            all_results.append(results)
        except Exception as e:
            logger.error(f"Comparison failed for file {idx}: {e}")
            all_results.append({
                'simple': ComparisonMetrics(
                    method_name="Simple (Regex)",
                    execution_time=0.0,
                    original_lines=0,
                    sliced_lines=0,
                    reduction_ratio=0.0,
                    precision_score=0.0,
                    completeness_score=0.0,
                    success=False,
                    error_message=str(e)
                ),
                'optimal': ComparisonMetrics(
                    method_name="Optimal (SDG)",
                    execution_time=0.0,
                    original_lines=0,
                    sliced_lines=0,
                    reduction_ratio=0.0,
                    precision_score=0.0,
                    completeness_score=0.0,
                    success=False,
                    error_message=str(e)
                )
            })
    # Aggregate statistics
    print("\n" + "="*80)
    print("AGGREGATE STATISTICS")
    print("="*80)
    simple_times = [r['simple'].execution_time for r in all_results if r['simple'].success]
    optimal_times = [r['optimal'].execution_time for r in all_results if r['optimal'].success]
    if simple_times and optimal_times:
        print(f"\nSimple Method:")
        print(f"  Success Rate: {len(simple_times)}/{len(all_results)} ({len(simple_times)/len(all_results):.1%})")
        print(f"  Avg Time: {sum(simple_times)/len(simple_times):.3f}s")
        print(f"\nOptimal Method:")
        print(f"  Success Rate: {len(optimal_times)}/{len(all_results)} ({len(optimal_times)/len(all_results):.1%})")
        print(f"  Avg Time: {sum(optimal_times)/len(optimal_times):.3f}s")
        # Handle division by zero
        total_simple = max(sum(simple_times), 0.0001)
        total_optimal = max(sum(optimal_times), 0.0001)
        speedup = total_optimal / total_simple
        if speedup > 1:
            print(f"\n Simple is {speedup:.1f}x faster on average")
        else:
            print(f"\n Optimal is {1/speedup:.1f}x faster on average")
    # Save to file if specified
    if output_file:
        with open(output_file, 'w') as f:
            json_results = []
            for results in all_results:
                json_results.append({
                    'simple': asdict(results['simple']),
                    'optimal': asdict(results['optimal'])
                })
            json.dump(json_results, f, indent=2)
        print(f"\n Results saved to {output_file}")
    return all_results
if __name__ == "__main__":
    # Test example
    logging.basicConfig(level=logging.INFO)
    test_code = """
pragma solidity ^0.8.0;
contract VulnerableExample {
    uint public balance;
    address public owner;
    constructor() {
        owner = msg.sender;
        balance = 0;
    }
    function deposit() public payable {
        balance += msg.value;  // Line 14
    }
    function withdraw(uint amount) public {
        require(msg.sender == owner, "Not owner");
        require(amount <= balance, "Insufficient balance");
        // Vulnerable: No reentrancy guard
        (bool success, ) = msg.sender.call{value: amount}("");  // Line 21
        require(success, "Transfer failed");
        balance -= amount;  // Line 24
    }
    function getBalance() public view returns (uint) {
        return balance;
    }
}
    """
    test_vulns = {
        'withdraw': [
            {
                'type': 'reentrancy',
                'line': 21,
                'details': {'variable': 'balance'}
            }
        ]
    }
    print("\n TESTING COMPARISON MODULE\n")
    comparator = SlicingComparator()
    results = comparator.compare_methods(
        test_code,
        test_vulns,
        ground_truth_lines=[14, 18, 19, 21, 24]
    )
    print("\n Comparison test complete!")