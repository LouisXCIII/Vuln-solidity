import os
import re
import logging
import time
from typing import List, Tuple, Optional
from pathlib import Path
from datetime import datetime

# =========================================
# Setup logging
# =========================================
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)


class SolidityFileFilter:
    """
    Phát hiện và lọc các file .sol không có nội dung smart contract thực sự.
    Phiên bản cải tiến với progress tracking và timeout.
    """
    
    # Các từ khóa chính của Solidity để định nghĩa smart contract
    CONTRACT_KEYWORDS = [
        r'\bcontract\s+\w+',      # contract MyContract
        r'\babstract\s+contract', # abstract contract
        r'\binterface\s+\w+',     # interface IMyInterface
        r'\blibrary\s+\w+',       # library MyLibrary
    ]
    
    def __init__(self, max_file_size_mb: float = 10.0):
        """
        Args:
            max_file_size_mb: Kích thước file tối đa để xử lý (MB)
        """
        self.max_file_size = max_file_size_mb * 1024 * 1024  # Convert to bytes
        self.stats = {
            'total_files': 0,
            'valid_contracts': 0,
            'invalid_files': 0,
            'empty_files': 0,
            'too_large_files': 0,
            'error_files': 0,
            'files_to_remove': []
        }
        self.start_time = None
    
    def remove_comments_fast(self, source: str) -> str:
        """
        Loại bỏ comments nhanh hơn - chỉ xử lý đủ để detect contract.
        """
        # Quick pass: remove single-line comments
        lines = source.split('\n')
        result_lines = []
        
        for line in lines:
            # Find // and remove everything after it (simple approach)
            idx = line.find('//')
            if idx != -1:
                # Check if it's not inside a string (simple check)
                before = line[:idx]
                if before.count('"') % 2 == 0 and before.count("'") % 2 == 0:
                    line = line[:idx]
            result_lines.append(line)
        
        result = '\n'.join(result_lines)
        
        # Remove multi-line comments
        result = re.sub(r'/\*.*?\*/', '', result, flags=re.DOTALL)
        
        return result
    
    def has_contract_definition(self, source: str) -> Tuple[bool, str]:
        """
        Kiểm tra xem file có chứa định nghĩa contract/interface/library không.
        """
        # Remove comments
        cleaned = self.remove_comments_fast(source)
        
        # Check if file is empty after removing comments
        stripped = cleaned.strip()
        if not stripped:
            return False, "Empty after removing comments"
        
        if len(stripped) < 10:
            return False, "Too short to be a valid contract"
        
        # Check for contract keywords
        for pattern in self.CONTRACT_KEYWORDS:
            if re.search(pattern, cleaned, re.IGNORECASE):
                return True, "Valid contract found"
        
        # Check for pragma only
        has_pragma = bool(re.search(r'\bpragma\s+solidity', cleaned, re.IGNORECASE))
        has_import = bool(re.search(r'\bimport\s+', cleaned, re.IGNORECASE))
        
        if has_pragma and not has_import:
            return False, "Only pragma, no contract"
        
        if has_import:
            return False, "Only imports, no contract"
        
        return False, "No contract definition found"
    
    def analyze_file(self, filepath: str) -> Tuple[bool, str]:
        """
        Phân tích một file Solidity với timeout và size limit.
        """
        try:
            # Check file size
            file_size = os.path.getsize(filepath)
            if file_size > self.max_file_size:
                size_mb = file_size / (1024 * 1024)
                return False, f"File too large ({size_mb:.2f}MB)"
            
            if file_size == 0:
                return False, "Empty file"
            
            # Read file
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            if not content.strip():
                return False, "Empty content"
            
            # Check for contract definition
            return self.has_contract_definition(content)
            
        except UnicodeDecodeError:
            return False, "Unicode decode error"
        except Exception as e:
            logger.error(f"Error analyzing {filepath}: {str(e)}")
            return False, f"Error: {str(e)}"
    
    def count_sol_files(self, directory: str) -> int:
        """Đếm tổng số file .sol để hiển thị progress."""
        count = 0
        for root, _, files in os.walk(directory):
            count += sum(1 for f in files if f.lower().endswith('.sol'))
        return count
    
    def scan_directory(self, directory: str, verbose: bool = True) -> List[Tuple[str, bool, str]]:
        """
        Quét thư mục với progress tracking.
        """
        results = []
        
        if not os.path.exists(directory):
            logger.error(f"Directory does not exist: {directory}")
            return results
        
        logger.info(f"Scanning directory: {directory}")
        
        # Count total files first
        if verbose:
            logger.info("Counting .sol files...")
            total_files = self.count_sol_files(directory)
            logger.info(f"Found {total_files} .sol files to process")
        
        self.start_time = time.time()
        processed = 0
        
        for root, _, files in os.walk(directory):
            sol_files = [f for f in files if f.lower().endswith('.sol')]
            
            for fname in sol_files:
                filepath = os.path.join(root, fname)
                self.stats['total_files'] += 1
                processed += 1
                
                # Progress update
                if verbose and processed % 10 == 0:
                    elapsed = time.time() - self.start_time
                    rate = processed / elapsed if elapsed > 0 else 0
                    eta = (total_files - processed) / rate if rate > 0 else 0
                    logger.info(f"Progress: {processed}/{total_files} files "
                              f"({100*processed/total_files:.1f}%) - "
                              f"Rate: {rate:.1f} files/sec - "
                              f"ETA: {eta:.0f}s")
                
                # Analyze file
                try:
                    is_valid, reason = self.analyze_file(filepath)
                    results.append((filepath, is_valid, reason))
                    
                    if is_valid:
                        self.stats['valid_contracts'] += 1
                    else:
                        self.stats['invalid_files'] += 1
                        self.stats['files_to_remove'].append((filepath, reason))
                        
                        if "empty" in reason.lower():
                            self.stats['empty_files'] += 1
                        elif "too large" in reason.lower():
                            self.stats['too_large_files'] += 1
                        elif "error" in reason.lower():
                            self.stats['error_files'] += 1
                
                except Exception as e:
                    logger.error(f"Unexpected error processing {filepath}: {str(e)}")
                    self.stats['error_files'] += 1
                    results.append((filepath, False, f"Unexpected error: {str(e)}"))
        
        elapsed = time.time() - self.start_time
        logger.info(f"Scan completed in {elapsed:.2f} seconds")
        
        return results
    
    def remove_invalid_files(self, directory: str, dry_run: bool = True, verbose: bool = True) -> None:
        """
        Xóa các file không hợp lệ với progress tracking.
        """
        logger.info("=" * 80)
        logger.info("STARTING FILE SCAN")
        logger.info("=" * 80)
        
        results = self.scan_directory(directory, verbose=verbose)
        
        if not results:
            logger.warning("No Solidity files found")
            return
        
        # Print summary
        logger.info("\n" + "=" * 80)
        logger.info("SCAN RESULTS")
        logger.info("=" * 80)
        logger.info(f"Total .sol files: {self.stats['total_files']}")
        logger.info(f"Valid contracts: {self.stats['valid_contracts']}")
        logger.info(f"Invalid files: {self.stats['invalid_files']}")
        logger.info(f"  - Empty files: {self.stats['empty_files']}")
        logger.info(f"  - Too large files: {self.stats['too_large_files']}")
        logger.info(f"  - Error files: {self.stats['error_files']}")
        logger.info("=" * 80)
        
        if self.stats['invalid_files'] == 0:
            logger.info("✅ All files are valid contracts!")
            return
        
        # Group by reason
        reason_groups = {}
        for filepath, reason in self.stats['files_to_remove']:
            if reason not in reason_groups:
                reason_groups[reason] = []
            reason_groups[reason].append(filepath)
        
        # Print grouped invalid files
        logger.info("\nINVALID FILES BY REASON:")
        logger.info("-" * 80)
        for reason, filepaths in reason_groups.items():
            logger.info(f"\n{reason} ({len(filepaths)} files):")
            for filepath in filepaths[:5]:  # Show first 5
                rel_path = os.path.relpath(filepath, directory)
                logger.info(f"  - {rel_path}")
            if len(filepaths) > 5:
                logger.info(f"  ... and {len(filepaths) - 5} more files")
        
        if dry_run:
            logger.info("\n" + "=" * 80)
            logger.info("🔍 DRY RUN MODE - No files will be deleted")
            logger.info("=" * 80)
            logger.info(f"To delete these {self.stats['invalid_files']} files, run with dry_run=False")
        else:
            logger.info("\n" + "=" * 80)
            logger.info("⚠️  DELETING FILES...")
            logger.info("=" * 80)
            
            deleted_count = 0
            failed_count = 0
            total = len(self.stats['files_to_remove'])
            
            for idx, (filepath, reason) in enumerate(self.stats['files_to_remove'], 1):
                try:
                    if verbose and idx % 10 == 0:
                        logger.info(f"Deleting: {idx}/{total} ({100*idx/total:.1f}%)")
                    
                    os.remove(filepath)
                    deleted_count += 1
                    
                except Exception as e:
                    failed_count += 1
                    logger.error(f"❌ Failed to delete {filepath}: {str(e)}")
            
            logger.info("=" * 80)
            logger.info(f"✅ Deleted: {deleted_count} files")
            if failed_count > 0:
                logger.info(f"❌ Failed: {failed_count} files")
            logger.info("=" * 80)
    
    def generate_report(self, directory: str, output_file: str = "filter_report.txt") -> None:
        """
        Tạo báo cáo chi tiết.
        """
        logger.info("Generating detailed report...")
        results = self.scan_directory(directory, verbose=False)
        
        if not results:
            logger.warning("No results to report")
            return
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("=" * 80 + "\n")
            f.write("SOLIDITY FILE FILTER REPORT\n")
            f.write("=" * 80 + "\n\n")
            f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Directory: {directory}\n\n")
            
            f.write(f"Total files scanned: {self.stats['total_files']}\n")
            f.write(f"Valid contracts: {self.stats['valid_contracts']}\n")
            f.write(f"Invalid files: {self.stats['invalid_files']}\n")
            f.write(f"  - Empty files: {self.stats['empty_files']}\n")
            f.write(f"  - Too large: {self.stats['too_large_files']}\n")
            f.write(f"  - Errors: {self.stats['error_files']}\n\n")
            
            # Group by reason
            reason_groups = {}
            for filepath, reason in self.stats['files_to_remove']:
                if reason not in reason_groups:
                    reason_groups[reason] = []
                reason_groups[reason].append(filepath)
            
            f.write("\nINVALID FILES BY REASON:\n")
            f.write("=" * 80 + "\n\n")
            
            for reason, filepaths in sorted(reason_groups.items()):
                f.write(f"{reason} ({len(filepaths)} files):\n")
                f.write("-" * 80 + "\n")
                for filepath in sorted(filepaths):
                    rel_path = os.path.relpath(filepath, directory)
                    f.write(f"  {rel_path}\n")
                f.write("\n")
        
        logger.info(f"✅ Report saved to: {output_file}")


def main():
    """
    Main function với progress tracking.
    """
    # ✅ CẤU HÌNH
    target_directory = "/home/deployer/Desktop/projectAI/buildVocab/SourceCodesCleaned"
    
    # Tùy chọn
    dry_run = False          # Đặt False để thực sự xóa file
    generate_report = True  # Tạo báo cáo chi tiết
    verbose = True          # Hiển thị progress chi tiết
    max_file_size_mb = 10.0 # Bỏ qua file lớn hơn 10MB
    
    logger.info("=" * 80)
    logger.info("SOLIDITY FILE FILTER - Enhanced Version")
    logger.info("=" * 80)
    logger.info(f"Target directory: {target_directory}")
    logger.info(f"Mode: {'DRY RUN (preview only)' if dry_run else 'DELETE MODE'}")
    logger.info(f"Max file size: {max_file_size_mb}MB")
    logger.info(f"Verbose: {verbose}")
    logger.info("=" * 80)
    
    try:
        filter_obj = SolidityFileFilter(max_file_size_mb=max_file_size_mb)
        
        # Remove invalid files
        filter_obj.remove_invalid_files(directory=target_directory, 
                                        dry_run=dry_run,
                                        verbose=verbose)
        
        # Generate report if requested
        if generate_report:
            report_file = os.path.join(
                os.path.dirname(target_directory) or ".", 
                "filter_report.txt"
            )
            filter_obj.generate_report(target_directory, report_file)
        
        logger.info("\n✅ Processing completed successfully")
        
    except KeyboardInterrupt:
        logger.warning("\n⚠️  Processing interrupted by user")
    except Exception as e:
        logger.error(f"\n❌ Fatal error: {str(e)}")
        import traceback
        traceback.print_exc()
        raise


if __name__ == "__main__":
    main()