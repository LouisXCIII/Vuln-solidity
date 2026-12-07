import os
import re
import json
import logging
from typing import List, Tuple, Dict, Any, Optional
from io import StringIO

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)


# 1) SolidityCleaner – strip non-executable

class SolidityCleaner:
    """
    Comment-only remover with *correct index mapping* even after optional whitespace tweaks.

    Pass 1:
      - Removes //, ///, /* ... */ comments
      - Preserves ALL non-comment chars, including inline spaces & indentation
      - Preserves strings verbatim (with escapes)
      - Produces: text1, old_to_new1 (orig -> text1)

    Pass 2 (optional, mapping-aware):
      - Strip trailing spaces/tabs/CR per line
      - Collapse runs of blank lines to at most `max_blanklines`
      - Produces: final_text, old_to_new (orig -> final_text)
    """

    def __init__(self,
                 collapse_blanklines: bool = True,
                 max_blanklines: int = 1,
                 strip_trailing_ws: bool = True,
                 eol: str = "\n"):
        self.collapse_blanklines = collapse_blanklines
        self.max_blanklines = max_blanklines
        self.strip_trailing_ws = strip_trailing_ws
        self.eol = eol
        self.stats = {
            'comments_removed': 0,
            'lines_removed': 0,
            'original_size': 0,
            'cleaned_size': 0
        }

    def clean_with_map(self, source: str) -> Tuple[str, List[int]]:
        """
        Clean source code and return mapping.
        
        Args:
            source: Original Solidity source code
            
        Returns:
            Tuple of (cleaned_text, index_mapping)
            
        Raises:
            ValueError: If source is empty or invalid
        """
        if not source:
            logger.warning("Empty source provided to cleaner")
            return "", []
        
        self.stats['original_size'] = len(source)
        
        try:
            # remove comments, keep everything else exactly
            n = len(source)
            i = 0
            out_chars: List[str] = []
            old_to_new1 = [-1] * n

            in_sl_comment = False
            in_ml_comment = False
            in_string = False
            quote = None
            comment_count = 0

            while i < n:
                ch = source[i]
                nxt = source[i + 1] if i + 1 < n else ""

                # inside string
                if in_string:
                    out_idx = len(out_chars)
                    out_chars.append(ch)
                    old_to_new1[i] = out_idx
                    if ch == "\\" and i + 1 < n:
                        i += 1
                        out_idx = len(out_chars)
                        out_chars.append(source[i])
                        old_to_new1[i] = out_idx
                    elif ch == quote:
                        in_string = False
                        quote = None
                    i += 1
                    continue

                # single-line comment
                if in_sl_comment:
                    if ch == "\n":
                        in_sl_comment = False
                        out_idx = len(out_chars)
                        out_chars.append("\n")
                        old_to_new1[i] = out_idx
                        comment_count += 1
                    i += 1
                    continue

                # multi-line comment
                if in_ml_comment:
                    if ch == "\n":
                        #  preserve line breaks inside multi-line comments
                        out_idx = len(out_chars)
                        out_chars.append("\n")
                        old_to_new1[i] = out_idx
                        i += 1
                        continue

                    if ch == "*" and nxt == "/":
                        in_ml_comment = False
                        comment_count += 1
                        i += 2
                        continue

                    # skip all other chars in the comment
                    i += 1
                    continue

                # detect new comment
                if ch == "/" and nxt == "/":
                    in_sl_comment = True
                    i += 2
                    continue
                if ch == "/" and nxt == "*":
                    in_ml_comment = True
                    i += 2
                    continue

                # detect string start
                if ch in ("'", '"'):
                    in_string = True
                    quote = ch
                    out_idx = len(out_chars)
                    out_chars.append(ch)
                    old_to_new1[i] = out_idx
                    i += 1
                    continue

                # normal character (INCLUDING spaces/tabs/indentation!)
                out_idx = len(out_chars)
                out_chars.append(ch)
                old_to_new1[i] = out_idx
                i += 1

            # Check for unclosed strings or comments
            if in_string:
                logger.warning(f"Unclosed string detected (quote: {quote})")
            if in_ml_comment:
                logger.warning("Unclosed multi-line comment detected")

            text1 = "".join(out_chars)
            self.stats['comments_removed'] = comment_count

            # If no whitespace normalization requested, we're done.
            if not (self.strip_trailing_ws or self.collapse_blanklines):
                # Normalize EOL if requested
                if self.eol != "\n":
                    text1 = text1.replace("\r\n", "\n").replace("\r", "\n").replace("\n", self.eol)
                self.stats['cleaned_size'] = len(text1)
                return text1, old_to_new1

            # mapping-aware trimming & blank-line collapse
            # Work with LF internally
            t = text1.replace("\r\n", "\n").replace("\r", "\n")
            L = len(t)

            # keep_mask over text1 indices (True = keep this char)
            keep = [True] * L

            # (A) Strip trailing spaces/tabs on each line
            if self.strip_trailing_ws:
                start = 0
                while start <= L:
                    # find end of line
                    end = t.find("\n", start)
                    if end == -1:
                        end = L
                        line_end = end
                    else:
                        line_end = end  # '\n' lives at index end
                    # strip trailing spaces/tabs/CR before line_end
                    j = line_end - 1
                    while j >= start and t[j] in (" ", "\t", "\r"):
                        keep[j] = False
                        j -= 1
                    if end == L:
                        break
                    start = end + 1

            # (B) Collapse blank lines to at most max_blanklines
            lines_removed = 0
            if self.collapse_blanklines:
                max_blank = max(0, int(self.max_blanklines))

                # Split line spans
                lines: List[Tuple[int, int, bool]] = []
                start = 0
                while start <= L:
                    end = t.find("\n", start)
                    if end == -1:
                        end = L
                        has_nl = False
                    else:
                        has_nl = True
                    # check if line is blank
                    any_kept_non_ws = False
                    for k in range(start, end):
                        if keep[k] and not t[k].isspace():
                            any_kept_non_ws = True
                            break
                    is_blank = not any_kept_non_ws
                    lines.append((start, end, is_blank))
                    if end == L:
                        break
                    start = end + 1

                # Enforce blank line cap
                blank_run = 0
                for (ls, le, is_blank) in lines:
                    has_nl = (le < L and t[le:le+1] == "\n")
                    if is_blank:
                        blank_run += 1
                        if blank_run > max_blank:
                            # drop all kept whitespace in this line
                            for k in range(ls, le):
                                keep[k] = False
                            if has_nl:
                                keep[le] = False
                            lines_removed += 1
                    else:
                        blank_run = 0

            self.stats['lines_removed'] = lines_removed

            # Build map text1 -> final and compose with old_to_new1
            text1_to_final = [-1] * L
            final_chars: List[str] = []
            for idx in range(L):
                if keep[idx]:
                    text1_to_final[idx] = len(final_chars)
                    final_chars.append(t[idx])

            final_text = "".join(final_chars)

            # Compose: orig -> text1 (old_to_new1) and text1 -> final (text1_to_final)
            old_to_final = [-1] * n
            for orig_idx, t1_idx in enumerate(old_to_new1):
                if t1_idx != -1:
                    f_idx = text1_to_final[t1_idx]
                    if f_idx != -1:
                        old_to_final[orig_idx] = f_idx

            # Normalize EOLs if requested
            if self.eol != "\n":
                final_text = final_text.replace("\n", self.eol)

            self.stats['cleaned_size'] = len(final_text)
            return final_text, old_to_final
            
        except Exception as e:
            logger.error(f"Error during cleaning: {str(e)}")
            raise

    def validate_mapping(self, source: str, cleaned: str, mapping: List[int]) -> bool:
        """
        Validate that the mapping is correct.
        
        Args:
            source: Original source code
            cleaned: Cleaned source code
            mapping: Index mapping from source to cleaned
            
        Returns:
            True if mapping is valid, False otherwise
        """
        try:
            for i, j in enumerate(mapping):
                if j != -1:
                    if j >= len(cleaned):
                        logger.error(f"Mapping error: index {j} out of bounds at position {i}")
                        return False
                    if source[i] != cleaned[j]:
                        logger.error(f"Mapping mismatch at {i}: '{source[i]}' != '{cleaned[j]}'")
                        return False
            return True
        except Exception as e:
            logger.error(f"Validation error: {str(e)}")
            return False

    def get_stats(self) -> Dict[str, Any]:
        """Return cleaning statistics."""
        reduction = 0
        if self.stats['original_size'] > 0:
            reduction = (1 - self.stats['cleaned_size'] / self.stats['original_size']) * 100
        return {
            **self.stats,
            'size_reduction_percent': round(reduction, 2)
        }

# 2) Reindenter – whitespace-only formatting with index maps

class Reindenter:
    """
    Reindent/newline normalize without changing token order.
    - Brace-based indentation
    - Newlines around { } ; (except ; inside for(...))
    - Optional tab->spaces
    - Normalize EOLs
    Returns formatted code + clean_to_fmt + fmt_to_clean maps.
    """

    def __init__(self,
                 indent_size: int = 4,
                 tab_width: int = 4,
                 use_spaces: bool = True,
                 eol: str = "\n",
                 max_blanklines: int = 1):
        self.indent_size = indent_size
        self.tab_width = tab_width
        self.use_spaces = use_spaces
        self.eol = eol
        self.max_blanklines = max_blanklines
        self.stats = {
            'lines_formatted': 0,
            'indent_changes': 0
        }

    def format_with_map(self, cleaned: str) -> Tuple[str, List[int], List[int]]:
        """
        Format cleaned code with indentation.
        
        Args:
            cleaned: Cleaned source code
            
        Returns:
            Tuple of (formatted_code, clean_to_fmt_map, fmt_to_clean_map)
            
        Raises:
            ValueError: If cleaned code is empty or invalid
        """
        if not cleaned:
            logger.warning("Empty code provided to formatter")
            return "", [], []
        
        try:
            normalized = cleaned.replace("\r\n", "\n").replace("\r", "\n")

            i = 0
            n = len(normalized)
            out: List[str] = []
            clean_to_fmt = [-1] * n
            fmt_to_clean: List[int] = []

            indent = 0
            at_line_start = True
            blank_run = 0
            line_count = 0

            # Track whether we consumed a whitespace run
            pending_space = False

            def _is_wordish(ch: str) -> bool:
                return ch.isalnum() or ch == "_"

            def put_inserted(ch: str):
                out.append(ch)
                fmt_to_clean.append(-1)
                return len(out) - 1

            def put_char_from_clean(idx: int, ch: str):
                nonlocal pending_space
                if pending_space and not at_line_start:
                    prev = out[-1] if out else ""
                    if _is_wordish(prev) and _is_wordish(ch):
                        put_inserted(" ")
                    pending_space = False

                out.append(ch)
                out_idx = len(out) - 1
                clean_to_fmt[idx] = out_idx
                fmt_to_clean.append(idx)
                return out_idx

            def put_indent():
                nonlocal at_line_start, pending_space
                if at_line_start:
                    spaces = self.indent_size * indent
                    if spaces > 0:
                        if self.use_spaces:
                            for _ in range(spaces):
                                put_inserted(" ")
                        else:
                            tabs = spaces // self.tab_width
                            rem = spaces % self.tab_width
                            for _ in range(tabs):
                                put_inserted("\t")
                            for _ in range(rem):
                                put_inserted(" ")
                        self.stats['indent_changes'] += 1
                    at_line_start = False
                    pending_space = False

            def lookahead_for_header(start_idx: int) -> bool:
                # Is this ';' inside a for(...) header?
                j = start_idx
                while j > 0 and normalized[j-1].isspace():
                    j -= 1
                k = j - 1
                while k >= 0 and (normalized[k].isalnum() or normalized[k] == "_"):
                    k -= 1
                token = normalized[k+1:j]
                return token == "for"

            paren_depth = 0
            in_string = False
            quote = None

            while i < n:
                ch = normalized[i]
                nxt = normalized[i+1] if i+1 < n else ""

                # strings (verbatim)
                if in_string:
                    if at_line_start:
                        put_indent()
                    put_char_from_clean(i, ch)
                    if ch == "\\" and i+1 < n:
                        i += 1
                        put_char_from_clean(i, normalized[i])
                    elif ch == quote:
                        in_string = False
                        quote = None
                    i += 1
                    continue

                # toggle string
                if ch in ("'", '"'):
                    if at_line_start:
                        put_indent()
                    put_char_from_clean(i, ch)
                    in_string = True
                    quote = ch
                    i += 1
                    continue

                # whitespace handling
                if ch in (" ", "\t"):
                    pending_space = True
                    i += 1
                    continue

                if ch == "\n":
                    pending_space = False
                    blank_run += 1
                    if blank_run <= self.max_blanklines:
                        put_inserted("\n")
                        line_count += 1
                    at_line_start = True
                    i += 1
                    continue

                # non-whitespace
                blank_run = 0

                if ch == "{":
                    if at_line_start:
                        put_indent()
                    put_char_from_clean(i, ch)
                    put_inserted("\n")
                    at_line_start = True
                    indent += 1
                    i += 1
                    continue

                if ch == "}":
                    if not at_line_start:
                        put_inserted("\n")
                    indent = max(0, indent - 1)
                    put_indent()
                    put_char_from_clean(i, ch)
                    put_inserted("\n")
                    at_line_start = True
                    i += 1
                    continue

                if ch == "(":
                    if at_line_start:
                        put_indent()
                    put_char_from_clean(i, ch)
                    paren_depth += 1
                    i += 1
                    continue

                if ch == ")":
                    if at_line_start:
                        put_indent()
                    put_char_from_clean(i, ch)
                    paren_depth = max(0, paren_depth - 1)
                    i += 1
                    continue

                if ch == ";":
                    if at_line_start:
                        put_indent()
                    # inside for(...) header? keep on same line
                    if paren_depth > 0 and lookahead_for_header(i):
                        put_char_from_clean(i, ch)
                    else:
                        put_char_from_clean(i, ch)
                        put_inserted("\n")
                        at_line_start = True
                    i += 1
                    continue

                # default: normal token char
                if at_line_start:
                    put_indent()
                put_char_from_clean(i, ch)
                i += 1

            # Check for unclosed strings
            if in_string:
                logger.warning(f"Unclosed string in formatted code (quote: {quote})")

            formatted_unified = "".join(out)
            if self.eol != "\n":
                formatted = formatted_unified.replace("\n", self.eol)
            else:
                formatted = formatted_unified

            self.stats['lines_formatted'] = line_count
            return formatted, clean_to_fmt, fmt_to_clean
            
        except Exception as e:
            logger.error(f"Error during formatting: {str(e)}")
            raise

    def get_stats(self) -> Dict[str, Any]:
        """Return formatting statistics."""
        return dict(self.stats)

# Folder utility (improved)

def clean_and_reindent_folder(input_dir: str,
                              out_dir: str,
                              cleaner_opts: Optional[dict] = None,
                              reindent_opts: Optional[dict] = None,
                              dry_run: bool = False,
                              validate: bool = False):
    """
    Process all Solidity files in a directory.
    
    Args:
        input_dir: Source directory
        out_dir: Output directory
        cleaner_opts: Options for SolidityCleaner
        reindent_opts: Options for Reindenter
        dry_run: If True, only show what would be processed
        validate: If True, validate mappings after processing
    """
    if not os.path.exists(input_dir):
        logger.error(f"Input directory does not exist: {input_dir}")
        return
    
    if not dry_run:
        try:
            os.makedirs(out_dir, exist_ok=True)
        except Exception as e:
            logger.error(f"Failed to create output directory: {str(e)}")
            return
    
    cleaner = SolidityCleaner(**(cleaner_opts or {}))
    reindenter = Reindenter(**(reindent_opts or {}))
    
    total_files = 0
    processed_files = 0
    failed_files = 0
    total_stats = {
        'original_size': 0,
        'cleaned_size': 0,
        'comments_removed': 0
    }

    for root, _, files in os.walk(input_dir):
        rel = os.path.relpath(root, input_dir)
        out_root = os.path.join(out_dir, rel if rel != "." else "")
        
        if not dry_run:
            try:
                os.makedirs(out_root, exist_ok=True)
            except Exception as e:
                logger.error(f"Failed to create directory {out_root}: {str(e)}")
                continue

        for fname in files:
            if not fname.lower().endswith(".sol"):
                continue
            
            total_files += 1
            in_path = os.path.join(root, fname)
            base = os.path.splitext(fname)[0]
            out_fmt = os.path.join(out_root, base + ".sol")
            
            if dry_run:
                logger.info(f"[DRY RUN] Would process: {in_path} -> {out_fmt}")
                continue

            try:
                # Read source file
                with open(in_path, "r", encoding="utf-8", errors="ignore") as f:
                    src = f.read()
                
                if not src.strip():
                    logger.warning(f"[SKIP] Empty file: {in_path}")
                    continue

                # Clean
                cleaned, clean_map = cleaner.clean_with_map(src)
                
                # Validate cleaning if requested
                if validate and not cleaner.validate_mapping(src, cleaned, clean_map):
                    logger.error(f"[FAIL] Mapping validation failed: {in_path}")
                    failed_files += 1
                    continue
                
                # Format
                formatted, _, _ = reindenter.format_with_map(cleaned)

                # Write output
                with open(out_fmt, "w", encoding="utf-8") as f:
                    f.write(formatted)

                # Collect stats
                stats = cleaner.get_stats()
                total_stats['original_size'] += stats['original_size']
                total_stats['cleaned_size'] += stats['cleaned_size']
                total_stats['comments_removed'] += stats['comments_removed']
                
                processed_files += 1
                logger.info(f"[OK] {in_path} -> {out_fmt} "
                          f"(reduced: {stats['size_reduction_percent']}%)")
                
            except Exception as e:
                logger.error(f"[ERROR] Failed to process {in_path}: {str(e)}")
                failed_files += 1
                continue

    # Summary
    logger.info("=" * 60)
    logger.info("PROCESSING SUMMARY")
    logger.info("=" * 60)
    logger.info(f"Total files found: {total_files}")
    logger.info(f"Successfully processed: {processed_files}")
    logger.info(f"Failed: {failed_files}")
    
    if not dry_run and processed_files > 0:
        total_reduction = 0
        if total_stats['original_size'] > 0:
            total_reduction = (1 - total_stats['cleaned_size'] / total_stats['original_size']) * 100
        
        logger.info(f"Total size reduction: {total_reduction:.2f}%")
        logger.info(f"Total comments removed: {total_stats['comments_removed']}")
    logger.info("=" * 60)


def main():
    """Main entry point with improved error handling."""
    # Configuration
    src_dir = "/home/deployer/Desktop/projectAI/buildVocab/SourceCodes"
    out_dir = "/home/deployer/Desktop/projectAI/buildVocab/SourceCodes_cleaned"
    
    logger.info(f"Starting Solidity code cleaning and formatting")
    logger.info(f"Source: {src_dir}")
    logger.info(f"Output: {out_dir}")
    
    try:
        clean_and_reindent_folder(
            src_dir,
            out_dir,
            cleaner_opts=dict(
                collapse_blanklines=True,
                max_blanklines=1,
                strip_trailing_ws=False
            ),
            reindent_opts=dict(
                indent_size=4,
                tab_width=4,
                use_spaces=True,
                eol="\n",
                max_blanklines=1
            ),
            dry_run=False,  # Set to True to preview without making changes
            validate=False   # Set to True to validate mappings (slower)
        )
        logger.info("Processing completed successfully")
    except KeyboardInterrupt:
        logger.warning("Processing interrupted by user")
    except Exception as e:
        logger.error(f"Fatal error: {str(e)}")
        raise


if __name__ == "__main__":
    main()