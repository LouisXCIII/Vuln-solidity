"""Chạy từng bước pipeline thật (cùng hàm main_anchor_COMPLETE gọi) trên 1 file .sol, in đầu ra mỗi bước."""
import os, sys, json
os.environ.setdefault('PIPELINE_FIX_V3', '1')
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); sys.path.insert(0, REPO); os.chdir(REPO)
import logging; logging.disable(logging.WARNING)
import main_anchor_COMPLETE as M
from anchor_slicing_integration import AnchorBasedSlicingIntegration

path = sys.argv[1]
def show(title, text):
    print('\n' + '=' * 90 + '\n' + title + '\n' + '=' * 90); print(text)

raw = M.read_file_with_encoding(path)
show('BƯỚC 1 — đọc file gốc (%d dòng)' % raw.count('\n'), raw)
code = M.fix_common_syntax_errors(raw)
show('BƯỚC 2 — sửa lỗi cú pháp phổ biến (fix_common_syntax_errors): %s' % ('KHÔNG đổi' if code == raw else 'CÓ đổi'), '' if code == raw else code)
res = M._analyze_file_worker(path)
vuln, ast = res[0], res[1]
lines = []
for fn, vs in vuln.items():
    for v in (vs or []):
        d = v if isinstance(v, dict) else getattr(v, '__dict__', {'v': str(v)})
        lines.append('%-12s  %-22s  %s' % (fn, M._vuln_type_of_single(v),
                     {k: d.get(k) for k in ('line', 'line_number', 'rel_line', 'pattern_id', 'snippet', 'code_snippet') if d.get(k) is not None}))
show('BƯỚC 3 — compile (solc) → AST + analyzer tìm anchor. AST: %s; %d anchor' % ('có' if ast else 'KHÔNG', len(lines)), '\n'.join(lines))
slicer_in = M.blank_comments_keep_bytes(raw)
show('BƯỚC 4 — văn bản đưa vào slicer: chỉ làm trống chú thích (giữ nguyên số byte, số dòng)', slicer_in)
n = slicer_in.count('\n') + 1
sl = AnchorBasedSlicingIntegration(window_tokens=800, enable_structural_filter=True)
slices, met = sl.slice_vulnerable_code(code=slicer_in, vuln_results=vuln, ast_data=ast,
                                       expected_category=None, orig_to_new_line=None)
show('BƯỚC 5 — anchor slicing: %d anchor → %d slice (phương pháp: %s)' % (met.num_anchors, met.num_slices, getattr(met, 'slice_methods', '?')), '')
for i, s in enumerate(slices):
    show('  SLICE %d / %d  (đây là văn bản TRƯỚC khi tokenize)' % (i + 1, len(slices)), s)
