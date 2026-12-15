"""t1_candidates_run.py - run the four cloud T1 CANDIDATES (not labels) on any corpus and list their firings.

    python3 -I t1_candidates_run.py OUT.jsonl FILE_OR_DIR [FILE_OR_DIR ...]

Each .sol file is analysed as the production anchor layer does (acc_interproc_anchor.file_anchors: the file's
comment-blanked text plus every file it imports, followed relatively / through node_modules / lib / flattened verified-source
names), parse-only solc AST (ctx_ast). One JSONL row per firing:
    {path, pid, cl10, function_line, statement_line, solc}
plus one row per file that could not be parsed: {path, unparsed: true, solc}. Nothing here labels anything.
Pinned to the commit named in CLOUD_CANDIDATES_T1_FOR_LOCAL_2026-12-15.md; needs SOLC_BIN_DIR (rules_v11/env_prod.sh).
"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE)); sys.path.insert(0, os.path.abspath(os.path.join(HERE, '..', '..', '..')))
from acc_interproc_anchor import file_anchors           # noqa: E402
from ctx_ast import get_ast                              # noqa: E402
from label_unified_v9 import blank_comments_keep_bytes as B   # noqa: E402

CANDIDATES = {'DF_ARBITRARY_CALL': 'CallToUnknown', 'DF_REENTRANT_HOOK': 'Reentrancy',
              'DF_STALE_EXPOSED': 'Reentrancy', 'DF_READONLY_PRICE': 'Reentrancy'}


def files_of(args):
    for a in args:
        if os.path.isdir(a):
            for root, _d, fs in os.walk(a):
                for f in sorted(fs):
                    if f.endswith('.sol'):
                        yield os.path.join(root, f)
        elif a.endswith('.sol'):
            yield a


def main(out, args):
    n = k = 0
    with open(out, 'w') as fo:
        for p in files_of(args):
            n += 1
            text = B(open(p, encoding='utf-8', errors='surrogateescape').read())
            ast, ver = get_ast(text, p)
            if not ast:
                fo.write(json.dumps(dict(path=p, unparsed=True, solc=ver)) + '\n'); continue
            for fline, lst in file_anchors(p, text).items():
                for pid, sline in lst:
                    if pid in CANDIDATES:
                        k += 1
                        fo.write(json.dumps(dict(path=p, pid=pid, cl10=CANDIDATES[pid], function_line=fline,
                                                 statement_line=sline, solc=ver)) + '\n')
    print('%d files, %d candidate firings -> %s' % (n, k, out))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2:])
