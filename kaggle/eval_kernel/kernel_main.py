#!/usr/bin/env python3
"""Kaggle kernel entry point (kernel_type=script, GPU). Finds the two private input datasets and runs
eval_precision_coverage.py from the code bundle. Results land in /kaggle/working/ (download with
`kaggle kernels output`)."""
import glob, os, runpy, subprocess, sys

ROOT = os.environ.get('KAGGLE_INPUT_ROOT', '/kaggle/input')       # override only for local dry-run


def find(pattern):
    hits = sorted(glob.glob(os.path.join(ROOT, '**', pattern), recursive=True))
    return hits


try:
    subprocess.run(['nvidia-smi'], check=False)
except FileNotFoundError:
    print('nvidia-smi not found: no GPU attached (enable GPU in the kernel settings)', flush=True)
code = find('train_cloud_v9.py')
val = find('val.jsonl.gz')
ckpts = find('best_graph_seed*.pt')
print('code:', code, '\nval:', val, '\nckpts:', ckpts, flush=True)
if len(code) != 1 or len(val) != 1 or not ckpts:
    sys.exit('expected exactly one code bundle, one val.jsonl.gz and >=1 checkpoint under %s' % ROOT)
code_dir = os.path.dirname(code[0])
sys.argv = ['eval_precision_coverage.py', '--code', code_dir, '--val', val[0], '--ckpt', *ckpts,
            '--out', os.environ.get('KAGGLE_OUT', '/kaggle/working'), '--workers', '2', '--batch-size', '64']
runpy.run_path(os.path.join(code_dir, 'eval_precision_coverage.py'), run_name='__main__')
