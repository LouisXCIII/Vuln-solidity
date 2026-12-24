#!/usr/bin/env python3
"""One round of the dataset line. No rule and no AI looks for the candidates; two AI graders judge them blind.

  python3 factory.py open  --work DIR --n 4000 --solc DIR_OF_BINARIES --kit AI_GRADING_KIT_DIR --addon V24_ADDON_DIR --rare rare_class_v1.jsonl.gz
      draw -> fetch -> compile -> run 150,000 transactions per contract -> candidates -> clone clusters and draw -> blind kit
  (two graders on different models each work through DIR/round_NN/KIT/graders/<name>/batch_NN as GRADER.md says)
  python3 factory.py close --work DIR --kit AI_GRADING_KIT_DIR
      check the controls, write round_NN/rows.jsonl (weight 0) and the yield table

Every stage writes one file and is skipped when that file exists, so a stopped round goes on where it was. Needs cargo, and for Python
eth-utils, eth-hash[pycryptodome], numpy."""
import argparse, glob, json, os, subprocess, sys
H = os.path.dirname(os.path.abspath(__file__))


def run(out, cmd, env=None):
    if os.path.exists(out): return print('have', out)
    print('->', os.path.basename(out), flush=True); subprocess.run(cmd, check=True, env=dict(os.environ, **(env or {})))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); ap.add_argument('do', choices=('open', 'close'))
    ap.add_argument('--work', required=True); ap.add_argument('--n', type=int, default=4000); ap.add_argument('--solc'); ap.add_argument('--kit', required=True)
    ap.add_argument('--addon'); ap.add_argument('--rare'); ap.add_argument('--drop'); ap.add_argument('--max-graded', type=int, default=125); ap.add_argument('--tx', default='150000'); ap.add_argument('--sec', default='2'); ap.add_argument('--threads', default=str(os.cpu_count()))
    a = ap.parse_args(); w = os.path.abspath(a.work); py = [sys.executable]; rounds = sorted(glob.glob(w + '/round_*'))
    if a.do == 'close':
        d = rounds[-1]; sys.exit(subprocess.run(py + [H + '/store.py', d + '/KIT', d + '/pick.jsonl', d + '/controls.jsonl', d + '/rows.jsonl'], env=dict(os.environ, KIT_DIR=os.path.abspath(a.kit))).returncode)
    if not rounds or os.path.exists(rounds[-1] + '/rows.jsonl'): rounds.append('%s/round_%02d' % (w, len(rounds) + 1)); os.makedirs(rounds[-1])
    d = rounds[-1]
    if not os.path.exists(d + '/batch.txt'): subprocess.run(py + [H + '/draw.py', w, str(a.n)], check=True); os.replace(w + '/batch.txt', d + '/batch.txt')
    exe = w + '/target/release/factory_run'
    run(exe, ['cargo', 'build', '--release', '--manifest-path', H + '/effects/Cargo.toml'], {'CARGO_TARGET_DIR': w + '/target'})
    run(d + '/jobs.jsonl', py + [H + '/compile_jobs.py', d + '/batch.txt', w + '/src', d + '/jobs.jsonl', w + '/seen.txt'], {'SOLC_BINS': os.path.abspath(a.solc or '')})
    if not os.path.exists(d + '/candidates.jsonl'): subprocess.run([exe, d + '/jobs.jsonl', d + '/effects.jsonl', a.tx, a.sec, a.threads], check=True)   # goes on by itself
    run(d + '/candidates.jsonl', py + [H + '/candidates.py', d + '/effects.jsonl', d + '/jobs.jsonl', d + '/candidates.jsonl'])
    old = [r + '/rows.jsonl' for r in rounds[:-1]]
    run(d + '/pick.jsonl', py + [H + '/pick.py', d + '/candidates.jsonl', d + '/pick.jsonl', a.addon + '/addon_rows.jsonl.gz', a.rare] + old, {'MAX_GRADED': str(a.max_graded)})
    n = sum(1 for _ in open(d + '/pick.jsonl')); scale = max(1, n * 0.3 / 0.7 / 102 * 1.04)
    seed = str(20261224 + len(rounds))
    run(d + '/controls.jsonl', py + [H + '/controls.py', d + '/controls.jsonl', seed, a.addon, a.rare, w], {'CONTROL_SCALE': '%.3f' % scale, 'DROP_ROWS': a.drop or ''})
    with open(d + '/alerts.jsonl', 'w') as o:
        for l in open(d + '/pick.jsonl'): r = json.loads(l); o.write(json.dumps({'id': r['id'], 'class': r['cls'], 'code': r['code'], 'context': r['context']}) + '\n')
    run(d + '/KIT', py + ['-I', os.path.abspath(a.kit) + '/kit.py', 'build', '--alerts', d + '/alerts.jsonl', '--decoys', d + '/controls.jsonl', '--out', d + '/KIT', '--graders', 'opus,sonnet', '--seed', seed, '--batch', '34'])


if __name__ == '__main__': main()
