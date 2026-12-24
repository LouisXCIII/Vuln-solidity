#!/usr/bin/env python3
"""pick_epoch_v9.py - choose the epoch again, on a new val file, for a run made with train_cloud_v9.py --keep-epochs.

Use it when eval cells were added to val after the training started. Training is not repeated. The score and its rules are those of the
trainer (select_ap): mean AP over the classes with enough eval positives and negatives; too few such classes stop the run.

  python3 pick_epoch_v9.py --run runs/v22 --val NEW/val.jsonl.gz --out runs/v22_picked

The new val must share no function, near clone or family with the train file of the run. This script cannot check that. The score is the
best of several epochs on this val, so it is not a measurement of the model, and the thresholds written are not calibrated.
"""
import argparse, collections, glob, json, os, re, sys
import torch
from torch.utils.data import DataLoader

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import train_cloud_v9 as T


def find_epochs(run):
    """-> {seed: [(epoch, path), ...]} in epoch order."""
    found = collections.defaultdict(list)
    for path in glob.glob(os.path.join(run, 'epochs', 'graph_seed*_ep*.pt')):
        m = re.fullmatch(r'graph_seed(\d+)_ep(\d+)\.pt', os.path.basename(path))
        if m:
            found[int(m[1])].append((int(m[2]), path))
    return {seed: sorted(v) for seed, v in sorted(found.items())}


def score_epoch(path, val, args):
    ck = torch.load(path, map_location='cpu', weights_only=False)
    n = ck['cfg']['max_length']
    if n != val.max_len:
        raise SystemExit('%s was trained with --max-len %d, val was read with %d' % (path, n, val.max_len))
    model = T.GraphBilinearVulnModel(T.graph_cfg(n))
    model.load_state_dict(ck['state_dict'])
    loader = DataLoader(val, batch_size=args.batch_size, shuffle=False, num_workers=args.workers, collate_fn=T.make_collate(n))
    prob, y, ev = T.predict(model.to(args.device), loader, args.device)
    return ck, prob, y, ev, T.select_ap(prob, y, ev.astype('float32'), args.select_min_cells)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--run', required=True, help='the --out folder of the training run')
    ap.add_argument('--val', required=True)
    ap.add_argument('--out', required=True, help='new folder for best_graph_seed*.pt and PICK_EPOCH.json')
    ap.add_argument('--select-min-cells', type=int, default=10)
    ap.add_argument('--select-min-classes', type=int, default=3)
    ap.add_argument('--batch-size', type=int, default=64)
    ap.add_argument('--workers', type=int, default=0)
    ap.add_argument('--device', default='cuda' if torch.cuda.is_available() else 'cpu')
    args = ap.parse_args(argv)
    if re.search(r'holdout|sealed|split_assignment', os.path.abspath(args.val), re.I):
        raise SystemExit('refused, protected file: ' + args.val)
    if glob.glob(os.path.join(args.out, '*graph_seed*')):
        raise SystemExit('%s already holds checkpoints, give a new folder' % args.out)
    epochs = find_epochs(args.run)
    if not epochs:
        raise SystemExit('no epochs/graph_seed*_ep*.pt in %s: was the run made with --keep-epochs?' % args.run)
    first = torch.load(next(iter(epochs.values()))[0][1], map_location='cpu', weights_only=False)
    val = T.V9Data(args.val, first['cfg']['max_length'])

    report = {}
    for seed, items in epochs.items():
        best, table = None, []
        for ep, path in items:
            ck, prob, y, ev, sel = score_epoch(path, val, args)
            used = len(T.CL10) - len(sel['unused'])
            if used < max(1, args.select_min_classes):
                raise SystemExit('%d classes have >= %d positive and negative eval cells, need %d; pos/neg per class: %s' % (
                    used, args.select_min_cells, args.select_min_classes,
                    ', '.join('%s %d/%d' % (n, d['pos'], d['neg']) for n, d in sel['per_class'].items())))
            table.append(dict(epoch=ep, **sel))
            print('[seed %d] ep %2d  val AP eval %.4f  %s' % (seed, ep, sel['score'], '  '.join(
                '%s %.3f' % (n, d['ap']) for n, d in sel['per_class'].items() if d['ap'] is not None)), flush=True)
            if best is None or sel['score'] > best[0]:                # on a tie the earlier epoch stays, as in the trainer
                best = sel['score'], ep, ck, T.best_thresholds(prob, y, ev)
        score, ep, ck, ths = best
        os.makedirs(args.out, exist_ok=True)
        torch.save(dict(ck, thresholds=ths.tolist(), select='eval-ap', select_score=score), os.path.join(args.out, 'best_graph_seed%d.pt' % seed))
        report[seed] = dict(epoch=ep, score=score, epochs=table)
        print('[seed %d] chosen epoch %d of %s' % (seed, ep, [e for e, _ in items]), flush=True)
    with open(os.path.join(args.out, 'PICK_EPOCH.json'), 'w') as f:
        json.dump(dict(run=args.run, val=args.val, min_cells=args.select_min_cells, min_classes=args.select_min_classes, seeds=report), f, indent=1)


if __name__ == '__main__':
    main()
