"""known.py OUT.jsonl [CLUSTERS.jsonl ...]: {class, src} of alerts met in development, so that the final units are new. Give OUT to clusters.py --known.

Sources: the clusters of the development scans given as arguments, and the project files of earlier rounds. UnusedReturn rounds stored only a hash of the function text,
so for them only exact copies are recognised (ur_sha256)."""
import glob
import json
import re
import sys

PROJECT = '/mnt/project-files/'
CLASS = lambda pid: 'AccessControl' if pid.startswith('ACC') else 'CallToUnknown' if pid.startswith('CTU') else 'Timestamp' if pid.startswith('TIME') else 'TOD'


def rows(files):
    for f in files:
        for r in map(json.loads, open(f)):
            src = r.get('src') or r.get('code')
            if src: yield dict({'class': r['class'] if 'pid' not in r or r['pid'].startswith('RET') else CLASS(r['pid'])}, src=src)
    old = [PROJECT + 'detector_v1/clusters_phat_trien.jsonl', PROJECT + 'alert_filter_v1/filt.jsonl', PROJECT + 'alert_filter_v1/v2/filt.jsonl', PROJECT + 'ctu_ac_v14/fresh3_exec.jsonl'] + sorted(glob.glob(PROJECT + 'ctu_ac_v14/work/r*_rows.jsonl'))
    for f in old:
        for r in map(json.loads, open(f)): yield {'class': r.get('class') or CLASS(r['pid']), 'src': r.get('src') or r['code']}
    for r in map(json.loads, open(PROJECT + 'rules_v14_incidents/round4/alerts_v4.jsonl')):
        if r['class'] == 'Timestamp': yield {'class': 'Timestamp', 'src': r['code']}
    for f in glob.glob(PROJECT + 'tod_v15/kit/graders/opus/*/items.md'):    # the pages of the TOD kit: the code block after the context
        for x in re.split(r'(?m)^## (?=G\d+ - class )', open(f).read())[1:]:
            yield {'class': 'TOD', 'src': x.rsplit('```solidity\n', 1)[-1].rsplit('```', 1)[0]}


if __name__ == '__main__':
    n = 0
    with open(sys.argv[1], 'w') as o:
        for r in rows(sys.argv[2:]): o.write(json.dumps(r) + '\n'); n += 1
    print(n, 'known functions')
