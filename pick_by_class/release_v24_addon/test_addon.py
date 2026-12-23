"""python3 -I pick_by_class/release_v24_addon/test_addon.py"""
import gzip, hashlib, json, os, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import build_addon as B
import cap_extra as C
import sol_helpers as H

A = 'a' * 40; HELD = 'b' * 40
BODY = 'function %s(address to, uint amount) public %s {\n        require(to != address(0), "zero");\n        balances[to] += amount * %d;\n        total = total + amount;\n        emit Sent(to, amount, block.number, %d);\n    }'
FILE = 'pragma solidity ^0.8.0;\ncontract Base { address owner; }\ncontract Token is Base {\n    %s\n    %s\n    function twice(uint a) public { total = a; }\n    function twice(uint a, uint b) public { total = a + b; }\n}\n'


def dump(p, rows):
    with gzip.open(p, 'wt', encoding='utf-8') as f: f.writelines(json.dumps(r) + '\n' for r in rows)


def load(p):
    return [json.loads(l) for l in gzip.open(p, 'rt', encoding='utf-8')]


class Pack(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); self.d = self.t.name; p = lambda *x: os.path.join(self.d, *x); self.p = p
        for ad in (A, HELD, 'c' * 40):
            os.makedirs(p('src', 'eth', ad[:2]), exist_ok=True)
            open(p('src', 'eth', ad[:2], ad + '_Token.sol'), 'w').write(FILE % (BODY % ('mint', '', 7, 1), BODY.replace('total = total + amount', 'lastSender = msg.sender; count++; seen[to] = true') % ('mintOwner', 'onlyOwner', 7, 1)))
        def c(f, y, ad=A, **k): return dict(dict(cls='AccessControl', label=y, tier='P1' if y else 'N2', shape='S', chain='eth', path='%s/%s_Token.sol' % (ad[:2], ad), contract='Token', function=f, evidence='e', origin='o'), **k)
        dump(p('cand.gz'), [c('mint', 1), c('mintOwner', 0), c('mint', 1, HELD), c('mint', 1, 'c' * 40), c('twice', 1), c('gone', 1)])
        json.dump(dict(addr={HELD: 'held'}, sha={}), open(p('prot.json'), 'w')); json.dump([], open(p('dev.json'), 'w'))
        self.run_('build_addon.py', '--candidates', p('cand.gz'), '--src', p('src'), '--protected', p('prot.json'), '--dev-incidents', p('dev.json'), '--out', p('addon'))
        self.rows = load(p('addon', 'addon_rows.jsonl.gz'))
        zero = {k: ['0' * 64] for k in ('content_sha256', 'normalized_file_hash', 'function_exact_hash', 'function_abstract_hash')}
        json.dump(dict(identities=zero), open(p('reg.json'), 'w')); self.zero = zero
        dump(p('train.gz'), [dict(id='t', cls='TOD', label='1', code='function q() public { x = 1; }', family='F', group='G')]); dump(p('eval.gz'), [dict(id='e', cls='TOD', label='1', code='function z() public { y = 2; }')])
        os.makedirs(p('sealed')); open(p('sealed', 's.sol'), 'w').write('contract S { function k() public { a = 1; } }')

    def tearDown(self): self.t.cleanup()

    def run_(self, script, *args, ok=True):
        r = subprocess.run([sys.executable, '-I', os.path.join(HERE, script), *args], capture_output=True, text=True)
        self.assertEqual(r.returncode == 0, ok, r.stdout + r.stderr); return r.stdout + r.stderr

    def merge(self, *more, ok=True, train='train.gz', ev='eval.gz', reg='reg.json', sealed='sealed'):
        p = self.p; out = self.run_('merge_addon.py', '--addon', p('addon'), '--registry', p(reg), '--train', p(train), '--eval', p(ev), '--sealed-src', p(sealed), '--out', p('out'), *more, ok=ok)
        return out, (json.load(open(p('out', 'REPORT.json'))) if ok else None)

    def test_build(self):
        self.assertEqual(sorted((r['func'], r['label'], r['weight']) for r in self.rows), [('mint', '1', '0'), ('mintOwner', '0', '0')])
        st = json.load(open(self.p('addon', 'STATS.json')))['dropped']
        self.assertEqual(st, {'AccessControl address of a known incident': 1, 'AccessControl clone inside the add-on': 1, 'AccessControl lost: ambiguous overload': 1, 'AccessControl lost: no such function': 1})
        self.assertEqual(len({r['group'] for r in self.rows}), 1)                                   # same file, same group
        for r in self.rows:
            self.assertEqual(r['function_exact_hash'], H.exact_hash(r['code']))
            self.assertTrue(r['code'].lstrip().startswith('function ' + r['func']))

    def test_no_approval_no_weight(self):
        out, rep = self.merge(); self.assertIn('NO APPROVAL', out); self.assertEqual((rep['kept'], rep['with_weight']), (2, 0)); self.assertEqual(load(self.p('out', 'addon_train.jsonl.gz')), [])

    def approve(self, **w):
        json.dump(dict(approved_by='louis', date='2026-12-24', weights=w, slippage_is_tod=False), open(self.p('ok.json'), 'w')); return '--approval', self.p('ok.json')

    def test_approval(self):
        _, rep = self.merge(*self.approve(**{'V24-P1': 0.9, 'V24-N2': 0.8})); self.assertEqual(rep['weight_per_class'], {'AccessControl': [0.8, 0.9]})

    def test_class_weight_goes_first(self):
        _, rep = self.merge(*self.approve(**{'V24-P1': 0.9, 'V24-P1/AccessControl': 0.88, 'V24-N2': 0.8})); self.assertEqual(rep['weight_per_class'], {'AccessControl': [0.8, 0.9]})
        self.assertIn('0.88', {r['weight'] for r in load(self.p('out', 'addon_train.jsonl.gz'))})

    def test_exclusion_list(self):
        r = self.rows[0]; open(self.p('x.txt'), 'w').write('t\n%s\n' % r['id']); _, rep = self.merge('--exclude', self.p('x.txt'))
        self.assertEqual(rep['dropped_ids'], {r['id']: 'exclusion list'}); self.assertEqual(rep['inputs']['train rows on the exclusion list'], 1)
        open(self.p('x.txt'), 'w').write(' '); self.merge('--exclude', self.p('x.txt'), ok=False)

    def test_one_sided_cell_gets_no_weight(self):
        _, rep = self.merge(*self.approve(**{'V24-P1': 0.9})); self.assertEqual(rep['with_weight'], 0)

    def test_missing_input_refused(self):
        p = self.p; out = self.run_('merge_addon.py', '--addon', p('addon'), '--registry', p('reg.json'), '--train', p('train.gz'), '--eval', p('eval.gz'), '--out', p('out'), ok=False)
        self.assertIn('--sealed-src', out)

    def test_registry(self):
        r = next(r for r in self.rows if r['func'] == 'mint')
        for k in self.zero:
            json.dump(dict(identities=dict(self.zero, **{k: [r[k]]})), open(self.p('r2.json'), 'w')); _, rep = self.merge(reg='r2.json')
            self.assertIn(r['id'], rep['dropped_ids'], k)
        json.dump(dict(identities=dict(self.zero, function_exact_hash=[])), open(self.p('r2.json'), 'w')); self.merge(reg='r2.json', ok=False)

    def test_eval_and_sealed_near_clone(self):
        r = next(r for r in self.rows if r['func'] == 'mint'); near = r['code'].replace('balances', 'shares').replace('uint amount', 'uint wad').replace('amount', 'wad')
        dump(self.p('e2.gz'), [dict(id='e', cls='TOD', label='1', code=near)]); _, rep = self.merge(ev='e2.gz'); self.assertIn(r['id'], rep['dropped_ids'])
        os.makedirs(self.p('s2')); json.dump({'SourceCode': '{{' + json.dumps({'sources': {'a.sol': {'content': 'contract S {\n' + near + '\n}'}}})[1:-1] + '}}'}, open(self.p('s2', 'contract.json'), 'w'))
        _, rep = self.merge(sealed='s2'); self.assertIn(r['id'], rep['dropped_ids'])

    def test_train_duplicate_and_conflict(self):
        r = next(r for r in self.rows if r['func'] == 'mint')
        for y, why in (('1', 'already there'), ('0', 'other label')):
            dump(self.p('t2.gz'), [dict(id='t', cls='AccessControl', label=y, code=r['code'], family='F', group='G')]); _, rep = self.merge(train='t2.gz')
            self.assertIn(why, rep['dropped_ids'][r['id']])
        self.assertEqual({x['group'] for x in load(self.p('out', 'addon_checked.jsonl.gz'))}, {'G'})   # the other row of that file follows the training group

    def test_changed_package_refused(self):
        rows = load(self.p('addon', 'addon_rows.jsonl.gz')); rows[0]['ls'] = str(int(rows[0]['ls']) + 1); dump(self.p('addon', 'addon_rows.jsonl.gz'), rows); self.merge(ok=False)


class Cap(unittest.TestCase):
    def test_extra_safe_rows_do_not_teach_the_era(self):
        r = lambda i, y, e, w=1: dict(id=i, cls='IntegerOU', label=y, weight=w, era=e)
        rows = [r('o%d' % i, 1, 'old') for i in range(40)] + [r('p%d' % i, 0, 'old') for i in range(40)] + [r('n%d' % i, 1, 'new') for i in range(10)] + [r('m%d' % i, 0, 'new') for i in range(5)] + [r('x%d' % i, 0, 'new', 0) for i in range(100)]
        out, before, full, capped = C.plan(rows, {'x%d' % i for i in range(100)}, 'IntegerOU', 0.88)
        self.assertGreater(C.auc(full), 0.7); self.assertAlmostEqual(C.auc(capped), 0.5); self.assertAlmostEqual(sum(x['weight'] for x in out), 5, places=1)

    def test_era_without_vuln_gets_nothing(self):
        out, *_ = C.plan([dict(id='a', cls='X', label=1, weight=1, era='old'), dict(id='b', cls='X', label=0, weight=0, era='new')], {'b'}, 'X', 0.88)
        self.assertEqual(out, [dict(id='b', weight=0)])


class Clones(unittest.TestCase):
    def test_pairs_and_near_agree(self):
        base = BODY % ('f', '', 7, 1); s = [H.shingles(x) for x in (base, base.replace('to', 'dst'), BODY % ('g', 'onlyOwner', 9, 2), 'function h() public { selfdestruct(msg.sender); }')]
        self.assertEqual(H.near(s[:1], s[1:2]), {0: (0, 1.0)}); self.assertIn((0, 1), [x[:2] for x in H.pairs(s)]); self.assertEqual(H.near(s[3:], s[:3]), {})


if __name__ == '__main__': unittest.main(warnings='ignore')
