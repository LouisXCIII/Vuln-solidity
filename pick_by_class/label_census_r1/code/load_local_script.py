"""Loads the local agent's cgt_closed_removal.py unmodified; its two machine paths resolve to the same files of this repository."""
import sys,types,importlib.util
R='/home/user/Vuln-solidity/'
def mod(n,p):
    s=importlib.util.spec_from_file_location(n,p);m=importlib.util.module_from_spec(s);sys.modules[n]=m;s.loader.exec_module(m);return m
BS=mod('build_sealed_test',R+'build_sealed_test.py')
# build_pick_v1 needs a rules file that is only on the local machine; take its function splitter verbatim, nothing else
import ast,re,os,json,hashlib
src=open(R+'pick_by_class/build_pick_v1.py').read();BP=types.ModuleType('build_pick_v1');BP.re=re;BP.hashlib=hashlib
for n in ast.parse(src).body:
    if getattr(n,'name',None) in('blank','functions','func_text','is_viewish') or (isinstance(n,ast.Assign) and getattr(n.targets[0],'id','') in('FN_HEAD','VIEWISH','TOK')): exec(ast.get_source_segment(src,n),BP.__dict__)
sys.modules['build_pick_v1']=BP
mod('check_external_pool',R+'pick_by_class/formal_check_mutation_v2/check_external_pool.py')
X=mod('cgt_closed_removal','/home/user/pack/cgt_closed_removal.py')
