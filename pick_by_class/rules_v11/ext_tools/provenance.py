"""Re-export: the definition lives in pick_by_class/rules_v11/ctx_provenance.py (used by label_emit)."""
import sys
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
from ctx_provenance import *          # noqa: F401,F403
from ctx_provenance import _state_write_after, _CTX   # noqa: F401
