"""score2.py KIT..: kit.py's scoring with the looks of PREREG_v2.md (300/0, 500/3, 750/7)."""
import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'detector_v1', 'measure', 'kit'))
import kit  # noqa: E402

kit.LOOKS = ((300, 0), (500, 3), (750, 7))
sys.exit(kit.score(argparse.Namespace(kits=sys.argv[1:], refuted=None, human=None, floor=False, trial=False)))
