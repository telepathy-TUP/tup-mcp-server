"""Lets the tests import tup_verify.py from the folder above without installing it."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
