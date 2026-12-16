import sys
from pathlib import Path

_SW_ROOT = str(Path(__file__).resolve().parent.parent)
if _SW_ROOT not in sys.path:
    sys.path.insert(0, _SW_ROOT)
elif sys.path[0] != _SW_ROOT:
    sys.path.remove(_SW_ROOT)
    sys.path.insert(0, _SW_ROOT)
