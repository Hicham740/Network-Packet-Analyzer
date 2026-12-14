"""Make ``import packet_builders`` and ``import detection...`` resolve.

Pytest inserts this directory for the test modules themselves; we also need
the Backend/ directory on sys.path (inserted first, so Backend/detection
wins over any same-named test package).
"""

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
