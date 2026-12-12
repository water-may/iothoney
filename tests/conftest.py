"""Shared pytest configuration for the honeypot test suite.

The repository is not an installed distribution, so the tests add the project
root to ``sys.path`` once instead of repeating the bootstrap in every module.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
