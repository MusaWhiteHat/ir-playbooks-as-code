"""Backward-compatible playbook validation entry point.

Run with: python3 tests/test_playbook_schema.py
"""

from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.validate_playbooks import main, validate_playbook  # noqa: E402

__all__ = ["main", "validate_playbook"]


if __name__ == "__main__":
    sys.exit(main())
