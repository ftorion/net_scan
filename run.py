#!/usr/bin/env python3
"""net_scan entry point."""
import os
import sys

# Ensure the project root (parent of this file) is on sys.path so that
# "from netinfra.cli import main" works no matter where python is invoked.
_ROOT = os.path.dirname(os.path.abspath(__file__))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

try:
    from netinfra.cli import main
except ImportError as exc:
    sys.stderr.write(
        "Failed to import netinfra.cli.\n"
        f"  Project root: {_ROOT}\n"
        f"  Error:        {exc}\n"
        "Make sure netinfra/ is a package (has __init__.py) and cli.py exists.\n"
    )
    sys.exit(1)

if __name__ == "__main__":
    sys.exit(main())