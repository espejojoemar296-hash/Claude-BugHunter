#!/usr/bin/env python3
"""Convenience entry point for the local-only BugHunterAI agent."""
import sys
from pathlib import Path

# Make direct execution from the repository root work in a clean Termux shell.
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cbh.local_agent import main

if __name__ == "__main__":
    raise SystemExit(main())
