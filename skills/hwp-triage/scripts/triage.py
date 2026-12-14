#!/usr/bin/env python3
"""Entry point for running hwp-triage from the skill folder without installing it.

Usage: python3 -I scripts/triage.py scan <file> --format json
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from hwp_triage.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
