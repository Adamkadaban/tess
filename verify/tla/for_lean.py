#!/usr/bin/env python3
"""Compatibility entry point. All conversion now lives in verify/lean/from_engine.py."""
import runpy
import sys
from pathlib import Path

converter = Path(__file__).resolve().parents[1] / "lean/from_engine.py"
if len(sys.argv) > 2 or (len(sys.argv) == 2 and Path(sys.argv[1]).resolve() != converter):
    sys.exit("usage: for_lean.py [verify/lean/from_engine.py] < trace.ndjson")
sys.argv = [str(converter)]
runpy.run_path(str(converter), run_name="__main__")
