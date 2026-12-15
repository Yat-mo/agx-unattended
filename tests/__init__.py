"""Ensure all test modules isolate AGX_HOME before importing agx_cli/mcp_server."""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile

if not os.environ.get("AGX_HOME"):
    _tmp_home = tempfile.mkdtemp(prefix="agx-test-home-")
    os.environ["AGX_HOME"] = _tmp_home
    atexit.register(shutil.rmtree, _tmp_home, ignore_errors=True)

os.environ.setdefault("AGX_NOTIFY", "0")
