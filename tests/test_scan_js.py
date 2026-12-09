"""Run the synthetic JS monitor state regression; this is not browser acceptance."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest


def test_scan_monitor_cached_navigation_and_connection_states():
    node = shutil.which("node")
    if node is None:
        bundled = (
            Path.home()
            / ".cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe"
        )
        node = str(bundled) if bundled.is_file() else None
    if node is None:
        pytest.skip("Node.js unavailable: synthetic JavaScript state checks were NOT_RUN.")
    script = Path(__file__).with_name("scan_monitor_dom.cjs").resolve()
    result = subprocess.run(
        [node, str(script)], capture_output=True, text=True, timeout=20, check=False, shell=False
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(result.stdout) == {
        "scope": "SYNTHETIC DOM ONLY; NO BROWSER OR NETWORK",
        "passed": 8,
    }
