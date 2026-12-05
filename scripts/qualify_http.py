"""Run the owned transport/product gates and publish a receipt for this installed wheel only."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from weir.engines.pinned_http import components
from weir.persistence import _replace_json

ROOT = Path(__file__).resolve().parents[1]
SUITES = (
    "test_transport_owned.py",
    "test_static_web_plane.py",
    "test_web_plane_delivery.py",
    "test_web_plane_surfaces.py",
    "test_http_connector.py",
    "test_web_plane_ebay.py",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    _, before = components()
    env = dict(os.environ)
    env.pop("WEIR_HTTP_QUALIFICATION", None)
    with tempfile.TemporaryDirectory() as temp:
        report = Path(temp) / "pytest.xml"
        call = [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "--tb=short",
            "--basetemp",
            str(Path(temp) / "tests"),
            "--junitxml",
            str(report),
            *(str(ROOT / "tests" / name) for name in SUITES),
        ]
        result = subprocess.run(call, cwd=ROOT, env=env)
        if result.returncode:
            return result.returncode
        tests = ET.parse(report).findall(".//testcase")
        if not tests or any(
            t.find(tag) is not None for t in tests for tag in ("skipped", "failure", "error")
        ):
            raise SystemExit("qualification requires every owned test to execute")
    if components()[1] != before:
        raise SystemExit("installed components changed during qualification")
    _replace_json(
        args.output,
        {
            "qualified": True,
            "components": before,
            "tests": len(tests),
            "gates": ["G1", "G2", "G3", "G4", "G5", "G6"],
        },
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
