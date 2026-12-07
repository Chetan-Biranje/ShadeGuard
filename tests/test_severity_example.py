import os
import subprocess
import sys
from pathlib import Path


def test_severity_example() -> None:
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, str(root / "src" / "severity_example.py")],
        cwd=root,
        env={**os.environ, "PYTHONPATH": str(root / "cli")},
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout == "HIGH\n"
