import subprocess
import sys
from pathlib import Path

POC_ROOT = Path(__file__).resolve().parent.parent


def test_python_dash_m_asr_runs_and_shows_usage():
    result = subprocess.run(
        [sys.executable, "-m", "asr", "--help"],
        cwd=POC_ROOT,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0
    assert "asr" in result.stdout
    assert "mcp" in result.stdout
