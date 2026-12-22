"""Shared by the tests and the benchmark."""
import os
import platform
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))


def environment():
    import cryptography
    from cryptography.hazmat.backends.openssl.backend import backend

    cpu = platform.processor() or platform.machine()
    try:
        cpu = next(line.split(":", 1)[1].strip() for line in open("/proc/cpuinfo") if line.startswith("model name"))
    except (OSError, StopIteration):
        pass
    return [
        f"OS: {platform.platform()}",
        f"CPU: {cpu} ({os.cpu_count()} logical cores)",
        f"Python {platform.python_version()}, cryptography {cryptography.__version__}, {backend.openssl_version_text()}",
    ]
