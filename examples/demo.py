"""Runs a full sharing scenario with throwaway keys and saves the transcript to demo_output.txt."""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
log = []

with tempfile.TemporaryDirectory() as work:
    shutil.copy(ROOT / "examples" / "sample_input.txt", work)
    env = dict(os.environ, SFS_HOME="sfs_data", SFS_PASSPHRASE="demo-only-passphrase")

    def sfs(*args):
        done = subprocess.run([sys.executable, str(ROOT / "src" / "cli.py"), *args],
                              cwd=work, env=env, capture_output=True, text=True)
        log.append(f"$ python src/cli.py {' '.join(args)}\n{done.stdout}{done.stderr}(exit code {done.returncode})\n")

    for name in ("alice", "bob", "eve"):
        sfs("keygen", name)
    sfs("share", "sample_input.txt", "--from", "alice", "--to", "bob", "-o", "exam.sfs")
    sfs("receive", "exam.sfs", "--as", "eve", "--from", "alice")
    sfs("receive", "exam.sfs", "--as", "bob", "--from", "alice")
    sfs("receive", "exam.sfs", "--as", "bob", "--from", "alice")

text = "\n".join(log)
(ROOT / "examples" / "demo_output.txt").write_text(text, encoding="utf-8")
print(text)
