"""Start everything:  python agents/run_all.py   (Ctrl+C stops both)"""
import signal
import subprocess
import sys
from pathlib import Path

here = Path(__file__).resolve().parent

if __name__ == "__main__":
    procs = [subprocess.Popen([sys.executable, str(here / n)], cwd=here.parent) for n in ("run_specialists.py", "run_triage.py")]
    signal.signal(signal.SIGINT, lambda *a: [p.terminate() for p in procs])
    signal.signal(signal.SIGTERM, lambda *a: [p.terminate() for p in procs])
    for p in procs:
        p.wait()
