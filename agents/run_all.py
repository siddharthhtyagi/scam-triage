"""Start everything (4 agents, one process each):  python agents/run_all.py   (Ctrl+C stops all)
   Each agent prints an Inspector link; open it once, sign in to Agentverse and choose Connect -> Mailbox."""
import signal
import subprocess
import sys
from pathlib import Path

here = Path(__file__).resolve().parent

if __name__ == "__main__":
    procs = [subprocess.Popen([sys.executable, str(here / "run_agent.py"), n], cwd=here.parent) for n in ("message", "link", "sender", "triage")]
    stop = lambda *a: [p.terminate() for p in procs]  # noqa: E731
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    for p in procs:
        p.wait()
