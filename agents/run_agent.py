"""Run ONE agent in its own process (each needs its own port so the Agentverse Inspector can find it).
   python agents/run_agent.py triage|message|link|sender"""
import sys

from app import build

NAMES = {"triage": "Scam Triage", "message": "Scam Message Analyst", "link": "Scam Link Inspector", "sender": "Scam Sender Checker"}

if __name__ == "__main__":
    key = sys.argv[1] if len(sys.argv) > 1 else "triage"
    agents = dict(zip(NAMES, build(specialists="mailbox", only={NAMES[key]})))
    a = agents[key]
    print(f"{a.name}: {a.address}", flush=True)
    print(f"Inspector: https://agentverse.ai/inspect/?uri=http%3A//127.0.0.1%3A{a._port}&address={a.address}", flush=True)
    a.run()
