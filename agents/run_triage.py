"""The agent users talk to. Own process + own port so the Agentverse Inspector can find it.
   python agents/run_triage.py      then open the Inspector link and choose Connect -> Mailbox"""
from app import build

if __name__ == "__main__":
    triage, _, _ = build(only={"Scam Triage"})
    print(f"Triage agent address: {triage.address}")
    print(f"Inspector: https://agentverse.ai/inspect/?uri=http%3A//127.0.0.1%3A{triage._port}&address={triage.address}", flush=True)
    triage.run()
