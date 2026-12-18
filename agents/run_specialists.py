"""Message Analyst + Link Inspector, hired by Triage over a local endpoint.   python agents/run_specialists.py"""
from uagents import Bureau

from app import build

if __name__ == "__main__":
    _, msg_agent, link_agent = build(only={"Scam Message Analyst", "Scam Link Inspector"})
    bureau = Bureau(port=8002, endpoint=["http://127.0.0.1:8002/submit"])
    bureau.add(msg_agent)
    bureau.add(link_agent)
    print(f"Message agent: {msg_agent.address}\nLink agent:    {link_agent.address}", flush=True)
    bureau.run()
