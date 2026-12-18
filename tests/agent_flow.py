"""End-to-end agent test over the real Chat Protocol (no network, no mailbox).

  python tests/agent_flow.py full            -> Triage hires both specialists
  python tests/agent_flow.py nospecialists   -> specialists are down; Triage must degrade gracefully
"""
import os
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agents"))
from datetime import datetime, timezone  # noqa: E402
from uuid import uuid4  # noqa: E402

from uagents import Agent, Bureau, Context, Protocol  # noqa: E402
from uagents_core.contrib.protocols.chat import ChatAcknowledgement, ChatMessage, TextContent, chat_protocol_spec  # noqa: E402

from app import build  # noqa: E402

mode = sys.argv[1] if len(sys.argv) > 1 else "full"
SCAM = "Your PayPal account is locked! Verify your password within 24 hours: hxxps://paypa1-secure-login[.]xyz/verify"
BENIGN = "Hi Sam, your dentist appointment is tomorrow at 3pm. Reply C to confirm."
SENDER = "Chase alert: unusual login. Call +234 802 000 0000 or email chase.security@gmail.com or your account will be closed."
degraded = mode == "nospecialists"

STEPS = [
    ("hi", lambda t: "Scam Triage" in t),
    (SCAM, lambda t: "LIKELY A SCAM" in t and "paypa1-secure-login[.]xyz" in t and "https://" not in t
        and (("didn't answer" in t) if degraded else ("didn't answer" not in t))),
    (SENDER, lambda t: "LIKELY A SCAM" in t and "free email service" in t and "Nigeria" in t
        and (("Sender Checker agent didn't answer" in t) if degraded else ("didn't answer" not in t))),
    (BENIGN, lambda t: "NO CLEAR RED FLAGS FOUND" in t),
]

triage, msg_agent, link_agent, sender_agent = build(local_only=True, live=False)
client = Agent(name="test-client", seed="client-seed-for-tests-0001")
proto = Protocol(spec=chat_protocol_spec)
state = {"i": 0, "acks": 0}


def send(ctx, text):
    return ctx.send(triage.address, ChatMessage(timestamp=datetime.now(timezone.utc), msg_id=uuid4(), content=[TextContent(type="text", text=text)]))


@proto.on_message(ChatAcknowledgement)
async def _ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
    state["acks"] += 1


@proto.on_message(ChatMessage)
async def _reply(ctx: Context, sender: str, msg: ChatMessage):
    text = " ".join(c.text for c in msg.content if isinstance(c, TextContent))
    q, check = STEPS[state["i"]]
    ok = check(text)
    print(f"[{'PASS' if ok else 'FAIL'}] step {state['i'] + 1}: {q[:40]!r}", flush=True)
    if not ok:
        print(text, flush=True)
        os._exit(1)
    state["i"] += 1
    if state["i"] == len(STEPS):
        assert state["acks"] >= len(STEPS), f"expected acks, got {state['acks']}"
        print(f"ALL PASSED ({mode})", flush=True)
        os._exit(0)
    import asyncio
    await asyncio.sleep(3.2)  # triage rate-limits one analysis per 3s per sender
    await send(ctx, STEPS[state["i"]][0])


client.include(proto)


@client.on_event("startup")
async def _go(ctx: Context):
    await send(ctx, STEPS[0][0])


threading.Timer(120, lambda: (print("TIMEOUT", flush=True), os._exit(2))).start()
bureau = Bureau(port=8010)
for a in ((triage, client) if degraded else (triage, msg_agent, link_agent, sender_agent, client)):
    bureau.add(a)
bureau.run()
