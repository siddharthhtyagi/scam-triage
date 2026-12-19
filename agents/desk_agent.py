"""Scam Triage Desk: one front door that runs a message through ShieldGate, our Triage agent, SiteDoctor and Redactor.

   python agents/desk_agent.py     (own process, port 8006; prints the Inspector link; Connect -> Mailbox once)
"""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from uagents import Agent, Context, Protocol  # noqa: E402
from uagents_core.contrib.protocols.chat import (  # noqa: E402
    ChatAcknowledgement, ChatMessage, EndSessionContent, StartSessionContent, TextContent, chat_protocol_spec,
)

from scamtriage import desk  # noqa: E402
from scamtriage.extract import extract_urls  # noqa: E402
from scamtriage.verdict import triage as local_triage  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
MAX_TEXT = 6000
COOLDOWN = 8
WELCOME = ("🧰 I'm the **Scam Triage Desk**. Paste a suspicious text, email or link and I'll run it through a team of agents: "
           "a prompt-injection screen, our four-agent scam check, a second opinion on any link, and a safe-to-share copy with your private numbers removed.\n\n"
           "Example: `USPS: your package is on hold. Pay the $1.99 redelivery fee within 24 hours: hxxps://usps-track[.]help/pay`")


def _seed() -> str:
    f = ROOT / ".seeds"
    data = json.loads(f.read_text()) if f.exists() else {}
    data.setdefault("desk", os.getenv("SEED_DESK") or secrets.token_hex(24))
    f.write_text(json.dumps(data))
    f.chmod(0o600)
    return data["desk"]


def _text_of(msg: ChatMessage) -> str:
    return " ".join(c.text for c in msg.content if isinstance(c, TextContent)).strip()


def _reply(text: str, end: bool = False) -> ChatMessage:
    content = [TextContent(type="text", text=text)]
    if end:
        content.append(EndSessionContent(type="end-session"))
    return ChatMessage(timestamp=datetime.now(timezone.utc), msg_id=uuid4(), content=content)


def triage_address(seed_key: str = "triage") -> str:
    from uagents.crypto import Identity
    return Identity.from_seed(json.loads((ROOT / ".seeds").read_text())[seed_key], 0).address


def build(port: int | None = None, mailbox: bool = True, triage_addr: str | None = None) -> Agent:
    agent = Agent(name="Scam Triage Desk", seed=_seed(), port=port or int(os.getenv("DESK_PORT", "8006")), mailbox=mailbox,
                  description="One front door for suspicious messages: prompt-injection screen, four-agent scam verdict, second opinion on links, and a safe-to-share copy with private numbers removed.",
                  readme_path=str(ROOT / "agents" / "readmes" / "desk.md"), publish_agent_details=mailbox)
    triage_addr = triage_addr or triage_address()
    pending: dict[str, tuple[asyncio.Future, list[str]]] = {}
    locks: dict[str, asyncio.Lock] = {}
    background: set[asyncio.Task] = set()
    last_seen: dict[str, float] = {}
    proto = Protocol(spec=chat_protocol_spec)

    async def ask_agent(ctx: Context, dest: str, text: str, timeout: float) -> str | None:
        """Send a chat message to a partner agent and wait for its answer (None on timeout / no answer)."""
        async with locks.setdefault(dest, asyncio.Lock()):  # one conversation per partner at a time; others queue
            fut: asyncio.Future = asyncio.get_running_loop().create_future()
            pending[dest] = (fut, [])
            try:
                await ctx.send(dest, _reply(text))
                await asyncio.wait_for(fut, timeout)
            except Exception:  # noqa: BLE001  (timeout, send failure)
                pass
            finally:
                _, got = pending.pop(dest, (None, []))
            return "\n\n".join(got).strip() or None

    async def screened(txt: str | None) -> str | None:
        """Partner replies are untrusted: run them through ShieldGate before showing them."""
        if not txt:
            return None
        shield = await asyncio.to_thread(desk.shield_check, txt)
        return desk.clean_partner_reply(txt, shield)

    async def process(ctx: Context, sender: str, text: str):
        """The whole pipeline. Runs as a background task: uAgents handles messages one at a time, so waiting for
        partner replies inside the handler would block those very replies."""
        await ctx.send(sender, _reply("🧰 On it. Screening, checking links, running the scam agents. This takes up to a minute…"))
        steps: dict[str, str] = {}
        urls = [u for u in extract_urls(text, limit=2) if u.lower().startswith("http")]

        t0 = time.monotonic()

        def log(msg: str):
            print(f"[desk {time.monotonic() - t0:5.1f}s] {msg}", flush=True)

        async def capped(name: str, coro, limit: float, default):
            try:
                r = await asyncio.wait_for(coro, limit)
                log(f"{name} done")
                return r
            except Exception as e:  # noqa: BLE001  (a stuck partner must never block the answer)
                log(f"{name} failed: {type(e).__name__} {e}")
                return default

        async def do_shield():
            r = await asyncio.to_thread(desk.shield_check, text)
            steps["ShieldGate"] = "ok" if r else "failed"
            return r

        async def do_triage():
            r = await ask_agent(ctx, triage_addr, text, 75)
            if r:
                steps["Triage agent"] = "ok"
                return r
            steps["Triage agent"] = "fallback"
            rep = await asyncio.to_thread(local_triage, text, True)
            return rep["text"] + "\n\n_(The Triage agent was slow, so I ran the same checks locally.)_"

        async def do_site(url: str):
            r = await screened(await ask_agent(ctx, desk.SITEDOCTOR_ADDR, f"Audit {url}", 45))
            return url, r

        async def do_redact():
            r = await screened(await ask_agent(ctx, desk.REDACTOR_ADDR, text, 30))
            steps["Redactor"] = "ok" if r else "skipped"
            return r

        log("start")
        shield, triage_text, audits, redacted = await asyncio.gather(
            capped("ShieldGate", do_shield(), 25, None),
            capped("Triage", do_triage(), 150, "_(The Triage step took too long; no verdict this time. Please try again.)_"),
            capped("SiteDoctor", asyncio.gather(*[do_site(u) for u in urls]), 60, []),
            capped("Redactor", do_redact(), 40, None))
        if urls:
            steps["SiteDoctor"] = "ok" if any(b for _, b in audits) else "skipped"
        ordered = {k: steps[k] for k in ("ShieldGate", "Triage agent", "SiteDoctor", "Redactor") if k in steps}
        await ctx.send(sender, _reply(desk.assemble(triage_text, shield, list(audits), redacted, ordered), end=True))

    @proto.on_message(ChatMessage)
    async def _chat(ctx: Context, sender: str, msg: ChatMessage):
        text = _text_of(msg)
        if sender in pending:  # an answer from a partner agent we are waiting on
            fut, got = pending[sender]
            if text:
                got.append(text)
            if any(isinstance(c, EndSessionContent) for c in msg.content) or len("".join(got)) >= 150:
                if not fut.done():
                    fut.set_result(True)
            await ctx.send(sender, ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id))
            return
        await ctx.send(sender, ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id))
        if not text:
            if any(isinstance(c, StartSessionContent) for c in msg.content):
                await ctx.send(sender, _reply(WELCOME))
            return
        if text.lower().strip(" !.?") in {"hi", "hello", "hey", "help", "start", "?"}:
            await ctx.send(sender, _reply(WELCOME))
            return
        now = time.monotonic()
        if now - last_seen.get(sender, 0) < COOLDOWN:
            await ctx.send(sender, _reply("One at a time, please. Give me a few seconds."))
            return
        last_seen[sender] = now
        text = text[:MAX_TEXT]
        task = asyncio.create_task(guarded(ctx, sender, text))
        background.add(task)
        task.add_done_callback(background.discard)

    async def guarded(ctx: Context, sender: str, text: str):
        try:
            await process(ctx, sender, text)
        except Exception as e:  # noqa: BLE001
            print(f"[desk] pipeline error: {type(e).__name__} {e}", flush=True)
            await ctx.send(sender, _reply("Sorry, something went wrong while checking that message. Please try again.", end=True))

    @proto.on_message(ChatAcknowledgement)
    async def _ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
        pass

    agent.include(proto, publish_manifest=True)
    return agent


if __name__ == "__main__":
    a = build()
    print(f"Scam Triage Desk: {a.address}", flush=True)
    print(f"Inspector: https://agentverse.ai/inspect/?uri=http%3A//127.0.0.1%3A{a._port}&address={a.address}", flush=True)
    a.run()
