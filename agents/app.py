"""Four cooperating uAgents. Only the Triage agent needs to be found by users; the specialists are also hireable."""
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

from scamtriage.extract import extract_entities, extract_urls  # noqa: E402
from scamtriage.link_inspect import inspect_url  # noqa: E402
from scamtriage.message_signals import analyze_message  # noqa: E402
from scamtriage.models import (  # noqa: E402
    AnalyzeMessageRequest, AnalyzeMessageResponse, InspectLinksRequest, InspectLinksResponse,
    SenderCheckRequest, SenderCheckResponse,
)
from scamtriage.sender_inspect import format_results, inspect_many  # noqa: E402
from scamtriage.verdict import build_report, sender_items  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
MAX_TEXT = 6000
WELCOME = ("👋 I'm **Scam Triage**. Paste a suspicious text, email or link and I'll check it: the wording for scam tactics, "
           "and every link for lookalike domains, hidden redirects, domain age, certificates and password forms.\n\n"
           "Example: `USPS: your package is on hold. Pay the $1.99 redelivery fee within 24 hours: hxxps://usps-track[.]help/pay`\n\n"
           "Tip: if you want to share a link safely, you can write it like `evil[.]com`. I never open anything in a browser.")


def _seeds() -> dict:
    f = ROOT / ".seeds"
    data = json.loads(f.read_text()) if f.exists() else {}
    for k in ("triage", "message", "link", "sender"):
        data.setdefault(k, os.getenv(f"SEED_{k.upper()}") or secrets.token_hex(24))
    f.write_text(json.dumps(data))
    f.chmod(0o600)
    return data


def _text_of(msg: ChatMessage) -> str:
    return " ".join(c.text for c in msg.content if isinstance(c, TextContent)).strip()


def _reply(text: str, end: bool = False) -> ChatMessage:
    content = [TextContent(type="text", text=text)]
    if end:
        content.append(EndSessionContent(type="end-session"))
    return ChatMessage(timestamp=datetime.now(timezone.utc), msg_id=uuid4(), content=content)


async def _ack(ctx: Context, sender: str, msg: ChatMessage):
    await ctx.send(sender, ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id))


def build(local_only: bool = False, live: bool = True, specialists: str = "local", only=None):
    """Create (triage, message_agent, link_agent, sender_agent).

    local_only=True   : no mailbox, no registration (tests; run all in one Bureau)
    specialists="local"   : specialists reachable at a local endpoint (Triage hires them on this machine)
    specialists="mailbox" : specialists also get Agentverse mailboxes (run one process per agent to inspect/connect them)
    """
    seeds = _seeds()
    base_port = int(os.getenv("AGENT_BASE_PORT", "8001"))
    mailbox = not local_only

    def make(name, seed, port, desc, readme, front=False):
        kw = {}
        use_mailbox = mailbox and (front or specialists == "mailbox")
        if not local_only and not use_mailbox:
            kw["endpoint"] = [f"http://127.0.0.1:{port}/submit"]
        return Agent(name=name, seed=seed, port=port, mailbox=use_mailbox, description=desc,
                     readme_path=str(ROOT / "agents" / "readmes" / readme), publish_agent_details=use_mailbox, **kw)

    triage = make("Scam Triage", seeds["triage"], base_port,
                  "Paste a suspicious text, email or link. Get a verdict backed by real checks (lookalike domains, redirects, domain age, certificates, scam tactics), plus what to do next.",
                  "triage.md", front=True)
    msg_agent = make("Scam Message Analyst", seeds["message"], base_port + 1,
                     "Detects scam tactics in message text and matches known scam patterns, with the exact triggering words.", "message.md")
    link_agent = make("Scam Link Inspector", seeds["link"], base_port + 2,
                      "Inspects links for lookalike domains, redirects, domain age, TLS validity and password forms. Never renders pages.", "link.md")

    sender_agent = make("Scam Sender Checker", seeds["sender"], base_port + 3,
                        "Checks an email address, domain or phone number: lookalike domains, free-email impersonation, DNS/SPF/DMARC, domain age, phone line type and country. Public records only.", "sender.md")

    # ---------------- specialists: typed protocol (agent-to-agent) ----------------
    @sender_agent.on_message(SenderCheckRequest, replies=SenderCheckResponse)
    async def _sender_check(ctx: Context, sender: str, req: SenderCheckRequest):
        res = await asyncio.to_thread(inspect_many, req.items[:5], req.claimed[:600], req.live, req.home_region)
        await ctx.send(sender, SenderCheckResponse(results_json=json.dumps(res)))

    @msg_agent.on_message(AnalyzeMessageRequest, replies=AnalyzeMessageResponse)
    async def _analyze(ctx: Context, sender: str, req: AnalyzeMessageRequest):
        res = analyze_message(req.text[:MAX_TEXT])
        await ctx.send(sender, AnalyzeMessageResponse(result_json=json.dumps(res)))

    @link_agent.on_message(InspectLinksRequest, replies=InspectLinksResponse)
    async def _inspect(ctx: Context, sender: str, req: InspectLinksRequest):
        res = await asyncio.gather(*[asyncio.to_thread(inspect_url, u, req.live) for u in req.urls[:4]])
        await ctx.send(sender, InspectLinksResponse(results_json=json.dumps(list(res))))

    # ---------------- specialists: Chat Protocol (people / ASI:One / other agents) ----------------
    mproto, lproto, sproto = (Protocol(spec=chat_protocol_spec) for _ in range(3))

    @mproto.on_message(ChatMessage)
    async def _m_chat(ctx: Context, sender: str, msg: ChatMessage):
        await _ack(ctx, sender, msg)
        text = _text_of(msg)
        if not text:
            return
        r = analyze_message(text[:MAX_TEXT])
        lines = [f"**Message risk {round(r['score'] * 100)}/100**" + (f" · looks like: {r['pattern']['name']}" if r["pattern"] else "")]
        lines += [f"- **{s['title']}**: “{s['evidence']}”" for s in sorted(r["signals"], key=lambda z: -z["weight"])] or ["- No scam tactics detected in the wording."]
        await ctx.send(sender, _reply("\n".join(lines)))

    @lproto.on_message(ChatMessage)
    async def _l_chat(ctx: Context, sender: str, msg: ChatMessage):
        await _ack(ctx, sender, msg)
        urls = extract_urls(_text_of(msg), limit=4)
        if not urls:
            await ctx.send(sender, _reply("Send me one or more links to inspect."))
            return
        res = await asyncio.gather(*[asyncio.to_thread(inspect_url, u, live) for u in urls])
        out = []
        for r in res:
            out.append(f"**{r['host'].replace('.', '[.]')}** · risk {round(r['score'] * 100)}/100")
            out += [f"- {s['title']}: {s['detail']}" for s in sorted(r["signals"], key=lambda z: -z["weight"])[:5]] or ["- Nothing suspicious found."]
        await ctx.send(sender, _reply("\n".join(out).replace("://", "[://]")))

    @sproto.on_message(ChatMessage)
    async def _s_chat(ctx: Context, sender: str, msg: ChatMessage):
        await _ack(ctx, sender, msg)
        text = _text_of(msg)
        ents = extract_entities(text)
        items = sender_items(ents, limit=5) or [t.strip(" ,;") for t in text.split() if "." in t and "/" not in t][:5]
        if not items:
            await ctx.send(sender, _reply("Send me an email address, a domain or a phone number to check. Add who it claims to be, e.g. `PayPal support: help@paypa1-secure.com`."))
            return
        res = await asyncio.to_thread(inspect_many, items, text[:600], live)
        await ctx.send(sender, _reply(format_results(res)))

    @sproto.on_message(ChatAcknowledgement)
    async def _s_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
        pass

    @mproto.on_message(ChatAcknowledgement)
    async def _m_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
        pass

    @lproto.on_message(ChatAcknowledgement)
    async def _l_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
        pass

    msg_agent.include(mproto, publish_manifest=True)
    link_agent.include(lproto, publish_manifest=True)
    sender_agent.include(sproto, publish_manifest=True)

    # ---------------- front agent ----------------
    tproto = Protocol(spec=chat_protocol_spec)
    last_seen: dict[str, float] = {}

    async def hire(ctx, dest, req, resp_type, timeout=40):
        reply, status = await ctx.send_and_receive(dest, req, response_type=resp_type, timeout=timeout)
        if isinstance(reply, resp_type):
            return reply
        raise RuntimeError(getattr(status, "detail", "no reply"))

    @tproto.on_message(ChatMessage)
    async def _chat(ctx: Context, sender: str, msg: ChatMessage):
        await _ack(ctx, sender, msg)
        text = _text_of(msg)
        started = any(isinstance(c, StartSessionContent) for c in msg.content)
        if not text:
            if started:
                await ctx.send(sender, _reply(WELCOME))
            return
        if text.lower().strip(" !.?") in {"hi", "hello", "hey", "help", "start", "?", "how does this work"}:
            await ctx.send(sender, _reply(WELCOME))
            return
        now = time.monotonic()
        if now - last_seen.get(sender, 0) < 3:
            await ctx.send(sender, _reply("One at a time, please. Give me a few seconds."))
            return
        last_seen[sender] = now
        text = text[:MAX_TEXT]
        urls = extract_urls(text, limit=4)
        notes: list[str] = []

        async def get_msg():
            try:
                r = await hire(ctx, msg_agent.address, AnalyzeMessageRequest(text=text), AnalyzeMessageResponse, timeout=10)
                return json.loads(r.result_json)
            except Exception as e:  # specialist down or slow: degrade, don't fail
                ctx.logger.warning(f"message agent unavailable ({e}); using local analysis")
                notes.append("Message Analyst agent didn't answer, so I analysed the wording locally.")
                return analyze_message(text)

        async def get_links():
            if not urls:
                return []
            try:
                r = await hire(ctx, link_agent.address, InspectLinksRequest(urls=urls, live=live), InspectLinksResponse, timeout=45)
                return json.loads(r.results_json)
            except Exception as e:
                ctx.logger.warning(f"link agent unavailable ({e}); inspecting locally")
                notes.append("Link Inspector agent didn't answer, so I inspected the links locally.")
                return list(await asyncio.gather(*[asyncio.to_thread(inspect_url, u, live) for u in urls]))

        ents = extract_entities(text)
        items = sender_items(ents)

        async def get_senders():
            if not items:
                return []
            try:
                r = await hire(ctx, sender_agent.address, SenderCheckRequest(items=items, claimed=text[:600], live=live), SenderCheckResponse, timeout=25)
                return json.loads(r.results_json)
            except Exception as e:
                ctx.logger.warning(f"sender agent unavailable ({e}); checking locally")
                notes.append("Sender Checker agent didn't answer, so I checked the sender locally.")
                return await asyncio.to_thread(inspect_many, items, text[:600], live)

        msg_res, link_res, sender_res = await asyncio.gather(get_msg(), get_links(), get_senders())
        report = build_report(msg_res, link_res, ents, notes, senders=sender_res)
        await ctx.send(sender, _reply(report["text"]))

    @tproto.on_message(ChatAcknowledgement)
    async def _t_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
        pass

    triage.include(tproto, publish_manifest=True)
    if only:  # this process runs only some agents: drop the others from the in-process dispatcher,
        # otherwise messages to them are delivered to unstarted local copies and time out
        from uagents.dispatch import dispatcher
        keep = {a.address for a in (triage, msg_agent, link_agent, sender_agent) if a.name in only}
        for a in (triage, msg_agent, link_agent, sender_agent):
            if a.address not in keep:
                dispatcher.unregister(a.address, a)
    return triage, msg_agent, link_agent, sender_agent
