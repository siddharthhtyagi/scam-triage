"""Combine message + link findings into a verdict and a plain-language report."""
from __future__ import annotations

from .brands import DISPLAY
from .extract import extract_entities, extract_urls
from .link_inspect import inspect_url
from .message_signals import analyze_message
from .sender_inspect import format_results, inspect_many  # noqa: F401

HARD_LINK_IDS = {"brand_lookalike", "brand_subdomain_trick", "mixed_script", "userinfo_trick", "form_posts_elsewhere"}
LEVELS = [(0.75, "LIKELY A SCAM", "🚨"), (0.45, "SUSPICIOUS", "⚠️"), (0.2, "SOME RED FLAGS", "🟡"), (0.0, "NO CLEAR RED FLAGS FOUND", "🟢")]

REPORT_HOW = ("**Report it:** US: forward texts to 7726 and report at reportfraud.ftc.gov (phishing email to reportphishing@apwg.org) · "
              "UK: forward texts to 7726, email report@phishing.gov.uk · India: call 1930 or visit cybercrime.gov.in")


NOISY_PHONE_IDS = {"invalid_number", "unparseable"}  # numbers pulled out of free text are often order IDs, not phones


def clean_senders(senders: list[dict] | None) -> list[dict]:
    out = []
    for r in senders or []:
        sig = [s for s in r["signals"] if not (r["kind"] == "phone" and s["id"] in NOISY_PHONE_IDS)]
        out.append({**r, "signals": sig, "score": _rescore(sig, r["score"], len(sig) != len(r["signals"]))})
    return out


def _rescore(sig: list[dict], old: float, changed: bool) -> float:
    if not changed:
        return old
    p = 1.0
    for s in sig:
        p *= 1 - s["weight"]
    return round(1 - p, 2)


def combine(msg: dict, links: list[dict], senders: list[dict] | None = None) -> tuple[float, list[str]]:
    m = msg["score"]
    l = max([x["score"] for x in links], default=0.0)
    sn = max([x["score"] for x in senders or []], default=0.0)
    overall = 1 - (1 - m) * (1 - l) * (1 - sn)
    why = []
    if sn >= 0.75:
        overall = max(overall, 0.8); why.append("the sender's address or number doesn't match who it claims to be")
    ids = {s["id"] for s in msg["signals"]}
    link_ids = {s["id"] for x in links for s in x["signals"]}
    non_official = [x for x in links if "official_brand" not in x["facts"]]
    if "irreversible_payment" in ids:
        overall = max(overall, 0.82); why.append("asks for gift cards, crypto or a wire transfer")
    if "credentials" in ids and non_official:
        overall = max(overall, 0.8); why.append("asks for credentials and points to a non-official link")
    if link_ids & HARD_LINK_IDS:
        overall = max(overall, 0.82); why.append("link imitates a trusted brand or hides its real destination")
    if "fee_for_delivery" in ids and non_official:
        overall = max(overall, 0.76); why.append("demands a small fee through an unofficial link")
    return min(round(overall, 3), 0.99), why


def level_of(score: float) -> tuple[str, str]:
    for th, name, icon in LEVELS:
        if score >= th:
            return name, icon
    return LEVELS[-1][1], LEVELS[-1][2]


def _actions(msg: dict, links: list[dict], level: str) -> list[str]:
    brands = {x["facts"].get("official_brand") for x in links if x["facts"].get("official_brand")}
    for x in links:
        for s in x["signals"]:
            if s["id"].startswith("brand_") and "official" not in s["id"]:
                pass
    named = [b for b in DISPLAY if any(b in s["evidence"].lower() for s in msg["signals"])]
    who = DISPLAY.get((list(brands) + named + [None])[0] or "", None)
    acts = []
    if level in ("LIKELY A SCAM", "SUSPICIOUS"):
        acts += ["Don't click the link, call the number, or reply.",
                 f"If you think it might be real, contact {who + ' directly' if who else 'the company directly'} using its official app, a website you type yourself, or the number on your card or statement."]
    elif level == "SOME RED FLAGS":
        acts += ["Don't click anything from the message. Open the company's app or type its site yourself.",
                 "Check with the sender on a channel you already trust before acting."]
    else:
        acts += ["Nothing alarming turned up, but this is not a guarantee. Be cautious with unexpected requests for money or codes."]
    if msg.get("pattern"):
        acts.append(msg["pattern"]["advice"])
    return acts


def build_report(msg: dict, links: list[dict], entities: dict, notes: list[str] | None = None, senders: list[dict] | None = None) -> dict:
    senders = clean_senders(senders)
    score, forced = combine(msg, links, senders)
    level, icon = level_of(score)
    risk = round(score * 100)
    L = [f"## {icon} {level}  ·  risk {risk}/100"]
    if msg.get("pattern") and score >= 0.2:
        L.append(f"**Looks like:** {msg['pattern']['name']}")
    # evidence
    ev = []
    for x in links:
        for s in sorted(x["signals"], key=lambda z: -z["weight"]):
            if s["weight"] > 0 and len(ev) < 6:
                ev.append(f"🔗 **{s['title']}**: {s['detail']}")
    for x in senders:
        for s in x["signals"][:2]:
            if s["weight"] > 0:
                ev.append(f"📇 **{s['title']}**" + (f": {s['detail']}" if s["detail"] else ""))
    for s in sorted(msg["signals"], key=lambda z: -z["weight"])[:4]:
        ev.append(f"💬 **{s['title']}**: “{s['evidence']}”. {s['why']}")
    good = [f"✅ {s['title']}: {s['detail']}" for x in links for s in x["signals"] if s["weight"] == 0 and s["severity"] == "info"][:2]
    if ev:
        L.append("\n**Why**\n" + "\n".join(f"- {e}" for e in ev[:7]))
    elif not links:
        L.append("\nI found no scam tactics in the wording and there were no links to check.")
    if good:
        L.append("\n" + "\n".join(f"- {g}" for g in good))
    L.append("\n**What to do now**\n" + "\n".join(f"- {a}" for a in _actions(msg, links, level)))
    if level in ("LIKELY A SCAM", "SUSPICIOUS", "SOME RED FLAGS"):
        L.append("\n**If you already acted**\n"
                 "- *Clicked only:* don't enter anything; close the page.\n"
                 "- *Typed a password:* change it now (and anywhere you reuse it), turn on 2-step login.\n"
                 "- *Paid by card:* call your bank to dispute and replace the card.\n"
                 "- *Gift card / crypto / wire:* contact the issuer, exchange or bank immediately; speed matters.\n"
                 "- *Shared a code or ID number:* tell your bank; consider a credit freeze.\n\n" + REPORT_HOW)
    # transparency
    chk = ["Message wording: ✓"]
    for i, x in enumerate(links, 1):
        c = x["checks"]
        parts = [f"{k} {'✓' if v.startswith('ok') or v.startswith('skipped') else '✗'}" for k, v in c.items() if k not in ("static",)]
        chk.append(f"Link {i} ({x['host'] or '?'}): " + ", ".join(parts))
    for i, x in enumerate(senders, 1):
        parts = [f"{k} {'✓' if v.startswith('ok') or v.startswith('skipped') else '✗'}" for k, v in x["checks"].items()]
        chk.append(f"Sender {i} ({x['item']}): " + ", ".join(parts))
    if (entities.get("phones") or entities.get("emails")) and not senders:
        chk.append("Found contact details (" + ", ".join((entities["phones"] + entities["emails"])[:3]) + "). I can't verify who owns them.")
    if notes:
        chk += [f"⚠️ {n}" for n in notes]
    L.append("\n**What I checked**\n" + "\n".join(f"- {c}" for c in chk))
    L.append("\n_Automated assessment from visible signals, not a guarantee. When in doubt, verify with the real company yourself. Addresses are written like example[.]com so they can't be clicked by accident._")
    text = "\n".join(L)
    text = _defang_senders(text, senders)
    hosts = sorted({d for x in links for d in (x["host"], x["registered_domain"], x["facts"].get("final_domain", "")) if d and "." in d}, key=len, reverse=True)
    for d in hosts:
        text = text.replace(d, d.replace(".", "[.]"))
    return {"level": level, "risk": risk, "text": text, "forced": forced}


def _defang_senders(text: str, senders: list[dict]) -> str:
    for x in senders:
        for d in {x["facts"].get("domain", ""), x["facts"].get("registered_domain", ""), x["item"] if x["kind"] != "phone" else ""}:
            if d and "." in d:
                text = text.replace(d, d.replace(".", "[.]"))
    return text


def sender_items(entities: dict, limit: int = 4) -> list[str]:
    return (entities.get("emails", []) + entities.get("phones", []))[:limit]


def triage(text: str, live: bool = True, max_links: int = 4) -> dict:
    """In-process pipeline (used by the CLI, tests, and as the agents' fallback)."""
    msg = analyze_message(text)
    links = [inspect_url(u, live=live) for u in extract_urls(text, limit=max_links)]
    ents = extract_entities(text)
    senders = inspect_many(sender_items(ents), claimed=text[:600], live=live)
    return build_report(msg, links, ents, senders=senders)
