"""Deterministic scam-tactic detection on message text, with named scam patterns.

Every signal is a transparent regex with a weight, so each verdict can show exactly which words triggered it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Signal:
    id: str
    title: str
    weight: float          # 0..0.6 : chance-contribution if present
    why: str
    patterns: tuple[str, ...]


S = Signal
SIGNALS: tuple[Signal, ...] = (
    S("urgency", "Pressure to act immediately", 0.18,
      "Scammers rush you so you don't stop to think or check.",
      (r"\b(within|in the next)\s+\d+\s*(hours?|hrs?|minutes?|mins?)\b", r"\b(immediately|right away|asap|urgent(ly)?|act now|final (notice|warning)|last chance|expires? (today|soon))\b")),
    S("threat", "Threat of account loss, fines or legal trouble", 0.26,
      "Real organisations rarely threaten arrest or instant closure by text or email.",
      (r"\b(account|card|access)\b.{0,40}\b(suspend(ed)?|clos(ed|ure)|lock(ed)?|disabled|terminated|frozen|restricted)\b", r"\b(legal action|arrest(ed)?|warrant|lawsuit|prosecut\w+|penalt(y|ies)|fine will|court)\b")),
    S("credentials", "Asks for a password, PIN, code or ID number", 0.4,
      "Legitimate companies never ask you to send passwords, PINs or one-time codes.",
      (r"\b(verify|confirm|update|re-?enter)\b.{0,40}\b(password|pin|passcode|security code|card (number|details)|ssn|social security|identity|login|credentials)\b", r"\b(one[- ]?time (code|passcode|password)|otp|verification code|6[- ]digit code)\b.{0,40}\b(send|share|reply|tell|read|forward)\b", r"\b(send|share|reply with|tell)\b.{0,30}\b(code|pin|password)\b")),
    S("link_cta", "Tells you to click a link", 0.12,
      "Unexpected 'click here' links are the main way phishing works.",
      (r"\b(click|tap|follow|open|visit|go to|use)\b.{0,25}\b(link|here|below|url|website|portal)\b", r"\b(log ?in|sign ?in|verify|update|pay|track|claim|reschedule)\b.{0,20}\b(here|now|below)\b")),
    S("irreversible_payment", "Demands gift cards, crypto or a wire transfer", 0.55,
      "Gift cards, crypto and wires can't be reversed, which is why scammers demand them. No real agency accepts them.",
      (r"\bgift ?cards?\b", r"\b(itunes|google play|steam|apple) (card|gift)\b", r"\b(bitcoin|btc|crypto(currency)?|usdt|tether|ethereum)\b.{0,40}\b(send|pay|transfer|deposit|wallet)\b", r"\b(western union|moneygram|wire transfer|bank transfer|zelle|cash ?app)\b.{0,30}\b(to|me|us|this)\b")),
    S("impersonation", "Claims to be a bank, government, delivery or tech company", 0.16,
      "Scammers borrow trusted names. Always verify through the company's official website or phone number.",
      (r"\b(irs|internal revenue|social security administration|medicare|fbi|police|customs|immigration|hmrc|inland revenue)\b", r"\b(usps|ups|fedex|dhl|royal mail|post office)\b", r"\b(microsoft|apple|amazon|paypal|netflix|google|bank of america|chase|wells fargo|citibank|hdfc|sbi|icici)\b.{0,40}\b(support|security|team|department|alert|fraud)\b")),
    S("fee_for_delivery", "Small fee for a held package or unpaid toll", 0.38,
      "Tiny 'fees' are used to steal your card details, not to deliver anything.",
      (r"\b(re-?delivery|customs|shipping|handling|delivery)\s+(fee|charge|payment)\b", r"\b(package|parcel|shipment)\b.{0,50}\b(on hold|held|undeliverable|could not be delivered|pending|failed)\b", r"\b(unpaid|outstanding)\s+(toll|parking|fine|ticket)\b", r"\btoll\b.{0,40}\b(balance|unpaid|overdue|pay)\b")),
    S("prize", "Unexpected prize, refund or windfall", 0.34,
      "If you didn't enter a contest or expect a refund, it's bait.",
      (r"\b(you('ve| have)? (won|been selected)|congratulations|winner|lottery|sweepstakes|claim your (prize|reward|gift))\b", r"\b(unclaimed|pending) (refund|funds|inheritance|reward)\b", r"\b(free (iphone|gift|money)|cash prize)\b")),
    S("secrecy", "Asks you to keep it secret or not check with anyone", 0.32,
      "Isolating you from people who could spot the scam is a classic tactic.",
      (r"\b(don'?t|do not|never)\s+(tell|share with|inform|contact|call)\b.{0,30}\b(anyone|family|bank|police|friends?|husband|wife)\b", r"\b(keep (this|it) (secret|confidential|between us)|confidential matter)\b")),
    S("too_good_returns", "Guaranteed profits or easy money", 0.4,
      "Guaranteed returns don't exist. This is the core of investment and 'task' scams.",
      (r"\b(guaranteed|risk[- ]free)\b.{0,30}\b(returns?|profits?|income)\b", r"\b(double|triple|10x)\b.{0,20}\b(money|investment|crypto)\b", r"\b(earn|make)\b.{0,15}\$?\d[\d,]*\b.{0,15}\b(per|a|each)\s*(day|hour|week)\b", r"\b(work from home|no experience (needed|required)|easy (job|task|money))\b")),
    S("task_commission", "Pay-to-earn 'tasks' or commissions", 0.38,
      "Being asked to deposit money to unlock task earnings is a known job scam.",
      (r"\b(complete|finish)\b.{0,15}\b(tasks?|orders?)\b.{0,40}\b(commission|earn|reward|bonus)\b", r"\b(like|rate|boost|optimi[sz]e)\b.{0,20}\b(videos?|apps?|products?|hotels?)\b.{0,30}\b(earn|commission|paid)\b")),
    S("offplatform", "Wants to move to WhatsApp, Telegram or text", 0.14,
      "Scammers move you to private chats where there's less moderation.",
      (r"\b(add me|message me|contact me|chat)\b.{0,20}\b(on|via)\b.{0,10}\b(whatsapp|telegram|signal|wechat|line)\b", r"\b(whatsapp|telegram)\b.{0,25}\b(number|me|us|link)\b")),
    S("wrong_number", "Friendly 'wrong number' opener", 0.22,
      "Often the first step of a long romance or investment scam.",
      (r"\b(wrong number|is this .{1,30}\?|sorry to bother|got your number|saw your (profile|number|contact))\b", r"^\s*(hi|hello|hey)\b.{0,25}\b(how are you|are you free|remember me)\b")),
    S("family_emergency", "Relative in trouble needing money now", 0.45,
      "'Grandparent' and 'family emergency' scams rely on panic. Call the person on a number you already know.",
      (r"\b(grand(ma|pa|mother|father)|mom|dad|it'?s me)\b.{0,60}\b(jail|arrested|accident|hospital|bail|lawyer|stranded)\b", r"\b(i'?m in (jail|trouble|the hospital)|need (bail|money) (now|fast|urgent))\b")),
    S("ceo_request", "'Boss' asking for a quick favour or gift cards", 0.35,
      "Impersonating executives is a common workplace scam. Verify on a separate channel.",
      (r"\b(ceo|boss|manager|director|president)\b.{0,60}\b(favou?r|quick task|are you available|surprise|discreet)\b", r"\bare you (at your desk|available|free) (now|right now)\b")),
    S("generic_greeting", "Generic greeting instead of your name", 0.06,
      "Real banks and shops usually use your name.",
      (r"^\s*(dear (customer|user|client|member|account holder|sir|madam|valued)|hello (customer|user|dear))\b",)),
    S("shouting", "Lots of CAPITALS or exclamation marks", 0.05,
      "Hype formatting is typical of mass scams.",
      (r"!{3,}", r"\b[A-Z]{6,}(?:\s+[A-Z]{3,}){3,}\b")),
)

# Named patterns: if enough of these signals co-occur we can say what kind of scam this looks like.
PATTERNS = (
    ("Unpaid-toll / delivery-fee text scam", {"fee_for_delivery"}, 1,
     "Don't pay through the link. Check your toll account or tracking on the official site you type in yourself."),
    ("Bank or account 'security alert' phishing", {"threat", "credentials", "link_cta", "impersonation"}, 2,
     "Don't use the link. Open your bank's app or type its website yourself, or call the number on the back of your card."),
    ("Prize / refund bait", {"prize"}, 1, "You can't win a contest you didn't enter. Ignore it."),
    ("Government or tax-authority threat scam", {"impersonation", "threat", "irreversible_payment"}, 2,
     "Governments don't demand gift cards, crypto or wires, and don't threaten arrest by text."),
    ("Investment / 'task' job scam", {"too_good_returns", "task_commission", "offplatform"}, 1,
     "Never pay to start a job or to unlock earnings. Guaranteed returns are always a lie."),
    ("Romance / 'wrong number' relationship scam", {"wrong_number", "offplatform", "too_good_returns"}, 2,
     "Don't move to private chat or send money to someone you've only met online."),
    ("Family-emergency (grandparent) scam", {"family_emergency", "secrecy", "irreversible_payment"}, 1,
     "Hang up and call the relative on a number you already have. Never send gift cards or crypto."),
    ("Boss / executive impersonation", {"ceo_request", "irreversible_payment"}, 1,
     "Confirm with your colleague on a different channel before buying anything."),
    ("Tech-support scam", {"impersonation", "threat", "link_cta"}, 3,
     "Real tech companies don't contact you about viruses. Don't install anything or give remote access."),
)


def analyze_message(text: str) -> dict:
    """Return {score 0..1, signals:[{id,title,why,evidence}], pattern:{name,advice}|None}."""
    t = text or ""
    hits = []
    for sig in SIGNALS:
        ev = None
        for p in sig.patterns:
            m = re.search(p, t, re.I | re.S | re.M)
            if m:
                ev = re.sub(r"\s+", " ", m.group(0)).strip()[:90]
                break
        if ev:
            hits.append({"id": sig.id, "title": sig.title, "why": sig.why, "weight": sig.weight, "evidence": ev})
    keep = 1.0
    for h in hits:
        keep *= 1 - h["weight"]
    score = round(1 - keep, 3)
    ids = {h["id"] for h in hits}
    pattern = None
    for name, needed, minimum, advice in PATTERNS:
        if len(ids & needed) >= minimum:
            pattern = {"name": name, "advice": advice}
            break
    return {"score": score, "signals": hits, "pattern": pattern}
