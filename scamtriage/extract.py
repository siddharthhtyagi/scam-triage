"""Pull links, phone numbers, emails and money amounts out of free text (defanged links included)."""
from __future__ import annotations

import re

_TLDS = ("com net org io co info biz xyz top click link ly me app dev site online shop live support help us uk ru cn "
         "in de fr nl br au ca eu tv cc ws icu cyou buzz cam sbs gq tk ml cf ga work rest zip mov store tech page "
         "gle gl is it ly sh to fm ai gg im at ch es se no fi dk pl cz").split()

_SCHEME = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'\)\]\}]+")
_BARE = re.compile(r"(?i)(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:" + "|".join(_TLDS) + r")\b(?:/[^\s<>\"'\)\]\}]*)?")
_EMAIL = re.compile(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b")
_PHONE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)\d{3}[\s.-]?\d{4}(?!\d)")
_MONEY = re.compile(r"(?i)(?:[$€£₹]\s?\d[\d,]*(?:\.\d{1,2})?|\b\d[\d,]*(?:\.\d{1,2})?\s?(?:usd|eur|gbp|dollars|bitcoin|btc|usdt))")


def refang(text: str) -> str:
    """People defang links to share them safely: hxxp://evil[.]com -> http://evil.com"""
    t = re.sub(r"(?i)\bhxxps?", lambda m: m.group(0).replace("xx", "tt").replace("XX", "tt"), text)
    t = re.sub(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}", ".", t)
    t = re.sub(r"(?i)\[\s*(?:dot)\s*\]|\(\s*dot\s*\)", ".", t)
    t = re.sub(r"\[\s*:\s*\]|\[\s*://\s*\]", "://", t)
    return t


def _clean(u: str) -> str:
    return u.rstrip(".,;:!?*>")


def extract_urls(text: str, limit: int = 8) -> list[str]:
    """Return normalized URLs (scheme added), in order of appearance, de-duplicated."""
    t = refang(text)
    spans = [(m.start(), _clean(m.group(0))) for m in _SCHEME.finditer(t)]
    covered = [(s, s + len(u)) for s, u in spans]
    emails = [(m.start(), m.end()) for m in _EMAIL.finditer(t)]
    for m in _BARE.finditer(t):
        if any(a <= m.start() < b for a, b in covered + emails):
            continue
        spans.append((m.start(), _clean(m.group(0))))
    out, seen = [], set()
    for _, u in sorted(spans):
        if not re.match(r"(?i)https?://", u):
            u = "https://" + u
        key = u.lower().rstrip("/")
        if key not in seen:
            seen.add(key)
            out.append(u)
    return out[:limit]


def extract_entities(text: str) -> dict:
    t = refang(text)
    return {
        "emails": list(dict.fromkeys(_EMAIL.findall(t)))[:5],
        "phones": list(dict.fromkeys(m.group(0).strip() for m in _PHONE.finditer(t)))[:5],
        "amounts": list(dict.fromkeys(m.group(0).strip() for m in _MONEY.finditer(t)))[:5],
    }
