"""Scam Triage Desk: the pure logic (no uAgents here, so it is easy to test).

The Desk is a front door that runs a message through partner agents, some ours and some bought on the SUBLET marketplace:

  ShieldGate  (msmolkin)   screens the incoming text for prompt-injection / leaked secrets, and screens every partner reply
  Triage      (ours)       the scam verdict (hires our Message Analyst, Link Inspector and Sender Checker)
  SiteDoctor  (clai74)     live audit of the first links (HTTPS, security headers, ...) as a second opinion
  Redactor    (nianniaw)   a share-safe copy of the message with private numbers removed

Every partner is optional: if one is slow, down or not yet approved, the Desk says so and carries on.
Partner replies are untrusted input: they are length-capped and passed through ShieldGate before they reach the user.
"""
from __future__ import annotations

import os
import re

import requests

SHIELDGATE_URL = os.getenv("SHIELDGATE_URL", "https://pactdesk.elementalearn.com/api/v1/shieldgate")
SHIELDGATE_ADDR = "agent1qtjsnpn4f9s8zs6n862scrkw0mn7yrg87m4j6p9qqy35ju8zgnakjqksv9s"
REDACTOR_ADDR = os.getenv("REDACTOR_ADDR", "agent1qwuf27h33dhkepuk7t4hzanzjl68tjvxzphpx3hpgh2fuhgggapc2zq0hx2")
SITEDOCTOR_ADDR = os.getenv("SITEDOCTOR_ADDR", "agent1qt20ajgyg20cqsd4nkcr0jy0ux4kyygqkq9j7q9elvlqs3jx6ph35k9ccd8")
MAX_PARTNER_TEXT = 700


def shield_check(text: str, timeout: float = 15.0) -> dict | None:
    """Run text through ShieldGate's REST API. Returns its verdict dict, or None if unavailable."""
    try:
        r = requests.post(SHIELDGATE_URL, json={"raw_text": text[:6000], "target_fields": ["safe"]}, timeout=timeout)
        if r.status_code != 200:
            return None
        d = r.json()
        return {"safe": bool(d.get("safe", True)), "quarantined": bool(d.get("quarantined", False)),
                "flags": [str(f) for f in d.get("threat_flags", [])][:8], "score": d.get("reliability_score"),
                "sanitized": str(d.get("sanitized_text", ""))[:6000], "signed": bool(d.get("receipt_sig"))}
    except Exception:  # noqa: BLE001  (network, bad JSON, ...)
        return None


def clean_partner_reply(text: str, shield: dict | None) -> str | None:
    """A partner's reply, capped and screened. None means: do not show it."""
    if shield is not None and shield["quarantined"]:
        return None
    body = shield["sanitized"] if shield is not None and shield["sanitized"] else text
    body = re.sub(r"\n{3,}", "\n\n", body).strip()
    return (body[:MAX_PARTNER_TEXT] + "…") if len(body) > MAX_PARTNER_TEXT else body


def shield_line(shield: dict | None) -> str:
    if shield is None:
        return "🛡️ **Input screen (ShieldGate):** unavailable this time, so the message was not pre-screened."
    if shield["quarantined"] or not shield["safe"]:
        flags = ", ".join(f.replace("_", " ").lower() for f in shield["flags"]) or "unsafe content"
        return (f"🛡️ **Input screen (ShieldGate): ⚠️ flagged** ({flags}). This message tries to manipulate AI assistants or leak secrets; "
                "that is itself a strong scam sign. My own checks ran on the message as text only.")
    return f"🛡️ **Input screen (ShieldGate):** clean (reliability {shield['score']}/100, signed receipt)."


def summarize_audit(body: str | None) -> str | None:
    """SiteDoctor replies are long markdown reports. Keep one readable line (and say plainly when the site can't be reached)."""
    if not body:
        return None
    low = body.lower()
    if any(k in low for k in ("unreachable", "audit failed", "nameresolution", "failed to resolve", "name or service not known")):
        return "could not reach the site (the domain doesn't resolve). A link that goes nowhere is itself a warning sign."
    m = re.search(r"(\d{1,3})\s*/\s*100", body)
    text = re.sub(r"[#*_`>|-]+", " ", body)
    text = re.sub(r"\s+", " ", text).strip()
    first = re.split(r"(?<=[.!?])\s", text)[0][:200]
    return (f"Launch-readiness score {m.group(1)}/100. " if m else "") + first


def site_section(audits: list[tuple[str, str | None]]) -> str:
    if not audits:
        return ""
    out = ["🌐 **Second opinion on the link(s) (SiteDoctor):**"]
    for url, body in audits:
        shown = url.replace("http", "hxxp").replace(".", "[.]")
        out.append(f"- `{shown}`: " + (summarize_audit(body) or "no usable answer (skipped)."))
    out.append("_SiteDoctor grades website quality (HTTPS, headers), not honesty; a polished site can still be a scam._")
    return "\n".join(out)


def share_section(redacted: str | None) -> str:
    if not redacted:
        return ""
    return "🔒 **Safe-to-share copy (Redactor):** private numbers removed, so you can forward it to a bank or report it.\n> " + redacted.replace("\n", "\n> ")


def pipeline_line(steps: dict[str, str]) -> str:
    icon = {"ok": "✅", "fallback": "↩️", "skipped": "⏭️", "failed": "⚠️"}
    return "**Pipeline:** " + " · ".join(f"{icon.get(v, '•')} {k}" for k, v in steps.items())


def assemble(triage_text: str, shield: dict | None, audits: list[tuple[str, str | None]], redacted: str | None, steps: dict[str, str]) -> str:
    parts = [triage_text.strip(), "---", shield_line(shield)]
    for p in (site_section(audits), share_section(redacted)):
        if p:
            parts.append(p)
    parts.append(pipeline_line(steps))
    return "\n\n".join(parts)
