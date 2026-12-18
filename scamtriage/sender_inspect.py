"""Sender Checker: is this email address, domain or phone number what it claims to be?

Each check is independent and reports its own status, so one failing lookup never hides the others,
and the result says exactly what could and could not be checked. Nothing is ever contacted except
public DNS and RDAP lookups; no email is sent and no number is called.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .brands import BRANDS, DISPLAY
from .link_inspect import _brand_of, rdap_created, registered_domain, static_signals

FREEMAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com",
            "aol.com", "icloud.com", "me.com", "proton.me", "protonmail.com", "gmx.com", "gmx.net", "mail.com", "zoho.com",
            "yandex.com", "mail.ru", "qq.com", "163.com", "hey.com", "fastmail.com"}
DISPOSABLE = {"mailinator.com", "guerrillamail.com", "guerrillamail.net", "10minutemail.com", "10minutemail.net", "tempmail.com",
              "temp-mail.org", "temp-mail.io", "yopmail.com", "trashmail.com", "throwawaymail.com", "getnada.com", "sharklasers.com",
              "dispostable.com", "maildrop.cc", "mailnesia.com", "fakeinbox.com", "mohmal.com", "tempail.com", "emailondeck.com",
              "mintemail.com", "spamgourmet.com", "burnermail.io", "moakt.com", "tmpmail.org", "inboxkitten.com", "mailsac.com"}
ROLE_WORDS = ("support", "security", "billing", "service", "helpdesk", "help-desk", "admin", "accounts", "verify", "refund",
              "payment", "noreply", "no-reply", "customercare", "care", "alert", "official", "team")
_EMAIL = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)$")
_DOMAIN = re.compile(r"^(?:[a-z0-9\-]+\.)+[a-z]{2,}$")
_LEVELS = [(0.6, "HIGH RISK", "🚨"), (0.35, "SUSPICIOUS", "⚠️"), (0.15, "SOME FLAGS", "🟡"), (0.0, "NO RED FLAGS FOUND", "🟢")]
MAX_ITEMS = 5


def _sig(sid, title, detail, weight, severity):
    return {"id": sid, "title": title, "detail": detail, "weight": weight, "severity": severity}


def _claimed_brand(claimed: str) -> str | None:
    text = (claimed or "").lower()
    if not text:
        return None
    for key in BRANDS:
        names = {key, DISPLAY.get(key, key).lower()}
        if any(re.search(rf"(?<![a-z0-9]){re.escape(n)}(?![a-z0-9])", text) for n in names):
            return key
    return None


HARD_IDS = {"brand_lookalike", "brand_subdomain_trick", "mixed_script", "freemail_claim"}


def _score(signals: list[dict]) -> float:
    p = 1.0
    for s in signals:
        p *= 1 - s["weight"]
    score = 1 - p
    if any(s["id"] in HARD_IDS or s["id"].endswith(("brand_lookalike", "brand_subdomain_trick", "mixed_script")) for s in signals):
        score = max(score, 0.8)  # impersonating a known brand is never a mild finding
    return round(score, 2)


def _level(score: float) -> tuple[str, str]:
    for floor, name, icon in _LEVELS:
        if score >= floor:
            return name, icon
    return _LEVELS[-1][1], _LEVELS[-1][2]


def classify(item: str) -> str:
    s = item.strip()
    if "@" in s:
        return "email"
    digits = re.sub(r"\D", "", s)
    if (s.startswith("+") or re.fullmatch(r"[\d\s().\-]+", s)) and len(digits) >= 7:
        return "phone"
    return "domain"


# ---------------------------------------------------------------- DNS (injectable for tests)
def _resolver():
    import dns.resolver
    r = dns.resolver.Resolver(configure=True)
    r.lifetime = r.timeout = 4.0
    return r


def dns_txt(name: str) -> list[str]:
    """TXT records for `name`; an absent name or record is an empty list, not an error."""
    import dns.resolver
    out = []
    try:
        for rec in _resolver().resolve(name, "TXT"):
            out.append(b"".join(rec.strings).decode("utf-8", "replace"))
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        pass
    return out


def dns_has_mail(domain: str) -> str:
    """'mx', 'a' (implicit MX), or '' if the domain can't receive mail. Raises on lookup failure other than NXDOMAIN/NoAnswer."""
    import dns.resolver
    r = _resolver()
    try:
        if list(r.resolve(domain, "MX")):
            return "mx"
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        pass
    for rtype in ("A", "AAAA"):
        try:
            if list(r.resolve(domain, rtype)):
                return "a"
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
    return ""


# ---------------------------------------------------------------- domain / email
def _domain_checks(domain: str, claimed: str, live: bool, signals: list, facts: dict, checks: dict, local: str | None = None):
    reg = registered_domain(domain)
    brand = _brand_of(reg)
    facts["domain"], facts["registered_domain"] = domain, reg
    if brand:
        facts["official_brand"] = DISPLAY.get(brand, brand)

    # lookalike / punycode / risky-ending analysis, shared with the Link Inspector
    sigs, _ = static_signals("https://" + domain)
    keep = {"brand_lookalike", "brand_in_domain", "brand_subdomain_trick", "punycode", "mixed_script", "risky_tld",
            "messy_host", "deep_subdomain", "ip_host", "shortener", "long_host"}
    for s in sigs:
        if s["id"] in keep or s["weight"] >= 0.3:
            signals.append({**s, "title": "Domain: " + s["title"]})
    checks["lookalike"] = "ok"

    cb = _claimed_brand(claimed)
    if cb and brand != cb:
        name = DISPLAY.get(cb, cb.title())
        if reg in FREEMAIL:
            signals.append(_sig("freemail_claim", f"Claims to be {name} but uses a free email service",
                                f"Real {name} mail comes from its own domain, not {reg}.", 0.55, "high"))
        elif not any(s["id"] in ("brand_lookalike", "brand_subdomain_trick", "brand_in_domain") for s in signals):
            signals.append(_sig("brand_mismatch", f"Claims to be {name}, but {reg} isn't one of its domains",
                                f"Check {name}'s real contact details on its official website.", 0.45, "high"))
    if local:
        low = local.lower()
        for key in BRANDS:
            if len(key) >= 4 and key in low.replace(".", "").replace("-", "").replace("_", "") and brand != key:
                signals.append(_sig("brand_in_local", f"'{DISPLAY.get(key, key)}' appears in the name before the @",
                                    f"Anyone can type a brand into the first half of an address; what matters is the part after the @ ({reg}).", 0.4, "high"))
                break
        if reg in FREEMAIL and any(w in low for w in ROLE_WORDS):
            signals.append(_sig("role_on_freemail", "Official-sounding mailbox on a free email service",
                                "Companies use their own domain for support, billing or security mail.", 0.2, "medium"))
    if reg in DISPOSABLE or domain in DISPOSABLE:
        signals.append(_sig("disposable", "Throwaway email provider", "Disposable inboxes are made to be untraceable.", 0.4, "high"))

    if not live:
        return
    # can this domain receive mail at all?
    try:
        how = dns_has_mail(domain)
        checks["mail_dns"] = "ok" if how else "no mail records"
        facts["mail_route"] = how or "none"
        if not how:
            signals.append(_sig("no_mail", "Domain has no mail or web records",
                                "It can't receive replies. It may be fake, expired or only used to send.", 0.35, "high"))
    except Exception as e:  # noqa: BLE001
        checks["mail_dns"] = f"failed: {type(e).__name__}"
    # sender authentication records
    try:
        spf = [t for t in dns_txt(reg) if t.lower().startswith("v=spf1")]
    except Exception as e:  # noqa: BLE001
        spf, checks["spf"] = None, f"failed: {type(e).__name__}"
    try:
        dmarc = [t for t in dns_txt("_dmarc." + reg) if t.lower().startswith("v=dmarc1")]
    except Exception as e:  # noqa: BLE001
        dmarc, checks["dmarc"] = None, f"failed: {type(e).__name__}"
    if spf is not None:
        checks["spf"] = "ok"
        facts["spf"] = bool(spf)
    if dmarc is not None:
        checks["dmarc"] = "ok"
        m = re.search(r"\bp=(\w+)", dmarc[0].lower()) if dmarc else None
        facts["dmarc"] = m.group(1) if m else ("none published" if not dmarc else "present")
    if spf is not None and dmarc is not None and not brand:
        if not spf and not dmarc:
            signals.append(_sig("no_auth_records", "No SPF or DMARC records",
                                "Legitimate organisations publish these. Their absence is common for throwaway or careless setups.", 0.12, "low"))
    # domain age
    if not brand:
        try:
            created = rdap_created(reg)
            if created:
                age = (datetime.now(timezone.utc) - created).days
                facts["domain_age_days"], checks["rdap"] = age, "ok"
                if age < 30:
                    signals.append(_sig("new_domain", f"Domain registered {age} day(s) ago", "Scam senders usually use brand-new domains.", 0.45, "high"))
                elif age < 180:
                    signals.append(_sig("new_domain", f"Domain only {age} days old", "Young domains deserve extra caution.", 0.18, "medium"))
            else:
                checks["rdap"] = "no registration date published"
        except Exception as e:  # noqa: BLE001
            msg = str(e)
            checks["rdap"] = "no registry record found" if "404" in msg else f"failed: {msg[:60]}"
    else:
        checks["rdap"] = "skipped (official domain)"
        if dmarc is not None and facts.get("dmarc") in ("reject", "quarantine"):
            facts["spoof_protection"] = f"{facts['official_brand']} publishes DMARC p={facts['dmarc']}, so forged mail from its domain is usually blocked."


def inspect_email(addr: str, claimed: str = "", live: bool = True) -> dict:
    signals, facts, checks = [], {}, {}
    m = _EMAIL.match(addr.strip())
    if not m:
        signals.append(_sig("bad_syntax", "Not a valid email address", "The format is wrong, so it can't be delivered or replied to.", 0.3, "medium"))
        checks["syntax"] = "invalid"
        return _result(addr, "email", signals, facts, checks)
    checks["syntax"] = "ok"
    local, domain = addr.strip().rsplit("@", 1)
    domain = domain.lower()
    facts["local_part"] = local
    _domain_checks(domain, claimed, live, signals, facts, checks, local=local)
    return _result(addr, "email", signals, facts, checks)


def inspect_domain(raw: str, claimed: str = "", live: bool = True) -> dict:
    s = raw.strip().lower()
    host = (urlsplit(s if "://" in s else "//" + s).hostname or "").strip(".")
    signals, facts, checks = [], {}, {}
    if not _DOMAIN.match(host):
        signals.append(_sig("bad_domain", "Not a valid domain name", "", 0.3, "medium"))
        checks["syntax"] = "invalid"
        return _result(raw, "domain", signals, facts, checks)
    checks["syntax"] = "ok"
    _domain_checks(host, claimed, live, signals, facts, checks)
    return _result(raw, "domain", signals, facts, checks)


# ---------------------------------------------------------------- phone
def inspect_phone(raw: str, claimed: str = "", home_region: str = "US") -> dict:
    import phonenumbers
    from phonenumbers import PhoneNumberType as T
    from phonenumbers import carrier, geocoder  # noqa: F401  (geocoder data ships with the package)

    signals, facts, checks = [], {}, {}
    home = (home_region or "US").upper()
    try:
        num = phonenumbers.parse(raw.strip(), None if raw.strip().startswith("+") else home)
    except phonenumbers.NumberParseException as e:
        checks["parse"] = "failed"
        signals.append(_sig("unparseable", "Couldn't read this as a phone number", str(e)[:80], 0.15, "low"))
        return _result(raw, "phone", signals, facts, checks)
    checks["parse"] = "ok"
    facts["e164"] = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164)
    region = phonenumbers.region_code_for_number(num)
    facts["region"] = region or "unknown"
    place = geocoder.description_for_number(num, "en")
    if place:
        facts["location"] = place
    if not phonenumbers.is_possible_number(num) or not phonenumbers.is_valid_number(num):
        signals.append(_sig("invalid_number", "Not a valid number for its country",
                            "Real numbers follow fixed length and area-code rules; this one doesn't.", 0.3, "medium"))
        checks["validity"] = "invalid"
    else:
        checks["validity"] = "ok"
        kind = phonenumbers.number_type(num)
        facts["line_type"] = {T.MOBILE: "mobile", T.FIXED_LINE: "landline", T.FIXED_LINE_OR_MOBILE: "landline or mobile", T.TOLL_FREE: "toll-free",
                              T.PREMIUM_RATE: "premium-rate", T.SHARED_COST: "shared-cost", T.VOIP: "internet (VoIP)",
                              T.PERSONAL_NUMBER: "personal number", T.UAN: "company-wide number", T.PAGER: "pager"}.get(kind, "unknown")
        if kind == T.PREMIUM_RATE:
            signals.append(_sig("premium_rate", "Premium-rate number", "Calling or texting back can charge you heavily. This is the basis of callback scams.", 0.6, "high"))
        elif kind == T.SHARED_COST:
            signals.append(_sig("shared_cost", "Shared-cost number", "Calls can cost more than normal.", 0.2, "medium"))
        elif kind == T.VOIP:
            signals.append(_sig("voip", "Internet-based (VoIP) number", "Cheap to create in bulk and easy to hide behind; legitimate firms use them too.", 0.2, "low"))
        elif kind == T.PERSONAL_NUMBER:
            signals.append(_sig("personal_number", "Forwarding ('personal') number", "These redirect to another line you can't see.", 0.2, "low"))
    brand = _claimed_brand(claimed)
    home_cc = phonenumbers.country_code_for_region(home)
    # same calling code = same country (so +44 Guernsey/Jersey count as UK), except the shared +1 plan, where US vs Caribbean matters
    same_country = num.country_code == home_cc and (home_cc != 1 or region == home)
    if region and not same_country:
        name = DISPLAY.get(brand, brand.title()) if brand else None
        if name:
            signals.append(_sig("foreign_for_brand", f"Claims to be {name} but the number is from {place or region}",
                                f"{name} would contact you from a number in your own country. Check the number on its official website.", 0.35, "high"))
        else:
            signals.append(_sig("foreign_number", f"Number is from {place or region}, not {home}",
                                "Unexpected international numbers are a common sign of scam calls and callback ('one-ring') scams.", 0.15, "medium"))
    return _result(raw, "phone", signals, facts, checks)


# ---------------------------------------------------------------- public API
def _result(item, kind, signals, facts, checks) -> dict:
    signals = sorted(signals, key=lambda s: -s["weight"])
    score = _score(signals)
    name, icon = _level(score)
    return {"item": item, "kind": kind, "score": score, "verdict": name, "icon": icon, "signals": signals, "facts": facts, "checks": checks}


def inspect_sender(item: str, claimed: str = "", live: bool = True, home_region: str = "US") -> dict:
    """Check one email address, domain or phone number. Never raises; failures are recorded in `checks`."""
    kind = classify(item)
    try:
        if kind == "email":
            return inspect_email(item, claimed, live)
        if kind == "phone":
            return inspect_phone(item, claimed, home_region)
        return inspect_domain(item, claimed, live)
    except Exception as e:  # noqa: BLE001
        return _result(item, kind, [], {}, {"error": f"{type(e).__name__}: {str(e)[:80]}"})


def inspect_many(items: list[str], claimed: str = "", live: bool = True, home_region: str = "US") -> list[dict]:
    seen, out = set(), []
    for it in items:
        it = it.strip()
        if it and it.lower() not in seen:
            seen.add(it.lower())
            out.append(inspect_sender(it, claimed, live, home_region))
        if len(out) >= MAX_ITEMS:
            break
    return out


def format_results(results: list[dict]) -> str:
    """Plain-language report (defanged, so nothing in it is clickable)."""
    if not results:
        return "Send me an email address, a domain or a phone number to check."
    lines = []
    for r in results:
        label = r["item"].replace(".", "[.]") if r["kind"] != "phone" else r["item"]
        lines.append(f"{r['icon']} **{r['verdict']}** · {label} ({r['kind']}) · risk {round(r['score'] * 100)}/100")
        for s in r["signals"][:6]:
            lines.append(f"- **{s['title']}**" + (f": {s['detail']}" if s["detail"] else ""))
        if not r["signals"]:
            lines.append("- Nothing suspicious found in what I could check.")
        f = r["facts"]
        bits = []
        if f.get("official_brand"):
            bits.append(f"official {f['official_brand']} domain")
        if f.get("domain_age_days") is not None:
            bits.append(f"domain age {f['domain_age_days']} days")
        if f.get("dmarc"):
            bits.append(f"DMARC: {f['dmarc']}")
        if f.get("line_type"):
            bits.append(f"{f['line_type']} line")
        if f.get("location") or f.get("region"):
            bits.append(f.get("location") or f["region"])
        if bits:
            lines.append("- Facts: " + " · ".join(bits))
        if f.get("spoof_protection"):
            lines.append(f"- {f['spoof_protection']}")
        failed = [k for k, v in r["checks"].items() if v.startswith("failed") or v in ("invalid", "no mail records")]
        ok = [k for k, v in r["checks"].items() if v == "ok"]
        lines.append(f"- Checked: {', '.join(ok) or 'nothing'}" + (f" · could not check: {', '.join(failed)}" if failed else ""))
        lines.append("")
    lines.append("Automated check of public records, not a guarantee. A clean result doesn't prove a sender is genuine.")
    return "\n".join(lines).strip()
