"""Link Inspector: static lookalike analysis + live checks (DNS, domain age, redirects, TLS, page peek).

Each check is independent and reports its own status, so one failing lookup never hides the others,
and the final report says exactly what could and could not be checked.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import unicodedata
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import requests

from . import netguard
from .brands import BRANDS, DISPLAY, LOGIN_WORDS, RISKY_TLDS, SHORTENERS

_SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu"}
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "$": "s"})


def registered_domain(host: str) -> str:
    labels = host.lower().strip(".").split(".")
    if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host.lower()


def _lev(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[-1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _sig(sid, title, detail, weight, severity):
    return {"id": sid, "title": title, "detail": detail, "weight": weight, "severity": severity}


def _brand_of(reg: str):
    for b, doms in BRANDS.items():
        if reg in doms:
            return b
    return None


# ---------------------------------------------------------------- static analysis
def static_signals(url: str) -> tuple[list[dict], dict]:
    sig, facts = [], {}
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    facts["host"] = host
    reg = registered_domain(host)
    facts["registered_domain"] = reg
    tld = host.rsplit(".", 1)[-1] if "." in host else ""

    if p.username or "@" in p.netloc:
        sig.append(_sig("userinfo_trick", "Fake-login trick in the address",
                        "Text before an '@' in a link is ignored by the browser; the real site is what comes after it.", 0.45, "high"))
    try:
        ipaddress.ip_address(host)
        sig.append(_sig("ip_host", "Link points to a raw IP address", "Real companies use domain names, not numbers.", 0.4, "high"))
        return sig, facts
    except ValueError:
        pass
    if re.fullmatch(r"(0x[0-9a-f]+|\d{8,10})", host):
        sig.append(_sig("ip_host", "Disguised numeric IP address", "Numbers like this can hide a raw IP address.", 0.45, "high"))

    scripts = set()
    for ch in host:
        if ch.isalpha():
            scripts.add(unicodedata.name(ch, "X").split(" ")[0])
    if "xn--" in host:
        sig.append(_sig("punycode", "International-lookalike domain (punycode)",
                        "Domains starting 'xn--' can display as familiar names using look-alike characters.", 0.3, "medium"))
    if len(scripts - {"LATIN"}) and "LATIN" in scripts:
        sig.append(_sig("mixed_script", "Mixes alphabets in one domain",
                        "Mixing e.g. Cyrillic and Latin letters is a known way to fake a brand name.", 0.5, "high"))

    brand = _brand_of(reg)
    if brand:
        facts["official_brand"] = brand
        sig.append(_sig("official_domain", f"Official {DISPLAY.get(brand, brand.title())} domain",
                        "The link goes to a genuine domain of that company. A real domain does not prove the message is genuine, since senders can be faked.", 0.0, "info"))
    else:
        label = reg.split(".")[0]
        tokens = [t for t in re.split(r"[-_.]", host) if t]
        def _norm(t: str) -> str:  # undo common look-alike swaps: 0->o, 1->l, rn->m, vv->w
            return t.translate(_LEET).replace("rn", "m").replace("vv", "w")
        norm_tokens = [_norm(t) for t in tokens]
        for b in BRANDS:
            name = DISPLAY.get(b, b.title())
            sub_part = host[: -len(reg)].rstrip(".") if host.endswith(reg) else ""
            if any(d in (sub_part + ".") or ("." + d) in ("." + sub_part + ".") for d in BRANDS[b]) and sub_part:
                sig.append(_sig("brand_subdomain_trick", f"Uses {name}'s real address as a decoy",
                                f"'{sub_part}' looks like {name}, but the actual site is '{reg}'.", 0.55, "high"))
                break
            hit_exact = [t for t in tokens if t == b or (len(b) >= 5 and b in t)]
            hit_leet = [t for t, n in zip(tokens, norm_tokens) if n == b and t != b]
            hit_typo = [t for t in tokens if len(b) >= 5 and t != b and 0 < _lev(_norm(t), b) <= 1]
            if hit_leet or hit_typo:
                sig.append(_sig("brand_lookalike", f"Misspelling of {name} in the domain",
                                f"'{(hit_leet or hit_typo)[0]}' imitates '{b}'. The real {name} domains are {', '.join(sorted(BRANDS[b])[:2])}.", 0.55, "high"))
                break
            if hit_exact:
                sig.append(_sig("brand_in_domain", f"Uses the name '{name}' but isn't {name}",
                                f"'{reg}' is not one of {name}'s real domains ({', '.join(sorted(BRANDS[b])[:2])}).", 0.45, "high"))
                break

        if host in SHORTENERS or reg in SHORTENERS:
            sig.append(_sig("shortener", "Link shortener hides the destination", "The real site isn't visible until you click.", 0.15, "low"))
        if tld in RISKY_TLDS:
            sig.append(_sig("risky_tld", f"'.{tld}' addresses are heavily used for abuse", "Cheap or free endings attract scammers; many legit sites avoid them.", 0.2, "low"))
        words = [w for w in LOGIN_WORDS if w in host]
        if words and not brand:
            sig.append(_sig("login_words", "Account/payment words in the domain", f"Contains: {', '.join(words[:3])}. Phishing sites love these.", 0.15, "low"))
        if "xn--" not in host and (host.count("-") >= 3 or host.count(".") >= 4 or len(host) > 40):
            sig.append(_sig("messy_host", "Unusually long or cluttered address", "Scam addresses are often stuffed with extra words and hyphens.", 0.1, "low"))
    return sig, facts


# ---------------------------------------------------------------- live checks (each can fail independently)
_rdap_cache: dict[str, tuple[float, datetime | None]] = {}


def rdap_created(domain: str, timeout: float = 6.0) -> datetime | None:
    """Domain registration date via public RDAP (no key). None if unknown."""
    r = requests.get(f"https://rdap.org/domain/{domain}", timeout=timeout, headers={"Accept": "application/rdap+json", "User-Agent": netguard.UA})
    if r.status_code != 200:
        raise RuntimeError(f"RDAP HTTP {r.status_code}")
    for ev in r.json().get("events", []):
        if ev.get("eventAction") == "registration":
            return datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
    return None


def tls_info(host: str, ip: str, timeout: float = 5.0) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((ip, 443), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            cert = s.getpeercert()
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    nb = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    return {"issuer": issuer.get("organizationName") or issuer.get("commonName", "unknown"), "not_before": nb}


def follow_redirects(url: str, max_hops: int = 5) -> dict:
    chain, cur, last = [], url, None
    for _ in range(max_hops + 1):
        last = netguard.fetch_hop(cur)
        chain.append({"url": cur, "status": last["status"]})
        loc = last.get("location")
        if last["status"] in (301, 302, 303, 307, 308) and loc:
            cur = urljoin(cur, loc)
            continue
        break
    return {"chain": chain, "final_url": cur, "final": last}


_PASSWORD = re.compile(r"<input[^>]+type\s*=\s*[\"']?password", re.I)
_FORM = re.compile(r"<form[^>]+action\s*=\s*[\"']([^\"']+)[\"']", re.I)
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_REFRESH = re.compile(r"<meta[^>]+http-equiv\s*=\s*[\"']?refresh", re.I)


def inspect_url(url: str, live: bool = True) -> dict:
    """Full inspection of one URL. Never raises; failures are recorded in `checks`."""
    signals, facts = static_signals(url)
    checks: dict[str, str] = {"static": "ok"}
    host, reg = facts["host"], facts["registered_domain"]
    chain, final_url, page = [], url, None

    if live and host:
        # DNS
        try:
            ips = netguard.public_ips(host)
            checks["dns"] = "ok"
            facts["ips"] = ips[:3]
        except netguard.Blocked as e:
            checks["dns"] = f"blocked: {e}"
            ips = []
        except LookupError as e:
            checks["dns"] = f"failed: {e}"
            ips = []
            signals.append(_sig("no_dns", "Domain doesn't resolve", "It may be new, mistyped, or already taken down.", 0.08, "low"))
        # Domain age
        if _brand_of(reg) is None:
            try:
                created = rdap_created(reg)
                if created:
                    age = (datetime.now(timezone.utc) - created).days
                    facts["domain_age_days"] = age
                    checks["rdap"] = "ok"
                    if age < 7:
                        signals.append(_sig("new_domain", f"Domain registered {age} day(s) ago", "Scam sites are usually brand new.", 0.5, "high"))
                    elif age < 30:
                        signals.append(_sig("new_domain", f"Domain registered {age} days ago", "Very new domains are a strong warning sign.", 0.4, "high"))
                    elif age < 180:
                        signals.append(_sig("new_domain", f"Domain only {age} days old", "Young domains deserve extra caution.", 0.18, "medium"))
                    elif age > 365 * 5:
                        signals.append(_sig("old_domain", f"Domain is {age // 365} years old", "Age is mildly reassuring, but old domains can be hijacked.", 0.0, "info"))
                else:
                    checks["rdap"] = "no registration date published"
            except Exception as e:  # noqa: BLE001
                checks["rdap"] = f"failed: {str(e)[:60]}"
        else:
            checks["rdap"] = "skipped (official domain)"
        # Redirects + page
        if ips or checks["dns"].startswith("blocked"):
            try:
                res = follow_redirects(url)
                chain, final_url, page = res["chain"], res["final_url"], res["final"]
                checks["redirects"] = f"ok ({len(chain) - 1} hop(s))"
                fhost = urlsplit(final_url).hostname or ""
                freg = registered_domain(fhost)
                facts["final_url"], facts["final_domain"] = final_url, freg
                if freg != reg:
                    signals.append(_sig("redirects_elsewhere", "Link redirects to a different site",
                                        f"{reg} sends you on to {freg}.", 0.18, "medium"))
                    fsig, _ = static_signals(final_url)
                    for s in fsig:
                        if s["id"] in ("brand_lookalike", "brand_in_domain", "brand_subdomain_trick", "punycode", "mixed_script", "ip_host"):
                            signals.append({**s, "title": "Destination: " + s["title"]})
                if len(chain) >= 4:
                    signals.append(_sig("long_chain", f"{len(chain) - 1} redirects in a row", "Chains of redirects are used to dodge security filters.", 0.12, "low"))
            except netguard.Blocked as e:
                checks["redirects"] = f"blocked: {e}"
            except Exception as e:  # noqa: BLE001
                checks["redirects"] = f"failed: {type(e).__name__}"
        # TLS (final host)
        fh = urlsplit(final_url).hostname
        if fh and final_url.startswith("https") and checks.get("redirects", "").startswith("ok"):
            try:
                fips = netguard.public_ips(fh)
                t = tls_info(fh, fips[0])
                age_d = (datetime.now(timezone.utc) - t["not_before"]).days
                facts["tls_issuer"], facts["tls_age_days"] = t["issuer"], age_d
                checks["tls"] = "ok"
                if age_d < 10 and _brand_of(registered_domain(fh)) is None:
                    signals.append(_sig("new_cert", "Security certificate issued days ago", "Fresh certificate on an unknown site; common for throwaway scam pages.", 0.08, "low"))
            except ssl.SSLCertVerificationError as e:
                checks["tls"] = "invalid certificate"
                signals.append(_sig("bad_cert", "Invalid security certificate", f"The site's HTTPS certificate failed verification ({e.verify_message}).", 0.35, "high"))
            except Exception as e:  # noqa: BLE001
                checks["tls"] = f"failed: {type(e).__name__}"
        elif final_url.startswith("http://") and checks.get("redirects", "").startswith("ok"):
            facts["no_https"] = True
        # Page peek (never rendered; regex only)
        if page and page.get("text"):
            txt = page["text"]
            checks["page"] = "ok"
            title = re.sub(r"\s+", " ", (_TITLE.search(txt).group(1) if _TITLE.search(txt) else "")).strip()[:80]
            facts["page_title"] = title
            fhost = urlsplit(final_url).hostname or ""
            freg = registered_domain(fhost)
            official = _brand_of(freg)
            has_pw = bool(_PASSWORD.search(txt))
            if has_pw and not official:
                signals.append(_sig("password_field", "Page asks for a password", "A login form on a site that isn't a known official domain.", 0.3, "high"))
                if facts.get("no_https"):
                    signals.append(_sig("password_http", "Password form without HTTPS", "Anything you type could be read in transit.", 0.2, "high"))
            for m in _FORM.finditer(txt):
                act = urljoin(final_url, m.group(1))
                areg = registered_domain(urlsplit(act).hostname or "")
                if has_pw and areg and areg != freg:
                    signals.append(_sig("form_posts_elsewhere", "Login form sends your details to another site", f"The form submits to {areg}, not {freg}.", 0.35, "high"))
                    break
            low = (title + " " + txt[:20000]).lower()
            for b in BRANDS:
                if re.search(rf"\b{re.escape(DISPLAY.get(b, b).lower())}\b", title.lower()) and not official and _brand_of(freg) is None:
                    signals.append(_sig("brand_page_wrong_domain", f"Page is titled like {DISPLAY.get(b, b.title())} but isn't",
                                        f"Title '{title}' on {freg}.", 0.4, "high"))
                    break
            if _REFRESH.search(txt):
                signals.append(_sig("meta_refresh", "Page auto-redirects itself", "Silent page-level redirects are used to hide the real destination.", 0.1, "low"))
        elif page is not None:
            checks["page"] = "not an HTML page"
    elif not live:
        checks["live"] = "skipped"

    keep = 1.0
    for s in signals:
        keep *= 1 - s["weight"]
    return {"url": url, "host": host, "registered_domain": reg, "score": round(1 - keep, 3), "signals": signals,
            "chain": chain, "final_url": final_url, "facts": {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in facts.items()},
            "checks": checks}
