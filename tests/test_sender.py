"""Sender Checker: offline tests (DNS and registry lookups are mocked)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402

from scamtriage import sender_inspect as si  # noqa: E402
from scamtriage.verdict import sender_items, triage  # noqa: E402


def ids(r):
    return {s["id"] for s in r["signals"]}


def test_classify():
    assert si.classify("a@b.com") == "email"
    assert si.classify("+1 (800) 275-8777") == "phone"
    assert si.classify("412-555-0147") == "phone"
    assert si.classify("paypal.com") == "domain"
    assert si.classify("https://evil.xyz/login") == "domain"


def test_lookalike_sender_is_high_risk():
    r = si.inspect_sender("support@paypa1.com", "PayPal", live=False)
    assert r["verdict"] == "HIGH RISK" and r["score"] >= 0.8


def test_freemail_impersonation():
    r = si.inspect_sender("paypal.support.team@gmail.com", "PayPal", live=False)
    assert {"freemail_claim", "brand_in_local"} <= ids(r)
    assert r["verdict"] == "HIGH RISK"


def test_official_sender_is_clean():
    r = si.inspect_sender("noreply@paypal.com", "PayPal", live=False)
    assert r["signals"] == [] and r["facts"]["official_brand"] == "PayPal"


def test_unrelated_company_mismatch():
    r = si.inspect_sender("billing@acme-widgets.com", "Chase", live=False)
    assert "brand_mismatch" in ids(r)


def test_disposable_domain():
    assert "disposable" in ids(si.inspect_sender("x@mailinator.com", live=False))


def test_bad_syntax_never_raises():
    for junk in ["not an email@", "@@@", "", "   ", "a@", "+", "999", "http://", "ünï@çode.com"]:
        r = si.inspect_sender(junk, live=False)
        assert set(r) >= {"item", "kind", "score", "verdict", "signals", "facts", "checks"}


def test_phone_premium_rate_and_foreign():
    assert "premium_rate" in ids(si.inspect_sender("+1 900 555 0100"))
    r = si.inspect_sender("+234 802 000 0000", "Chase bank")
    assert "foreign_for_brand" in ids(r) and r["facts"]["region"] == "NG"
    assert "foreign_number" in ids(si.inspect_sender("+44 7911 123456"))


def test_phone_home_region_is_not_foreign():
    assert "foreign_number" not in ids(si.inspect_sender("+44 7911 123456", home_region="GB"))


def test_dns_checks_are_mocked(monkeypatch):
    monkeypatch.setattr(si, "dns_has_mail", lambda d: "")
    monkeypatch.setattr(si, "dns_txt", lambda n: [])
    monkeypatch.setattr(si, "rdap_created", lambda d: __import__("datetime").datetime.now(__import__("datetime").timezone.utc))
    r = si.inspect_sender("hello@brand-new-shop.com")
    assert {"no_mail", "new_domain", "no_auth_records"} <= ids(r)
    assert r["checks"]["mail_dns"] == "no mail records"


def test_official_domain_reports_spoof_protection(monkeypatch):
    monkeypatch.setattr(si, "dns_has_mail", lambda d: "mx")
    monkeypatch.setattr(si, "dns_txt", lambda n: ["v=DMARC1; p=reject"] if n.startswith("_dmarc") else ["v=spf1 -all"])
    r = si.inspect_sender("noreply@paypal.com", "PayPal")
    assert r["facts"]["dmarc"] == "reject" and "spoof_protection" in r["facts"] and r["signals"] == []


def test_failed_lookups_are_reported_not_raised(monkeypatch):
    def boom(*a, **k):
        raise TimeoutError("dns down")
    monkeypatch.setattr(si, "dns_has_mail", boom)
    monkeypatch.setattr(si, "dns_txt", boom)
    monkeypatch.setattr(si, "rdap_created", boom)
    r = si.inspect_sender("a@example.org")
    assert r["checks"]["mail_dns"].startswith("failed") and r["checks"]["rdap"].startswith("failed")
    assert "could not check" in si.format_results([r])


def test_inspect_many_dedupes_and_caps():
    items = ["a@x.com", "A@X.com"] + [f"u{i}@x.com" for i in range(10)]
    out = si.inspect_many(items, live=False)
    assert len(out) == si.MAX_ITEMS and out[0]["item"] == "a@x.com" and len({o["item"].lower() for o in out}) == len(out)


def test_report_is_defanged():
    text = si.format_results([si.inspect_sender("support@paypa1.com", "PayPal", live=False)])
    assert "paypa1[.]com" in text and "paypa1.com" not in text


def test_triage_includes_sender_findings():
    out = triage("Chase alert: unusual login. Call +234 802 000 0000 or email chase.security@gmail.com or your account will be closed.", live=False)
    assert out["level"] == "LIKELY A SCAM" and "free email service" in out["text"] and "Nigeria" in out["text"]


def test_noisy_phone_does_not_raise_score():
    # an order number that looks like a phone must not push a harmless message into a warning
    out = triage("Hi Sam, your order 4821937465 is ready for pickup at the cafe.", live=False)
    assert out["level"] == "NO CLEAR RED FLAGS FOUND"


def test_sender_items_limit():
    assert len(sender_items({"emails": ["a@b.co"] * 3, "phones": ["+1 800 275 8777"] * 3}, limit=4)) == 4
