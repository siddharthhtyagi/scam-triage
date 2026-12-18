import http.server
import json
import threading

import pytest

from scamtriage import link_inspect, netguard
from scamtriage.extract import extract_entities, extract_urls, refang
from scamtriage.link_inspect import inspect_url, registered_domain, static_signals
from scamtriage.message_signals import analyze_message
from scamtriage.verdict import build_report, triage

TOLL = "FINAL NOTICE: you have an unpaid toll balance of $4.15. Pay within 24 hours to avoid a fine: hxxps://e-zpass-pay[.]top/now"
BENIGN = "Hi Sam, your dentist appointment is tomorrow at 3pm. Reply C to confirm."


def ids(sigs):
    return {s["id"] for s in sigs}


# ---------------- extraction
def test_refang_and_urls():
    assert refang("hxxps://evil[.]com/x") == "https://evil.com/x"
    assert extract_urls("go to hxxp://a-b[.]top/p, or bit.ly/abc!") == ["http://a-b.top/p", "https://bit.ly/abc"]


def test_urls_ignore_emails_and_dedupe():
    assert extract_urls("mail me at bob@example.com or www.shop.com/a and www.shop.com/a/") == ["https://www.shop.com/a"]
    assert extract_urls("no links here, e.g. fine.") == []


def test_entities():
    e = extract_entities("Call +1 555-123-4567 or email help@x.org about $49.99")
    assert e["emails"] == ["help@x.org"] and e["amounts"] == ["$49.99"] and e["phones"]


# ---------------- message analysis
def test_toll_scam_detected():
    r = analyze_message(TOLL)
    assert {"urgency", "threat", "fee_for_delivery"} <= ids(r["signals"]) or {"urgency", "fee_for_delivery"} <= ids(r["signals"])
    assert r["score"] > 0.5 and "toll" in r["pattern"]["name"].lower()


def test_gift_card_and_credentials():
    assert "irreversible_payment" in ids(analyze_message("Buy 5 Google Play gift cards and send me the codes")["signals"])
    assert "credentials" in ids(analyze_message("Please verify your password and send the one-time code you receive")["signals"])


def test_benign_message_is_quiet():
    r = analyze_message(BENIGN)
    assert r["score"] < 0.1 and r["pattern"] is None


# ---------------- static link analysis
@pytest.mark.parametrize("url,expect", [
    ("https://paypa1-secure-login.xyz/verify", "brand_lookalike"),
    ("https://paypal.com.account-verify.top/x", "brand_subdomain_trick"),
    ("https://rnicrosoft.com/", "brand_lookalike"),
    ("https://usps-track.help/pay", "brand_in_domain"),
    ("https://google.com@evil.ru/", "userinfo_trick"),
    ("http://192.168.1.5/login", "ip_host"),
    ("https://xn--pypal-4ve.com/", "punycode"),
    ("https://bit.ly/abc", "shortener"),
])
def test_static_detections(url, expect):
    assert expect in ids(static_signals(url)[0])


@pytest.mark.parametrize("url", ["https://www.paypal.com/signin", "https://amazon.co.uk/orders", "https://example.com/", "https://github.com/x"])
def test_no_false_positives_on_legit(url):
    sig, _ = static_signals(url)
    assert not any(s["weight"] > 0.2 for s in sig), sig


def test_registered_domain():
    assert registered_domain("a.b.example.co.uk") == "example.co.uk"
    assert registered_domain("www.paypal.com") == "paypal.com"


# ---------------- network guard
@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://localhost/", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.5/", "http://[::1]/", "ftp://example.com/", "https://example.com:8443/"])
def test_guard_blocks_internal_and_odd_targets(url):
    with pytest.raises((netguard.Blocked, LookupError)):
        netguard.check_url_allowed(url)


def test_inspect_never_contacts_internal(monkeypatch):
    called = []
    monkeypatch.setattr(netguard.requests.Session, "get", lambda *a, **k: called.append(1))
    r = inspect_url("http://169.254.169.254/latest/meta-data/")
    assert not called and r["checks"]["dns"].startswith("blocked")


# ---------------- live inspection against a local phishing-like fixture
class Phish(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def do_GET(self):
        if self.path == "/go":
            self.send_response(302); self.send_header("Location", "/login"); self.end_headers(); return
        body = (b"<html><head><title>PayPal - Log in</title></head><body><form action='http://collector.example-evil.top/post'>"
                b"<input type='text' name='u'><input type='password' name='p'></form></body></html>")
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(body)


@pytest.fixture()
def phish_server(monkeypatch):
    monkeypatch.setenv("SCAMTRIAGE_ALLOW_PRIVATE", "1")
    monkeypatch.setattr(link_inspect, "rdap_created", lambda d, timeout=6: (_ for _ in ()).throw(RuntimeError("offline")))
    srv = http.server.HTTPServer(("127.0.0.1", 0), Phish)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def test_live_inspection_finds_phishing_page(phish_server):
    r = inspect_url(f"http://127.0.0.1:{phish_server}/go")
    found = ids(r["signals"])
    assert {"password_field", "form_posts_elsewhere", "brand_page_wrong_domain", "ip_host"} <= found
    assert len(r["chain"]) == 2 and r["checks"]["redirects"].startswith("ok") and r["checks"]["rdap"].startswith("failed")
    assert r["score"] > 0.8


# ---------------- verdicts
def test_verdict_levels_and_never_says_safe():
    bad = triage(TOLL, live=False)
    assert bad["level"] == "LIKELY A SCAM" and bad["risk"] >= 75
    ok = triage(BENIGN, live=False)
    assert ok["level"] == "NO CLEAR RED FLAGS FOUND" and "not a guarantee" in ok["text"]
    assert "safe" not in ok["text"].lower().replace("safely", "")


def test_report_defangs_domains_and_lists_checks():
    t = triage("Your PayPal is locked, verify your password now https://paypa1-secure-login.xyz/verify", live=False)["text"]
    assert "https://" not in t and "paypa1-secure-login[.]xyz" in t and "What I checked" in t


def test_hard_override_for_gift_cards():
    assert triage("Hi it's your boss, quick favor: buy gift cards and send codes", live=False)["risk"] >= 80


# ---------------- agents over the Chat Protocol (subprocess; ~30s each)
import subprocess, sys, pathlib  # noqa: E402

@pytest.mark.parametrize("mode", ["full", "nospecialists"])
def test_agent_flow(mode):
    root = pathlib.Path(__file__).resolve().parent.parent
    p = subprocess.run([sys.executable, str(root / "tests" / "agent_flow.py"), mode], capture_output=True, text=True, timeout=150, cwd=root)
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-1500:]
