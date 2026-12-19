import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scamtriage import desk


class R:
    def __init__(self, code, data): self.status_code, self._d = code, data
    def json(self): return self._d


def test_shield_parses_flagged(monkeypatch):
    monkeypatch.setattr(desk.requests, "post", lambda *a, **k: R(200, {"safe": False, "quarantined": True, "threat_flags": ["PROMPT_INJECTION_OVERRIDE"], "reliability_score": 0, "sanitized_text": "x", "receipt_sig": "ed25519:1"}))
    s = desk.shield_check("hi")
    assert s["quarantined"] and s["flags"] == ["PROMPT_INJECTION_OVERRIDE"]
    assert "flagged" in desk.shield_line(s) and "prompt injection override" in desk.shield_line(s)


def test_shield_failures_return_none(monkeypatch):
    monkeypatch.setattr(desk.requests, "post", lambda *a, **k: R(500, {}))
    assert desk.shield_check("hi") is None
    def boom(*a, **k): raise RuntimeError("net")
    monkeypatch.setattr(desk.requests, "post", boom)
    assert desk.shield_check("hi") is None and "unavailable" in desk.shield_line(None)


def test_partner_reply_is_screened_and_capped():
    clean = {"safe": True, "quarantined": False, "flags": [], "score": 90, "sanitized": "ok body", "signed": True}
    assert desk.clean_partner_reply("raw", clean) == "ok body"
    assert desk.clean_partner_reply("evil", {**clean, "quarantined": True}) is None
    assert len(desk.clean_partner_reply("a" * 5000, None)) <= desk.MAX_PARTNER_TEXT + 1


def test_assemble_degrades_and_defangs():
    txt = desk.assemble("**LIKELY A SCAM** 85/100", None, [("http://evil.example/x", None)], None, {"ShieldGate": "failed", "Triage agent": "ok", "SiteDoctor": "skipped", "Redactor": "skipped"})
    assert "LIKELY A SCAM" in txt and "hxxp://evil[.]example/x" in txt and "http://evil" not in txt
    assert "unavailable" in txt and "Pipeline" in txt and "Safe-to-share" not in txt
    full = desk.assemble("T", {"safe": True, "quarantined": False, "flags": [], "score": 90, "sanitized": "", "signed": True}, [], "call me at [REDACTED]", {"ShieldGate": "ok"})
    assert "clean" in full and "Safe-to-share" in full and "[REDACTED]" in full


def test_summarize_audit_unreachable_and_scored():
    bad = "## SiteDoctor Live Audit Report ### Website Audit Failed - Error: NameResolutionError Failed to resolve 'x.help' ..."
    assert "doesn't resolve" in desk.summarize_audit(bad)
    ok = "## Report\nLaunch Readiness Score: 72 / 100. HTTPS is on but CSP is missing."
    assert desk.summarize_audit(ok).startswith("Launch-readiness score 72/100.")
    assert desk.summarize_audit(None) is None
