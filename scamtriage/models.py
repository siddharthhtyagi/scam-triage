"""Typed agent-to-agent messages (used when the Triage agent hires its specialists)."""
from uagents import Model


class AnalyzeMessageRequest(Model):
    text: str


class AnalyzeMessageResponse(Model):
    result_json: str


class InspectLinksRequest(Model):
    urls: list[str]
    live: bool = True


class InspectLinksResponse(Model):
    results_json: str


class SenderCheckRequest(Model):
    items: list[str]          # email addresses, domains or phone numbers
    claimed: str = ""         # who the sender claims to be (or the message text)
    home_region: str = "US"   # where you expect a local number to be from
    live: bool = True


class SenderCheckResponse(Model):
    results_json: str
