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
