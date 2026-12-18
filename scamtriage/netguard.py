"""Safe outbound requests for inspecting hostile URLs.

Rules: http/https only, standard ports only, every hop's host must resolve to PUBLIC addresses
(no localhost, private, link-local, cloud-metadata ranges), tiny body cap, no cookies, never rendered.
Tests set SCAMTRIAGE_ALLOW_PRIVATE=1 to talk to a local fixture server.
"""
from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urlsplit

import requests

UA = "ScamTriageBot/0.1 (link safety inspection; no cookies; read-only)"


class Blocked(Exception):
    """Target is not allowed to be contacted."""


def _allow_private() -> bool:
    return os.getenv("SCAMTRIAGE_ALLOW_PRIVATE") == "1"


def public_ips(host: str, port: int = 443) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise LookupError(f"does not resolve ({e.strerror or e})")
    ips = sorted({i[4][0].split("%")[0] for i in infos})
    if not ips:
        raise LookupError("no addresses")
    if not _allow_private():
        for ip in ips:
            a = ipaddress.ip_address(ip)
            if not a.is_global or a.is_multicast:
                raise Blocked(f"{host} resolves to a non-public address, so it was not contacted")
    return ips


def check_url_allowed(url: str) -> tuple[str, int]:
    p = urlsplit(url)
    if p.scheme not in ("http", "https"):
        raise Blocked("only http/https links are inspected")
    if not p.hostname:
        raise Blocked("no host")
    port = p.port or (443 if p.scheme == "https" else 80)
    if not _allow_private() and port not in (80, 443):
        raise Blocked(f"non-standard port {port} not contacted")
    public_ips(p.hostname, port)
    return p.hostname, port


def fetch_hop(url: str, timeout: float = 6.0, max_bytes: int = 65536) -> dict:
    """One request, no redirect following. Returns status, location, content-type and a capped text body."""
    check_url_allowed(url)
    with requests.Session() as s:
        s.trust_env = False
        r = s.get(url, headers={"User-Agent": UA, "Accept": "text/html,*/*;q=0.5"}, timeout=timeout,
                  allow_redirects=False, stream=True, verify=True)
        try:
            body = b""
            for chunk in r.iter_content(8192):
                body += chunk
                if len(body) >= max_bytes:
                    break
            ctype = r.headers.get("Content-Type", "")
            text = body.decode(r.encoding or "utf-8", "replace") if "html" in ctype.lower() or not ctype else ""
            return {"status": r.status_code, "location": r.headers.get("Location"), "content_type": ctype, "text": text}
        finally:
            r.close()
