# Scam Triage: "Is this legit?"

A team of three Fetch.ai agents that checks a suspicious text, email or link and returns a verdict **backed by real checks**, not a chatbot's opinion. People find it in ASI:One, paste a message, and get: what it looks like, the evidence, what to do now, what to do if they already clicked or paid, and where to report it.

> It never says a message is "safe". It reports what it found, and what it could not check.

## The agents

```
 You (ASI:One chat)
        │  Chat Protocol
        ▼
 ┌────────────────────┐  AnalyzeMessageRequest   ┌──────────────────────────┐
 │   Scam Triage      │ ───────────────────────► │ Scam Message Analyst     │
 │  (front agent)     │                          │ tactics, named patterns  │
 │  orchestrates,     │  InspectLinksRequest     ├──────────────────────────┤
 │  scores, explains  │ ───────────────────────► │ Scam Link Inspector      │
 └────────────────────┘                          │ DNS · RDAP age · redirects│
        ▲  falls back to local checks            │ TLS · lookalikes · forms │
        └─ if a specialist is down               └──────────────────────────┘
```

- **Scam Triage** (the one users talk to): extracts links, *hires* both specialists in parallel over typed agent-to-agent messages, combines their findings, applies hard-override rules (e.g. gift-card demands), and writes the report. If a specialist doesn't answer it degrades gracefully, says so in the report, and still returns a verdict.
- **Scam Message Analyst**: 17 transparent tactic detectors (urgency, threats, credential/OTP requests, gift-card/crypto/wire demands, impersonation, fake prizes, delivery-fee and toll texts, job "tasks", romance openers, family emergencies, boss impersonation, ...) and 9 named scam patterns. Every hit shows the exact words that triggered it.
- **Scam Link Inspector**: static lookalike analysis (misspelled brands incl. `0/1/rn/vv` swaps, `brand.com.evil.xyz` decoys, punycode and mixed alphabets, `google.com@evil.ru`, raw IPs, shorteners, risky endings) plus live checks: DNS, **domain age via RDAP**, **redirect chain**, **TLS certificate validity**, and a **page peek** for password forms posting to another site. Each check reports its own status, so one failure never hides the others.

The Message Analyst and Link Inspector also speak the Chat Protocol. By default they run on a local endpoint and are hired by Triage on the same machine. To list them on Agentverse so anyone can hire them directly, build them with `build(specialists="mailbox")` and run each in its own process.

## Fetch.ai challenge checklist

| Requirement | Status |
|---|---|
| Agents on Agentverse | Triage built with `mailbox=True` and a published description/README. **You connect it with the Inspector link on first run** (see below) |
| Agent Chat Protocol | Implemented on all three agents (`chat_protocol_spec`, `publish_manifest=True`) |
| Multi-agent orchestration | Triage → Message Analyst + Link Inspector, typed request/response, parallel, with fallback |
| Tool execution | Real DNS/RDAP/HTTP/TLS checks, not LLM guesses |
| Whole workflow in one ASI:One conversation | Paste → verdict + next steps, no external site needed |
| Reliability / error handling | Per-check status, timeouts, specialist-down fallback, tested |
| Public repo with run + test steps | This file |
| Not done yet | ASI:One interactive cards, Payment Protocol (see Roadmap) |

No LLM and no API key are needed: it runs offline-capable and fast, and can keep running after the hackathon.

## Run it

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

**Try the checks from the command line (no agents):**
```bash
.venv/bin/python -m scamtriage 'USPS: your package is on hold. Pay the $1.99 redelivery fee within 24 hours: hxxps://usps-track[.]help/pay'
```

**Run the agents:**
```bash
.venv/bin/python agents/run_all.py
```
This starts two processes: the **Scam Triage** agent on port 8001 (the one users talk to) and the **Message Analyst + Link Inspector** on port 8002 (hired by Triage over a local endpoint). Triage prints an **Inspector** link. Open it, sign in to Agentverse, click **Connect → Mailbox**, and the agent is reachable through Agentverse and ASI:One while your machine stays on. Find *Scam Triage* in ASI:One or the Agentverse chat and paste a message.

(Why separate processes: the Inspector asks one port for one agent's info, so the agent you connect needs its own port. To also list the specialists on Agentverse, build them with `build(specialists="mailbox")` and run each in its own process.)

Seeds (agent identities) are generated into `.seeds` (git-ignored). Override with `SEED_TRIAGE`, `SEED_MESSAGE`, `SEED_LINK`; change ports with `AGENT_BASE_PORT`.

## Test it

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest tests -q          # 33 tests, about 80 s
.venv/bin/python tests/agent_flow.py full    # real Chat Protocol conversation, specialists hired
.venv/bin/python tests/agent_flow.py nospecialists   # specialists down: must degrade gracefully
```
The tests cover extraction (including defanged links), every tactic and lookalike class, false-positive guards on legit domains (paypal.com, amazon.co.uk), the network guard, live inspection against a local phishing-page fixture (redirect + password form posting elsewhere + brand-titled page), verdict rules, and the two agent flows. They use no external network.

## Safety design

Inspecting hostile links is risky, so:
- Only `http/https` on ports 80/443; every hop's host must resolve to **public** addresses (localhost, private ranges and cloud-metadata addresses are never contacted).
- Pages are never rendered or executed; body capped at 64 KB; no cookies; read-only requests with an identifying User-Agent.
- Scam domains in replies are written like `evil[.]com` so they can't be clicked by accident.
- Known limitation: DNS is validated right before the request, not pinned, so a hostile DNS rebinding attack is theoretically possible. Run it as an unprivileged user without access to internal services.

## Honest limits
- Rule-based detection catches common scams, not novel ones. A clean result means "no red flags found", not "safe".
- Domain age depends on public RDAP data; some country domains publish none (reported as "not checked").
- Brand list covers 37 commonly impersonated brands; add more in `scamtriage/brands.py`.
- English-language wording rules.

## Roadmap
ASI:One interactive cards (e.g. "Report this" / "Check another"), Payment Protocol for a paid "deep scan" tier, more languages, a bigger brand list, and an optional LLM second opinion on ambiguous wording.

## Layout
`scamtriage/` detection core · `agents/` the three uAgents · `tests/` · `examples/`
