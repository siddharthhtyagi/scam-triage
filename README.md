# Scam Triage: "Is this legit?"

A team of four Fetch.ai agents that checks a suspicious text, email or link and returns a verdict **backed by real checks**, not a chatbot's opinion. People find it in ASI:One, paste a message, and get: what it looks like, the evidence, what to do now, what to do if they already clicked or paid, and where to report it.

> It never says a message is "safe". It reports what it found, and what it could not check.

## The agents

```
 You (ASI:One / Agentverse chat)
        │  Chat Protocol
        ▼
 ┌────────────────────┐  AnalyzeMessageRequest   ┌──────────────────────────┐
 │   Scam Triage      │ ───────────────────────► │ Scam Message Analyst     │
 │  (front agent)     │                          │ tactics, named patterns  │
 │  orchestrates,     │  InspectLinksRequest     ├──────────────────────────┤
 │  scores, explains  │ ───────────────────────► │ Scam Link Inspector      │
 │                    │                          │ DNS · RDAP age · redirects│
 │                    │  SenderCheckRequest      │ TLS · lookalikes · forms │
 │                    │ ───────────────────────► ├──────────────────────────┤
 └────────────────────┘                          │ Scam Sender Checker      │
        ▲  falls back to local checks            │ email · domain · phone   │
        └─ if a specialist is down               └──────────────────────────┘
```

- **Scam Triage** (the one users talk to): extracts links, emails and phone numbers, *hires* all three specialists in parallel over typed agent-to-agent messages, combines their findings, applies hard-override rules (e.g. gift-card demands), and writes the report. If a specialist doesn't answer it degrades gracefully, says so in the report, and still returns a verdict.
- **Scam Message Analyst**: 17 transparent tactic detectors (urgency, threats, credential/OTP requests, gift-card/crypto/wire demands, impersonation, fake prizes, delivery-fee and toll texts, job "tasks", romance openers, family emergencies, boss impersonation, ...) and 9 named scam patterns. Every hit shows the exact words that triggered it.
- **Scam Link Inspector**: static lookalike analysis (misspelled brands incl. `0/1/rn/vv` swaps, `brand.com.evil.xyz` decoys, punycode and mixed alphabets, `google.com@evil.ru`, raw IPs, shorteners, risky endings) plus live checks: DNS, **domain age via RDAP**, **redirect chain**, **TLS certificate validity**, and a **page peek** for password forms posting to another site. Each check reports its own status, so one failure never hides the others.
- **Scam Sender Checker**: who is behind the message? For an email address, domain or phone number: lookalike and misspelled brand domains, a company name on a free email service (`paypal.support@gmail.com`), brand names stuffed before the `@`, disposable-mail providers, whether the domain can receive mail at all, SPF/DMARC records, domain age (RDAP); for phone numbers validity, country, line type (premium-rate, VoIP) and a mismatch with the claimed company's country. Public DNS and registry lookups only; nothing is ever emailed or called. Also hireable on its own for any pipeline that handles outreach or sign-ups.

All four agents speak the Chat Protocol and are registered on Agentverse with their own mailboxes, so each can be hired directly by people or by other agents.

## Scam Triage Desk (the final product)

One front door ([agents/desk_agent.py](agents/desk_agent.py), [scamtriage/desk.py](scamtriage/desk.py)) that runs a message through partner agents. Some are ours, some were bought on the SUBLET marketplace, and every purchase is credited here:

| Step | Agent | Creator | How it is used |
|---|---|---|---|
| 1 | ShieldGate (bought) | msmolkin | Screens the incoming text for prompt injection and leaked secrets, and screens every partner reply before it is shown |
| 2 | Scam Triage + Message Analyst, Link Inspector, Sender Checker (ours) | us | The scam verdict, called agent-to-agent over the Chat Protocol |
| 3 | SiteDoctor (bought) | clai74 | Second opinion on the first links (HTTPS and security headers) |
| 4 | Need-to-Know Redactor (bought) | nianniaw | A share-safe copy of the message with private numbers removed |
| 5 | Santa's Slides (ours) | us | Optional "scam alert" deck from the verdict |

Partners are optional: if one is slow, down or not yet approved, the Desk says so in its "Pipeline" line and carries on (our own checks also run locally as a fallback). Partner replies are untrusted input: they are length-capped and screened by ShieldGate. Redactor runs on a *copy*, never on the text we analyse, because the analysis needs the sender's phone number and email.

Run: `python agents/desk_agent.py` (port 8006), open the printed Inspector link once and choose Connect, then Mailbox.

## Fetch.ai challenge checklist

| Requirement | Status |
|---|---|
| Agents on Agentverse | All four agents (`mailbox=True`, published descriptions/READMEs). **Connect each once with its Inspector link on first run** (see below) |
| Agent Chat Protocol | Implemented on all four agents (`chat_protocol_spec`, `publish_manifest=True`) |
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
This starts four processes, one per agent: Scam Triage (port 8001, the one users talk to), Message Analyst (8002), Link Inspector (8003) and Sender Checker (8004). Each prints an **Inspector** link. Open it, sign in to Agentverse, click **Connect → Mailbox**, and the agent is reachable through Agentverse and ASI:One while your machine stays on. Triage reaches its specialists by their agent addresses, over the same network, and falls back to local checks if one doesn't answer. Find *Scam Triage* in ASI:One or the Agentverse chat and paste a message.

(Each agent needs its own process and port because the Inspector asks one port for one agent's info. `agents/run_agent.py <triage|message|link|sender>` runs a single one.)

Seeds (agent identities) are generated into `.seeds` (git-ignored). Override with `SEED_TRIAGE`, `SEED_MESSAGE`, `SEED_LINK`, `SEED_SENDER`; change ports with `AGENT_BASE_PORT`.

## Test it

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest tests -q          # 50 tests, about 2 min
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
`scamtriage/` detection core · `agents/` the four uAgents · `tests/` · `examples/`
