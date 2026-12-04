# TrustTick

**Pehle tick, phir saaman.** Check the payment before you hand over the goods.

Small shopkeepers in Pakistan get shown fake payment screenshots every day: an edited amount, a reused receipt, a made-up transaction ID. TrustTick reads the screenshot and checks it against the payments the shop actually received, then answers **Real, Suspicious or Fake** in a few seconds.

Built by team **AegisAI** for the GDG Live Pakistan Buildathon 2026 (Google Antigravity, agents at the core).

## How it works

```
Screenshot -> Guardian (input) -> Reader -> Guardian (output) -> Matcher -> Verdict
```

- **Reader** pulls the amount, transaction ID, time and sender out of the screenshot (Gemini, or a built-in mock for offline demos). It never sees the ledger.
- **Matcher** looks for that exact transaction in the shop's own ledger and checks it was not already used.
- **Verdict** is decided by fixed rules in code. The language model may explain the result in plain words, but it cannot change it.
- **AgentDNA (Layer 2)** is the security layer around all of this. Every agent has an identity and deny-by-default permissions, handoffs are signed so a tampered result is caught, text hidden in a screenshot (prompt injection) is detected, and every action goes into a tamper-evident audit log.

## Repo layout

```
backend/    FastAPI app: Layer 1 (verification) + Layer 2 (AgentDNA)
frontend/   Plain HTML/CSS/JS app, no build step
docs/       Architecture, API examples, AgentDNA, demo script, deployment
```

## Run it (about 3 minutes)

Backend (Python 3.11 or newer):

```bash
cd backend
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env               # mock mode, no API key needed
uvicorn app.main:app --port 8000
```

Frontend (second terminal):

```bash
cd frontend
python -m http.server 5173
```

Open http://localhost:5173, log in with any Shop ID (for example `shop_demo`), and try the files in `backend/samples/`. For a clean demo, stop the backend and delete `backend/data/*.sqlite3*` first.

Run the tests: `cd backend && python -m pytest -q` (455 tests).

To use real Gemini reading instead of the mock, set `TRUSTTICK_LLM_MODE=gemini` and `GEMINI_API_KEY` in `backend/.env`.

## Demo order

See `docs/DEMO_SCRIPT.md`. Short version: wrong amount, unknown ID, edited time, hidden injection (blocked by the Guardian), genuine (REAL), same receipt again (FAKE, already used).

## What it does not do (on purpose)

- It does not prove that a screenshot is genuine. Image forensics is a different, much harder problem. TrustTick treats the screenshot as untrusted and only trusts the shop's own ledger.
- It does not call a bank or payment provider. There is no public bank API to use in a hackathon, so the ledger (uploaded as CSV) stands in for a trusted feed. Connecting a real bank or SMS feed is the first production step.
- There is no real login. The Shop ID is a demo identity stored on the device.
- "Money at risk" in reports is an estimate from flagged amounts, not recovered funds.

A `REAL` verdict means: the transaction ID and exact amount match the shop's ledger, the time is close, and it was not used before.

## Team

Details and links live in `frontend/js/team.js` and show on the site.
