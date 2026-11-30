# TrustTick

AI-powered payment verification for shopkeepers and online sellers in Pakistan.

Fake or edited "payment successful" screenshots cost small vendors money every day. TrustTick lets a vendor upload a screenshot, and a team of AI agents checks it against the vendor's real received payments (CSV ledger) and returns a verdict: REAL, SUSPICIOUS or FAKE, with a clear reason.

## How it works
Screenshot -> Guardian (input check) -> Reader -> Guardian (output check) -> Matcher -> Verdict

- Reader: extracts amount, transaction ID, time and sender from the screenshot
- Matcher: checks the ledger (ID exists, amount matches, ID not used before)
- Verdict: hard-coded rules decide the result; the LLM only explains it
- AgentDNA (Layer 2): agent identities, permissions and a Guardian that guards against prompt injection and tampering

## Structure
- backend/   FastAPI backend, agents and AgentDNA layer
- frontend/  Web app (HTML, CSS, JavaScript)
- docs/      API contract, demo script

Built for the GDG Live Pakistan Buildathon 2026 with Google Antigravity.
Note: all demo data is synthetic. TrustTick is a verification aid, not a forensic guarantee.
