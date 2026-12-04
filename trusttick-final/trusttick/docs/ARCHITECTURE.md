# Architecture

## Pipeline

```
POST /verify (image, shop_id)
   |
   v
Guardian (input)  -- checks image metadata for hidden instructions
   v
Reader            -- vision model returns strict JSON: amount, txn_id, time, sender, app
   v
Guardian (output) -- inspects every extracted text field for prompt injection and bad structure
   v
Matcher           -- tools: find_txn, check_duplicate, compare_amount, compare_time
   v
Verdict           -- hard rules in code decide REAL / SUSPICIOUS / FAKE and the risk score
   v
Response + audit trail
```

If the Guardian blocks at any point the result is at least SUSPICIOUS, never REAL.

## Verdict rules (in code, not in the model)

| Situation | Verdict |
|---|---|
| Transaction ID already used for a verified payment | FAKE |
| Transaction ID not in this shop's ledger | FAKE |
| ID found, amount not exactly equal | SUSPICIOUS |
| ID and amount match, time differs by more than 10 minutes | SUSPICIOUS |
| Guardian blocked, or the image could not be read | SUSPICIOUS |
| ID and exact amount match, time and sender consistent, not used before | REAL |

The language model only writes a short explanation from these facts. It cannot change the verdict or the risk score.

A transaction ID is marked as used only when a REAL verdict claims it, and that claim is atomic, so two simultaneous requests cannot both get REAL for the same ID.

## Layers

- **Layer 1 (`backend/app`)**: FastAPI, strict Pydantic models, SQLite for used IDs, ledger and history, timezone handling (default Asia/Karachi), CORS, `/verify`, `/history`, `/report`, `/ledger/upload`, `/ledger/count`.
- **Layer 2 (`backend/agentdna`, `backend/app/guardian`)**: identity registry, deny-by-default permissions with runtime guards, Ed25519-signed handoffs checked by the receiving agent (with replay protection), content inspection for prompt injection (English, Roman Urdu, Urdu, plus homoglyph, leetspeak and zero-width tricks), and a hash-chained audit log. See `AGENTDNA.md` and `INTEGRATION_GUIDE.md`.

## Data

- Ledger: per shop, uploaded as CSV with columns `txn_id,amount,time,sender,app`.
- State: SQLite file at `backend/data/trusttick.sqlite3` (used IDs, ledger rows, verification history). Delete it to reset the demo.
