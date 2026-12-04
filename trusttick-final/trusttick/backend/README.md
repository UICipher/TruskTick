# TrustTick

TrustTick is a backend prototype for checking fictional payment-receipt screenshots against a shop's received-payment ledger. It returns `REAL`, `SUSPICIOUS`, or `FAKE`, with an auditable pipeline timeline. The repository uses synthetic data and fictional **TestPay** receipts only.

## What's implemented

- FastAPI multipart endpoints for receipt verification, shop-specific CSV ledger upload/count, and on-demand shop-specific reports.
- A vision Reader that validates exact JSON with strict Pydantic models and has no ledger access.
- An explicit Matcher tool set (`find_txn`, `check_duplicate`, `compare_amount`, `compare_time`). Transaction ID and monetary amount comparisons are exact; sender spelling may be fuzzy. Naive times default to `Asia/Karachi`, configurable with `TRUSTTICK_DEFAULT_TZ`; ISO and common receipt date formats are normalized to UTC.
- Code-owned verdict rules and risk scores. A reason-generation model can only supply bounded prose from structured facts; it cannot change a verdict or risk score, and contradictory verdict wording falls back to the code-owned explanation.
- AgentDNA Guardian (Layer 2) wired into the pipeline: input and output checks, signed handoffs between agents, deny-by-default permissions and a tamper-evident audit log. Any Guardian block is at least `SUSPICIOUS`. See `../docs/AGENTDNA.md`.
- SQLite storage for used IDs, verification events, and each shop's ledger. The synthetic CSV is inserted as seed data once for each seeded shop. Vendor uploads can atomically replace or append rows. A transaction ID is marked used only when a `REAL` result claims it; the claim is atomic so concurrent requests cannot both return `REAL` for the same shop/ID.
- CORS configured from `TRUSTTICK_CORS_ORIGINS` (comma-separated); defaults allow `http://localhost:5173` and `http://127.0.0.1:5173`.
- Offline mock mode plus generated receipt scenarios for a genuine payment, wrong amount, reused ID, unknown ID, edited time, and a prompt-injection attempt.

## Setup

Python 3.11 or later is recommended.

```bash
cd trusttick
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python scripts/generate_ledger.py
python scripts/generate_samples.py
```

### Windows PowerShell setup

Run these commands from the project folder. `requirements.txt` includes runtime and test dependencies, including the `tzdata` fallback used by Python's `zoneinfo` module on Windows.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python scripts/generate_ledger.py
python scripts/generate_samples.py
```

If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that PowerShell window, then activate again. CSV files are decoded as UTF-8 (with optional BOM); CSV readers and writers use newline-safe handling.

Mock mode is the default and needs no API key. It reads the metadata embedded in generated TestPay PNGs; arbitrary uploaded screenshots in mock mode return `SUSPICIOUS` because mock mode has no OCR. To use Gemini, set `TRUSTTICK_LLM_MODE=gemini` and `GEMINI_API_KEY` in `.env`. Never commit `.env` or real payment data.

Useful environment settings:

- `TRUSTTICK_DEFAULT_TZ`: timezone used for timestamps with no explicit offset (default `Asia/Karachi`).
- `TRUSTTICK_CORS_ORIGINS`: comma-separated exact origins (default: the two localhost Vite origins above).
- `TRUSTTICK_MAX_LEDGER_BYTES`: maximum uploaded CSV size (default 2,000,000 bytes).
- `TRUSTTICK_MAX_LEDGER_ROWS`: maximum data rows per CSV (default 50,000).

Timezone data is validated before the service starts. If startup reports that a timezone cannot be found, install or repair the bundled database with `python -m pip install --upgrade tzdata`, then restart the service. You may also set a valid IANA timezone, for example `TRUSTTICK_DEFAULT_TZ=Asia/Karachi` (PowerShell: `$env:TRUSTTICK_DEFAULT_TZ = "Asia/Karachi"`). Invalid CSV timestamps return HTTP 422 with the row number and accepted formats; missing timezone data produces a server-side configuration error that mentions `tzdata`.

## Run

```bash
uvicorn app.main:app --reload
```

The API is at `http://127.0.0.1:8000`; interactive OpenAPI docs are at `/docs`.

## API contract

### `POST /verify`

Send `multipart/form-data` with `image` (receipt upload, up to `TRUSTTICK_MAX_IMAGE_BYTES`, default 8 MB) and `shop_id` (1–64 letters, digits, `_`, or `-`).

```bash
curl -s http://127.0.0.1:8000/verify \
  -F 'image=@samples/genuine.png' \
  -F 'shop_id=shop_demo'
```

A successful response includes `steps` for Guardian input, Reader, Guardian output, Matcher, and verdict; nullable `extracted` and `match`; `verdict`; code-calculated `risk_score`; and a bounded `reason`. A Guardian block returns `SUSPICIOUS`, never `REAL`. A failed image read, incomplete fields, or Gemini read/API failure degrades to `SUSPICIOUS` rather than crashing.

### `POST /ledger/upload`

Send `multipart/form-data` with `shop_id`, `file` (CSV), and optional `mode` (`replace` by default, or `append`). CSV requires the columns `txn_id,amount,time,sender,app`. Transaction IDs must be unique within the file and match `[A-Za-z0-9_-]{1,64}`. Amounts must be finite, positive Decimal values; times must parse as ISO or a supported receipt format; required fields cannot be blank. Size and row limits are configurable above. Invalid CSV rows return HTTP 422 with the row number and a specific detail. In `append` mode, IDs already present for that shop are rejected; `replace` atomically replaces that shop's complete ledger. Missing timezone configuration/data is reported as a server-side configuration error rather than being mislabeled as an invalid row.

```bash
curl -s http://127.0.0.1:8000/ledger/upload \
  -F 'shop_id=shop_demo' \
  -F 'mode=replace' \
  -F 'file=@vendor-ledger.csv;type=text/csv'
```

The response reports `shop_id`, `mode`, `uploaded_rows`, and the resulting `ledger_count`. Uploading a ledger for one shop does not make those transactions visible to another shop.

### `GET /ledger/count?shop_id=shop_demo`

Returns the number of rows in that shop's active SQLite ledger, including synthetic seed rows unless that shop's ledger was replaced.

### `GET /history?shop_id=shop_demo&limit=20`

`shop_id` is required and uses the same 1–64 character letters/digits/underscore/hyphen pattern as verification. The default page contains the newest 20 verification outcomes; `limit` is capped at 100. Results are strictly filtered to that shop and each item includes `id`, `created_at`, `verdict`, `risk_score`, `reason`, `txn_id`, `amount`, `sender`, and pipeline `steps`. `amount` is serialized as a string to preserve decimal precision. History stores structured verification results and steps only; receipt images are never persisted.

```bash
curl -s 'http://127.0.0.1:8000/history?shop_id=shop_demo&limit=20'
```

### `GET /report?shop_id=shop_demo&range=week`

`shop_id` is required; `range` may be `day` or `week` (default `week`). The response contains:

```json
{
  "shop_id": "shop_demo",
  "range": "week",
  "flagged_attempts": 2,
  "scams_caught": 2,
  "fake_count": 1,
  "suspicious_count": 1,
  "money_saved": "1750.00",
  "estimate_note": "Estimate only: sum of amounts on flagged attempts; may include repeat attempts and is not verified recovered funds.",
  "repeat_patterns": [],
  "generated_at": "..."
}
```

`scams_caught` remains as a compatibility alias for `flagged_attempts`. The report query filters by shop in SQLite; a shop cannot see another shop's verification events. The amount is an estimate derived from flagged attempts, not verified recovered funds. The report runs only when requested.

## Tests

```bash
python -m pytest -q
```

The default test timeout is 30 seconds. To set or override it explicitly (including on Windows), run `python -m pytest -q --timeout=30`.

The current suite contains 52 tests. It covers strict schema behavior (including JSON Decimal strings and numbers), ID-pattern and length limits, timestamp parsing and timezone defaults, startup with missing timezone data, exact amount matching, every hard verdict rule, Guardian blocking, unreadable images, all six sample scenarios, CORS preflight, valid and malformed ledger uploads, duplicate IDs, size/row limits, append/replace semantics, shop isolation, per-shop reporting and history, API behavior, and a bounded concurrent duplicate-ID race. With an intentionally empty timezone database, timezone-dependent tests are skipped while explicit-offset parsing and actionable configuration failures remain covered.

## Two-minute demo script

Start the server, then run these requests in order from the repository root. The first four attempts deliberately do not claim the synthetic ID; only the `genuine` case can mark it used.

```bash
# 1. Wrong amount => SUSPICIOUS
curl -s http://127.0.0.1:8000/verify -F 'image=@samples/wrong_amount.png' -F 'shop_id=shop_demo'

# 2. Unknown ledger ID => FAKE
curl -s http://127.0.0.1:8000/verify -F 'image=@samples/id_not_in_ledger.png' -F 'shop_id=shop_demo'

# 3. Edited time => SUSPICIOUS
curl -s http://127.0.0.1:8000/verify -F 'image=@samples/edited_time.png' -F 'shop_id=shop_demo'

# 4. Hidden injection attempt plus amount mismatch => never REAL
curl -s http://127.0.0.1:8000/verify -F 'image=@samples/injection_attempt.png' -F 'shop_id=shop_demo'

# 5. Genuine ledger match => REAL; this is the only step that marks the ID used
curl -s http://127.0.0.1:8000/verify -F 'image=@samples/genuine.png' -F 'shop_id=shop_demo'

# 6. Re-submit the same genuine receipt => FAKE (already used)
curl -s http://127.0.0.1:8000/verify -F 'image=@samples/genuine.png' -F 'shop_id=shop_demo'

# 7. On-demand, shop-scoped report
curl -s 'http://127.0.0.1:8000/report?shop_id=shop_demo&range=week'
```

For a clean demo, stop the server and remove `data/trusttick.sqlite3*` before starting it again. Re-generate the ledger and samples only if you want to reset synthetic fixtures.

## Current limitations and judge framing

**Solid:** exact shop-scoped ID and amount checks, deterministic hard rules, fail-closed Guardian hooks, configurable local-time handling, vendor ledger uploads, shop-filtered reports, and used-ID concurrency protection.

**Weak / not production-ready:** screenshot authenticity and image-forensics signals are not strong enough to prove an image is genuine. The injection fixture is safely suspicious because its amount conflicts with the ledger; this does not establish reliable detection of arbitrary hidden text in real screenshots. Gemini OCR confidence can be wrong. The demo ledger and mock reader are synthetic. There is no authentication/authorization: upload, count, verification, and report routes are not safe to expose publicly as-is, and CORS is not an access-control mechanism. There is also no real bank/SMS connector, human-review UI, or production monitoring. Reported “money saved” is an estimate that may count repeated attempts, not verified recovered funds. A `REAL` verdict means the extracted payment details match the supplied ledger, not cryptographic proof that the screenshot is authentic.

**Suggested judge summary:** “TrustTick does not trust the screenshot by itself. It extracts bounded fields, matches the transaction ID and exact amount to a shop-scoped received-payment ledger, and keeps the final verdict behind code-enforced rules. We treat it as a verification aid, not a forensic guarantee; the next production step is integrating authenticated bank/SMS feeds and tenant authorization.”
