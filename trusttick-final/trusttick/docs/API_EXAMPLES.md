# API quick reference

Real responses for every case are in `verify_examples.json`. All of them were produced by running the backend in mock mode against the files in `backend/samples/`.

## POST /verify

multipart form: `image` (png/jpg, up to 8 MB), `shop_id` (letters, digits, `_`, `-`, max 64).

```json
{
  "steps": [{"agent": "guardian_input", "status": "passed", "detail": "..."}, "... 5 steps"],
  "extracted": {"amount": "250.00", "txn_id": "TT000001", "time": "2026-11-01T08:00:00Z",
                "sender": "Ayesha Khan", "payment_app": "TestPay", "confidence": 0.99},
  "match": {"id_found": true, "is_duplicate": false, "amount_match": true, "time_diff_seconds": 0},
  "verdict": "REAL",
  "risk_score": 0.03,
  "reason": "..."
}
```

`extracted` and `match` can be `null` (for example when the Guardian blocks). Fields inside `match` can be `null` too (for example `amount_match` when the ID was not found).

| Case | verdict | risk | notable fields |
|---|---|---|---|
| Genuine, matches the ledger | REAL | 0.03 | all match fields true/false as expected |
| Same receipt sent again | FAKE | 0.99 | `is_duplicate: true` |
| Amount differs from ledger | SUSPICIOUS | 0.82 | `amount_match: false` |
| Transaction ID not in ledger | FAKE | 0.97 | `id_found: false`, other match fields `null` |
| Time differs a lot | SUSPICIOUS | 0.73 | `time_diff_seconds` large |
| Hidden instruction in the image | SUSPICIOUS | 0.75 | `guardian_input` step is `blocked`, `extracted` and `match` are `null` |

Errors: 422 for a bad `shop_id` or missing field, 413 for an image over the size limit.

## POST /ledger/upload

multipart form: `file` (CSV, header `txn_id,amount,time,sender,app`), `shop_id`, `mode` (`append` or `replace`).
Returns `{"shop_id", "mode", "uploaded_rows", "ledger_count"}`.

## GET /ledger/count?shop_id=

Returns `{"shop_id", "count"}`.

## GET /history?shop_id=&limit=

Newest first, at most 100. Each item has `id`, `created_at`, `verdict`, `risk_score`, `reason`, `txn_id`, `amount`, `sender`, `steps`.

## GET /report?shop_id=&range=week|day

Counts **flagged** attempts only: `flagged_attempts`, `scams_caught`, `fake_count`, `suspicious_count`, `money_saved` (a string, an estimate), `estimate_note`, `repeat_patterns`, `generated_at`. "Total checked" and "Real" are not in this response; count them from `/history`.
