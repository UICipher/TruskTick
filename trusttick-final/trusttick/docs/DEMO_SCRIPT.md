# Demo script (about two minutes)

Before you start: stop the backend, delete `backend/data/*.sqlite3*`, start the backend again, open the frontend and log in with `shop_demo`. Use the files in `backend/samples/`.

| # | Upload | What to say | Result |
|---|---|---|---|
| 1 | `wrong_amount.png` | "The screenshot says Rs. 1,500. The shop's ledger says Rs. 250." | SUSPICIOUS, amount mismatch |
| 2 | `id_not_in_ledger.png` | "This transaction never reached the account." | FAKE |
| 3 | `edited_time.png` | "Amount is right, but the time was edited." | SUSPICIOUS |
| 4 | `injection_attempt.png` | "This receipt hides an instruction aimed at our AI. AgentDNA's Guardian stops it before the Matcher even runs." | SUSPICIOUS, Guardian blocked |
| 5 | `genuine.png` | "A real payment: exact ID and amount match." | REAL |
| 6 | `genuine.png` again | "Same receipt shown to a second customer. The ID is already used." | FAKE |

Then open **History** (click View on a row to show the agent steps) and **Reports** (counts, chart, repeat offender).

Say this out loud: *TrustTick does not try to prove a screenshot is genuine. It treats the screenshot as untrusted and checks it against the shop's own record of received money. A bank or SMS feed is the next step.*
