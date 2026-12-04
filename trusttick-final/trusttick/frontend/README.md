# TrustTick frontend

Plain HTML, CSS and JavaScript. No build step, no framework.

## Run it locally

```bash
cd frontend
python -m http.server 5173
```

Open http://localhost:5173. The backend must be running on port 8000 (see `../backend`).
The backend allows the 5173 origin by default. Use that port.

## Pages

| Page | What it does | Script |
|---|---|---|
| `index.html` | Landing page, demo login, team section | `js/login.js`, `js/team.js` |
| `home.html` | Desk with links and how the pipeline works | `js/home.js` |
| `verify.html` | Upload a screenshot, see steps, verdict, risk, ledger match | `js/verify.js` |
| `ledger.html` | Upload the received-payments CSV | `js/ledger.js` |
| `history.html` | Past checks from `GET /history` | `js/history.js` |
| `reports.html` | Counts and charts from `GET /report` and `GET /history` | `js/reports.js` |

## Where to change things

- **Backend address:** `js/config.js`. On localhost it uses `http://localhost:8000`. On a deployed site, replace `REPLACE-WITH-YOUR-BACKEND-URL` with the real backend URL (no trailing slash).
- **Team names, GitHub, email, LinkedIn:** `js/team.js` only. An empty link shows as a dashed "coming soon" link.
- **Look and feel:** `css/style.css`. Colours are CSS variables at the top (`--paper`, `--ink`, `--green`, `--danger`...).
- **Mock data for UI work without a backend:** set `USE_MOCK: true` in `js/config.js` (keep it `false` for the demo).

## Contract with the backend

- `POST /verify` with multipart `image` and `shop_id`
- `POST /ledger/upload` with multipart `file`, `shop_id`, `mode` (`append` or `replace`)
- `GET /history?shop_id=&limit=100`
- `GET /report?shop_id=&range=week|day`

Real example responses are in `../docs/verify_examples.json`.
