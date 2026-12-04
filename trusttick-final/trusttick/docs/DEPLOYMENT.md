# Deployment

Two parts: the backend (a Docker container) and the frontend (static files).

## Backend

`backend/Dockerfile` is ready. It listens on `$PORT` (default 8080).

Environment variables (see `backend/.env.example`):

| Variable | Value |
|---|---|
| `TRUSTTICK_LLM_MODE` | `mock` (offline demo files only) or `gemini` (real screenshots) |
| `GEMINI_API_KEY` | only for `gemini` mode. Store as a secret, never commit |
| `TRUSTTICK_CORS_ORIGINS` | the exact URL of the deployed frontend, for example `https://trusttick.web.app` (comma separated for more than one) |
| `TRUSTTICK_DEFAULT_TZ` | `Asia/Karachi` |

Notes:
- The state database is a SQLite file inside the container. On Cloud Run or similar it is wiped when the instance restarts. That is fine for a demo. Keep one instance (max instances 1) so history stays consistent.
- Health check: `GET /docs` returns 200.

## Frontend

Static files in `frontend/`. Any static host works (Firebase Hosting, Netlify, Cloudflare Pages, GitHub Pages).

Before deploying, open `frontend/js/config.js` and replace `REPLACE-WITH-YOUR-BACKEND-URL` with the live backend URL (https, no trailing slash). Nothing else needs to change.

## Smoke test after deploying

1. Open the frontend, log in with any Shop ID.
2. Upload `backend/samples/genuine.png` on the Verify page: expect REAL.
3. Upload it again: expect FAKE (already used).
4. Open History and Reports: both should show the two checks.
5. In the browser console there should be no CORS errors. If there are, `TRUSTTICK_CORS_ORIGINS` does not match the frontend URL exactly.
