# Contributing to OBSYDRA

1. Fork or branch from `main`.
2. Backend: `cd backend && python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt && .venv/bin/python -m pytest -q`
3. Frontend: `cd frontend && npm ci && npm test && npm run build`
4. Keep every finding attributed with `source`, `url`, `collected_at`, and `raw_hash`.
5. Never commit API keys or real personal data in fixtures.
