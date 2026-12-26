# Changelog

## Unreleased (`upgrade/professional-overhaul`)

- Fail-closed startup validation when `ENV=production` / `RENDER` or paid keys are set without auth.
- Hardened SSRF guard against IPv4-mapped IPv6 addresses and DNS rebinding via IP pinning.
- Bounded rate limiter memory and gated `X-Forwarded-For` behind `TRUST_PROXY=1`.
- Added magic-byte validation on `/api/media` image uploads.
- Stopped persisting `cfg.token` to `localStorage` by default in the frontend.
- Added UTC `collected_at` and `raw_hash` provenance to findings and `/api/cases/{id}/export`.
