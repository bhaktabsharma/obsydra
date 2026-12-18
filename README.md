# OBSYDRA V2 — Passive, Source-Aware OSINT Workstation

`frontend/` React + TypeScript + Vite + Tailwind + Three.js + Cytoscape.js workstation (GitHub Pages) · `backend/` FastAPI OSINT service (Render/Docker) · `integrations/` patch for `Cyber-AI-Backend`.

## Architecture & Capabilities
- **Universal Investigation:** Auto-classifies and investigates domains, IPv4/IPv6, emails, `@usernames`, URLs, companies, research queries, and uploaded images/videos.
- **Universal Username Engine:** 56+ categorized platforms (developer, security, social, publishing, gaming, community) with official unauthenticated API checks where available, redirect & auth-wall detection, and custom templates.
- **Commercial & Passive Providers (Server-Side Only):** DNS-over-HTTPS, RDAP, crt.sh, Wayback Machine, Shodan InternetDB, GDELT News, Wikidata, GitHub, Gravatar, plus optional API adapters for Shodan, VirusTotal, Censys, SecurityTrails, Brave Search, Google CSE, and Bing.
- **Media Intelligence:** SHA-256, dHash perceptual hashing + duplicate comparison, EXIF/GPS, Tesseract OCR, `ffprobe`, `ffmpeg` scene-cut keyframes, composite contact sheets, and frame-level investigation (no face recognition or biometrics).
- **AI Investigation Assistant:** Integrates with `Cyber-AI-Backend` (`app: "obsydra"`) for investigation planning, query expansion, gap analysis, contradiction detection, source analysis, media context, Q&A, and report drafting.
- **Security:** Multi-user per-token authorization (`OBSYDRA_USERS` / `OBSYDRA_API_TOKEN`), owner-scoped SQLite storage, SSRF guard (`safe_url`), rate limiting, upload caps, audit logging, and retention purge.

## Deploy
1. **AI Backend (`Cyber-AI-Backend`):** Apply `integrations/cyber-ai-backend-obsydra.patch`, push, and redeploy.
2. **OSINT API:** Deploy `backend/` via `render.yaml` or `docker compose up --build`. Configure `ALLOWED_ORIGINS`, `OBSYDRA_API_TOKEN` (or `OBSYDRA_USERS`), and optional provider keys (`BRAVE_API_KEY`, `GOOGLE_CSE_KEY`, `GOOGLE_CSE_CX`, `VT_API_KEY`, `SHODAN_API_KEY`, `CENSYS_API_ID`, `CENSYS_API_SECRET`, `SECURITYTRAILS_API_KEY`, `BING_API_KEY`, `GITHUB_TOKEN`).
3. **Frontend (GitHub Pages):** Enable Pages → *GitHub Actions*; `.github/workflows/pages.yml` builds `frontend/` and publishes `frontend/dist`.

## Verification
- Backend: `cd backend && .venv/bin/python -m pytest -q`
- Frontend: `cd frontend && npm test && npm run build`
