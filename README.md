# OBSYDRA V2

**A source-aware passive OSINT workstation for turning public data into traceable findings.**

[![Live site](https://img.shields.io/badge/Live%20Demo-OBSydra-0ea5e9?style=for-the-badge&logo=github&logoColor=white)](https://bhaktabsharma.github.io/obsydra/)
[![React](https://img.shields.io/badge/React-18-61dafb?style=flat-square&logo=react&logoColor=white)](https://react.dev/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Vite](https://img.shields.io/badge/Vite-646cff?style=flat-square&logo=vite&logoColor=white)](https://vite.dev/)

## Why OBSYDRA

OSINT investigations are often fragmented across tabs, providers, exports, and manual notes. OBSYDRA brings collection, evidence review, relationships, timelines, media analysis, and reporting into one focused workstation.

It is designed around **traceability**: each finding retains its provider, source, status, confidence, collection method, and collection context. AI-generated analysis is kept separate from source-backed evidence and explicitly marked as unverified.

## What it does

| Workspace | Capability |
|---|---|
| **Universal Investigations** | Classifies domains, IPv4/IPv6 addresses, emails, usernames, URLs, companies, and research queries. |
| **Provider Coverage** | Collects DNS, RDAP, certificates, Wayback history, Shodan InternetDB, GDELT, Wikidata, GitHub, email posture, and configured commercial APIs. |
| **Findings & Verification** | Preserves evidence, confidence, verification status, provider, source URL, and provenance. |
| **Relationship Mapping** | Builds an interactive intelligence graph and flags independently corroborated findings. |
| **Timeline** | Organizes findings chronologically for a clearer investigation story. |
| **Media Intelligence** | Extracts hashes, EXIF/GPS metadata, OCR text, video metadata, scene-cut keyframes, and contact sheets. |
| **AI Analyst** | Supports investigation plans, query expansion, gap analysis, contradiction review, source analysis, evidence Q&A, summaries, and report drafts. |
| **Reporting** | Exports and prints investigation reports with source-backed findings clearly separated from analyst and AI commentary. |

## Interface preview

> The workstation combines a live provider console, evidence views, relationship graph, timeline, media tools, and report workspace in one responsive interface.

**9 professional workspace views**

- Overview
- Findings
- Sources
- Relationships
- Timeline
- Media
- Search results
- AI analysis
- Reports

## How it works

1. Enter a domain, IP, email, `@username`, URL, company, or research query.
2. OBSYDRA identifies the likely entity type and asks when an input is ambiguous.
3. Browser-native or backend providers collect public-source evidence.
4. Findings are deduplicated, timestamped, and shown with source and confidence context.
5. The analyst reviews gaps, relationships, media, timelines, and AI hypotheses.
6. Reports can be exported for a clear evidence trail.

```mermaid
flowchart LR
    A[Analyst input] --> B[Input classification]
    B --> C[Browser providers]
    B --> D[OSINT API]
    C --> E[Findings workspace]
    D --> F[Commercial and passive providers]
    F --> E
    D --> G[Media pipeline]
    G --> E
    E --> H[Relationships and timeline]
    E --> I[Cyber AI Backend]
    I --> J[Unverified AI hypotheses]
    E --> K[Report export]
```

## Run it locally

### Frontend

```bash
cd frontend
npm ci
npm run dev
```

Open the Vite URL shown in your terminal.

### Backend

```bash
cd backend
cp .env.example .env
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Then open **OBSYDRA → Settings** and set the OSINT API URL.

Docker is also supported:

```bash
cd backend
cp .env.example .env
docker compose up --build
```

See [`backend/README.md`](backend/README.md) for the API reference and environment variables.

## Deployment

- **Frontend:** GitHub Pages through `.github/workflows/pages.yml`
- **Backend:** Render or Docker using `render.yaml` and `backend/Dockerfile`
- **AI backend:** Integrate `Cyber-AI-Backend` with `integrations/cyber-ai-backend-obsydra.patch`

Commercial API keys remain in the backend environment. They are never stored in the browser or committed to this repository.

## Public-source providers

OBSYDRA supports:

- DNS-over-HTTPS
- RDAP
- crt.sh certificate transparency
- Wayback Machine
- Shodan InternetDB
- GDELT News
- Wikidata
- GitHub users and organizations
- Gravatar
- Optional VirusTotal, Shodan, Censys, SecurityTrails, Brave Search, Google CSE, and Bing integrations

Provider availability depends on backend configuration and API quotas.

## Privacy and security

- Browser-native collection works **with zero provider keys** and without an OSINT backend.
- Server-side API keys never reach the GitHub Pages frontend.
- `ENV=production` (or Render) **fails closed** on startup unless `OBSYDRA_API_TOKEN` or `OBSYDRA_USERS` is configured; open mode is restricted to loopback development with no paid provider keys.
- `ALLOWED_ORIGINS` restricts browser access to configured origins, and the frontend does not persist API tokens in `localStorage` by default.
- HTTPS-only, public-IP-only, IPv4-mapped IPv6 blocking, and DNS-pinning SSRF protections are enforced by the backend.
- Upload magic-byte checks, size limits, bounded rate limits (`TRUST_PROXY=1` opt-in for proxy headers), and audit logging are built in.
- Media is processed for intelligence metadata and OCR; OBSYDRA does not perform face recognition or biometric identification.

## Verification

```bash
cd frontend
npm test
npm run build

cd ../backend
.venv/bin/python -m pytest -q
```

## Repository

- [Live application](https://bhaktabsharma.github.io/obsydra/)
- [Frontend source](frontend/)
- [Backend source](backend/)
- [Cyber-AI integration patch](integrations/cyber-ai-backend-obsydra.patch)
- [Security policy](docs/SECURITY.md)

## Responsible use

OBSYDRA is intended for authorized investigations, security research, journalism, fraud analysis, and defensive intelligence. Always verify important findings independently and follow applicable laws, platform terms, privacy requirements, and organizational policies. Person-related lookups (usernames, emails) must only be used for authorized security or threat-intelligence purposes.

### ☕ Support This Project

If you find this project useful, consider supporting its development. Support is optional and helps maintain the project and create more free open-source cybersecurity and developer tools.

[![Buy Me a Coffee](https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png)](https://www.buymeacoffee.com/bhaktabsharma)

[Buy me a coffee](https://www.buymeacoffee.com/bhaktabsharma)

[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-EA4AAA?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/bhaktabsharma)
