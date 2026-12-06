# ScamShield AI

**Detect. Understand. Protect.**

ScamShield AI is a **zero-login, privacy-first**, AI-powered digital scam detection platform designed to help users evaluate suspicious messages, URLs, emails, screenshots, and combined artifacts before clicking links, replying, or disclosing sensitive credentials.

> **Disclaimer:** Risk scores (0–100) are deterministic signal assessments combining reputation feeds, structural rules, and AI reasoning. They are **not** probabilities of fraud or guarantees that any site, message, or file is completely safe or malicious.

---

## Architecture & Technology Stack

```text
Browser (React + Vite + TS)                  Express API Server (Node + TS)
───────────────────────────                  ──────────────────────────────
• Landing / Scanner (5 modes)  ── HTTPS ──▶  • Helmet CSP/HSTS + CORS Allowlist
• Results & On-Demand PDF      (JSON /       • Express Rate Limiting (/api & /api/analyze)
• Dashboard (Browser-Local)     Multipart)   • Zod Validation & Multer Memory Limits
• Local History (localStorage)               • SSRF Guard (Blocks Private IPs & Metadata)
• Anonymous URL Log (UNVERIFIED)             • Deterministic Scoring Engine + Multi-Source Feeds
• Privacy Center Controls                      ├─ Google Gemini AI (EN / HI / Hinglish)
                                               ├─ Google Safe Browsing v5 (Protobuf/JSON)
Zero Login • Zero External DB                  ├─ VirusTotal v3 (Optional URL lookup)
Sensitive secrets redacted locally             ├─ PhishTank (Optional key / public fallback)
                                               └─ URLhaus (Optional Auth-Key)
```

### Technology Stack
- **Frontend:** React 18, TypeScript, Vite 6 (route code-splitting + lazy PDF chunk), Tailwind CSS, shadcn/ui (Radix UI), Lucide React, React Router DOM, Recharts, jsPDF
- **Backend:** Node.js, Express, TypeScript, Zod v4, Helmet, CORS, Express Rate Limit, Multer (in-memory upload), Mailparser (`.eml` parsing), `@google/genai`

---

## Core Features

- **Five Inspection Modes (`/scanner`)**
  - **Message (`POST /api/analyze/message`)**: Coercion, OTP/PIN theft, fake job offers, advance-fee, lottery, scholarship, investment fraud, and embedded URL checks.
  - **URL (`POST /api/analyze/url`)**: SSRF-protected parsing (never fetches user-submitted sites server-side), structural anomalies, Google Safe Browsing v5, optional VirusTotal v3, PhishTank, URLhaus, and Gemini reasoning.
  - **Email (`POST /api/analyze/email`)**: Display-name/Reply-To mismatches, `.eml` header parsing (`mailparser`), link screening, and honest unverified SPF/DKIM/DMARC status.
  - **Screenshot (`POST /api/analyze/image`)**: Strict 10 MB limit, magic-byte validation (`PNG`/`JPEG`/`WEBP`), explicit upload consent, in-memory processing, and Gemini Vision analysis.
  - **Combined (`POST /api/analyze/combined`)**: Correlates signals across message, URL, email, and optional screenshot without double-counting overlapping buckets.
- **Deterministic Explainable Risk Engine**
  - Weighted signal buckets capped at `100` (`Confirmed malicious URL: 40`, `OTP/Credential theft: 20`, `Urgency: 10`, `Brand impersonation: 10`, `Fake offers: 10`, `Suspicious domain: 10`).
  - Independent Confidence rating (`LOW | MODERATE | HIGH`) computed from source availability, independent group agreement, and supporting evidence.
  - Unavailable or unconfigured APIs never inflate safety scores.
- **Multilingual Support (`English`, `हिन्दी (Hindi)`, `Hinglish`)**
  - Persists user language choice cleanly and supports live language switching on scan reports while keeping risk scores, categories, verification statuses, and machine-readable evidence unchanged.
- **Browser-Local Dashboard, Persistent History & PDF Reports**
  - All Dashboard KPIs and charts (`Total Scans`, `Confirmed Threats`, `High-Risk Scans`, `Avg. Risk Score`, `Risk Distribution`, `Scan-Type Distribution`) are calculated strictly from sanitized `localStorage` entries.
  - Supports search, filtering, sorting, per-entry delete, clear-all, and downloadable PDF Security Reports (`ScamShield-Report-<scanId>.pdf`).
- **Anonymous URL Reporting (`UNVERIFIED`) & Privacy Center**
  - Uses documented `LocalStorageCommunityAdapter` (`CommunityReportStorageAdapter`), strips credentials/queries, stamps entries **`UNVERIFIED`** (`browser_local_only`), and does not claim global persistence.
  - Privacy Center (`/privacy`) documents third-party API usage, server retention, local storage footprint, and full deletion controls.

---

## Local Installation & Commands

### 1. Clone & Install Dependencies

```bash
git clone <your-repo-url>
cd ScamShield-AI

cd backend && npm install
cd ../frontend && npm install
```

### 2. Environment Configuration

Copy the template files and set your own keys locally (never commit `.env`):

```bash
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env
```

#### Backend Environment Variables (`backend/.env`)

| Variable | Requirement | Purpose |
| :--- | :--- | :--- |
| `NODE_ENV` | Recommended (`production` in prod) | Controls error verbosity & dev-only CORS loopback rules |
| `PORT` | Managed by host (default `5000`) | HTTP listen port (`0.0.0.0`) |
| `CORS_ORIGIN` | **Required in production** | Comma-separated allowed frontend origins (e.g. `https://your-app.vercel.app`) |
| `GEMINI_API_KEY` | **Required** for AI explanations & image OCR | Google Gemini API key |
| `GEMINI_MODEL` | Optional (default `gemini-3.5-flash-lite`) | Supported Gemini model name |
| `SAFE_BROWSING_API_KEY` | **Required** for Google Safe Browsing v5 | Google Cloud Safe Browsing v5 API key |
| `VIRUSTOTAL_API_KEY` | Optional | Enables VirusTotal v3 URL reputation lookups |
| `URLHAUS_API_KEY` | Optional | Enables abuse.ch URLhaus Auth-Key lookups (`not_configured` if omitted) |
| `PHISHTANK_API_KEY` | Optional | Increases PhishTank quota (falls back to rate-limited public lookup when omitted) |
| `RATE_LIMIT_WINDOW_MS` | Optional (default `900000`) | Sliding window duration in ms |
| `RATE_LIMIT_MAX_REQUESTS` | Optional (default `120`) | Max general `/api/*` requests per IP per window |
| `ANALYZE_RATE_LIMIT_MAX_REQUESTS` | Optional (default `45`) | Stricter per-IP cap on `/api/analyze/*` endpoints |
| `EXTERNAL_API_TIMEOUT_MS` | Optional (default `10000`) | Timeout (ms) for threat-feed HTTP calls |
| `GEMINI_TIMEOUT_MS` | Optional (default `20000`) | Timeout (ms) for Gemini requests |

#### Frontend Environment Variables (`frontend/.env`)

| Variable | Purpose |
| :--- | :--- |
| `VITE_API_BASE_URL` | Backend base URL (`http://localhost:5000` locally, or `https://<your-render-service>.onrender.com` in Vercel). **Never put API secrets here.** |

### 3. Development, Testing & Production Build Commands

**Backend (`backend/`)**
- `npm run dev` — Start development Express server (`tsx watch src/server.ts`)
- `npm test` — Run all Vitest unit, risk-engine, security, and Supertest HTTP suites
- `npm run typecheck` — TypeScript check (`tsc --noEmit`)
- `npm run build` — Compile production JS into `backend/dist/`
- `npm start` — Run production server (`node dist/server.js`)

**Frontend (`frontend/`)**
- `npm run dev` — Start Vite dev server (`http://127.0.0.1:5173`)
- `npm test` — Run frontend Vitest unit tests (`tests/phase4.localServices.test.ts`)
- `npm run typecheck` — TypeScript project check (`tsc -b --noEmit`)
- `npm run build` — Typecheck and bundle optimized production assets into `frontend/dist/`
- `npm run preview` — Preview built static bundle locally

---

## Production Deployment Guide

### Part 1: Deploy Backend to Render (`render.yaml` included)

1. Push the repository (`main` branch) to GitHub/GitLab.
2. In the Render Dashboard, choose **New + -> Blueprint** (or **Web Service**) pointing at this repository:
   - Root Directory: `backend`
   - Build Command: `npm ci && npm run build`
   - Start Command: `npm start`
   - Health Check Path: `/api/health`
3. Add environment variables in Render Dashboard:
   - `NODE_ENV=production`
   - `GEMINI_API_KEY`, `GEMINI_MODEL=gemini-3.5-flash-lite`, `SAFE_BROWSING_API_KEY`
   - Optional: `VIRUSTOTAL_API_KEY`, `URLHAUS_API_KEY`, `PHISHTANK_API_KEY`
   - `CORS_ORIGIN=https://<your-vercel-domain>.vercel.app` (update right after Vercel deploy)
4. Verify live health endpoint: `GET https://<your-backend>.onrender.com/api/health` -> `{"success":true,"message":"ScamShield AI API is running"}`.

### Part 2: Deploy Frontend to Vercel (`frontend/vercel.json` included)

1. Import the same repository in **Vercel -> Add New Project**.
2. Set **Root Directory** to `frontend`.
3. Vercel reads [frontend/vercel.json](file:///g:/PromptWars%20x%20Sphoorthy/ScamShield-AI/frontend/vercel.json) automatically (Vite build + SPA rewrites + security & asset cache headers).
4. Set Frontend Environment Variable in Vercel Project Settings:
   - `VITE_API_BASE_URL=https://<your-backend>.onrender.com`
5. Deploy and copy your assigned `https://<your-app>.vercel.app` URL into Render's `CORS_ORIGIN` variable.

---

## Privacy, Security Boundaries & Known Limitations

- **Zero-Login Privacy:** No user accounts, passwords, or tracking cookies exist.
- **Strict Local Redaction:** Browser `localStorage` excludes raw messages, OTPs/PINs, passwords, full email bodies, personal email local-parts, URL query strings, and screenshot files/OCR dumps.
- **No Server Persistence:** Scan submissions and uploaded screenshots are processed in memory and discarded after returning the response.
- **No Arbitrary Crawling (SSRF Safe):** User-submitted URLs are parsed structurally and checked only against configured reputation APIs (`redirect: 'error'`); private/loopback/cloud-metadata IPs skip external reputation lookups cleanly.
- **Known Limitations:**
  - `URLhaus` reports `not_configured` unless `URLHAUS_API_KEY` is provided.
  - Community URL reports remain **`UNVERIFIED`** inside local browser storage and do not sync globally without an approved server persistence layer.
  - Clearing browser site data erases local scan history and preferences.
  - On Render free tier, idle backend instances may take ~30–50 seconds on cold start before `/api/health` turns online.
