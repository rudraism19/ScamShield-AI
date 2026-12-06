# ScamShield AI

**Detect. Understand. Protect.**

ScamShield AI is a **zero-login, privacy-first**, full-stack cybersecurity screening platform built to help users evaluate suspicious messages, URLs, emails, screenshots, and combined social-engineering clues **before** clicking malicious links, replying, or exposing OTPs, PINs, or credentials.

> **Important Assessment Notice:** ScamShield AI produces deterministic, evidence-backed risk scores (`0–100`) combining threat-intelligence reputation lookups, structural heuristics, and AI semantic inspection. A risk score is an **assessment signal — not a probability of fraud** and **never a guarantee** that an artifact is completely safe or malicious.

---

## Live Deployment

| Component | Host | URL | Notes |
| :--- | :--- | :--- | :--- |
| **Frontend (SPA)** | Vercel | https://scam-shield-ai-frontend.vercel.app/ | React + Vite production bundle with SPA rewrites & security headers |
| **Backend (API)** | Render | https://scamshield-ai-zy2u.onrender.com | Express + TypeScript API (`/api/health`, `/api/analyze/*`) |

*(Note: Render free-tier web services spin down after inactivity, so the first request after idle may take ~30–50 seconds while the container wakes up. Also ensure the Render service region is supported by the Gemini Developer API — e.g., US West Oregon or US East Ohio — if live Gemini reasoning is desired alongside Safe Browsing & VirusTotal.)*

---

## Table of Contents

1. [Core Principles & Platform Capabilities](#core-principles--platform-capabilities)
2. [Application Routes & Views](#application-routes--views)
3. [System Architecture & Dataflow](#system-architecture--dataflow)
4. [Intelligent Risk Engine & Scoring Methodology](#intelligent-risk-engine--scoring-methodology)
5. [Threat Intelligence & AI Providers](#threat-intelligence--ai-providers)
6. [Privacy Architecture, Redaction & PDF Reports](#privacy-architecture-redaction--pdf-reports)
7. [Security Hardening & SSRF Defenses](#security-hardening--ssrf-defenses)
8. [API Reference](#api-reference)
9. [Project Structure](#project-structure)
10. [Local Setup, Environment & Scripts](#local-setup-environment--scripts)
11. [Deployment Guide (Render + Vercel)](#deployment-guide-render--vercel)
12. [Known Limitations](#known-limitations)

---

## Core Principles & Platform Capabilities

- **Zero-Login, Zero-Database Privacy:** Immediate access without registration, passwords, cookies, user profiles, Supabase, or external scan databases.
- **Five Multi-Modal Scanners:** Analyze text/SMS/chat messages, standalone URLs, pasted or `.eml` emails, uploaded screenshots (`PNG`/`JPEG`/`WEBP`), and multi-artifact combined clues.
- **Explainable AI & Transparent Confidence:** Every scan separates **Risk Score (`0–100`)** from **Confidence (`LOW | MODERATE | HIGH`)** and visually distinguishes **Confirmed Threat-Feed Matches** from **Unverified Suspicious Indicators** and **Unavailable Sources**.
- **Multilingual Guidance (`English`, `हिन्दी (Hindi)`, `Hinglish`):** Generates localized explanations and safety recommendations (including India's National Cyber Crime Helpline **1930** and `https://cybercrime.gov.in` for financial fraud) while keeping scores, categories, verification statuses, and machine-readable evidence identical across languages.
- **Privacy-Sanitized Local History:** Persists redacted scan telemetry inside browser `localStorage` across refreshes while scrubbing raw messages, OTPs, PINs, passwords, full emails, and screenshots.
- **Executive PDF Security Reports:** On-demand client-side PDF generation via `jsPDF` (vector rendering for English/Hinglish and compressed Canvas raster fallback for Devanagari Unicode scripts).
- **Anonymous Local URL Reporting (`UNVERIFIED`):** Built behind a documented storage adapter (`CommunityReportStorageAdapter`) that records entries strictly locally without falsely claiming global community blocklist sync.

---

## Application Routes & Views

| Route | View | Purpose |
| :--- | :--- | :--- |
| `/` | Landing Page | Product identity, capability overview, workflow explanation, and privacy boundaries |
| `/dashboard` | Security Overview | Browser-local KPIs (`Total Scans`, `Confirmed Threats`, `High-Risk Scans`, `Avg. Risk Score`), **Risk Distribution** & **Scan-Type Distribution** charts, Quick Scan Actions, and Recent Activity (starts at `0` with helpful empty states) |
| `/scanner` | Universal Scanner | 5 inspection tabs (`?mode=message\|url\|email\|screenshot\|combined`), 3-way language selector (`English`, `हिन्दी`, `Hinglish`), sample loaders, and client validation |
| `/results` / `/results/:scanId` | Threat Analysis Report | Risk Gauge (`0–100`), Risk Level, Verification Verdict, Confidence Assessment, Deterministic Score Breakdown, 6-Source Status cards, Evidence Cards, per-indicator Explainable AI cards, live EN/HI/Hinglish switcher, and PDF download |
| `/history` | Local Scan History | Persistent browser-local table/cards with search, filters (type, risk level, verification verdict), sorting, 50-row incremental loading, single delete, PDF export, and Clear All |
| `/community-report` | Anonymous URL Reporting | Local `UNVERIFIED` suspicious URL reporting form with query/credential scrubbing and documented `LocalStorageCommunityAdapter` |
| `/privacy` | Privacy Center | Discloses zero-login model, local redaction rules, third-party API usage, storage footprint (`B`/`KB`), default preference controls, and one-click local data deletion |

---

## System Architecture & Dataflow

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ Browser Client (React 18 + Vite 6 + TypeScript + Tailwind + shadcn/ui)      │
│  • Lazy-loaded Routes + On-demand PDF Chunk (jsPDF)                          │
│  • localStorage (Strict PII/OTP/Secret Redaction via localHistoryService)    │
│  • LocalStorageCommunityAdapter (scamshield.community_reports.v1 UNVERIFIED) │
│  • User Preferences (scamshield.preferences.v1)                              │
└───────────────────────────────────┬──────────────────────────────────────────┘
                                    │ HTTPS JSON / Multipart (<=10 MB image)
                                    ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ Express Backend (Node.js + TypeScript + Zod v4)                              │
│  1. Helmet (CSP default-src 'none', HSTS, nosniff, no-referrer)              │
│  2. CORS Allowlist (strict production origin matching)                       │
│  3. Dual Rate Limiter (/api general + dedicated /api/analyze quota cap)      │
│  4. Zod Validation & Multer In-Memory Upload + Magic-Byte Check              │
│  5. SSRF Guard (blocks localhost, RFC1918, cloud metadata, hex IPv6)         │
│  6. Risk Engine Pipeline:                                                    │
│     ├─ Parallel Provider Queries (timeout-guarded, redirect: 'error')        │
│     ├─ Evidence Correlation & Anti-Double-Count Deduplication                │
│     ├─ Deterministic Bucket Scorer (0–100) + 13-Label Classifier             │
│     ├─ Independent Confidence Engine (LOW / MODERATE / HIGH)                 │
│     └─ Explainable AI Narrative & Action Generator (EN / HI / Hinglish)      │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Technology Stack

- **Frontend:** React `^18.3.1`, TypeScript `^5.8.2`, Vite `^6.2.0`, Tailwind CSS `^3.4.17`, shadcn/ui (Radix Dialog, Tabs, Select, Progress, Separator, Tooltip), Lucide React, React Router DOM `^7.2.0`, Recharts `^2.15.1`, jsPDF, Vitest `^4.1.12`
- **Backend:** Node.js, Express `^4.21.2`, TypeScript `^5.8.2`, Zod `^4`, Helmet `^8.0.0`, CORS `^2.8.5`, Express Rate Limit `^7.5.0`, Multer `^2.5.0`, Mailparser `^3.15.2`, `@google/genai` `^3.7.0`, Vitest `^4.1.12` + Supertest

---

## Intelligent Risk Engine & Scoring Methodology

### Weighted Signal Buckets ([riskScoring.service.ts](file:///G:/PromptWars%20x%20Sphoorthy/ScamShield-AI/backend/src/services/riskScoring.service.ts))

| Signal Bucket | Max Weight | Primary Sources |
| :--- | :---: | :--- |
| Confirmed malicious URL reputation | **40** | Google Safe Browsing v5, VirusTotal consensus, PhishTank, URLhaus |
| OTP or credential theft | **20** | Deterministic credential/OTP detectors + Gemini semantic tactics |
| Urgency and manipulation | **10** | Coercive/deadline heuristics + Gemini semantic tactics |
| Brand impersonation | **10** | Display-name/domain mismatch, lookalike patterns, impersonation cues |
| Fake offers and rewards | **10** | Fake job, advance-fee, lottery, scholarship, investment lures |
| Suspicious domain characteristics | **10** | Unencrypted HTTP, `@` userinfo obfuscation, raw IP hosts, Punycode (`xn--`), odd TLDs |
| **Total Score Cap** | **100** | Strictly bounded `0–100` |

### Risk Classification Tiers
- **`0–24` (`LOW`)**: Few or no suspicious indicators found (still paired with honest uncertainty notices if external providers were unavailable).
- **`25–49` (`MODERATE`)**: Suspicious behavioral, structural, or linguistic cues detected; verify via official channels.
- **`50–74` (`HIGH`)**: Multiple correlated fraud/phishing tactics or confirmed threat reputation match combined with social engineering.
- **`75–100` (`CRITICAL`)**: Confirmed malicious URL reputation corroborated with credential/OTP harvesting or severe multi-signal threats.

### Core Scoring Guarantees
1. **No Double-Counting:** Overlapping findings from multiple providers in the same bucket are deduplicated (`aggregateEvidence`) and capped at the bucket weight.
2. **Confirmed Threats Outweigh Weak Cues:** Verified external threat-feed hits drive the `40`-point bucket, outweighing isolated linguistic cues.
3. **Unavailable Never Means Safe:** Missing keys, rate limits, or timeouts leave a source marked `unavailable`, `not_configured`, `rate_limited`, or `timeout` and yield `INCONCLUSIVE` rather than falsely declaring an artifact safe.
4. **Reproducible Outputs:** Identical evidence produces identical numeric scores across English, Hindi, and Hinglish.

### Threat Categories Supported (13)
`Phishing` · `Financial fraud` · `Identity theft` · `OTP theft` · `Credential harvesting` · `Fake job offers` · `Advance-fee fraud` · `Lottery scams` · `Investment fraud indicators` · `Brand impersonation` · `Social engineering` · `Malware distribution` · `Suspicious but unclassified`

### Independent Confidence Assessment ([confidence.service.ts](file:///G:/PromptWars%20x%20Sphoorthy/ScamShield-AI/backend/src/services/confidence.service.ts))
Confidence (`LOW | MODERATE | HIGH`) is calculated independently from `riskScore` using:
- **Evidence Quality** (confirmed feed matches vs quoted suspicious indicators)
- **Independent Source Groups** (`threat_intel`, `ai_semantic`, `deterministic_rules`)
- **Provider Availability Ratio** (`availableSourcesCount / totalApplicableSources`)
- **Cross-Source Agreement** (`AGREE`, `PARTIAL`, `CONFLICTING`, `SINGLE_SOURCE`, `INSUFFICIENT_SOURCES`)

---

## Threat Intelligence & AI Providers

| Provider | Requirement | Modes Used | Integration Notes |
| :--- | :--- | :--- | :--- |
| **Google Gemini AI** | **Required** for AI explanations & image OCR | Message, URL, Email, Screenshot, Combined | Uses `@google/genai` (default `gemini-3.5-flash-lite`) with Zod JSON schema validation, prompt-injection isolation (`<UNTRUSTED_USER_CONTENT>`), `20s` timeout, and sanitized HTTP diagnostics |
| **Google Safe Browsing v5** | **Required** for URL threat lists | URL, Message/Email URLs, Combined | Uses `v5/urls:search`, decodes binary `application/x-protobuf` and JSON responses (`SOCIAL_ENGINEERING`, `MALWARE`, `UNWANTED_SOFTWARE`, `POTENTIALLY_HARMFUL_APPLICATION`), honors `cacheDuration` |
| **VirusTotal v3** | **Optional** | URL, Combined (URL toggle) | Looks up URL report by base64url ID (`10m` cache) before submitting once (`15m` submission cooldown). **Never uploads private emails, messages, or screenshots.** |
| **PhishTank** | **Optional key** (public fallback) | URL, Combined | Queries PhishTank JSON API (`User-Agent: phishtank/scamshield-ai`, `15m` cache); works with or without `PHISHTANK_API_KEY` within public rate limits |
| **URLhaus** | **Optional** (`Auth-Key`) | URL, Combined | Checks abuse.ch URLhaus when `URLHAUS_API_KEY` is configured (`10m` cache); cleanly reports `not_configured` when omitted |
| **Deterministic Detectors** | Always active | All 5 modes | Structural URL checks, `.eml` parser (`mailparser`), brand/display-name/Reply-To mismatches, social-engineering/OTP/fake-job patterns |

---

## Privacy Architecture, Redaction & PDF Reports

### Browser Storage Keys & Redaction Rules ([localHistoryService.ts](file:///G:/PromptWars%20x%20Sphoorthy/ScamShield-AI/frontend/src/services/localHistoryService.ts))

| Storage Key | Stored Fields | Explicitly Excluded / Scrubbed |
| :--- | :--- | :--- |
| `scamshield.history.v1` | `scanId`, `analyzedAt`, `mode`, `language`, `riskScore`, `riskLevel`, `categories`, `verificationStatus`, `confidence`, `scoreBreakdown`, `sourceStatuses`, `recommendations`, redacted target/domain metadata | Original messages, chat snippets, OTPs/PINs/digit strings (`4–16` digits masked), passwords/tokens, email bodies & subjects, personal sender/reply-to local-parts, URL query params & userinfo, uploaded screenshot binaries & `extractedText` OCR |
| `scamshield.preferences.v1` | `explanationLanguage` (`en\|hi\|hinglish`), `enableVirusTotalByDefault`, `updatedAt` | Tracking IDs or account info |
| `scamshield.community_reports.v1` | `id`, normalized URL (`protocol://host/path?[redacted-query]`), `hostname`, `category`, scrubbed notes, `reportedAt`, fixed `verificationStatus: 'UNVERIFIED'`, `storageScope: 'browser_local_only'` | URL userinfo/query parameters, personal email addresses, OTP/number strings, global sync claims |

### PDF Security Reports ([pdfReportService.ts](file:///G:/PromptWars%20x%20Sphoorthy/ScamShield-AI/frontend/src/services/pdfReportService.ts))
- Dynamically imported only when the user clicks Download PDF (`vendor-pdf` excluded from initial route loads).
- Exports `ScamShield-Report-<scanId>.pdf` containing branding, scan ID, timestamp, risk score & verdict, methodology disclaimer, confidence, threat categories, 6-source statuses, score breakdown, indicators/evidence, localized explanation, and numbered safety actions.
- Normalizes WinAnsi punctuation so English & Hinglish PDFs stay compact crisp vector files (`~8 KB`), and automatically falls back to compressed Canvas Unicode blocks (`~65 KB`) for Hindi Devanagari text.

---

## Security Hardening & SSRF Defenses

- **Zero Arbitrary URL Fetching:** The backend **never** connects to, scrapes, or follows redirects on user-submitted URLs.
- **Strict Outbound Redirect & Memory Policies:** Threat-feed `fetch` requests specify `redirect: 'error'` and use bounded FIFO caches (`500` entries max via [boundedCache.ts](file:///G:/PromptWars%20x%20Sphoorthy/ScamShield-AI/backend/src/utils/boundedCache.ts)).
- **SSRF Hostname & IP Blocking ([urlValidator.ts](file:///G:/PromptWars%20x%20Sphoorthy/ScamShield-AI/backend/src/utils/urlValidator.ts)):** Blocks external lookups for `localhost`, `.localhost`, `.local`, `.internal`, `.arpa`, `metadata.google.internal`, `metadata.goog`, `instance-data`, RFC1918 (`10/8`, `172.16/12`, `192.168/16`), loopback (`127/8`, `::1`), CGNAT (`100.64/10`), link-local/cloud metadata (`169.254/16`, `fe80::`), unique local IPv6 (`fc/fd`), and hex IPv4-mapped IPv6 (`::ffff:7f00:1`, `::ffff:a9fe:a9fe`), plus rejects control chars/whitespace.
- **Upload & Payload Bounds:** JSON body limit (`1 MB`), Multer memory limits (`10 MB` image, `1` file, max `10` fields, `200 KB` max text field), MIME allowlist (`PNG`, `JPEG`, `WEBP`), **magic-byte verification** across both `/image` and `/combined`, and filename sanitization (`sanitizeScreenshotFilename`).
- **API Hardening:** Helmet CSP (`default-src 'none'`, `frame-ancestors 'none'`), `nosniff`, `no-referrer`, HSTS, strict production CORS (`credentials: false`), dual rate limiting (`RATE_LIMIT_MAX_REQUESTS=120` general, `ANALYZE_RATE_LIMIT_MAX_REQUESTS=45` on `/api/analyze`), Zod v4 validation, and sanitized production error responses (`errorHandler.ts`).

---

## API Reference

### Health & Validation
- `GET /api/health` -> `200 { "success": true, "message": "ScamShield AI API is running" }`
- `POST /api/scans/validate` -> Validates scanner schema payloads via Zod.

### Risk Analysis Endpoints (`POST /api/analyze/*`)

| Endpoint | Content Type | Key Body / Form Fields |
| :--- | :--- | :--- |
| `/api/analyze/message` | `application/json` | `{ "message": "...", "channel"?: "SMS", "language"?: "en" \| "hi" \| "hinglish" }` |
| `/api/analyze/url` | `application/json` | `{ "url": "https://...", "context"?: "...", "enableVirusTotal"?: true, "language"?: "en" \| "hi" \| "hinglish" }` |
| `/api/analyze/email` | `application/json` | `{ "sender": "...", "displayName"?: "...", "replyTo"?: "...", "subject"?: "...", "body": "...", "language"?: ... }` **or** `{ "rawEmail": "...", "language"?: ... }` |
| `/api/analyze/image` | `multipart/form-data` | `image` (`PNG`/`JPEG`/`WEBP` <= 10 MB), `consent` (`"true"`\|`"false"`), `context`?, `language`? |
| `/api/analyze/combined` | `application/json` or `multipart/form-data` | Any combination of `message`, `url`, `email`, optional `image`, `consent`, `enableVirusTotal`, `language` |

#### Unified JSON Response Shape (`200 OK`)

```json
{
  "success": true,
  "scanId": "SCN-A1B2C3D4",
  "mode": "combined",
  "language": "hinglish",
  "analyzedAt": "2026-12-06T12:00:00.000Z",
  "targetPreview": "...",
  "riskScore": 70,
  "riskLevel": "HIGH",
  "categories": ["Phishing", "OTP theft", "Social engineering"],
  "confidence": {
    "level": "MODERATE",
    "explanation": "...",
    "factors": {
      "evidenceQuality": "HIGH",
      "independentSourcesCount": 2,
      "availableSourcesCount": 4,
      "totalApplicableSources": 5,
      "agreement": "AGREE",
      "supportingEvidenceCount": 5
    }
  },
  "verificationStatus": "VERIFIED_THREAT",
  "indicators": [],
  "evidence": [],
  "indicatorExplanations": [],
  "summary": "...",
  "explanation": "...",
  "recommendations": ["..."],
  "sourceStatuses": {
    "deterministic": { "status": "completed", "message": "..." },
    "gemini": { "status": "completed", "model": "gemini-3.5-flash-lite", "message": "..." },
    "safeBrowsing": { "status": "matched", "threats": ["SOCIAL_ENGINEERING"], "message": "..." },
    "virusTotal": { "status": "completed", "stats": { "malicious": 8, "suspicious": 2, "harmless": 49, "undetected": 30, "timeout": 0 }, "message": "..." },
    "urlHaus": { "status": "not_configured", "threats": [], "message": "..." },
    "phishTank": { "status": "no_match", "threats": [], "message": "..." }
  },
  "scoreBreakdown": [],
  "scoringMethodologyNote": "..."
}
```

#### Standard Error Format (`400`, `403`, `404`, `429`, `500`)
```json
{
  "success": false,
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Request validation failed",
    "details": [{ "field": "url", "message": "Please provide a valid URL starting with http:// or https://" }]
  }
}
```

---

## Project Structure

```text
ScamShield-AI/
├── backend/
│   ├── src/
│   │   ├── config/env.ts                     # Zod-validated env vars & normalized CORS origins
│   │   ├── controllers/
│   │   │   ├── analysis.controller.ts        # 5 analyze HTTP handlers + multipart JSON handling
│   │   │   ├── health.controller.ts          # GET /api/health controller
│   │   │   └── scan.controller.ts            # POST /api/scans/validate controller
│   │   ├── middleware/
│   │   │   ├── errorHandler.ts               # Centralized AppError / Zod / JSON / 404 / 500 handler
│   │   │   ├── security.ts                   # Helmet CSP/HSTS, CORS allowlist, dual rate limiters
│   │   │   ├── upload.middleware.ts          # Multer memory storage + 10 MB / field limits
│   │   │   └── validate.ts                   # Zod v4 request validation middleware
│   │   ├── routes/                           # index.ts, health.routes.ts, scan.routes.ts, analysis.routes.ts
│   │   ├── services/
│   │   │   ├── classification.service.ts     # 13-label multi-category classifier
│   │   │   ├── combinedAnalysis.service.ts   # Cross-artifact orchestration
│   │   │   ├── confidence.service.ts         # Independent confidence assessment (EN / HI / Hinglish)
│   │   │   ├── emailAnalysis.service.ts      # Email/BEC/.eml analyzer
│   │   │   ├── evidence.service.ts           # Cross-source correlation & deduplication
│   │   │   ├── explanation.service.ts        # Per-indicator & narrative explainability (EN / HI / Hinglish)
│   │   │   ├── gemini.service.ts             # Google GenAI SDK text & vision client + safe error diagnostics
│   │   │   ├── health.service.ts             # Health payload service
│   │   │   ├── messageAnalysis.service.ts    # Message/SMS/social-engineering analyzer
│   │   │   ├── phishTank.service.ts          # PhishTank URL lookup client
│   │   │   ├── recommendation.service.ts     # Context-specific actions + India 1930 / cybercrime.gov.in
│   │   │   ├── report.service.ts             # Zod-validated UnifiedRiskReport builder
│   │   │   ├── riskScoring.service.ts        # Configurable weighted 0–100 deterministic scorer
│   │   │   ├── safeBrowsing.service.ts       # Google Safe Browsing v5 client (protobuf & JSON)
│   │   │   ├── scan.service.ts               # Scan schema validator
│   │   │   ├── screenshotAnalysis.service.ts # Magic-byte check, filename sanitizer & Vision pipeline
│   │   │   ├── urlAnalysis.service.ts        # SSRF-guarded URL analyzer
│   │   │   ├── urlHaus.service.ts            # URLhaus Auth-Key lookup client
│   │   │   └── virusTotal.service.ts         # VirusTotal v3 report lookup & cooldown submitter
│   │   ├── types/                            # api.types.ts & analysis.types.ts
│   │   ├── utils/                            # AppError, asyncHandler, boundedCache, responseFormatter,
│   │   │                                     # socialEngineeringDetector, urlValidator
│   │   ├── app.ts                            # Express app wiring
│   │   └── server.ts                         # HTTP server, 0.0.0.0 bind, proxy timeouts & graceful shutdown
│   ├── tests/                                # api.routes.test.ts, phase3.riskEngine.test.ts,
│   │                                         # services.test.ts, phase5.security.test.ts
│   ├── .env.example
│   ├── package.json
│   └── tsconfig.json
├── frontend/
│   ├── src/
│   │   ├── assets/                           # brand-shield.svg & sample-phishing-screenshot.svg
│   │   ├── components/
│   │   │   ├── dashboard/RiskDistributionChart.tsx
│   │   │   ├── scanner/                      # Message, Url, Email, Screenshot, Combined forms
│   │   │   ├── ui/                           # shadcn/ui primitives (Button, Card, Tabs, Select, etc.)
│   │   │   ├── BrandLogo.tsx, RiskBadge.tsx, RiskGauge.tsx, ScanTypeBadge.tsx
│   │   ├── hooks/                            # useApiHealth.ts, useScanStore.tsx
│   │   ├── layouts/                          # PublicLayout.tsx, AppLayout.tsx (skip links & mobile drawer)
│   │   ├── pages/                            # Landing, Dashboard, Scanner, Results, History,
│   │   │                                     # CommunityReport, PrivacyCenter, NotFound
│   │   ├── services/                         # apiClient, healthService, analysisService, localHistoryService,
│   │   │                                     # preferencesService, pdfReportService, communityReportService
│   │   ├── types/scan.types.ts
│   │   └── utils/                            # cn, formatters, localization, riskStyles, validators
│   ├── tests/phase4.localServices.test.ts    # Redaction, recovery, charts, PDF, adapter & preference tests
│   ├── .env.example
│   ├── index.html
│   ├── package.json
│   ├── vercel.json                           # Vite SPA rewrites, immutable asset caching & security headers
│   └── vite.config.ts                        # Manual chunks & dev/preview API proxies
├── .gitignore                                # Ignores node_modules, dist, logs & .env files
├── render.yaml                               # Render Web Service blueprint (rootDir: backend)
└── README.md
```

---

## Local Setup, Environment & Scripts

### 1. Prerequisites & Installation
- Node.js 20+ and npm 10+

```bash
git clone https://github.com/rudraism19/ScamShield-AI.git
cd ScamShield-AI

cd backend && npm install
cd ../frontend && npm install
```

### 2. Environment Configuration

Copy the placeholder templates locally (`.env` files are gitignored; never commit real keys):

```bash
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env
```

#### Backend Variables ([backend/.env.example](file:///G:/PromptWars%20x%20Sphoorthy/ScamShield-AI/backend/.env.example))

| Variable | Required? | Default | Purpose |
| :--- | :---: | :--- | :--- |
| `NODE_ENV` | Recommended | `development` | Set to `production` when deployed |
| `PORT` | Managed by host | `5000` | Port bound on `0.0.0.0` |
| `CORS_ORIGIN` | **Yes (Prod)** | `http://localhost:5173` | Comma-separated allowed browser origins (trailing slashes normalized automatically) |
| `GEMINI_API_KEY` | **Yes** | — | Google Gemini API key for AI text & screenshot OCR analysis |
| `GEMINI_MODEL` | Optional | `gemini-3.5-flash-lite` | Supported Gemini model ID |
| `SAFE_BROWSING_API_KEY` | **Yes** | — | Google Cloud Safe Browsing v5 API key |
| `VIRUSTOTAL_API_KEY` | Optional | `""` | Enables VirusTotal v3 URL reputation lookups |
| `URLHAUS_API_KEY` | Optional | `""` | Enables abuse.ch URLhaus Auth-Key lookups (`not_configured` if omitted) |
| `PHISHTANK_API_KEY` | Optional | `""` | Optional PhishTank `app_key` (uses rate-limited public endpoint if omitted) |
| `RATE_LIMIT_WINDOW_MS` | Optional | `900000` | 15-minute sliding rate-limit window |
| `RATE_LIMIT_MAX_REQUESTS` | Optional | `120` | General `/api/*` IP limit (excludes `/api/health`) |
| `ANALYZE_RATE_LIMIT_MAX_REQUESTS` | Optional | `45` | Stricter per-IP scan limit on `/api/analyze/*` |
| `EXTERNAL_API_TIMEOUT_MS` | Optional | `10000` | Threat-feed request timeout (ms) |
| `GEMINI_TIMEOUT_MS` | Optional | `20000` | Gemini request timeout (ms) |

#### Frontend Variables ([frontend/.env.example](file:///G:/PromptWars%20x%20Sphoorthy/ScamShield-AI/frontend/.env.example))

| Variable | Purpose |
| :--- | :--- |
| `VITE_API_BASE_URL` | Backend base URL (`http://localhost:5000` locally or your Render URL in production). **Never store API secrets in `VITE_*` variables.** |

### 3. Commands

**Backend (`backend/`)**
- `npm run dev` — Start hot-reload backend (`tsx watch src/server.ts`, `:5000`)
- `npm test` — Run all Vitest suites (`38` tests across 4 files covering risk scoring, external service failure modes, API routes, Hinglish parity, and security hardening)
- `npm run typecheck` — TypeScript check (`tsc --noEmit`)
- `npm run build` — Compile production JS to `backend/dist/`
- `npm start` — Run compiled production server (`node dist/server.js`)

**Frontend (`frontend/`)**
- `npm run dev` — Start Vite dev server (`127.0.0.1:5173` with `/api` proxy)
- `npm test` — Run frontend Vitest unit tests (`8` tests covering privacy redaction, storage recovery, local dashboard math, filtering/sorting, PDF generation, and `UNVERIFIED` URL reporting)
- `npm run typecheck` — TypeScript check (`tsc -b --noEmit`)
- `npm run build` — Build optimized production bundle to `frontend/dist/`
- `npm run preview` — Serve built `frontend/dist/` locally on `127.0.0.1:4173` (with `/api` proxy)

---

## Deployment Guide (Render + Vercel)

### Backend on Render ([render.yaml](file:///G:/PromptWars%20x%20Sphoorthy/ScamShield-AI/render.yaml))

1. In Render Dashboard, create a **Web Service** (or **New + -> Blueprint** using `render.yaml`) connected to your GitHub repo.
2. Confirm settings when **Root Directory** is `backend`:
   - **Build Command:** `npm ci --include=dev && npm run build`
     > *Important:* Including `--include=dev` guarantees `typescript` and `@types/*` are installed even when `NODE_ENV=production` is configured in Render's environment variables.
   - **Start Command:** `npm start`
   - **Health Check Path:** `/api/health`
   - **Recommended Region:** A Gemini-supported region (such as **Oregon (US West)** or **Ohio (US East)**) to avoid Google API free-tier region blocks (`HTTP 400`).
3. Add Environment Variables in Render Dashboard (`NODE_ENV=production`, `GEMINI_API_KEY`, `GEMINI_MODEL=gemini-3.5-flash-lite`, `SAFE_BROWSING_API_KEY`, optional `VIRUSTOTAL_API_KEY`/`URLHAUS_API_KEY`/`PHISHTANK_API_KEY`, and `CORS_ORIGIN`).

### Frontend on Vercel ([frontend/vercel.json](file:///G:/PromptWars%20x%20Sphoorthy/ScamShield-AI/frontend/vercel.json))

1. In Vercel Dashboard -> **Add New Project**, import this repository and set **Root Directory** to `frontend`.
2. Vercel detects Vite (`npm run build`, output `dist`) and applies SPA fallback rewrites + security/cache headers from `frontend/vercel.json`.
3. Set `VITE_API_BASE_URL` = your Render backend URL (no trailing slash) and deploy.
4. Set Render's `CORS_ORIGIN` environment variable to your exact Vercel URL (`https://your-app.vercel.app`) and save/redeploy.

---

## Known Limitations

- **Hosting Region Constraint for Gemini:** If the backend is hosted in a region unsupported by the Google Gemini Developer API, Gemini returns `HTTP 400` (`unavailable`), and the platform falls back gracefully to deterministic rules + Safe Browsing + VirusTotal + PhishTank.
- **Browser-Local Scope:** History, preferences, and anonymous URL reports reside strictly in the current browser's `localStorage`; clearing browser site data permanently erases them.
- **Unverified Community Reports:** Submissions on `/community-report` are marked **`UNVERIFIED`** (`browser_local_only`) and do not propagate to any shared global database or feed.
- **Optional Feeds:** `URLhaus` returns `not_configured` until `URLHAUS_API_KEY` is supplied, and `Google Cloud Vision` OCR is omitted in favor of Gemini Vision for in-memory screenshot inspection.
- **No SPF/DKIM/DMARC Crypto Verification:** Pasted email text/raw `.eml` snippets cannot verify live DNS SPF/DKIM/DMARC signatures without incoming MTA headers.
