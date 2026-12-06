# ScamShield AI

**Detect. Understand. Protect.**

ScamShield AI is a **zero-login, privacy-first**, AI-powered digital scam detection platform designed to help users verify suspicious messages, URLs, emails, screenshots, and combined artifacts before clicking links, replying, or disclosing sensitive credentials.

> **Current Phase:** **Phase 4 — Local Persistence, Dashboard & Advanced User Experience**
>
> Phase 4 removes all mock statistics and demonstration archives, replaces them with privacy-sanitized **browser `localStorage` persistence**, adds real **browser-local Dashboard analytics**, adds **Hinglish** multilingual explanations alongside English and Hindi, adds downloadable **PDF Security Reports**, adds **anonymous `UNVERIFIED` URL reporting** via a documented local storage adapter, and introduces a transparent **Privacy Center**. ScamShield AI requires **no user login, no Supabase, and no external database**.

---

## Features (Phases 1–4)

- **Zero-Login, Privacy-First Local Architecture**
  - Immediate access without accounts, profiles, passwords, or cloud history tracking.
  - Strictly sanitizes records before writing to browser `localStorage` (`scamshield.history.v1`): stores `scanId`, timestamp, scan mode, risk score, risk level, categories, verification status, confidence, and redacted metadata.
  - **Never stores** original messages, passwords, OTPs/PINs, full email contents, personal sender/reply-to addresses, URL query tokens, or uploaded screenshots / OCR dumps.
- **Browser-Local Security Overview Dashboard (`/dashboard`)**
  - Displays real local KPIs computed strictly from `localStorage` (`Total Scans`, `Confirmed Threats`, `High-Risk Scans`, `Avg. Risk Score`) — zero fabricated numbers.
  - Renders **Risk Distribution** and **Scan-Type Distribution** Recharts visualizations with helpful empty states for first-time users.
- **Persistent Local Scan History (`/history`)**
  - Survives browser reloads, handles quota errors and corrupted records gracefully, and supports search, scan-type/risk-level/verdict filtering, sorting, per-entry deletion, and **Clear All History**.
- **Live Universal Scanner (`/scanner`)**
  - **Message (`POST /api/analyze/message`)**: Social-engineering, OTP theft, fake job offers, advance-fee, lottery, scholarship, investment fraud, and embedded URL checks.
  - **URL (`POST /api/analyze/url`)**: SSRF-protected URL parsing, structural inspection, Safe Browsing v5 (`application/x-protobuf`), optional VirusTotal v3, URLhaus, PhishTank, and Gemini reasoning.
  - **Email (`POST /api/analyze/email`)**: Sender/display-name/Reply-To mismatch checks, `.eml` parsing (`mailparser`), link checks, and honest unverified SPF/DKIM/DMARC status.
  - **Screenshot (`POST /api/analyze/image`)**: In-memory PNG/JPEG/WEBP upload (`multer`) with magic-byte validation, explicit user consent, and Gemini Vision OCR + threat analysis.
  - **Combined (`POST /api/analyze/combined`)**: Multi-artifact correlation invoking only applicable detection modules.
  - **Multilingual Support (`English`, `हिन्दी (Hindi)`, `Hinglish`)**: Persisted user language preference on Scanner plus instant language switching on Results while keeping numeric scores, categories, and machine-readable evidence unchanged.
- **Explainable Results & Downloadable PDF Security Reports (`/results` & `/results/:scanId`)**
  - Generates downloadable executive PDF reports (`ScamShield-Report-<scanId>.pdf`) via `jsPDF` containing branding, scan ID, timestamp, risk score & classification, confidence, threat categories, verification status, evidence, explanations (including Unicode Hindi support), and safety recommendations (including India helpline `1930` & `https://cybercrime.gov.in` when financial fraud triggers).
- **Anonymous Community URL Reporting (`/community-report`)**
  - Anonymous suspicious URL submission UI using `LocalStorageCommunityAdapter` (`CommunityReportStorageAdapter`).
  - Explicitly stamps every submission **`UNVERIFIED`** (`browser_local_only`) and does not claim global persistence or cross-user community intelligence.
- **Privacy Center (`/privacy`)**
  - Explains zero-login privacy, local history redaction rules, third-party API boundaries, and server data retention, with live storage footprint inspection and working controls to clear history, clear community reports, reset preferences, or wipe all browser data.

---

## Risk Scoring Methodology (Phase 3)

ScamShield AI uses a deterministic, configurable, capped-bucket scoring engine ([riskScoring.service.ts](file:///g:/PromptWars%20x%20Sphoorthy/ScamShield-AI/backend/src/services/riskScoring.service.ts)):

| Signal Bucket | Initial Max Weight |
| :--- | :---: |
| Confirmed malicious URL reputation | **40** |
| OTP or credential theft | **20** |
| Urgency and manipulation | **10** |
| Brand impersonation | **10** |
| Fake offers and rewards | **10** |
| Suspicious domain characteristics | **10** |
| **Maximum Total** | **100** |

**Classification Tiers:**
- `0–24`: `LOW`
- `25–49`: `MODERATE`
- `50–74`: `HIGH`
- `75–100`: `CRITICAL`

**Key Rules:**
- **A risk score is not a probability of fraud.**
- Overlapping findings from multiple sources inside the same bucket are correlated and capped to prevent double-counting.
- Confirmed reputation matches outweigh weak linguistic signals.
- Unavailable or unconfigured APIs are reported honestly and are never treated as proof of safety.
- Identical evidence always yields identical risk scores.
- Confidence (`LOW | MODERATE | HIGH`) is calculated independently from `riskScore` based on source availability, agreement, and evidence quality.

---

## Folder Structure

```text
ScamShield-AI/
├── frontend/
│   ├── src/
│   │   ├── assets/          # Brand SVG emblem & sample screenshot asset
│   │   ├── components/      # UI primitives, 5 scanner forms, RiskGauge, local analytics charts
│   │   ├── hooks/           # API health check hook & localStorage-backed ScanStoreProvider
│   │   ├── layouts/         # PublicLayout & AppLayout
│   │   ├── pages/           # Landing, Dashboard, Scanner, Results, History, CommunityReport, PrivacyCenter
│   │   ├── services/        # Typed API client, localHistoryService, preferencesService,
│   │   │                    # pdfReportService, communityReportService
│   │   ├── types/           # TypeScript domain models
│   │   └── utils/           # Classname helper, validators, formatters, localization & risk styles
│   ├── tests/               # Frontend Vitest suite (redaction, recovery, charts, PDF, adapter)
│   ├── .env.example
│   └── package.json
├── backend/
│   ├── src/
│   │   ├── config/          # Zod-validated environment configuration
│   │   ├── controllers/     # health, scan validation & analysis controllers
│   │   ├── middleware/      # Helmet/CORS/rate-limit, Zod validator, multer upload, error handler
│   │   ├── routes/          # /api/health, /api/scans, /api/analyze/*
│   │   ├── services/        # Gemini (EN/HI/Hinglish), Safe Browsing v5, VirusTotal v3, URLhaus,
│   │   │                    # PhishTank, evidence, riskScoring, classification, confidence,
│   │   │                    # explanation, recommendation, report & 5 domain analyzers
│   │   ├── types/           # Unified report & API TypeScript contracts
│   │   └── utils/           # AppError, asyncHandler, urlValidator, socialEngineeringDetector
│   ├── tests/               # Vitest unit, Supertest route & Phase 3 risk engine test suites
│   ├── .env.example
│   └── package.json
├── .gitignore
└── README.md
```

---

## Development & Test Commands

### Backend (`backend/`)
- `npm run dev` — Start Express server with `tsx watch` (`http://localhost:5000`)
- `npm test` — Run all Vitest unit, risk-engine, and Supertest HTTP integration suites
- `npm run typecheck` — Run TypeScript checking (`tsc --noEmit`)
- `npm run build` — Compile TypeScript into `backend/dist/`
- `npm start` — Run compiled production server (`node dist/server.js`)

### Frontend (`frontend/`)
- `npm run dev` — Start Vite dev server (`http://127.0.0.1:5173`)
- `npm test` — Run frontend Vitest unit suite (`tests/phase4.localServices.test.ts`)
- `npm run typecheck` — Run TypeScript project checks (`tsc -b --noEmit`)
- `npm run build` — Typecheck and bundle production assets into `frontend/dist/`
