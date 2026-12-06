# ScamShield AI

**Detect. Understand. Protect.**

ScamShield AI is an AI-powered digital scam detection platform designed to help users verify suspicious messages, URLs, emails, and screenshots before clicking links, replying, or disclosing sensitive credentials.

> **Current Phase:** **Phase 2 — AI Detection & Threat Intelligence Integration**
>
> Phase 2 connects the Universal Scanner to real backend detection endpoints powered by Google Gemini (`@google/genai`), Google Safe Browsing API v5, optional VirusTotal v3 lookups, `mailparser`, Multer in-memory image inspection, and deterministic social-engineering/fake-offer analysis. Mock dashboard statistics and history archive remain clearly labelled until Phase 4 database integration, and risk scoring activates in Phase 3.

---

## Features (Phases 1 & 2)

- **Landing Experience (`/`)**
  - Brand identity, security-first visual hierarchy, and hero preview card
  - Multi-vector capability overview, 3-step workflow explanation, and privacy architecture section
- **Security Overview Dashboard (`/dashboard`)**
  - Total scans, threats detected, high-risk scans, and average confidence KPIs (mock Phase 1 data until Phase 4)
  - Interactive Recharts risk distribution donut chart and 7-day scan vs. threat telemetry chart
  - Quick scan launch actions and recent activity feed linked to detailed threat reports
- **Live Universal Scanner (`/scanner`)**
  - **Message Scanner (`POST /api/analyze/message`):** SMS, WhatsApp, Telegram, fake job offers, advance-fee, lottery, scholarship, investment scams, OTP theft, and urgency coercion analysis
  - **URL Scanner (`POST /api/analyze/url`):** Safe SSRF-protected URL parsing, deterministic structural checks, Google Safe Browsing v5 lookups (`SOCIAL_ENGINEERING`, `MALWARE`, `UNWANTED_SOFTWARE`), optional VirusTotal v3 checks, and Gemini explanation
  - **Email Scanner (`POST /api/analyze/email`):** Sender address, display-name mismatch, Reply-To mismatch, link extraction, social-engineering analysis, raw `.eml` parsing via `mailparser`, and honest `SPF/DKIM/DMARC` unverified status for pasted content
  - **Screenshot Scanner (`POST /api/analyze/image`):** In-memory PNG/JPEG/WEBP upload (`multer`) with magic-byte validation, explicit user consent checkbox, and Gemini multimodal text extraction + threat pattern detection (zero permanent image storage)
- **Threat Results Inspector (`/results` & `/results/:analysisId`)**
  - Displays live Phase 2 analysis verdicts, threat types, AI confidence, provider availability status (`Gemini`, `Safe Browsing v5`, `VirusTotal v3`), extracted screenshot text, URL/email inspection summaries, indicators, plain-text evidence, explanation, and recommendations
  - Preserves Phase 1 demonstration report previews (`SCN-2026-...`) for archived mock examples
- **Scan History (`/history`)**
  - Displays current-session live Phase 2 analyses alongside the searchable, filterable Phase 1 mock archive table (`Scan ID`, `Scan Type`, `Risk Score`, `Category`, `Date`, `Status`)

---

## Technology Stack

### Frontend
- **React 18** + **TypeScript** + **Vite**
- **Tailwind CSS** + **shadcn/ui** (Radix UI primitives)
- **Lucide React** icons
- **React Router** (`react-router-dom`)
- **Recharts** for risk distribution and telemetry charts

### Backend
- **Node.js** + **Express** + **TypeScript**
- **Google GenAI SDK** (`@google/genai`) for structured JSON text and multimodal image analysis
- **Google Safe Browsing API v5** (`GET /v5/urls:search`)
- **VirusTotal API v3** (`GET /api/v3/urls/{id}`, optional)
- **Multer** (in-memory multipart uploads) & **mailparser** (`.eml`/RFC-5322 email parsing)
- **Zod**, **Helmet**, **CORS**, **Express Rate Limit**, and **dotenv**
- **Vitest** + **Supertest** for automated unit & API integration tests

---

## Folder Structure

```text
ScamShield-AI/
├── frontend/
│   ├── src/
│   │   ├── assets/          # Brand SVG emblem & sample screenshot asset
│   │   ├── components/      # Reusable UI primitives, scanner forms, charts & badges
│   │   ├── hooks/           # API health check hook & session scan store context
│   │   ├── layouts/         # PublicLayout (landing) & AppLayout (sidebar workspace)
│   │   ├── pages/           # Landing, Dashboard, Scanner, Results, History, NotFound
│   │   ├── services/        # Typed API client, health, live analysis & Phase 1 mock archive
│   │   ├── types/           # TypeScript domain models for live & mock reports
│   │   ├── utils/           # Classname helper, validators, formatters & risk styles
│   │   ├── App.tsx
│   │   ├── main.tsx
│   │   └── index.css
│   ├── .env.example
│   ├── components.json
│   ├── package.json
│   ├── tailwind.config.ts
│   ├── tsconfig.json
│   └── vite.config.ts
├── backend/
│   ├── src/
│   │   ├── config/          # Zod-validated environment configuration
│   │   ├── controllers/     # health, scan validation & live analysis controllers
│   │   ├── middleware/      # Helmet/CORS/rate-limit, Zod validator, multer upload, error handler
│   │   ├── routes/          # /api/health, /api/scans, /api/analyze routes
│   │   ├── services/        # Gemini, Safe Browsing v5, VirusTotal v3 & 4 domain analyzers
│   │   ├── types/           # API & Phase 2 analysis TypeScript contracts
│   │   ├── utils/           # AppError, asyncHandler, urlValidator, socialEngineeringDetector, responseFormatter
│   │   ├── app.ts           # Express app assembly
│   │   └── server.ts        # HTTP server & graceful shutdown
│   ├── tests/               # Vitest unit & Supertest API integration tests
│   ├── .env.example
│   ├── package.json
│   ├── tsconfig.json
│   └── vitest.config.ts
├── .gitignore
└── README.md
```

---

## Installation

### Prerequisites
- **Node.js** 20+ (tested on Node v25.9.0)
- **npm** 10+

### 1. Install dependencies

```bash
# Install backend dependencies
cd backend
npm install

# Install frontend dependencies
cd ../frontend
npm install
```

### 2. Configure environment variables

Copy the example environment files and populate your backend keys in `backend/.env`:

```bash
# Backend
cp backend/.env.example backend/.env

# Frontend (optional; Vite proxies /api to http://127.0.0.1:5000 in dev)
cp frontend/.env.example frontend/.env
```

---

## Environment Configuration

### `backend/.env.example`

```env
PORT=5000
GEMINI_API_KEY=
GEMINI_MODEL=
SAFE_BROWSING_API_KEY=
VIRUSTOTAL_API_KEY=
```

#### Required & Optional API Keys
- `GEMINI_API_KEY` (**Required for AI text & image analysis**): Google Gemini API key used strictly on the backend by `@google/genai`.
- `GEMINI_MODEL` (*Optional*, defaults to `gemini-3.5-flash-lite`): Currently supported Gemini model identifier.
- `SAFE_BROWSING_API_KEY` (**Required for URL threat-feed reputation**): Google Cloud API key with Safe Browsing API enabled for `v5/urls:search`.
- `VIRUSTOTAL_API_KEY` (*Optional*): VirusTotal API v3 key for supplemental URL engine consensus checks. The platform operates cleanly without it.
- Optional runtime overrides supported in `backend/src/config/env.ts`: `NODE_ENV`, `CORS_ORIGIN`, `RATE_LIMIT_WINDOW_MS`, `RATE_LIMIT_MAX_REQUESTS`, `GEMINI_TIMEOUT_MS`, `EXTERNAL_API_TIMEOUT_MS`.

> **Security Note:** Never commit actual API keys or expose `GEMINI_API_KEY`, `SAFE_BROWSING_API_KEY`, or `VIRUSTOTAL_API_KEY` in frontend code or `VITE_*` variables.

### `frontend/.env.example`

```env
VITE_API_BASE_URL=http://localhost:5000
```

---

## Development & Test Commands

### Backend (`backend/`)
- `npm run dev` — Start Express server with `tsx watch` hot reload (default `http://localhost:5000`)
- `npm test` — Run Vitest unit and Supertest API integration suites
- `npm run typecheck` — Run TypeScript type checking (`tsc --noEmit`)
- `npm run build` — Compile TypeScript into `backend/dist/`
- `npm start` — Run compiled production server (`node dist/server.js`)

### Frontend (`frontend/`)
- `npm run dev` — Start Vite dev server (default `http://127.0.0.1:5173`)
- `npm run typecheck` — Run TypeScript project checks (`tsc -b --noEmit`)
- `npm run build` — Typecheck and bundle production assets into `frontend/dist/`
- `npm run preview` — Preview production build locally

---

## API Documentation (Phase 2)

Base URL: `http://localhost:5000/api`

### `GET /api/health`
Returns `{ "success": true, "message": "ScamShield AI API is running" }`.

### `POST /api/analyze/message`
Analyzes text messages (`{ "message": "...", "channel": "..." }`) for phishing, OTP theft, fake offers/jobs, social engineering, and embedded URLs.

### `POST /api/analyze/url`
Runs the 8-step URL pipeline (`{ "url": "https://...", "context": "...", "enableVirusTotal": true }`) combining validation, SSRF protection, deterministic structural inspection, Google Safe Browsing v5, optional VirusTotal v3, and Gemini explanation.

### `POST /api/analyze/email`
Analyzes structured emails (`sender`, `displayName`, `replyTo`, `subject`, `body`) or raw `.eml` strings (`rawEmail` parsed via `mailparser`). Reports `SPF/DKIM/DMARC` honestly as `unverified_from_pasted_content`.

### `POST /api/analyze/image`
Accepts `multipart/form-data` with field `image` (PNG, JPEG, or WEBP, max 10 MB), optional `context`, and `consent` flag. Validates MIME type and file magic bytes in memory and runs Gemini multimodal text extraction and scam pattern inspection without permanent storage.

**Standard Error Format (`400`, `404`, `429`, `500`):**
```json
{
  "success": false,
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Request validation failed",
    "details": [{ "field": "url", "message": "..." }]
  }
}
```
