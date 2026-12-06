# ScamShield AI

**Detect. Understand. Protect.**

ScamShield AI is an AI-powered digital scam detection platform designed to help users verify suspicious messages, URLs, emails, screenshots, and combined artifacts before clicking links, replying, or disclosing sensitive credentials.

> **Current Phase:** **Phase 3 — Intelligent Risk Engine & Explainable AI**
>
> Phase 3 adds deterministic, reproducible risk scoring (0–100), multi-source evidence aggregation (`Gemini`, `Google Safe Browsing v5`, `VirusTotal v3`, `URLhaus`, `PhishTank`, and deterministic rules), multi-label threat classification, independent confidence assessment, explainable per-indicator analysis (English & Hindi), context-specific recommendations, and `POST /api/analyze/combined`. Dashboard summary statistics and the Phase 1 demo archive remain clearly labelled as mock data until Phase 4 database persistence.

---

## Features (Phases 1–3)

- **Landing Experience (`/`)** — Brand identity, capability overview, workflow explanation, and security architecture
- **Security Overview Dashboard (`/dashboard`)** — Mock Phase 1 KPIs and Recharts visualizations (preserved until Phase 4)
- **Live Universal Scanner (`/scanner`)**
  - **Message (`POST /api/analyze/message`)**: Social-engineering, OTP theft, fake job offers, advance-fee, lottery, scholarship, investment fraud, and embedded URL checks
  - **URL (`POST /api/analyze/url`)**: SSRF-protected URL parsing, structural inspection, Safe Browsing v5 (`application/x-protobuf`), optional VirusTotal v3, URLhaus, PhishTank, and Gemini reasoning
  - **Email (`POST /api/analyze/email`)**: Sender/display-name/Reply-To mismatch checks, `.eml` parsing (`mailparser`), link checks, and honest unverified SPF/DKIM/DMARC status
  - **Screenshot (`POST /api/analyze/image`)**: In-memory PNG/JPEG/WEBP upload (`multer`) with magic-byte validation, explicit user consent, and Gemini Vision OCR + threat analysis
  - **Combined (`POST /api/analyze/combined`)**: Multi-artifact correlation invoking only applicable detection modules
  - **Multilingual Output (`English` / `हिन्दी`)**: Language selector on Universal Scanner generating English or Hindi explanations and safety actions while keeping machine-readable categories and verbatim evidence consistent
- **Explainable Risk Results (`/results` & `/results/:scanId`)**
  - Prominent 0–100 Risk Gauge & Risk Level (`LOW`, `MODERATE`, `HIGH`, `CRITICAL`)
  - Separate Confidence Assessment (`LOW`, `MODERATE`, `HIGH` + source-agreement explanation)
  - Verification Status (`VERIFIED_THREAT`, `SUSPICIOUS_UNVERIFIED`, `NO_KNOWN_THREAT_FOUND`, `INCONCLUSIVE`)
  - Visual separation between Confirmed Threats (`CONFIRMED_THREAT`) and Suspicious Indicators (`SUSPICIOUS_INDICATOR`)
  - Per-indicator Explainable AI breakdown (`What Was Detected`, `Where It Appeared`, `Why Suspicious`, `Supporting Evidence`, `What Remains Uncertain`)
  - Source Verification Status cards and context-specific recommendations (including India `1930` / `cybercrime.gov.in` guidance when financial fraud is detected)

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
│   │   ├── components/      # UI primitives, scanner forms (incl. Combined), RiskGauge, charts
│   │   ├── hooks/           # API health check hook & session scan store
│   │   ├── layouts/         # PublicLayout & AppLayout
│   │   ├── pages/           # Landing, Dashboard, Scanner, Results, History, NotFound
│   │   ├── services/        # Typed API client, health, live analysis & Phase 1 mock archive
│   │   ├── types/           # TypeScript domain models
│   │   └── utils/           # Classname helper, validators, formatters & risk styles
│   ├── .env.example
│   └── package.json
├── backend/
│   ├── src/
│   │   ├── config/          # Zod-validated environment configuration
│   │   ├── controllers/     # health, scan validation & analysis controllers
│   │   ├── middleware/      # Helmet/CORS/rate-limit, Zod validator, multer upload, error handler
│   │   ├── routes/          # /api/health, /api/scans, /api/analyze/*
│   │   ├── services/        # Gemini, Safe Browsing v5, VirusTotal v3, URLhaus, PhishTank,
│   │   │                    # evidence, riskScoring, classification, confidence, explanation,
│   │   │                    # recommendation, report & 5 domain analyzers
│   │   ├── types/           # Unified report & API TypeScript contracts
│   │   └── utils/           # AppError, asyncHandler, urlValidator, socialEngineeringDetector
│   ├── tests/               # Vitest unit, Supertest route & Phase 3 risk engine test suites
│   ├── .env.example
│   └── package.json
├── .gitignore
└── README.md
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
URLHAUS_API_KEY=
PHISHTANK_API_KEY=
```

- `GEMINI_API_KEY`: Required for Gemini text/image reasoning (`GEMINI_MODEL` defaults to `gemini-3.5-flash-lite`).
- `SAFE_BROWSING_API_KEY`: Required for Google Safe Browsing API v5 URL lookups.
- `VIRUSTOTAL_API_KEY`: Optional VirusTotal v3 API key.
- `URLHAUS_API_KEY`: Optional abuse.ch URLhaus Auth-Key.
- `PHISHTANK_API_KEY`: Optional PhishTank app key (falls back to public rate-limited check when omitted).

> **Security Note:** Never commit actual API keys or expose backend secrets via `VITE_*` variables.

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
- `npm run typecheck` — Run TypeScript project checks (`tsc -b --noEmit`)
- `npm run build` — Typecheck and bundle production assets into `frontend/dist/`

---

## API Documentation (Phase 3)

All `POST /api/analyze/*` endpoints (`message`, `url`, `email`, `image`, `combined`) return the unified Zod-validated Phase 3 JSON report:

```json
{
  "success": true,
  "scanId": "SCN-...",
  "mode": "url",
  "language": "en",
  "riskScore": 80,
  "riskLevel": "CRITICAL",
  "categories": ["Phishing", "Brand impersonation", "Malware distribution"],
  "confidence": {
    "level": "HIGH",
    "explanation": "..."
  },
  "verificationStatus": "VERIFIED_THREAT",
  "indicators": [],
  "evidence": [],
  "indicatorExplanations": [],
  "explanation": "",
  "recommendations": [],
  "sourceStatuses": {}
}
```
