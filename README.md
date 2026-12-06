# ScamShield AI

**Detect. Understand. Protect.**

ScamShield AI is an AI-powered digital scam detection platform designed to help users verify suspicious messages, URLs, emails, and screenshots before clicking links, replying, or disclosing sensitive credentials.

> **Current Phase:** **Phase 1 — Foundation, Architecture & Frontend Development**
>
> Phase 1 establishes the monorepo structure, dark-navy cybersecurity design system, interactive multi-mode frontend workspace with clearly labelled demonstration data, and a hardened Express + TypeScript API foundation. Database persistence (Supabase) and live AI / threat-intelligence integrations (Gemini, Google Safe Browsing, VirusTotal) are reserved for future phases.

---

## Features (Phase 1)

- **Landing Experience (`/`)**
  - Brand identity, security-first visual hierarchy, and hero preview card
  - Multi-vector capability overview, 3-step workflow explanation, and privacy architecture section
- **Security Overview Dashboard (`/dashboard`)**
  - Total scans, threats detected, high-risk scans, and average confidence KPIs (mock data)
  - Interactive Recharts risk distribution donut chart and 7-day scan vs. threat telemetry chart
  - Quick scan launch actions and recent activity feed linked to detailed threat reports
- **Universal Scanner (`/scanner`)**
  - **Message Scanner:** SMS, WhatsApp, Telegram, and DM inspection with character limits and sample presets
  - **URL Scanner:** Full HTTP/HTTPS format validation with optional encounter context
  - **Email Scanner:** Sender email validation, subject line, and body/header screening
  - **Screenshot Scanner:** Drag-and-drop / click upload (PNG, JPG, JPEG, WEBP up to 10 MB), live image preview, and 1-click sample screenshot generator
  - Client-side validation, loading indicators, error state alerts, and live backend Zod validation when API is online
- **Threat Results Inspector (`/results` & `/results/:scanId`)**
  - 0–100 risk score gauge, risk category badge (`Safe`, `Warning`, `High Risk`, `Critical`), threat type, confidence meter, signal indicators, plain-text evidence highlights, narrative explanation, and prioritized protective actions
  - Scenario switcher for exploring demonstration verdicts across severity tiers
- **Scan History (`/history`)**
  - Searchable, filterable inspection archive (`Scan ID`, `Scan Type`, `Risk Score`, `Category`, `Date`, `Status`)
  - Responsive desktop table and mobile card layout
- **Hardened Express + TypeScript Backend Foundation**
  - `GET /api/health` endpoint
  - `POST /api/scans/validate` Zod schema validation endpoint
  - Helmet security headers, configurable CORS, Express rate limiting, and centralized error handling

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
- **Zod** for environment and request payload validation
- **Helmet** for HTTP security headers
- **CORS** for cross-origin access control
- **Express Rate Limit** for API abuse protection
- **dotenv** for environment variable loading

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
│   │   ├── services/        # Typed API client, health service & Phase 1 mock engine
│   │   ├── types/           # TypeScript domain models for scans & telemetry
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
│   │   ├── controllers/     # Route request handlers (health, scan validation)
│   │   ├── middleware/      # Helmet/CORS/rate-limit, Zod validator, error handler
│   │   ├── routes/          # Express route definitions under /api
│   │   ├── services/        # Business logic & Zod scan schemas
│   │   ├── types/           # API response & validation TypeScript contracts
│   │   ├── utils/           # AppError class & asyncHandler wrapper
│   │   ├── app.ts           # Express app assembly
│   │   └── server.ts        # HTTP server & graceful shutdown
│   ├── .env.example
│   ├── package.json
│   └── tsconfig.json
├── .gitignore
└── README.md
```

---

## Installation

### Prerequisites
- **Node.js** 20+ (tested on Node v25.9.0)
- **npm** 10+

### 1. Clone and install dependencies

```bash
# Install backend dependencies
cd backend
npm install

# Install frontend dependencies
cd ../frontend
npm install
```

### 2. Configure environment variables

Copy the example environment files before starting in custom environments:

```bash
# Backend
cp backend/.env.example backend/.env

# Frontend (optional; Vite proxies /api to http://localhost:5000 in dev)
cp frontend/.env.example frontend/.env
```

---

## Environment Configuration

### `backend/.env.example`

```env
PORT=5000
GEMINI_API_KEY=
SAFE_BROWSING_API_KEY=
VIRUSTOTAL_API_KEY=
SUPABASE_URL=
SUPABASE_SERVICE_ROLE_KEY=
```

> **Security Note:** Never expose `GEMINI_API_KEY`, `SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`, or `SUPABASE_SERVICE_ROLE_KEY` in frontend code or `VITE_*` variables. External AI and database integrations are intentionally inactive in Phase 1.

Optional backend variables supported by `backend/src/config/env.ts`:
- `NODE_ENV` (`development` | `test` | `production`, defaults to `development`)
- `CORS_ORIGIN` (comma-separated allowed origins, defaults to `http://localhost:5173`)
- `RATE_LIMIT_WINDOW_MS` (defaults to `900000` ms / 15 minutes)
- `RATE_LIMIT_MAX_REQUESTS` (defaults to `120` requests per window)

### `frontend/.env.example`

```env
VITE_API_BASE_URL=http://localhost:5000
```

---

## Development Commands

Run the backend and frontend in separate terminals:

### Backend (`backend/`)
- `npm run dev` — Start Express server with `tsx watch` hot reload (default `http://localhost:5000`)
- `npm run typecheck` — Run TypeScript type checking (`tsc --noEmit`)
- `npm run build` — Compile TypeScript into `backend/dist/`
- `npm start` — Run compiled production server (`node dist/server.js`)

### Frontend (`frontend/`)
- `npm run dev` — Start Vite dev server (default `http://localhost:5173`)
- `npm run typecheck` — Run TypeScript project checks (`tsc -b --noEmit`)
- `npm run build` — Typecheck and bundle production assets into `frontend/dist/`
- `npm run preview` — Preview production build locally

---

## API Documentation (Phase 1)

Base URL: `http://localhost:5000/api`

### `GET /api/health`
Verifies that the ScamShield AI backend API is reachable and operational.

**Response (`200 OK`):**
```json
{
  "success": true,
  "message": "ScamShield AI API is running"
}
```

### `POST /api/scans/validate`
Validates scan payloads for any of the four supported modes (`message`, `url`, `email`, `screenshot`) using Zod schemas. Does not call external AI/threat APIs in Phase 1.

**Example Request (`message` mode):**
```json
{
  "mode": "message",
  "content": "URGENT: Confirm your account details at http://example.top",
  "channel": "SMS"
}
```

**Response (`200 OK`):**
```json
{
  "success": true,
  "data": {
    "accepted": true,
    "mode": "message",
    "phase": "phase-1-foundation",
    "note": "Payload validated by ScamShield AI API. Live AI and threat intelligence engines activate in future phases.",
    "validatedAt": "2026-12-06T06:55:00.000Z"
  },
  "message": "Scan input validated successfully"
}
```

**Validation Error (`400 Bad Request`):**
```json
{
  "success": false,
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Request validation failed",
    "details": [
      {
        "field": "url",
        "message": "Please enter a valid URL including protocol (https://...)"
      }
    ]
  }
}
```

**Rate Limiting (`429 Too Many Requests`):**
Enforced across `/api/*` via `express-rate-limit`.
