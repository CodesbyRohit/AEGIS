# AEGIS — AI Software Assurance Platform

**Trust your vibe code before you deploy it.**

AEGIS is a hackathon MVP web app that audits AI-generated / vibe-coded applications before deployment. One upload screen, four autonomous agents running in parallel, and a clear two-layer report for both founders/managers and developers.

> **Read-only assurance:** AEGIS reviews code and recommends fixes — it never modifies or auto-corrects your repository.

## Features

1. **Landing / Upload Page (`/`)**
   - Required GitHub Repository URL input with validation
   - Optional Deployed App URL input for basic live checks (HTTPS, CSP/HSTS, CORS, exposed routes)
   - **Run AEGIS Audit** button to launch the live parallel scan
   - **Try Demo Audit** button to jump directly into the pre-built vulnerable `ShopFlow AI` e-commerce report

2. **Live Audit Page (`/audit`)**
   - Four specialized agents run automatically side-by-side in parallel:
     - **Security Agent** — OWASP Top 10, hardcoded secrets/API keys, SQLi, XSS, broken auth, weak password hashing, mapped to MITRE ATT&CK techniques
     - **Functional QA Agent** — Core flows, input validation, double-submit handling, API error handling
     - **Code Quality Agent** — Maintainability, monolithic files, duplicated logic, type safety
     - **Dependency Agent** — Outdated/vulnerable packages (`lodash`, `next`) and hallucinated/fake npm packages (slopsquatting)
   - Live streaming findings & suggestions feed with per-agent progress bars (`Scanning` → `Analysing` → `Complete`)

3. **Two-Layer Report Page (`/report/[id]`)**
   - **Layer 1 — Simplified Report (Executive View):** Trust Score radial gauge (`0–100`), verdict (`Production Ready` / `Risky` / `Not Production Ready`), plain-English business risks, and summary cards (`Critical Issues`, `Medium Issues`, `Passed Checks`).
   - **Layer 2 — Developer Report (Engineering View):** Filterable, searchable list of 14 realistic findings with severity, agent, file & line, OWASP category, MITRE ATT&CK ID, evidence snippet, risk explanation, and copyable suggested fix snippet.
   - **Download Report:** Print / Save as PDF (`@media print` styled), Markdown (`.md`), or JSON (`.json`).
   - **Re-run Audit:** Simulates developer verification passes so judges can watch the score jump (`28` → `73` → `94`).

4. **Local History (`/history`)**
   - Every run creates a standalone snapshot stored locally in browser state / `localStorage` — no database or login required.

## Tech Stack

- Next.js 15 (App Router)
- TypeScript
- Tailwind CSS
- shadcn/ui-style components (`cva`, `clsx`, `tailwind-merge`, `lucide-react`)

## Getting Started

```bash
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000) in your browser.

## Hackathon MVP Notes

All audit scans, live URL probes, and re-run score improvements run deterministically in the browser using realistic mock data (`src/lib/demo-data.ts` and `src/lib/audit-engine.ts`) with no backend, database, or external API calls required.
