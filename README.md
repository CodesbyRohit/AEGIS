# AEGIS — AI Software Assurance Platform

**Build with AI. Deploy with confidence.**

AEGIS is a duo-team software assurance platform built for **Aether '27** that audits AI-generated and AI-assisted applications before deployment. It aims to answer three questions with reproducible evidence:

- **WANTED** — Does the application behave according to what its builder actually intended?
- **REAL** — Are its features genuinely implemented and functional, or misleading placeholders?
- **SAFE** — Does the application satisfy supported security checks without confirmed release-blocking weaknesses?

> **Read-only assurance:** AEGIS reviews repositories and recommends fixes — it never automatically modifies or auto-corrects source code.  
> **Honesty boundary:** AEGIS never claims guaranteed security, legal compliance certification, or "world's first" status.

---

## Project Status

- **Current `main` commit:** `9e57700` (object format: `sha256`, history preserved transparently)
- **Active gate:** **`M2.2 HOLD`** — joint architecture & MVP scope agreed **in principle** (`27 Dec 2026`); further product scope expansion **frozen**. Pending Aether '27 written organizer eligibility confirmation, technical acceptance criteria lock, and reproducible scoring validation before M3 begins.
- **Pre-event transparency (Aether '27):** Existing commits on `main` (`90b49b6`, `073ad0e`, `9e57700`) are disclosed transparently and preserved with unaltered timestamps.

### Implemented Today (`main` @ `9e57700`)

| Area | Status | Details |
| --- | --- | --- |
| **Frontend prototype (`src/`)** | M1 Demo / Mock | Next.js 15 App Router, React 19, TypeScript, Tailwind CSS v3.4 (`/`, `/audit`, `/history`, `/report/[id]`). All scans, progress bars, live URL checks, and re-run score jumps use local mock data (`src/lib/demo-data.ts`, `src/lib/audit-engine.ts`) — **not yet wired to the backend**. |
| **Backend foundation (`backend/`)** | M2 / M2.1 Merged ([PR #1](https://github.com/CodesbyRohit/AEGIS/pull/1)) | FastAPI async backend, `aiosqlite` persistence, hardened public GitHub HTTPS ingestion (`sha256` & `sha1`), isolated read-only `WorkspaceManager`, rate limiting, bounded queues, cancellation, crash recovery, structured JSON logging with secret redaction, and GitHub Actions CI. See [M2_BACKEND_FOUNDATION.md](docs/M2_BACKEND_FOUNDATION.md) & [M2_1_REVIEW_AND_HARDENING.md](docs/M2_1_REVIEW_AND_HARDENING.md). |
| **Security Agent (`backend/app/security/`)** | M3-A Merged ([PR #2](https://github.com/CodesbyRohit/AEGIS/pull/2)) | Evidence-driven static analyzer runner integrating pinned **Bandit `1.9.4`**, **Gitleaks `8.30.1`**, and **Semgrep `1.190.0`** with secret redaction, deterministic deduplication, and synthetic local benchmark fixtures. See [M3_A_SECURITY_AGENT.md](docs/M3_A_SECURITY_AGENT.md). |
| **Functional QA, Dependency, Verifier, Runtime Sandbox, Intent Flow, Scoring & Live UI** | Planned (`M3–M14`, held at `M2.2`) | Not implemented yet. Backend scoring and report endpoints honestly return `unavailable` / `pending_analysis` when checks have not executed. |

### Agreed V2 Target Architecture *(Architecture In Principle — Held Until M3 Authorization)*

- **Four-agent model** (`Code Quality` retired as a standalone agent; replaced by `Verifier`):
  1. **Security Agent** — Static rules (frozen 28-check catalog, `OWASP Top 10:2025`, `API Security 2023`, `ASVS 5.0`, `CWE`, justified `MITRE ATT&CK` / `ATLAS`) + controlled dynamic checks (no self-promotion above `Signal`).
  2. **Functional QA Agent** — Builder intent tests + 4 authenticity tests (`R-01..R-04`: hardcoded response, persistence, fake integration, failure honesty) with mandatory control tests.
  3. **Dependency Intelligence Agent** — Lockfile parsing, OSV vulnerability advisories, and npm registry existence/metadata checks.
  4. **Verifier Agent** — Independent skeptic (blind to Agent 1's confidence) requiring **positive evidence** to promote findings across `Signal` → `Traced` → `Proven` (failure to disprove is not sufficient).
- **Seven agent execution states (UI & planned backend contract):** `Waiting`, `Running`, `Completed`, `Partially completed`, `Failed`, `Skipped`, `Cancelled` — independent of finding evidence levels; incomplete agents report specific reason, completed coverage, unverified coverage, and recommended next action.
- **Audit depths & verdicts:** `Full` / `Database only` / `Code only` (only `Full` can yield `Ready`). Verdicts: `Blocked` / `Needs review` / `Ready` (with `Blocked` precedence when qualifying evidence exists, and `score: null` when no analysis ran).
- **Approved DPDP v1 readiness scope (6 checks, independent of Trust Score):** `PD-01` (personal data inventory), `PD-02` (privacy notice), `PD-03` (consent management), `PD-06` (personal data protection), `PD-09` (third-party data sharing), `PD-11` (data deletion) — **technical privacy-readiness indicators only, never legal advice or compliance certification** (core fiduciary Rules under the DPDP Rules, 2025 take effect May 13, 2027).

---

## Team Ownership & Responsibilities

AEGIS is built by a **two-person team** with clearly separated ownership and shared decision gates.

### Rohit Srivastava — Full-Stack Web Developer & QA Developer Lead

Owns technical architecture, implementation, infrastructure, security tooling, testing, and technical delivery:

- Technical architecture, backend contracts, SQLite schema/migrations, and API design (`FastAPI` + `Pydantic`).
- Safe repository ingestion, workspace lifecycle, process isolation, and sandbox/runtime infrastructure (WSL2 / Docker / disposable Postgres or minimal Supabase stack).
- Security Agent implementation & static/dynamic analyzer integration (`Semgrep`, `Gitleaks` incl. `sb_secret_`, optional `Bandit`, Supabase RLS `Reference B` SQL checks, framework mappings).
- Functional QA automation (`R-01..R-04` authenticity tests, control tests, loopback service recorder).
- Dependency Intelligence Agent (lockfile/manifest parsing, OSV advisory integration, npm registry metadata verification).
- Verifier Agent (blind input DTO, positive-evidence promotion, deterministic deduplication).
- Application Understanding pipeline & Intent Clarification backend integration (prompt-injection-resistant structured outputs, secret redaction before any AI call).
- Deterministic `scoring_v1` engine, release verdict logic, and reproducible property-based test suite.
- Frontend-to-backend integration (`Next.js`, live event stream, real incomplete/unavailable states — implementing Pravara's approved designs).
- Automated testing, benchmark scripts & ground-truth metrics, CI/CD (`.github/workflows/ci.yml`, `sha256` compatibility), deployment, and live technical demo.

### Pravara Jain — Ideation & Design Lead

Owns product direction, UX/UI design, plain-English reporting, foundational research, and storytelling *(no heavy coding or advanced penetration testing assigned)*:

- Product ideation, user research, positioning, and **Wanted / Real / Safe** narrative.
- User journeys and UI/UX designs across the 8 V2 screens (Connect, Understand/Map, Ask/Clarify, Live Audit with 7 agent states, Summary, Simplified Report, Developer Report, History).
- Dashboard & dual-layer report design (keeping non-technical views clear, minimal, and free of jargon).
- Designing 3–6 crisp, jargon-free **Intent Clarification** question templates and answer controls.
- Beginner-level cybersecurity research: OWASP Top 10:2025, OWASP API Top 10:2023, ASVS 5.0, justified MITRE ATT&CK / ATLAS context, and security checklists.
- Plain-English business-risk explanations, remediation framing, and **DPDP Act, 2023 / Rules, 2025** readiness disclaimers for the 6 approved v1 checks (`PD-01`, `PD-02`, `PD-03`, `PD-06`, `PD-09`, `PD-11`).
- Expected user-acceptance test scenarios (normal vs flawed flows for the Student Marketplace benchmark app).
- Competitor research, pitch deck, storytelling, and user-acceptance testing (UAT).

### Joint Tasks (Rohit + Pravara Working Together)

Decisions and deliverables requiring **both** team members:

- Submitting the Aether '27 pre-event development disclosure and archiving written organizer eligibility confirmation.
- Co-approving the overall V2 architecture, `Code Quality` → `Verifier` transition, frozen 28-check catalog, P0/P1/P2 vertical-slice MVP boundary, and 6 approved DPDP v1 checks.
- Co-approving `scoring_v1` weights, release-blocker precedence rules, `Blocked` / `Needs review` / `Ready` wording, and plain-English score-jump explanations.
- Confirming the 7-state agent UX contract (`Waiting`, `Running`, `Completed`, `Partially completed`, `Failed`, `Skipped`, `Cancelled`) and incomplete-agent messages.
- Defining ground-truth planted defects and harmless lookalikes for the controlled benchmark app **before** running AEGIS on it.
- Reviewing primary-source legal/standard references and ensuring **no unverified experimental claims** appear in docs, UI, or pitch.
- Jointly conducting final UAT walkthroughs, approving PRs/releases, recording the backup demo, and rehearsing the final pitch.

---

## Milestone-by-Milestone Responsibility Matrix

| Milestone | Scope | Rohit (Lead) | Pravara (Lead) | Joint |
| --- | --- | --- | --- | --- |
| **M2.2** *(current — HOLD)* | Architecture alignment, reconciliation, eligibility & scope freeze | Backend contract deltas, technical feasibility, host/sandbox prep checks | V2 prototype screens, 6 DPDP v1 check selection, 7-state UX contract | Eligibility disclosure, sign-off on architecture, scope & gates |
| **M3** | Runtime feasibility spike (1 Next.js + disposable DB container + auth check) | Container setup, synthetic seed, `T-02`/`T-04` proof, cleanup & RAM bounds | Review plain-English evidence output from the spike | Go/no-go gate before expanding runtime features |
| **M4** | Security Agent (P0 checks, `OWASP 2025`, `sb_secret_`, RLS checks) | Static + dynamic check implementation & tests | Review plain-English risk wording & check descriptions | Verify mappings & zero fabricated claims |
| **M5** | Functional QA Agent (`R-01..R-04` + control tests) | Loopback recorder, restart persistence & fault-injection runner | Author plain-English fake-vs-real scenarios & non-fake exclusions | Agree expected vs observed pass/fail outcomes |
| **M6** | Dependency Intelligence Agent (`DP-01..03`) | Lockfile parser, OSV & npm registry metadata checks | Review jargon-free package risk labels | Confirm unfamiliar ≠ malicious wording |
| **M7** | Verifier Agent (`Signal` / `Traced` / `Proven`) | Blind DTO, positive-evidence promotion, dedup | Review how evidence badges read in UI | Confirm strict promotion rules |
| **M8** | Multi-agent streaming orchestration & 7 states | Parallel execution, cancellation, partial-completion metadata | Validate live dashboard readability & state copy | Verify incomplete states block `Ready` |
| **M9** | App Understanding & Intent Clarification | Profiling pipeline, safe structured AI integration, requirement store | Finalize 3–6 simple clarification question templates | Verify AI never invents findings or answers |
| **M10** | Deterministic `scoring_v1` & Dual-Layer Report | Scoring code, property-based tests, report export | Simplified & Developer report layout, DPDP disclaimer copy | Co-approve formula, rounding, and thresholds |
| **M11** | Frontend integration | Wire Next.js UI to FastAPI real-mode endpoints (demo kept separate) | Design review & visual QA of every implemented screen | Approve removal of mock data from real mode |
| **M12** | Benchmarking & adversarial QA | Run 12+12+12 benchmark, measure real precision/recall/F1 & latency | Execute non-technical UAT & log UX friction | Review misses honestly; define ground truth first |
| **M13** | Deployment & final validation | Resolve launch blockers (auth/`T-19`, advisories, resource controls), deploy | Final copy, disclaimer & accessibility check | Final release sign-off |
| **M14** | Pitch & demonstration | Live technical demo & reproducible backup recording | Pitch narrative, slides & storytelling | Joint presentation rehearsal & Q&A prep |

---

## Tech Stack (Current Repo)

- **Frontend (`src/`):** Next.js 15 (App Router), React 19, TypeScript, Tailwind CSS v3.4, shadcn/ui-style components (`cva`, `clsx`, `tailwind-merge`, `lucide-react`)
- **Backend (`backend/`):** Python 3.13, FastAPI, Pydantic v2, `aiosqlite`, `pytest` + `pytest-cov`, `ruff`
- **Static security scanners (M3-A, gitignored local tooling / CI):** Bandit `1.9.4`, Gitleaks `8.30.1`, Semgrep `1.190.0`
- **CI/CD:** GitHub Actions (`.github/workflows/ci.yml`, native `sha256` checkout, minimum `contents: read` permissions, zero secrets)

---

## Getting Started (Current Prototype & Backend)

### Frontend (M1 Demo / Mock Prototype)

```bash
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000) in your browser. All M1 frontend scans currently run in the browser using mock data (`src/lib/demo-data.ts` and `src/lib/audit-engine.ts`).

### Backend (M2 / M2.1 / M3-A FastAPI Service)

```bash
cd backend
python -m pip install -r requirements.txt
uvicorn app.main:app --reload
```

Interactive OpenAPI documentation is available at `http://localhost:8000/docs`. Real repository scans return `unavailable` / `pending_analysis` for unimplemented agents — never mock findings.
