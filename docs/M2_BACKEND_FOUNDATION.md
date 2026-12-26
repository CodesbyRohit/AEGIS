# AEGIS — Milestone M2: Real Backend Foundation

**Branch:** `feat/m2-backend-foundation`  
**Base commit:** `90b49b6` (`main`, Git object format: `sha256`)  
**Scope:** Backend infrastructure, SQLite persistence, safe public GitHub repository ingestion, shared agent/finding/scoring/reporting contracts, and OpenAPI-documented REST endpoints. **No analysis agents are implemented yet (deferred to Milestone M3).**

---

## 1. Phase A — Existing Repository Audit

### Git & Runtime Verification
- **Branch / Commit:** `main` at `90b49b6` (single root commit, 29 files, clean working tree prior to M2)
- **Remote:** `https://github.com/CodesbyRohit/AEGIS.git`
- **Object Format:** `sha256`
- **Frontend Baseline:** `npx tsc --noEmit` and `npm run build` both passed with zero errors/warnings (Next.js `15.5.31`, compilation `6.3s`).
- **Python Runtime:** Python `3.13.17` (`fastapi 0.141.1`, `pydantic 2.13.4`, `pydantic-settings 2.15.0`, `aiosqlite 0.22.1`, `pytest 8.4.2`, `pytest-asyncio 0.24.0`, `httpx 0.28.1`).

### Inventory of Simulated / Mock / Hardcoded Logic in Frontend (Preserved Untouched)
Every mock/simulated element in the M1 prototype was identified and left untouched (no unauthorized UI/UX changes):

| File | Symbol / Line | Simulated Behavior |
| --- | --- | --- |
| `src/lib/demo-data.ts` | `DEMO_REPO_URL`, `DEMO_APP_URL` (L3–4) | Hardcoded `shopflow-ai` demo URLs |
| `src/lib/demo-data.ts` | `BASE_DEMO_FINDINGS` (L61) | 14 hardcoded mock findings (including redacted sample secrets) |
| `src/lib/demo-data.ts` | `BASE_PASSED_CHECKS` (L589) | 23 hardcoded mock passed checks unlocked by run number |
| `src/lib/audit-engine.ts` | `computeTrustScore` (L29) | Hardcoded penalty formula (`-9 / -3.5 / -2`, floored at 8) |
| `src/lib/audit-engine.ts` | `buildLiveUrlChecks` (L54) | Hardcoded simulated HTTPS/CSP/CORS/route probes by `runNumber` |
| `src/lib/audit-engine.ts` | `personalizeFindings` (L96–105) | Returns `BASE_DEMO_FINDINGS` for arbitrary user-submitted URLs |
| `src/lib/audit-engine.ts` | `buildAuditReport` (L140–142, L224) | Artificial re-run improvement (`28 -> 73 -> 94`) & mock pass unlock |
| `src/app/audit/page.tsx` | `useEffect` `setInterval` (L118–127) | Artificial progress bars driven by `Math.random()` |
| `src/app/audit/page.tsx` | `tick` `setInterval` (L184) | Simulated 2.2s redirect countdown |
| `src/components/audit-provider.tsx` | `loadDemoReport` / `localStorage` | Browser-only persistence; no server IDs or backend sync |

### Architectural Weaknesses & Technical Debt Observed in M1
1. No backend separation: demo/mock data, scoring, and URL validation lived entirely in client-side TypeScript.
2. `personalizeFindings` reused demo findings for non-demo URLs (acceptable only for an M1 clickable demo, unsafe for real audits).
3. Client-side `TrustScoreGauge` and `ReportPage` assume scores and passed checks are always non-null numbers — M3 integration must add an explicit unavailable/pending state with Pravara's UX sign-off.
4. No automated frontend unit/component tests or Playwright E2E suite yet (Chrome remote debugging was unavailable locally).
5. `src/lib/demo-data.ts` contains a single large file (776 lines) combining agent metadata, findings, passed checks, and stream tips.

---

## 2. Phase B — Implemented Backend Architecture

```text
backend/
  .env.example
  pyproject.toml
  requirements.txt
  app/
    main.py                # FastAPI factory, lifespan, CORS, exception handlers, OpenAPI
    config.py              # Pydantic Settings + env validation (rejects '*' CORS, shell chars)
    logging_config.py      # Structured JSON logging + secret-pattern redaction
    db/
      database.py          # Async SQLite (aiosqlite), WAL, FK enforcement, schema init
      repositories.py      # ScanRepository, AgentRunRepository, FindingRepository, EventRepository
    ingestion/
      models.py            # IngestionErrorCode, IngestionError, ValidatedRepoUrl, LanguageStat, IngestionResult
      url_validator.py     # Strict public GitHub HTTPS URL validator
      language_detector.py # Extension & filename language detector (never executes files)
      safety.py            # Path traversal, Windows reserved names, symlink & size/file-count enforcement
      git_cloner.py        # Safe subprocess array shallow cloner, pre-checkout ls-tree check, guaranteed cleanup
    agents/
      models.py            # AgentExecutionState (pending/running/completed/partially_completed/failed/skipped)
      base.py              # BaseAgent ABC + UnimplementedM2Agent (returns skipped, 0 checks)
      registry.py          # Canonical 4-agent registry (Security, Functional QA, Code Quality, Dependency)
    findings/
      models.py            # Normalized Finding schema (16 required fields, strict anti-fabrication validators)
    scoring/
      models.py            # TrustScoreResult (available | unavailable)
      service.py           # ScoringEngine (returns unavailable until M3 analyzers execute)
    reporting/
      models.py            # ReportContract (executive + developer layers)
      service.py           # ReportingService (returns unavailable prior to M3)
    orchestration/
      models.py            # ScanStatus, ScanMode ('real'), ScanRecord, ScanEvent
      state_machine.py     # Allowed transition guards for ScanStatus & AgentExecutionState
      orchestrator.py      # Async ScanOrchestrator with concurrency semaphore & task lifecycle
    api/
      schemas.py           # OpenAPI request/response models (extra="forbid" on CreateScanRequest)
      routes.py            # FastAPI routes
  tests/
    conftest.py
    test_url_validator.py
    test_ingestion_safety.py
    test_contracts.py
    test_state_machine.py
    test_api.py
```

### Non-Negotiable Honesty Invariants Enforced
- Real scans always set `mode: "real"` and never touch frontend demo data.
- `findings` for real scans remain `[]` with `analysis_executed: false` until M3 analyzers exist.
- All 4 agents transition explicitly from `pending` → `skipped` with `checks_executed: 0`, `checks_passed: 0`.
- `trust_score.status` is `"unavailable"` with `score: null` and `verdict: null`.
- `GET /api/scans/{scan_id}/report` returns `status: "unavailable"` with `executive_layer: null` and `developer_layer: null`.
- `Finding` requires non-empty `evidence`, `detection_tool`, and `rule_id`; forbids `auto_applied: true`; keeps `owasp_category` and `mitre_attack` optional (`None` when inapplicable).
- Arbitrary deployed URL scanning is explicitly excluded (`CreateScanRequest` uses `extra="forbid"`).

---

## 3. API Contracts (OpenAPI at `/docs` and `/openapi.json`)

| Method & Path | Purpose | Status Codes |
| --- | --- | --- |
| `GET /api/health` | Service, SQLite DB, `git` binary, milestone, registered vs implemented agents | `200` |
| `POST /api/scans` | Validate `{"repo_url": "https://github.com/<owner>/<repo>"}` and queue safe shallow ingestion | `202`, `422` |
| `GET /api/scans/{scan_id}` | Scan status, commit SHA, branch, file/byte stats, languages, cleanup flag, 4 agent states, score status | `200`, `404` |
| `GET /api/scans/{scan_id}/findings` | Normalized evidence-backed findings (supports `?severity=` and `?agent=` filters) | `200`, `404` |
| `GET /api/scans/{scan_id}/events` | Ordered audit event stream (supports `?after_seq=` incremental polling) | `200`, `404` |
| `GET /api/scans/{scan_id}/report` | On-demand report contract (`unavailable` prior to M3 analysis) | `200`, `404` |

---

## 4. Security Hardening & Known Limitations

### Implemented Controls
- Strict `https://github.com/<owner>/<repo>[.git]` validation (blocks `http://`, `ssh://`, `git://`, `file://`, `git@`, embedded credentials, non-`github.com` hosts, non-443 ports, queries, fragments, percent encoding, backslashes, control characters/newlines, traversal).
- Subprocess argument arrays (`shell=False`, `--` separator before URL).
- Scrubbed minimal environment stripping host tokens (`GITHUB_TOKEN`, `OPENAI_API_KEY`, `AWS_*`, `SSH_AUTH_SOCK`), `GIT_TERMINAL_PROMPT=0`, `GCM_INTERACTIVE=never`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=os.devnull`.
- Hooks disabled via isolated empty `core.hooksPath`, `core.symlinks=false`, `core.fsmonitor=false`, `submodule.recurse=false`, `protocol.allow=never` + allowlisted protocol.
- Pre-checkout inspection of `git ls-tree -r -l -z HEAD` rejects symlinks (`120000`), path traversal, Windows reserved names, single-file size overages, file count overages, and total size overages before files touch the working tree; submodule gitlinks (`160000`) are recorded in `skipped_submodules` and never fetched.
- Supports both 40-char SHA-1 and 64-char SHA-256 commit hashes.
- Windows-safe `rmtree` handler removes read-only `.git/objects/pack/*` files in `finally` cleanup.

### Remaining Security Limitations (Important for Team Review)
1. **No OS/container sandbox around `git` or future analyzers:** M2 relies on hardened Git flags, scrubbed env, and timeouts — not containers, seccomp, or network namespaces. Real M3 analyzers must run inside strict isolation.
2. **No GitHub API preflight size check:** A huge public repo begins downloading its shallow pack before `.git` size checks abort it. M3 should add optional preflight metadata/rate-limit handling.
3. **No authentication / rate limiting on `POST /api/scans`:** Acceptable for local hackathon MVP; must be added before any public deployment.
4. **No SSRF proxy/egress allowlist beyond hostname validation:** Relies on `github.com` exact match and Git HTTPS transport; DNS rebinding protection is not implemented in-process.
5. **No private repository support:** Intentionally deferred; only public repos are supported.
6. **Subprocess timeout orphan risk on Windows:** `subprocess.run(..., timeout=...)` kills direct `git.exe`, though deeply nested helper child processes are better handled with Windows Job Objects / POSIX process groups in production.
7. **In-process background tasks:** Tasks run inside FastAPI's event loop (`asyncio.create_task`); server restarts leave previously `queued`/`ingesting` rows orphaned without recovery sweep on startup.

---

## 5. Known Technical Debt
- Add startup recovery sweep marking orphaned `queued`/`ingesting` scans as `failed` after unclean shutdown.
- Add Alembic migrations if the SQLite schema evolves beyond M2 (or swap cleanly to Postgres if deployed multi-user).
- Add GitHub Actions CI running `pytest`, `tsc --noEmit`, and `npm run build` on PRs.
- Keep `backend/.env` local only; commit only `backend/.env.example`.
- Coordinate with Pravara before changing any M1 frontend visuals to surface M2 real-mode scan status & unavailable report states.

---

## 6. Recommended Next Milestone (M3)
1. Implement **real static analysis** starting with the **Security Agent** (e.g., Semgrep + Gitleaks-style secret rules) and **Dependency Agent** (lockfile parsing + OSV advisory API), plus baseline **Code Quality Agent** (AST/complexity/Ruff/ESLint checks).
2. Wire **real-mode API integration** alongside existing **Demo Mode** (with explicit mode toggle approved jointly by Rohit & Pravara).
3. Calibrate the scoring formula and report assembly pipeline ONLY after verified real findings exist.
4. Keep **Functional QA Agent** strictly limited to safe static route/schema checks or explicitly opt-in sandboxed checks.
