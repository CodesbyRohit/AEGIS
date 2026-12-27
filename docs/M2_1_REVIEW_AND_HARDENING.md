# AEGIS — Milestone M2.1: Independent Engineering Review & Backend Hardening

**Repository:** `https://github.com/CodesbyRohit/AEGIS` (Git object format: `sha256`)  
**Branch:** `feat/m2-backend-foundation`  
**Pull Request:** https://github.com/CodesbyRohit/AEGIS/pull/1  
**Review Scope:** Strict pre-merge engineering, AppSec, DevSecOps, and QA review of M2 commits (`b9e03b5`..`e5191fd`). **Frontend visuals (`src/`) untouched. Zero M3 agents implemented.**

---

## 1. Independent Source-Code Audit & Findings

All 43 files introduced/modified in PR #1 were inspected line-by-line. Twelve concrete defects were identified (none fabricated):

| ID | Severity | Location | Finding / Evidence | Status in M2.1 |
| --- | --- | --- | --- | --- |
| F-01 | **High** | `backend/app/ingestion/git_cloner.py:130-154, 305` | `subprocess.run(..., stdout=PIPE, timeout=...)` only killed direct `git.exe`, not child helpers (`git-remote-https.exe`); no stdout/stderr RAM cap; no during-clone disk growth abort before pack download completed. | **Fixed** via `process_runner.py` (process group / `taskkill /T /F`, bounded stream readers, live disk watchdog). |
| F-02 | **High** | `backend/app/ingestion/git_cloner.py:61, 276-290, 314, 336` | Missing `http.followRedirects=false`, proxy clearing, LFS/filter disabling, `diff.external=`, `core.attributesFile`, `core.protectNTFS/HFS`, `core.sshCommand=false`, and `http.sslVerify=true`. Bogus env var `GIT_HOOKS_PATH` (ignored by Git). Secondary commands (`rev-parse`, `symbolic-ref`) omitted `-c core.hooksPath` & `-c core.fsmonitor=false`. | **Fixed** via centralized `build_hardened_git_config_args()` applied to every Git call + stripped proxy/SSH/config env vars. |
| F-03 | **High** | `backend/app/orchestration/orchestrator.py:48-87` | `asyncio.Semaphore` bounded active runs only — `POST /api/scans` allowed unbounded queued scans & tasks, with zero per-client rate limiting. | **Fixed** with `max_pending_scans` capacity guard (`429 QUEUE_CAPACITY_EXCEEDED`) + `SlidingWindowRateLimiter` (`429 RATE_LIMIT_EXCEEDED`, `Retry-After`). |
| F-04 | **High** | `backend/app/main.py:39-84`, `orchestrator.py` | No startup recovery for orphaned `queued`/`ingesting`/`analyzing` scans or stale temp directories left after unclean shutdown. | **Fixed** via `recover_orphaned_scans()` + `WorkspaceManager.sweep_orphaned_workspaces()` on FastAPI lifespan startup. |
| F-05 | **High** | `backend/app/ingestion/git_cloner.py:385-419` | Clone directory was deleted immediately inside `GitCloner` with no reusable, lease-protected, read-only workspace lifecycle for future parallel M3 analyzers. | **Fixed** via `backend/app/workspace/manager.py` (`WorkspaceManager`, `ScanWorkspace`, concurrent `read_only_lease()`, read-only freeze, barrier-safe cleanup). |
| F-06 | **Medium** | `backend/app/orchestration/orchestrator.py:109, 137-237` | `asyncio.CancelledError` (`BaseException` in Python 3.13) bypassed `except Exception`, leaving scans stuck in `ingesting`; `_skip_all_agents` assumed `PENDING` instead of reading persisted state; no cancel endpoint. | **Fixed** with explicit `cancelled` state, `POST /api/scans/{scan_id}/cancel`, `cancel_event` process-tree termination, and state-aware `_skip_non_terminal_agents()`. |
| F-07 | **Medium** | `backend/app/ingestion/safety.py:21-72` | No case-insensitive / Unicode-NFC filename collision checks (`Auth.py` vs `auth.py`); missed nested `.git` segments, trailing dots/spaces, NTFS ADS (`:`), and Windows reparse points/junctions. | **Fixed** in `safety.py` + pre-checkout check in `git_cloner.py`. |
| F-08 | **Medium** | `backend/app/main.py:114-121`, `api/routes.py`, `logging_config.py` | FastAPI `RequestValidationError` returned default `detail` shape instead of uniform `{error_code, message}`; no global 500 handler; `scan_id` lacked regex validation; `redact_secrets` missed Bearer tokens, `AIza`, `xox*`, key-value passwords, PEM private keys, and host paths. | **Fixed** with uniform error handlers, `_SCAN_ID_PATTERN`, expanded redaction, and `sanitize_external_message()`. |
| F-09 | **Medium** | `backend/app/db/database.py:137-146`, `repositories.py:42-60` | `executescript()` commits implicitly (should re-assert `PRAGMA foreign_keys = ON` afterwards and configure WAL/busy_timeout explicitly); `ScanRepository.create()` queried outside `_write_lock`; missing `list_by_statuses()` & `set_cleanup_succeeded()`. | **Fixed** in `database.py` and `repositories.py`. |
| F-10 | **Low** | `backend/app/ingestion/url_validator.py` | Accepted consecutive slashes (`//`), trailing dot host (`github.com.`), and double `.git.git` suffix. | **Fixed** with stricter canonical checks and tests. |
| F-11 | **Low** | `backend/pyproject.toml`, `requirements.txt`, missing CI | Unbounded dependency ranges, no Ruff config, no coverage measurement, no `.github/workflows/` CI/CD pipeline. | **Fixed** (bounded ranges, Ruff config, `pytest-cov`, `.github/workflows/ci.yml`). |
| F-12 | **Low** | Product boundary / dependency audit | M1 frontend (`src/`) remains 100% mock/local-only — **release blocker for public real-audit launch**. Dependency scans also surfaced dev-only `pytest 8.4.2` (`PYSEC-2026-1845`) and Next.js-bundled transitive `postcss <= 8.5.22` (see Section 5). | **Documented transparently**; no unapproved frontend edits or breaking upgrades made. |

---

## 2. Workspace Lifecycle Architecture (Phase 3)

Implemented in `backend/app/workspace/manager.py`:
- Allocates isolated `<base>/aegis_ws_<scan_id>_<nonce>` (`0700` POSIX mode) validated against `^[A-Za-z0-9_-]{4,64}$`.
- Writes sibling `.aegis_workspace.json` marker outside `repo/` so startup orphan sweep only removes AEGIS-owned stale workspaces.
- Freezes checked-out working-tree files read-only (`freeze_read_only()`, best-effort on Windows) before future M3 agents inspect them.
- `async with workspace.read_only_lease():` supports concurrent parallel analyzers while blocking premature `cleanup()` (`RuntimeError` if active leases > 0).
- `cleanup()` restores owner write bits (including read-only `.git/objects/pack/*`) and deletes the workspace on completion, failure, cancellation, and timeout.
- Persists commit SHA, ingestion stats, and findings (in M3) *before* invoking `cleanup()`.

---

## 3. Remaining Security Limitations
1. **No OS/container sandbox around `git` or future analyzers** — relies on hardened Git config, scrubbed env, resource watchdogs, and tree-kill timeouts, not containers/seccomp/network namespaces. Required before executing untrusted M3 tools on multi-tenant infra.
2. **No authentication / authorization on API routes** — acceptable for local hackathon MVP; mandatory before public hosting.
3. **In-process rate limiter & queue state** — resets on restart and applies per process (single-worker MVP only; multi-worker deployment requires Redis/shared store).
4. **No GitHub API preflight size check or DNS pinning** — oversized public repos begin downloading pack bytes before the live disk watchdog aborts them; no in-process IP pinning against DNS rebinding.
5. **Windows read-only ACLs are best-effort** — `os.chmod` toggles the read-only attribute rather than full NTFS DACL isolation between OS users.
6. **Public repositories only** — no private-repo authentication or OAuth flow.

---

## 4. Honest Product Boundaries & Release Blocker
Verified invariants on real scans:
- `findings` is strictly `[]` with `analysis_executed: false` (zero mock findings).
- All 4 agents report `state: "skipped"`, `implemented: false`, `checks_executed: 0`, `checks_passed: 0`.
- `trust_score` is `{"status": "unavailable", "score": null, "verdict": null}`.
- `GET /api/scans/{scan_id}/report` returns `{"status": "unavailable", "executive_layer": null, "developer_layer": null}`.
- **Release Blocker for Public Real-Audit Launch:** The existing M1 frontend (`src/lib/demo-data.ts`, `src/lib/audit-engine.ts`, `src/app/audit/page.tsx`) is **mock-only**. It must remain clearly framed as Demo Mode until M3 wires real backend endpoints with Pravara's UX approval for `unavailable` / `skipped` / `cancelled` states.

---

## 5. Dependency & Secret Audit Results
- **`ruff check app tests`:** `All checks passed!`
- **`pip-audit -r backend/requirements.txt`:**
  - **0 runtime dependency vulnerabilities** (`fastapi`, `uvicorn`, `pydantic`, `pydantic-settings`, `aiosqlite`, `httpx`).
  - **1 dev-only finding:** `pytest 8.4.2` — `PYSEC-2026-1845` (fixed in `pytest 9.0.3`; coordinate upgrade with compatible `pytest-asyncio`).
- **`npm audit --audit-level=low`:**
  - **2 vulnerabilities (1 moderate, 1 high):** transitive `postcss <= 8.5.22` bundled inside `next@15.5.31` (`GHSA-qx2v-qp2m-jg93`, `GHSA-6g55-p6wh-862q`, `GHSA-fxqj-rqcc-2cmp`, `GHSA-r28c-9q8g-f849`). Fix requires breaking upgrade to `next@16.5.3` — **not auto-applied** in M2.1 to preserve frontend stability; schedule before public production launch.
- **GitHub Actions CI (`.github/workflows/ci.yml`):** Configured with `permissions: contents: read`, zero secrets, SHA-256 compatible `actions/checkout@v4` (`fetch-depth: 1`, `persist-credentials: false`), backend lint + pytest/coverage + JUnit artifact, frontend `npm ci` + `tsc` + `build`, `pip-audit`/`npm audit` reports, and regex secret scanning. Note: live GitHub Actions execution status will appear once pushed to PR #1; SHA-256 Git object format compatibility is explicitly checked in the workflow (`git rev-parse --show-object-format`).
