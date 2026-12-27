# AEGIS — Milestone M3-A: Real Evidence-Driven Security Agent

**Repository:** `https://github.com/CodesbyRohit/AEGIS` (Git object format: `sha256`)  
**Base commit:** `073ad0e` (`main`, squash-merged PR #1 — M2/M2.1 backend foundation)  
**Branch:** `feat/m3-a-security-agent`  
**Scope:** Real static Security Agent (Bandit, Gitleaks, Semgrep), reusable analyzer execution layer, versioned CWE/OWASP/MITRE mapping registry, deterministic overlap deduplication, controlled benchmark suite, and orchestrator integration. **Remaining 3 agents (Functional QA, Code Quality, Dependency) remain honestly unimplemented (`skipped`). Frontend (`src/`) untouched.**

---

## 1. Analyzer Versions, Sources, Compatibility & Licensing

| Tool | Pinned Version | Source | Checksum / Integrity | License | Windows Dev | Linux CI |
| --- | --- | --- | --- | --- | --- | --- |
| **Bandit** | `1.9.4` | PyPI (`bandit==1.9.4`) | PyPI wheel hash | Apache-2.0 | Native (`backend/.tools/bandit-venv`) | Native (`ubuntu-latest`) |
| **Gitleaks** | `8.30.1` | GitHub Releases (`gitleaks/gitleaks`) | SHA-256 verified against `gitleaks_8.30.1_checksums.txt` (`win_x64`: `d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e`) | MIT | Native (`backend/.tools/gitleaks`) | Native (`ubuntu-latest`, SHA-256 verified in CI) |
| **Semgrep** | `1.190.0` | PyPI (`semgrep==1.190.0`) | Official `win_amd64` + `manylinux` wheels | LGPL-2.1-or-later | Native (`backend/.tools/semgrep-venv`; short IPC temp dir workaround for OCaml `AF_UNIX` 108-byte path limit) | Native (`ubuntu-latest`) |

**Environment Isolation Evaluation:**
- **Docker:** Not installed on this Windows host.
- **WSL2:** `Ubuntu` registered as WSL2 default, but disk `D:\WSL\Ubuntu\ext4.vhdx` is missing (`ERROR_PATH_NOT_FOUND`).
- **Fail-Closed Policy:** `AEGIS_SECURITY_ISOLATION_MODE` defaults to `restricted_fixtures_only` (`AEGIS_ALLOW_UNISOLATED_LOCAL_FIXTURES=false`). On hosts without OS/container sandboxing, the Security Agent refuses unrestricted host execution on untrusted external repositories and transitions cleanly to `skipped` with an explicit warning.

---

## 2. Architecture & Security Controls

```text
backend/app/
  analyzers/
    models.py         # IsolationMode, AnalyzerAvailability, AnalyzerInvocation, AnalyzerExecutionRecord
    runner.py         # Hardened arg-array subprocess runner, scrubbed env, bounded stdout/stderr, tree-kill, temp output dir, Windows short-IPC handling
  security/
    rules/
      aegis-bandit.yml         # Trusted Bandit config (`-c`) preventing repo `.bandit`/`pyproject.toml` overrides
      aegis-gitleaks.toml      # Trusted Gitleaks rules (`--no-banner --redact=100 --exit-code 42`)
      aegis-semgrep-rules.yml  # 20 trusted local rules (Python, JS, TS; zero remote rule downloads)
      mappings.json            # Versioned CWE / OWASP Top 10 (2021) / optional MITRE ATT&CK registry
    redaction.py      # Strips raw secrets, PEM blocks, DB URI passwords, tokens before storage/logging/API
    verification.py   # Confirms reported files & line ranges exist inside the workspace (no invented lines)
    mappings.py       # Leaves unmapped CWEs/MITRE as null (never forces invalid mappings)
    deduplication.py  # Deterministic overlap merging + CWE family equivalence + SHA-256 fingerprints + tool provenance
    parsers.py        # Strict JSON parsers; rejects malformed JSON; strips host paths from Semgrep rule IDs
    adapters.py       # Pinned BanditAdapter, GitleaksAdapter, SemgrepAdapter
    agent.py          # Real SecurityAgent(BaseAgent) with explicit language matrix & partial completion
```

### Key Defects Caught & Fixed During M3-A Bring-Up
1. **Circular import** (`app.config` → `app.analyzers.runner` → `app.ingestion.git_cloner` → `app.config.Settings`) — fixed with `TYPE_CHECKING`.
2. **Gitleaks exit-code ambiguity:** `exit 1` is used for both leaks and fatal config errors. Fixed with `--exit-code 42` so fatal errors always fail loudly.
3. **Semgrep Windows `AF_UNIX` socketpath overflow:** `semgrep-core`'s OCaml `socketpair()` exceeded Windows' 108-byte path limit under nested temp dirs. Fixed in `runner.py` with a cleaned-up short IPC temp dir on Windows.
4. **Semgrep rule ID host-path leakage:** Semgrep prefixed local config paths (`C.Users.<user>...aegis.python...`) onto `check_id`. Fixed with `_normalize_semgrep_rule_id()`.
5. **Additive SQLite migration index ordering:** Created `idx_findings_fingerprint` after `ALTER TABLE` instead of before, and ensured `aiosqlite` connection closes on connect failure.

---

## 3. Supported vs Unsupported Languages
- **Static code rules:** Python (`Bandit` + `Semgrep`), JavaScript & TypeScript (`Semgrep`).
- **Secret pattern scanning:** Text/source/config files (`Gitleaks`).
- **Unsupported languages (reported honestly):** All other languages (e.g., Go, Rust, Java, C/C++, PHP, Ruby) are recorded in `unsupported_languages` with explicit coverage warnings.

---

## 4. Controlled Benchmark Results (Fixture-Level Only)

> **Important Distinction:** These numbers measure detection against AEGIS's **controlled benchmark fixtures** (21 independently authored ground-truth vulnerabilities, 2 clean files, 1 unsupported Go file, runtime-generated synthetic secrets). They do **not** represent general real-world recall or comprehensive vulnerability coverage.

| Metric | Measured Value |
| --- | --- |
| Analyzers completed | `3 / 3` (`semgrep 1.190.0`, `gitleaks 8.30.1`, `bandit 1.9.4`) |
| Analyzer failure rate | **`0.0%`** (`0 / 3`) |
| Raw findings → Deduplicated | `36` → **`26`** |
| Ground truth vulnerabilities | `21` |
| True Positives (TP) | **`21`** |
| False Negatives (FN) | **`0`** |
| False Positives / Unmatched notices (FP) | **`5`** (`bandit` `B404` ×2, `B403`, `B603` on `clean_app.py`, `B104` on `0.0.0.0`) |
| Precision | **`0.8077`** (80.77%) |
| Recall | **`1.0000`** (100.00%) |
| F1 Score | **`0.8936`** (89.36%) |
| Clean TypeScript fixture FPs | **`0`** |
| Raw secrets leaked | **`0`** |
| Unsupported languages reported | `["Go"]` |
| Total benchmark wall time | `17,502.8 ms` (`semgrep`: `8,007 ms`, `gitleaks`: `929 ms`, `bandit`: `848 ms`) |

*Synthetic secrets are generated dynamically at runtime inside a temporary copy of the fixtures so no secret-shaped literals are ever committed to Git.*

---

## 5. Remaining Security Limitations & Release Boundaries
1. **No OS/container sandbox yet** — untrusted public repo scanning remains gated behind `security_isolation_mode` until containerized Linux execution (Docker/gVisor/Firecracker) is deployed.
2. **Bandit informational noise:** Rules `B403`/`B404` (module imports) and `B603` (safe `subprocess.run` list call) contribute to unmatched low-severity observations (tagged `informational` for `B101`/`B403`/`B404`).
3. **Rule-set breadth:** Static custom Semgrep rules are intentionally focused on the 14 M3-A priority classes — not taint/inter-procedural analysis or comprehensive SAST coverage.
4. **No trust score, production readiness verdict, or report assembly yet** — `trust_score` stays `unavailable` (`score: null`), `report_status` transitions to `pending_analysis` when real checks execute (no executive report generated yet), and `scan.status` is `partially_completed` because 3 of 4 agents remain unimplemented.
5. **Existing dependency advisories (unchanged, no unapproved breaking upgrades):** dev-only `pytest 8.4.2` (`PYSEC-2026-1845`) and Next.js-bundled transitive `postcss <= 8.5.22`.
6. **Frontend M1 prototype (`src/`) remains mock-only** and must not be represented as live scan output until wired with Pravara's UX approval in a later milestone.
