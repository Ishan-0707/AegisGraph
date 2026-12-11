# AegisGraph Implementation Log

This log records phase completions, architectural decisions, database migrations, and verified test results across the AegisGraph build.

---

## Phase 1: Project Foundation & Design System (Completed — 2026-12-11)

- **Scope Delivered:**
  - Monorepo scaffold (`frontend/`, `backend/`, `docs/`, `infrastructure/`, `tests/`, `.github/workflows/ci.yml`), `docker-compose.yml`, `.env.example`, `.gitignore`.
  - Docker Compose services: PostgreSQL 16 (`pgvector/pgvector:pg16` on host port `5434` to avoid existing host Postgres services on `5432`/`5433`), Redis 7 (`redis:7-alpine`), and Python 3.12 FastAPI backend (`8000`).
  - Backend core (`config.py`, `database.py`, `redis_client.py`, `logging.py`, `exceptions.py`) with live `GET /health`, `GET /api/v1/health`, and `GET /api/v1/system/info` probes.
  - Alembic revision `0001_initial_foundation` enabling `pgvector` and creating `system_metadata`.
  - Dark-mode-only React + Vite + TypeScript + Tailwind + Recharts enterprise shell (`AppShell`, `Sidebar`, `TopBar`, `Breadcrumbs`, `PageHeader`, `MetricCard`, `SurfaceCard`, `StatusBadge`, `DataTable`, `NotificationDrawer`, `ErrorBoundary`, `LoadingState`/`ErrorState`/`EmptyState`, Foundation Preview & System Health views).
- **Commits (`main`):** `b750080`, `75a675c`, `e8256e6`, `a61f5e2`, `eb84243`.

---

## Phase 2: Authentication, Workspaces & Asset Management (Completed — 2026-12-11)

- **Scope Delivered:**
  - **Authentication & Token Lifecycle (`app/modules/auth/`):**
    - Argon2id password hashing (`argon2-cffi`) with password policy enforcement (`>= 10` chars, mixed case, digit/symbol).
    - Short-lived HS256 JWT access tokens (`15m` default, held in React memory only) paired with `HttpOnly`, `SameSite=Lax`, path-scoped (`/api/v1/auth`) refresh cookies (`7d` default).
    - Server-side refresh token rotation and reuse detection (`refresh_tokens` table storing SHA-256 hashes); logout revokes active session tokens and clears the cookie.
    - Registration auto-provisions an initial default workspace (`Owner` role) and supports switching default workspace via `PATCH /api/v1/auth/me/default-workspace`.
  - **Workspaces & RBAC (`app/modules/workspaces/`, `app/modules/auth/rbac.py`):**
    - Multi-workspace CRUD, archival (`is_archived`), permanent deletion safeguard (must archive first; cannot archive sole active workspace), and member role management (`owner`, `admin`, `analyst`, `viewer`).
    - Centralized `Permission` matrix enforced via `require_permission(...)`; non-members receive `404` (preventing tenant ID enumeration); last-owner demotion/removal blocked (`409`).
  - **Asset Inventory (`app/modules/assets/`):**
    - Manual cybersecurity asset registration across 8 categories (`server`, `workstation`, `cloud_resource`, `application`, `database`, `network_device`, `repository`, `other`), 6 environments, 4 criticalities, IPv4/IPv6 validation, normalized tags, search, filtering, pagination, workspace summary counts, and partial unique indexes preventing duplicate active names/hostnames per workspace.
  - **Security Audit Logging (`app/modules/audit/`):**
    - Immutable `audit_logs` capturing actor, workspace, action, resource, outcome, `request_id`, client IP, and recursively sanitized metadata (`[REDACTED]` for secret/token/password keys). Restricted to `Owner` and `Admin`.
  - **Frontend Screens (`frontend/src/features/`):**
    - `/login`, `/register`, `ProtectedRoute` with transparent refresh-cookie session hydration on page reload, `TopBar` workspace switcher & sign-out, `/workspaces`, `/workspaces/settings`, `/workspaces/members`, `/assets`, `/assets/:assetId`, `/audit-logs`, and updated `/` overview.
- **Database Migration:** `0002_auth_workspaces_assets` (`users`, `refresh_tokens`, `workspaces`, `workspace_memberships`, `assets`, `audit_logs`).
- **Verification Results (2026-12-11):**
  - Backend `ruff check app tests`: passed (`0` errors).
  - Backend `pytest -v` (`RUN_INFRA_TESTS=1`): **27 passed in 3.95s** (config, security/Argon2/JWT unit, RBAC/sanitizer unit, health/system-info, live Postgres/pgvector/Redis + Alembic `upgrade -> downgrade -> upgrade`, and Phase 2 auth/RBAC/tenant-isolation/asset/audit integration tests).
  - Frontend `npm run typecheck`, `npm run lint`, `npm test` (**13 passed across 4 test files**), and `npm run build`: all passed.
  - Root infra tests (`tests/infra/test_compose_foundation.py`): **2 passed**.
- **Pending Verification Note:** Integrated-browser automated check could not connect to Chrome DevTools (`DevToolsActivePort` port `9222` inactive); recorded as pending browser verification without modifying auth controls.

---

## Phase 3: Security Ingestion & Assessment Engine (Completed — 2026-12-11)

- **Scope Delivered:**
  - **Worker Infrastructure (`backend/Dockerfile.worker`, `docker-compose.yml`, `app/core/celery_app.py`):**
    - Dedicated Celery worker image (`agesisgraph-worker`) shipping real scanner binaries (`semgrep` `1.189.0`, `osv-scanner` `2.7.1`, `trivy` `0.77.0`) plus `git`, backed by Redis broker/result store and shared named volumes (`aegisgraph_ingestion_data`, `aegisgraph_trivy_cache`).
    - Worker startup publishes live binary probe metadata to Redis (`aegisgraph:scanner_capabilities`) for observability.
    - Resolved `kombu` 5.7.0 Redis transport incompatibility by updating `redis>=6.4.0,<8.0.0` (`7.4.1`) and `celery[redis]>=5.5.0,<6.0.0` (`5.7.0`) in `backend/pyproject.toml`.
  - **Safe Ingestion & Validation (`app/modules/ingestion/validators.py`):**
    - Supports single file upload (`file_upload`), archive upload (`archive_upload` for `.zip`/`.tar.gz`/`.tgz`/`.tar`), CycloneDX & SPDX JSON SBOMs (`sbom_upload`), pre-generated scanner report JSONs (`scanner_report_upload` for Semgrep JSON/SARIF, OSV JSON, Trivy JSON), and authorized HTTPS repositories (`repository` with `ALLOWED_REPO_HOSTS`, private/loopback IP/DNS SSRF guards, and `git_ref` validation).
    - Blocks empty/oversized payloads, executable binaries (ELF/PE/Mach-O/shebang scripts), ZIP/TAR path traversal, symlinks/special devices, and uncompressed bomb limits.
  - **Real Scanner Execution & Normalization (`app/modules/ingestion/scanners.py`, `parsers.py`, `tasks.py`, `rules/aegisgraph_security.yml`):**
    - Executes `semgrep` (`--config <local rules>` offline-safe), `osv-scanner` (`scan source --format json`), and `trivy` (`fs`/`sbom` `--format json`) with `shell=False`, POSIX process-group kill on timeout, stderr/stdout secret redaction, and Celery retry handling (`OperationalError`).
    - Normalizes findings into `security_findings` and software inventory into `asset_packages` while preserving original scanner provenance (`scanner_version`, `raw_source_ref`, `fingerprint`).
  - **Workspace-Scoped APIs & RBAC (`app/modules/ingestion/router.py`, `service.py`, `auth/rbac.py`):**
    - `GET /api/v1/workspaces/{id}/scanners`, `POST /artifacts/upload`, `POST /artifacts/repository`, `GET /artifacts`, `POST /scans`, `GET /scans`, `GET /scans/{scan_id}`, `POST /scans/{scan_id}/cancel`, `GET /findings`, `GET /findings/{finding_id}`, `GET /packages`.
    - Enforces `ARTIFACT_UPLOAD`, `SCAN_CREATE`, `SCAN_CANCEL`, `SCAN_READ`, and `FINDING_READ` permissions per workspace role (`Viewer` read-only; `Analyst`/`Admin`/`Owner` operational).
  - **Frontend Screens (`frontend/src/features/scans/ScansPage.tsx`, `frontend/src/features/findings/FindingsPage.tsx`, `FindingDetailPage.tsx`):**
    - Added `/scans` (worker/scanner readiness cards, artifact upload & HTTPS repo ingestion forms, scanner checkboxes, live polling scan history, inspection modal, scan cancellation), `/findings` (severity/scanner/status filtering, severity & scanner summary breakdown, pagination), `/findings/:findingId` (evidence snippet, identifiers, provenance, remediation), and updated `/` dashboard readiness summary.
- **Database Migration:** `0003_security_ingestion_scans` (`ingestion_artifacts`, `scan_jobs`, `scanner_executions`, `asset_packages`, `security_findings`), verified downgrade to `0002_auth_workspaces_assets` and upgrade to `head`.
- **Verification Results (2026-12-11):**
  - Backend `ruff check app tests`: passed (`0` errors).
  - Worker `pytest -v` (`RUN_INFRA_TESTS=1`): **36 passed in 21.32s** (including live real-binary Semgrep + Trivy execution, Celery ORM metadata registration test, Phase 3 API lifecycle/RBAC/isolation integration, and full Phase 1–2 suites).
  - Backend API container `pytest -v` (`RUN_INFRA_TESTS=1`): **35 passed, 1 skipped** (binary-only test skipped on API image without scanner binaries).
  - Live HTTP API -> Redis -> Celery `worker` -> real `semgrep` `1.189.0` -> PostgreSQL end-to-end smoke check: completed with 2 real Semgrep findings normalized and persisted.
  - Frontend `npm run typecheck`, `npm run lint`, `npm test` (**14 passed across 5 test files**), and `npm run build`: all passed.
  - Root infra tests (`tests/infra/test_compose_foundation.py`): **2 passed**.
