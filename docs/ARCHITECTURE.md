# AegisGraph Architecture

## Architectural Style: Modular Monolith

AegisGraph uses a **modular monolith** architecture so domain logic remains strictly separated and independently testable without premature microservice overhead.

```text
+----------------------------------------------------------------------+
|                Frontend SPA (React + Vite + TypeScript)              |
|        Dark-Mode-Only Enterprise Design System · Recharts            |
+----------------------------------+-----------------------------------+
                                   | REST JSON (/api/v1/*)
                                   v
+----------------------------------------------------------------------+
|                    FastAPI Modular Monolith (Python 3.12)            |
|  core/ (config, database, redis_client, logging, exceptions)         |
|  modules/system/ (Phase 1 live health & runtime readiness)           |
+--------------------+----------------------------------+--------------+
                     |                                  |
                     v                                  v
+-----------------------------------+    +-----------------------------+
|     PostgreSQL 16 + pgvector      |    |           Redis 7           |
|   SQLAlchemy 2.x + Alembic        |    |  Connectivity & Future Jobs |
+-----------------------------------+    +-----------------------------+
```

## Backend Design Principles

1. **Application Factory (`app.main.create_app`)**: Accepts optional `Settings` overrides for isolated testing.
2. **Environment Configuration (`app.core.config.Settings`)**: Pydantic v2 `BaseSettings` validating database/Redis URL schemes and API prefixes at startup.
3. **Structured JSON Logging (`app.core.logging`)**: Outputs single-line JSON logs tagged with per-request `X-Request-ID` correlation IDs.
4. **Centralized Exception Envelope (`app.core.exceptions`)**: Normalizes `AppError`, HTTP errors, validation errors (`422`), and unhandled exceptions into:
   ```json
   {
     "error": {
       "code": "...",
       "message": "...",
       "details": null,
       "request_id": "..."
     }
   }
   ```
5. **Truthful Health Probes**: `GET /health` and `GET /api/v1/health` execute real SQL (`SELECT 1` + `pg_extension` check for `vector`) and Redis (`PING`) checks, returning HTTP `200` when healthy and HTTP `503` with per-service diagnostics when degraded or unhealthy.

## Frontend Design Principles

1. **Dark-Mode Exclusivity**: `index.html` locks `class="dark"` and `color-scheme: dark`, backed by CSS custom properties in `frontend/src/design-system/tokens.css`. There is no light mode or theme toggle.
2. **Centralized Typed API Client (`frontend/src/lib/api/client.ts`)**: Reads `VITE_API_BASE_URL`, enforces request timeouts, parses backend `error` envelopes into `ApiClientError`, and allows `503` health payloads to surface live dependency errors in the UI.
3. **Honest Foundation Preview**: Phase 1 surfaces real connectivity metrics and module readiness from `/api/v1/system/info`, while future-phase pages display explicit empty/scheduled states.
