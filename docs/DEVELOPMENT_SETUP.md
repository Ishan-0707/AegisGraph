# Development Setup Guide

## Prerequisites

- **Docker Desktop** with Docker Compose v2/v5+
- **Node.js** 20+ (verified on `v26.1.0`) and **npm** 10+
- **Python** 3.12+ (Docker containers pin `python:3.12-slim`)

## Environment Configuration

Copy the template without committing `.env`:

```bash
cp .env.example .env
```

Key variables:
- `POSTGRES_HOST_PORT` (default `5434`): Host port mapped to container PostgreSQL `5432`.
- `DATABASE_URL`: SQLAlchemy `postgresql+psycopg://...` connection string.
- `REDIS_HOST_PORT` (default `6379`) and `REDIS_URL`: Redis connection configuration.
- `BACKEND_HOST_PORT` (default `8000`): FastAPI port.
- `VITE_API_BASE_URL` (default `http://localhost:8000`): Frontend target API base URL.

Never store real API keys, tokens, or production credentials in `.env.example` or Git history.

## Docker Commands

```bash
# Validate Compose syntax
docker compose config -q

# Build and start PostgreSQL (pgvector), Redis, and FastAPI backend
docker compose up -d --build

# Inspect service health and logs
docker compose ps
docker compose logs -f backend

# Stop services (preserving persistent volumes)
docker compose down
```

## Testing Commands

### Backend Unit & API Tests (inside container or local Python 3.12+ venv)
```bash
docker compose exec backend pytest
docker compose exec backend ruff check app tests
```

### Live Infrastructure Integration Tests (PostgreSQL, pgvector, Redis, Alembic)
```bash
docker compose exec -e RUN_INFRA_TESTS=1 -e DATABASE_URL=postgresql+psycopg://aegisgraph:change_me_local_dev_only@postgres:5432/aegisgraph -e REDIS_URL=redis://redis:6379/0 backend pytest tests/test_integration_infra.py
```

### Frontend Typecheck, Lint, Tests, and Production Build
```bash
cd frontend
npm run typecheck
npm run lint
npm test
npm run build
```

## API Documentation

When the backend container is running:
- Swagger UI: `http://localhost:8000/docs`
- ReDoc: `http://localhost:8000/redoc`
- OpenAPI JSON Schema: `http://localhost:8000/api/v1/openapi.json`
