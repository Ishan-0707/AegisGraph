# Database & Migrations

## Engine & Extensions

- **PostgreSQL 16** using image `pgvector/pgvector:pg16`
- **SQLAlchemy 2.x** with **`psycopg` v3** driver (`postgresql+psycopg://`)
- **`pgvector` extension** initialized via both `infrastructure/postgres/init/01-pgvector.sql` and Alembic revision `0001_initial_foundation`.

## Phase 1 Schema Scope

Phase 1 intentionally creates only the minimal foundation table:
- `system_metadata` (`key VARCHAR(100) PK`, `value JSONB`, `updated_at TIMESTAMPTZ`)

Future-phase domain tables (`users`, `workspaces`, `assets`, `scan_jobs`, `vulnerability_findings`, graph tables, ML tables, RAG embeddings, investigations) are deferred to their respective implementation phases.

## Persistent Volumes

Docker Compose persists data across container restarts using named volumes:
- `aegisgraph_postgres_data` -> `/var/lib/postgresql/data`
- `aegisgraph_redis_data` -> `/data`

## Alembic Migration Commands

Run inside the backend container (or local backend directory with `DATABASE_URL` configured):

```bash
# Apply all migrations
docker compose exec backend alembic upgrade head

# Check current migration revision
docker compose exec backend alembic current

# Downgrade back to base (verified in Phase 1 tests)
docker compose exec backend alembic downgrade base

# Re-apply head
docker compose exec backend alembic upgrade head
```
