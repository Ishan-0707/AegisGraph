# AegisGraph

**AI-Powered Cybersecurity Intelligence and Attack Path Analysis Platform**

Repository: `https://github.com/Ishan-0707/AgesisGraph`

> **Current Stage:** Phase 1 — Project Foundation & Design System
> This release establishes the modular monolith backend, PostgreSQL (`pgvector`) + Redis infrastructure, Alembic migration baseline, and enterprise dark-mode frontend shell with live backend connectivity diagnostics. Domain modules (auth, assets, scanning, enrichment, graph, attack paths, ML/DL, RAG analyst, simulations, investigations) are scheduled sequentially across Phases 2–10.

---

## Technology Stack

| Layer | Technologies |
|---|---|
| **Frontend** | React 18, Vite, TypeScript (strict mode), Tailwind CSS, shadcn/ui primitives, React Router, Recharts |
| **Backend** | Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2.x, Alembic, `psycopg` v3 |
| **Database & Cache** | PostgreSQL 16 with `pgvector`, Redis 7 |
| **Infrastructure** | Docker Compose, GitHub Actions CI |

---

## Project Structure

```text
AgesisGraph/
├── backend/
│   ├── app/
│   │   ├── api/v1/          # Versioned API router (/api/v1)
│   │   ├── core/            # Settings, DB engine, Redis client, logging, exceptions
│   │   ├── modules/         # Modular domain boundaries (Phase 1: system)
│   │   └── main.py          # FastAPI app factory & root /health probe
│   ├── alembic/             # Database schema migrations
│   ├── tests/               # Backend unit & live infra integration tests
│   ├── Dockerfile
│   └── pyproject.toml
├── frontend/
│   ├── src/
│   │   ├── app/             # Router, AppShell, Sidebar, TopBar, Notifications
│   │   ├── design-system/   # Dark-only tokens & reusable UI primitives
│   │   ├── features/        # Domain views (Foundation Preview, System Health)
│   │   ├── lib/             # Typed API client & utilities
│   │   └── tests/           # Vitest + React Testing Library tests
│   └── package.json
├── infrastructure/
│   └── postgres/init/       # pgvector initialization script
├── docs/                    # Architecture, dev setup, and database docs
├── tests/                   # Cross-repo infrastructure verification tests
├── .github/workflows/       # CI workflow
├── docker-compose.yml
├── .env.example
└── README.md
```

---

## Quick Start

### 1. Configure Environment
```bash
cp .env.example .env
```
Default host ports:
- PostgreSQL (`pgvector`): `5434` (`POSTGRES_HOST_PORT=5434`, avoiding host conflicts on `5432`/`5433`)
- Redis: `6379`
- FastAPI Backend: `8000`
- Vite Frontend: `5173`

### 2. Start Backend, PostgreSQL (`pgvector`), and Redis
```bash
docker compose up -d --build
```
The backend container automatically runs `alembic upgrade head` and serves:
- Root Health Probe: `http://localhost:8000/health`
- Versioned Health Probe: `http://localhost:8000/api/v1/health`
- System Runtime Info: `http://localhost:8000/api/v1/system/info`
- OpenAPI Swagger UI: `http://localhost:8000/docs`
- ReDoc: `http://localhost:8000/redoc`
- OpenAPI JSON: `http://localhost:8000/api/v1/openapi.json`

### 3. Start Frontend (Dark-Mode Enterprise UI)
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`.

---

## Verification & Documentation
- [Architecture Overview](docs/ARCHITECTURE.md)
- [Local Development Setup](docs/DEVELOPMENT_SETUP.md)
- [Database & Migrations](docs/DATABASE.md)
