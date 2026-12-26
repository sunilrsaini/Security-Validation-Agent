# Sentinel Security Backend

This is the FastAPI backend for the Sentinel Security Validation platform.

## Architecture
- Modular Monolith
- FastAPI & Python 3.11+
- SQLAlchemy & PostgreSQL (Async)
- LangGraph AI Agent Harness

## Running Locally

1. Setup the environment:
```bash
poetry install
```

2. Start the database (Requires Docker):
```bash
docker-compose up -d
```

3. Run the development server:
```bash
poetry run uvicorn src.main:app --reload
```

## PostgreSQL through PgBouncer

When `DATABASE_URL` points to PgBouncer in transaction pooling mode, set
`DATABASE_USE_PGBOUNCER=true` in the backend environment (or `.env`). This disables
both asyncpg's statement cache and SQLAlchemy's asyncpg prepared-statement cache,
and uses `NullPool` so PgBouncer owns connection pooling. Direct PostgreSQL
connections keep the default pooling and caching when this setting is false.

The Kubernetes backend ConfigMap enables this setting. Ensure the running
Deployment receives it, then restart/redeploy all backend replicas after updating
the application and environment. No schema migration is required.
