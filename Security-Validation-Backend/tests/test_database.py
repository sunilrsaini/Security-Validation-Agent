import asyncio
import runpy
from pathlib import Path

import asyncpg
import pytest
from sqlalchemy.pool import AsyncAdaptedQueuePool, NullPool

from src.config import settings


@pytest.mark.parametrize("use_pgbouncer", [False, True])
def test_database_connection_options(monkeypatch, use_pgbouncer):
    monkeypatch.setattr(
        settings,
        "DATABASE_URL",
        "postgresql+asyncpg://test:test@localhost/test",
    )
    monkeypatch.setattr(settings, "DATABASE_USE_PGBOUNCER", use_pgbouncer)
    connection_options = {}

    class ConnectionIntercepted(Exception):
        pass

    async def connect(*args, **kwargs):
        connection_options.update(kwargs)
        raise ConnectionIntercepted

    monkeypatch.setattr(asyncpg, "connect", connect)
    database = runpy.run_path(
        str(Path(__file__).resolve().parents[1] / "src" / "database.py")
    )
    engine = database["engine"]

    async def attempt_connection():
        try:
            with pytest.raises(ConnectionIntercepted):
                async with engine.connect():
                    pass
        finally:
            await engine.dispose()

    asyncio.run(attempt_connection())

    if use_pgbouncer:
        assert isinstance(engine.pool, NullPool)
        assert connection_options["statement_cache_size"] == 0
        assert engine.sync_engine.url.query["prepared_statement_cache_size"] == "0"
    else:
        assert isinstance(engine.pool, AsyncAdaptedQueuePool)
        assert "statement_cache_size" not in connection_options
        assert "prepared_statement_cache_size" not in engine.sync_engine.url.query
