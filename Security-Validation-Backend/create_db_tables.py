import asyncio
from src.database import engine, Base
from src.models import *

async def init_tables():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    print("ALL_TABLES_CREATED_OR_VERIFIED")

if __name__ == '__main__':
    asyncio.run(init_tables())
