import asyncio
from src.database import AsyncSessionLocal
from src.models.compliance import SecurityEngineConfig
from sqlalchemy.future import select

async def check():
    async with AsyncSessionLocal() as s:
        res = await s.execute(select(SecurityEngineConfig))
        rows = res.scalars().all()
        print('DB SecurityEngineConfig count:', len(rows))
        for r in rows:
            print('-', r.id, r.name)

if __name__ == '__main__':
    asyncio.run(check())
